use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;

use agent_cel_runtime as cel;
use agent_core::serdes::*;
use agent_credentials::AuthorizationLocation;
use agent_resources::ResourceFetcher;
use agent_resources::serdes::load_file_or_inline;
use jws::{JwtSigningAlg, SigningKey};
define_schema_aliases!();
pub mod jws;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JwtClaimTimes {
	pub issued_at: u64,
	pub expires_at: u64,
}

pub fn unix_timestamp_now() -> anyhow::Result<u64> {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.context("system clock is before the unix epoch")
		.map(|duration| duration.as_secs())
}

pub fn jwt_claim_times(
	now: u64,
	lifetime: Duration,
	issued_at_backdate: Duration,
) -> anyhow::Result<JwtClaimTimes> {
	let issued_at = now.saturating_sub(issued_at_backdate.as_secs());
	let expires_at = now
		.checked_add(numeric_date_seconds(lifetime))
		.context("JWT lifetime overflows the exp timestamp")?;

	Ok(JwtClaimTimes {
		issued_at,
		expires_at,
	})
}

fn numeric_date_seconds(duration: Duration) -> u64 {
	duration
		.as_secs()
		.saturating_add(u64::from(duration.subsec_nanos() > 0))
}

/// Default token lifetime. Keep signed tokens short-lived to limit replay
/// exposure; upstreams like Snowflake cap `exp` at one hour anyway.
const DEFAULT_TTL: Duration = Duration::from_secs(300);

/// Backdate `iat` to tolerate validators whose clocks trail the gateway.
/// Expiration still uses the configured lifetime measured from signing time.
const ISSUED_AT_BACKDATE: Duration = Duration::from_secs(10);

/// Time-based claims the signer owns; user-configured claims must not collide
/// with these. `iat` and `exp` are always set by the signer. `nbf` is not
/// emitted (validators treat `iat` as the issue time and a static `nbf` makes
/// no sense for per-request tokens) but stays reserved.
const RESERVED_CLAIMS: &[&str] = &["iat", "exp", "nbf"];

#[derive(Clone, Debug, serde::Serialize)]
#[serde(untagged)]
enum JwtSignState {
	Valid(JwtSignConfig),
	Invalid {
		#[serde(rename = "translationError")]
		reason: String,
	},
}

/// Signs a short-lived JWT with a private key on each request and sends it to
/// the backend. For upstreams that require per-request keypair JWTs (e.g. the
/// Snowflake SQL API) rather than a static credential.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(transparent)]
pub struct JwtSignAuth(JwtSignState);

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct JwtSignConfig {
	#[serde(skip)]
	signing_key: SigningKey,
	#[serde(default)]
	alg: JwtSigningAlg,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	kid: Option<String>,
	claims: BTreeMap<String, serde_json::Value>,
	#[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
	claim_expressions: BTreeMap<String, Arc<cel::Expression>>,
	#[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
	required_claims: BTreeSet<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	#[serde(with = "agent_core::serdes::serde_dur_option")]
	ttl: Option<Duration>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	location: Option<AuthorizationLocation>,
}

/// Signs a short-lived JWT with a private key on each request and sends it to
/// the backend. For upstreams that require per-request keypair JWTs (e.g. the
/// Snowflake SQL API) rather than a static credential.
#[apply(schema_de!)]
#[cfg_attr(feature = "schema", schemars(rename = "JwtSignAuth"))]
pub struct LocalJwtSignAuth {
	/// PEM-encoded private signing key (RSA or EC, matching `alg`).
	#[cfg_attr(feature = "schema", schemars(with = "FileOrInline"))]
	signing_key: FileOrInline,
	/// JWS signing algorithm. Defaults to RS256.
	#[serde(default)]
	alg: JwtSigningAlg,
	/// Optional JWS key ID header.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	kid: Option<String>,
	/// Static claims added to every token (e.g. iss, sub, aud). Values may be
	/// any JSON value (e.g. a string, number, bool, or array). `iat`, `exp`,
	/// and `nbf` are reserved for the signer and cannot be configured here.
	#[serde(default)]
	claims: BTreeMap<String, serde_json::Value>,
	/// Per-request claims from CEL over the request, keyed by claim name
	/// (e.g. `jwt.sub` from frontend JWT validation). Results may be any JSON
	/// value; names must not appear in `claims`, and `iat`/`exp`/`nbf` are reserved.
	#[serde(default)]
	claim_expressions: BTreeMap<String, Arc<cel::Expression>>,
	/// Claims that must be present; a required expression claim that fails or
	/// yields null rejects the request. Static claims are always present, even if null.
	#[serde(default)]
	required_claims: BTreeSet<String>,
	/// Token lifetime used for `exp`. Defaults to 300s.
	#[serde(
		default,
		with = "agent_core::serdes::serde_dur_option",
		skip_serializing_if = "Option::is_none"
	)]
	#[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
	ttl: Option<Duration>,
	/// Where the signed token is written. Defaults to the Authorization
	/// header with a `Bearer ` prefix.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	location: Option<AuthorizationLocation>,
}

impl LocalJwtSignAuth {
	pub async fn try_into(self, resources: &ResourceFetcher) -> anyhow::Result<JwtSignAuth> {
		let pem = load_file_or_inline(&self.signing_key, resources)
			.await
			.context("failed to load jwtSign signingKey")?;
		JwtSignAuth::try_new(
			pem.trim(),
			self.alg,
			self.kid,
			self.claims,
			self.claim_expressions,
			self.required_claims,
			self.ttl,
			self.location,
		)
		.map_err(anyhow::Error::msg)
	}
}

fn validate_config(
	claims: &BTreeMap<String, serde_json::Value>,
	claim_expressions: &BTreeMap<String, Arc<cel::Expression>>,
	required_claims: &BTreeSet<String>,
	ttl: Option<Duration>,
) -> Result<(), String> {
	for reserved in RESERVED_CLAIMS {
		if claims.contains_key(*reserved) || claim_expressions.contains_key(*reserved) {
			return Err(format!(
				"jwtSign claim {reserved:?} is reserved for the signer and cannot be configured"
			));
		}
		if required_claims.contains(*reserved) {
			return Err(format!(
				"jwtSign required claim {reserved:?} is reserved for the signer and cannot be required"
			));
		}
	}
	for name in claim_expressions.keys() {
		if name.is_empty() {
			return Err("jwtSign claimExpressions name must not be empty".into());
		}
		if claims.contains_key(name) {
			return Err(format!(
				"jwtSign claim {name:?} is set in both claims and claimExpressions"
			));
		}
	}
	for required in required_claims {
		if !claims.contains_key(required) && !claim_expressions.contains_key(required) {
			return Err(format!(
				"jwtSign required claim {required:?} is not configured in claims or claimExpressions"
			));
		}
	}
	if let Some(ttl) = ttl
		&& ttl.as_secs() == 0
	{
		return Err("jwtSign ttl must be at least one second".into());
	}
	Ok(())
}

fn parse_signing_key(alg: JwtSigningAlg, pem: &str) -> Result<SigningKey, String> {
	SigningKey::from_pem(alg, pem.as_bytes())
		.map_err(|e| format!("failed to parse jwtSign signingKey: {e}"))
}

impl JwtSignAuth {
	/// Returns a jwtSign configuration that always rejects requests
	pub fn new_invalid(error: String) -> Self {
		Self(JwtSignState::Invalid { reason: error })
	}

	#[allow(clippy::too_many_arguments)]
	pub fn try_new(
		signing_key_pem: &str,
		alg: JwtSigningAlg,
		kid: Option<String>,
		claims: BTreeMap<String, serde_json::Value>,
		claim_expressions: BTreeMap<String, Arc<cel::Expression>>,
		required_claims: BTreeSet<String>,
		ttl: Option<Duration>,
		location: Option<AuthorizationLocation>,
	) -> Result<Self, String> {
		validate_config(&claims, &claim_expressions, &required_claims, ttl)?;
		let signing_key = parse_signing_key(alg, signing_key_pem)?;
		Ok(Self(JwtSignState::Valid(JwtSignConfig {
			signing_key,
			alg,
			kid,
			claims,
			claim_expressions,
			required_claims,
			ttl,
			location,
		})))
	}

	pub fn sign(&self, req: &agent_http::Request) -> anyhow::Result<String> {
		let config = match &self.0 {
			JwtSignState::Valid(config) => config,
			JwtSignState::Invalid { reason } => {
				tracing::debug!(target: "agentgateway::http::auth::jwt_sign",
						error = %reason,
						"rejecting request: jwtSign configuration is invalid"
				);
				anyhow::bail!("jwtSign configuration is invalid");
			},
		};
		let now = unix_timestamp_now()?;
		let ttl = config.ttl.unwrap_or(DEFAULT_TTL);
		let times = jwt_claim_times(now, ttl, ISSUED_AT_BACKDATE)?;

		let mut claims = serde_json::Map::with_capacity(
			config.claims.len() + config.claim_expressions.len() + RESERVED_CLAIMS.len(),
		);
		for (key, value) in &config.claims {
			claims.insert(key.clone(), value.clone());
		}
		if !config.claim_expressions.is_empty() {
			let exec = cel::Executor::new_request(req);
			for (name, expression) in &config.claim_expressions {
				let value = exec.eval(expression).ok().and_then(|v| v.json().ok());
				match value {
					Some(value) if !value.is_null() => {
						claims.insert(name.clone(), value);
					},
					_ => {
						if config.required_claims.contains(name) {
							anyhow::bail!("jwtSign required claim {:?} could not be evaluated", name);
						}
						tracing::debug!(target: "agentgateway::http::auth::jwt_sign",
							claim = name,
							expression = expression.original_expression,
							"jwtSign claim expression produced no value; skipping claim"
						);
					},
				}
			}
		}
		claims.insert("iat".to_string(), times.issued_at.into());
		claims.insert("exp".to_string(), times.expires_at.into());

		let header = config.alg.header(config.kid.clone());
		config
			.signing_key
			.encode(&header, &serde_json::Value::Object(claims))
			.context("failed to sign backend JWT")
	}

	pub fn cel_expressions(&self) -> impl Iterator<Item = &cel::Expression> {
		let exprs = match &self.0 {
			JwtSignState::Valid(config) => Some(config.claim_expressions.values()),
			JwtSignState::Invalid { .. } => None,
		};
		exprs.into_iter().flatten().map(|e| e.as_ref())
	}

	pub fn location(&self) -> Option<&AuthorizationLocation> {
		match &self.0 {
			JwtSignState::Valid(config) => config.location.as_ref(),
			JwtSignState::Invalid { .. } => None,
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	#[rstest::rstest]
	#[case::normal(100, Duration::from_secs(300), Duration::from_secs(10), 90, 400)]
	#[case::fractional_lifetime(100, Duration::from_millis(1500), Duration::from_secs(10), 90, 102)]
	#[case::issued_at_underflow(5, Duration::from_secs(30), Duration::from_secs(10), 0, 35)]
	fn test_jwt_claim_times(
		#[case] now: u64,
		#[case] lifetime: Duration,
		#[case] issued_at_backdate: Duration,
		#[case] expected_issued_at: u64,
		#[case] expected_expires_at: u64,
	) {
		assert_eq!(
			jwt_claim_times(now, lifetime, issued_at_backdate).unwrap(),
			JwtClaimTimes {
				issued_at: expected_issued_at,
				expires_at: expected_expires_at,
			}
		);
	}

	#[rstest::rstest]
	#[case::timestamp(u64::MAX, Duration::from_secs(1))]
	#[case::rounded_lifetime(1, Duration::new(u64::MAX, 1))]
	fn test_jwt_claim_times_rejects_expiration_overflow(
		#[case] now: u64,
		#[case] lifetime: Duration,
	) {
		assert!(jwt_claim_times(now, lifetime, Duration::from_secs(10)).is_err());
	}
}
