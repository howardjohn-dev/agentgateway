use std::hash::Hash;

use ::cel::Value;

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serializer};
use subtle::ConstantTimeEq;

use agent_core::serdes::*;

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")] // Intentionally NOT deny_unknown_fields since we use flatten
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(::cel::DynamicType)]
pub struct Claims {
	/// The API key value. Redacted by default; use `apiKey.key.unredacted()` to access the actual value.
	#[dynamic(with_value = "api_key_to_value")]
	pub key: APIKey,
	#[serde(default, flatten)]
	#[dynamic(flatten)]
	pub metadata: serde_json::Value,
}

#[apply(schema!)]
pub struct APIKey(
	#[cfg_attr(feature = "schema", schemars(with = "String"))]
	#[serde(serialize_with = "ser_redact", deserialize_with = "deser_key")]
	SecretString,
);

impl APIKey {
	pub fn new(s: impl Into<Box<str>>) -> Self {
		APIKey(SecretString::new(s.into()))
	}

	pub fn sha256(&self) -> APIKeyHash {
		APIKeyHash::from_raw_key(self.0.expose_secret())
	}
}

pub fn api_key_to_value<'a>(key: &'a APIKey) -> Value<'a> {
	crate::secret_string_to_value(&key.0)
}

impl Hash for APIKey {
	fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
		self.0.expose_secret().hash(state);
	}
}

impl PartialEq for APIKey {
	fn eq(&self, other: &Self) -> bool {
		// Use a constant-time comparison; a short-circuiting comparison would leak how many
		// leading bytes of a candidate key match a configured key through response timing.
		self
			.0
			.expose_secret()
			.as_bytes()
			.ct_eq(other.0.expose_secret().as_bytes())
			.into()
	}
}

impl Eq for APIKey {}

#[apply(schema!)]
#[derive(Hash, PartialEq, Eq)]
pub struct APIKeyHash(
	#[cfg_attr(feature = "schema", schemars(with = "String"))]
	#[serde(serialize_with = "ser_key_hash", deserialize_with = "deser_key_hash")]
	String,
);

impl APIKeyHash {
	pub fn as_str(&self) -> &str {
		&self.0
	}

	pub fn from_raw_key(key: &str) -> Self {
		let digest = agent_crypto::digest::sha256(key.as_bytes());
		APIKeyHash(hex::encode(digest))
	}

	pub fn parse(key_hash: &str) -> Result<Self, String> {
		let Some(digest) = key_hash.strip_prefix("sha256:") else {
			return Err("keyHash must use the sha256:<hex> format".to_string());
		};
		let decoded = hex::decode(digest).map_err(|e| e.to_string())?;
		if decoded.len() != 32 {
			return Err("sha256 keyHash must decode to 32 bytes".to_string());
		}
		Ok(APIKeyHash(digest.to_ascii_lowercase()))
	}
}

fn deser_key_hash<'de, D>(deserializer: D) -> Result<String, D::Error>
where
	D: Deserializer<'de>,
{
	let input = String::deserialize(deserializer)?;
	APIKeyHash::parse(&input)
		.map(|hash| hash.0)
		.map_err(serde::de::Error::custom)
}

fn ser_key_hash<S>(digest: &str, serializer: S) -> Result<S::Ok, S::Error>
where
	S: Serializer,
{
	serializer.serialize_str(&format!("sha256:{digest}"))
}
