mod secret;
pub use secret::{SecretStringValue, secret_string_to_value};

use std::borrow::Cow;

use agent_core::prelude::*;
use agent_core::serdes::*;
use agent_http::{HeaderValue, Request, StatusCode};
use agent_policy::PolicyError;
use cookie::Cookie;

define_schema_aliases!();

pub const CLOUD_AUTH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum BackendAuthError {
	#[error(transparent)]
	Local(anyhow::Error),
	#[error(transparent)]
	CredentialProvider(anyhow::Error),
}

impl BackendAuthError {
	pub fn local(error: impl Into<anyhow::Error>) -> Self {
		Self::Local(error.into())
	}

	pub fn credential_provider(error: impl Into<anyhow::Error>) -> Self {
		Self::CredentialProvider(error.into())
	}
}

pub mod api_key;
pub mod jwt;
pub mod basic {
	use agent_core::prelude::Strng;
	use agent_core::serdes::*;
	#[apply(schema!)]
	#[derive(::cel::DynamicType)]
	pub struct Claims {
		pub username: Strng,
	}
}

#[derive(Debug, thiserror::Error)]
#[error("processing failed: {0}")]
pub struct CredentialError(#[from] pub anyhow::Error);

/// A rejected credential and a failure to remove a credential have different HTTP outcomes.
#[derive(Debug, thiserror::Error)]
pub enum AuthenticationError<E> {
	#[error(transparent)]
	Rejected(E),
	#[error(transparent)]
	Removal(#[from] CredentialError),
}

impl<E: PolicyError> PolicyError for AuthenticationError<E> {
	fn status(&self) -> StatusCode {
		match self {
			Self::Rejected(e) => e.status(),
			Self::Removal(_) => StatusCode::SERVICE_UNAVAILABLE,
		}
	}
	fn external_message(&self) -> Cow<'static, str> {
		match self {
			Self::Rejected(e) => e.external_message(),
			Self::Removal(_) => "internal error".into(),
		}
	}
}

#[apply(schema!)]
pub enum AuthorizationLocation {
	/// Read the credential from an HTTP header.
	Header {
		/// Header name containing the credential.
		#[serde(with = "http_serde::header_name")]
		#[cfg_attr(feature = "schema", schemars(with = "String"))]
		name: http::HeaderName,
		/// Text before the credential in the header value, such as `Bearer ` or `Basic `.
		#[serde(default, skip_serializing_if = "Option::is_none")]
		prefix: Option<Strng>,
	},
	/// Read the credential from a URL query parameter.
	QueryParameter {
		/// Query parameter name containing the credential.
		name: Strng,
	},
	/// Read the credential from a request cookie.
	Cookie {
		/// Cookie name containing the credential.
		name: Strng,
	},
	/// Read the credential from a CEL expression evaluated against the incoming request.
	/// CEL expression that returns the credential string. This location can extract credentials but cannot insert them.
	Expression(Arc<agent_policy::Expression>),
}

impl Default for AuthorizationLocation {
	fn default() -> Self {
		Self::bearer_header()
	}
}

pub static DEFAULT_AUTHORIZATION_LOCATION: AuthorizationLocation =
	AuthorizationLocation::bearer_header();

impl AuthorizationLocation {
	pub const fn bearer_header() -> Self {
		Self::Header {
			name: http::header::AUTHORIZATION,
			prefix: Some(strng::literal!("Bearer ")),
		}
	}

	pub fn basic_header() -> Self {
		Self::Header {
			name: http::header::AUTHORIZATION,
			prefix: Some(strng::literal!("Basic ")),
		}
	}

	/// Returns true if credentials are read from the `Proxy-Authorization` header.
	///
	/// Per RFC 9110, credentials sent in `Proxy-Authorization` are addressed to the proxy itself,
	/// so failures must be challenged with `407` + `Proxy-Authenticate` rather than
	/// `401` + `WWW-Authenticate`.
	pub fn is_proxy_header(&self) -> bool {
		matches!(self, AuthorizationLocation::Header { name, .. } if name == http::header::PROXY_AUTHORIZATION)
	}

	pub fn extract<'a>(
		&self,
		req: &'a Request,
		cel: &dyn agent_policy::PolicyCel,
	) -> Option<Cow<'a, str>> {
		match self {
			AuthorizationLocation::Header { name, prefix } => {
				let value = req.headers().get(name)?.to_str().ok()?;
				match prefix.as_deref() {
					Some(prefix) => strip_prefix_ascii_case_insensitive(value, prefix).map(Cow::Borrowed),
					None => Some(Cow::Borrowed(value)),
				}
			},
			AuthorizationLocation::QueryParameter { name } => {
				agent_http::query_parameter(req.uri(), name)
			},
			AuthorizationLocation::Cookie { name } => agent_http::read_request_cookie(req, name),
			AuthorizationLocation::Expression(expression) => cel
				.eval_request(expression, req)
				.ok()
				.and_then(|v| v.as_str().ok().map(Cow::into_owned))
				.map(Cow::Owned),
		}
	}

	pub fn remove(&self, req: &mut Request) -> Result<(), CredentialError> {
		match self {
			AuthorizationLocation::Header { name, .. } => {
				req.headers_mut().remove(name);
			},
			AuthorizationLocation::QueryParameter { name } => {
				agent_http::modify_query_parameters(
					req.uri_mut(),
					std::iter::empty::<(&str, &str)>(),
					[name.as_str()],
				)?;
			},
			AuthorizationLocation::Cookie { name } => {
				set_request_cookie(req, name, None)?;
			},
			AuthorizationLocation::Expression(_) => {},
		}
		Ok(())
	}

	pub fn insert(&self, req: &mut Request, value: &str) -> Result<(), CredentialError> {
		match self {
			AuthorizationLocation::Header { name, prefix } => {
				let value = match prefix {
					Some(prefix) => Cow::Owned(format!("{prefix}{value}")),
					None => Cow::Borrowed(value),
				};
				let mut header_value =
					HeaderValue::from_str(&value).map_err(|e| CredentialError(e.into()))?;
				header_value.set_sensitive(true);
				req.headers_mut().insert(name, header_value);
			},
			AuthorizationLocation::QueryParameter { name } => {
				agent_http::modify_query_parameters(
					req.uri_mut(),
					[(name.as_str(), value)],
					std::iter::empty::<&str>(),
				)?;
			},
			AuthorizationLocation::Cookie { name } => {
				set_request_cookie(req, name, Some(value))?;
			},
			AuthorizationLocation::Expression(_) => {
				return Err(CredentialError(anyhow::anyhow!(
					"expression auth location is only supported for credential extraction"
				)));
			},
		}
		Ok(())
	}

	pub fn expression(&self) -> Option<&agent_policy::Expression> {
		match self {
			AuthorizationLocation::Expression(expression) => Some(expression),
			_ => None,
		}
	}
}

fn strip_prefix_ascii_case_insensitive<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
	if value.len() < prefix.len() {
		return None;
	}
	let (candidate, remainder) = value.split_at(prefix.len());
	if candidate.eq_ignore_ascii_case(prefix) {
		Some(remainder)
	} else {
		None
	}
}

fn set_request_cookie(
	req: &mut Request,
	name: &str,
	value: Option<&str>,
) -> Result<(), CredentialError> {
	let mut preserved: Vec<String> = agent_http::iter_request_cookies(req)
		.filter(|cookie| cookie.name() != name)
		.map(|cookie| cookie.to_string())
		.collect();
	if let Some(value) = value {
		preserved.push(Cookie::new(name.to_string(), value.to_string()).to_string());
	}
	req.headers_mut().remove(http::header::COOKIE);
	if !preserved.is_empty() {
		let mut header_value =
			HeaderValue::from_str(&preserved.join("; ")).map_err(|e| CredentialError(e.into()))?;
		header_value.set_sensitive(true);
		req.headers_mut().insert(http::header::COOKIE, header_value);
	}
	Ok(())
}
