use agent_http::{RequestBodyExt, ResponseBodyExt};
use bytes::Bytes;
use std::borrow::Cow;
use std::str::FromStr;

use agent_http::{Body, Request, Response, modify_req_uri};
use cel::Value;
use http::uri::{Authority, PathAndQuery, Scheme};
use http::{HeaderName, HeaderValue, Method, StatusCode, header};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A mutable handle that can represent either a request or a response
#[derive(Debug)]
pub enum RequestOrResponse<'a> {
	Request(&'a mut Request),
	Response(&'a mut Response),
}

impl<'a> From<&'a mut Request> for RequestOrResponse<'a> {
	fn from(req: &'a mut Request) -> Self {
		RequestOrResponse::Request(req)
	}
}

impl<'a> From<&'a mut Response> for RequestOrResponse<'a> {
	fn from(req: &'a mut Response) -> RequestOrResponse<'a> {
		RequestOrResponse::Response(req)
	}
}

impl RequestOrResponse<'_> {
	pub fn replace_body_bytes(&mut self, bytes: Bytes) {
		match self {
			Self::Request(req) => req.replace_body_bytes(bytes),
			Self::Response(resp) => resp.replace_body_bytes(bytes),
		}
	}

	pub fn headers(&mut self) -> &mut http::HeaderMap {
		match self {
			RequestOrResponse::Request(r) => r.headers_mut(),
			RequestOrResponse::Response(r) => r.headers_mut(),
		}
	}
	pub fn body(&mut self) -> &mut Body {
		match self {
			RequestOrResponse::Request(r) => r.body_mut(),
			RequestOrResponse::Response(r) => r.body_mut(),
		}
	}

	pub fn apply_header(
		&mut self,
		k: &HeaderOrPseudo,
		v: Option<HeaderOrPseudoValue>,
		action: HeaderMutationAction,
	) {
		match (k, v) {
			(HeaderOrPseudo::Header(k), Some(HeaderOrPseudoValue::Header(v))) => {
				// Normalize modification of host header to authority header.
				if k == header::HOST && matches!(self, RequestOrResponse::Request(_)) {
					let Some(value) = HeaderOrPseudoValue::from_raw(&HeaderOrPseudo::Authority, v.as_bytes())
					else {
						return;
					};
					self.headers().remove(header::HOST);
					self.apply_header(&HeaderOrPseudo::Authority, Some(value), action);
					return;
				}

				let exists = self.headers().contains_key(k);
				if !action.should_apply(exists) {
					return;
				}
				if action.should_append() {
					self.headers().append(k.clone(), v);
				} else {
					self.headers().insert(k.clone(), v);
				}
			},
			(HeaderOrPseudo::Header(k), None) => {
				// Need to sanitize it, so a failed execution cannot mean the user can set arbitrary headers.
				self.headers().remove(k);
			},
			(_, Some(HeaderOrPseudoValue::Method(v))) => {
				if let RequestOrResponse::Request(r) = self {
					*r.method_mut() = v;
				}
			},
			(_, Some(HeaderOrPseudoValue::Scheme(v))) => {
				if let RequestOrResponse::Request(r) = self {
					let _ = modify_req_uri(r, |uri| {
						uri.scheme = Some(v);
						Ok(())
					});
				}
			},
			(_, Some(HeaderOrPseudoValue::Authority(v))) => {
				if let RequestOrResponse::Request(r) = self {
					let _ = modify_req_uri(r, |uri| {
						uri.authority = Some(v);
						// http::Uri::from_parts requires scheme+authority+path together,
						// or authority alone with neither scheme nor path (the CONNECT
						// request-target shape). Only synthesize a scheme when a path is
						// also present -- i.e. when we're promoting an origin-form URI to
						// absolute-form. Unconditionally adding a scheme here used to make
						// Uri::from_parts reject any CONNECT (schemeless, pathless)
						// request's authority mutation with PathAndQueryMissing, silently
						// discarded by the `let _ =` above, so the mutation was a no-op.
						if uri.scheme.is_none() && uri.path_and_query.is_some() {
							// When authority is set, scheme must also be set
							// TODO: do the same for HeaderOrPseudo::Scheme
							uri.scheme = Some(Scheme::HTTP);
						}
						Ok(())
					});
				}
			},
			(_, Some(HeaderOrPseudoValue::Path(v))) => {
				if let RequestOrResponse::Request(r) = self {
					let _ = modify_req_uri(r, |uri| {
						uri.path_and_query = Some(v);
						Ok(())
					});
				}
			},
			(_, Some(HeaderOrPseudoValue::Status(v))) => {
				if let RequestOrResponse::Response(r) = self {
					*r.status_mut() = v;
				}
			},
			(_, None) => {
				// Invalid, do nothing
			},
			(_, _) => {
				unreachable!("invalid k/v pair")
			},
		}
	}
}

/// Represents either an HTTP header or an HTTP/2 pseudo-header
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HeaderOrPseudo {
	Header(HeaderName),
	Method,
	Scheme,
	Authority,
	Path,
	Status,
}

/// Represents a value for an HTTP header or an HTTP/2 pseudo-header
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HeaderOrPseudoValue {
	Header(HeaderValue),
	Method(Method),
	Scheme(Scheme),
	Authority(Authority),
	Path(PathAndQuery),
	Status(StatusCode),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeaderMutationAction {
	AppendIfExistsOrAdd,
	AddIfAbsent,
	OverwriteIfExistsOrAdd,
	OverwriteIfExists,
}

impl HeaderMutationAction {
	pub fn should_apply(self, exists: bool) -> bool {
		match self {
			HeaderMutationAction::AppendIfExistsOrAdd | HeaderMutationAction::OverwriteIfExistsOrAdd => {
				true
			},
			HeaderMutationAction::AddIfAbsent => !exists,
			HeaderMutationAction::OverwriteIfExists => exists,
		}
	}

	pub fn should_append(self) -> bool {
		matches!(self, HeaderMutationAction::AppendIfExistsOrAdd)
	}
}

impl HeaderOrPseudoValue {
	pub fn from_raw(k: &HeaderOrPseudo, raw: &[u8]) -> Option<HeaderOrPseudoValue> {
		match k {
			HeaderOrPseudo::Header(_) => HeaderValue::from_bytes(raw)
				.ok()
				.map(HeaderOrPseudoValue::Header),
			HeaderOrPseudo::Status => std::str::from_utf8(raw)
				.ok()
				.and_then(|s| s.parse::<u16>().ok())
				.and_then(|s| StatusCode::from_u16(s).ok())
				.map(HeaderOrPseudoValue::Status),
			HeaderOrPseudo::Method => ::http::Method::from_bytes(raw)
				.ok()
				.map(HeaderOrPseudoValue::Method),
			HeaderOrPseudo::Scheme => ::http::uri::Scheme::try_from(raw)
				.ok()
				.map(HeaderOrPseudoValue::Scheme),
			HeaderOrPseudo::Authority => ::http::uri::Authority::try_from(raw)
				.ok()
				.map(HeaderOrPseudoValue::Authority),
			HeaderOrPseudo::Path => ::http::uri::PathAndQuery::try_from(raw)
				.ok()
				.map(HeaderOrPseudoValue::Path),
		}
	}

	pub fn from_cel_result(k: &HeaderOrPseudo, res: Option<Value>) -> Option<HeaderOrPseudoValue> {
		match (res?.always_materialize_owned(), k) {
			(v, HeaderOrPseudo::Header(_)) => v
				.as_bytes_pre_materialized()
				.ok()
				.and_then(|b| HeaderValue::from_bytes(b).ok())
				.map(HeaderOrPseudoValue::Header),
			(v, HeaderOrPseudo::Status) => v
				.as_unsigned()
				.ok()
				.and_then(|v| u16::try_from(v).ok())
				.and_then(|v| StatusCode::from_u16(v).ok())
				.map(HeaderOrPseudoValue::Status),
			(v, HeaderOrPseudo::Method) => v
				.as_bytes_pre_materialized()
				.ok()
				.and_then(|b| ::http::Method::from_bytes(b).ok())
				.map(HeaderOrPseudoValue::Method),
			(v, HeaderOrPseudo::Scheme) => v
				.as_bytes_pre_materialized()
				.ok()
				.and_then(|b| ::http::uri::Scheme::try_from(b).ok())
				.map(HeaderOrPseudoValue::Scheme),
			(v, HeaderOrPseudo::Authority) => v
				.as_bytes_pre_materialized()
				.ok()
				.and_then(|b| ::http::uri::Authority::try_from(b).ok())
				.map(HeaderOrPseudoValue::Authority),
			(v, HeaderOrPseudo::Path) => v
				.as_bytes_pre_materialized()
				.ok()
				.and_then(|b| ::http::uri::PathAndQuery::try_from(b).ok())
				.map(HeaderOrPseudoValue::Path),
		}
	}
}

impl TryFrom<&str> for HeaderOrPseudo {
	type Error = ::http::header::InvalidHeaderName;

	fn try_from(value: &str) -> Result<Self, Self::Error> {
		match value {
			":method" => Ok(HeaderOrPseudo::Method),
			":scheme" => Ok(HeaderOrPseudo::Scheme),
			":authority" => Ok(HeaderOrPseudo::Authority),
			":path" => Ok(HeaderOrPseudo::Path),
			":status" => Ok(HeaderOrPseudo::Status),
			_ => HeaderName::try_from(value).map(HeaderOrPseudo::Header),
		}
	}
}

impl Serialize for HeaderOrPseudo {
	fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
	where
		S: Serializer,
	{
		match self {
			HeaderOrPseudo::Header(h) => h.as_str().serialize(serializer),
			HeaderOrPseudo::Method => ":method".serialize(serializer),
			HeaderOrPseudo::Scheme => ":scheme".serialize(serializer),
			HeaderOrPseudo::Authority => ":authority".serialize(serializer),
			HeaderOrPseudo::Path => ":path".serialize(serializer),
			HeaderOrPseudo::Status => ":status".serialize(serializer),
		}
	}
}

impl<'de> Deserialize<'de> for HeaderOrPseudo {
	fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
	where
		D: Deserializer<'de>,
	{
		let s = String::deserialize(deserializer)?;

		match s.as_str() {
			":method" => Ok(HeaderOrPseudo::Method),
			":scheme" => Ok(HeaderOrPseudo::Scheme),
			":authority" => Ok(HeaderOrPseudo::Authority),
			":path" => Ok(HeaderOrPseudo::Path),
			":status" => Ok(HeaderOrPseudo::Status),
			_ => Ok(HeaderOrPseudo::Header(
				HeaderName::from_str(&s).map_err(serde::de::Error::custom)?,
			)),
		}
	}
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for HeaderOrPseudo {
	fn schema_name() -> std::borrow::Cow<'static, str> {
		"HeaderOrPseudo".into()
	}

	fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
		schemars::json_schema!({ "type": "string" })
	}
}

impl std::fmt::Display for HeaderOrPseudo {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			HeaderOrPseudo::Header(h) => write!(f, "{}", h.as_str()),
			HeaderOrPseudo::Method => write!(f, ":method"),
			HeaderOrPseudo::Scheme => write!(f, ":scheme"),
			HeaderOrPseudo::Authority => write!(f, ":authority"),
			HeaderOrPseudo::Path => write!(f, ":path"),
			HeaderOrPseudo::Status => write!(f, ":status"),
		}
	}
}

/// Extract the value for a pseudo header or header from the request.
/// Repeated header fields are combined into one value, separated by ", " ("; " for cookie).
pub fn get_pseudo_or_header_value<'a>(
	pseudo: &HeaderOrPseudo,
	req: &'a Request,
) -> Option<Cow<'a, HeaderValue>> {
	match pseudo {
		HeaderOrPseudo::Header(name) => {
			let mut values = req.headers().get_all(name).iter().peekable();
			let first = values.next()?;
			if values.peek().is_none() {
				return Some(Cow::Borrowed(first));
			}
			let separator: &[u8] = if name == header::COOKIE { b"; " } else { b", " };
			let mut joined = first.as_bytes().to_vec();
			for v in values {
				joined.extend_from_slice(separator);
				joined.extend_from_slice(v.as_bytes());
			}
			HeaderValue::from_bytes(&joined).ok().map(Cow::Owned)
		},
		_ => get_pseudo_header_value(pseudo, req)
			.and_then(|v| HeaderValue::try_from(&v).ok().map(Cow::Owned)),
	}
}

/// Extract the value for a pseudo header from the request
pub fn get_pseudo_header_value<B>(
	pseudo: &HeaderOrPseudo,
	req: &::http::Request<B>,
) -> Option<String> {
	match pseudo {
		HeaderOrPseudo::Method => Some(req.method().to_string()),
		HeaderOrPseudo::Scheme => req.uri().scheme().map(|s| s.to_string()),
		HeaderOrPseudo::Authority => req.uri().authority().map(|a| a.to_string()).or_else(|| {
			req
				.headers()
				.get("host")
				.and_then(|h| h.to_str().ok().map(|s| s.to_string()))
		}),
		HeaderOrPseudo::Path => req
			.uri()
			.path_and_query()
			.map(|pq| pq.to_string())
			.or_else(|| Some(req.uri().path().to_string())),
		HeaderOrPseudo::Status => None,    // no status for requests
		HeaderOrPseudo::Header(_) => None, // skip regular headers
	}
}

/// Return all present request pseudo headers without introducing defaults
pub fn get_request_pseudo_headers<B>(req: &::http::Request<B>) -> Vec<(HeaderOrPseudo, String)> {
	let mut out = Vec::with_capacity(4);
	if let Some(v) = get_pseudo_header_value(&HeaderOrPseudo::Method, req) {
		out.push((HeaderOrPseudo::Method, v));
	}
	if let Some(v) = get_pseudo_header_value(&HeaderOrPseudo::Scheme, req) {
		out.push((HeaderOrPseudo::Scheme, v));
	}
	if let Some(v) = get_pseudo_header_value(&HeaderOrPseudo::Authority, req) {
		out.push((HeaderOrPseudo::Authority, v));
	}
	if let Some(v) = get_pseudo_header_value(&HeaderOrPseudo::Path, req) {
		out.push((HeaderOrPseudo::Path, v));
	}
	out
}
