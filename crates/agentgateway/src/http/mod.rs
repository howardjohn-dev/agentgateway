pub mod filters;
pub use agent_policy_health as health;
pub use agent_policy_timeout as timeout;

pub use agent_http::bufferbody;
pub use agent_policy_api_key::budget;
pub use agent_policy_buffer as buffer;
pub use agent_policy_concurrency_limit as concurrencylimit;
#[cfg(test)]
mod concurrencylimit_tests;
pub use agent_policy_delay as delay;
pub use agent_policy_jwt as jwt;
#[cfg(test)]
mod jwt_tests;
pub use agent_policy_local_rate_limit as localratelimit;
#[cfg(test)]
mod localratelimit_tests;
pub mod retry;
pub mod route;

pub use agent_policy_api_key as apikey;
#[cfg(test)]
mod apikey_tests;
pub mod auth;
pub mod authorization;
pub use agent_backend_tls as backendtls;
pub use agent_policy_basic_auth as basicauth;
#[cfg(test)]
mod basicauth_tests;
pub use agent_policy_compression as compression;
pub use agent_policy_csrf as csrf;
pub mod envoy_proto_common;
pub use agent_cache as expiring_cache;
pub mod ext_authz;
pub mod ext_proc;
#[cfg(any(test, feature = "internal_benches"))]
#[path = "normalize_tests.rs"]
mod normalize_tests;
pub(crate) mod oauth;
pub mod oidc;
pub use agent_policy_health::outlierdetection;
pub mod remoteratelimit;
pub use agent_policy_session as session;
pub use agent_policy_session::affinity as sessionaffinity;
pub use agent_session as sessionpersistence;
pub mod substrate;
pub mod tests_common;
pub use agent_policy_transformation as transformation_cel;

pub use agent_http::{
	Body, BodyContent, BodyInspection, BufferLimit, Error, PolicyResponse, RawBody, RecordedBody,
	RecordedBodyHandle, Request, RequestBodyExt, Response, ResponseBodyExt, SyncResponse,
	buffer_limit, iter_request_cookies, merge_in_headers, modify_query_parameters, query_parameter,
	read_body_with_limit, read_request_cookie, response_buffer_limit,
	strip_request_cookies_by_prefix, x_headers,
};
pub use agent_policy_cors as cors;

pub(crate) fn mark_sensitive_headers(req: &mut Request, configured: &[HeaderName]) {
	for (name, value) in req.headers_mut() {
		if name == header::AUTHORIZATION
			|| name == header::PROXY_AUTHORIZATION
			|| configured.contains(name)
		{
			value.set_sensitive(true)
		}
	}
}

pub use agent_http::version_str;

use std::borrow::Cow;
use std::fmt::{Debug, Formatter};

pub use ::http::uri::{Authority, Scheme};
pub use ::http::{
	HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header, status, uri,
};
pub use agent_http::{modify_req, modify_req_uri};
pub use agent_policy::headers::{
	HeaderMutationAction, HeaderOrPseudo, HeaderOrPseudoValue, RequestOrResponse,
	get_pseudo_header_value, get_pseudo_or_header_value, get_request_pseudo_headers,
};
#[cfg(test)]
use bytes::Bytes;
use tower_serve_static::private::mime;
use url::Url;

use crate::cel::{BackendContext, DestinationContext, LLMContext, RequestTime, SourceContext};
use crate::client::PoolKey;
use crate::proxy::ProxyError;
use crate::transport::stream::TCPConnectionInfo;
use crate::types::agent::{HeaderValueMatch, PathMatch};
use crate::types::frontend::PathNormalization;

/// Match repeated header fields independently without splitting commas within a field value.
pub(crate) fn request_header_matches(
	name: &HeaderOrPseudo,
	value: &HeaderValueMatch,
	req: &Request,
) -> bool {
	match name {
		HeaderOrPseudo::Header(name) => req
			.headers()
			.get_all(name)
			.iter()
			.any(|have| value.matches(have)),
		_ => get_pseudo_or_header_value(name, req).is_some_and(|have| value.matches(have.as_ref())),
	}
}

pub fn normalize_path_for_proxy(
	req: &mut Request,
	normalize: &[PathNormalization],
) -> Result<(), ProxyError> {
	if normalize.is_empty() {
		return Ok(());
	}

	let Some(orig) = req.uri().path_and_query() else {
		return Ok(());
	};

	let path = normalize_path(orig.path(), normalize).map_err(|e| {
		tracing::debug!(path = orig.path(), "rejecting request path: {e}");
		ProxyError::InvalidRequest
	})?;
	let Some(path) = path else {
		return Ok(());
	};

	modify_req_uri(req, |uri| set_path_keep_query(uri, path)).map_err(ProxyError::Processing)
}

pub use agent_http::set_path_keep_query;

/// Applies the configured rules in a fixed order, see [`PathNormalization`]
fn normalize_path(path: &str, normalize: &[PathNormalization]) -> anyhow::Result<Option<String>> {
	let decode_unreserved = normalize.contains(&PathNormalization::DecodeUnreserved);
	let reject_escaped_slash = normalize.contains(&PathNormalization::RejectEscapedSlash);
	let unescape_slash = normalize.contains(&PathNormalization::UnescapeSlash);
	let apply_merge_slash = normalize.contains(&PathNormalization::MergeSlash);
	let apply_dot_segment = normalize.contains(&PathNormalization::DotSegment);

	let mut path = Cow::Borrowed(path);
	if (decode_unreserved || apply_dot_segment || reject_escaped_slash || unescape_slash)
		&& let Some(normalized) = decode_percent(
			path.as_ref(),
			decode_unreserved,
			apply_dot_segment,
			reject_escaped_slash,
			unescape_slash,
		)? {
		path = Cow::Owned(normalized);
	}
	// Many backends (IIS, Windows, some Java and Node servers) treat `\` as a separator.
	if (apply_merge_slash || apply_dot_segment) && path.contains('\\') {
		path = Cow::Owned(path.replace('\\', "/"));
	}
	if apply_merge_slash && let Some(normalized) = merge_adjacent_slashes(path.as_ref()) {
		path = Cow::Owned(normalized);
	}
	if apply_dot_segment {
		if let Some(normalized) = strip_dot_segment_params(path.as_ref()) {
			path = Cow::Owned(normalized);
		}
		if let Some(normalized) = remove_dot_segments(path.as_ref()) {
			path = Cow::Owned(normalized);
		}
	}
	Ok(match path {
		Cow::Borrowed(_) => None,
		Cow::Owned(path) => Some(path),
	})
}

/// Rewrites percent-encoded octets in `path`.
///
/// With `decode_unreserved`, unreserved characters (RFC 3986 section 2.3) are decoded. With
/// `decode_dot`, only `%2E` is decoded, so dot segments cannot hide behind encoding.
///
/// Escaped slashes (`%2F`, `%5C`) are rejected with `reject_escaped_slash`, or decoded to `/` with
/// `unescape_slash`.
///
/// Every other octet is kept encoded with uppercase hex digits. Malformed escapes and `%00` are
/// rejected, as backends disagree on how to interpret them.
fn decode_percent(
	path: &str,
	decode_unreserved: bool,
	decode_dot: bool,
	reject_escaped_slash: bool,
	unescape_slash: bool,
) -> anyhow::Result<Option<String>> {
	const HEX: &[u8; 16] = b"0123456789ABCDEF";

	let Some(first) = path.find('%') else {
		return Ok(None);
	};
	let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
	let bytes = path.as_bytes();
	let mut out = String::with_capacity(path.len());
	out.push_str(&path[..first]);
	let mut i = first;
	while i < bytes.len() {
		if bytes[i] != b'%' {
			let next = path[i..].find('%').map_or(bytes.len(), |n| i + n);
			out.push_str(&path[i..next]);
			i = next;
			continue;
		}
		let (Some(hi), Some(lo)) = (hex(bytes.get(i + 1)), hex(bytes.get(i + 2))) else {
			anyhow::bail!("invalid percent-encoding in path");
		};
		let b = (hi << 4 | lo) as u8;
		match b {
			0 => anyhow::bail!("escaped NUL in path"),
			b'.' if decode_dot => out.push('.'),
			b'/' | b'\\' if reject_escaped_slash => {
				anyhow::bail!("escaped slash in path")
			},
			b'/' | b'\\' if unescape_slash => out.push('/'),
			b if decode_unreserved
				&& (b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')) =>
			{
				out.push(b as char)
			},
			b => {
				out.push('%');
				out.push(HEX[usize::from(b >> 4)] as char);
				out.push(HEX[usize::from(b & 0xF)] as char);
			},
		}
		i += 3;
	}
	Ok((out != path).then_some(out))
}

fn merge_adjacent_slashes(path: &str) -> Option<String> {
	let first_double_slash = path.as_bytes().windows(2).position(|w| w == b"//")?;
	let mut out = String::with_capacity(path.len());
	out.push_str(&path[..first_double_slash + 1]);
	let mut prev_was_slash = true;

	for ch in path[first_double_slash + 1..].chars() {
		if ch == '/' {
			if !prev_was_slash {
				out.push(ch);
			}
			prev_was_slash = true;
		} else {
			out.push(ch);
			prev_was_slash = false;
		}
	}

	Some(out)
}

/// Drops parameters from `.` and `..` segments, as servlet containers do: `/a/..;x/b` is `/a/../b`.
fn strip_dot_segment_params(path: &str) -> Option<String> {
	if !path.contains(".;") {
		return None;
	}
	let stripped = path
		.split('/')
		.map(|segment| match segment.split_once(';') {
			Some((dots @ ("." | ".."), _)) => dots,
			_ => segment,
		})
		.collect::<Vec<_>>()
		.join("/");
	(stripped != path).then_some(stripped)
}

fn remove_dot_segments(path: &str) -> Option<String> {
	if !needs_dot_segment_normalization(path) {
		return None;
	}

	let mut input = path;
	let mut output = String::with_capacity(path.len());

	while !input.is_empty() {
		if let Some(rest) = input.strip_prefix("../") {
			input = rest;
		} else if let Some(rest) = input.strip_prefix("./") {
			input = rest;
		} else if input.starts_with("/./") {
			input = &input[2..];
		} else if input == "/." {
			input = "/";
		} else if input.starts_with("/../") {
			input = &input[3..];
			pop_last_segment(&mut output);
		} else if input == "/.." {
			input = "/";
			pop_last_segment(&mut output);
		} else if input == "." || input == ".." {
			input = "";
		} else {
			let segment_end = if let Some(rest) = input.strip_prefix('/') {
				rest.find('/').map(|idx| idx + 1).unwrap_or(input.len())
			} else {
				input.find('/').unwrap_or(input.len())
			};
			output.push_str(&input[..segment_end]);
			input = &input[segment_end..];
		}
	}

	Some(output)
}

fn pop_last_segment(output: &mut String) {
	if let Some(last_slash) = output.rfind('/') {
		output.truncate(last_slash);
	} else {
		output.clear();
	}
}

fn needs_dot_segment_normalization(path: &str) -> bool {
	path == "."
		|| path == ".."
		|| path == "/."
		|| path == "/.."
		|| path.starts_with("./")
		|| path.starts_with("../")
		|| path.contains("/./")
		|| path.contains("/../")
		|| path.ends_with("/.")
		|| path.ends_with("/..")
}

pub fn modify_uri(
	head: &mut http::request::Parts,
	f: impl FnOnce(&mut uri::Parts) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
	let nreq = std::mem::take(&mut head.uri);

	let mut parts = nreq.into_parts();
	f(&mut parts)?;
	head.uri = Uri::from_parts(parts)?;
	Ok(())
}

pub fn as_url(uri: &Uri) -> anyhow::Result<Url> {
	Ok(Url::parse(&uri.to_string())?)
}

pub fn modify_url(
	uri: &mut Uri,
	f: impl FnOnce(&mut Url) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
	fn url_to_uri(url: &Url) -> anyhow::Result<Uri> {
		if !url.has_authority() {
			anyhow::bail!("no authority");
		}
		if !url.has_host() {
			anyhow::bail!("no host");
		}

		let scheme = url.scheme();
		let authority = url.authority();

		let authority_end = scheme.len() + "://".len() + authority.len();
		let path_and_query = &url.as_str()[authority_end..];

		Ok(
			Uri::builder()
				.scheme(scheme)
				.authority(authority)
				.path_and_query(path_and_query)
				.build()?,
		)
	}
	fn uri_to_url(uri: &Uri) -> anyhow::Result<Url> {
		Ok(Url::parse(&uri.to_string())?)
	}
	let mut url = uri_to_url(uri)?;
	f(&mut url)?;
	*uri = url_to_uri(&url)?;
	Ok(())
}

#[derive(Debug)]
pub enum WellKnownContentTypes {
	Json,
	Sse,
	Unknown,
}

pub fn classify_content_type(h: &HeaderMap) -> WellKnownContentTypes {
	if let Some(content_type) = h.get(header::CONTENT_TYPE)
		&& let Ok(content_type_str) = content_type.to_str()
		&& let Ok(mime) = content_type_str.parse::<mime::Mime>()
	{
		match (mime.type_(), mime.subtype()) {
			(mime::APPLICATION, mime::JSON) => return WellKnownContentTypes::Json,
			(mime::TEXT, mime::EVENT_STREAM) => {
				return WellKnownContentTypes::Sse;
			},
			_ => {},
		}
	}
	WellKnownContentTypes::Unknown
}

pub fn is_grpc_request<B>(req: &::http::Request<B>) -> bool {
	!req.uri().path().is_empty() && is_grpc_content_type(req.headers())
}

pub fn is_grpc_content_type(headers: &HeaderMap) -> bool {
	let Some(content_type) = headers.get(header::CONTENT_TYPE) else {
		return false;
	};
	let Ok(content_type) = content_type.to_str() else {
		return false;
	};
	let content_type = content_type.split(';').next().unwrap_or_default().trim();
	content_type.eq_ignore_ascii_case("application/grpc")
		|| content_type
			.get(..17)
			.is_some_and(|prefix| prefix.eq_ignore_ascii_case("application/grpc+"))
}

pub fn get_path_and_query(req: &Uri) -> &str {
	req
		.path_and_query()
		.map(|pq| pq.as_str())
		.unwrap_or_else(|| req.path())
}

pub fn get_host(req: &Request) -> Result<&str, ProxyError> {
	// We expect a normalized request, so this will always be in the URI
	// TODO: handle absolute HTTP/1.1 form
	let host = req.uri().host().ok_or(ProxyError::InvalidRequest)?;
	Ok(host)
}

pub use agent_http::{
	inspect_body, inspect_response_body, read_req_body, read_resp_body, read_response_body,
};

// DebugExtensions is a wrapper that logs a requests known-extensions in the Debug implementation.
// Note: there is no compile time guarantees we did not miss a given extension.
pub struct DebugExtensions<'a>(pub &'a Request);

impl Debug for DebugExtensions<'_> {
	fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
		let mut d = f.debug_struct("Extensions");
		let ext = self.0.extensions();
		if let Some(e) = ext.get::<jwt::Claims>() {
			d.field("jwt::Claims", e);
		}
		if let Some(e) = ext.get::<apikey::Claims>() {
			d.field("apikey::Claims", e);
		}
		if let Some(e) = ext.get::<basicauth::Claims>() {
			d.field("basicauth::Claims", e);
		}
		if let Some(e) = ext.get::<crate::http::filters::BackendRequestTimeout>() {
			d.field("BackendRequestTimeout", e);
		}
		if let Some(e) = ext.get::<crate::http::filters::OriginalUrl>() {
			d.field("OriginalUrl", e);
		}
		if let Some(e) = ext.get::<crate::http::filters::AutoHostname>() {
			d.field("AutoHostname", e);
		}
		if let Some(e) = ext.get::<crate::llm::bedrock::AwsRegion>() {
			d.field("AwsRegion", e);
		}
		if let Some(e) = ext.get::<crate::client::ResolvedDestination>() {
			d.field("ResolvedDestination", e);
		}
		if let Some(e) = ext.get::<crate::http::ext_authz::ExtAuthzDynamicMetadata>() {
			d.field("ExtAuthzDynamicMetadata", e);
		}
		if let Some(e) = ext.get::<PathMatch>() {
			d.field("PathMatch", e);
		}
		if let Some(e) = ext.get::<crate::telemetry::trc::TraceParent>() {
			d.field("TraceParent", e);
		}
		if let Some(e) = ext.get::<crate::transport::stream::TLSConnectionInfo>() {
			d.field("TLSConnectionInfo", e);
		}
		if let Some(e) = ext.get::<TCPConnectionInfo>() {
			d.field("TCPConnectionInfo", e);
		}
		if let Some(e) = ext.get::<crate::transport::stream::HBONEConnectionInfo>() {
			d.field("HBONEConnectionInfo", e);
		}
		if let Some(e) = ext.get::<BufferLimit>() {
			d.field("BufferLimit", e);
		}
		if let Some(e) = ext.get::<PoolKey>() {
			d.field("PoolKey", e);
		}
		if let Some(e) = ext.get::<LLMContext>() {
			d.field("LLMContext", e);
		}
		if let Some(e) = ext.get::<BackendContext>() {
			d.field("BackendContext", e);
		}
		if let Some(e) = ext.get::<SourceContext>() {
			d.field("SourceContext", e);
		}
		if let Some(e) = ext.get::<DestinationContext>() {
			d.field("DestinationContext", e);
		}
		if let Some(e) = ext.get::<RequestTime>() {
			d.field("RequestTime", e);
		}
		if let Some(e) = ext.get::<transformation_cel::TransformationMetadata>() {
			d.field("TransformationMetadata", e);
		}
		d.finish()
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn merge_headers_preserves_set_cookies() {
		let mut dest = HeaderMap::new();
		dest.append(header::SET_COOKIE, "upstream=1".parse().unwrap());
		let mut additional = HeaderMap::new();
		additional.append(header::SET_COOKIE, "oidc=1".parse().unwrap());
		additional.append(header::SET_COOKIE, "transaction=1".parse().unwrap());
		additional.insert(header::LOCATION, "/after-login".parse().unwrap());

		merge_in_headers(Some(additional), &mut dest);

		let cookies: Vec<_> = dest
			.get_all(header::SET_COOKIE)
			.iter()
			.map(|value| value.to_str().unwrap())
			.collect();
		assert_eq!(cookies, ["upstream=1", "oidc=1", "transaction=1"]);
		assert_eq!(dest.get(header::LOCATION).unwrap(), "/after-login");
	}

	#[test]
	fn test_modify_query_parameters_for_relative_uri() {
		let mut uri = "/resource?keep=1&set=old&set=older&remove=gone"
			.parse()
			.unwrap();

		modify_query_parameters(
			&mut uri,
			[("set", "updated"), ("new", "added value")],
			["remove"],
		)
		.unwrap();

		assert_eq!(
			uri.to_string(),
			"/resource?keep=1&set=updated&new=added+value"
		);
	}

	#[test]
	fn test_modify_query_parameters_for_absolute_uri() {
		let mut uri = "https://example.com/resource?remove=1".parse().unwrap();

		modify_query_parameters(&mut uri, std::iter::empty::<(&str, &str)>(), ["remove"]).unwrap();

		assert_eq!(uri.to_string(), "https://example.com/resource");
	}

	#[tokio::test]
	async fn modify_req_uri_preserves_request_on_invalid_uri() {
		let mut req = ::http::Request::builder()
			.method(::http::Method::POST)
			.uri("/request")
			.header("x-test", "value")
			.body(Body::from("body"))
			.unwrap();

		let result = modify_req_uri(&mut req, |parts| {
			parts.scheme = Some(Scheme::HTTPS);
			Ok(())
		});

		assert!(result.is_err());
		assert_eq!(req.method(), ::http::Method::POST);
		assert_eq!(req.uri(), "/request");
		assert_eq!(req.headers().get("x-test").unwrap(), "value");
		let body = read_body_with_limit(req.into_body(), 100).await.unwrap();
		assert_eq!(body, "body");
	}

	#[tokio::test]
	async fn replace_body_bytes_preserves_buffer_limit() {
		let mut req = ::http::Request::new(Body::empty());
		req.extensions_mut().insert(BufferLimit::new(4));
		req
			.body_mut()
			.replace_bytes(Bytes::from_static(b"too large"));
		assert!(matches!(
			inspect_body(&mut req).await.unwrap(),
			BodyInspection::Partial(_)
		));
	}

	#[test]
	fn detects_grpc_request_content_types() {
		for content_type in [
			"application/grpc",
			"application/grpc+proto",
			"application/grpc; charset=utf-8",
		] {
			let req = ::http::Request::builder()
				.uri("/svc.Method/Call")
				.header(header::CONTENT_TYPE, content_type)
				.body(Body::empty())
				.unwrap();

			assert!(is_grpc_request(&req), "{content_type}");
		}
	}

	#[test]
	fn rejects_non_grpc_request_content_types() {
		for content_type in ["application/json", "application/grpc-web"] {
			let req = ::http::Request::builder()
				.uri("/svc.Method/Call")
				.header(header::CONTENT_TYPE, content_type)
				.body(Body::empty())
				.unwrap();

			assert!(!is_grpc_request(&req), "{content_type}");
		}
	}
}
