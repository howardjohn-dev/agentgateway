use std::sync::Arc;

use agent_core::prelude::*;
use agent_core::serdes::*;
use agent_http::{
	HeaderMap, HeaderName, HeaderValue, PolicyResponse, Request, Response, StatusCode, SyncResponse,
	Uri,
};
use agent_policy::headers::{
	HeaderMutationAction, HeaderOrPseudo, HeaderOrPseudoValue, RequestOrResponse,
};
use agent_policy::{Expression, PolicyCel, RequestAction, TraceSeverity as Severity, pol_result};
use http::response;
use http::uri::Scheme;

define_schema_aliases!();

mod path;
pub use path::*;

#[cfg(test)]
mod tests;

#[apply(schema!)]
#[derive(Default)]
pub struct HeaderModifier {
	/// Headers to append without replacing existing values.
	#[serde(default, skip_serializing_if = "is_default")]
	#[serde_as(as = "serde_with::Map<SerAsStr, SerAsHeaderValue>")]
	#[cfg_attr(
		feature = "schema",
		schemars(with = "std::collections::BTreeMap<String, String>")
	)]
	pub add: Vec<(HeaderName, HeaderValue)>,
	/// Headers to set, replacing any existing values.
	#[serde(default, skip_serializing_if = "is_default")]
	#[serde_as(as = "serde_with::Map<SerAsStr, SerAsHeaderValue>")]
	#[cfg_attr(
		feature = "schema",
		schemars(with = "std::collections::BTreeMap<String, String>")
	)]
	pub set: Vec<(HeaderName, HeaderValue)>,
	/// Header names to remove.
	#[serde(default, skip_serializing_if = "is_default")]
	#[serde_as(as = "Vec<SerAsStr>")]
	#[cfg_attr(feature = "schema", schemars(with = "Vec<String>"))]
	pub remove: Vec<HeaderName>,
	/// Set when an xDS header failed to parse. The entries before it are kept, and applying the
	/// modifier fails after them.
	#[serde(skip)]
	pub invalid: Option<Strng>,
}

impl HeaderModifier {
	fn check_invalid(&self) -> Result<(), Error> {
		match &self.invalid {
			Some(e) => Err(Error::InvalidFilterConfiguration(e.to_string())),
			None => Ok(()),
		}
	}

	pub fn apply(&self, headers: &mut HeaderMap<HeaderValue>) -> Result<(), Error> {
		for (k, v) in &self.add {
			headers.append(k, v.clone());
		}
		for (k, v) in &self.set {
			headers.insert(k, v.clone());
		}
		for k in &self.remove {
			headers.remove(k);
		}
		self.check_invalid()
	}

	pub fn apply_request(&self, req: &mut Request) -> Result<(), Error> {
		for (k, v) in &self.add {
			let mut rr = RequestOrResponse::Request(req);
			rr.apply_header(
				&HeaderOrPseudo::Header(k.clone()),
				Some(HeaderOrPseudoValue::Header(v.clone())),
				HeaderMutationAction::AppendIfExistsOrAdd,
			);
		}
		for (k, v) in &self.set {
			let mut rr = RequestOrResponse::Request(req);
			rr.apply_header(
				&HeaderOrPseudo::Header(k.clone()),
				Some(HeaderOrPseudoValue::Header(v.clone())),
				HeaderMutationAction::OverwriteIfExistsOrAdd,
			);
		}
		for k in &self.remove {
			req.headers_mut().remove(k);
		}
		self.check_invalid()
	}
}

impl agent_policy::BackendPolicy for HeaderModifier {
	type Error = Error;
	async fn apply_backend(
		&self,
		_ctx: agent_policy::PolicyContext<'_>,
		req: &mut Request,
	) -> Result<PolicyResponse, Self::Error> {
		self.apply_request(req)?;
		Ok(PolicyResponse::default())
	}
}
impl agent_policy::RequestPolicy for HeaderModifier {
	type ResponseState = std::convert::Infallible;
	type Error = Error;

	async fn apply(
		&self,
		_ctx: agent_policy::PolicyContext<'_>,
		req: &mut agent_http::Request,
	) -> Result<agent_policy::RequestAction<Self::ResponseState>, Self::Error> {
		self.apply_request(req)?;
		Ok(RequestAction::default())
	}
}

#[apply(schema!)]
pub struct RequestRedirect {
	/// Scheme to use in the redirect URL, such as `http` or `https`.
	#[serde(
		default,
		skip_serializing_if = "is_default",
		serialize_with = "ser_display_option",
		deserialize_with = "de_parse_option"
	)]
	#[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
	pub scheme: Option<http::uri::Scheme>,
	/// Host or port rewrite to apply to the redirect URL.
	#[serde(skip_serializing_if = "is_default")]
	pub authority: Option<HostRedirect>,
	/// Path rewrite to apply to the redirect URL.
	#[serde(skip_serializing_if = "is_default")]
	pub path: Option<PathRedirect>,
	/// HTTP status code to return for the redirect.
	#[serde(
		default,
		skip_serializing_if = "is_default",
		with = "http_serde::option::status_code"
	)]
	#[cfg_attr(feature = "schema", schemars(with = "Option<std::num::NonZeroU16>"))]
	pub status: Option<http::StatusCode>,
}

impl RequestRedirect {
	pub fn apply(&self, req: &mut Request) -> Result<Response, Error> {
		const DEFAULT_PATH: &PathMatch = &PathMatch::PathPrefix(strng::literal!("/"));
		let path_match = req.extensions().get::<PathMatch>().unwrap_or(DEFAULT_PATH);
		// The path and authority follow the routed request, but the query is the client's own so values
		// injected for the upstream are not reflected.
		let mut parts = req.uri().clone().into_parts();
		if let Some(OriginalUrl(original)) = req.extensions().get::<OriginalUrl>() {
			parts.path_and_query = original.path_and_query().cloned();
			agent_http::set_path_keep_query(&mut parts, req.uri().path().to_string())
				.map_err(|_| Error::InvalidURI)?;
		}
		let uri = &Uri::from_parts(parts).map_err(|_| Error::InvalidURI)?;
		let RequestRedirect {
			scheme,
			authority,
			path,
			status,
		} = self;
		let new_scheme = scheme
			.as_ref()
			.or_else(|| uri.scheme())
			.cloned()
			.unwrap_or(Scheme::HTTP);
		let authority = match authority {
			// An explicit scheme without a port uses the scheme's well-known port.
			None | Some(HostRedirect::None)
				if scheme == &Some(Scheme::HTTP) || scheme == &Some(Scheme::HTTPS) =>
			{
				uri.host().ok_or(Error::InvalidURI)?.parse()?
			},
			_ => rewrite_host(authority, uri, scheme.as_ref(), &new_scheme)?,
		};
		let path_and_query = rewrite_path(path, path_match, uri)?;
		let new = Uri::builder()
			.scheme(new_scheme)
			.authority(authority)
			.path_and_query(path_and_query)
			.build()?;
		const TRACE_POLICY_KIND: &str = "request_redirect";
		pol_result!(Severity::Info, Apply, "applied request redirect to {new}",);
		let dr = ::http::Response::builder()
			.status(status.unwrap_or(StatusCode::FOUND))
			.header(http::header::LOCATION, new.to_string())
			.body(agent_http::Body::empty())?;

		Ok(dr)
	}
}

impl agent_policy::RequestPolicy for RequestRedirect {
	type ResponseState = std::convert::Infallible;
	type Error = Error;

	async fn apply(
		&self,
		_ctx: agent_policy::PolicyContext<'_>,
		req: &mut agent_http::Request,
	) -> Result<agent_policy::RequestAction<Self::ResponseState>, Self::Error> {
		Err(Error::DirectResponse(Box::new(SyncResponse::new(
			self.apply(req)?,
		))))
	}
}

#[apply(schema!)]
pub struct UrlRewrite {
	/// Host or port rewrite to apply before forwarding the request.
	#[serde(skip_serializing_if = "is_default")]
	pub authority: Option<HostRedirect>,
	/// Path rewrite to apply before forwarding the request.
	#[serde(skip_serializing_if = "is_default")]
	pub path: Option<PathRedirect>,
}

/// OriginalUrl is an HTTP Extension holding the normalized URI as received from the client, before
/// any policy mutates it. Client-visible URLs are derived from it so that values injected for the
/// upstream (such as backend credentials) are never reflected to the client.
#[derive(Debug, Clone)]
pub struct OriginalUrl(pub Uri);

/// AppliedUrlRewrite records the path-rewrite configuration that produced the current URI.
#[derive(Debug, Clone)]
pub struct AppliedUrlRewrite {
	pub path: Option<PathRedirect>,
	pub path_match: PathMatch,
}

/// AutoHostname is an HTTP Extension that signals that auto-hostname rewrite should be used.
#[derive(Debug, Clone)]
pub struct AutoHostname {
	/// True when auto-hostname rewrite was explicitly configured, rather than only applied as the
	/// default.
	pub explicit: bool,
	/// Hostname to use when the network target is not itself hostname-based.
	pub target: Option<Strng>,
}

/// BackendRequestTimeout is an HTTP Extension that signals the backend request timeout to use for backend calls.
#[derive(Debug, Clone)]
pub struct BackendRequestTimeout(pub Duration);

pub use agent_http::RequestDeadline;

impl UrlRewrite {
	pub fn apply(&self, req: &mut Request) -> Result<(), Error> {
		const DEFAULT_PATH: &PathMatch = &PathMatch::PathPrefix(strng::literal!("/"));
		let path_match = req
			.extensions()
			.get::<PathMatch>()
			.unwrap_or(DEFAULT_PATH)
			.clone();
		let UrlRewrite { authority, path } = self;
		req.extensions_mut().insert(AppliedUrlRewrite {
			path: path.clone(),
			path_match: path_match.clone(),
		});
		let scheme = req.uri().scheme().cloned().unwrap_or(Scheme::HTTP);

		let new_authority = rewrite_host(authority, req.uri(), Some(&scheme), &scheme)?;
		// AutoHostname is the default, so if they explicitly set something (other than Auto), disable it.
		if !matches!(authority, Some(HostRedirect::Auto) | None) {
			req.extensions_mut().remove::<AutoHostname>();
		}
		let path_and_query = rewrite_path(path, &path_match, req.uri())?;
		let new = Uri::builder()
			.scheme(scheme)
			.authority(new_authority)
			.path_and_query(path_and_query)
			.build()
			.map_err(|e| Error::InvalidFilterConfiguration(e.to_string()))?;
		*req.uri_mut() = new;
		const TRACE_POLICY_KIND: &str = "url_rewrite";
		pol_result!(Severity::Info, Apply, "rewrote request URL");
		Ok(())
	}
}

impl agent_policy::RequestPolicy for UrlRewrite {
	type ResponseState = std::convert::Infallible;
	type Error = Error;

	async fn apply(
		&self,
		_ctx: agent_policy::PolicyContext<'_>,
		req: &mut agent_http::Request,
	) -> Result<agent_policy::RequestAction<Self::ResponseState>, Self::Error> {
		self.apply(req)?;
		Ok(RequestAction::default())
	}
}

#[apply(schema!)]
pub struct DirectResponse {
	/// Static response body, encoded as bytes.
	#[serde(default, skip_serializing_if = "is_default")]
	#[serde(serialize_with = "serde_base64::serialize")]
	pub body: Bytes,
	/// CEL expression that computes the response body.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub body_expression: Option<Arc<Expression>>,
	/// Response headers computed from CEL expressions.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	#[serde_as(as = "serde_with::Map<serde_with::DisplayFromStr, _>")]
	pub headers: Vec<(HeaderName, Arc<Expression>)>,
	/// HTTP status code to return.
	#[serde(with = "http_serde::status_code")]
	#[cfg_attr(feature = "schema", schemars(with = "std::num::NonZeroU16"))]
	pub status: StatusCode,
}

impl DirectResponse {
	pub fn validate(&self) -> anyhow::Result<()> {
		if self.body_expression.is_some() && !self.body.is_empty() {
			anyhow::bail!("directResponse body and bodyExpression may not both be set");
		}
		Ok(())
	}

	pub fn apply(&self, req: &Request, cel: &dyn PolicyCel) -> Result<Response, Error> {
		const TRACE_POLICY_KIND: &str = "direct_response";
		pol_result!(Severity::Info, Apply, "applied direct response");
		let body = if let Some(expr) = &self.body_expression {
			let value = cel
				.eval_request(expr, req)
				.map_err(|e| Error::InvalidFilterConfiguration(e.to_string()))?;
			agent_policy::value_as_byte_or_json(value)
				.map_err(|e| Error::InvalidFilterConfiguration(e.to_string()))?
		} else {
			self.body.clone()
		};
		let mut response = response::Builder::new()
			.status(self.status)
			.body(agent_http::Body::from(body))
			.map_err(Error::from)?;
		if !self.headers.is_empty() {
			for (name, expr) in &self.headers {
				let Some(value) = cel.eval_request(expr, req).ok().and_then(|value| {
					let value = value.always_materialize_owned();
					value
						.as_bytes_pre_materialized()
						.ok()
						.and_then(|bytes| HeaderValue::from_bytes(bytes).ok())
				}) else {
					continue;
				};
				response.headers_mut().insert(name, value);
			}
		}
		Ok(response)
	}
}

impl agent_policy::RequestPolicy for DirectResponse {
	type ResponseState = std::convert::Infallible;
	type Error = Error;

	async fn apply(
		&self,
		ctx: agent_policy::PolicyContext<'_>,
		req: &mut agent_http::Request,
	) -> Result<agent_policy::RequestAction<Self::ResponseState>, Self::Error> {
		Err(Error::DirectResponse(Box::new(SyncResponse::new(
			self.apply(req, ctx.cel)?,
		))))
	}

	fn expressions(&self) -> impl Iterator<Item = &Expression> {
		self
			.body_expression
			.as_ref()
			.map(|expr| expr.as_ref())
			.into_iter()
			.chain(self.headers.iter().map(|(_, expr)| expr.as_ref()))
	}
}

fn rewrite_host(
	rewrite: &Option<HostRedirect>,
	orig: &Uri,
	original_scheme: Option<&Scheme>,
	new_scheme: &Scheme,
) -> Result<http::uri::Authority, Error> {
	match &rewrite {
		// For Auto, we need to handle it later after we pick the backend!
		None | Some(HostRedirect::None) | Some(HostRedirect::Auto) => {
			orig.authority().cloned().ok_or(Error::InvalidURI)
		},
		Some(HostRedirect::Full(hp)) => Ok(hp.clone()),
		Some(HostRedirect::Host(h)) => {
			if original_scheme == Some(&Scheme::HTTP) || original_scheme == Some(&Scheme::HTTPS) {
				Ok(h.clone())
			} else {
				let new_port = orig
					.port_u16()
					.and_then(|p| port_respecting_default(new_scheme, p));
				match new_port {
					Some(p) => Ok(format!("{h}:{p}").try_into()?),
					None => Ok(h.clone()),
				}
			}
		},
		Some(HostRedirect::Port(p)) => {
			match port_respecting_default(new_scheme, p.get()) {
				// We need to set port here
				Some(p) if Some(p) != orig.port_u16() => {
					Ok(format!("{}:{}", orig.host().ok_or(Error::InvalidURI)?, p).try_into()?)
				},

				// Strip the port
				None if orig.port().is_some() => Ok(orig.host().ok_or(Error::InvalidURI)?.parse()?),

				// Keep it as-is
				_ => Ok(orig.authority().ok_or(Error::InvalidURI)?.clone()),
			}
		},
	}
}

fn port_respecting_default(scheme: &http::uri::Scheme, port: u16) -> Option<u16> {
	if *scheme == http::uri::Scheme::HTTP && port == 80 {
		return None;
	}
	if *scheme == http::uri::Scheme::HTTPS && port == 443 {
		return None;
	}
	Some(port)
}

fn rewrite_path(
	rewrite: &Option<PathRedirect>,
	path_match: &PathMatch,
	orig: &http::Uri,
) -> Result<http::uri::PathAndQuery, Error> {
	match rewrite {
		None => Ok(orig.path_and_query().ok_or(Error::InvalidURI).cloned()?),
		Some(PathRedirect::Full(r)) => {
			let mut new_path = r.to_string();
			if new_path.is_empty() {
				new_path.push('/');
			}
			// Preserve query parameters from the original URI
			if let Some(q) = orig.query() {
				new_path.push('?');
				new_path.push_str(q);
			}
			Ok(new_path.try_into()?)
		},
		Some(PathRedirect::Prefix(r)) => {
			let PathMatch::PathPrefix(match_pfx) = path_match else {
				return Err(Error::InvalidFilterConfiguration(
					"path prefix rewrite requires a PathPrefix route match".to_string(),
				));
			};
			let Some(rest) = strip_path_prefix(orig.path(), match_pfx.as_str()) else {
				return Err(Error::InvalidURI);
			};
			let mut new_path = r.to_string();
			if !new_path.ends_with('/') && !rest.is_empty() && !rest.starts_with('/') {
				new_path.push('/');
			}
			if new_path.ends_with('/') && rest.starts_with('/') {
				new_path.pop();
			}
			new_path.push_str(rest);
			if new_path.is_empty() {
				new_path.push('/');
			}
			if let Some(q) = orig.query() {
				new_path.push('?');
				new_path.push_str(q);
			}
			Ok(new_path.try_into()?)
		},
	}
}

pub use agent_policy::FilterError as Error;
