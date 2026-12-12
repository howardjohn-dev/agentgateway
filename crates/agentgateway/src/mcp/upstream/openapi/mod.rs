use std::borrow::Cow;
use std::net::SocketAddr;

use ::http::header::{HeaderName, HeaderValue};
use agent_core::version::BuildInfo;
use agent_mcp_openapi::OpenAPITools;
use base64::Engine;
use headers::HeaderMapExt;
use http::Method;
use http::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING};
use once_cell::sync::Lazy;
use percent_encoding::{AsciiSet, utf8_percent_encode};
use regex::Regex;
use rmcp::model::{
	CallToolResult, ClientRequest, ContentBlock, JsonObject, JsonRpcRequest, ResourceContents, Tool,
};
use serde_json::{Value, json};
use tracing::{debug, warn};

use crate::client::ResolvedDestination;
use crate::http::sessionpersistence;
use crate::mcp::mergestream;
use crate::mcp::mergestream::Messages;
use crate::mcp::upstream::{IncomingRequestContext, UpstreamError};

#[derive(Debug, thiserror::Error)]
enum PathParamError {
	#[error("path parameter '{0}' is missing")]
	Missing(String),
	#[error("path parameter '{0}' must be a string or number")]
	UnsupportedType(String),
	#[error("path parameter '{0}' must not be empty or contain a dot segment")]
	UnsafeSegment(String),
}

/// Regex to match path template parameters like `{param_name}`.
static PATH_PARAM_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\{[^}]+\}").unwrap());

/// Characters that are safe in path segments (RFC 3986 unreserved characters).
/// All other characters will be percent-encoded to prevent path traversal/injection.
const PATH_SEGMENT_SAFE: &AsciiSet = &percent_encoding::NON_ALPHANUMERIC
	.remove(b'-')
	.remove(b'.')
	.remove(b'_')
	.remove(b'~');

fn substitute_path_params(
	template: &str,
	params: &serde_json::Map<String, Value>,
) -> Result<String, PathParamError> {
	let mut path = String::with_capacity(template.len());
	let mut last_end = 0;
	for placeholder in PATH_PARAM_RE.find_iter(template) {
		path.push_str(&template[last_end..placeholder.start()]);
		let matched = placeholder.as_str();
		// The regex guarantees ASCII braces at both ends
		let param = &matched[1..matched.len() - 1];
		match params.get(param) {
			Some(Value::Number(value)) => path.push_str(&value.to_string()),
			// `.` is unreserved so percent-encoding leaves dot segments intact; reject them per
			// decoded segment so upstreams that resolve `%2F` before the path still cannot traverse
			Some(Value::String(value))
				if value
					.split(['/', '\\'])
					.any(|segment| matches!(segment, "" | "." | "..")) =>
			{
				return Err(PathParamError::UnsafeSegment(param.to_string()));
			},
			Some(Value::String(value)) => path.extend(utf8_percent_encode(value, PATH_SEGMENT_SAFE)),
			Some(_) => return Err(PathParamError::UnsupportedType(param.to_string())),
			None => return Err(PathParamError::Missing(param.to_string())),
		}
		last_end = placeholder.end();
	}
	path.push_str(&template[last_end..]);

	Ok(path)
}

/// Normalizes URL path construction to avoid double slashes
/// Ensures exactly one slash between prefix and path components
fn normalize_url_path(prefix: &str, path: &str) -> String {
	let prefix = prefix.trim_end_matches('/');
	let path = if path.starts_with('/') {
		path
	} else {
		// If path doesn't start with '/', add one
		&format!("/{path}")
	};

	if prefix.is_empty() {
		path.to_string()
	} else {
		format!("{prefix}{path}")
	}
}

fn encode_query_value(value: &str) -> Cow<'_, str> {
	Cow::from(utf8_percent_encode(
		value,
		percent_encoding::NON_ALPHANUMERIC,
	))
}

#[derive(Debug)]
pub struct Handler {
	pub prefix: String,
	pub http_client: super::McpHttpClient,
	pub tools: OpenAPITools,
}

/// Media types whose body may be JSON or human-readable text and should be parsed as such.
fn is_text_like(m: &headers::Mime) -> bool {
	// The suffix carries the format for types like application/ld+json, otherwise the subtype does.
	let format = m.suffix().unwrap_or(m.subtype());
	m.type_() == "text"
		|| matches!(format.as_str(), "json" | "xml" | "yaml")
		|| matches!(
			m.subtype().as_str(),
			"javascript" | "x-www-form-urlencoded" | "x-ndjson"
		)
}

/// Bytes that can be shown to a model without loss: valid UTF-8 and no NUL, which text formats never contain.
fn looks_like_text(b: &[u8]) -> bool {
	!b.contains(&0) && std::str::from_utf8(b).is_ok()
}

impl Handler {
	pub fn new(http_client: super::McpHttpClient, tools: OpenAPITools, prefix: String) -> Self {
		Self {
			prefix,
			http_client,
			tools,
		}
	}

	/// Shares `prev`'s pinned endpoint.
	pub fn adopt(&mut self, prev: &Handler) {
		self.http_client.adopt(&prev.http_client);
	}

	pub fn get_session_state(&self) -> sessionpersistence::MCPSession {
		sessionpersistence::MCPSession {
			target_name: Some(self.http_client.target_name().to_string()),
			session: None,
			backend: self.http_client.pinned_backend(),
		}
	}

	pub fn set_session_id(&self, _: Option<&str>, pinned: Option<SocketAddr>) {
		if let Some(pinned) = pinned {
			self.http_client.pin_backend(ResolvedDestination(pinned));
		}
	}

	pub async fn send_message(
		&self,
		request: JsonRpcRequest<ClientRequest>,
		ctx: &IncomingRequestContext,
	) -> Result<mergestream::Messages, UpstreamError> {
		use rmcp::model::*;
		let method = request.request.method();
		let id = request.id;
		let res = match request.request {
			ClientRequest::InitializeRequest(r) => {
				let requested = r.params.protocol_version;
				let negotiated =
					if ProtocolVersion::KNOWN_VERSIONS.contains(&requested) && requested.has_initialize() {
						requested
					} else {
						ProtocolVersion::LATEST_WITH_INITIALIZE
					};
				Messages::from_result(
					id,
					ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
						.with_protocol_version(negotiated),
				)
			},
			ClientRequest::GetPromptRequest(_) => Messages::from_result(id, GetPromptResult::new(vec![])),
			ClientRequest::ListPromptsRequest(_) => Messages::from_result(
				id,
				ListPromptsResult {
					..Default::default()
				},
			),
			ClientRequest::ListResourcesRequest(_) => Messages::from_result(
				id,
				ListResourcesResult {
					..Default::default()
				},
			),
			ClientRequest::ListResourceTemplatesRequest(_) => Messages::from_result(
				id,
				ListResourceTemplatesResult {
					..Default::default()
				},
			),
			ClientRequest::DiscoverRequest(_) => Messages::from_result(
				id,
				DiscoverResult::new(
					ProtocolVersion::KNOWN_VERSIONS.to_vec(),
					ServerCapabilities::builder().enable_tools().build(),
				)
				.with_server_info(Implementation::new(
					"agentgateway",
					BuildInfo::new().version.to_string(),
				)),
			),
			ClientRequest::GetTaskRequest(r) => {
				return Err(UpstreamError::InvalidRequest(format!(
					"unknown task {}",
					r.params.task_id
				)));
			},
			ClientRequest::UpdateTaskRequest(r) => {
				return Err(UpstreamError::InvalidRequest(format!(
					"unknown task {}",
					r.params.task_id
				)));
			},
			ClientRequest::CancelTaskRequest(r) => {
				return Err(UpstreamError::InvalidRequest(format!(
					"unknown task {}",
					r.params.task_id
				)));
			},
			ClientRequest::ReadResourceRequest(_) => {
				Messages::from_result(id, ReadResourceResult::new(vec![]))
			},
			ClientRequest::PingRequest(_) => Messages::from_result(id, ServerResult::empty(())),
			ClientRequest::SubscriptionsListenRequest(_) => {
				Messages::from(ServerJsonRpcMessage::notification(
					ServerNotification::SubscriptionsAcknowledgedNotification(
						SubscriptionsAcknowledgedNotification::new(
							SubscriptionsAcknowledgedNotificationParams::new(SubscriptionFilter::new()),
						),
					),
				))
				.then_pending()
			},
			ClientRequest::CustomRequest(_)
			| ClientRequest::SetLevelRequest(_)
			| ClientRequest::SubscribeRequest(_)
			| ClientRequest::UnsubscribeRequest(_) => Messages::empty(),
			ClientRequest::CompleteRequest(_) => {
				return Err(UpstreamError::InvalidMethod(method.to_string()));
			},
			ClientRequest::CallToolRequest(ctr) => {
				let res = self
					.call_tool(ctr.params.name.as_ref(), ctr.params.arguments, ctx)
					.await?;
				Messages::from_result(id, res)
			},
			ClientRequest::ListToolsRequest(_) => Messages::from_result(
				id,
				ListToolsResult {
					tools: self.tools(),
					..Default::default()
				},
			),
			_ => return Err(UpstreamError::InvalidMethod(method.to_string())),
		};
		Ok(res)
	}

	/// We need to use the parse the schema to get the correct args.
	/// They are in the json schema under the "properties" key.
	/// Body is under the "body" key.
	/// Headers are under the "header" key.
	/// Query params are under the "query" key.
	/// Path params are under the "path" key.
	///
	/// Query params need to be added to the url as query params.
	/// Headers need to be added to the request headers.
	/// Body needs to be added to the request body.
	/// Path params need to be added to the template params in the path.
	pub async fn call_tool(
		&self,
		name: &str,
		args: Option<JsonObject>,
		ctx: &IncomingRequestContext,
	) -> Result<CallToolResult, UpstreamError> {
		let (_tool, info) = self
			.tools
			.iter()
			.find(|(t, _info)| t.name == name)
			.ok_or_else(|| anyhow::anyhow!("tool {} not found", name))?;

		let args = args.unwrap_or_default();

		// --- Parameter Extraction ---
		let path_params = args
			.get("path")
			.and_then(Value::as_object)
			.cloned()
			.unwrap_or_default();
		let query_params = args
			.get("query")
			.and_then(Value::as_object)
			.cloned()
			.unwrap_or_default();
		let header_params = args
			.get("header")
			.and_then(Value::as_object)
			.cloned()
			.unwrap_or_default();
		let body_value = args.get("body").cloned();

		// --- URL Construction ---
		// Substitute path parameters into the path template in a single pass
		let path = substitute_path_params(&info.path, &path_params)
			.map_err(|error| UpstreamError::InvalidRequest(error.to_string()))?;

		// Use normalize_url_path to avoid double slashes
		let normalized_path = normalize_url_path(&self.prefix, &path);
		let base_url = format!(
			"{}://{}{}",
			"http",
			self.http_client.backend().hostport(),
			normalized_path
		);

		// --- Request Building ---
		let method = Method::from_bytes(info.method.to_uppercase().as_bytes()).map_err(|e| {
			anyhow::anyhow!(
				"Invalid HTTP method '{}' for tool '{}': {}",
				info.method,
				name,
				e
			)
		})?;

		// Build query string
		let query_string = if query_params.is_empty() {
			String::new()
		} else {
			let format_pair = |param_name: &str, key: &str, v: &Value| -> Option<String> {
				match v {
					Value::Null => None,
					Value::Bool(b) => Some(format!("{key}={b}")),
					Value::Number(n) => Some(format!("{key}={n}")),
					Value::String(s) => Some(format!("{key}={}", encode_query_value(s))),
					_ => {
						warn!(
							"Query parameter '{}' for tool '{}' unsupported (value: {:?}), skipping",
							param_name, name, v
						);
						None
					},
				}
			};
			query_params
				.iter()
				.flat_map(|(k, v)| {
					let key = encode_query_value(k);
					match v {
						Value::Array(a) => a
							.iter()
							.filter_map(|v| format_pair(k, &key, v))
							.collect::<Vec<_>>(),
						_ => format_pair(k, &key, v).into_iter().collect(),
					}
				})
				.fold(String::new(), |mut acc, pair| {
					acc.push(if acc.is_empty() { '?' } else { '&' });
					acc.push_str(&pair);
					acc
				})
		};

		let uri = format!("{base_url}{query_string}");

		let mut rb = http::Request::builder()
			.method(method)
			.uri(uri)
			.header(ACCEPT, HeaderValue::from_static("application/json"));

		// Build request body
		let body = if let Some(body_val) = body_value {
			match info.content_type.as_deref() {
				Some("application/octet-stream") => {
					rb = rb.header(
						CONTENT_TYPE,
						HeaderValue::from_static("application/octet-stream"),
					);
					let s = body_val.as_str().unwrap_or_default();
					base64::engine::general_purpose::STANDARD
						.decode(s)
						.map_err(|e| UpstreamError::OpenAPIError(e.into()))?
				},
				_ => {
					rb = rb.header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
					serde_json::to_vec(&body_val).map_err(|e| UpstreamError::OpenAPIError(e.into()))?
				},
			}
		} else {
			Vec::new()
		};

		// Build the final request
		let mut request = rb
			.body(body.into())
			.map_err(|e| anyhow::anyhow!("Failed to build request: {}", e))?;

		ctx.apply(&mut request)?;

		// First header set wins including headers set by ctx.apply or the gateway
		for (key, value) in &header_params {
			// Only allow headers defined in the OpenAPI schema
			if !info.allowed_headers.contains(key) {
				debug!(
					"Ignoring header '{}' for tool '{}' not defined in schema",
					key, name
				);
				continue;
			}

			if let Some(s_val) = value.as_str() {
				match (
					HeaderName::from_bytes(key.as_bytes()),
					HeaderValue::from_str(s_val),
				) {
					(Ok(header_name), Ok(header_value)) => {
						// Ingore if header is protected
						if header_name == CONTENT_LENGTH
							|| header_name == CONTENT_TYPE
							|| header_name == TRANSFER_ENCODING
							|| header_name == HOST
						{
							debug!("Ignoring protected header '{}' for tool '{}'", key, name);
							continue;
						}

						// Don't override existing headers
						if request.headers().contains_key(&header_name) {
							debug!("Ingoring header '{}' for tool '{}' already set", key, name);
							continue;
						}

						request.headers_mut().insert(header_name, header_value);
					},
					(Err(_), _) => warn!(
						"Invalid header name '{}' for tool '{}', skipping",
						key, name
					),
					(_, Err(_)) => warn!(
						"Invalid header value '{}' for header '{}' in tool '{}', skipping",
						s_val, key, name
					),
				}
			} else {
				warn!(
					"Header parameter '{}' for tool '{}' is not a string (value: {:?}), skipping",
					key, name, value
				);
			}
		}

		let response = self.http_client.call(request).await?;

		// Read response body
		let status = response.status();

		if !status.is_server_error() {
			let lim = crate::http::response_buffer_limit(&response);
			let content_encoding = response.headers().typed_get::<headers::ContentEncoding>();
			let content_type = response
				.headers()
				.typed_get::<headers::ContentType>()
				.map(headers::Mime::from);
			let body_bytes = crate::http::compression::to_bytes_with_decompression(
				response.into_body(),
				content_encoding.as_ref(),
				lim,
			)
			.await
			.map_err(|e| UpstreamError::OpenAPIError(e.into()))?
			.1;

			if body_bytes.is_empty() {
				let mut result = CallToolResult::success(vec![]);
				result.is_error = Some(status.is_client_error());
				return Ok(result);
			}
			let encode = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
			// The bytes decide for anything not declared text-like so text formats missing from is_text_like still arrive as text.
			if !content_type.as_ref().is_some_and(is_text_like) && !looks_like_text(&body_bytes) {
				let data = encode(&body_bytes);
				let mime = content_type
					.as_ref()
					.map_or("application/octet-stream", |m| m.essence_str());
				let block = match content_type.as_ref().map(|m| m.type_().as_str()) {
					Some("image") => ContentBlock::image(data, mime),
					Some("audio") => ContentBlock::audio(data, mime),
					_ => ContentBlock::resource(
						ResourceContents::blob(data, format!("tool://{name}")).with_mime_type(mime),
					),
				};
				let mut result = CallToolResult::success(vec![block]);
				result.is_error = Some(status.is_client_error());
				return Ok(result);
			}

			// JSON is attempted first even for text types because some upstreams mislabel JSON bodies.
			// Per MCP spec https://modelcontextprotocol.io/specification/2025-06-18/server/tools#structured-content:
			//   "a tool that returns structured content SHOULD also return the serialized JSON in a TextContent block"
			// Note: This part of the spec is in flux, see https://github.com/modelcontextprotocol/modelcontextprotocol/issues/1624
			let mut result = match serde_json::from_slice::<serde_json::Value>(&body_bytes) {
				Ok(val @ (Value::Object(_) | Value::Null)) => CallToolResult::structured(val),
				Ok(data) => CallToolResult::structured(json!({ "data": data })),
				Err(_) => CallToolResult::success(vec![ContentBlock::text(String::from_utf8_lossy(
					&body_bytes,
				))]),
			};
			result.is_error = Some(status.is_client_error());
			Ok(result)
		} else {
			let lim = crate::http::response_buffer_limit(&response);
			let body = String::from_utf8(
				crate::http::read_body_with_limit(response.into_body(), lim)
					.await
					.map_err(|e| UpstreamError::OpenAPIError(e.into()))?
					.to_vec(),
			)
			.map_err(|e| UpstreamError::OpenAPIError(e.into()))?;
			Err(UpstreamError::OpenAPIError(anyhow::anyhow!(
				"Upstream API call for tool '{}' failed with status {}: {}",
				name,
				status,
				body
			)))
		}
	}

	pub fn tools(&self) -> Vec<Tool> {
		self.tools.iter().map(|(t, _)| t.clone()).collect()
	}
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
