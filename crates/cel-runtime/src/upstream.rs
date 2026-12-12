use agent_core::metrics::{OutboundCallKind, OutboundCallSubtype};

use crate::CelDuration;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, cel::DynamicType)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[dynamic(rename_all = "camelCase")]
pub struct UpstreamCall {
	/// Call category: `Primary` (backend request) or `Policy` (policy callout).
	#[dynamic(with_value = "kind_to_value")]
	pub kind: OutboundCallKind,
	/// Call subtype: `Http`, `Llm`, `Mcp`, `ExtAuthz`, `Substrate`, `ExtProc`,
	/// `Guardrail`, `RateLimit`, `Oidc`, `Callout`, or a custom subtype name.
	#[dynamic(with_value = "subtype_to_value")]
	#[cfg_attr(feature = "schema", schemars(with = "String"))]
	pub subtype: OutboundCallSubtype,
	/// The MCP target name for MCP calls, otherwise the connection address (host:port).
	pub target: String,
	pub request: UpstreamRequest,
	pub response: UpstreamResponse,
	/// Time from before DNS resolution through response headers, including connection setup.
	#[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
	pub duration: Option<CelDuration>,
	/// Error description when the call fails. Exact wording may change between versions.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub error: Option<String>,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize, cel::DynamicType)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UpstreamRequest {
	/// Headers sent to the backend, after backend auth. Tunnel proxy credentials are left out.
	#[dynamic(with_value = "headers_to_value")]
	#[serde(with = "http_serde::header_map")]
	#[cfg_attr(
		feature = "schema",
		schemars(with = "std::collections::HashMap<String, String>")
	)]
	pub headers: http::HeaderMap,
}

fn kind_to_value(kind: &OutboundCallKind) -> cel::Value<'_> {
	cel::Value::String(kind.as_str().into())
}

fn subtype_to_value(subtype: &OutboundCallSubtype) -> cel::Value<'_> {
	cel::Value::String(subtype.as_str().into())
}

fn headers_to_value(headers: &http::HeaderMap) -> cel::Value<'_> {
	cel::Value::Dynamic(cel::types::dynamic::DynamicValue::new_owned(
		crate::Headers::new(headers),
	))
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize, cel::DynamicType)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[dynamic(rename_all = "camelCase")]
pub struct UpstreamResponse {
	/// HTTP status code. Empty when no response came back.
	pub code: Option<u16>,
	/// gRPC status code, from the response headers or trailers.
	/// Trailers that arrive after the access log is written aren't included.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub grpc_status: Option<u8>,
}
