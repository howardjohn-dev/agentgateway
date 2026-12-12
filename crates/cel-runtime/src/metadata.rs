use agent_core::serdes::*;

define_schema_aliases!();

#[derive(
	Copy,
	Clone,
	Hash,
	Debug,
	PartialEq,
	Eq,
	PartialOrd,
	Ord,
	prometheus_client::encoding::EncodeLabelValue,
	Default,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
// Ordered by severity so guards can retain the most severe result.
pub enum GuardrailAction {
	#[default]
	Allow,
	FailOpen,
	// Guard ran in observe mode: the verdict was recorded but not enforced.
	Audit,
	Mask,
	Reject,
}

#[apply(schema!)]
#[derive(Default, ::cel::DynamicType)]
pub struct ExtAuthzDynamicMetadata(pub serde_json::Map<String, serde_json::Value>);

#[apply(schema!)]
#[derive(Default, ::cel::DynamicType)]
pub struct ExtProcDynamicMetadata(pub serde_json::Map<String, serde_json::Value>);

#[apply(schema!)]
#[derive(Default, ::cel::DynamicType)]
pub struct TransformationMetadata(pub serde_json::Map<String, serde_json::Value>);

/// Per-request bag of values that `mcpGuardrails` request-phase processors attach via
/// `McpRequestResult.metadata`. Merged into the request extensions and exposed
/// to CEL as `mcpGuardrails.<key>` for backend request filters (e.g. `transformation`).
/// Multiple processors merge into the same map; later writes win on key collisions.
#[apply(schema!)]
#[derive(Default, ::cel::DynamicType)]
pub struct McpGuardrailsDynamicMetadata(pub serde_json::Map<String, serde_json::Value>);

impl McpGuardrailsDynamicMetadata {
	pub fn is_empty(&self) -> bool {
		self.0.is_empty()
	}
}
