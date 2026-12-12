use ::cel::Value;
use ::cel::objects::{KeyRef, MapValue};
use std::fmt::{Display, Write};
use vector_map::VecMap;

use agent_core::serdes::*;
use agent_core::strng::Strng;
use prometheus_client::encoding::{EncodeLabelValue, LabelValueEncoder};

define_schema_aliases!();

#[apply(schema!)]
#[derive(Eq, PartialEq, ::cel::DynamicType)]
pub struct ResourceId {
	#[serde(default)]
	/// The target of the resource
	target: String,
	#[serde(rename = "name", default)]
	/// The name of the resource
	id: String,
}

impl ResourceId {
	pub fn new(target: String, id: String) -> Self {
		Self { target, id }
	}

	pub fn target(&self) -> &str {
		&self.target
	}

	pub fn name(&self) -> &str {
		&self.id
	}
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum MCPOperation {
	Tool,
	Prompt,
	Resource,
	ResourceTemplates,
	Task,
}

impl EncodeLabelValue for MCPOperation {
	fn encode(&self, encoder: &mut LabelValueEncoder) -> Result<(), std::fmt::Error> {
		encoder.write_str(&self.to_string())
	}
}

impl Display for MCPOperation {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			MCPOperation::Tool => write!(f, "tool"),
			MCPOperation::Prompt => write!(f, "prompt"),
			MCPOperation::Resource => write!(f, "resource"),
			MCPOperation::ResourceTemplates => write!(f, "templates"),
			MCPOperation::Task => write!(f, "task"),
		}
	}
}

#[apply(schema!)]
#[derive(Default, PartialEq, ::cel::DynamicType)]
#[dynamic(rename_all = "camelCase")]
pub struct MCPTool {
	/// The target handling the tool call after multiplexing resolution.
	pub target: String,
	/// The resolved tool name sent to the upstream target.
	pub name: String,
	/// The JSON arguments passed to the tool call.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub arguments: Option<serde_json::Map<String, serde_json::Value>>,
	/// The terminal tool result payload, if available.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub result: Option<serde_json::Value>,
	/// The terminal JSON-RPC error payload, if available.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub error: Option<serde_json::Value>,
}

#[apply(schema!)]
#[derive(Default, PartialEq)]
pub struct MCPError {
	pub code: i32,
	pub message: String,
}

#[apply(schema!)]
#[derive(Default, PartialEq, ::cel::DynamicType)]
#[dynamic(rename_all = "camelCase")]
pub struct MCPTask {
	/// The target handling the task.
	pub target: String,
	/// The task ID.
	pub name: String,
}

#[apply(schema!)]
#[derive(Default, PartialEq, ::cel::DynamicType)]
#[dynamic(rename_all = "camelCase")]
pub struct MCPTarget {
	/// The MCP target for the current target-scoped operation.
	pub name: String,
}

impl MCPTask {
	pub fn new(target: String, name: String) -> Self {
		Self { target, name }
	}

	pub fn target(&self) -> &str {
		&self.target
	}

	pub fn name(&self) -> &str {
		&self.name
	}
}

#[apply(schema!)]
#[derive(Default, PartialEq, ::cel::DynamicType)]
#[dynamic(rename_all = "camelCase")]
pub struct MCPInfo {
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub method_name: Option<Strng>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub session_id: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub target: Option<MCPTarget>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub tool: Option<MCPTool>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub prompt: Option<ResourceId>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub resource: Option<ResourceId>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub task: Option<MCPTask>,
	/// The terminal tools/list result returned to the client, if available.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub tools_list: Option<serde_json::Value>,
	/// The terminal prompts/list result returned to the client, if available.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub prompts_list: Option<serde_json::Value>,
	/// The terminal resources/list result returned to the client, if available.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub resources_list: Option<serde_json::Value>,
	/// The terminal resources/templates/list result returned to the client, if available.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub resource_templates_list: Option<serde_json::Value>,
	// Terminal errors arrive while the response body is drained. Keep them out of CEL so policy
	// evaluation cannot depend on asynchronous stream timing; they are emitted as access-log fields.
	#[dynamic(skip)]
	#[cfg_attr(feature = "schema", schemars(skip))]
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub error: Option<MCPError>,
}

/// `mcp` in CEL; params and result are borrowed while guardrails evaluate.
#[derive(Debug, Clone, Copy, ::cel::DynamicType)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct MCPView<'a> {
	#[dynamic(flatten)]
	#[cfg_attr(feature = "schema", schemars(flatten))]
	pub info: &'a MCPInfo,
	// TODO: Expose the selected targets as a list of MCPTarget in mcp.targets for CEL guardrails.
	/// Current request parameters, with the same structure as the `params` object in an MCP request.
	/// Available only during request-phase CEL guardrails.
	#[dynamic(skip_serializing_if = "Option::is_none")]
	#[cfg_attr(feature = "schema", schemars(with = "Option<serde_json::Value>"))]
	pub params: Option<&'a dyn ::cel::types::dynamic::DynamicType>,
	/// Current response result, with the same structure as the `result` object in an MCP response.
	/// Available only during response-phase CEL guardrails.
	#[dynamic(skip_serializing_if = "Option::is_none")]
	#[cfg_attr(feature = "schema", schemars(with = "Option<serde_json::Value>"))]
	pub result: Option<&'a dyn ::cel::types::dynamic::DynamicType>,
}

impl<'a> MCPView<'a> {
	pub fn new(info: &'a MCPInfo) -> Self {
		Self {
			info,
			params: None,
			result: None,
		}
	}
}

impl MCPInfo {
	pub fn is_empty(&self) -> bool {
		self.method_name.is_none()
			&& self.session_id.is_none()
			&& self.tool.is_none()
			&& self.prompt.is_none()
			&& self.resource.is_none()
			&& self.task.is_none()
			&& self.tools_list.is_none()
			&& self.prompts_list.is_none()
			&& self.resources_list.is_none()
			&& self.resource_templates_list.is_none()
			&& self.error.is_none()
	}

	pub fn resource_type(&self) -> Option<MCPOperation> {
		if self.tool.is_some() {
			Some(MCPOperation::Tool)
		} else if self.prompt.is_some() {
			Some(MCPOperation::Prompt)
		} else if self.resource.is_some() {
			Some(MCPOperation::Resource)
		} else if self.task.is_some() {
			Some(MCPOperation::Task)
		} else {
			None
		}
	}

	pub fn target_name(&self) -> Option<&str> {
		self
			.tool
			.as_ref()
			.map(|tool| tool.target.as_str())
			.or_else(|| self.prompt.as_ref().map(ResourceId::target))
			.or_else(|| self.resource.as_ref().map(ResourceId::target))
			.or_else(|| self.task.as_ref().map(MCPTask::target))
	}

	pub fn resource_name(&self) -> Option<&str> {
		self
			.tool
			.as_ref()
			.map(|tool| tool.name.as_str())
			.or_else(|| self.prompt.as_ref().map(ResourceId::name))
			.or_else(|| self.resource.as_ref().map(ResourceId::name))
			.or_else(|| self.task.as_ref().map(MCPTask::name))
	}

	/// The tool or prompt name. Resource URIs and task IDs are omitted, as they would grow the
	/// metric label set without bound.
	pub fn metric_resource_name(&self) -> Option<&str> {
		self
			.tool
			.as_ref()
			.map(|tool| tool.name.as_str())
			.or_else(|| self.prompt.as_ref().map(ResourceId::name))
	}

	pub fn set_tool(&mut self, target: String, name: String) {
		self.prompt = None;
		self.resource = None;
		self.task = None;
		match self.tool.as_mut() {
			Some(tool) => {
				tool.target = target;
				tool.name = name;
			},
			None => {
				self.tool = Some(MCPTool {
					target,
					name,
					..Default::default()
				});
			},
		}
	}

	pub fn set_prompt(&mut self, target: String, name: String) {
		self.tool = None;
		self.resource = None;
		self.task = None;
		self.prompt = Some(ResourceId::new(target, name));
	}

	pub fn set_resource(&mut self, target: String, name: String) {
		self.tool = None;
		self.prompt = None;
		self.task = None;
		self.resource = Some(ResourceId::new(target, name));
	}

	pub fn set_task(&mut self, target: String, task_id: String) {
		self.tool = None;
		self.prompt = None;
		self.resource = None;
		self.task = Some(MCPTask::new(target, task_id));
	}

	pub fn capture_call_arguments(
		&mut self,
		arguments: Option<serde_json::Map<String, serde_json::Value>>,
	) {
		let Some(tool) = self.tool.as_mut() else {
			return;
		};

		tool.arguments = arguments;
	}

	pub fn capture_call_result<T: serde::Serialize>(&mut self, result: &T) {
		if let Some(tool) = self.tool.as_mut() {
			tool.result = serde_json::to_value(result).ok();
		}
	}

	pub fn capture_error(&mut self, error: &rmcp::ErrorData) {
		self.error = Some(MCPError {
			code: error.code.0,
			message: error.message.to_string(),
		});
		if let Some(tool) = self.tool.as_mut() {
			tool.error = serde_json::to_value(error).ok();
		}
	}
}

#[apply(schema!)]
#[derive(Eq, PartialEq)]
pub enum ResourceType {
	/// The tool being accessed
	Tool(ResourceId),
	/// The prompt being accessed
	Prompt(ResourceId),
	/// The resource being accessed
	Resource(ResourceId),
	/// The task being accessed (SEP-2663); `name` is the task ID.
	Task(ResourceId),
}

impl cel::types::dynamic::DynamicType for ResourceType {
	fn materialize(&self) -> Value<'_> {
		let (n, t) = match self {
			ResourceType::Tool(t) => ("tool", t),
			ResourceType::Prompt(t) => ("prompt", t),
			ResourceType::Resource(t) => ("resource", t),
			ResourceType::Task(t) => ("task", t),
		};
		Value::Map(MapValue::Borrow(VecMap::from_iter([(
			KeyRef::String(n.into()),
			t.materialize(),
		)])))
	}

	fn field(&self, field: &str) -> Option<Value<'_>> {
		match (self, field) {
			(ResourceType::Tool(t), "tool") => Some(t.materialize()),
			(ResourceType::Prompt(t), "prompt") => Some(t.materialize()),
			(ResourceType::Resource(t), "resource") => Some(t.materialize()),
			(ResourceType::Task(t), "task") => Some(t.materialize()),
			_ => None,
		}
	}
}

impl From<&ResourceType> for MCPInfo {
	fn from(value: &ResourceType) -> Self {
		match value {
			ResourceType::Tool(tool) => Self {
				tool: Some(MCPTool {
					target: tool.target().to_string(),
					name: tool.name().to_string(),
					..Default::default()
				}),
				..Default::default()
			},
			ResourceType::Prompt(prompt) => Self {
				prompt: Some(prompt.clone()),
				..Default::default()
			},
			ResourceType::Resource(resource) => Self {
				resource: Some(resource.clone()),
				..Default::default()
			},
			ResourceType::Task(task) => Self {
				task: Some(MCPTask::new(
					task.target().to_string(),
					task.name().to_string(),
				)),
				..Default::default()
			},
		}
	}
}
