//! Translate OpenAPI documents into MCP tool definitions.

use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

pub use openapiv3::OpenAPI;
use openapiv3::{Parameter, ReferenceOr, RequestBody};
use rmcp::model::{JsonObject, Tool};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub type OpenAPITools = Arc<[(Tool, UpstreamOpenAPICall)]>;

pub fn parse_document(input: &str) -> anyhow::Result<OpenAPI> {
	stacker::grow(2 * 1024 * 1024, || {
		agent_core::serdes::yaml::from_str(input)
	})
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct UpstreamOpenAPICall {
	pub method: String, /* TODO: Switch to Method, but will require getting rid of Serialize/Deserialize */
	pub path: String,
	pub allowed_headers: HashSet<String>,
	#[serde(default)]
	pub content_type: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
	#[error("missing components")]
	MissingComponents,
	#[error("missing reference")]
	MissingReference(String),
	#[error("unsupported reference: {0}")]
	UnsupportedReference(String),
	#[error("information required: {0}")]
	InformationRequired(String),
	#[error("serde error: {0}")]
	SerdeError(#[from] serde_json::Error),
	#[error("io error: {0}")]
	IoError(#[from] std::io::Error),
	#[error("Invalid URL: {0}")]
	InvalidUrl(#[from] url::ParseError),
}

pub fn get_server_prefix(server: &OpenAPI) -> Result<String, ParseError> {
	match server.servers.len() {
		0 => Ok("".to_string()),
		1 => {
			let raw = &server.servers[0].url;

			let extract_path = |after_scheme: &str| -> String {
				if let Some(path_idx) = after_scheme.find('/') {
					let path = &after_scheme[path_idx..];
					let path = path.split('?').next().unwrap_or(path);
					let path = path.split('#').next().unwrap_or(path);
					let path = path.trim_end_matches('/');
					if path.is_empty() || path == "/" {
						"".to_string()
					} else {
						path.to_string()
					}
				} else {
					"".to_string()
				}
			};

			if let Some(idx) = raw.find("://") {
				Ok(extract_path(&raw[idx + 3..]))
			} else if let Some(stripped) = raw.strip_prefix("//") {
				Ok(extract_path(stripped))
			} else {
				// Not an absolute URL -- treat as a relative path prefix (existing behavior)
				if let Ok(parsed) = url::Url::parse(raw) {
					let path = parsed.path().trim_end_matches('/').to_string();
					if path.is_empty() || path == "/" {
						Ok("".to_string())
					} else {
						Ok(path)
					}
				} else {
					Ok(raw.clone())
				}
			}
		},
		_ => Err(ParseError::UnsupportedReference(format!(
			"multiple servers are not supported: {:?}",
			server.servers
		))),
	}
}

const COMPONENT_SCHEMA_PREFIX: &str = "#/components/schemas/";
const JSON_SCHEMA_DEFS_PREFIX: &str = "#/$defs/";

fn visit_component_schema_refs(
	value: &mut Value,
	refs: &mut BTreeSet<String>,
) -> Result<(), ParseError> {
	match value {
		Value::Object(object) => {
			if let Some(Value::String(reference)) = object.get_mut("$ref") {
				if let Some(name) = reference.strip_prefix(COMPONENT_SCHEMA_PREFIX) {
					refs.insert(name.to_string());
					*reference = format!("{JSON_SCHEMA_DEFS_PREFIX}{name}");
				} else if reference.starts_with("#/components/") {
					return Err(ParseError::UnsupportedReference(reference.clone()));
				}
			}
			for value in object.values_mut() {
				visit_component_schema_refs(value, refs)?;
			}
		},
		Value::Array(array) => {
			for value in array {
				visit_component_schema_refs(value, refs)?;
			}
		},
		_ => {},
	}
	Ok(())
}

fn bundle_component_schema_refs(value: &mut Value, doc: &OpenAPI) -> Result<(), ParseError> {
	let mut referenced = BTreeSet::new();
	visit_component_schema_refs(value, &mut referenced)?;
	if referenced.is_empty() {
		return Ok(());
	}

	let components = doc
		.components
		.as_ref()
		.ok_or(ParseError::MissingComponents)?;
	let mut pending: VecDeque<_> = referenced.into_iter().collect();
	let mut defs = JsonObject::new();

	while let Some(name) = pending.pop_front() {
		if defs.contains_key(&name) {
			continue;
		}
		let schema = components
			.schemas
			.get(&name)
			.ok_or_else(|| ParseError::MissingReference(name.clone()))?;
		let mut schema = serde_json::to_value(schema).map_err(ParseError::SerdeError)?;
		let mut referenced = BTreeSet::new();
		visit_component_schema_refs(&mut schema, &mut referenced)?;
		pending.extend(referenced);
		defs.insert(name, schema);
	}

	value
		.as_object_mut()
		.ok_or_else(|| ParseError::UnsupportedReference("final schema is not an object".to_string()))?
		.insert("$defs".to_string(), Value::Object(defs));
	Ok(())
}

fn resolve_parameter<'a>(
	reference: &'a ReferenceOr<Parameter>,
	doc: &'a OpenAPI,
) -> Result<&'a Parameter, ParseError> {
	match reference {
		ReferenceOr::Reference { reference } => {
			let reference = reference
				.strip_prefix("#/components/parameters/")
				.ok_or(ParseError::MissingReference(reference.to_string()))?;
			let components: &openapiv3::Components = doc
				.components
				.as_ref()
				.ok_or(ParseError::MissingComponents)?;
			let parameter = components
				.parameters
				.get(reference)
				.ok_or(ParseError::MissingReference(reference.to_string()))?;
			resolve_parameter(parameter, doc)
		},
		ReferenceOr::Item(parameter) => Ok(parameter),
	}
}

fn resolve_request_body<'a>(
	reference: &'a ReferenceOr<RequestBody>,
	doc: &'a OpenAPI,
) -> Result<&'a RequestBody, ParseError> {
	match reference {
		ReferenceOr::Reference { reference } => {
			let reference = reference
				.strip_prefix("#/components/requestBodies/")
				.ok_or(ParseError::MissingReference(reference.to_string()))?;
			let components: &openapiv3::Components = doc
				.components
				.as_ref()
				.ok_or(ParseError::MissingComponents)?;
			let request_body = components
				.request_bodies
				.get(reference)
				.ok_or(ParseError::MissingReference(reference.to_string()))?;
			resolve_request_body(request_body, doc)
		},
		ReferenceOr::Item(request_body) => Ok(request_body),
	}
}

fn parameter_type(parameter: &Parameter) -> Result<ParameterType, ParseError> {
	match parameter {
		Parameter::Header { .. } => Ok(ParameterType::Header),
		Parameter::Query { .. } => Ok(ParameterType::Query),
		Parameter::Path { .. } => Ok(ParameterType::Path),
		_ => Err(ParseError::UnsupportedReference(
			"parameter type COOKIE is not supported".to_string(),
		)),
	}
}

fn parameter_merge_name(parameter: &Parameter) -> String {
	let name = &parameter.parameter_data_ref().name;
	match parameter {
		Parameter::Header { .. } => name.to_ascii_lowercase(),
		_ => name.clone(),
	}
}

/// We need to rework this and I don't want to forget.
///
/// We need to be able to handle data which can end up in multiple destinations:
/// 1. Headers
/// 2. Body
/// 3. Query Params
/// 4. Templated Path Params
///
/// To support this we should create a nested JSON schema which has each of them.
/// That way the client code can properly separate the objects passed by the client.
pub fn parse_openapi_schema(
	open_api: &OpenAPI,
) -> Result<Vec<(Tool, UpstreamOpenAPICall)>, ParseError> {
	let tool_defs: Result<Vec<_>, _> = open_api
		.paths
		.iter()
		.map(
			|(path, path_info)| -> Result<Vec<(Tool, UpstreamOpenAPICall)>, ParseError> {
				let item = path_info
					.as_item()
					.ok_or(ParseError::UnsupportedReference(path.to_string()))?;
				let items: Result<Vec<_>, _> = item
					.iter()
					.map(
						|(method, op)| -> Result<(Tool, UpstreamOpenAPICall), ParseError> {
							let name = op
								.operation_id
								.clone()
								.unwrap_or_else(|| derive_tool_name(method, path));

							// Build the schema
							let mut final_schema = JsonSchema::default();

							let mut request_content_type: Option<String> = None;
							let body: Option<(String, serde_json::Value, bool)> = match op.request_body.as_ref() {
								Some(body) => {
									let body = resolve_request_body(body, open_api)?;
									if let Some(media_type) = body.content.get("application/json") {
										let schema_ref = media_type
											.schema
											.as_ref()
											.ok_or(ParseError::MissingReference("application/json".to_string()))?;
										let body_schema =
											serde_json::to_value(schema_ref).map_err(ParseError::SerdeError)?;
										Some(("body".to_string(), body_schema, body.required))
									} else if body.content.contains_key("application/octet-stream") {
										request_content_type = Some("application/octet-stream".to_string());
										let body_schema = json!({
											"type": "string",
											"format": "byte",
											"description": "Base64-encoded binary content"
										});
										Some(("body".to_string(), body_schema, body.required))
									} else {
										None
									}
								},
								None => None,
							};

							if let Some((name, schema, required)) = body {
								if required {
									final_schema.required.push(name.clone());
								}
								final_schema.properties.insert(name.clone(), schema.clone());
							}

							let mut parameters: Vec<&Parameter> = Vec::new();
							let mut parameter_indexes: HashMap<(String, ParameterType), usize> = HashMap::new();
							for parameter_ref in item.parameters.iter() {
								let parameter = resolve_parameter(parameter_ref, open_api)?;
								let Ok(param_type) = parameter_type(parameter) else {
									continue;
								};
								let key = (parameter_merge_name(parameter), param_type);
								match parameter_indexes.entry(key) {
									Entry::Occupied(e) => parameters[*e.get()] = parameter,
									Entry::Vacant(e) => {
										e.insert(parameters.len());
										parameters.push(parameter);
									},
								}
							}
							for parameter_ref in op.parameters.iter() {
								let parameter = resolve_parameter(parameter_ref, open_api)?;
								let key = (parameter_merge_name(parameter), parameter_type(parameter)?);
								match parameter_indexes.entry(key) {
									Entry::Occupied(e) => parameters[*e.get()] = parameter,
									Entry::Vacant(e) => {
										e.insert(parameters.len());
										parameters.push(parameter);
									},
								}
							}

							let mut param_schemas: HashMap<ParameterType, Vec<(String, JsonObject, bool)>> =
								HashMap::new();
							parameters
								.iter()
								.try_for_each(|parameter| -> Result<(), ParseError> {
									let (name, schema, required) = build_schema_property(parameter)?;
									param_schemas
										.entry(parameter_type(parameter)?)
										.or_insert_with(Vec::new)
										.push((name, schema, required));
									Ok(())
								})?;

							// Extract allowed header names before consuming param_schemas
							let allowed_headers: HashSet<String> = param_schemas
								.get(&ParameterType::Header)
								.map(|headers| headers.iter().map(|(name, _, _)| name.clone()).collect())
								.unwrap_or_default();

							for (param_type, props) in param_schemas {
								let sub_schema = JsonSchema {
									required: props
										.iter()
										.flat_map(|(name, _, req)| if *req { Some(name.clone()) } else { None })
										.collect(),
									properties: props
										.iter()
										.map(|(name, s, _)| (name.clone(), json!(s)))
										.collect(),
									..Default::default()
								};

								if !sub_schema.required.is_empty() {
									final_schema.required.push(param_type.to_string());
								}
								final_schema
									.properties
									.insert(param_type.to_string(), json!(sub_schema));
							}

							let mut final_json =
								serde_json::to_value(final_schema).map_err(ParseError::SerdeError)?;
							bundle_component_schema_refs(&mut final_json, open_api)?;
							let final_json = final_json
								.as_object()
								.ok_or(ParseError::UnsupportedReference(
									"final schema is not an object".to_string(),
								))?
								.clone();
							let mut tool = Tool::new_with_raw(
								Cow::Owned(name.clone()),
								Some(Cow::Owned(
									op.description
										.as_ref()
										.unwrap_or_else(|| op.summary.as_ref().unwrap_or(&name))
										.to_string(),
								)),
								Arc::new(final_json),
							);
							if let Some(summary) = op.summary.as_ref().filter(|s| !s.is_empty()) {
								let end = std::cmp::min(64, summary.len());
								tool = tool.with_title(summary[..summary.floor_char_boundary(end)].to_string());
							}
							let upstream = UpstreamOpenAPICall {
								// method: Method::from_bytes(method.as_ref()).expect("todo"),
								method: method.to_string(),
								path: path.clone(),
								allowed_headers,
								content_type: request_content_type,
							};
							Ok((tool, upstream))
						},
					)
					.collect();
				// Rust has a hard time with this...
				let items = items?;
				Ok(items)
			},
		)
		.collect();

	match tool_defs {
		Ok(tool_defs) => Ok(tool_defs.into_iter().flatten().collect()),
		Err(e) => Err(e),
	}
}

/// Tool name for an operation without an `operationId`: the method followed by
/// each path segment with its first letter uppercased, e.g.
/// `GET /v1/products/{productId}` becomes `getV1ProductsProductId`.
fn derive_tool_name(method: &str, path: &str) -> String {
	let mut name = method.to_ascii_lowercase();
	for seg in path.split('/') {
		let mut chars = seg.chars().filter(|c| !matches!(c, '{' | '}'));
		if let Some(first) = chars.next() {
			name.extend(first.to_uppercase());
			name.extend(chars);
		}
	}
	name
		.chars()
		.map(|c| match c {
			'a'..='z' | 'A'..='Z' | '0'..='9' | '_' | '-' => c,
			_ => '_',
		})
		.take(128)
		.collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ParameterType {
	Header,
	Query,
	Path,
}

impl std::fmt::Display for ParameterType {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(
			f,
			"{}",
			match self {
				ParameterType::Header => "header",
				ParameterType::Query => "query",
				ParameterType::Path => "path",
			}
		)
	}
}

fn build_schema_property(item: &Parameter) -> Result<(String, JsonObject, bool), ParseError> {
	let p = item.parameter_data_ref();
	let mut schema = match &p.format {
		openapiv3::ParameterSchemaOrContent::Schema(reference) => serde_json::to_value(reference)
			.map_err(ParseError::SerdeError)?
			.as_object()
			.ok_or(ParseError::UnsupportedReference(format!(
				"parameter {} is not an object",
				p.name
			)))?
			.clone(),
		openapiv3::ParameterSchemaOrContent::Content(content) => {
			return Err(ParseError::UnsupportedReference(format!(
				"content is not supported for parameters: {content:?}"
			)));
		},
	};

	if let Some(desc) = &p.description {
		schema.insert("description".to_string(), json!(desc));
	}

	// OpenAPI requires path parameters to set `required: true`; openapiv3 tolerates the field
	// being omitted and defaults it to false, so enforce the specification here
	let required = matches!(item, Parameter::Path { .. }) || p.required;
	Ok((p.name.clone(), schema, required))
}

#[derive(Debug, Serialize, Deserialize)]
struct JsonSchema {
	required: Vec<String>,
	properties: JsonObject,
	r#type: String,
}

impl Default for JsonSchema {
	fn default() -> Self {
		Self {
			required: vec![],
			properties: JsonObject::new(),
			r#type: "object".to_string(),
		}
	}
}

#[cfg(test)]
mod tests;
