use rstest::rstest;

use super::*;

fn openapi_with_servers(servers: serde_json::Value) -> OpenAPI {
	let spec = json!({
		"openapi": "3.0.0",
		"info": { "title": "Test", "version": "1.0.0" },
		"servers": servers,
		"paths": { "/x": { "get": { "operationId": "getX", "responses": { "200": { "description": "ok" } } } } }
	});
	serde_json::from_value(spec).expect("valid OpenAPI spec")
}

#[rstest]
#[case::full_url_root("https://api.example.com/", "")]
#[case::full_url_no_trailing_slash("https://api.example.com", "")]
#[case::full_url_with_path("https://api.example.com/v2", "/v2")]
#[case::full_url_with_path_trailing_slash("https://api.example.com/v2/", "/v2")]
#[case::full_url_with_host_variable("https://{tenant}.example.com/v1", "/v1")]
#[case::full_url_with_host_variable_no_path("https://{tenant}.example.com", "")]
#[case::full_url_with_host_variable_root("https://{tenant}.example.com/", "")]
#[case::full_url_with_path_variable("https://api.example.com/v1/{version}", "/v1/{version}")]
#[case::relative_path("/api/v1", "/api/v1")]
#[case::empty_string("", "")]
fn test_get_server_prefix(#[case] server_url: &str, #[case] expected: &str) {
	let spec = openapi_with_servers(json!([{ "url": server_url }]));
	let result = super::get_server_prefix(&spec).expect("should succeed");
	assert_eq!(result, expected, "server_url={server_url}");
}

#[test]
fn test_get_server_prefix_empty_servers() {
	let spec = openapi_with_servers(json!([]));
	let result = super::get_server_prefix(&spec).expect("should succeed");
	assert_eq!(result, "");
}

#[test]
fn test_get_server_prefix_multiple_servers_err() {
	let spec = openapi_with_servers(json!([
		{ "url": "https://api.example.com/" },
		{ "url": "https://api2.example.com/" }
	]));
	let result = super::get_server_prefix(&spec);
	assert!(result.is_err(), "multiple servers should yield error");
}

fn tool_schema_for<'a>(
	tools: &'a [(Tool, UpstreamOpenAPICall)],
	tool_name: &str,
) -> &'a serde_json::Map<String, serde_json::Value> {
	tools
		.iter()
		.find(|(tool, _)| tool.name == tool_name)
		.map(|(tool, _)| &*tool.input_schema)
		.expect("tool should exist")
}

fn nested_schema<'a>(
	schema: &'a serde_json::Map<String, serde_json::Value>,
	name: &str,
) -> &'a serde_json::Map<String, serde_json::Value> {
	schema
		.get("properties")
		.and_then(serde_json::Value::as_object)
		.and_then(|props| props.get(name))
		.and_then(serde_json::Value::as_object)
		.expect("nested schema should exist")
}

#[test]
fn test_parse_openapi_schema_maps_summary_to_tool_title() {
	let raw = r#"{
		"openapi": "3.0.0",
		"info": {"title": "Titles", "version": "1.0.0"},
		"paths": {
			"/tags": {
				"get": {
					"operationId": "getTagsForWorkspace",
					"summary": "Get tags in a workspace",
					"description": "Returns the tags in a workspace",
					"responses": {"200": {"description": "ok"}}
				}
			},
			"/users": {
				"get": {
					"operationId": "getUsers",
					"description": "Returns the users",
					"responses": {"200": {"description": "ok"}}
				}
			}
		}
	}"#;
	let open_api: OpenAPI = serde_json::from_str(raw).expect("valid OpenAPI schema");
	let tools = super::parse_openapi_schema(&open_api).expect("schema should parse");

	let (with_summary, _) = tools
		.iter()
		.find(|(tool, _)| tool.name == "getTagsForWorkspace")
		.expect("tool should exist");
	assert_eq!(
		with_summary.title.as_deref(),
		Some("Get tags in a workspace")
	);
	assert_eq!(
		with_summary.description.as_deref(),
		Some("Returns the tags in a workspace")
	);

	let (without_summary, _) = tools
		.iter()
		.find(|(tool, _)| tool.name == "getUsers")
		.expect("tool should exist");
	assert_eq!(without_summary.title, None);
}

#[rstest]
#[case::required_true(Some(true))]
#[case::required_omitted(None)]
#[case::required_false(Some(false))]
fn test_parse_openapi_schema_requires_path_item_parameters(#[case] required: Option<bool>) {
	let mut parameter = json!({
		"name": "workspace_gid",
		"in": "path",
		"schema": {"type": "string"}
	});
	if let Some(required) = required {
		parameter
			.as_object_mut()
			.unwrap()
			.insert("required".to_string(), json!(required));
	}
	let open_api: OpenAPI = serde_json::from_value(json!({
		"openapi": "3.0.0",
		"info": {"title": "Path Params", "version": "1.0.0"},
		"paths": {
			"/workspaces/{workspace_gid}/tags": {
				"parameters": [parameter],
				"get": {
					"operationId": "getTagsForWorkspace",
					"summary": "Get tags in a workspace",
					"responses": {
						"200": {"description": "ok"}
					}
				}
			}
		}
	}))
	.expect("parseable OpenAPI schema");
	let tools = super::parse_openapi_schema(&open_api).expect("schema should parse");
	let (_tool, upstream) = tools
		.iter()
		.find(|(tool, _)| tool.name == "getTagsForWorkspace")
		.expect("tool should exist");

	assert_eq!(upstream.path, "/workspaces/{workspace_gid}/tags");

	let schema = tool_schema_for(&tools, "getTagsForWorkspace");
	let required = schema
		.get("required")
		.and_then(serde_json::Value::as_array)
		.expect("tool schema should include required array");
	assert!(
		required.iter().any(|value| value == "path"),
		"path should be required in the tool schema"
	);
	let path_schema = nested_schema(schema, "path");
	let properties = path_schema
		.get("properties")
		.and_then(serde_json::Value::as_object)
		.expect("path object should include properties");
	assert!(
		properties.contains_key("workspace_gid"),
		"path-level workspace_gid should be exposed in tool schema"
	);
	let required = path_schema
		.get("required")
		.and_then(serde_json::Value::as_array)
		.expect("path object should include required array");
	assert!(
		required.iter().any(|value| value == "workspace_gid"),
		"workspace_gid should be required in the path schema"
	);
}

#[test]
fn test_parse_openapi_schema_operation_level_parameter_overrides_path_level_parameter() {
	let raw = r#"{
		"openapi": "3.0.0",
		"info": {"title": "Path Params", "version": "1.0.0"},
		"paths": {
			"/workspaces/{workspace_gid}/tags/{tag_gid}": {
				"parameters": [
					{
						"name": "workspace_gid",
						"in": "path",
						"required": true,
						"description": "path-level parameter",
						"schema": {"type": "string"}
					},
					{
						"name": "tag_gid",
						"in": "path",
						"required": true,
						"schema": {"type": "string"}
					}
				],
				"get": {
					"operationId": "getWorkspaceTag",
					"parameters": [
						{
							"name": "workspace_gid",
							"in": "path",
							"description": "operation-level parameter",
							"schema": {"type": "string", "pattern": "^ws_"}
						}
					],
					"responses": {
						"200": {"description": "ok"}
					}
				}
			}
		}
	}"#;
	let open_api: OpenAPI = serde_json::from_str(raw).expect("parseable OpenAPI schema");
	let tools = super::parse_openapi_schema(&open_api).expect("schema should parse");

	let schema = tool_schema_for(&tools, "getWorkspaceTag");
	let path_schema = nested_schema(schema, "path");
	let path_properties = path_schema
		.get("properties")
		.and_then(serde_json::Value::as_object)
		.expect("path object should include properties");
	let workspace_gid = path_properties
		.get("workspace_gid")
		.and_then(serde_json::Value::as_object)
		.expect("workspace_gid property should exist");
	assert_eq!(
		workspace_gid.get("description"),
		Some(&json!("operation-level parameter"))
	);
	assert_eq!(workspace_gid.get("pattern"), Some(&json!("^ws_")));

	let required = path_schema
		.get("required")
		.and_then(serde_json::Value::as_array)
		.expect("path object should include required array");
	assert_eq!(required, &vec![json!("workspace_gid"), json!("tag_gid")]);

	assert!(
		path_properties.contains_key("tag_gid"),
		"the unmodified sibling path parameter should keep its slot"
	);
}

#[test]
fn test_parse_openapi_schema_operation_level_header_override_is_case_insensitive() {
	let raw = r#"{
		"openapi": "3.0.0",
		"info": {"title": "Header Params", "version": "1.0.0"},
		"paths": {
			"/workspaces": {
				"parameters": [
					{
						"name": "X-Request-Id",
						"in": "header",
						"required": true,
						"description": "path-level header",
						"schema": {"type": "string"}
					}
				],
				"get": {
					"operationId": "listWorkspaces",
					"parameters": [
						{
							"name": "x-request-id",
							"in": "header",
							"required": true,
							"description": "operation-level header",
							"schema": {"type": "string", "pattern": "^req_"}
						}
					],
					"responses": {
						"200": {"description": "ok"}
					}
				}
			}
		}
	}"#;
	let open_api: OpenAPI = serde_json::from_str(raw).expect("valid OpenAPI schema");
	let tools = super::parse_openapi_schema(&open_api).expect("schema should parse");
	let (tool, upstream) = tools
		.iter()
		.find(|(tool, _)| tool.name == "listWorkspaces")
		.expect("tool should exist");

	assert_eq!(
		upstream.allowed_headers,
		HashSet::from(["x-request-id".to_string()])
	);

	let schema = &*tool.input_schema;
	let header_schema = nested_schema(schema, "header");
	let header_properties = header_schema
		.get("properties")
		.and_then(serde_json::Value::as_object)
		.expect("header object should include properties");
	assert_eq!(header_properties.len(), 1);
	let request_id = header_properties
		.get("x-request-id")
		.and_then(serde_json::Value::as_object)
		.expect("operation-level header should win");
	assert_eq!(
		request_id.get("description"),
		Some(&json!("operation-level header"))
	);
	assert_eq!(request_id.get("pattern"), Some(&json!("^req_")));

	let required = header_schema
		.get("required")
		.and_then(serde_json::Value::as_array)
		.expect("header object should include required array");
	assert_eq!(required, &vec![json!("x-request-id")]);
}

#[test]
fn test_parse_openapi_schema_ignores_path_level_cookie_parameters() {
	let raw = r#"{
		"openapi": "3.0.0",
		"info": {"title": "Cookie Params", "version": "1.0.0"},
		"paths": {
			"/workspaces/{workspace_gid}/tags": {
				"parameters": [
					{
						"name": "session",
						"in": "cookie",
						"required": false,
						"schema": {"type": "string"}
					},
					{
						"name": "workspace_gid",
						"in": "path",
						"required": true,
						"schema": {"type": "string"}
					}
				],
				"get": {
					"operationId": "getTagsForWorkspace",
					"responses": {
						"200": {"description": "ok"}
					}
				}
			}
		}
	}"#;
	let open_api: OpenAPI = serde_json::from_str(raw).expect("valid OpenAPI schema");
	let tools = super::parse_openapi_schema(&open_api).expect("schema should parse");

	let schema = tool_schema_for(&tools, "getTagsForWorkspace");
	let properties = schema
		.get("properties")
		.and_then(serde_json::Value::as_object)
		.expect("root schema should include properties");
	assert!(
		!properties.contains_key("cookie"),
		"path-level cookie parameters should not create a cookie schema"
	);

	let path_schema = nested_schema(schema, "path");
	let path_properties = path_schema
		.get("properties")
		.and_then(serde_json::Value::as_object)
		.expect("path object should include properties");
	assert!(path_properties.contains_key("workspace_gid"));
}

#[test]
fn test_parse_openapi_schema_bundles_recursive_component_schemas() {
	let raw = r##"{
		"openapi": "3.0.0",
		"info": {"title": "Recursive schemas", "version": "1.0.0"},
		"paths": {
			"/nodes": {
				"post": {
					"operationId": "createNode",
					"parameters": [{
						"name": "root",
						"in": "query",
						"required": true,
						"schema": {"$ref": "#/components/schemas/A"}
					}],
					"requestBody": {
						"required": true,
						"content": {
							"application/json": {
								"schema": {"$ref": "#/components/schemas/Node"}
							}
						}
					},
					"responses": {"200": {"description": "ok"}}
				}
			}
		},
		"components": {
			"schemas": {
				"Node": {
					"type": "object",
					"properties": {
						"children": {
							"type": "array",
							"items": {"$ref": "#/components/schemas/Node"}
						}
					}
				},
				"A": {
					"type": "object",
					"properties": {"b": {"$ref": "#/components/schemas/B"}}
				},
				"B": {
					"type": "object",
					"properties": {"a": {"$ref": "#/components/schemas/A"}}
				},
				"Unused": {"type": "string"}
			}
		}
	}"##;
	let open_api: OpenAPI = serde_json::from_str(raw).expect("valid OpenAPI schema");
	let tools = super::parse_openapi_schema(&open_api).expect("recursive schemas should parse");

	assert_eq!(
		Value::Object(tool_schema_for(&tools, "createNode").clone()),
		json!({
			"type": "object",
			"required": ["body", "query"],
			"properties": {
				"body": {"$ref": "#/$defs/Node"},
				"query": {
					"type": "object",
					"required": ["root"],
					"properties": {"root": {"$ref": "#/$defs/A"}}
				}
			},
			"$defs": {
				"Node": {
					"type": "object",
					"properties": {
						"children": {
							"type": "array",
							"items": {"$ref": "#/$defs/Node"}
						}
					}
				},
				"A": {
					"type": "object",
					"properties": {"b": {"$ref": "#/$defs/B"}}
				},
				"B": {
					"type": "object",
					"properties": {"a": {"$ref": "#/$defs/A"}}
				}
			}
		})
	);
}

#[test]
fn test_bundle_component_schema_refs_rejects_other_component_refs() {
	let open_api: OpenAPI = serde_json::from_value(json!({
		"openapi": "3.0.0",
		"info": {"title": "Invalid schema ref", "version": "1.0.0"},
		"paths": {},
		"components": {
			"schemas": {
				"A": {"$ref": "#/components/parameters/not-a-schema"}
			}
		}
	}))
	.expect("valid OpenAPI document");
	let mut schema = json!({"$ref": "#/components/schemas/A"});

	assert!(matches!(
		super::bundle_component_schema_refs(&mut schema, &open_api),
		Err(ParseError::UnsupportedReference(reference))
			if reference == "#/components/parameters/not-a-schema"
	));
}

#[test]
fn test_parse_openapi_schema_octet_stream_body() {
	let raw = r#"{
		"openapi": "3.0.0",
		"info": {"title": "Binary Upload", "version": "1.0.0"},
		"paths": {
			"/upload": {
				"post": {
					"operationId": "uploadFile",
					"requestBody": {
						"required": true,
						"content": {
							"application/octet-stream": {
								"schema": {"type": "string", "format": "binary"}
							}
						}
					},
					"responses": {
						"200": {"description": "ok"}
					}
				}
			}
		}
	}"#;
	let open_api: OpenAPI = serde_json::from_str(raw).expect("valid OpenAPI schema");
	let tools = super::parse_openapi_schema(&open_api).expect("schema should parse");

	let (tool, upstream) = tools
		.iter()
		.find(|(tool, _)| tool.name == "uploadFile")
		.expect("tool should exist");

	assert_eq!(
		upstream.content_type.as_deref(),
		Some("application/octet-stream")
	);

	let schema = &*tool.input_schema;
	let properties = schema
		.get("properties")
		.and_then(serde_json::Value::as_object)
		.expect("root schema should include properties");
	assert!(
		properties.contains_key("body"),
		"body property should exist"
	);

	let body_schema = properties
		.get("body")
		.and_then(serde_json::Value::as_object)
		.expect("body should be an object");
	assert_eq!(body_schema.get("type"), Some(&json!("string")));
	assert_eq!(body_schema.get("format"), Some(&json!("byte")));

	let required = schema
		.get("required")
		.and_then(serde_json::Value::as_array)
		.expect("root schema should include required array");
	assert!(
		required.iter().any(|v| v == "body"),
		"body should be required"
	);
}

#[test]
fn test_parse_openapi_schema_json_preferred_over_octet_stream() {
	let raw = r#"{
		"openapi": "3.0.0",
		"info": {"title": "Multi Content", "version": "1.0.0"},
		"paths": {
			"/data": {
				"post": {
					"operationId": "postData",
					"requestBody": {
						"required": true,
						"content": {
							"application/json": {
								"schema": {
									"type": "object",
									"properties": {
										"name": {"type": "string"}
									}
								}
							},
							"application/octet-stream": {
								"schema": {"type": "string", "format": "binary"}
							}
						}
					},
					"responses": {
						"200": {"description": "ok"}
					}
				}
			}
		}
	}"#;
	let open_api: OpenAPI = serde_json::from_str(raw).expect("valid OpenAPI schema");
	let tools = super::parse_openapi_schema(&open_api).expect("schema should parse");

	let (_tool, upstream) = tools
		.iter()
		.find(|(tool, _)| tool.name == "postData")
		.expect("tool should exist");

	assert_eq!(
		upstream.content_type, None,
		"JSON path should be taken, no special content_type"
	);
}

#[test]
fn test_parse_openapi_schema_unsupported_content_type_no_body_param() {
	let raw = r#"{
		"openapi": "3.0.0",
		"info": {"title": "XML Only", "version": "1.0.0"},
		"paths": {
			"/xml": {
				"post": {
					"operationId": "postXml",
					"requestBody": {
						"required": true,
						"content": {
							"text/xml": {
								"schema": {"type": "string"}
							}
						}
					},
					"responses": {
						"200": {"description": "ok"}
					}
				}
			}
		}
	}"#;
	let open_api: OpenAPI = serde_json::from_str(raw).expect("valid OpenAPI schema");
	let tools = super::parse_openapi_schema(&open_api).expect("schema should parse");

	let (tool, _upstream) = tools
		.iter()
		.find(|(tool, _)| tool.name == "postXml")
		.expect("tool should exist");

	let schema = &*tool.input_schema;
	let properties = schema
		.get("properties")
		.and_then(serde_json::Value::as_object);
	let has_body = properties.is_some_and(|p| p.contains_key("body"));
	assert!(
		!has_body,
		"unsupported content type should not produce a body parameter"
	);
}

#[rstest]
#[case::params("get", "/v1/products/{productId}", "getV1ProductsProductId")]
#[case::root("get", "/", "get")]
#[case::mixed_param_segment("get", "/files/{name}.json", "getFilesName_json")]
#[case::separators_kept("post", "/pet-store/user_profiles", "postPet-storeUser_profiles")]
fn test_derive_tool_name(#[case] verb: &str, #[case] route: &str, #[case] expected: &str) {
	assert_eq!(super::derive_tool_name(verb, route), expected);
}
