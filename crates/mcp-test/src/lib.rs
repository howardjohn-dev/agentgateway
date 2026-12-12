//! MCP clients and mock upstream servers for gateway tests.

use std::net::SocketAddr;
use std::sync::Arc;

mod client;
pub use client::*;
use rmcp::transport::StreamableHttpServerConfig;
use tracing::info;

pub const UI_EXTENSION_ID: &str = "io.modelcontextprotocol/ui";

pub struct MockServer {
	pub addr: SocketAddr,
	init_counter: std::sync::Arc<tokio::sync::Mutex<i32>>,
	_cancel: tokio::sync::oneshot::Sender<()>,
}

impl MockServer {
	pub async fn init_count(&self) -> i32 {
		*self.init_counter.lock().await
	}
}

pub async fn mock_streamable_http_server(stateful: bool) -> MockServer {
	mock_streamable_http_server_inner(stateful, None).await
}

pub async fn mock_modern_streamable_http_server() -> MockServer {
	mock_modern_streamable_http_server_with_versions(&["2025-06-18", "2026-07-28"]).await
}

pub async fn mock_streamable_http_server_without_discover() -> MockServer {
	mock_streamable_http_server_with_discover_versions(None, false).await
}

pub async fn mock_streamable_http_server_rejecting_discover() -> MockServer {
	mock_streamable_http_server_with_discover_versions(None, true).await
}

// Variant of `mock_modern_streamable_http_server` for tests that need custom upstream
// `server/discover` versions.
pub async fn mock_modern_streamable_http_server_with_versions(versions: &[&str]) -> MockServer {
	mock_streamable_http_server_with_discover_versions(Some(versions), false).await
}

// Includes `_meta` at every level, which must survive the round trip.
fn skills_result(method: &str) -> serde_json::Value {
	let skill = |name: &str| {
		serde_json::json!({
			"uri": format!("skill://{name}/SKILL.md"),
			"frontmatter": {"name": name, "description": "A skill.", "license": "MIT"},
			"resources": [
				{"uri": format!("skill://{name}/SKILL.md"), "digest": "sha256:d248", "size": 149},
				{"uri": format!("skill://{name}/references/checklist.md"), "digest": "sha256:dbab", "size": 65},
				{"uri": format!("skill://{name}/references/private.md"), "digest": "sha256:91c0", "size": 12}
			],
			"_meta": {"example.com/owner": "team-a"}
		})
	};
	match method {
		"skills/list" => serde_json::json!({
			// Negative TTLs are invalid but seen in practice; the gateway replaces cache hints anyway.
			"resultType": "complete", "skills": [skill("code-review"), skill("secret")],
			"nextCursor": "page2", "ttlMs": -1, "cacheScope": "public",
			"_meta": {"example.com/trace": "abc"}
		}),
		"skills/get" => serde_json::json!({
			"resultType": "complete", "skill": skill("code-review"), "ttlMs": 300000, "cacheScope": "public",
			"_meta": {"example.com/trace": "abc"}
		}),
		_ => serde_json::json!({
			"resultType": "complete",
			"resources": [
				{"uri": "skill://code-review/references/checklist.md", "name": "checklist.md", "mimeType": "text/markdown"},
				{"uri": "skill://code-review/references/private.md", "name": "private.md", "mimeType": "text/markdown"}
			],
			"ttlMs": -1
		}),
	}
}

async fn mock_streamable_http_server_with_discover_versions(
	versions: Option<&[&str]>,
	reject_discover: bool,
) -> MockServer {
	agent_core::telemetry::testing::setup_test_logging();
	let (tx, rx) = tokio::sync::oneshot::channel();
	let init_counter = std::sync::Arc::new(tokio::sync::Mutex::new(0_i32));
	let init_counter_clone = init_counter.clone();
	let versions = versions.map(|versions| {
		versions
			.iter()
			.map(|version| version.to_string())
			.collect::<Vec<_>>()
	});
	let router = axum::Router::new().route(
		"/mcp",
		axum::routing::post(move |body: axum::Json<serde_json::Value>| {
			let init_counter = init_counter_clone.clone();
			let versions = versions.clone();
			async move {
				let id = body.get("id").cloned().unwrap_or(serde_json::Value::Null);
				let method = body.get("method").and_then(|m| m.as_str()).unwrap_or("");
				let result = match method {
					"server/discover" => {
						if reject_discover {
							return Err(http::StatusCode::BAD_REQUEST);
						}
						let Some(versions) = versions else {
							return Ok(axum::Json(serde_json::json!({
								"jsonrpc": "2.0",
								"id": id,
								"error": {
									"code": -32601,
									"message": method
								}
							})));
						};
						serde_json::json!({
							"resultType": "complete",
							"supportedVersions": versions,
							"capabilities": {
								"tools": {}
							},
							"serverInfo": {
								"name": "modern-mock",
								"version": "0.0.1"
							},
							"ttlMs": 0,
							"cacheScope": "private"
						})
					},
					"initialize" => {
						*init_counter.lock().await += 1;
						serde_json::json!({
							"protocolVersion": "2025-06-18",
							"capabilities": {
								"tools": {}
							},
							"serverInfo": {
								"name": "modern-mock",
								"version": "0.0.1"
							}
						})
					},
					"tools/list" => serde_json::json!({
						"resultType": "complete",
						"tools": [{
							"name": "echo",
							"description": "Echo input",
							"inputSchema": {
								"type": "object"
							}
						}]
					}),
					"skills/list" if body["params"]["cursor"] == "page2" => serde_json::json!({
						"skills": [], "resultType": "complete"
					}),
					"skills/get" if body["params"]["uri"] == "skill://code-review/SKILL.md" => {
						skills_result(method)
					},
					"resources/directory/read"
						if body["params"]["uri"] == "skill://code-review/references" =>
					{
						skills_result(method)
					},
					"resources/read" if body["params"]["uri"] == "skill://code-review/SKILL.md" => {
						serde_json::json!({
							"contents": [{"uri": "skill://code-review/SKILL.md", "text": "Skill instructions"}]
						})
					},
					"skills/list" => skills_result(method),
					_ => {
						return Ok(axum::Json(serde_json::json!({
								"jsonrpc": "2.0",
								"id": id,
								"error": {
									"code": -32601,
									"message": method
								}
						})));
					},
				};
				Ok(axum::Json(serde_json::json!({
					"jsonrpc": "2.0",
					"id": id,
					"result": result
				})))
			}
		}),
	);
	let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = tcp_listener.local_addr().unwrap();
	tokio::spawn(async move {
		let _ = axum::serve(tcp_listener, router)
			.with_graceful_shutdown(async {
				let _ = rx.await;
			})
			.await;
	});
	MockServer {
		addr,
		init_counter,
		_cancel: tx,
	}
}

type BodyCapture = std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>;

pub async fn mock_mrtr_streamable_http_server() -> (MockServer, BodyCapture) {
	agent_core::telemetry::testing::setup_test_logging();
	let (tx, rx) = tokio::sync::oneshot::channel();
	let capture: BodyCapture = Default::default();
	let capture_clone = capture.clone();
	let router = axum::Router::new().route(
		"/mcp",
		axum::routing::post(move |body: axum::Json<serde_json::Value>| {
			use axum::response::IntoResponse;
			let capture = capture_clone.clone();
			async move {
				capture.lock().unwrap().push(body.0.clone());
				let id = body.get("id").cloned().unwrap_or(serde_json::Value::Null);
				let method = body.get("method").and_then(|m| m.as_str()).unwrap_or("");
				let params = body.get("params").cloned().unwrap_or(serde_json::json!({}));
				if method.starts_with("notifications/") {
					return http::StatusCode::ACCEPTED.into_response();
				}
				let result = match method {
					"server/discover" => serde_json::json!({
						"resultType": "complete",
						"supportedVersions": ["2026-07-28"],
						"capabilities": {"tools": {}},
						"serverInfo": {"name": "mrtr-mock", "version": "0.0.1"}
					}),
					"initialize" => serde_json::json!({
						"protocolVersion": "2025-06-18",
						"capabilities": {"tools": {}},
						"serverInfo": {"name": "mrtr-mock", "version": "0.0.1"}
					}),
					"tools/list" => serde_json::json!({
						"resultType": "complete",
						"tools": [
							{"name": "guarded_echo", "description": "Echo after eliciting a pin", "inputSchema": {"type": "object"}}
						]
					}),
					"tools/call" => {
						let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
						let has_elicitation = params
							.pointer("/_meta/io.modelcontextprotocol~1clientCapabilities/elicitation")
							.is_some();
						if name == "direct_elicit" {
							let frame = serde_json::json!({
								"jsonrpc": "2.0",
								"id": "srv-req-1",
								"method": "elicitation/create",
								"params": {
									"mode": "form",
									"message": "Enter the pin",
									"requestedSchema": {"type": "object", "properties": {"pin": {"type": "string"}}, "required": ["pin"]}
								}
							});
							let late_result = serde_json::json!({
								"jsonrpc": "2.0",
								"id": id,
								"result": {
									"resultType": "complete",
									"content": [{"type": "text", "text": "too-late"}],
									"isError": false
								}
							});
							return (
								[(http::header::CONTENT_TYPE.as_str(), "text/event-stream")],
								format!("data: {frame}\n\ndata: {late_result}\n\n"),
							)
								.into_response();
						}
						if let Some(state) = params.get("requestState").and_then(|s| s.as_str()) {
							let pin = params
								.pointer("/inputResponses/pin/content/pin")
								.and_then(|p| p.as_str())
								.unwrap_or("<missing>");
							serde_json::json!({
								"resultType": "complete",
								"content": [{"type": "text", "text": format!("state:{state} pin:{pin}")}],
								"isError": false
							})
						} else if name == "guarded_echo" && has_elicitation {
							serde_json::json!({
								"resultType": "input_required",
								"inputRequests": {
									"pin": {
										"method": "elicitation/create",
										"params": {
											"mode": "form",
											"message": "Enter the pin",
											"requestedSchema": {
												"type": "object",
												"properties": {"pin": {"type": "string"}},
												"required": ["pin"]
											}
										}
									}
								},
								"requestState": "mrtr-state-1"
							})
						} else {
							serde_json::json!({
								"resultType": "complete",
								"content": [{"type": "text", "text": "no-elicitation-capability"}],
								"isError": false
							})
						}
					},
					_ => {
						return axum::Json(serde_json::json!({
							"jsonrpc": "2.0",
							"id": id,
							"error": {"code": -32601, "message": method}
						}))
						.into_response();
					},
				};
				axum::Json(serde_json::json!({
					"jsonrpc": "2.0",
					"id": id,
					"result": result
				}))
				.into_response()
			}
		}),
	);
	let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = tcp_listener.local_addr().unwrap();
	tokio::spawn(async move {
		let _ = axum::serve(tcp_listener, router)
			.with_graceful_shutdown(async {
				let _ = rx.await;
			})
			.await;
	});
	(
		MockServer {
			addr,
			init_counter: std::sync::Arc::new(tokio::sync::Mutex::new(0)),
			_cancel: tx,
		},
		capture,
	)
}

// SEP-2663 mock: `slow_job` returns a task for id "task-abc"; cancel flips it to "cancelled".
pub async fn mock_task_streamable_http_server() -> MockServer {
	agent_core::telemetry::testing::setup_test_logging();
	let (tx, rx) = tokio::sync::oneshot::channel();
	let cancelled = std::sync::Arc::new(std::sync::Mutex::new(false));
	let router = axum::Router::new().route(
		"/mcp",
		axum::routing::post(move |body: axum::Json<serde_json::Value>| {
			let cancelled = cancelled.clone();
			async move {
				let id = body.get("id").cloned().unwrap_or(serde_json::Value::Null);
				let method = body.get("method").and_then(|m| m.as_str()).unwrap_or("");
				let params = body.get("params").cloned().unwrap_or(serde_json::json!({}));
				let result = match method {
					"server/discover" => serde_json::json!({
						"resultType": "complete",
						"supportedVersions": ["2026-07-28"],
						"capabilities": {
							"tools": {},
							"extensions": {"io.modelcontextprotocol/tasks": {}}
						},
						"serverInfo": {"name": "task-mock", "version": "0.0.1"}
					}),
					"tools/list" => serde_json::json!({
						"resultType": "complete",
						"tools": [
							{"name": "slow_job", "description": "A slow job", "inputSchema": {"type": "object"}}
						]
					}),
					"tools/call" => {
						let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
						if name != "slow_job" {
							return axum::Json(serde_json::json!({
								"jsonrpc": "2.0",
								"id": id,
								"error": {"code": -32602, "message": "unknown tool"}
							}));
						}
						serde_json::json!({
							"resultType": "task",
							"taskId": "task-abc",
							"status": "working",
							"createdAt": "2025-11-25T10:30:00Z",
							"lastUpdatedAt": "2025-11-25T10:30:00Z",
							"ttlMs": 60000,
							"pollIntervalMs": 1000
						})
					},
					"tasks/get" => {
						let task_id = params.get("taskId").and_then(|t| t.as_str()).unwrap_or("");
						if task_id != "task-abc" {
							return axum::Json(serde_json::json!({
								"jsonrpc": "2.0",
								"id": id,
								"error": {"code": -32602, "message": "unknown task"}
							}));
						}
						if *cancelled.lock().unwrap() {
							serde_json::json!({
								"resultType": "complete",
								"taskId": "task-abc",
								"status": "cancelled",
								"createdAt": "2025-11-25T10:30:00Z",
								"lastUpdatedAt": "2025-11-25T10:31:00Z",
								"ttlMs": 60000
							})
						} else {
							serde_json::json!({
								"resultType": "complete",
								"taskId": "task-abc",
								"status": "completed",
								"createdAt": "2025-11-25T10:30:00Z",
								"lastUpdatedAt": "2025-11-25T10:31:00Z",
								"ttlMs": 60000,
								"result": {
									"content": [{"type": "text", "text": "done"}],
									"isError": false
								}
							})
						}
					},
					"tasks/cancel" => {
						let task_id = params.get("taskId").and_then(|t| t.as_str()).unwrap_or("");
						if task_id != "task-abc" {
							return axum::Json(serde_json::json!({
								"jsonrpc": "2.0",
								"id": id,
								"error": {"code": -32602, "message": "unknown task"}
							}));
						}
						*cancelled.lock().unwrap() = true;
						serde_json::json!({"resultType": "complete"})
					},
					"tasks/update" => serde_json::json!({"resultType": "complete"}),
					_ => {
						return axum::Json(serde_json::json!({
							"jsonrpc": "2.0",
							"id": id,
							"error": {"code": -32601, "message": method}
						}));
					},
				};
				axum::Json(serde_json::json!({
					"jsonrpc": "2.0",
					"id": id,
					"result": result
				}))
			}
		}),
	);
	let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = tcp_listener.local_addr().unwrap();
	tokio::spawn(async move {
		let _ = axum::serve(tcp_listener, router)
			.with_graceful_shutdown(async {
				let _ = rx.await;
			})
			.await;
	});
	MockServer {
		addr,
		init_counter: std::sync::Arc::new(tokio::sync::Mutex::new(0)),
		_cancel: tx,
	}
}

type HeaderCapture = std::sync::Arc<std::sync::Mutex<Vec<http::HeaderMap>>>;

pub async fn mock_streamable_http_server_with_capture(
	stateful: bool,
) -> (MockServer, HeaderCapture) {
	let capture: HeaderCapture = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
	let server = mock_streamable_http_server_inner(stateful, Some(capture.clone())).await;
	(server, capture)
}

async fn mock_streamable_http_server_inner(
	stateful: bool,
	capture: Option<HeaderCapture>,
) -> MockServer {
	use mockserver::Counter;
	use rmcp::transport::streamable_http_server::StreamableHttpService;
	use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
	agent_core::telemetry::testing::setup_test_logging();
	let init_counter = std::sync::Arc::new(tokio::sync::Mutex::new(0_i32));

	let service = StreamableHttpService::new(
		{
			let init_counter = init_counter.clone();
			move || Ok(Counter::new(init_counter.clone()))
		},
		LocalSessionManager::default().into(),
		StreamableHttpServerConfig::default()
			.with_sse_retry(None)
			.with_sse_keep_alive(None)
			.with_legacy_session_mode(stateful)
			.with_json_response(false),
	);

	let (tx, rx) = tokio::sync::oneshot::channel();
	let mut router = axum::Router::new().nest_service("/mcp", service);
	if let Some(cap) = capture {
		router = router.layer(axum::middleware::from_fn(
			move |req: axum::extract::Request, next: axum::middleware::Next| {
				let cap = cap.clone();
				async move {
					cap.lock().unwrap().push(req.headers().clone());
					next.run(req).await
				}
			},
		));
	}
	let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = tcp_listener.local_addr().unwrap();
	tokio::spawn(async move {
		let _ = axum::serve(tcp_listener, router)
			.with_graceful_shutdown(async {
				let _ = rx.await;
			})
			.await;
		info!("server stopped");
	});
	MockServer {
		addr,
		init_counter,
		_cancel: tx,
	}
}

pub async fn mock_paging_streamable_http_server() -> MockServer {
	serve_mock_handler(mockserver::PagingServer).await
}

pub async fn mock_caching_streamable_http_server(
	hint: Option<(u64, rmcp::model::CacheScope)>,
) -> (MockServer, Arc<std::sync::atomic::AtomicUsize>) {
	let lists = Arc::new(std::sync::atomic::AtomicUsize::new(0));
	let server = serve_mock_handler(mockserver::CachingServer {
		hint,
		lists: lists.clone(),
	})
	.await;
	(server, lists)
}

pub async fn mock_tools_only_server(list_error: rmcp::ErrorData) -> MockServer {
	serve_mock_handler(mockserver::ToolsOnlyServer { list_error }).await
}

async fn serve_mock_handler<S: rmcp::ServerHandler + Clone + Send + Sync + 'static>(
	handler: S,
) -> MockServer {
	use rmcp::transport::streamable_http_server::StreamableHttpService;
	use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
	agent_core::telemetry::testing::setup_test_logging();

	let service = StreamableHttpService::new(
		move || Ok(handler.clone()),
		LocalSessionManager::default().into(),
		StreamableHttpServerConfig::default()
			.with_sse_retry(None)
			.with_sse_keep_alive(None)
			.with_legacy_session_mode(true)
			.with_json_response(false),
	);

	let (tx, rx) = tokio::sync::oneshot::channel();
	let router = axum::Router::new().nest_service("/mcp", service);
	let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = tcp_listener.local_addr().unwrap();
	tokio::spawn(async move {
		let _ = axum::serve(tcp_listener, router)
			.with_graceful_shutdown(async {
				let _ = rx.await;
			})
			.await;
	});
	MockServer {
		addr,
		init_counter: std::sync::Arc::new(tokio::sync::Mutex::new(0)),
		_cancel: tx,
	}
}

pub async fn mock_apps_streamable_http_server() -> MockServer {
	mock_apps_streamable_http_server_with_init_capture().await.0
}

async fn mock_apps_streamable_http_server_with_init_capture()
-> (MockServer, appsmockserver::InitCapture) {
	use appsmockserver::AppsServer;
	use rmcp::transport::streamable_http_server::StreamableHttpService;
	use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
	agent_core::telemetry::testing::setup_test_logging();

	let capture: appsmockserver::InitCapture = Default::default();
	let service = StreamableHttpService::new(
		{
			let capture = capture.clone();
			move || Ok(AppsServer::new(capture.clone()))
		},
		LocalSessionManager::default().into(),
		StreamableHttpServerConfig::default()
			.with_sse_retry(None)
			.with_sse_keep_alive(None)
			.with_legacy_session_mode(true)
			.with_json_response(false),
	);

	let (tx, rx) = tokio::sync::oneshot::channel();
	let router = axum::Router::new().nest_service("/mcp", service);
	let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = tcp_listener.local_addr().unwrap();
	tokio::spawn(async move {
		let _ = axum::serve(tcp_listener, router)
			.with_graceful_shutdown(async {
				let _ = rx.await;
			})
			.await;
	});
	(
		MockServer {
			addr,
			init_counter: std::sync::Arc::new(tokio::sync::Mutex::new(0)),
			_cancel: tx,
		},
		capture,
	)
}

pub mod appsmockserver {
	use std::sync::Arc;

	use rmcp::model::*;
	use rmcp::service::RequestContext;
	use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};
	use serde_json::json;

	pub const DASHBOARD_URI: &str = "ui://apps-mock/dashboard.html";
	pub const DASHBOARD_HTML: &str = "<html>dashboard</html>";
	pub const UI_MIME_TYPE: &str = "text/html;profile=mcp-app";

	fn meta(v: serde_json::Value) -> MetaObject {
		MetaObject(v.as_object().cloned().expect("meta must be an object"))
	}

	fn schema() -> Arc<JsonObject> {
		Arc::new(json!({"type": "object"}).as_object().cloned().unwrap())
	}

	pub type InitCapture = Arc<std::sync::Mutex<Option<InitializeRequestParams>>>;

	#[derive(Clone)]
	pub struct AppsServer {
		init: InitCapture,
	}

	impl AppsServer {
		pub fn new(init: InitCapture) -> Self {
			Self { init }
		}
	}

	impl ServerHandler for AppsServer {
		async fn initialize(
			&self,
			request: InitializeRequestParams,
			context: RequestContext<RoleServer>,
		) -> Result<InitializeResult, McpError> {
			*self.init.lock().unwrap() = Some(request.clone());
			context.peer.set_peer_info(request);
			Ok(self.get_info())
		}

		fn get_info(&self) -> ServerConfig {
			let mut extensions = ExtensionCapabilities::new();
			extensions.insert(
				"io.modelcontextprotocol/ui".to_string(),
				json!({ "mimeTypes": [UI_MIME_TYPE] })
					.as_object()
					.cloned()
					.unwrap(),
			);
			ServerConfig::new(
				ServerCapabilities::builder()
					.enable_tools()
					.enable_resources()
					.enable_extensions_with(extensions)
					.build(),
			)
			.with_protocol_version(ProtocolVersion::V_2025_06_18)
		}

		async fn list_tools(
			&self,
			_request: Option<PaginatedRequestParams>,
			_: RequestContext<RoleServer>,
		) -> Result<ListToolsResult, McpError> {
			let mut show_dashboard = Tool::new("show_dashboard", "Show the dashboard", schema());
			// Real SDKs emit the deprecated flat key alongside the nested one.
			show_dashboard.meta = Some(meta(json!({
				"ui": {"resourceUri": DASHBOARD_URI, "visibility": ["model", "app"]},
				"ui/resourceUri": DASHBOARD_URI
			})));
			let plain = Tool::new("plain", "No UI", schema());
			Ok(ListToolsResult::with_all_items(vec![show_dashboard, plain]))
		}

		async fn call_tool(
			&self,
			request: CallToolRequestParams,
			_: RequestContext<RoleServer>,
		) -> Result<CallToolResponse, McpError> {
			match request.name.as_ref() {
				"show_dashboard" => {
					Ok(CallToolResult::success(vec![ContentBlock::text("dashboard data")]).into())
				},
				"plain" => Ok(CallToolResult::success(vec![ContentBlock::text("ok")]).into()),
				_ => Err(McpError::invalid_params("unknown tool", None)),
			}
		}

		async fn list_resources(
			&self,
			_request: Option<PaginatedRequestParams>,
			_: RequestContext<RoleServer>,
		) -> Result<ListResourcesResult, McpError> {
			Ok(ListResourcesResult {
				resources: vec![
					Resource::new(DASHBOARD_URI, "dashboard")
						.with_mime_type(UI_MIME_TYPE)
						.with_meta(meta(json!({
							"ui": {
								"csp": {"connectDomains": ["https://api.example.com"]},
								"prefersBorder": true
							}
						}))),
				],
				..Default::default()
			})
		}

		async fn read_resource(
			&self,
			ReadResourceRequestParams { uri, .. }: ReadResourceRequestParams,
			_: RequestContext<RoleServer>,
		) -> Result<ReadResourceResponse, McpError> {
			match uri.as_str() {
				DASHBOARD_URI => Ok(
					ReadResourceResult::new(vec![
						ResourceContents::text(DASHBOARD_HTML, uri)
							.with_mime_type(UI_MIME_TYPE)
							.with_meta(meta(json!({
								"ui": {"csp": {"connectDomains": ["https://api.example.com"]}}
							}))),
					])
					.into(),
				),
				_ => Err(McpError::resource_not_found(
					"resource_not_found",
					Some(json!({ "uri": uri })),
				)),
			}
		}
	}
}

pub async fn mock_sse_server() -> MockServer {
	use legacy_rmcp::transport::sse_server::{SseServer, SseServerConfig};
	use tokio_util::sync::CancellationToken;

	agent_core::telemetry::testing::setup_test_logging();
	let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = tcp_listener.local_addr().unwrap();
	let ct = CancellationToken::new();
	let (sse_server, service) = SseServer::new(SseServerConfig {
		bind: addr,
		sse_path: "/sse".to_string(),
		post_path: "/message".to_string(),
		ct: ct.child_token(),
		sse_keep_alive: None,
	});

	let (tx, rx) = tokio::sync::oneshot::channel();
	let ct2 = sse_server.with_service_directly(legacymockserver::Counter::new);
	tokio::spawn(async move {
		let _ = axum::serve(tcp_listener, service)
			.with_graceful_shutdown(async move {
				rx.await.unwrap();
				ct.cancel();
				ct2.cancel();
				tracing::info!("sse server cancelled");
			})
			.await;
	});
	MockServer {
		addr,
		init_counter: std::sync::Arc::new(tokio::sync::Mutex::new(0)),
		_cancel: tx,
	}
}
mod mockserver {
	use std::sync::Arc;

	use http::request::Parts;
	use rmcp::handler::server::wrapper::Parameters;
	use rmcp::model::*;
	use rmcp::service::RequestContext;
	use rmcp::{
		ErrorData as McpError, RoleServer, ServerHandler, prompt, prompt_handler, prompt_router,
		schemars, tool, tool_handler, tool_router,
	};
	use serde_json::json;
	use tokio::sync::Mutex;

	#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
	pub struct ExamplePromptArgs {
		/// A message to put in the prompt
		pub message: String,
	}

	#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
	pub struct CounterAnalysisArgs {
		/// The target value you're trying to reach
		pub goal: i32,
		/// Preferred strategy: 'fast' or 'careful'
		#[serde(skip_serializing_if = "Option::is_none")]
		pub strategy: Option<String>,
	}

	#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
	pub struct StructRequest {
		pub a: i32,
		pub b: i32,
	}

	#[derive(Clone)]
	pub struct Counter {
		counter: Arc<Mutex<i32>>,
		init_counter: Arc<Mutex<i32>>,
	}

	#[tool_router]
	impl Counter {
		pub fn new(init_counter: Arc<Mutex<i32>>) -> Self {
			Self {
				counter: Arc::new(Mutex::new(0)),
				init_counter,
			}
		}

		fn _create_resource_text(&self, uri: &str, name: &str) -> Resource {
			Resource::new(uri, name.to_string())
		}

		#[tool(description = "Increment the counter by 1")]
		async fn increment(&self) -> Result<CallToolResult, McpError> {
			let mut counter = self.counter.lock().await;
			*counter += 1;
			Ok(CallToolResult::success(vec![ContentBlock::text(
				counter.to_string(),
			)]))
		}

		#[tool(description = "Decrement the counter by 1")]
		async fn decrement(&self) -> Result<CallToolResult, McpError> {
			let mut counter = self.counter.lock().await;
			*counter -= 1;
			Ok(CallToolResult::success(vec![ContentBlock::text(
				counter.to_string(),
			)]))
		}

		#[tool(description = "Get the current counter value")]
		async fn get_value(&self) -> Result<CallToolResult, McpError> {
			let counter = self.counter.lock().await;
			Ok(CallToolResult::success(vec![ContentBlock::text(
				counter.to_string(),
			)]))
		}

		#[tool(description = "Say hello to the client")]
		fn say_hello(&self) -> Result<CallToolResult, McpError> {
			Ok(CallToolResult::success(vec![ContentBlock::text("hello")]))
		}

		#[tool(description = "Repeat what you say")]
		fn echo(&self, Parameters(object): Parameters<JsonObject>) -> Result<CallToolResult, McpError> {
			Ok(CallToolResult::success(vec![ContentBlock::text(
				serde_json::Value::Object(object).to_string(),
			)]))
		}

		#[tool(description = "Calculate the sum of two numbers")]
		fn sum(
			&self,
			Parameters(StructRequest { a, b }): Parameters<StructRequest>,
		) -> Result<CallToolResult, McpError> {
			Ok(CallToolResult::success(vec![ContentBlock::text(
				(a + b).to_string(),
			)]))
		}

		#[tool(description = "Echo HTTP attributes")]
		fn echo_http(&self, rq: RequestContext<RoleServer>) -> Result<CallToolResult, McpError> {
			let ext = rq.extensions.get::<Parts>();
			Ok(CallToolResult::success(vec![ContentBlock::text(
				ext
					.unwrap()
					.headers
					.get("authorization")
					.map(|s| String::from_utf8_lossy(s.as_bytes()))
					.unwrap_or_default(),
			)]))
		}

		#[tool(description = "Get initialize call count")]
		async fn get_init_count(&self) -> Result<CallToolResult, McpError> {
			let init_counter = self.init_counter.lock().await;
			Ok(CallToolResult::success(vec![ContentBlock::text(
				init_counter.to_string(),
			)]))
		}

		#[tool(description = "Ask the client for confirmation before proceeding")]
		async fn elicit(&self, rq: RequestContext<RoleServer>) -> Result<CallToolResult, McpError> {
			// The typed create_elicitation helper is behind a disabled cargo feature;
			// the generic peer request is equivalent on the wire.
			let res = rq
				.peer
				.send_request(ServerRequest::ElicitRequest(ElicitRequest::new(
					ElicitRequestParams::FormElicitationParams {
						meta: None,
						message: "confirm?".to_string(),
						requested_schema: ElicitationSchema::new(Default::default()),
					},
				)))
				.await
				.map_err(|e| McpError::internal_error(e.to_string(), None))?;
			let ClientResult::ElicitResult(res) = res else {
				return Err(McpError::internal_error(
					"unexpected elicitation reply",
					None,
				));
			};
			Ok(CallToolResult::success(vec![ContentBlock::text(
				serde_json::to_string(&res.content).unwrap(),
			)]))
		}
	}

	#[prompt_router]
	impl Counter {
		/// This is an example prompt that takes one required argument, message
		#[prompt(name = "example_prompt")]
		async fn example_prompt(
			&self,
			Parameters(args): Parameters<ExamplePromptArgs>,
			_ctx: RequestContext<RoleServer>,
		) -> Result<Vec<PromptMessage>, McpError> {
			let prompt = format!(
				"This is an example prompt with your message here: '{}'",
				args.message
			);
			Ok(vec![PromptMessage::new_text(Role::User, prompt)])
		}

		/// Analyze the current counter value and suggest next steps
		#[prompt(name = "counter_analysis")]
		async fn counter_analysis(
			&self,
			Parameters(args): Parameters<CounterAnalysisArgs>,
			_ctx: RequestContext<RoleServer>,
		) -> Result<GetPromptResult, McpError> {
			let strategy = args.strategy.unwrap_or_else(|| "careful".to_string());
			let current_value = *self.counter.lock().await;
			let difference = args.goal - current_value;

			let messages = vec![
				PromptMessage::new_text(
					Role::Assistant,
					"I'll analyze the counter situation and suggest the best approach.",
				),
				PromptMessage::new_text(
					Role::User,
					format!(
						"Current counter value: {}\nGoal value: {}\nDifference: {}\nStrategy preference: {}\n\nPlease analyze the situation and suggest the best approach to reach the goal.",
						current_value, args.goal, difference, strategy
					),
				),
			];

			Ok(GetPromptResult::new(messages).with_description(format!(
				"Counter analysis for reaching {} from {}",
				args.goal, current_value
			)))
		}
	}

	#[tool_handler]
	#[prompt_handler]
	impl ServerHandler for Counter {
		fn get_info(&self) -> ServerConfig {
			ServerConfig::new(
				ServerCapabilities::builder()
					.enable_prompts()
					.enable_resources()
					.enable_resources_subscribe()
					.enable_tools()
					.build(),
			)
			.with_protocol_version(ProtocolVersion::V_2025_06_18)
			.with_instructions("This server provides counter tools and prompts.")
		}

		async fn list_resources(
			&self,
			_request: Option<PaginatedRequestParams>,
			_: RequestContext<RoleServer>,
		) -> Result<ListResourcesResult, McpError> {
			Ok(ListResourcesResult {
				resources: vec![
					self._create_resource_text("str:////Users/to/some/path/", "cwd"),
					self._create_resource_text("memo://insights", "memo-name"),
				],
				..Default::default()
			})
		}

		async fn read_resource(
			&self,
			ReadResourceRequestParams { uri, .. }: ReadResourceRequestParams,
			_: RequestContext<RoleServer>,
		) -> Result<ReadResourceResponse, McpError> {
			match uri.as_str() {
				"str:////Users/to/some/path/" => {
					let cwd = "/Users/to/some/path/";
					Ok(ReadResourceResult::new(vec![ResourceContents::text(cwd, uri)]).into())
				},
				"memo://insights" => {
					let memo = "Business Intelligence Memo\n\nAnalysis has revealed 5 key insights ...";
					Ok(ReadResourceResult::new(vec![ResourceContents::text(memo, uri)]).into())
				},
				_ => Err(McpError::resource_not_found(
					"resource_not_found",
					Some(json!({ "uri": uri })),
				)),
			}
		}

		async fn subscribe(
			&self,
			SubscribeRequestParams { uri, .. }: SubscribeRequestParams,
			ctx: RequestContext<RoleServer>,
		) -> Result<(), McpError> {
			match uri.as_str() {
				"str:////Users/to/some/path/" | "memo://insights" => {
					let peer = ctx.peer;
					let notify_uri = uri.clone();
					tokio::spawn(async move {
						let _ = peer
							.notify_resource_updated(ResourceUpdatedNotificationParam::new(notify_uri))
							.await;
					});
					Ok(())
				},
				_ => Err(McpError::resource_not_found(
					"resource_not_found",
					Some(json!({ "uri": uri })),
				)),
			}
		}

		async fn unsubscribe(
			&self,
			UnsubscribeRequestParams { uri, .. }: UnsubscribeRequestParams,
			_: RequestContext<RoleServer>,
		) -> Result<(), McpError> {
			match uri.as_str() {
				"str:////Users/to/some/path/" | "memo://insights" => Ok(()),
				_ => Err(McpError::resource_not_found(
					"resource_not_found",
					Some(json!({ "uri": uri })),
				)),
			}
		}

		async fn list_resource_templates(
			&self,
			_request: Option<PaginatedRequestParams>,
			_: RequestContext<RoleServer>,
		) -> Result<ListResourceTemplatesResult, McpError> {
			Ok(ListResourceTemplatesResult {
				resource_templates: Vec::new(),
				..Default::default()
			})
		}

		async fn initialize(
			&self,
			_request: InitializeRequestParams,
			_: RequestContext<RoleServer>,
		) -> Result<InitializeResult, McpError> {
			let mut init_counter = self.init_counter.lock().await;
			*init_counter += 1;
			Ok(self.get_info())
		}
	}

	/// Serves one tool per page so tests can exercise cursor-following.
	#[derive(Clone)]
	pub struct PagingServer;

	impl ServerHandler for PagingServer {
		fn get_info(&self) -> ServerConfig {
			ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
		}

		async fn list_tools(
			&self,
			request: Option<PaginatedRequestParams>,
			_: RequestContext<RoleServer>,
		) -> Result<ListToolsResult, McpError> {
			let schema = Arc::new(json!({"type": "object"}).as_object().cloned().unwrap());
			match request.and_then(|p| p.cursor).as_deref() {
				None => Ok(ListToolsResult {
					tools: vec![Tool::new("first_page_tool", "page 1", schema)],
					next_cursor: Some("page2".to_string()),
					..Default::default()
				}),
				Some("page2") => Ok(ListToolsResult {
					tools: vec![Tool::new("paged_echo", "page 2", schema)],
					..Default::default()
				}),
				Some(_) => Err(McpError::invalid_params("bad cursor", None)),
			}
		}

		async fn call_tool(
			&self,
			request: CallToolRequestParams,
			_: RequestContext<RoleServer>,
		) -> Result<CallToolResponse, McpError> {
			match request.name.as_ref() {
				"paged_echo" => Ok(CallToolResult::success(vec![ContentBlock::text("paged ok")]).into()),
				"first_page_tool" => Ok(CallToolResult::success(vec![ContentBlock::text("first")]).into()),
				_ => Err(McpError::invalid_params("unknown tool", None)),
			}
		}
	}

	/// Serves two pages of tools with an optional cache hint, counting `tools/list` calls.
	#[derive(Clone)]
	pub struct CachingServer {
		pub hint: Option<(u64, CacheScope)>,
		pub lists: Arc<std::sync::atomic::AtomicUsize>,
	}

	impl ServerHandler for CachingServer {
		fn get_info(&self) -> ServerConfig {
			ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
		}

		async fn list_tools(
			&self,
			request: Option<PaginatedRequestParams>,
			_: RequestContext<RoleServer>,
		) -> Result<ListToolsResult, McpError> {
			self.lists.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
			let schema = Arc::new(json!({"type": "object"}).as_object().cloned().unwrap());
			let result = match request.and_then(|p| p.cursor).as_deref() {
				None => ListToolsResult {
					tools: vec![Tool::new("one", "page 1", schema)],
					next_cursor: Some("page2".to_string()),
					..Default::default()
				},
				Some("page2") => ListToolsResult {
					tools: vec![Tool::new("two", "page 2", schema)],
					..Default::default()
				},
				Some(_) => return Err(McpError::invalid_params("bad cursor", None)),
			};
			Ok(match self.hint {
				Some((ttl, scope)) => result.with_ttl_ms(ttl).with_cache_scope(scope),
				None => result,
			})
		}
	}

	#[derive(Clone)]
	pub struct ToolsOnlyServer {
		pub list_error: McpError,
	}

	impl ServerHandler for ToolsOnlyServer {
		fn get_info(&self) -> ServerConfig {
			ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
		}

		async fn list_tools(
			&self,
			_: Option<PaginatedRequestParams>,
			_: RequestContext<RoleServer>,
		) -> Result<ListToolsResult, McpError> {
			let schema = Arc::new(json!({"type": "object"}).as_object().cloned().unwrap());
			Ok(ListToolsResult {
				tools: vec![Tool::new("tools_only", "tools-only target", schema)],
				..Default::default()
			})
		}

		async fn list_prompts(
			&self,
			_: Option<PaginatedRequestParams>,
			_: RequestContext<RoleServer>,
		) -> Result<ListPromptsResult, McpError> {
			Err(self.list_error.clone())
		}

		async fn list_resources(
			&self,
			_: Option<PaginatedRequestParams>,
			_: RequestContext<RoleServer>,
		) -> Result<ListResourcesResult, McpError> {
			Err(self.list_error.clone())
		}

		async fn list_resource_templates(
			&self,
			_: Option<PaginatedRequestParams>,
			_: RequestContext<RoleServer>,
		) -> Result<ListResourceTemplatesResult, McpError> {
			Err(self.list_error.clone())
		}
	}
}

mod legacymockserver {
	use std::sync::Arc;

	use http::request::Parts;
	use legacy_rmcp as rmcp;
	use rmcp::handler::server::router::prompt::PromptRouter;
	use rmcp::handler::server::router::tool::ToolRouter;
	use rmcp::handler::server::wrapper::Parameters;
	use rmcp::model::*;
	use rmcp::service::RequestContext;
	use rmcp::{
		ErrorData as McpError, RoleServer, ServerHandler, prompt, prompt_handler, prompt_router,
		schemars, tool, tool_handler, tool_router,
	};
	use serde_json::json;
	use tokio::sync::Mutex;

	#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
	pub struct ExamplePromptArgs {
		/// A message to put in the prompt
		pub message: String,
	}

	#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
	pub struct CounterAnalysisArgs {
		/// The target value you're trying to reach
		pub goal: i32,
		/// Preferred strategy: 'fast' or 'careful'
		#[serde(skip_serializing_if = "Option::is_none")]
		pub strategy: Option<String>,
	}

	#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
	pub struct StructRequest {
		pub a: i32,
		pub b: i32,
	}

	#[derive(Clone)]
	pub struct Counter {
		counter: Arc<Mutex<i32>>,
		tool_router: ToolRouter<Counter>,
		prompt_router: PromptRouter<Counter>,
	}

	#[tool_router]
	impl Counter {
		#[allow(dead_code)]
		pub fn new() -> Self {
			Self {
				counter: Arc::new(Mutex::new(0)),
				tool_router: Self::tool_router(),
				prompt_router: Self::prompt_router(),
			}
		}

		fn _create_resource_text(&self, uri: &str, name: &str) -> Resource {
			RawResource::new(uri, name.to_string()).no_annotation()
		}

		#[tool(description = "Increment the counter by 1")]
		async fn increment(&self) -> Result<CallToolResult, McpError> {
			let mut counter = self.counter.lock().await;
			*counter += 1;
			Ok(CallToolResult::success(vec![Content::text(
				counter.to_string(),
			)]))
		}

		#[tool(description = "Decrement the counter by 1")]
		async fn decrement(&self) -> Result<CallToolResult, McpError> {
			let mut counter = self.counter.lock().await;
			*counter -= 1;
			Ok(CallToolResult::success(vec![Content::text(
				counter.to_string(),
			)]))
		}

		#[tool(description = "Get the current counter value")]
		async fn get_value(&self) -> Result<CallToolResult, McpError> {
			let counter = self.counter.lock().await;
			Ok(CallToolResult::success(vec![Content::text(
				counter.to_string(),
			)]))
		}

		#[tool(description = "Say hello to the client")]
		fn say_hello(&self) -> Result<CallToolResult, McpError> {
			Ok(CallToolResult::success(vec![Content::text("hello")]))
		}

		#[tool(description = "Repeat what you say")]
		fn echo(&self, Parameters(object): Parameters<JsonObject>) -> Result<CallToolResult, McpError> {
			Ok(CallToolResult::success(vec![Content::text(
				serde_json::Value::Object(object).to_string(),
			)]))
		}

		#[tool(description = "Calculate the sum of two numbers")]
		fn sum(
			&self,
			Parameters(StructRequest { a, b }): Parameters<StructRequest>,
		) -> Result<CallToolResult, McpError> {
			Ok(CallToolResult::success(vec![Content::text(
				(a + b).to_string(),
			)]))
		}

		#[tool(description = "Echo HTTP attributes")]
		fn echo_http(&self, rq: RequestContext<RoleServer>) -> Result<CallToolResult, McpError> {
			let ext = rq.extensions.get::<Parts>();
			Ok(CallToolResult::success(vec![Content::text(
				ext
					.unwrap()
					.headers
					.get("authorization")
					.map(|s| String::from_utf8_lossy(s.as_bytes()))
					.unwrap_or_default(),
			)]))
		}
	}

	#[prompt_router]
	impl Counter {
		/// This is an example prompt that takes one required argument, message
		#[prompt(name = "example_prompt")]
		async fn example_prompt(
			&self,
			Parameters(args): Parameters<ExamplePromptArgs>,
			_ctx: RequestContext<RoleServer>,
		) -> Result<Vec<PromptMessage>, McpError> {
			let prompt = format!(
				"This is an example prompt with your message here: '{}'",
				args.message
			);
			Ok(vec![PromptMessage::new_text(
				PromptMessageRole::User,
				prompt,
			)])
		}

		/// Analyze the current counter value and suggest next steps
		#[prompt(name = "counter_analysis")]
		async fn counter_analysis(
			&self,
			Parameters(args): Parameters<CounterAnalysisArgs>,
			_ctx: RequestContext<RoleServer>,
		) -> Result<GetPromptResult, McpError> {
			let strategy = args.strategy.unwrap_or_else(|| "careful".to_string());
			let current_value = *self.counter.lock().await;
			let difference = args.goal - current_value;

			let messages = vec![
				PromptMessage::new_text(
					PromptMessageRole::Assistant,
					"I'll analyze the counter situation and suggest the best approach.",
				),
				PromptMessage::new_text(
					PromptMessageRole::User,
					format!(
						"Current counter value: {}\nGoal value: {}\nDifference: {}\nStrategy preference: {}\n\nPlease analyze the situation and suggest the best approach to reach the goal.",
						current_value, args.goal, difference, strategy
					),
				),
			];

			Ok(GetPromptResult {
				description: Some(format!(
					"Counter analysis for reaching {} from {}",
					args.goal, current_value
				)),
				messages,
			})
		}
	}

	#[tool_handler]
	#[prompt_handler]
	impl ServerHandler for Counter {
		fn get_info(&self) -> ServerInfo {
			ServerInfo {
				protocol_version: ProtocolVersion::V_2025_06_18,
				capabilities: ServerCapabilities::builder()
					.enable_prompts()
					.enable_resources()
					.enable_tools()
					.build(),
				server_info: Implementation::from_build_env(),
				instructions: Some("This server provides counter tools and prompts.".to_string()),
			}
		}

		async fn list_resources(
			&self,
			_request: Option<PaginatedRequestParam>,
			_: RequestContext<RoleServer>,
		) -> Result<ListResourcesResult, McpError> {
			Ok(ListResourcesResult {
				resources: vec![
					self._create_resource_text("str:////Users/to/some/path/", "cwd"),
					self._create_resource_text("memo://insights", "memo-name"),
				],
				..Default::default()
			})
		}

		async fn read_resource(
			&self,
			ReadResourceRequestParam { uri }: ReadResourceRequestParam,
			_: RequestContext<RoleServer>,
		) -> Result<ReadResourceResult, McpError> {
			match uri.as_str() {
				"str:////Users/to/some/path/" => {
					let cwd = "/Users/to/some/path/";
					Ok(ReadResourceResult {
						contents: vec![ResourceContents::text(cwd, uri)],
					})
				},
				"memo://insights" => {
					let memo = "Business Intelligence Memo\n\nAnalysis has revealed 5 key insights ...";
					Ok(ReadResourceResult {
						contents: vec![ResourceContents::text(memo, uri)],
					})
				},
				_ => Err(McpError::resource_not_found(
					"resource_not_found",
					Some(json!({ "uri": uri })),
				)),
			}
		}

		async fn list_resource_templates(
			&self,
			_request: Option<PaginatedRequestParam>,
			_: RequestContext<RoleServer>,
		) -> Result<ListResourceTemplatesResult, McpError> {
			Ok(ListResourceTemplatesResult {
				resource_templates: Vec::new(),
				..Default::default()
			})
		}

		async fn initialize(
			&self,
			_request: InitializeRequestParam,
			_: RequestContext<RoleServer>,
		) -> Result<InitializeResult, McpError> {
			Ok(self.get_info())
		}
	}
}
