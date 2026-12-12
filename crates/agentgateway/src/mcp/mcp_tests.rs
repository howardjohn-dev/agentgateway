use std::net::SocketAddr;
use std::sync::Arc;

use agent_core::strng;
use agent_mcp_test::*;
use rmcp::model::{ClientJsonRpcMessage, RequestId};

use crate::http::sessionpersistence::MCPSession;
use crate::mcp::FailureMode;
use crate::mcp::handler::Relay;
use crate::mcp::router::{McpBackendGroup, McpTarget};
use crate::proxy::httpproxy::PolicyClient;

use crate::types::agent::McpServerOverrides;
use crate::*;
#[tokio::test]
async fn stateless_multiplex_delete_session_skips_uninitialized_targets() {
	let mock_a = mock_streamable_http_server(true).await;
	let mock_b = mock_streamable_http_server(true).await;
	let relay = Relay::new_for_request(
		McpBackendGroup {
			targets: vec![
				fake_streamable_target("a", mock_a.addr),
				fake_streamable_target("b", mock_b.addr),
			],
			stateful: false,
			..Default::default()
		},
		empty_mcp_policies(),
		PolicyClient::new(crate::test_helpers::proxy_inputs()),
		&crate::mcp::upstream::IncomingRequestContext::empty(),
	)
	.unwrap();
	let session_manager =
		super::session::SessionManager::new(http::sessionpersistence::Encoder::base64());
	let mut session = session_manager.create_stateless_session(relay);
	let parts = ::http::Request::<()>::builder()
		.method(http::Method::POST)
		.uri("http://localhost/mcp")
		.body(())
		.unwrap()
		.into_parts()
		.0;

	session
		.stateless_send_and_initialize(
			super::upstream::IncomingRequestContext::new(&parts),
			ClientJsonRpcMessage::request(
				rmcp::model::CallToolRequest::new(
					rmcp::model::CallToolRequestParams::new("a_echo").with_arguments(
						serde_json::json!({"hi": "world"})
							.as_object()
							.cloned()
							.unwrap(),
					),
				)
				.into(),
				RequestId::Number(1),
			),
			true,
		)
		.await
		.unwrap();

	let sessions = match http::sessionpersistence::SessionState::decode(
		session.id.as_ref(),
		&http::sessionpersistence::Encoder::base64(),
	)
	.unwrap()
	{
		http::sessionpersistence::SessionState::MCP(state) => state.sessions,
		_ => panic!("expected MCP session state"),
	};
	assert_eq!(sessions.len(), 2);
	assert_eq!(sessions[0].target_name.as_deref(), Some("a"));
	assert!(sessions[0].session.is_some());
	assert_eq!(sessions[1].target_name.as_deref(), Some("b"));
	assert!(sessions[1].session.is_none());

	let response = session.delete_session(parts).await.unwrap();
	assert_eq!(response.status(), http::StatusCode::ACCEPTED);
	assert_eq!(mock_b.init_count().await, 0);
}

#[tokio::test]
async fn upstream_delete_status_handling() {
	use wiremock::matchers::{header, method, path};
	use wiremock::{Mock, ResponseTemplate};

	for (status, expect_ok) in [(200, true), (404, true), (405, true), (500, false)] {
		let upstream = wiremock::MockServer::start().await;
		Mock::given(method("DELETE"))
			.and(path("/mcp"))
			.and(header("mcp-session-id", "upstream-session"))
			.respond_with(ResponseTemplate::new(status))
			.expect(1)
			.mount(&upstream)
			.await;
		let relay = Relay::new_for_request(
			McpBackendGroup {
				targets: vec![fake_streamable_target("a", *upstream.address())],
				stateful: true,
				failure_mode: FailureMode::FailClosed,
				..Default::default()
			},
			empty_mcp_policies(),
			PolicyClient::new(crate::test_helpers::proxy_inputs()),
			&crate::mcp::upstream::IncomingRequestContext::empty(),
		)
		.unwrap();
		relay
			.upstreams
			.get("a")
			.unwrap()
			.set_session_id(Some("upstream-session"), None);

		let result = relay
			.send_fanout_deletion(crate::mcp::upstream::IncomingRequestContext::empty())
			.await;
		assert_eq!(result.is_ok(), expect_ok, "DELETE answered with {status}");
	}
}

#[tokio::test]
async fn test_zero_targets_fail_closed() {
	let backend = McpBackendGroup {
		targets: vec![],
		..Default::default()
	};
	let client = PolicyClient::new(crate::test_helpers::proxy_inputs());
	let ctx = crate::mcp::upstream::IncomingRequestContext::empty();
	let err =
		crate::mcp::upstream::UpstreamGroup::new_for_request(client, backend, &ctx, None).unwrap_err();
	assert!(matches!(err, crate::mcp::Error::NoBackends));
}

#[tokio::test]
async fn test_zero_targets_fail_open() {
	let backend = McpBackendGroup {
		targets: vec![],
		failure_mode: FailureMode::FailOpen,
		..Default::default()
	};
	let client = PolicyClient::new(crate::test_helpers::proxy_inputs());
	let ctx = crate::mcp::upstream::IncomingRequestContext::empty();
	crate::mcp::upstream::UpstreamGroup::new_for_request(client, backend, &ctx, None).unwrap();
}

#[tokio::test]
async fn test_setup_partial_success_fail_open() {
	// Test skipping failed stdio targets
	let backend = McpBackendGroup {
		targets: vec![
			Arc::new(McpTarget {
				name: "bad".into(),
				condition: None,
				spec: crate::types::agent::McpTargetSpec::Stdio {
					cmd: "this-binary-does-not-exist-agentgateway-test".into(),
					args: vec![],
					env: Default::default(),
					clear_env: false,
				},
				backend_policies: Default::default(),
				list_cache: Default::default(),
				backend: None,
			}),
			Arc::new(McpTarget {
				name: "ok".into(),
				condition: None,
				spec: crate::types::agent::McpTargetSpec::Stdio {
					cmd: "cat".into(),
					args: vec![],
					env: Default::default(),
					clear_env: false,
				},
				backend_policies: Default::default(),
				list_cache: Default::default(),
				backend: None,
			}),
		],
		stateful: false,
		failure_mode: FailureMode::FailOpen,
		..Default::default()
	};
	let client = PolicyClient::new(crate::test_helpers::proxy_inputs());
	let ctx = crate::mcp::upstream::IncomingRequestContext::empty();
	let group =
		crate::mcp::upstream::UpstreamGroup::new_for_request(client, backend, &ctx, None).unwrap();
	assert_eq!(group.size(), 1);
}

#[tokio::test]
async fn test_all_targets_fail_open_still_errors() {
	let backend = McpBackendGroup {
		targets: vec![
			Arc::new(McpTarget {
				name: "bad-1".into(),
				condition: None,
				spec: crate::types::agent::McpTargetSpec::Stdio {
					cmd: "this-binary-does-not-exist-agentgateway-test-1".into(),
					args: vec![],
					env: Default::default(),
					clear_env: false,
				},
				backend_policies: Default::default(),
				list_cache: Default::default(),
				backend: None,
			}),
			Arc::new(McpTarget {
				name: "bad-2".into(),
				condition: None,
				spec: crate::types::agent::McpTargetSpec::Stdio {
					cmd: "this-binary-does-not-exist-agentgateway-test-2".into(),
					args: vec![],
					env: Default::default(),
					clear_env: false,
				},
				backend_policies: Default::default(),
				list_cache: Default::default(),
				backend: None,
			}),
		],
		stateful: false,
		failure_mode: FailureMode::FailOpen,
		..Default::default()
	};
	let client = PolicyClient::new(crate::test_helpers::proxy_inputs());
	let ctx = crate::mcp::upstream::IncomingRequestContext::empty();
	let err =
		crate::mcp::upstream::UpstreamGroup::new_for_request(client, backend, &ctx, None).unwrap_err();
	assert!(matches!(err, crate::mcp::Error::NoBackends));
}

fn fake_streamable_target(name: &str, addr: SocketAddr) -> Arc<McpTarget> {
	Arc::new(McpTarget {
		name: name.into(),
		condition: None,
		spec: crate::types::agent::McpTargetSpec::Mcp(crate::types::agent::StreamableHTTPTargetSpec {
			backend: crate::types::agent::SimpleBackendReference::Backend(strng::format!(
				"/unused-{name}"
			)),
			path: "/mcp".to_string(),
		}),
		backend_policies: Default::default(),
		list_cache: Default::default(),
		backend: Some(crate::types::agent::SimpleBackend::Opaque(
			crate::types::agent::ResourceName::new(strng::format!("backend-{name}"), "".into()),
			crate::types::agent::Target::Address(addr),
		)),
	})
}

fn fake_sse_target(name: &str, addr: SocketAddr) -> Arc<McpTarget> {
	Arc::new(McpTarget {
		name: name.into(),
		condition: None,
		spec: crate::types::agent::McpTargetSpec::Sse(crate::types::agent::SseTargetSpec {
			backend: crate::types::agent::SimpleBackendReference::Backend(strng::format!(
				"/unused-{name}"
			)),
			path: "/sse".to_string(),
		}),
		backend_policies: Default::default(),
		list_cache: Default::default(),
		backend: Some(crate::types::agent::SimpleBackend::Opaque(
			crate::types::agent::ResourceName::new(strng::format!("backend-{name}"), "".into()),
			crate::types::agent::Target::Address(addr),
		)),
	})
}

fn fake_openapi_target(name: &str, addr: SocketAddr) -> Arc<McpTarget> {
	Arc::new(McpTarget {
		name: name.into(),
		condition: None,
		spec: crate::types::agent::McpTargetSpec::OpenAPI(crate::types::agent::OpenAPITarget {
			backend: crate::types::agent::SimpleBackendReference::Backend(strng::format!(
				"/unused-{name}"
			)),
			tools: Vec::new().into(),
			prefix: String::new(),
		}),
		backend_policies: Default::default(),
		list_cache: Default::default(),
		backend: Some(crate::types::agent::SimpleBackend::Opaque(
			crate::types::agent::ResourceName::new(strng::format!("backend-{name}"), "".into()),
			crate::types::agent::Target::Address(addr),
		)),
	})
}

fn fake_stdio_target(name: &str) -> Arc<McpTarget> {
	Arc::new(McpTarget {
		name: name.into(),
		condition: None,
		spec: crate::types::agent::McpTargetSpec::Stdio {
			cmd: "cat".into(),
			args: vec![],
			env: Default::default(),
			clear_env: false,
		},
		backend_policies: Default::default(),
		list_cache: Default::default(),
		backend: None,
	})
}

fn empty_mcp_policies() -> crate::mcp::McpAuthorizationSet {
	crate::mcp::McpAuthorizationSet::new(crate::http::authorization::RuleSets::from(Vec::new()))
}

fn empty_cel() -> crate::mcp::rbac::CelExecWrapper {
	crate::mcp::upstream::IncomingRequestContext::empty().into()
}

fn persisted_session(
	target_name: &str,
	session: &str,
	backend: SocketAddr,
) -> http::sessionpersistence::MCPSession {
	http::sessionpersistence::MCPSession {
		target_name: Some(target_name.to_string()),
		session: Some(session.to_string()),
		backend: Some(backend),
	}
}

fn persisted_stateless_session(
	target_name: &str,
	backend: SocketAddr,
) -> http::sessionpersistence::MCPSession {
	http::sessionpersistence::MCPSession {
		target_name: Some(target_name.to_string()),
		session: None,
		backend: Some(backend),
	}
}

#[test]
fn test_openapi_targets_emit_stateless_session_state() {
	let relay = Relay::new_for_request(
		McpBackendGroup {
			targets: vec![fake_openapi_target(
				"openapi",
				SocketAddr::from(([127, 0, 0, 1], 30031)),
			)],
			..Default::default()
		},
		empty_mcp_policies(),
		PolicyClient::new(crate::test_helpers::proxy_inputs()),
		&crate::mcp::upstream::IncomingRequestContext::empty(),
	)
	.unwrap();

	let sessions = relay
		.get_sessions()
		.expect("OpenAPI should support stateless sessions");
	assert_eq!(
		sessions,
		vec![MCPSession {
			target_name: Some("openapi".to_string()),
			session: None,
			backend: None,
		}]
	);

	let pinned = SocketAddr::from(([127, 0, 0, 1], 31031));
	relay
		.set_sessions(vec![persisted_stateless_session("openapi", pinned)])
		.unwrap();

	let sessions = relay
		.get_sessions()
		.expect("OpenAPI session state should still be available");
	assert_eq!(
		sessions,
		vec![MCPSession {
			target_name: Some("openapi".to_string()),
			session: None,
			backend: Some(pinned),
		}]
	);
}

#[test]
fn test_sse_targets_emit_stateless_session_state() {
	let relay = Relay::new_for_request(
		McpBackendGroup {
			targets: vec![fake_sse_target(
				"sse",
				SocketAddr::from(([127, 0, 0, 1], 30032)),
			)],
			..Default::default()
		},
		empty_mcp_policies(),
		PolicyClient::new(crate::test_helpers::proxy_inputs()),
		&crate::mcp::upstream::IncomingRequestContext::empty(),
	)
	.unwrap();

	let sessions = relay
		.get_sessions()
		.expect("SSE should support stateless sessions");
	assert_eq!(
		sessions,
		vec![MCPSession {
			target_name: Some("sse".to_string()),
			session: None,
			backend: None,
		}]
	);

	let pinned = SocketAddr::from(([127, 0, 0, 1], 31032));
	relay
		.set_sessions(vec![persisted_stateless_session("sse", pinned)])
		.unwrap();

	let sessions = relay
		.get_sessions()
		.expect("SSE session state should still be available");
	assert_eq!(
		sessions,
		vec![MCPSession {
			target_name: Some("sse".to_string()),
			session: None,
			backend: Some(pinned),
		}]
	);
}

#[tokio::test]
async fn test_stdio_targets_remain_non_stateless() {
	let relay = Relay::new_for_request(
		McpBackendGroup {
			targets: vec![fake_stdio_target("stdio")],
			stateful: false,
			..Default::default()
		},
		empty_mcp_policies(),
		PolicyClient::new(crate::test_helpers::proxy_inputs()),
		&crate::mcp::upstream::IncomingRequestContext::empty(),
	)
	.unwrap();

	assert!(relay.get_sessions().is_none());
}

#[tokio::test]
async fn test_fanout_deletion_fail_open_skips_failed_upstreams() {
	let good = mock_streamable_http_server(true).await;
	let bad_addr = SocketAddr::from(([127, 0, 0, 1], 31999));
	let relay = Relay::new_for_request(
		McpBackendGroup {
			targets: vec![
				fake_streamable_target("good", good.addr),
				fake_streamable_target("bad", bad_addr),
			],
			stateful: true,
			failure_mode: FailureMode::FailOpen,
			..Default::default()
		},
		empty_mcp_policies(),
		PolicyClient::new(crate::test_helpers::proxy_inputs()),
		&crate::mcp::upstream::IncomingRequestContext::empty(),
	)
	.unwrap();

	relay
		.set_sessions(vec![
			persisted_session("good", "session-good", good.addr),
			persisted_session("bad", "session-bad", bad_addr),
		])
		.unwrap();

	let response = relay
		.send_fanout_deletion(crate::mcp::upstream::IncomingRequestContext::empty())
		.await
		.unwrap();

	assert_eq!(response.status(), http::StatusCode::ACCEPTED);
}

#[test]
fn test_set_sessions_matches_by_target_name() {
	let relay = Relay::new_for_request(
		McpBackendGroup {
			targets: vec![
				fake_streamable_target("alpha", SocketAddr::from(([127, 0, 0, 1], 30001))),
				fake_streamable_target("beta", SocketAddr::from(([127, 0, 0, 1], 30002))),
			],
			..Default::default()
		},
		empty_mcp_policies(),
		PolicyClient::new(crate::test_helpers::proxy_inputs()),
		&crate::mcp::upstream::IncomingRequestContext::empty(),
	)
	.unwrap();

	relay
		.set_sessions(vec![
			persisted_session(
				"beta",
				"session-beta",
				SocketAddr::from(([127, 0, 0, 1], 31002)),
			),
			persisted_session(
				"alpha",
				"session-alpha",
				SocketAddr::from(([127, 0, 0, 1], 31001)),
			),
		])
		.unwrap();

	let sessions = relay.get_sessions().unwrap();
	assert_eq!(sessions.len(), 2);
	assert_eq!(sessions[0].target_name.as_deref(), Some("alpha"));
	assert_eq!(sessions[0].session.as_deref(), Some("session-alpha"));
	assert_eq!(
		sessions[0].backend,
		Some(SocketAddr::from(([127, 0, 0, 1], 31001)))
	);
	assert_eq!(sessions[1].target_name.as_deref(), Some("beta"));
	assert_eq!(sessions[1].session.as_deref(), Some("session-beta"));
	assert_eq!(
		sessions[1].backend,
		Some(SocketAddr::from(([127, 0, 0, 1], 31002)))
	);
}

#[test]
fn test_set_sessions_rejects_mismatched_target_set() {
	let relay = Relay::new_for_request(
		McpBackendGroup {
			targets: vec![
				fake_streamable_target("alpha", SocketAddr::from(([127, 0, 0, 1], 30011))),
				fake_streamable_target("beta", SocketAddr::from(([127, 0, 0, 1], 30012))),
			],
			..Default::default()
		},
		empty_mcp_policies(),
		PolicyClient::new(crate::test_helpers::proxy_inputs()),
		&crate::mcp::upstream::IncomingRequestContext::empty(),
	)
	.unwrap();

	let err = relay
		.set_sessions(vec![
			persisted_session(
				"beta",
				"session-beta",
				SocketAddr::from(([127, 0, 0, 1], 32012)),
			),
			persisted_session(
				"gamma",
				"session-gamma",
				SocketAddr::from(([127, 0, 0, 1], 32013)),
			),
		])
		.unwrap_err();

	assert!(
		err
			.to_string()
			.contains("missing persisted session for target alpha")
	);
}

#[test]
fn test_merge_initialize_merges_upstream_instructions_when_multiplexing() {
	use rmcp::model::{
		Implementation, InitializeResult, ProtocolVersion, ServerCapabilities, ServerResult,
	};

	let relay = Relay::new_for_request(
		McpBackendGroup {
			targets: vec![
				fake_streamable_target("alpha", SocketAddr::from(([127, 0, 0, 1], 30101))),
				fake_streamable_target("beta", SocketAddr::from(([127, 0, 0, 1], 30102))),
			],
			..Default::default()
		},
		empty_mcp_policies(),
		PolicyClient::new(crate::test_helpers::proxy_inputs()),
		&crate::mcp::upstream::IncomingRequestContext::empty(),
	)
	.unwrap();

	let merge_fn = relay.merge_initialize(ProtocolVersion::V_2025_06_18, true);

	let results: Vec<(Strng, ServerResult)> = vec![
		(
			"alpha".into(),
			ServerResult::InitializeResult(
				InitializeResult::new(ServerCapabilities::default())
					.with_protocol_version(ProtocolVersion::V_2025_06_18)
					.with_server_info(Implementation::new("alpha-server", "1.0"))
					.with_instructions("Alpha server: handles data processing."),
			),
		),
		(
			"beta".into(),
			ServerResult::InitializeResult(
				InitializeResult::new(ServerCapabilities::default())
					.with_protocol_version(ProtocolVersion::V_2025_06_18)
					.with_server_info(Implementation::new("beta-server", "1.0"))
					.with_instructions("Beta server: handles notifications."),
			),
		),
	];

	let result = merge_fn(results, &empty_cel()).unwrap();
	let info = match result {
		ServerResult::InitializeResult(ir) => ir,
		other => panic!("expected InitializeResult, got: {:?}", other),
	};

	let instructions = info.instructions.expect("instructions should be present");
	assert!(
		instructions.contains("Alpha server: handles data processing."),
		"merged instructions should contain alpha's instructions, got: {instructions}"
	);
	assert!(
		instructions.contains("Beta server: handles notifications."),
		"merged instructions should contain beta's instructions, got: {instructions}"
	);
	assert!(
		instructions.contains("[alpha]"),
		"merged instructions should label alpha's section, got: {instructions}"
	);
	assert!(
		instructions.contains("[beta]"),
		"merged instructions should label beta's section, got: {instructions}"
	);
	assert!(
		instructions.contains("gateway"),
		"merged instructions should contain gateway preamble, got: {instructions}"
	);
}

#[test]
fn test_merge_initialize_no_instructions_when_multiplexing() {
	use rmcp::model::{
		Implementation, InitializeResult, ProtocolVersion, ServerCapabilities, ServerResult,
	};

	let relay = Relay::new_for_request(
		McpBackendGroup {
			targets: vec![fake_streamable_target(
				"alpha",
				SocketAddr::from(([127, 0, 0, 1], 30103)),
			)],
			..Default::default()
		},
		empty_mcp_policies(),
		PolicyClient::new(crate::test_helpers::proxy_inputs()),
		&crate::mcp::upstream::IncomingRequestContext::empty(),
	)
	.unwrap();

	let merge_fn = relay.merge_initialize(ProtocolVersion::V_2025_06_18, true);

	let results: Vec<(Strng, ServerResult)> = vec![(
		"alpha".into(),
		ServerResult::InitializeResult(
			InitializeResult::new(ServerCapabilities::default())
				.with_protocol_version(ProtocolVersion::V_2025_06_18)
				.with_server_info(Implementation::new("alpha-server", "1.0")),
		),
	)];

	let result = merge_fn(results, &empty_cel()).unwrap();
	let info = match result {
		ServerResult::InitializeResult(ir) => ir,
		other => panic!("expected InitializeResult, got: {:?}", other),
	};

	let instructions = info.instructions.expect("instructions should be present");
	// When no upstream provides instructions, only the gateway preamble should be present
	assert!(
		instructions.contains("gateway"),
		"should contain gateway preamble, got: {instructions}"
	);
	assert!(
		!instructions.contains("[alpha]"),
		"should not contain server sections when no instructions provided, got: {instructions}"
	);
}

#[test]
fn test_mcp_server_overrides_validate_requires_name_and_version_together() {
	let name_only = McpServerOverrides {
		name: Some("custom-gateway".into()),
		version: None,
		title: None,
		instructions: None,
	};
	assert!(name_only.validate().is_err());

	let version_only = McpServerOverrides {
		name: None,
		version: Some("9.9.9".into()),
		title: None,
		instructions: None,
	};
	assert!(version_only.validate().is_err());

	let both_set = McpServerOverrides {
		name: Some("custom-gateway".into()),
		version: Some("9.9.9".into()),
		title: None,
		instructions: None,
	};
	assert!(both_set.validate().is_ok());

	let both_unset = McpServerOverrides {
		name: None,
		version: None,
		title: Some("Custom Title".into()),
		instructions: Some("Custom gateway preamble.".into()),
	};
	assert!(both_unset.validate().is_ok());
}

#[test]
fn test_merge_initialize_uses_title_override_when_multiplexing() {
	use agent_core::version::BuildInfo;
	use rmcp::model::{
		Implementation, InitializeResult, ProtocolVersion, ServerCapabilities, ServerResult,
	};

	let relay = Relay::new_for_request(
		McpBackendGroup {
			targets: vec![fake_streamable_target(
				"alpha",
				SocketAddr::from(([127, 0, 0, 1], 30117)),
			)],
			server: Some(McpServerOverrides {
				name: None,
				version: None,
				title: Some("Custom Title".into()),
				instructions: None,
			}),
			..Default::default()
		},
		empty_mcp_policies(),
		PolicyClient::new(crate::test_helpers::proxy_inputs()),
		&crate::mcp::upstream::IncomingRequestContext::empty(),
	)
	.unwrap();

	let merge_fn = relay.merge_initialize(ProtocolVersion::V_2025_06_18, true);

	let results: Vec<(Strng, ServerResult)> = vec![(
		"alpha".into(),
		ServerResult::InitializeResult(
			InitializeResult::new(ServerCapabilities::default())
				.with_protocol_version(ProtocolVersion::V_2025_06_18)
				.with_server_info(Implementation::new("alpha-server", "1.0")),
		),
	)];

	let result = merge_fn(results, &empty_cel()).unwrap();
	let info = match result {
		ServerResult::InitializeResult(ir) => ir,
		other => panic!("expected InitializeResult, got: {:?}", other),
	};

	// Title is overridden; name, version and instructions preamble keep their defaults.
	assert_eq!(info.server_info.name, "agentgateway");
	assert_eq!(
		info.server_info.version,
		BuildInfo::new().version.to_string()
	);
	assert_eq!(
		info.server_info.title.as_deref(),
		Some("Custom Title"),
		"title override should be applied"
	);
	let instructions = info.instructions.expect("instructions should be present");
	assert_eq!(
		instructions,
		Relay::DEFAULT_GATEWAY_PREAMBLE,
		"unset instructions override should keep the default preamble, got: {instructions}"
	);
}

#[test]
fn test_merge_initialize_uses_full_override_when_multiplexing() {
	use rmcp::model::{
		Implementation, InitializeResult, ProtocolVersion, ServerCapabilities, ServerResult,
	};

	let relay = Relay::new_for_request(
		McpBackendGroup {
			targets: vec![fake_streamable_target(
				"alpha",
				SocketAddr::from(([127, 0, 0, 1], 30118)),
			)],
			server: Some(McpServerOverrides {
				name: Some("custom-gateway".into()),
				version: Some("9.9.9".into()),
				title: Some("Custom Title".into()),
				instructions: Some("Custom gateway preamble.".into()),
			}),
			..Default::default()
		},
		empty_mcp_policies(),
		PolicyClient::new(crate::test_helpers::proxy_inputs()),
		&crate::mcp::upstream::IncomingRequestContext::empty(),
	)
	.unwrap();

	let merge_fn = relay.merge_initialize(ProtocolVersion::V_2025_06_18, true);

	let results: Vec<(Strng, ServerResult)> = vec![(
		"alpha".into(),
		ServerResult::InitializeResult(
			InitializeResult::new(ServerCapabilities::default())
				.with_protocol_version(ProtocolVersion::V_2025_06_18)
				.with_server_info(Implementation::new("alpha-server", "1.0"))
				.with_instructions("Alpha server instructions."),
		),
	)];

	let result = merge_fn(results, &empty_cel()).unwrap();
	let info = match result {
		ServerResult::InitializeResult(ir) => ir,
		other => panic!("expected InitializeResult, got: {:?}", other),
	};

	assert_eq!(info.server_info.name, "custom-gateway");
	assert_eq!(info.server_info.version, "9.9.9");
	assert_eq!(info.server_info.title.as_deref(), Some("Custom Title"));
	let instructions = info.instructions.expect("instructions should be present");
	assert!(instructions.starts_with("Custom gateway preamble."));
	assert!(instructions.contains("Alpha server instructions."));
	assert!(
		!instructions.contains(Relay::DEFAULT_GATEWAY_PREAMBLE),
		"default preamble text must not leak through when overridden, got: {instructions}"
	);
}

#[test]
fn test_merge_discover_uses_full_override_when_multiplexing() {
	use rmcp::model::{
		DiscoverResult, Implementation, ProtocolVersion, ServerCapabilities, ServerResult,
	};

	let relay = Relay::new_for_request(
		McpBackendGroup {
			targets: vec![
				fake_streamable_target("alpha", SocketAddr::from(([127, 0, 0, 1], 30119))),
				fake_streamable_target("beta", SocketAddr::from(([127, 0, 0, 1], 30120))),
			],
			server: Some(McpServerOverrides {
				name: Some("custom-gateway".into()),
				version: Some("9.9.9".into()),
				title: None,
				instructions: Some("Custom gateway preamble.".into()),
			}),
			..Default::default()
		},
		empty_mcp_policies(),
		PolicyClient::new(crate::test_helpers::proxy_inputs()),
		&crate::mcp::upstream::IncomingRequestContext::empty(),
	)
	.unwrap();

	let discover_merge = relay.merge_discover(true);
	let results: Vec<(Strng, ServerResult)> = vec![
		(
			"alpha".into(),
			ServerResult::DiscoverResult({
				let mut dr = DiscoverResult::new(
					ProtocolVersion::KNOWN_VERSIONS.to_vec(),
					ServerCapabilities::default(),
				)
				.with_server_info(Implementation::new("alpha-server", "1.0"));
				dr.instructions = Some("Alpha guidance.".to_string());
				dr
			}),
		),
		(
			"beta".into(),
			ServerResult::DiscoverResult(
				DiscoverResult::new(
					ProtocolVersion::KNOWN_VERSIONS.to_vec(),
					ServerCapabilities::default(),
				)
				.with_server_info(Implementation::new("beta-server", "1.0")),
			),
		),
	];

	let result = discover_merge(results, &empty_cel()).unwrap();
	let discover = match result {
		ServerResult::DiscoverResult(dr) => dr,
		other => panic!("expected DiscoverResult, got: {:?}", other),
	};

	let server_info = discover
		.server_info()
		.expect("server_info should be present");
	assert_eq!(server_info.name, "custom-gateway");
	assert_eq!(server_info.version, "9.9.9");
	let instructions = discover
		.instructions
		.expect("instructions should be present");
	assert!(instructions.starts_with("Custom gateway preamble."));
	assert!(instructions.contains("[alpha]\nAlpha guidance."));
	assert!(
		!instructions.contains(Relay::DEFAULT_GATEWAY_PREAMBLE),
		"default preamble text must not leak through when overridden, got: {instructions}"
	);
}

#[test]
fn test_merge_initialize_forwards_single_backend_without_multiplexing() {
	use rmcp::model::{
		Implementation, InitializeResult, ProtocolVersion, ServerCapabilities, ServerResult,
	};

	let relay = Relay::new_for_request(
		McpBackendGroup {
			targets: vec![fake_streamable_target(
				"solo",
				SocketAddr::from(([127, 0, 0, 1], 30104)),
			)],
			..Default::default()
		},
		empty_mcp_policies(),
		PolicyClient::new(crate::test_helpers::proxy_inputs()),
		&crate::mcp::upstream::IncomingRequestContext::empty(),
	)
	.unwrap();

	let merge_fn = relay.merge_initialize(ProtocolVersion::V_2025_06_18, false);

	let results: Vec<(Strng, ServerResult)> = vec![(
		"solo".into(),
		ServerResult::InitializeResult(
			InitializeResult::new(ServerCapabilities::default())
				.with_protocol_version(ProtocolVersion::V_2025_06_18)
				.with_server_info(Implementation::new("solo-server", "1.0"))
				.with_instructions("Solo server instructions."),
		),
	)];

	let result = merge_fn(results, &empty_cel()).unwrap();
	let info = match result {
		ServerResult::InitializeResult(ir) => ir,
		other => panic!("expected InitializeResult, got: {:?}", other),
	};

	// Non-multiplexing should forward the upstream's instructions directly
	assert_eq!(
		info.instructions.as_deref(),
		Some("Solo server instructions."),
		"non-multiplexing should forward upstream instructions unchanged"
	);
	assert_eq!(info.server_info.name, "solo-server");
}

fn extension_caps(entries: &[(&str, serde_json::Value)]) -> rmcp::model::ExtensionCapabilities {
	entries
		.iter()
		.map(|(k, v)| (k.to_string(), v.as_object().cloned().unwrap()))
		.collect()
}

#[test]
fn test_merge_discover_unions_extensions_recorded_at_initialize() {
	use rmcp::model::{
		DiscoverResult, Implementation, InitializeResult, ProtocolVersion, ServerCapabilities,
		ServerResult,
	};

	let relay = Relay::new_for_request(
		McpBackendGroup {
			targets: vec![
				fake_streamable_target("legacy", SocketAddr::from(([127, 0, 0, 1], 30112))),
				fake_streamable_target("modern", SocketAddr::from(([127, 0, 0, 1], 30113))),
			],
			..Default::default()
		},
		empty_mcp_policies(),
		PolicyClient::new(crate::test_helpers::proxy_inputs()),
		&crate::mcp::upstream::IncomingRequestContext::empty(),
	)
	.unwrap();

	// The legacy target declares its extensions in its initialize result only
	// (it never answers server/discover); merging the initialize records them.
	let mut legacy_caps = ServerCapabilities::default();
	legacy_caps.extensions = Some(extension_caps(&[(
		"io.modelcontextprotocol/ui",
		serde_json::json!({"mimeTypes": ["text/html;profile=mcp-app"]}),
	)]));
	let init_merge = relay.merge_initialize(ProtocolVersion::V_2025_06_18, true);
	init_merge(
		vec![(
			"legacy".into(),
			ServerResult::InitializeResult(
				InitializeResult::new(legacy_caps)
					.with_protocol_version(ProtocolVersion::V_2025_06_18)
					.with_server_info(Implementation::new("legacy-server", "1.0")),
			),
		)],
		&empty_cel(),
	)
	.unwrap();

	// A discover fanout where only the modern target answered must still
	// advertise the legacy target's extensions.
	let mut modern_caps = ServerCapabilities::default();
	modern_caps.extensions = Some(extension_caps(&[
		("example.com/other", serde_json::json!({})),
		(
			rmcp::model::SKILLS_EXTENSION_ID,
			serde_json::json!({"directoryRead": true}),
		),
	]));
	let discover_merge = relay.merge_discover(true);
	let result = discover_merge(
		vec![(
			"modern".into(),
			ServerResult::DiscoverResult(
				DiscoverResult::new(ProtocolVersion::KNOWN_VERSIONS.to_vec(), modern_caps)
					.with_server_info(Implementation::new("modern-server", "1.0")),
			),
		)],
		&empty_cel(),
	)
	.unwrap();
	let discover = match result {
		ServerResult::DiscoverResult(dr) => dr,
		other => panic!("expected DiscoverResult, got: {:?}", other),
	};
	let extensions = discover
		.capabilities
		.extensions
		.expect("merged discover should advertise extensions");
	assert!(
		extensions.contains_key("io.modelcontextprotocol/ui"),
		"discover must include extensions recorded from the legacy target's initialize"
	);
	assert!(extensions.contains_key("example.com/other"));
	assert_eq!(
		extensions[rmcp::model::SKILLS_EXTENSION_ID]["directoryRead"],
		true
	);
}

#[test]
fn test_parse_resource_uri_ui_scheme() {
	let relay = Relay::new_for_request(
		McpBackendGroup {
			targets: vec![
				fake_streamable_target("alpha", SocketAddr::from(([127, 0, 0, 1], 30109))),
				fake_streamable_target("beta", SocketAddr::from(([127, 0, 0, 1], 30110))),
			],
			..Default::default()
		},
		empty_mcp_policies(),
		PolicyClient::new(crate::test_helpers::proxy_inputs()),
		&crate::mcp::upstream::IncomingRequestContext::empty(),
	)
	.unwrap();

	// ui:// resolves to its target; non-ui keeps the target+scheme:// form.
	assert_eq!(
		relay
			.parse_resource_uri("ui://alpha+weather/dashboard.html")
			.unwrap(),
		("alpha", "ui://weather/dashboard.html".to_string())
	);
	assert_eq!(
		relay.parse_resource_uri("beta+memo://insights").unwrap(),
		("beta", "memo://insights".to_string())
	);
	// Unknown target is rejected; ui:// validity itself is covered by apps unit tests.
	assert!(
		relay
			.parse_resource_uri("ui://unknown+weather/dash.html")
			.is_err()
	);
	// A ui:// URI must not be smuggled through the generic service+scheme namespace.
	assert!(
		relay
			.parse_resource_uri("alpha+ui://weather/dash.html")
			.is_err()
	);
}

#[tokio::test]
async fn test_runtime_fanout_fail_open() {
	use futures_util::StreamExt;
	use rmcp::model::{ListToolsResult, RequestId, ServerJsonRpcMessage};

	use crate::mcp::mergestream::{MergeStream, Messages};

	let ok_msg = ServerJsonRpcMessage::response(
		rmcp::model::ServerResult::ListToolsResult(ListToolsResult {
			tools: vec![],
			..Default::default()
		}),
		RequestId::Number(1),
	);
	let ok_stream = Messages::from(ok_msg);
	let err_stream = Messages::from(Err(crate::mcp::ClientError::new(anyhow::anyhow!(
		"bad upstream"
	))));

	let streams = vec![("ok".into(), ok_stream), ("bad".into(), err_stream)];

	let merge = Box::new(
		|results: Vec<(Strng, rmcp::model::ServerResult)>, _cel: &_| {
			// Just return the first one for simplicity in this test
			Ok(results.into_iter().next().unwrap().1)
		},
	);

	let mut ms = MergeStream::new(
		streams,
		RequestId::Number(1),
		merge,
		empty_cel(),
		FailureMode::FailOpen,
		false,
	);

	let res = ms.next().await;
	assert!(res.is_some());
	let res = res.unwrap();
	assert!(
		res.is_ok(),
		"expected success with FailOpen even if one upstream errors: {:?}",
		res.err()
	);
}

#[tokio::test]
async fn test_runtime_fanout_fail_open_skips_jsonrpc_error_frames() {
	use futures_util::StreamExt;
	use rmcp::model::{ErrorData, ListToolsResult, RequestId, ServerJsonRpcMessage};

	use crate::mcp::mergestream::{MergeStream, Messages};

	let ok_msg = ServerJsonRpcMessage::response(
		rmcp::model::ServerResult::ListToolsResult(ListToolsResult {
			tools: vec![],
			..Default::default()
		}),
		RequestId::Number(1),
	);
	let ok_stream = Messages::from(ok_msg);
	let err_stream = Messages::from(Ok(ServerJsonRpcMessage::error(
		ErrorData::internal_error("failed to unmarshal response: no result in response", None),
		Some(RequestId::Number(1)),
	)));

	let streams = vec![("ok".into(), ok_stream), ("bad".into(), err_stream)];

	let merge = Box::new(
		|results: Vec<(Strng, rmcp::model::ServerResult)>, _cel: &_| {
			assert_eq!(results.len(), 1);
			Ok(results.into_iter().next().unwrap().1)
		},
	);

	let mut ms = MergeStream::new(
		streams,
		RequestId::Number(1),
		merge,
		empty_cel(),
		FailureMode::FailOpen,
		false,
	);

	let res = ms.next().await;
	assert!(res.is_some());
	let res = res.unwrap();
	assert!(
		res.is_ok(),
		"expected merged success with FailOpen when one upstream returns a JSON-RPC error frame: {:?}",
		res.err()
	);
}

#[tokio::test]
async fn test_runtime_fanout_fail_open_surfaces_invalid_params_discovery_rejection() {
	use futures_util::StreamExt;
	use rmcp::model::{ErrorData, ListToolsResult, RequestId, ServerJsonRpcMessage};

	use crate::mcp::mergestream::{MergeStream, Messages};

	let ok_msg = ServerJsonRpcMessage::response(
		rmcp::model::ServerResult::ListToolsResult(ListToolsResult::default()),
		RequestId::Number(1),
	);
	// Python SDK servers reject unknown methods such as `server/discover` with -32602.
	let err_stream = Messages::from(Ok(ServerJsonRpcMessage::error(
		ErrorData::invalid_params("Invalid request parameters", None),
		Some(RequestId::Number(1)),
	)));

	let streams = vec![
		("ok".into(), Messages::from(ok_msg)),
		("python".into(), err_stream),
	];

	let merge = Box::new(
		|results: Vec<(Strng, rmcp::model::ServerResult)>, _cel: &_| {
			Ok(results.into_iter().next().unwrap().1)
		},
	);

	let mut ms = MergeStream::new(
		streams,
		RequestId::Number(1),
		merge,
		empty_cel(),
		FailureMode::FailOpen,
		true,
	);

	let res = ms.next().await.unwrap();
	assert!(
		matches!(&res, Ok(ServerJsonRpcMessage::Error(e)) if e.error.code == rmcp::model::ErrorCode::INVALID_PARAMS),
		"expected the discovery rejection to surface under FailOpen, got {res:?}"
	);
}

#[tokio::test]
async fn test_runtime_fanout_fail_open_all_fail() {
	use futures_util::StreamExt;
	use rmcp::model::RequestId;

	use crate::mcp::mergestream::{MergeStream, Messages};

	let err_stream1 = Messages::from(Err(crate::mcp::ClientError::new(anyhow::anyhow!("bad 1"))));
	let err_stream2 = Messages::from(Err(crate::mcp::ClientError::new(anyhow::anyhow!("bad 2"))));

	let streams = vec![("bad1".into(), err_stream1), ("bad2".into(), err_stream2)];

	let merge = Box::new(|_: Vec<(Strng, rmcp::model::ServerResult)>, _cel: &_| {
		panic!("merge must not run without a successful upstream")
	});

	let mut ms = MergeStream::new(
		streams,
		RequestId::Number(1),
		merge,
		empty_cel(),
		FailureMode::FailOpen,
		false,
	);

	let res = ms.next().await;
	assert!(res.is_some());
	let res = res.unwrap();
	assert!(res.is_err(), "expected an error when ALL upstreams fail");
}
