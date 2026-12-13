use std::sync::Arc;

use agent_core::prelude::*;
use agentgateway::llm::*;
use agentgateway::types::agent::{SimpleBackendReference, Target};
#[tokio::test]
async fn provider_with_empty_service_fails_over_to_next_priority() {
	use agentgateway::types::agent::{Backend, ResourceName};
	use agentgateway::types::discovery::{NamespacedHostname, Service};
	use agentgateway::types::loadbalancer::EndpointSet;

	use crate::proxymock::{
		BIND_KEY, basic_named_route, body_mock, send_request_body, setup_proxy_test, simple_bind,
	};

	let upstream = body_mock(include_bytes!(
		"../../llm/src/tests/response/completions/basic.json"
	))
	.await;
	let provider = |name: &str, provider_backend| NamedAIProvider {
		name: name.into(),
		provider: AIProvider::Custom(custom::Provider {
			model_override: None,
			provider_override: None,
			formats: vec![custom::ProviderFormatConfig {
				format: custom::ProviderFormat::Completions,
				path: None,
			}],
		}),
		provider_backend: Some(provider_backend),
		host_override: None,
		path_override: None,
		path_prefix: None,
		tokenize: false,
		inline_policies: vec![],
	};
	let empty = NamespacedHostname {
		namespace: "default".into(),
		hostname: "empty.default.svc.cluster.local".into(),
	};
	let providers = EndpointSet::new(vec![
		vec![(
			"empty".into(),
			provider(
				"empty",
				SimpleBackendReference::Service {
					name: empty.clone(),
					port: 80,
				},
			),
		)],
		vec![(
			"backup".into(),
			provider(
				"backup",
				SimpleBackendReference::Backend(strng::format!("/{}", upstream.address())),
			),
		)],
	]);
	let t = setup_proxy_test("{}")
		.unwrap()
		.with_backend(*upstream.address())
		.with_bind(simple_bind())
		.with_raw_backend(
			Backend::AI(
				ResourceName::new("llm".into(), "".into()),
				AIBackend::new(providers),
			)
			.into(),
		)
		.with_route(basic_named_route(strng::literal!("/llm")));
	t.pi
		.stores
		.discovery
		.sync_local(
			vec![Service {
				name: "empty".into(),
				namespace: empty.namespace.clone(),
				hostname: empty.hostname.clone(),
				ports: std::collections::HashMap::from([(80, 80)]),
				..Default::default()
			}],
			vec![],
			Default::default(),
		)
		.unwrap();

	let res = send_request_body(
		t.serve_http(BIND_KEY),
		::http::Method::POST,
		"http://lo/v1/chat/completions",
		include_bytes!("../../llm/src/tests/requests/completions/basic.json"),
	)
	.await;
	assert_eq!(res.status(), 200);
	assert_eq!(upstream.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn provider_health_tracks_epp_failure_and_fail_open() {
	use std::collections::HashMap;

	use agentgateway::http::ext_proc::{
		FailureMode, InferenceRouting, InferenceRoutingDestinationMode,
	};
	use agentgateway::store::LocalWorkload;
	use agentgateway::types::agent::{Backend, BackendTrafficPolicy, ResourceName};
	use agentgateway::types::discovery::{NamespacedHostname, Service, Workload};
	use agentgateway::types::loadbalancer::EndpointSet;

	use crate::proxymock::{
		BIND_KEY, basic_named_route, body_mock, send_request_body, setup_proxy_test, simple_bind,
	};

	for mode in [FailureMode::FailClosed, FailureMode::FailOpen] {
		let primary = body_mock(include_bytes!(
			"../../llm/src/tests/response/completions/basic.json"
		))
		.await;
		let backup = body_mock(include_bytes!(
			"../../llm/src/tests/response/completions/basic.json"
		))
		.await;
		let service = NamespacedHostname {
			namespace: "default".into(),
			hostname: "model.default.svc.cluster.local".into(),
		};
		let provider = |name: &str, provider_backend, inline_policies| NamedAIProvider {
			name: name.into(),
			provider: AIProvider::Custom(custom::Provider {
				model_override: None,
				provider_override: None,
				formats: vec![custom::ProviderFormatConfig {
					format: custom::ProviderFormat::Completions,
					path: None,
				}],
			}),
			provider_backend: Some(provider_backend),
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies,
		};
		let providers = EndpointSet::new(vec![
			vec![(
				"primary".into(),
				provider(
					"primary",
					SimpleBackendReference::Service {
						name: service.clone(),
						port: 8000,
					},
					vec![BackendTrafficPolicy::InferenceRouting(InferenceRouting {
						target: Arc::new(SimpleBackendReference::InlineBackend(Target::Address(
							"127.0.0.1:1".parse().unwrap(),
						))),
						destination_mode: InferenceRoutingDestinationMode::Validated,
						failure_mode: mode,
					})],
				),
			)],
			vec![(
				"backup".into(),
				provider(
					"backup",
					SimpleBackendReference::Backend(strng::format!("/{}", backup.address())),
					vec![],
				),
			)],
		]);
		let primary_info = providers
			.find_endpoint(|provider, info| (provider.name.as_str() == "primary").then(|| info.clone()))
			.unwrap();
		let t = setup_proxy_test("{}")
			.unwrap()
			.with_backend(*backup.address())
			.with_bind(simple_bind())
			.with_raw_backend(
				Backend::AI(
					ResourceName::new("llm".into(), "".into()),
					AIBackend::new(providers),
				)
				.into(),
			)
			.with_route(basic_named_route(strng::literal!("/llm")));
		let backend_addr = *primary.address();
		t.pi
			.stores
			.discovery
			.sync_local(
				vec![Service {
					name: "model".into(),
					namespace: service.namespace.clone(),
					hostname: service.hostname.clone(),
					ports: HashMap::from([(8000, backend_addr.port())]),
					..Default::default()
				}],
				vec![LocalWorkload {
					workload: Workload {
						uid: "model-wl".into(),
						workload_ips: vec![backend_addr.ip()],
						..Default::default()
					},
					services: HashMap::from([(
						format!("default/{}", service.hostname),
						HashMap::from([(8000, backend_addr.port())]),
					)]),
				}],
				Default::default(),
			)
			.unwrap();

		let send = || {
			send_request_body(
				t.serve_http(BIND_KEY),
				::http::Method::POST,
				"http://lo/v1/chat/completions",
				include_bytes!("../../llm/src/tests/requests/completions/basic.json"),
			)
		};
		let first = send().await;
		if mode == FailureMode::FailOpen {
			assert_eq!(first.status(), 200);
			assert_eq!(primary.received_requests().await.unwrap().len(), 1);
			assert_eq!(primary_info.consecutive_failures(), 0);
			assert_eq!(primary_info.times_ejected(), 0);
		} else {
			assert!(first.status().is_server_error());
			assert_eq!(primary_info.consecutive_failures(), 1);
			assert_eq!(primary_info.times_ejected(), 1);
			let second = send().await;
			assert_eq!(second.status(), 200);
			assert_eq!(backup.received_requests().await.unwrap().len(), 1);
		}
	}
}
