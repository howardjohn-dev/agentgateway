use agent_core::prelude::*;
use agent_spiffe::SpiffeClient;
use agent_spiffe_test::{TestCa, spawn_fake_workload_api, x509_svid_response};
use agentgateway::http;
use agentgateway::*;
use std::sync::Arc;

/// A `tls: spiffe` HTTPS listener bound to `*.example.com`, mirroring `proxymock::simple_bind`
/// but serving HTTPS and sourcing its serving identity from SPIFFE.
fn spiffe_https_bind() -> types::agent::BindSnapshot {
	use crate::proxymock::{BIND_KEY, LISTENER_KEY};
	use agentgateway::types::agent::{
		Bind, BindProtocol, BindSnapshot, Listener, ListenerProtocol, ListenerSet,
	};

	BindSnapshot {
		bind: Arc::new(Bind {
			key: BIND_KEY,
			address: "127.0.0.1:0".parse().unwrap(),
			protocol: BindProtocol::tls,
			tunnel_protocol: Default::default(),
			mode: Default::default(),
		}),
		listeners: Arc::new(ListenerSet::from_list([Listener {
			key: LISTENER_KEY,
			name: Default::default(),
			hostname: strng::new("*.example.com"),
			protocol: ListenerProtocol::HTTPS(agentgateway::types::agent::ServerTLSConfig::spiffe(
				vec![b"h2".to_vec(), b"http/1.1".to_vec()],
				vec![],
			)),
			..Default::default()
		}])),
	}
}

/// A SPIFFE-sourced HTTPS listener always requires and verifies a client SVID (mutual TLS): a
/// client presenting a valid SVID succeeds end-to-end, while a client presenting no certificate
/// is rejected at the handshake.
#[tokio::test]
async fn spiffe_listener_requires_and_accepts_client_svid() {
	use crate::proxymock::{BIND_KEY, basic_route, setup_proxy_test_with_spiffe, simple_mock};
	use agentgateway::proxy::request_builder::RequestBuilder;

	// The harness parses a config (which reads env vars); hold the env lock so config::tests
	// that set env cannot race it.
	let _env = agentgateway::config::lock_env_for_tests_async().await;

	let ca = TestCa::new();
	let gateway = ca.issue("spiffe://example.org/ns/default/sa/gateway");
	let client_svid = ca.issue("spiffe://example.org/ns/default/sa/client");

	let (_dir, endpoint, handle) = spawn_fake_workload_api(
		x509_svid_response(
			"spiffe://example.org/ns/default/sa/gateway",
			gateway.leaf_der,
			gateway.key_der,
			ca.cert_der.clone(),
		),
		None,
	)
	.await;
	let spiffe = Arc::new(
		SpiffeClient::new(endpoint)
			.await
			.expect("SpiffeClient should connect to the fake Workload API"),
	);

	let mock = simple_mock().await;
	let t = setup_proxy_test_with_spiffe("{}", Some(spiffe))
		.unwrap()
		.with_backend(*mock.address())
		.with_bind(spiffe_https_bind())
		.with_route(basic_route(*mock.address()));

	let root = ca.cert_pem.clone().into_bytes();

	// A client presenting a valid SVID (chains to the same CA) completes mutual TLS and routes.
	let io = t.serve_https_client_auth(
		BIND_KEY,
		Some("a.example.com"),
		root.clone(),
		Some((
			client_svid.leaf_pem.into_bytes(),
			client_svid.key_pem.into_bytes(),
		)),
	);
	let res = RequestBuilder::new(http::Method::GET, "http://a.example.com")
		.send(io)
		.await
		.expect("request presenting a valid client SVID should succeed");
	assert_eq!(res.status(), 200);

	// No client certificate: the SPIFFE listener always requires a client SVID, so it's rejected.
	let io = t.serve_https_client_auth(BIND_KEY, Some("a.example.com"), root, None);
	let res = RequestBuilder::new(http::Method::GET, "http://a.example.com")
		.send(io)
		.await;
	assert!(
		res.is_err(),
		"request without a client SVID must be rejected by the SPIFFE listener"
	);

	handle.abort();
}

/// A SPIFFE listener rejects a client that presents a certificate signed by a CA outside the
/// gateway's trust domain bundle, even though a client certificate is offered.
#[tokio::test]
async fn spiffe_listener_rejects_foreign_client_cert() {
	use crate::proxymock::{BIND_KEY, basic_route, setup_proxy_test_with_spiffe, simple_mock};
	use agentgateway::proxy::request_builder::RequestBuilder;

	// See spiffe_listener_requires_and_accepts_client_svid: hold the env lock across the
	// harness's config parse.
	let _env = agentgateway::config::lock_env_for_tests_async().await;

	let ca = TestCa::new();
	let gateway = ca.issue("spiffe://example.org/ns/default/sa/gateway");
	// A client SVID signed by a *different* CA that the gateway's bundle does not trust.
	let foreign_ca = TestCa::new();
	let foreign_client = foreign_ca.issue("spiffe://example.org/ns/default/sa/client");

	let (_dir, endpoint, handle) = spawn_fake_workload_api(
		x509_svid_response(
			"spiffe://example.org/ns/default/sa/gateway",
			gateway.leaf_der,
			gateway.key_der,
			ca.cert_der.clone(),
		),
		None,
	)
	.await;
	let spiffe = Arc::new(
		SpiffeClient::new(endpoint)
			.await
			.expect("SpiffeClient should connect to the fake Workload API"),
	);

	let mock = simple_mock().await;
	let t = setup_proxy_test_with_spiffe("{}", Some(spiffe))
		.unwrap()
		.with_backend(*mock.address())
		.with_bind(spiffe_https_bind())
		.with_route(basic_route(*mock.address()));

	// The client still trusts the gateway's CA (so the server side of the handshake succeeds),
	// but presents a cert signed by a foreign CA — the listener's verifier must reject it.
	let io = t.serve_https_client_auth(
		BIND_KEY,
		Some("a.example.com"),
		ca.cert_pem.clone().into_bytes(),
		Some((
			foreign_client.leaf_pem.into_bytes(),
			foreign_client.key_pem.into_bytes(),
		)),
	);
	let res = RequestBuilder::new(http::Method::GET, "http://a.example.com")
		.send(io)
		.await;
	assert!(
		res.is_err(),
		"a client cert signed by a CA outside the trust domain bundle must be rejected"
	);

	handle.abort();
}
