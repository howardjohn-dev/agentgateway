use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ::http::Method;
use agent_core::strng;
use agentgateway::http::substrate::{STALE_ASSIGNMENT_HEADER, TARGET_ACTOR_HEADER};
use agentgateway::types::agent::{Backend, ResourceName};
use protos::ateapi::control_server::{Control, ControlServer};
use protos::ateapi::{
	Actor, ActorStatus, EgressPolicy, GetActorEgressPolicyRequest, GetActorRequest,
	ResumeActorRequest, ResumeActorResponse,
};
use tonic::{Request as GrpcRequest, Response as GrpcResponse, Status};
use wiremock::matchers::{header, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::proxymock::{basic_named_route, send_request_headers, setup_proxy_test, simple_bind};

#[derive(Clone)]
struct MockControl {
	pod_ips: Vec<String>,
	calls: Arc<AtomicUsize>,
	resumed: bool,
}

#[tonic::async_trait]
impl Control for MockControl {
	async fn get_actor(
		&self,
		_request: GrpcRequest<GetActorRequest>,
	) -> Result<GrpcResponse<Actor>, Status> {
		Err(Status::unimplemented("not used"))
	}

	async fn resume_actor(
		&self,
		request: GrpcRequest<ResumeActorRequest>,
	) -> Result<GrpcResponse<ResumeActorResponse>, Status> {
		let actor = request.into_inner().actor.unwrap();
		if actor.name != "my-actor" || actor.atespace != "my-space" {
			return Err(Status::invalid_argument("wrong actor"));
		}
		self.calls.fetch_add(1, Ordering::Relaxed);
		Ok(GrpcResponse::new(ResumeActorResponse {
			actor: Some(Actor {
				status: Some(ActorStatus {
					state: 0,
					worker_assignment: Some(protos::ateapi::WorkerAssignment {
						worker_pod_ips: self.pod_ips.clone(),
					}),
				}),
				..Default::default()
			}),
			resumed: self.resumed,
		}))
	}

	async fn get_actor_egress_policy(
		&self,
		_request: GrpcRequest<GetActorEgressPolicyRequest>,
	) -> Result<GrpcResponse<EgressPolicy>, Status> {
		Err(Status::unimplemented("not used"))
	}

	async fn mint_actor_jwt(
		&self,
		_request: GrpcRequest<protos::ateapi::MintActorJwtRequest>,
	) -> Result<GrpcResponse<protos::ateapi::MintActorJwtResponse>, Status> {
		Err(Status::unimplemented("not used"))
	}

	async fn mint_actor_certificate(
		&self,
		_request: GrpcRequest<protos::ateapi::MintActorCertificateRequest>,
	) -> Result<GrpcResponse<protos::ateapi::MintActorCertificateResponse>, Status> {
		Err(Status::unimplemented("not used"))
	}
}

#[tokio::test]
async fn stale_assignment_retries_wait_for_assignment_convergence() {
	let actor = MockServer::start().await;
	let actor_calls = Arc::new(AtomicUsize::new(0));
	let responder_calls = actor_calls.clone();
	Mock::given(method("GET"))
		.and(header("host", "application.example"))
		.respond_with(move |_: &wiremock::Request| {
			if responder_calls.fetch_add(1, Ordering::Relaxed) < 2 {
				ResponseTemplate::new(421).insert_header(STALE_ASSIGNMENT_HEADER, "true")
			} else {
				ResponseTemplate::new(200)
			}
		})
		.mount(&actor)
		.await;
	let control_calls = Arc::new(AtomicUsize::new(0));
	let control = agentgateway::test_helpers::spawn_service(ControlServer::new(MockControl {
		pod_ips: vec![actor.address().ip().to_string(), "not-an-ip".to_owned()],
		calls: control_calls.clone(),
		resumed: true,
	}))
	.await;

	let dynamic = Backend::Dynamic(ResourceName::new("dynamic".into(), "".into()), None);
	let mut proxy = setup_proxy_test("{}")
		.unwrap()
		.with_raw_backend(dynamic.into())
		.with_bind(simple_bind())
		.with_route(basic_named_route(strng::literal!("/dynamic")));
	proxy
		.attach_route_policy(serde_json::json!({
			"substrateIngress": {
				"host": control.address.to_string(),
				"connectTargetPort": actor.address().port(),
				"cacheTtl": "5s"
			}
		}))
		.await;
	let client = proxy.serve_http("bind".into());

	let started = Instant::now();
	for _ in 0..2 {
		let response = send_request_headers(
			client.clone(),
			Method::GET,
			"http://application.example/",
			&[(TARGET_ACTOR_HEADER, "my-space/my-actor")],
		)
		.await;
		assert_eq!(response.status(), ::http::StatusCode::OK);
	}
	assert!(started.elapsed() >= Duration::from_millis(200));
	assert_eq!(actor_calls.load(Ordering::Relaxed), 4);
	assert_eq!(control_calls.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn stale_assignment_is_not_exposed_after_retries_are_exhausted() {
	let actor = MockServer::start().await;
	Mock::given(method("GET"))
		.and(header(
			"host",
			"my-actor.my-space.actors.resources.substrate.ate.dev",
		))
		.respond_with(ResponseTemplate::new(421).insert_header(STALE_ASSIGNMENT_HEADER, "true"))
		.mount(&actor)
		.await;
	let control = agentgateway::test_helpers::spawn_service(ControlServer::new(MockControl {
		pod_ips: vec![actor.address().ip().to_string()],
		calls: Arc::new(AtomicUsize::new(0)),
		resumed: true,
	}))
	.await;

	let dynamic = Backend::Dynamic(ResourceName::new("dynamic".into(), "".into()), None);
	let mut proxy = setup_proxy_test("{}")
		.unwrap()
		.with_raw_backend(dynamic.into())
		.with_bind(simple_bind())
		.with_route(basic_named_route(strng::literal!("/dynamic")));
	proxy
		.attach_route_policy(serde_json::json!({
			"substrateIngress": {
				"host": control.address.to_string(),
				"connectTargetPort": actor.address().port(),
			}
		}))
		.await;
	let response = send_request_headers(
		proxy.serve_http("bind".into()),
		Method::GET,
		"http://my-actor.my-space.actors.resources.substrate.ate.dev/",
		&[(TARGET_ACTOR_HEADER, "my-space/my-actor")],
	)
	.await;

	assert_eq!(response.status(), ::http::StatusCode::SERVICE_UNAVAILABLE);
	assert!(response.headers().get(STALE_ASSIGNMENT_HEADER).is_none());
}
