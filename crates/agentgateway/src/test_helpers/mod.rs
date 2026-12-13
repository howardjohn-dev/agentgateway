//! Type-erased mock handlers let tests share gRPC and HTTP/2 server implementations.

pub mod ateapimock;
pub mod credprovidermock;
pub mod extauthmock;
pub mod extmcpmock;
pub mod extprocmock;
mod hyper_tower;
pub mod oteltracemock;
#[cfg(any(test, feature = "internal_benches"))]
mod policy;
pub mod ratelimitmock;
pub mod shared_ca;
pub use common::{MockInstance, spawn_service};
#[cfg(any(test, feature = "internal_benches"))]
pub use policy::{policy_client, test_policy};

#[cfg(test)]
pub(crate) fn test_client() -> crate::client::Client {
	crate::client::Client::new(
		&crate::client::Config {
			resolver_cfg: hickory_resolver::config::ResolverConfig::default(),
			resolver_opts: hickory_resolver::config::ResolverOpts::default(),
			max_ttl: None,
		},
		None,
		crate::BackendConfig::default(),
		None,
	)
}

mod common {
	use std::net::SocketAddr;

	use hyper::server::conn::http2;
	use tokio::task::JoinHandle;
	use tonic::body::Body;
	use tower::util::BoxCloneSyncService;
	use tower::{BoxError, ServiceExt};
	use tracing::error;

	pub struct MockInstance {
		pub address: SocketAddr,
		handle: JoinHandle<()>,
	}

	impl Drop for MockInstance {
		fn drop(&mut self) {
			self.handle.abort();
		}
	}

	pub async fn spawn_service<S>(srv: S) -> MockInstance
	where
		S: tower::Service<hyper::Request<Body>, Response = http::Response<Body>>
			+ Clone
			+ Send
			+ Sync
			+ 'static,
		S::Future: Send + 'static,
		S::Error: Into<BoxError> + 'static,
	{
		spawn_service_on(srv, ([127, 0, 0, 1], 0).into()).await
	}

	pub async fn spawn_service_on<S>(srv: S, address: SocketAddr) -> MockInstance
	where
		S: tower::Service<hyper::Request<Body>, Response = http::Response<Body>>
			+ Clone
			+ Send
			+ Sync
			+ 'static,
		S::Future: Send + 'static,
		S::Error: Into<BoxError> + 'static,
	{
		spawn_boxed_service(
			BoxCloneSyncService::new(srv.map_err(|e| tonic::Status::from_error(e.into()))),
			address,
		)
		.await
	}

	// Share the HTTP/2 connection machinery across mock service types.
	async fn spawn_boxed_service(
		srv: BoxCloneSyncService<hyper::Request<Body>, http::Response<Body>, tonic::Status>,
		address: SocketAddr,
	) -> MockInstance {
		let listener = tokio::net::TcpListener::bind(address).await.unwrap();
		let addr = listener.local_addr().unwrap();
		let task = tokio::spawn(async move {
			while let Ok((socket, _)) = listener.accept().await {
				let srv = srv.clone();
				tokio::spawn(async move {
					if let Err(err) = http2::Builder::new(::hyper_util::rt::TokioExecutor::new())
						.serve_connection(
							hyper_util::rt::TokioIo::new(socket),
							super::hyper_tower::TowerToHyperService::new(srv),
						)
						.await
					{
						error!("Error serving connection: {:?}", err);
					}
				});
			}
		});
		MockInstance {
			address: addr,
			handle: task,
		}
	}
}

pub fn proxy_inputs() -> std::sync::Arc<crate::ProxyInputs> {
	agent_core::telemetry::testing::setup_test_logging();
	let config = crate::config::parse_config("{}".to_owned(), None).expect("proxy test harness");
	proxy_inputs_with_config(config, None)
}

pub fn proxy_inputs_with_config(
	mut config: crate::Config,
	spiffe: Option<std::sync::Arc<crate::control::spiffe::SpiffeClient>>,
) -> std::sync::Arc<crate::ProxyInputs> {
	use std::sync::Arc;

	use agent_core::metrics;
	use prometheus_client::registry::Registry;

	use crate::llm::catalog;
	use crate::store::Stores;
	use crate::{ProxyInputs, client, mcp};
	// Mock backends listen on loopback.
	config.backend.allow_dynamic_loopback = true;
	agent_core::telemetry::testing::setup_test_logging();
	crate::crypto::init();
	let encoder = config.session_encoder.clone();
	let histogram_mode = config.histograms;
	let stores = Stores::new(config.ipv6_enabled, config.threading_mode);
	let client = client::Client::new(&config.dns, None, config.backend.clone(), None);
	Arc::new(ProxyInputs {
		cfg: Arc::new(config),
		stores: stores.clone(),
		metrics: Arc::new(crate::metrics::Metrics::new(
			metrics::sub_registry(&mut Registry::default()),
			Default::default(),
			histogram_mode,
		)),
		model_catalog: catalog::ModelCatalog::empty(),
		admin: None,
		stats: None,
		upstream: client.clone(),
		ca: None,
		spiffe,

		mcp_state: mcp::App::new(stores.clone(), encoder),
		admission: Default::default(),
	})
}

#[cfg(test)]
mod tests {
	use opentelemetry_proto::tonic::collector::trace::v1::{
		ExportTraceServiceRequest, ExportTraceServiceResponse,
	};
	use protos::envoy::service::auth::v3::{CheckRequest, CheckResponse};
	use tonic::Status;

	use super::{extauthmock, extmcpmock, extprocmock, oteltracemock, ratelimitmock};
	use crate::test_helpers::extauthmock::allow_response;
	use crate::test_helpers::oteltracemock::ok_response;

	struct DevExtProcHandler;

	#[async_trait::async_trait]
	impl extprocmock::Handler for DevExtProcHandler {}

	struct DevExtMcpHandler;

	#[async_trait::async_trait]
	impl extmcpmock::Handler for DevExtMcpHandler {}

	struct DevRateLimitHandler;

	#[async_trait::async_trait]
	impl ratelimitmock::Handler for DevRateLimitHandler {}

	struct DevExtAuthHandler;

	#[async_trait::async_trait]
	impl extauthmock::Handler for DevExtAuthHandler {
		async fn check(&mut self, request: &CheckRequest) -> Result<CheckResponse, Status> {
			tracing::info!("got extauth request {:#?}", request);
			allow_response(None)
		}
	}

	struct DevOtelTraceHandler;

	#[async_trait::async_trait]
	impl oteltracemock::Handler for DevOtelTraceHandler {
		async fn export(
			&mut self,
			_request: &ExportTraceServiceRequest,
		) -> Result<ExportTraceServiceResponse, Status> {
			tracing::info!("got trace request");
			ok_response()
		}
	}

	// Run with: cargo test --lib -p agentgateway -- --ignored start_dev_mocks_on_fixed_ports --nocapture
	#[tokio::test]
	#[ignore = "dev helper: starts mock services on fixed ports and hangs"]
	async fn start_dev_mocks_on_fixed_ports() {
		agent_core::telemetry::testing::setup_test_logging();
		let ext_proc = extprocmock::ExtProcMock::new(|| DevExtProcHandler)
			.spawn_on(([127, 0, 0, 1], 9995).into())
			.await;
		tracing::info!("ext_proc mock started on {}", ext_proc.address);

		let rate_limit = ratelimitmock::RateLimitMock::new(|| DevRateLimitHandler)
			.spawn_on(([127, 0, 0, 1], 9996).into())
			.await;
		tracing::info!("ratelimit mock started on {}", rate_limit.address);

		let ext_auth = extauthmock::ExtAuthMock::new(|| DevExtAuthHandler)
			.spawn_on(([127, 0, 0, 1], 9997).into())
			.await;
		tracing::info!("ext_auth mock started on {}", ext_auth.address);

		let ext_mcp = extmcpmock::ExtMcpMock::new(|| DevExtMcpHandler)
			.spawn_on(([127, 0, 0, 1], 9999).into())
			.await;
		tracing::info!("ext_mcp mock started on {}", ext_mcp.address);

		let otel_trace = oteltracemock::OtelTraceMock::new(|| DevOtelTraceHandler)
			.spawn_on(([127, 0, 0, 1], 9998).into())
			.await;
		tracing::info!("otel trace mock started on {}", otel_trace.address);

		let _instances = (ext_proc, rate_limit, ext_auth, ext_mcp, otel_trace);
		std::future::pending::<()>().await;
	}
}
