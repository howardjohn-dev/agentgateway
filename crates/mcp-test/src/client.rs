use std::net::SocketAddr;
use std::sync::Arc;

pub use legacy_rmcp::model::CallToolRequestParam as LegacyCallToolRequestParam;
use rmcp::model::{
	ClientCapabilities, ClientConfig, ElicitRequestParams, ElicitResult, ElicitationAction,
	Implementation, InitializeRequestParams, ProtocolVersion,
};
use rmcp::service::{RequestContext, RunningService};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::{RoleClient, ServiceExt};

use super::UI_EXTENSION_ID;

pub async fn mcp_streamable_client(
	s: SocketAddr,
) -> RunningService<RoleClient, InitializeRequestParams> {
	try_mcp_streamable_client(s)
		.await
		.inspect_err(|e| tracing::error!("client error: {:?}", e))
		.unwrap()
}

#[allow(clippy::result_large_err)]
pub async fn try_mcp_streamable_client(
	s: SocketAddr,
) -> Result<RunningService<RoleClient, InitializeRequestParams>, rmcp::service::ClientInitializeError>
{
	let transport =
		StreamableHttpClientTransport::<reqwest::Client>::from_uri(format!("http://{s}/mcp"));
	let client_info = ClientConfig::new(
		ClientCapabilities::default(),
		Implementation::new("test client".to_string(), "0.0.1".to_string()),
	)
	.with_protocol_version(ProtocolVersion::LATEST_WITH_INITIALIZE);

	Box::pin(client_info.serve(transport)).await
}

#[derive(Clone)]
pub struct ResourceUpdateClient {
	updated_uri: Arc<tokio::sync::Mutex<Option<String>>>,
	notify: Arc<tokio::sync::Notify>,
}

impl rmcp::ClientHandler for ResourceUpdateClient {
	fn get_info(&self) -> rmcp::model::ClientConfig {
		ClientConfig::new(
			ClientCapabilities::default(),
			Implementation::new("test client".to_string(), "0.0.1".to_string()),
		)
		.with_protocol_version(ProtocolVersion::LATEST_WITH_INITIALIZE)
	}

	async fn on_resource_updated(
		&self,
		params: rmcp::model::ResourceUpdatedNotificationParam,
		_: rmcp::service::NotificationContext<RoleClient>,
	) {
		*self.updated_uri.lock().await = Some(params.uri);
		self.notify.notify_one();
	}
}

pub async fn mcp_streamable_client_capture_resource_updates(
	s: SocketAddr,
) -> (
	RunningService<RoleClient, ResourceUpdateClient>,
	Arc<tokio::sync::Mutex<Option<String>>>,
	Arc<tokio::sync::Notify>,
) {
	let transport =
		StreamableHttpClientTransport::<reqwest::Client>::from_uri(format!("http://{s}/mcp"));
	let updated_uri = Arc::new(tokio::sync::Mutex::new(None));
	let notify = Arc::new(tokio::sync::Notify::new());
	let client = ResourceUpdateClient {
		updated_uri: updated_uri.clone(),
		notify: notify.clone(),
	};

	(
		Box::pin(client.serve(transport)).await.unwrap(),
		updated_uri,
		notify,
	)
}

pub type LegacyService = legacy_rmcp::service::RunningService<
	legacy_rmcp::RoleClient,
	legacy_rmcp::model::InitializeRequestParam,
>;

pub async fn mcp_sse_client(s: SocketAddr) -> LegacyService {
	use legacy_rmcp::ServiceExt;
	use legacy_rmcp::model::{ClientCapabilities, ClientInfo, Implementation};
	use legacy_rmcp::transport::SseClientTransport;
	let transport = SseClientTransport::<legacyreqwest::Client>::start(format!("http://{s}/sse"))
		.await
		.unwrap();
	let client_info = ClientInfo {
		protocol_version: Default::default(),
		capabilities: ClientCapabilities::default(),
		client_info: Implementation {
			name: "test client".to_string(),
			version: "0.0.1".to_string(),
			title: None,
			website_url: None,
			icons: None,
		},
	};

	Box::pin(client_info.serve(transport)).await.unwrap()
}

pub async fn mcp_streamable_client_with_ui(
	s: SocketAddr,
) -> RunningService<RoleClient, InitializeRequestParams> {
	use rmcp::model::ExtensionCapabilities;
	let transport =
		StreamableHttpClientTransport::<reqwest::Client>::from_uri(format!("http://{s}/mcp"));
	let mut extensions = ExtensionCapabilities::new();
	extensions.insert(
		UI_EXTENSION_ID.to_string(),
		serde_json::json!({"mimeTypes": ["text/html;profile=mcp-app"]})
			.as_object()
			.cloned()
			.unwrap(),
	);
	let client_info = ClientConfig::new(
		ClientCapabilities::builder()
			.enable_extensions_with(extensions)
			.build(),
		Implementation::new("test client".to_string(), "0.0.1".to_string()),
	)
	.with_protocol_version(ProtocolVersion::LATEST_WITH_INITIALIZE);

	Box::pin(client_info.serve(transport))
		.await
		.inspect_err(|e| {
			tracing::error!("client error: {:?}", e);
		})
		.unwrap()
}

pub struct ElicitingClient;
impl rmcp::ClientHandler for ElicitingClient {
	async fn create_elicitation(
		&self,
		_request: ElicitRequestParams,
		_context: RequestContext<RoleClient>,
	) -> Result<ElicitResult, rmcp::ErrorData> {
		Ok(
			ElicitResult::new(ElicitationAction::Accept)
				.with_content(serde_json::json!({"confirm": "yes"})),
		)
	}
	fn get_info(&self) -> ClientConfig {
		let mut info = ClientConfig::new(
			ClientCapabilities::default(),
			Implementation::new("test client".to_string(), "0.0.1".to_string()),
		);
		// Pre-SEP-2575 client: server-initiated requests are forwarded to it.
		info.protocol_version = ProtocolVersion::V_2025_06_18;
		info.capabilities.elicitation = Some(Default::default());
		info
	}
}

pub async fn eliciting_client(io: SocketAddr) -> RunningService<RoleClient, ElicitingClient> {
	let transport =
		StreamableHttpClientTransport::<reqwest::Client>::from_uri(format!("http://{io}/mcp"));
	Box::pin(ElicitingClient.serve(transport)).await.unwrap()
}

pub async fn named_client(
	addr: SocketAddr,
	agent_name: &'static str,
) -> RunningService<RoleClient, InitializeRequestParams> {
	use http::{HeaderName, HeaderValue};
	use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
	let mut headers = std::collections::HashMap::new();
	headers.insert(
		HeaderName::from_static("x-agent-name"),
		HeaderValue::from_static(agent_name),
	);
	let config = StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}/mcp"))
		.custom_headers(headers);
	let transport = StreamableHttpClientTransport::from_config(config);
	let client_info = ClientConfig::new(
		ClientCapabilities::default(),
		Implementation::new(format!("test-{agent_name}"), "0.0.1"),
	)
	.with_protocol_version(ProtocolVersion::LATEST_WITH_INITIALIZE);
	client_info
		.serve(transport)
		.await
		.expect("client should connect")
}
