use std::net::SocketAddr;
use std::ops::{Deref, DerefMut};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use ::http::uri::PathAndQuery;
use ::http::{HeaderMap, header};
use agent_core::prelude::AssertSize;
use anyhow::anyhow;
use frozen_collections::Len;
use futures_util::FutureExt;
use headers::HeaderMapExt;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use opentelemetry::KeyValue;
use rand::RngExt;
use rand::seq::IteratorRandom;
use tracing::trace;
use types::agent::*;
use types::discovery::*;

use crate::cel::BackendContext;
use crate::client::{ApplicationTransport, HboneHeaders, HboneSourceRole, Transport};
use crate::http::backendtls::{
	BackendTLS, BackendTLSSource, SpiffeBackendTLS, VersionedBackendTLS,
};
use crate::http::buffer::Buffer;
use crate::http::ext_proc::{ExtProcRequest, InferenceRoutingDestinationMode};
use crate::http::filters::{AutoHostname, BackendRequestTimeout};
use crate::http::substrate::{ActorIdentity, EgressRequestProtocol};
use crate::http::transformation_cel::Transformation;
use crate::http::x_headers::TRACEPARENT;
use crate::http::{
	Authority, HeaderName, HeaderValue, Request, Response, Scheme, StatusCode, Uri, auth, filters,
	merge_in_headers,
};
use crate::llm::{
	InputFormat, LLMInfo, LLMRequest, LLMResponse, RequestResult, RouteType, model_router,
};
use crate::proxy::tcpproxy::TCPProxy;
use crate::proxy::{
	ProxyError, ProxyResponseReason, WaypointService, dtrace, resolve_simple_backend,
};
use crate::store::{
	BackendPolicies, LLMRequestPolicies, LLMResponsePolicies, ResponsePolicy, RoutePath,
};
use crate::telemetry::log;
use crate::telemetry::log::{AsyncLog, DropOnLog, RequestLog, SpanWriteOnDrop, SpanWriter};
use crate::telemetry::metrics::{OutboundCallKind, OutboundCallLabels, OutboundCallSubtype};
use crate::transport::stream::Socket;
use crate::types::local::InternalBackend;
use crate::types::{backend, frontend};
use crate::{ProxyInputs, store, *};

// Inline-awaited futures here can enlarge callers up to the per-request future; boxed ones
// allocate on every call. A larger future usually means some value is now held across an await.
const MAKE_BACKEND_CALL_FUTURE_SIZE: usize = 7 * 1024;
const EXT_PROC_RESPONSE_FUTURE_SIZE: usize = 4 * 1024;
const INFERENCE_RESPONSE_FUTURE_SIZE: usize = 4 * 1024;
const MCP_SERVE_FUTURE_SIZE: usize = 4 * 1024;
const LLM_REQUEST_POLICIES_FUTURE_SIZE: usize = 3 * 1024;
const LLM_PROCESS_RESPONSE_FUTURE_SIZE: usize = 5 * 1024;
const LATE_BACKEND_AUTH_FUTURE_SIZE: usize = 2 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestProtocol {
	Http,
	Mcp,
	AI,
}

pub fn classify_request_protocol(req: &mut Request, backend: &Backend) -> RequestProtocol {
	match backend {
		Backend::MCP(_, _) => {
			if mcp::auth::is_well_known_endpoint(req.uri().path()) {
				req.extensions_mut().insert(mcp::auth::ReservedOAuthPath);
				RequestProtocol::Http
			} else if req.method() == ::http::Method::POST && !crate::http::is_grpc_request(req) {
				RequestProtocol::Mcp
			} else {
				RequestProtocol::Http
			}
		},
		Backend::AI(_, _) | Backend::LLMRouter(_, _) => RequestProtocol::AI,
		_ => RequestProtocol::Http,
	}
}

/// Exposes protocol-specific request details (MCP or LLM) to CEL, if any registered expression needs them.
pub async fn set_protocol_cel_context(
	req: &mut Request,
	protocol: RequestProtocol,
	backend: &Backend,
	ctx: &cel::ContextBuilder,
) -> Result<(), ProxyError> {
	match (protocol, backend) {
		(RequestProtocol::Mcp, Backend::MCP(_, backend)) if ctx.needs_mcp() => {
			set_mcp_cel_context(req, backend).await;
		},
		(RequestProtocol::AI, _) if ctx.needs_llm_request_context() => {
			if let Err(resp) = model_router::set_llm_cel_context(req, ctx.needs_llm_request()).await {
				return Err(ProxyError::direct_response_from(
					ProxyResponseReason::InvalidRequest,
					*resp,
				));
			}
		},
		_ => {},
	}
	Ok(())
}

async fn set_mcp_cel_context(req: &mut Request, backend: &McpBackend) {
	// Clear first so a failed parse below leaves no MCP context rather than a stale one.
	req.extensions_mut().remove::<mcp::MCPInfo>();
	// CachedRequest is cleared when the body is replaced, so a hit means the body is unchanged.
	let message = match req.body().extension::<mcp::CachedRequest>() {
		Some(cached) => cached.0.clone(),
		None => {
			let Ok(http::BodyInspection::Complete(body)) = http::inspect_body(req).await else {
				return;
			};
			let Ok(message) = serde_json::from_slice::<rmcp::model::ClientJsonRpcMessage>(&body) else {
				return;
			};
			req
				.body_mut()
				.insert_extension(mcp::CachedRequest(message.clone()));
			message
		},
	};
	let info = mcp::request_info(req.headers(), &message, backend);
	req.extensions_mut().insert(info);
}

pub fn apply_logging_policy_to_log(log: &mut RequestLog, lp: &frontend::LoggingPolicy) {
	// Merge filter/fields into config for this request
	if lp.preset.is_some() {
		log.access_log_preset = lp.preset;
	}
	if lp.filter.is_some() {
		log.cel.filter = lp.filter.clone();
	}
	if !lp.add.is_empty() {
		log.cel.fields.add = lp.add.clone();
	}
	if !lp.remove.is_empty() {
		log.cel.fields.remove = lp.remove.clone();
	}
	if let Some(otlp) = &lp.otlp {
		log.cel.otlp_filter = otlp.filter.clone().or_else(|| log.cel.filter.clone());
		log.cel.otlp_fields = if let Some(fields) = &otlp.fields {
			log::LoggingFields {
				add: fields.add.clone(),
				remove: fields.remove.clone(),
			}
		} else {
			log.cel.fields.clone()
		};
	}
	if let Some(database) = &lp.database {
		log.database_llm = database.llm;
		if database.llm == Some(frontend::DatabaseLlmMode::Full) {
			log.cel.ctx().register_log_llm_payload();
		}
		log.cel.database_fields.add = database.add.clone();
	}
}

#[allow(clippy::result_large_err)]
async fn apply_backend_policies(
	backend_info: auth::BackendInfo,
	client: PolicyClient,
	backend_call: &BackendCall,
	req: &mut Request,
	log: &mut Option<&mut RequestLog>,
	rp: &mut ResponsePolicies,
) -> Result<(), ProxyError> {
	let BackendPolicies {
		backend_tls: _,
		backend_auth,
		a2a,
		http,
		// Applied by the upstream connector.
		tcp: _,
		// Applied elsewhere
		tunnel: _,
		// Applied elsewhere
		llm_provider: _,
		// Applied elsewhere
		llm: _,
		// Applied elsewhere
		mcp_authorization: _,
		// Applied elsewhere
		mcp_authentication: _,
		// Applied elsewhere (in mcp/handler.rs + mcp/session.rs)
		mcp_guardrails: _,
		// Applied elsewhere
		inference_routing: _,
		authorization,
		ext_authz,
		request_header_modifier,
		response_header_modifier,
		request_redirect,
		url_rewrite,
		transformation,
		// Applied during service endpoint selection
		session_affinity: _,
		request_mirror,
		// Applied elsewhere
		override_dest: _,
		// Applied elsewhere
		health: _,
	} = &*backend_call.backend_policies;
	rp.backend_response_header = response_header_modifier.as_response_policy();

	let _ = authorization
		.apply("backend authorization", &client, log, req, rp.headers())
		.await?;

	// Ext auth has no response-side
	let _ = ext_authz
		.apply("backend ext authz", &client, log, req, rp.headers())
		.await?;

	if let Some(auth) = backend_auth {
		auth::apply_backend_auth(&backend_info, auth, req).await?;
		dtrace::snapshot!(Request, "backend auth", &req);
	}
	rp.backend_transformation = transformation
		.apply("backend transformation", &client, log, req, rp.headers())
		.await?;
	if let Some(rhm) = request_header_modifier {
		rhm.apply_request(req).map_err(ProxyError::from)?;
		dtrace::snapshot!(Request, "backend request header modifier", &req);
	}
	if let Some(ur) = url_rewrite {
		ur.apply(req).map_err(ProxyError::from)?;
		dtrace::snapshot!(Request, "backend url rewrite", &req);
	}
	if let Some(rr) = request_redirect {
		return Err(ProxyError::direct_response(
			rr.apply(req).map_err(ProxyError::from)?,
		));
	}

	if let Some(a2a) = a2a {
		let a2a_type = a2a::apply_to_request(a2a, req).await;
		if let a2a::RequestType::Call(method) = &a2a_type {
			log.add(|l| {
				l.a2a_method = Some(method.clone());
			});
		}
		if matches!(
			a2a_type,
			a2a::RequestType::Call(_) | a2a::RequestType::AgentCard(_, _, _)
		) {
			log.add(|l| {
				l.backend_protocol = Some(cel::BackendProtocol::a2a);
			});
		}
		rp.a2a_type = a2a_type;
	}

	// Mirror once per request (not per retry). Backend HTTP settings apply only to the primary call.
	if log.as_ref().is_some_and(|l| l.retry_attempt.is_none()) {
		spawn_mirrors(&backend_info.inputs, &client, request_mirror, req);
	}

	let dh = backend::HTTP::default();
	http
		.as_ref()
		.unwrap_or(&dh)
		.apply(req, backend_call.http_version_override);

	crate::http::mark_sensitive_headers(req, &client.inputs.cfg.sensitive_headers);
	Ok(())
}

#[allow(clippy::result_large_err)]
async fn apply_llm_request_policies(
	policies: &store::LLMRequestPolicies,
	client: PolicyClient,
	req: &mut Request,
	llm_req: &LLMRequest,
	response_headers: &mut HeaderMap,
) -> Result<store::LLMResponsePolicies, ProxyError> {
	// Token limits are settled here, where the parsed request gives the token count.
	let mut local_rate_limit = Vec::new();
	let mut local_status: Option<http::localratelimit::RateLimitStatus> = None;
	let limits = policies
		.local_rate_limit
		.as_deref()
		.map(|limits| limits.as_slice())
		.unwrap_or_default();
	if !limits.is_empty() {
		let admitted = limits.iter().try_for_each(|lrl| {
			if let Some((status, charged)) = lrl.charge_tokens(
				llm_req.input_tokens,
				&crate::proxy::policy_host::GatewayCel,
				req,
			)? {
				local_status =
					http::localratelimit::RateLimitStatus::most_constrained(local_status, Some(status));
				local_rate_limit.push(charged);
			}
			Ok::<(), ProxyError>(())
		});
		if let Err(e) = admitted {
			// The request is rejected, so it must not count against the rules that admitted it.
			for charged in &local_rate_limit {
				charged.refund();
			}
			return Err(e);
		}
	}
	if let Some(status) = local_status {
		http::x_headers::set_ratelimit_headers(
			response_headers,
			status.limit,
			status.remaining,
			status.reset_seconds,
		);
	}
	let (rl_resp, response) = if let Some(rrl) = &policies.remote_rate_limit {
		// For the LLM request side, request either the count of the input tokens (if tokenization was done)
		// or 0.
		// Either way, we will 'true up' on the response side.
		rrl
			.check_llm(client, req, llm_req.input_tokens.unwrap_or_default())
			.await?
	} else {
		(http::PolicyResponse::default(), None)
	};
	rl_resp.apply(response_headers);
	let prompt_guard = policies
		.llm
		.as_deref()
		.and_then(|llm| llm.prompt_guard.as_ref());
	Ok(store::LLMResponsePolicies {
		local_rate_limit,
		remote_rate_limit: response,
		request_traceparent: req.headers().get(TRACEPARENT).cloned(),
		prompt_guard: prompt_guard.map(|g| g.response.clone()).unwrap_or_default(),
		streaming_prompt_guard_enabled: prompt_guard.is_some_and(|g| g.streaming.is_enabled()),
	})
}

/// Marks a request received on a listener that terminated HTTPS. Outer TLS (CONNECT, HBONE) carried
/// onto an inner plaintext connection does not count.
#[derive(Debug, Clone, Copy)]
pub struct HttpsListener;

/// SnapshottedProxyError is just a marker to avoid accidentally returning a response that is not snapshotted.
#[derive(Debug)]
pub struct SnapshottedProxyError(pub ProxyError);

pub trait ResultWithSnapshot<T, E>
where
	E: Into<ProxyError>,
{
	#[allow(clippy::result_large_err)]
	fn snapshot_on_err(
		self,
		log: &mut RequestLog,
		req: &mut Request,
	) -> Result<T, SnapshottedProxyError>;
	fn explicitly_skip_snapshot(self) -> Result<T, SnapshottedProxyError>;
}

impl<T, E> ResultWithSnapshot<T, E> for Result<T, E>
where
	E: Into<ProxyError>,
{
	#[allow(clippy::result_large_err)]
	fn snapshot_on_err(
		self,
		log: &mut RequestLog,
		req: &mut Request,
	) -> Result<T, SnapshottedProxyError> {
		self.map_err(|e| {
			log.request_snapshot = log
				.cel
				.cel_context
				.maybe_snapshot_request(req, true)
				.map(Arc::new);
			SnapshottedProxyError(e.into())
		})
	}
	#[allow(clippy::result_large_err)]
	fn explicitly_skip_snapshot(self) -> Result<T, SnapshottedProxyError> {
		self.map_err(|e| SnapshottedProxyError(e.into()))
	}
}

pub fn resolve_backend(
	b: RouteBackendReference,
	pi: &ProxyInputs,
) -> Result<RouteBackend, ProxyError> {
	let backend_ref = b
		.target
		.as_backend_reference()
		.ok_or(ProxyError::InvalidBackendType)?;
	let backend = super::resolve_backend(&backend_ref, pi)?;
	Ok(RouteBackend {
		weight: b.weight,
		backend,
		inline_policies: b.inline_policies,
	})
}

async fn handle_upgrade(
	req_upgrade_type: RequestUpgrade,
	mut resp: Response,
	log: DropOnLog,
	realtime_guard_context: Option<RealtimeGuardContext>,
) -> Result<Response, ProxyError> {
	let RequestUpgrade {
		upgrade_type,
		upgrade,
	} = req_upgrade_type;
	let buffer_limit = http::response_buffer_limit(&resp);
	let resp_upgrade_type = get_upgrade_type(resp.headers());
	// Case insensitive: https://www.rfc-editor.org/rfc/rfc6455.html#section-4.2.1
	if !resp_upgrade_type
		.as_ref()
		.is_some_and(|rt| upgrade_type.as_bytes().eq_ignore_ascii_case(rt.as_bytes()))
	{
		return Err(ProxyError::UpgradeFailed(
			Some(upgrade_type),
			resp_upgrade_type,
		));
	}
	let response_upgraded = resp
		.extensions_mut()
		.remove::<OnUpgrade>()
		.ok_or_else(|| ProxyError::ProcessingString("no upgrade".to_string()))?
		.await
		.map_err(|e| ProxyError::ProcessingString(format!("upgrade failed: {e:?}")))?;
	tokio::task::spawn(async move {
		let req = match upgrade.await {
			Ok(u) => u,
			Err(e) => {
				error!("upgrade error: {e}");
				return;
			},
		};
		let mut server = TokioIo::new(response_upgraded);
		if let Some(log) = log.as_ref()
			&& let Some(llm_req) = log.llm_request.as_ref()
			&& llm_req.input_format == InputFormat::Realtime
		{
			let llm = log.llm_response.clone();
			let llm_info = LLMInfo::new(llm_req.clone(), LLMResponse::default());
			llm.store(Some(llm_info));
			if let Some(guard_context) = realtime_guard_context {
				parse::websocket::guarded_realtime_proxy(
					TokioIo::new(req),
					server,
					buffer_limit,
					guard_context.prompt_guard,
					guard_context.policy_client,
					llm,
					guard_context.req_headers,
					guard_context.request_snapshot,
					log.guardrails.clone(),
				)
				.await;
				return;
			}
			let mut server = parse::websocket::parser(server, llm, buffer_limit).await;
			let _ = agent_core::copy::copy_bidirectional(
				&mut TokioIo::new(req),
				&mut server,
				&agent_core::copy::ConnectionResult {},
			)
			.await;
		} else {
			let _ = agent_core::copy::copy_bidirectional(
				&mut TokioIo::new(req),
				&mut server,
				&agent_core::copy::ConnectionResult {},
			)
			.await;
		}
		// Make sure we only emit log after we are done with the entire connection
		drop(log);
	});
	Ok(resp)
}

fn handle_connect_tunnel(connect: ConnectTunnel, resp: Response, log: DropOnLog) -> Response {
	tokio::task::spawn(async move {
		let Some(mut upstream) = connect
			.upstream
			.lock()
			.expect("CONNECT upstream lock")
			.take()
		else {
			return;
		};
		let downstream = match connect.upgrade.await {
			Ok(u) => u,
			Err(e) => {
				error!("CONNECT upgrade error: {e}");
				return;
			},
		};
		let mut downstream = TokioIo::new(downstream);
		let _ = agent_core::copy::copy_bidirectional(
			&mut downstream,
			&mut upstream,
			&agent_core::copy::ConnectionResult {},
		)
		.await;
		drop(log);
	});
	resp
}

fn snapshot_connect_request(
	log: &mut RequestLog,
	req: &mut Request,
) -> Option<cel::RequestSnapshot> {
	let mut snapshot = log.cel.cel_context.maybe_snapshot_request(req, false)?;
	if snapshot.path.path().is_empty()
		&& let Some(authority) = snapshot.host.clone()
	{
		let scheme = if log.tls_info.is_some() {
			Scheme::HTTPS
		} else {
			Scheme::HTTP
		};
		let mut parts = ::http::uri::Parts::default();
		parts.scheme = Some(scheme.clone());
		parts.authority = Some(authority);
		parts.path_and_query = Some(PathAndQuery::from_static("/"));
		if let Ok(uri) = Uri::from_parts(parts) {
			snapshot.path = uri;
			snapshot.scheme = Some(scheme);
		}
	}
	Some(snapshot)
}

/// Build the `x-istio-source` / `x-forwarded-network` / `baggage` headers added
/// to outbound HBONE CONNECTs.
pub(crate) fn build_hbone_headers(
	inputs: &ProxyInputs,
	source: Option<HboneSourceRole>,
) -> HboneHeaders {
	let baggage = inputs
		.stores
		.read_discovery()
		.self_workload
		.get()
		.map(format_baggage)
		.map(strng::new);
	HboneHeaders {
		source,
		forwarded_network: inputs.cfg.network.clone(),
		baggage,
	}
}

/// Format matches Istio's `baggageFormat`.
fn format_baggage(w: &Workload) -> String {
	format!(
		"k8s.cluster.name={},k8s.namespace.name={},k8s.deployment.name={},service.name={},service.version={}",
		w.cluster_id, w.namespace, w.workload_name, w.canonical_name, w.canonical_revision,
	)
}

/// Selects the ALPN protocol set for a SPIFFE-sourced upstream connection. An explicit `alpn` is
/// used verbatim regardless of the per-request hint; otherwise a version hint narrows the default
/// `h2,http/1.1` set to a single protocol.
fn spiffe_backend_alpns(
	spiffe_tls: &SpiffeBackendTLS,
	version_override: Option<::http::Version>,
) -> Vec<Vec<u8>> {
	match (&spiffe_tls.alpn, version_override) {
		(Some(alpn), _) => alpn.iter().map(|a| a.as_bytes().to_vec()).collect(),
		(None, Some(::http::Version::HTTP_11)) => vec![b"http/1.1".to_vec()],
		(None, Some(::http::Version::HTTP_2)) => vec![b"h2".to_vec()],
		(None, _) => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
	}
}

/// Resolves a [`BackendTLS`] policy into a concrete [`VersionedBackendTLS`] for this connection.
/// Static configs are returned directly; SPIFFE-sourced configs are built from the live
/// [`SpiffeClient`](control::spiffe::SpiffeClient) so they pick up SVID rotation.
fn resolve_backend_tls(
	inputs: &ProxyInputs,
	backend_tls: BackendTLS,
	http_version_override: Option<::http::Version>,
) -> Result<VersionedBackendTLS, ProxyError> {
	match &backend_tls.source {
		BackendTLSSource::Static(per_alpn_config) => {
			let config = per_alpn_config.config_for(http_version_override);
			Ok(VersionedBackendTLS {
				hostname_override: backend_tls.hostname_override.clone(),
				config,
				expected_identities: None,
				peer_identity_mode: transport::tls::PeerIdentityMode::Istio,
				client_certificate: None,
			})
		},
		BackendTLSSource::Spiffe(spiffe_tls) => {
			let spiffe = inputs.spiffe.as_ref().ok_or_else(|| {
				ProxyError::Processing(anyhow!(
					"backend TLS is configured for SPIFFE, but SPIFFE is not enabled; set config.spiffe.endpoint"
				))
			})?;
			let alpns = spiffe_backend_alpns(spiffe_tls, http_version_override);
			let config = spiffe
				.client_config(
					alpns,
					spiffe_tls.verify_sans.clone(),
					spiffe_tls.trust_domains.clone(),
				)
				.map_err(|e| ProxyError::Processing(anyhow!("SPIFFE backend TLS: {e}")))?;
			Ok(VersionedBackendTLS {
				hostname_override: backend_tls.hostname_override.clone(),
				config,
				expected_identities: None,
				peer_identity_mode: transport::tls::PeerIdentityMode::Spiffe,
				client_certificate: None,
			})
		},
		BackendTLSSource::Invalid(err) => Err(ProxyError::Processing(anyhow!(
			"backend TLS policy is invalid: {err}"
		))),
	}
}

pub async fn build_transport(
	inputs: &ProxyInputs,
	backend_call: &BackendCall,
	hbone_source: Option<HboneSourceRole>,
	backend_tls: Option<BackendTLS>,
	backend_tunnel: Option<&backend::Tunnel>,
	backend_http_version_override: Option<::http::Version>,
) -> Result<Transport, ProxyError> {
	let backend_tls = backend_tls
		.map(|btls| resolve_backend_tls(inputs, btls, backend_http_version_override))
		.transpose()?;
	let app_transport = if let Some(tls) = backend_tls {
		ApplicationTransport::Tls(tls)
	} else {
		ApplicationTransport::Plaintext
	};
	if let Some(tun) = backend_tunnel {
		let resolved;
		let call = if let Some(call) = backend_call.tunnel_proxy.as_deref() {
			call
		} else {
			let backend: BackendWithPolicies =
				super::resolve_simple_backend_with_policies(&tun.proxy, inputs)?.into();
			let pols =
				crate::proxy::tcpproxy::get_backend_policies(inputs, &backend, &tun.policies, None);
			resolved =
				TCPProxy::build_backend_call(&mut None, None, inputs, &backend.backend, pols, None)?;
			&resolved
		};
		let tunnel_backend_tls = call.backend_policies.backend_tls.clone();
		let tunnel_auth = call.backend_policies.backend_auth.clone();
		// This is a bounded recursion; this code is only called when backend_tunnel is set, and in this call
		// we never set it.
		let transport = Box::pin(build_transport(
			inputs,
			call,
			hbone_source,
			tunnel_backend_tls,
			None,
			// Currently we only support HTTP/1.1
			Some(::http::Version::HTTP_11),
		))
		.await?;
		trace!("built tunnel to {:?}", call.target);
		let token = if let Some(auth) = tunnel_auth {
			Some(auth::apply_tunnel_auth(&auth)?)
		} else {
			None
		};
		let tc = client::TunnelConfig {
			connection: Box::new(client::ConnectionConfig {
				transport,
				tcp: call.backend_policies.tcp.clone(),
				max_connection_duration: None,
				backend: None,
			}),
			target: call.target.clone(),
			token,
			connect_headers: backend_call.connect_headers.clone(),
			connect: tun.mode == backend::TunnelMode::Connect,
			dynamic_backend: call.dynamic_backend,
		};
		return Ok(Transport::Tunnel(app_transport, tc));
	}

	// Check if we should route through a waypoint proxy (ingress_use_waypoint)
	if let (Some(wp), Some(ca)) = (backend_call.waypoint(), &inputs.ca) {
		if ca.get_identity().await.is_ok() {
			tracing::debug!("using HBONE waypoint at {} for service", wp.address);
			return Ok(Transport::HboneWaypoint {
				waypoint_address: wp.address,
				identities: wp.identities.clone(),
				inner: app_transport,
			});
		} else {
			return Err(ProxyError::Processing(anyhow::anyhow!(
				"ingress_use_waypoint: wanted HBONE to waypoint but CA is not available"
			)));
		}
	}

	// Check if we need double hbone
	if let (
		Some((gw_addr, gw_identities)),
		Some((InboundProtocol::HBONE, waypoint_identities)),
		Some(ca),
	) = (
		backend_call.network_gateway(),
		&backend_call.transport_override,
		&inputs.ca,
	) {
		if ca.get_identity().await.is_ok() {
			// Extract gateway IP from the gateway address
			let gateway_ip = match &gw_addr.destination {
				types::discovery::gatewayaddress::Destination::Address(net_addr) => net_addr.address,
				types::discovery::gatewayaddress::Destination::Hostname(_) => {
					warn!("hostname-based gateway addresses not yet supported");
					return Ok(app_transport.into());
				},
			};

			let gateway_socket_addr = SocketAddr::new(gateway_ip, gw_addr.hbone_mtls_port);

			tracing::debug!(
				"using double hbone through gateway {:?} at {}",
				gw_addr,
				gateway_socket_addr
			);
			return Ok(Transport::DoubleHbone {
				gateway_address: gateway_socket_addr,
				gateway_identities: gw_identities.clone(),
				waypoint_identities: waypoint_identities.clone(),
				inner: app_transport,
				headers: build_hbone_headers(inputs, hbone_source),
			});
		} else {
			warn!("wanted double hbone but CA is not available");
			return Ok(app_transport.into());
		}
	}

	Ok(match (&backend_call.transport_override, &inputs.ca) {
		// Use legacy mTLS if they did not define a TLS policy. We could do double TLS but Istio doesn't,
		// so maintain bug-for-bug parity
		(Some((InboundProtocol::LegacyIstioMtls, idents)), Some(ca))
			if matches!(app_transport, ApplicationTransport::Plaintext) =>
		{
			if let Ok(id) = ca.get_identity().await {
				Some(id.legacy_mtls(idents.clone())).into()
			} else {
				warn!("wanted TLS but CA is not available");
				app_transport.into()
			}
		},
		(Some((InboundProtocol::HBONE, idents)), Some(ca)) => {
			if ca.get_identity().await.is_ok() {
				Transport::Hbone(
					app_transport,
					backend_call.hbone_port,
					idents.clone(),
					build_hbone_headers(inputs, hbone_source),
				)
			} else {
				warn!("wanted TLS but CA is not available");
				app_transport.into()
			}
		},
		(_, _) => app_transport.into(),
	})
}

async fn build_backend_transport(
	inputs: &ProxyInputs,
	backend_call: &BackendCall,
	hbone_source: Option<HboneSourceRole>,
	client_certificate: Option<&http::backendtls::ClientCertificate>,
) -> Result<Transport, ProxyError> {
	if let Some(certificate) = client_certificate {
		let tls = backend_call
			.backend_policies
			.backend_tls
			.as_ref()
			.ok_or_else(|| {
				ProxyError::SubstrateEgressDenied(
					"provider client certificate requires HTTPS backend TLS".to_owned(),
				)
			})?;
		if tls.has_client_identity() {
			return Err(ProxyError::SubstrateEgressDenied(
				"provider client certificate conflicts with the configured backend TLS identity".to_owned(),
			));
		}
		let version = backend_call
			.backend_policies
			.http
			.as_ref()
			.and_then(|http| http.version)
			.or(backend_call.http_version_override);
		let tls = resolve_backend_tls(inputs, tls.clone(), version)?;
		return build_transport(
			inputs,
			backend_call,
			hbone_source,
			None,
			backend_call.backend_policies.tunnel.as_ref(),
			version,
		)
		.await
		.map(|transport| replace_application_tls(transport, certificate.apply_to(&tls)));
	}
	build_transport(
		inputs,
		backend_call,
		hbone_source,
		backend_call.backend_policies.backend_tls.clone(),
		backend_call.backend_policies.tunnel.as_ref(),
		backend_call
			.backend_policies
			.http
			.as_ref()
			.and_then(|h| h.version)
			.or(backend_call.http_version_override),
	)
	.await
}

fn replace_application_tls(transport: Transport, tls: VersionedBackendTLS) -> Transport {
	let application = ApplicationTransport::Tls(tls);
	match transport {
		Transport::Plain(_) => Transport::Plain(application),
		Transport::Tunnel(_, config) => Transport::Tunnel(application, config),
		Transport::Hbone(_, port, identities, headers) => {
			Transport::Hbone(application, port, identities, headers)
		},
		Transport::DoubleHbone {
			gateway_address,
			gateway_identities,
			waypoint_identities,
			headers,
			..
		} => Transport::DoubleHbone {
			gateway_address,
			gateway_identities,
			waypoint_identities,
			inner: application,
			headers,
		},
		Transport::HboneWaypoint {
			waypoint_address,
			identities,
			..
		} => Transport::HboneWaypoint {
			waypoint_address,
			identities,
			inner: application,
		},
	}
}

pub fn get_backend_policies(
	inputs: &ProxyInputs,
	// Backend, and policies specifically inlined on this backend object
	backend: &BackendWithPolicies,
	inline_policies: &[BackendTrafficPolicy],
	path: Option<RoutePath>,
) -> BackendPolicies {
	inputs.stores.read_binds().backend_policies(
		backend.backend.target_ref(),
		// Precedence: Selector < Backend inline < backendRef inline
		// Note this differs from the logical chain of objects (Route -> backendRef -> backend),
		// because a backendRef is actually more specific: its one *specific usage* of the backend.
		// For example, we may say to use TLS for a Backend, but in a specific TLSRoute backendRef we disable
		// as it is already TLS.
		&[&backend.inline_policies, inline_policies],
		path,
	)
}

pub struct MustSnapshot<'a>(&'a mut Option<Request>);

impl<'a> MustSnapshot<'a> {
	pub fn new(req: &'a mut Option<Request>) -> Self {
		Self(req)
	}
	pub fn take_and_snapshot_clearing_extensions(
		self,
		log: Option<&mut &mut RequestLog>,
	) -> Result<Request, ProxyError> {
		self.take_and_snapshot(log, true)
	}
	pub fn take_and_snapshot_without_clearing_extensions(
		self,
		log: Option<&mut &mut RequestLog>,
	) -> Result<Request, ProxyError> {
		self.take_and_snapshot(log, false)
	}
	fn take_and_snapshot(
		self,
		mut log: Option<&mut &mut RequestLog>,
		clear: bool,
	) -> Result<Request, ProxyError> {
		if let Some(mut req) = self.0.take() {
			if let Some(l) = log.take() {
				// Do not clear extensions
				l.request_snapshot = l
					.cel
					.cel_context
					.maybe_snapshot_request(&mut req, clear)
					.map(Arc::new);
			};
			Ok(req)
		} else {
			Err(ProxyError::ProcessingString(
				"request already snapshot".into(),
			))
		}
	}
}

impl Deref for MustSnapshot<'_> {
	type Target = Request;
	fn deref(&self) -> &Self::Target {
		self.0.as_ref().expect("unreachable")
	}
}
impl DerefMut for MustSnapshot<'_> {
	fn deref_mut(&mut self) -> &mut Self::Target {
		self.0.as_mut().expect("unreachable")
	}
}

/// A concrete target resolved by an in-process dynamic backend implementation.
///
/// This is deliberately distinct from a configured CEL target expression: the
/// latter is evaluated against the request at the dynamic-backend boundary,
/// while this value is already a trusted, concrete result of that operation.
#[derive(Debug, Clone)]
pub struct DynamicBackendOverride(pub Target);

pub fn target_from_request(req: &Request) -> Result<Target, ProxyError> {
	let host = http::get_host(req)?;
	let port = req
		.uri()
		.port_u16()
		.unwrap_or_else(|| match req.uri().scheme() {
			Some(s) if *s == Scheme::HTTPS => 443,
			_ => 80,
		});
	Ok(Target::from((host, port)))
}

/// Resolves a dynamic backend to a concrete target with consistent precedence:
/// an in-process result, then the configured CEL expression, then the
/// caller-provided protocol fallback.
pub(super) fn resolve_dynamic_backend_target<'a>(
	in_process: Option<&'a DynamicBackendOverride>,
	executor: &'a crate::cel::Executor<'a>,
	expr: &'a Option<Arc<crate::cel::Expression>>,
	fallback: impl FnOnce() -> Result<Target, ProxyError>,
) -> Result<Target, ProxyError> {
	match (in_process, expr.as_deref()) {
		(Some(target), _) => Ok(target.0.clone()),
		(None, Some(expr)) => evaluate_dynamic_backend_target(executor, expr),
		(None, None) => fallback(),
	}
}

fn evaluate_dynamic_backend_target(
	executor: &crate::cel::Executor<'_>,
	expr: &crate::cel::Expression,
) -> Result<Target, ProxyError> {
	let value = executor.eval(expr).map_err(|e| {
		ProxyError::ProcessingString(format!("dynamic backend target expression eval: {e}"))
	})?;
	let json = value.json().map_err(|e| {
		ProxyError::ProcessingString(format!(
			"dynamic backend target expression JSON conversion: {e}"
		))
	})?;
	let serde_json::Value::String(s) = json else {
		return Err(ProxyError::ProcessingString(
			"dynamic backend target expression must evaluate to a host:port string".to_string(),
		));
	};
	let target = Target::try_from(s.as_str())
		.map_err(|e| ProxyError::ProcessingString(format!("dynamic backend target {s:?}: {e}")))?;
	match target {
		Target::Address(_) | Target::Hostname(_, _) => Ok(target),
		Target::UnixSocket(_) => Err(ProxyError::ProcessingString(format!(
			"dynamic backend target {s:?} must be a host:port"
		))),
	}
}

fn resolve_tunnel_backend_call(
	inputs: &ProxyInputs,
	tunnel: &backend::Tunnel,
	req: &Request,
) -> Result<BackendCall, ProxyError> {
	let backend = super::resolve_tunnel_backend(&tunnel.proxy, inputs)?;
	let policies =
		crate::proxy::tcpproxy::get_backend_policies(inputs, &backend, &tunnel.policies, None);
	if let Backend::Dynamic(_, expr) = &backend.backend {
		let executor = crate::cel::Executor::new_request(req);
		let target = resolve_dynamic_backend_target(
			req.extensions().get::<DynamicBackendOverride>(),
			&executor,
			expr,
			|| target_from_request(req),
		)?;
		let mut call = BackendCall::new(target, policies);
		call.dynamic_backend = true;
		return Ok(call);
	}
	TCPProxy::build_backend_call(&mut None, None, inputs, &backend.backend, policies, None)
}

fn configure_tunnel_backend_call(
	inputs: &ProxyInputs,
	req: &mut Request,
	backend_call: &mut BackendCall,
) -> Result<(), ProxyError> {
	let Some(tunnel) = backend_call.backend_policies.tunnel.clone() else {
		return Ok(());
	};
	if let Some(state) = req
		.extensions()
		.get::<http::substrate::SubstrateRequestState>()
		&& req.extensions().get::<DynamicBackendOverride>().is_some()
	{
		backend_call.target =
			Target::try_from(state.connect_authority().as_str()).map_err(|error| {
				ProxyError::ProcessingString(format!("invalid Substrate CONNECT authority: {error}"))
			})?;
	}
	if let Some(state) = req
		.extensions()
		.get::<http::substrate::SubstrateRequestState>()
	{
		backend_call.connect_headers = vec![(
			HeaderName::from_static("ate-target-actor"),
			state.target_actor_header(),
		)];
	}
	backend_call.set_tunnel_proxy(resolve_tunnel_backend_call(inputs, &tunnel, req)?);
	Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn apply_inference_routing(
	policies: &BackendPolicies,
	policy_client: PolicyClient,
	req: &mut Request,
	log: &mut Option<&mut RequestLog>,
) -> Result<
	(
		Option<Box<http::ext_proc::InferencePoolRouter>>,
		ServiceCallOverride,
	),
	ProxyError,
> {
	let mut maybe_inference = policies.build_inference(policy_client);
	let inference_result = if let Some(maybe_inference) = maybe_inference.as_mut() {
		Box::pin(maybe_inference.mutate_request(req)).await?
	} else {
		Default::default()
	};
	log.add(|l| l.inference_pool = inference_result.destination.clone());

	let destination_passthrough = inference_result.destination.is_some()
		&& matches!(
			inference_result.destination_mode,
			InferenceRoutingDestinationMode::Passthrough
		);
	// Explicit inference and stateful MCP destinations take precedence over stateless affinity.
	// In practice inference and MCP pinning do not conflict because they target different backends.
	let destination = inference_result
		.destination
		.or(policies.override_dest.map(Target::Address));
	let affinity_key = if destination.is_none() {
		policies
			.session_affinity
			.as_ref()
			.and_then(|policy| policy.affinity_key(req))
	} else {
		None
	};
	let service_override = ServiceCallOverride {
		destination,
		destination_passthrough,
		inference_failed_open: inference_result.failed_open,
		affinity_key,
	};

	Ok((maybe_inference, service_override))
}

/// Builds a call for an already-resolved simple backend without re-entering
/// full AI or MCP backend dispatch.
#[allow(clippy::too_many_arguments)]
async fn build_simple_backend_call(
	inputs: &ProxyInputs,
	policy_client: PolicyClient,
	backend: &SimpleBackend,
	policies: Arc<BackendPolicies>,
	req: &mut Request,
	log: &mut Option<&mut RequestLog>,
	hbone_source: Option<HboneSourceRole>,
) -> Result<
	(
		BackendCall,
		Option<Box<http::ext_proc::InferencePoolRouter>>,
	),
	ProxyError,
> {
	let (maybe_inference, service_override) =
		apply_inference_routing(&policies, policy_client, req, log).await?;
	let backend_call = match backend {
		SimpleBackend::Service(svc, port) => {
			// If user explicitly set auto hostname, we support it for Service.
			// Otherwise, the implicit default only applies to AgentgatewayBackend.
			if let Some(auto) = req.extensions_mut().get_mut::<AutoHostname>()
				&& auto.explicit
			{
				auto.target = Some(svc.hostname.clone());
			}
			build_service_call(
				inputs,
				policies,
				log,
				service_override,
				svc,
				port,
				req.uri().host(),
				hbone_source,
			)?
		},
		SimpleBackend::Opaque(_, target) => BackendCall::from_shared(target.clone(), policies),
		SimpleBackend::Aws(_, config) => {
			http::modify_req_uri(req, |uri| {
				let host_with_port = format!("{}:443", config.get_host());
				uri.authority =
					Some(Authority::try_from(host_with_port.as_str()).map_err(anyhow::Error::msg)?);
				uri.path_and_query = Some(PathAndQuery::from_str(&config.get_path())?);
				Ok(())
			})
			.map_err(ProxyError::Processing)?;

			req.extensions_mut().insert(llm::bedrock::AwsRegion {
				region: config.region().to_string(),
			});

			req
				.extensions_mut()
				.insert(auth::aws::DefaultAwsServiceName(
					config.service_name().to_string(),
				));

			let default_policies = BackendPolicies {
				backend_tls: Some(http::backendtls::SYSTEM_TRUST.clone()),
				backend_auth: Some(auth::BackendAuth::new(auth::BackendAuthKind::Aws(
					auth::AwsAuth::Implicit {
						service_name: Some(config.service_name().to_string()),
						region: None,
						assume_role: None,
						source_credentials_cache: Default::default(),
						assume_role_cache: Default::default(),
					},
				))),
				..Default::default()
			};
			BackendCall::new(
				Target::Hostname(config.get_host().into(), 443),
				default_policies.merge(policies.as_ref().clone()),
			)
		},
		SimpleBackend::Invalid => {
			return Err(ProxyError::BackendDoesNotExist);
		},
	};
	Ok((backend_call, maybe_inference))
}

// Explicit policy routes retain their suffix semantics and override native model classification.
fn resolve_llm_route_type(
	policy: Option<&llm::Policy>,
	model_route_type: Option<RouteType>,
	path: &str,
) -> RouteType {
	if let Some(policy) = policy
		&& !policy.routes.is_empty()
	{
		return policy.resolve_route(path);
	}

	model_route_type.unwrap_or(RouteType::Completions)
}

/// Translates the incoming LLM request for the provider.
///
/// Kept out of `make_backend_call`: in debug builds each boxed provider future here takes several
/// KB of the poll frame, and `make_backend_call` stays on the stack through nested backend calls
/// (e.g. OAuth token exchange).
async fn process_llm_request(
	llm: &llm::NamedAIProvider,
	route_type: RouteType,
	backend_info: &auth::BackendInfo,
	policies: Option<&llm::Policy>,
	req: Request,
	log: &mut Option<&mut RequestLog>,
	catalog: agent_llm::model_catalog::Catalog<'_>,
) -> Result<RequestResult, ProxyError> {
	Ok(match route_type {
		RouteType::Completions => Box::pin(llm.provider.process_completions_request(
			backend_info,
			policies,
			req,
			llm.tokenize,
			log,
			catalog,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::Messages => Box::pin(llm.provider.process_messages_request(
			backend_info,
			policies,
			req,
			llm.tokenize,
			log,
			catalog,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::Responses => Box::pin(llm.provider.process_responses_request(
			backend_info,
			policies,
			req,
			llm.tokenize,
			log,
			catalog,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::Embeddings => Box::pin(llm.provider.process_embeddings_request(
			backend_info,
			policies,
			req,
			llm.tokenize,
			log,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::Rerank => {
			Box::pin(
				llm
					.provider
					.process_rerank_request(backend_info, policies, req, llm.tokenize, log),
			)
			.await
			.map_err(ProxyError::AIRequest)?
		},
		RouteType::Decisions => Box::pin(llm.provider.process_decisions_request(
			backend_info,
			policies,
			req,
			llm.tokenize,
			log,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::SystemOne => Box::pin(llm.provider.process_systemone_request(
			backend_info,
			policies,
			req,
			llm.tokenize,
			log,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::AnthropicTokenCount => {
			Box::pin(
				llm
					.provider
					.process_count_tokens_request(backend_info, req, policies, log, catalog),
			)
			.await
			.map_err(ProxyError::AIRequest)?
		},
		RouteType::GenerateContent => Box::pin(llm.provider.process_gemini_request(
			backend_info,
			policies,
			req,
			llm.tokenize,
			log,
			catalog,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::GeminiCountTokens => Box::pin(llm.provider.process_gemini_count_tokens_request(
			backend_info,
			policies,
			req,
			log,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::Detect => Box::pin(llm.provider.process_detect_request(
			backend_info,
			policies,
			req,
			log,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		_ => unreachable!(),
	})
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::result_large_err)]
async fn make_backend_call(
	inputs: Arc<ProxyInputs>,
	mut route_policies: Arc<store::LLMRequestPolicies>,
	backend: &Backend,
	mut base_policies: Arc<BackendPolicies>,
	route_path: Option<RoutePath<'_>>,
	mut req: MustSnapshot<'_>,
	mut log: Option<&mut RequestLog>,
	response_policies: &mut ResponsePolicies,
	substrate_state: &mut Option<http::substrate::SubstrateRequestState>,
) -> Result<Response, ProxyError> {
	let callout = req.extensions_mut().remove::<Callout>().is_some();
	let resolved_backend;
	let mut model_route_type = None;
	let backend = if let Backend::LLMRouter(_, router) = backend {
		if let Some(path_match) = router.trace_path(&req) {
			log.add(|log| log.path_match = Some(path_match));
		}
		let client = PolicyClient::new(inputs.clone()).with_parent(&req);
		let resolved = router
			.resolve(&mut req, &inputs.model_catalog, &client)
			.await;
		if let Some(original_model) = req.extensions().get::<model_router::OriginalModel>() {
			log.add(|log| log.original_model = Some(original_model.0.clone()));
		}
		let resolved = match resolved {
			model_router::ResolveResult::ModelDiscovery(resp) => {
				log.add(|log| log.model_discovery = true);
				return Err(ProxyError::direct_response(resp));
			},
			model_router::ResolveResult::Rejected(reason, resp) => {
				return Err(ProxyError::direct_response_from(reason, resp));
			},
			model_router::ResolveResult::Error(e) => return Err(ProxyError::ModelRouter(e)),
			model_router::ResolveResult::Backend(resolved) => resolved,
		};
		model_route_type = Some(resolved.route_type);
		let selected_backend = resolve_backend(resolved.backend, inputs.as_ref())?;
		let concrete_policies = get_backend_policies(
			inputs.as_ref(),
			&selected_backend.backend,
			&selected_backend.inline_policies,
			route_path.clone(),
		);
		route_policies = route_policies.merge_backend_policies(Some(resolved.llm_policy));
		base_policies = Arc::new(base_policies.as_ref().clone().merge(concrete_policies));
		resolved_backend = Box::new(selected_backend.backend.backend);
		resolved_backend.as_ref()
	} else {
		backend
	};

	let policy_client = PolicyClient::new(inputs.clone()).with_parent(&req);
	let hbone_source = req
		.extensions()
		.get::<WaypointService>()
		.map(|_| HboneSourceRole::Waypoint)
		.or(Some(HboneSourceRole::Gateway));

	// The MCP backend aggregates multiple backends into a single backend.
	// In some cases, we want to treat this as a normal backend, so we swap it out.
	let (backend, policies) = match backend {
		Backend::MCP(_, mcp_backend) => {
			if let Some(be) =
				inputs
					.clone()
					.mcp_state
					.should_passthrough(&base_policies, mcp_backend, &req)
			{
				let target = super::resolve_simple_backend_with_policies(&be, inputs.as_ref())?;
				let tgt = target.backend.target();
				let policies = inputs
					.stores
					.read_binds()
					.sub_backend_policies(tgt, Some(&target.inline_policies));

				(
					&Backend::from(target.backend),
					Arc::new(base_policies.as_ref().clone().merge(policies)),
				)
			} else {
				(backend, base_policies)
			}
		},
		_ => (backend, base_policies),
	};
	let substrate_selection = Box::pin(handle_substrate_backend_selection(&mut req, backend)).await;
	if let Some(state) = req
		.extensions()
		.get::<http::substrate::SubstrateRequestState>()
	{
		*substrate_state = Some(state.clone());
		let resume = state.resume();
		let actor_uid = state.actor_uid();
		let route_duration = state.route_duration();
		let route_outcome = state.route_outcome();
		log.add(|l| {
			l.ate_router_resume = Some(resume);
			l.ate_actor_uid = actor_uid;
			l.ate_router_route_duration = Some(route_duration);
			l.ate_router_outcome = route_outcome;
		});
	}
	substrate_selection?;

	log.add(|l| {
		l.backend_info = Some(backend.backend_info());
		if let Some(bp) = backend.backend_protocol() {
			l.backend_protocol = Some(bp)
		}
	});

	let (backend_call, maybe_inference) = match backend {
		Backend::AI(n, ai) => {
			let affinity_key = policies
				.session_affinity
				.as_ref()
				.and_then(|policy| policy.affinity_key(&req));
			// A provider backed by a Service is scaled by the mean health of the Service's endpoints,
			// and is unavailable when all of them are evicted.
			let (provider, handle) = {
				let discovery = inputs.stores.read_discovery();
				ai.select_provider(affinity_key, |p| match &p.provider_backend {
					Some(SimpleBackendReference::Service { name, .. }) => discovery
						.services
						.get_by_namespaced_host(name)
						.and_then(|svc| svc.endpoints.mean_health()),
					_ => Some(1.0),
				})
			}
			.ok_or(ProxyError::NoHealthyEndpoints)?;
			if provider.provider_backend.is_some() {
				log.add(move |l| l.delegated_provider_request_handle = Some(handle));
			} else {
				log.add(move |l| l.request_handle = Some(handle));
			}
			let sub_backend_name = BackendTargetRef::Backend {
				name: n.name.as_ref(),
				namespace: n.namespace.as_ref(),
				section: Some(provider.name.as_ref()),
				kind: n.kind.as_deref(),
			};
			let sub_backend_policies = inputs
				.stores
				.read_binds()
				.sub_backend_policies(sub_backend_name, Some(&provider.inline_policies));

			let provider_defaults = BackendPolicies {
				health: ai.default_health.clone(),
				llm_provider: Some(provider.clone()),
				..Default::default()
			};
			if let Some(provider_backend) = &provider.provider_backend {
				let provider_policies = provider_defaults
					.merge(policies.as_ref().clone())
					.merge(sub_backend_policies);
				log.add(|l| {
					l.delegated_provider_health_policy = provider_policies.health.clone();
					provider_policies.register_cel_expressions(l.cel.ctx());
				});
				let provider_backend =
					super::resolve_simple_backend_with_policies(provider_backend, inputs.as_ref())?;
				// Use backend_policies (not sub_backend_policies) so policies indexed without a
				// port -- like the InferenceRouting policy the controller attaches to an
				// InferencePool's synthesized service -- are found for the provider backend.
				let provider_backend_policies = inputs.stores.read_binds().backend_policies(
					provider_backend.backend.target(),
					&[&provider_backend.inline_policies],
					None,
				);
				let effective_policies = provider_policies.merge(provider_backend_policies);

				build_simple_backend_call(
					&inputs,
					policy_client.clone(),
					&provider_backend.backend,
					effective_policies.into(),
					&mut req,
					&mut log,
					hbone_source,
				)
				.await?
			} else {
				let provider_defaults = match &provider.host_override {
					Some(_) => provider_defaults,
					None => {
						let pol = provider
							.provider
							.default_connector_policies()
							.ok_or_else(|| {
								ProxyError::ProcessingString(
									"custom providers require an explicit host override or provider backend"
										.to_string(),
								)
							})?;
						pol.merge(provider_defaults)
					},
				};
				// Defaults for the provider < Backend level policies < Sub Backend
				let effective_policies = Arc::new(
					provider_defaults
						.merge(policies.as_ref().clone())
						.merge(sub_backend_policies),
				);
				// Resolve the LLM route before picking the connection target: some providers serve
				// routes from different hosts (e.g. Bedrock rerank uses bedrock-agent-runtime).
				let route_type = resolve_llm_route_type(
					route_policies
						.clone()
						.merge_backend_policies(effective_policies.llm.clone())
						.llm
						.as_deref(),
					model_route_type,
					req.uri().path(),
				);
				let target = match &provider.host_override {
					Some(target) => target.clone(),
					None => provider
						.provider
						.default_connector_target(route_type)
						.ok_or_else(|| {
							ProxyError::ProcessingString(
								"custom providers require an explicit host override or provider backend"
									.to_string(),
							)
						})?,
				};
				let (maybe_inference, _) = apply_inference_routing(
					&effective_policies,
					policy_client.clone(),
					&mut req,
					&mut log,
				)
				.await?;
				(
					BackendCall::from_shared(target, effective_policies),
					maybe_inference,
				)
			}
		},
		Backend::Service(svc, port) => {
			let simple = SimpleBackend::Service(svc.clone(), *port);
			build_simple_backend_call(
				&inputs,
				policy_client.clone(),
				&simple,
				policies,
				&mut req,
				&mut log,
				hbone_source,
			)
			.await?
		},
		Backend::Opaque(name, target) => {
			let simple = SimpleBackend::Opaque(name.clone(), target.clone());
			build_simple_backend_call(
				&inputs,
				policy_client.clone(),
				&simple,
				policies,
				&mut req,
				&mut log,
				hbone_source,
			)
			.await?
		},
		Backend::Aws(name, config) => {
			let simple = SimpleBackend::Aws(name.clone(), config.clone());
			build_simple_backend_call(
				&inputs,
				policy_client.clone(),
				&simple,
				policies,
				&mut req,
				&mut log,
				hbone_source,
			)
			.await?
		},
		Backend::Dynamic(_, _) if policies.inference_routing.is_some() => {
			return Err(ProxyError::ProcessingString(
				"inferenceRouting is not supported with dynamic backends".to_string(),
			));
		},
		Backend::Dynamic(_, expr) => {
			let executor = crate::cel::Executor::new_request(&req);
			let target = resolve_dynamic_backend_target(
				req.extensions().get::<DynamicBackendOverride>(),
				&executor,
				expr,
				|| target_from_request(&req),
			)?;
			let mut policies = policies;
			if req.extensions().get::<ActorIdentity>().is_some()
				&& req.extensions().get::<EgressRequestProtocol>() == Some(&EgressRequestProtocol::Https)
				&& policies.backend_tls.is_none()
			{
				// Originate TLS when the actor used HTTPS.
				// Explicit settings can supply
				// private roots or client identity.
				Arc::make_mut(&mut policies).backend_tls = Some(http::backendtls::SYSTEM_TRUST.clone());
			}
			let backend_call = BackendCall::from_shared(target, policies);
			(backend_call, None)
		},
		Backend::Internal(_, _) => (
			BackendCall::from_shared(Target::Hostname("internal".into(), 80), policies),
			None,
		),
		Backend::MCP(name, backend) => {
			let inputs = inputs.clone();
			let backend = backend.clone();
			set_backend_cel_context(&mut req, log.as_ref(), None);
			let name = name.clone();
			let Some(log) = log else {
				return Err(ProxyError::ProcessingString(
					"invalid: log required for MCP".to_string(),
				));
			};
			let response = Box::pin(
				inputs
					.clone()
					.mcp_state
					.serve(inputs, name, backend, policies.as_ref().clone(), req, log)
					.assert_size::<{ MCP_SERVE_FUTURE_SIZE }>(),
			)
			.await?;
			return Ok(http::timeout::apply_response_idle_timeout(
				response,
				response_policies.timeout.as_ref(),
			));
		},
		Backend::LLMRouter(_, _) => unreachable!("LLMRouter is resolved before backend calls"),
		Backend::Invalid => return Err(ProxyError::BackendDoesNotExist),
	};
	log.add(|l| l.health_policy = backend_call.backend_policies.health.clone());
	if let Some(log) = log.as_mut() {
		backend_call
			.backend_policies
			.register_cel_expressions(log.cel.ctx());
		// Provider policies are only known once a provider is selected.
		if let Backend::AI(..) = backend {
			Box::pin(set_protocol_cel_context(
				&mut req,
				RequestProtocol::AI,
				backend,
				log.cel.ctx(),
			))
			.await?;
		}
		Box::pin(log.cel.ctx().maybe_buffer_request_body(&mut req)).await?;
	}
	set_backend_cel_context(
		&mut req,
		log.as_ref(),
		backend_call.static_target.then_some(&backend_call.target),
	);
	// Apply auth before LLM request setup, so the providers can assume auth is in standardized header
	// Apply auth as early as possible so any ext_proc or transformations won't be repeated on retries in case it fails.
	let backend_info = auth::BackendInfo {
		target: backend.target(),
		call_target: backend_call.target.clone(),
		inputs: inputs.clone(),
	};
	apply_backend_policies(
		backend_info.clone(),
		policy_client.clone(),
		&backend_call,
		&mut req,
		&mut log,
		response_policies,
	)
	.await?;

	Box::pin(send_backend_call(
		inputs,
		route_policies,
		backend,
		backend_call,
		maybe_inference,
		req,
		log,
		response_policies,
		policy_client,
		hbone_source,
		callout,
		model_route_type,
		backend_info,
	))
	.await
}

#[allow(clippy::too_many_arguments)]
async fn send_backend_call(
	inputs: Arc<ProxyInputs>,
	route_policies: Arc<store::LLMRequestPolicies>,
	backend: &Backend,
	mut backend_call: BackendCall,
	mut maybe_inference: Option<Box<http::ext_proc::InferencePoolRouter>>,
	mut req: MustSnapshot<'_>,
	mut log: Option<&mut RequestLog>,
	response_policies: &mut ResponsePolicies,
	policy_client: PolicyClient,
	hbone_source: Option<HboneSourceRole>,
	callout: bool,
	model_route_type: Option<RouteType>,
	backend_info: auth::BackendInfo,
) -> Result<Response, ProxyError> {
	// For Dynamic backends, re-resolve the target from the (now potentially transformed)
	// request URI (or re-evaluate the target expression, if any dynamic metadata it reads
	// could have been affected). This allows policies like `:authority` overrides (e.g., VPC
	// endpoint routing) to take effect on the actual upstream connection target.
	if let Backend::Dynamic(_, expr) = backend {
		let executor = crate::cel::Executor::new_request(&req);
		backend_call.target = resolve_dynamic_backend_target(
			req.extensions().get::<DynamicBackendOverride>(),
			&executor,
			expr,
			|| target_from_request(&req),
		)?;
	}
	configure_tunnel_backend_call(&inputs, &mut req, &mut backend_call)?;

	log.add(|l| {
		l.endpoint = Some(backend_call.target.clone());
	});

	let llm_request_policies =
		route_policies.merge_backend_policies(backend_call.backend_policies.llm.clone());

	set_backend_cel_context(
		&mut req,
		log.as_ref(),
		backend_call.static_target.then_some(&backend_call.target),
	);

	let (mut req, llm_response_policies, llm_request) =
		if let Some(llm) = &backend_call.backend_policies.llm_provider {
			// LLM requires CEL execution after the snapshot so we do not clear extensions
			let mut req = req.take_and_snapshot_without_clearing_extensions(log.as_mut())?;
			let route_type = resolve_llm_route_type(
				llm_request_policies.llm.as_deref(),
				model_route_type,
				req.uri().path(),
			);
			if matches!(route_type, RouteType::Detect | RouteType::Passthrough)
				&& let Some(provider_model) = llm.provider.override_model()
			{
				if let Err(resp) = model_router::rewrite_uri_model(&mut req, provider_model.as_str()) {
					return Err(ProxyError::direct_response_from(
						ProxyResponseReason::InvalidRequest,
						*resp,
					));
				}
				if let Err(resp) = Box::pin(model_router::rewrite_multipart_request_model(
					&mut req,
					provider_model.as_str(),
				))
				.await
				{
					return Err(ProxyError::direct_response_from(
						ProxyResponseReason::InvalidRequest,
						*resp,
					));
				}
			}
			trace!("llm: route {} to {route_type:?}", req.uri().path());
			let llm_provider = llm.provider.provider().to_string();
			dtrace::trace(|trace| {
				trace.llm_route_resolved(llm_provider.clone(), format!("{route_type:?}"))
			});
			// First, we process the incoming request. This entails translating to the relevant provider,
			// and parsing the request to build the LLMRequest for logging/etc, and applying LLM policies like
			// prompt enrichment, prompt guard, etc.
			match route_type {
				RouteType::Completions
				| RouteType::Messages
				| RouteType::Responses
				| RouteType::AnthropicTokenCount
				| RouteType::GenerateContent
				| RouteType::GeminiCountTokens
				| RouteType::Embeddings
				| RouteType::Rerank
				| RouteType::Decisions
				| RouteType::SystemOne
				| RouteType::Detect => {
					let request_body_limit = crate::http::buffer_limit(&req);
					let req = req.map(|b| {
						dtrace::TracingBody::maybe_wrap("llm request before translation", b, request_body_limit)
					});
					let r = process_llm_request(
						llm,
						route_type,
						&backend_info,
						llm_request_policies.llm.as_deref(),
						req,
						&mut log,
						Some(inputs.model_catalog.as_handle()),
					)
					.await?;
					let (mut req, llm_request, upstream_route_type) = match r {
						RequestResult::Success {
							request,
							llm_request,
							upstream_route_type,
						} => (request, llm_request, upstream_route_type),
						RequestResult::DirectResponse(dr) => return Err(ProxyError::direct_response(dr)),
						RequestResult::Rejected(dr) => {
							return Err(ProxyError::direct_response_from(
								ProxyResponseReason::InvalidRequest,
								dr,
							));
						},
						RequestResult::GuardrailRejected {
							response,
							guardrail,
						} => {
							return Err(ProxyError::GuardrailRejected {
								guardrail,
								response: Box::new(http::SyncResponse::new(response)),
							});
						},
					};
					dtrace::trace(|trace| {
						trace.llm_request_detected(
							llm_provider.clone(),
							format!("{:?}", llm_request.input_format),
							Some(format!("{upstream_route_type:?}")),
							llm_request.request_model.to_string(),
							llm_request.streaming,
						);
					});
					// If a user doesn't configure explicit overrides for connecting to a provider, setup default
					// paths, TLS, etc.
					llm
						.provider
						.setup_request(
							&mut req,
							upstream_route_type,
							Some(&llm_request),
							llm.path_override.as_deref(),
							llm.path_prefix.as_deref(),
							llm.host_override.is_some(),
							Some(&mut backend_call.target),
							Some(inputs.model_catalog.as_handle()),
						)
						.map_err(ProxyError::Processing)?;

					// Apply all policies (rate limits, prompt guards, enrichment)
					// count_tokens skips policies (no tokens generated, no prompts to manipulate)
					let response_policies = if matches!(
						route_type,
						RouteType::AnthropicTokenCount | RouteType::GeminiCountTokens
					) {
						LLMResponsePolicies::default()
					} else {
						Box::pin(
							apply_llm_request_policies(
								&llm_request_policies,
								policy_client.clone(),
								&mut req,
								&llm_request,
								&mut response_policies.rate_limit_headers,
							)
							.assert_size::<{ LLM_REQUEST_POLICIES_FUTURE_SIZE }>(),
						)
						.await?
					};
					log.add(|l| l.llm_request = Some(llm_request.clone()));
					(req, response_policies, Some(llm_request))
				},
				RouteType::Models => {
					return Ok(
						::http::Response::builder()
							.status(::http::StatusCode::NOT_IMPLEMENTED)
							.header(::http::header::CONTENT_TYPE, "application/json")
							.body(http::Body::from(format!(
								"{{\"error\":\"Route '{route_type:?}' not implemented\"}}"
							)))
							.expect("Failed to build response"),
					);
				},
				RouteType::Passthrough | RouteType::Realtime => {
					// For passthrough, we only need to setup the response so we get default TLS, hostname, etc set.
					// We do not need LLM policies nor token-based rate limits, etc.
					// For realtime we do the same and handle everything in the Websocket handler
					llm
						.provider
						.setup_request(
							&mut req,
							route_type,
							None,
							llm.path_override.as_deref(),
							llm.path_prefix.as_deref(),
							llm.host_override.is_some(),
							Some(&mut backend_call.target),
							Some(inputs.model_catalog.as_handle()),
						)
						.map_err(ProxyError::Processing)?;
					if route_type == RouteType::Realtime {
						let request_model = http::as_url(req.uri())
							.map_err(ProxyError::Processing)?
							.query_pairs()
							.find(|(k, _v)| k == "model")
							.map(|(_, v)| strng::new(v))
							.unwrap_or_default();
						log.add(|l| {
							l.llm_request = Some(LLMRequest {
								input_format: InputFormat::Realtime,
								cache_convention: llm::CacheTokenConvention::pending(),
								request_model,
								streaming: true,
								provider: llm.provider.provider(),
								..Default::default()
							})
						});
					}
					(req, LLMResponsePolicies::default(), None)
				},
			}
		} else {
			// Late backend auth (AWS signing) runs before the snapshot: the snapshot
			// should capture the final (signed) headers, and AWS session tag
			// expressions need the extensions (JWT claims, etc.) the snapshot clears.
			apply_auto_hostname(&mut req, &backend_call.target)?;
			auth::apply_late_backend_auth(
				&inputs.upstream,
				backend_call.backend_policies.backend_auth.as_ref(),
				&mut req,
			)
			.assert_size::<{ LATE_BACKEND_AUTH_FUTURE_SIZE }>()
			.await?;
			(
				// Internal handlers consume request attributes such as validated JWT claims.
				if matches!(backend, Backend::Internal(_, _)) {
					req.take_and_snapshot_without_clearing_extensions(log.as_mut())?
				} else {
					req.take_and_snapshot_clearing_extensions(log.as_mut())?
				},
				LLMResponsePolicies::default(),
				None,
			)
		};
	if let Some(llm) = &backend_call.backend_policies.llm_provider {
		// `setup_request` may have rewritten the connection target to a model-aware host
		// (e.g. Bedrock Mantle vs Runtime), so the endpoint captured earlier can be stale.
		// Refresh it from the finalized target rather than coupling logging into authority setup.
		log.add(|l| l.endpoint = Some(backend_call.target.clone()));
		llm.provider.strip_browser_cors_headers(&mut req);
		apply_auto_hostname(&mut req, &backend_call.target)?;
		// Some auth types (AWS) need to be applied after all request processing
		auth::apply_late_backend_auth(
			&inputs.upstream,
			backend_call.backend_policies.backend_auth.as_ref(),
			&mut req,
		)
		.assert_size::<{ LATE_BACKEND_AUTH_FUTURE_SIZE }>()
		.await?;
	}
	if let Backend::Internal(_, internal) = backend {
		apply_internal_path(&mut req, internal).map_err(ProxyError::Processing)?;
		if let InternalBackend::Ui { base_path } = internal {
			req.extensions_mut().insert(UiBasePath(base_path.clone()));
		}
		let admin = inputs.admin.clone().ok_or_else(|| {
			ProxyError::ProcessingString("internal backend requires admin service".to_string())
		})?;
		let outbound_start = std::time::Instant::now();
		log.add(|l| {
			if l.request_processing_duration.is_none() {
				l.request_processing_duration = Some(l.request_processing_start.elapsed());
			}
		});
		let resp = admin.handle(req).await;
		let outbound_end = Instant::now();
		log.add(|l| {
			l.metrics
				.upstream_call_duration
				.get_or_create(&OutboundCallLabels {
					kind: OutboundCallKind::Primary,
					subtype: OutboundCallSubtype::Http,
				})
				.observe((outbound_end - outbound_start).as_secs_f64());
			l.upstream_duration = Some(outbound_end - outbound_start);
			l.response_processing_start = Some(outbound_end);
		});
		return Ok(resp);
	}
	let client_certificate = req
		.extensions()
		.get::<http::backendtls::ClientCertificate>();
	let mut transport =
		build_backend_transport(&inputs, &backend_call, hbone_source, client_certificate).await?;
	if callout && !matches!(backend, Backend::Service(..)) {
		transport = inputs
			.upstream
			.callout_transport(transport, &backend_call.target);
	}
	dtrace::snapshot!(Request, "final request", &req);
	let request_body_limit = crate::http::buffer_limit(&req);
	let req = req.map(|b| dtrace::TracingBody::maybe_wrap("final request", b, request_body_limit));
	let mut call = client::Call {
		req,
		target: backend_call.target,
		connection: client::ConnectionConfig {
			transport,
			tcp: backend_call.backend_policies.tcp.clone(),
			max_connection_duration: backend_call
				.backend_policies
				.http
				.as_ref()
				.and_then(|h| h.max_connection_duration),
			backend: Some(backend.name()),
		},
		dynamic_backend: matches!(backend, Backend::Dynamic(_, _)),
	};
	let span_target = backend_call.span_target;
	dtrace::trace(|trace| trace.backend_call_started(&call.target));
	let upstream = inputs.upstream.clone();
	let llm_logging = log.as_ref().map(|l| llm::LLMLogging {
		response: l.llm_response.clone(),
		guardrails: l.guardrails.clone(),
		content: llm::LogContentFields {
			completion: l.cel.cel_context.needs_llm_completion(),
			tool_calls: l.cel.cel_context.needs_llm_tool_calls(),
		},
	});
	let a2a_type = response_policies.a2a_type.clone();

	let outbound_subtype = if backend_call.backend_policies.llm_provider.is_some() {
		OutboundCallSubtype::Llm
	} else {
		OutboundCallSubtype::Http
	};
	let outbound_labels = OutboundCallLabels {
		kind: OutboundCallKind::Primary,
		subtype: outbound_subtype,
	};
	if let Some(log) = log.as_ref() {
		log
			.span_writer()
			.record_outbound(call.req.extensions_mut(), outbound_labels);
	}
	let mut span = log.as_ref().and_then(|log| {
		let writer = log.span_writer();
		writer.is_enabled().then(|| {
			let mut span = Box::new(writer.start_outbound(outbound_labels));
			let method = call.req.method().as_str().to_owned();
			span.rename_span(match &span_target {
				Some(target) => format!("{method} {target}"),
				None => method.clone(),
			});
			span.add_attribute(KeyValue::new("http.method", method));
			if let Some(host) = call.req.uri().host() {
				span.add_attribute(KeyValue::new("http.host", host.to_owned()));
			}
			span.add_attribute(KeyValue::new(
				"http.path",
				http::get_path_and_query(call.req.uri()).to_owned(),
			));
			span.inject_context(&mut call.req);
			span
		})
	});
	let outbound_start = std::time::Instant::now();
	log.add(|l| {
		if l.request_processing_duration.is_none() {
			l.request_processing_duration = Some(l.request_processing_start.elapsed());
		}
	});
	let resp = upstream.call(call).await;
	if let Some(span) = span.as_deref_mut() {
		match &resp {
			Ok(response) => span.record_http_client_status(response.status()),
			Err(error) => span.set_error(error.as_reason().to_string(), error.to_string()),
		}
	}
	let outbound_end = Instant::now();
	log.add(|l| {
		l.metrics
			.upstream_call_duration
			.get_or_create(&outbound_labels)
			.observe((outbound_end - outbound_start).as_secs_f64());
		l.upstream_duration = Some(outbound_end - outbound_start);
		if resp.is_ok() {
			l.response_processing_start = Some(outbound_end);
		}
	});
	dtrace::trace(|trace| match &resp {
		Ok(resp) => trace.backend_call_completed(
			Some(outbound_start),
			Instant::now(),
			Some(resp.status().as_u16()),
			None,
		),
		Err(err) => trace.backend_call_completed(
			Some(outbound_start),
			Instant::now(),
			None,
			Some(err.to_string()),
		),
	});
	// Protect reads from the actual upstream before any policy buffers, transforms,
	// or replaces its body. CONNECT tunnels take a separate path above.
	let mut resp =
		http::timeout::apply_response_idle_timeout(resp?, response_policies.timeout.as_ref());
	if let Some(log) = log.as_ref() {
		resp
			.extensions_mut()
			.insert(cel::ProxyContext::from_std_durations(
				log.request_processing_duration,
				log.upstream_duration,
				log.response_processing_duration,
			));
		dtrace::snapshot!(Response, "raw response", log, &resp);
	}
	if let Some(a2a_response) = a2a::apply_to_response(
		backend_call.backend_policies.a2a.as_ref(),
		a2a_type,
		&mut resp,
	)
	.await
	.map_err(ProxyError::Processing)?
	{
		log.add(|l| {
			l.a2a_response = Some(a2a_response);
		});
	}
	let mut resp = if let (Some(llm), Some(llm_request)) = (
		backend_call.backend_policies.llm_provider.clone(),
		llm_request,
	) {
		Box::pin(
			llm
				.provider
				.process_response(
					policy_client.clone(),
					llm_request,
					llm_response_policies,
					log.as_ref().expect("must be set").request_snapshot.clone(),
					llm_logging.expect("must be set"),
					Some(&inputs.model_catalog),
					resp,
				)
				.assert_size::<{ LLM_PROCESS_RESPONSE_FUTURE_SIZE }>(),
		)
		.await
		.map_err(ProxyError::AIResponse)?
	} else {
		resp
	};
	if let Some(maybe_inference) = maybe_inference.as_mut() {
		Box::pin(
			maybe_inference
				.mutate_response(&mut resp)
				.assert_size::<{ INFERENCE_RESPONSE_FUTURE_SIZE }>(),
		)
		.await?;
	}
	if let Some(log) = log.as_ref() {
		dtrace::snapshot!(Response, "backend response ready", log, &resp);
	}
	let response_body_limit = crate::http::response_buffer_limit(&resp);
	let resp = resp.map(|b| dtrace::TracingBody::maybe_wrap("response", b, response_body_limit));
	Ok(resp)
}

/// Resolves a Substrate actor assignment into an in-process dynamic backend result.
#[allow(clippy::result_large_err)]
async fn handle_substrate_backend_selection(
	req: &mut Request,
	backend: &Backend,
) -> Result<(), ProxyError> {
	if let Some(state) = req
		.extensions_mut()
		.get_mut::<http::substrate::SubstrateRequestState>()
	{
		if !matches!(backend, Backend::Dynamic(_, _)) {
			return Err(ProxyError::ProcessingString(
				"substrateIngress requires a dynamic route backend".to_owned(),
			));
		}
		let resolved_target = Box::pin(state.resolve_target()).await?;
		req
			.extensions_mut()
			.insert(DynamicBackendOverride(resolved_target));
		Ok(())
	} else if req.extensions().get::<DynamicBackendOverride>().is_some()
		&& !matches!(backend, Backend::Dynamic(_, _))
	{
		Err(ProxyError::ProcessingString(
			"substrateIngress requires a dynamic route backend".to_owned(),
		))
	} else {
		Ok(())
	}
}

fn set_backend_cel_context(
	req: &mut http::Request,
	log: Option<&&mut RequestLog>,
	endpoint: Option<&Target>,
) {
	if let Some(l) = log
		&& let Some(bp) = l.backend_protocol
		&& let Some(bi) = &l.backend_info
	{
		req.extensions_mut().insert(BackendContext {
			name: bi.backend_name.clone(),
			endpoint: endpoint.map(|target| target.to_string().into()),
			backend_type: bi.backend_type,
			protocol: bp,
		});
	}
}

fn connect_authority_target(req: &Request) -> Result<Target, ProxyError> {
	let authority = req.uri().authority().ok_or(ProxyError::InvalidRequest)?;
	let port = authority.port_u16().ok_or(ProxyError::InvalidRequest)?;
	Ok(Target::from((authority.host(), port)))
}

fn build_connect_backend_call(
	inputs: &ProxyInputs,
	backend: &Backend,
	policies: Arc<BackendPolicies>,
	log: &mut RequestLog,
	req: &Request,
) -> Result<BackendCall, ProxyError> {
	match backend {
		Backend::Service(svc, port) => {
			let mut maybe_log = Some(log);
			let service_override = ServiceCallOverride {
				affinity_key: policies
					.session_affinity
					.as_ref()
					.and_then(|policy| policy.affinity_key(req)),
				..Default::default()
			};
			build_service_call(
				inputs,
				policies,
				&mut maybe_log,
				service_override,
				svc,
				port,
				req.uri().host(),
				None,
			)
		},
		Backend::Opaque(_, target) => Ok(BackendCall::from_shared(target.clone(), policies)),
		Backend::Dynamic(_, expr) => {
			// Substrate resolves a dynamic backend from ResumeActor and records the
			// concrete worker endpoint on the request. This has the same precedence
			// for CONNECT as it does for ordinary HTTP requests.
			let executor = crate::cel::Executor::new_request(req);
			let target = resolve_dynamic_backend_target(
				req.extensions().get::<DynamicBackendOverride>(),
				&executor,
				expr,
				|| connect_authority_target(req),
			)?;
			Ok(BackendCall::from_shared(target, policies))
		},
		Backend::Invalid => Err(ProxyError::BackendDoesNotExist),
		Backend::AI(_, _)
		| Backend::LLMRouter(_, _)
		| Backend::MCP(_, _)
		| Backend::Aws(_, _)
		| Backend::Internal(_, _) => Err(ProxyError::InvalidBackendType),
	}
}

#[allow(clippy::too_many_arguments)]
pub fn build_service_call(
	inputs: &ProxyInputs,
	backend_policies: Arc<BackendPolicies>,
	log: &mut Option<&mut RequestLog>,
	service_override: ServiceCallOverride,
	svc: &Arc<Service>,
	port: &u16,
	request_host: Option<&str>,
	hbone_source: Option<HboneSourceRole>,
) -> Result<BackendCall, ProxyError> {
	let port = *port;
	let http_version_override = if svc.port_is_http2(port) {
		Some(::http::Version::HTTP_2)
	} else if svc.port_is_http1(port) {
		Some(::http::Version::HTTP_11)
	} else {
		None
	};
	if let Some(destination) = &service_override.destination
		&& service_override.destination_passthrough
	{
		return Ok(BackendCall {
			static_target: false,
			target: destination.clone(),
			span_target: Some(Target::Hostname(svc.hostname.clone(), port)),
			http_version_override,
			transport_override: None,
			hbone_port: agent_hbone::DEFAULT_HBONE_PORT,
			connect_headers: vec![],
			advanced_routing: None,
			backend_policies,
			tunnel_proxy: None,
			dynamic_backend: false,
		});
	}

	// Validated mode matches against local service endpoints, which only IP destinations can satisfy.
	let validated_dest = match &service_override.destination {
		None => None,
		Some(Target::Address(addr)) => Some(*addr),
		Some(dest) => {
			return Err(ProxyError::Processing(anyhow!(
				"destination {dest} requires destinationMode 'passthrough'"
			)));
		},
	};

	let discovery = inputs.stores.read_discovery();
	let workloads = &discovery.workloads;
	let (ep, handle, wl) = svc
		.endpoints
		.select_endpoint_with_affinity(
			workloads,
			svc.as_ref(),
			port,
			validated_dest,
			service_override.affinity_key,
		)
		.ok_or(ProxyError::NoHealthyEndpoints)?;

	let target_port = select_service_target_port(
		ep.as_ref(),
		svc.as_ref(),
		port,
		validated_dest,
		service_override.inference_failed_open,
	)
	.ok_or(ProxyError::NoHealthyEndpoints)?;

	log.add(move |l| l.request_handle = Some(handle));

	// Check if we need double hbone (workload on remote network with gateway)
	let mut network_gateway = if wl.network != inputs.cfg.network {
		resolve_network_gateway(
			inputs,
			&discovery,
			wl.as_ref(),
			"selected service workload is remote",
		)
	} else {
		None
	};
	let mut transport_override = Some((wl.protocol, workload_and_service_sans(&wl, svc)));

	// Check if the service has ingress_use_waypoint set and a waypoint configured.
	// When set, route traffic through the waypoint instead of directly to the workload.
	// Skip when we are acting as a waypoint: ingress_use_waypoint should only affect
	// ingress gateways, never waypoint-to-waypoint traffic.
	let waypoint = if svc.ingress_use_waypoint && hbone_source != Some(HboneSourceRole::Waypoint) {
		if let Some(wp) = &svc.waypoint {
			let default_wp_port = if wp.hbone_mtls_port > 0 {
				wp.hbone_mtls_port
			} else {
				agent_hbone::DEFAULT_HBONE_PORT
			};
			// Resolve the waypoint to a concrete backing workload so we know its IP (not the
			// service VIP) and its network — the latter lets us detect a remote waypoint and
			// route to it through the network gateway via double HBONE.
			let waypoint_info = match &wp.destination {
				types::discovery::gatewayaddress::Destination::Address(net_addr) => {
					if let Some(wp_wl) = discovery.workloads.find_address(net_addr) {
						// A pod IP: use the workload identity directly (no service SANs available).
						Some((
							SocketAddr::new(net_addr.address, default_wp_port),
							vec![wp_wl.identity()],
							wp_wl,
						))
					} else if let Some(wp_svc) = discovery.services.get_by_vip(net_addr) {
						// A service VIP: resolve a backing endpoint to get a real workload IP.
						resolve_service_endpoint(&discovery, &wp_svc, default_wp_port)
					} else {
						None
					}
				},
				types::discovery::gatewayaddress::Destination::Hostname(nh) => discovery
					.services
					.get_by_namespaced_host(&NamespacedHostname {
						namespace: nh.namespace.clone(),
						hostname: nh.hostname.clone(),
					})
					.and_then(|wp_svc| resolve_service_endpoint(&discovery, &wp_svc, default_wp_port)),
			};
			match waypoint_info {
				Some((address, identities, wp_wl)) => {
					if wp_wl.network != inputs.cfg.network {
						// Remote waypoint: reach it through the network gateway via double HBONE.
						// The inner HBONE identities are the waypoint's; the outer ones are the
						// gateway's, resolved below.
						if let Some(gw) = resolve_network_gateway(
							inputs,
							&discovery,
							wp_wl.as_ref(),
							"ingress_use_waypoint selected a remote waypoint workload",
						) {
							network_gateway = Some(gw);
							transport_override = Some((InboundProtocol::HBONE, identities));
							tracing::debug!(
								service = %svc.hostname,
								waypoint = %address.ip(),
								waypoint_port = %address.port(),
								"ingress_use_waypoint: routing to remote waypoint through network gateway"
							);
						}
						None
					} else {
						tracing::debug!(
							service = %svc.hostname,
							waypoint = %address.ip(),
							waypoint_port = %address.port(),
							"ingress_use_waypoint: routing through waypoint"
						);
						Some(WaypointTarget {
							address,
							service_hostname: svc.hostname.clone(),
							identities,
						})
					}
				},
				None => {
					tracing::warn!(
						service = %svc.hostname,
						"ingress_use_waypoint set but waypoint could not be resolved"
					);
					None
				},
			}
		} else {
			None
		}
	} else {
		None
	};

	// Waypoint: target = service hostname (becomes the inner CONNECT authority).
	// Double HBONE: target = service hostname (resolved by the gateway).
	let target = if let Some(wp) = &waypoint {
		Target::Hostname(wp.service_hostname.clone(), port)
	} else if network_gateway.is_some() {
		tracing::debug!(
			hostname=%svc.hostname,
			port=%port,
			"using hostname-based target for double hbone"
		);
		// Use the original service port, not the target port; the gateway will resolve it
		Target::Hostname(svc.hostname.clone(), port)
	} else {
		// TODO: this should only be used with DNS resolution type! maybe?
		if wl.workload_ips.is_empty()
			&& let Some(hostname) = resolved_workload_target_hostname(&wl.hostname, request_host)
		{
			Target::Hostname(hostname.into(), target_port)
		} else {
			// For direct connections, we need the workload IP
			let Some(ip) = wl.workload_ips.first() else {
				return Err(ProxyError::NoHealthyEndpoints);
			};
			let dest = SocketAddr::from((*ip, target_port));
			Target::Address(dest)
		}
	};

	let hbone_port = if wl.hbone_mtls_port > 0 {
		wl.hbone_mtls_port
	} else {
		agent_hbone::DEFAULT_HBONE_PORT
	};

	Ok(BackendCall {
		static_target: false,
		target,
		span_target: Some(Target::Hostname(svc.hostname.clone(), port)),
		http_version_override,
		transport_override,
		hbone_port,
		connect_headers: vec![],
		advanced_routing: BackendCallAdvancedRouting::new(network_gateway, waypoint),
		backend_policies,
		tunnel_proxy: None,
		dynamic_backend: false,
	})
}

fn select_service_target_port(
	ep: &Endpoint,
	svc: &Service,
	svc_port: u16,
	override_dest: Option<SocketAddr>,
	inference_failed_open: bool,
) -> Option<u16> {
	let svc_target_port = svc.ports.get(&svc_port).copied().unwrap_or_default();
	if let Some(ov) = override_dest {
		// Use the explicit override. select_endpoint ensures this is actually in the endpoint.
		return Some(ov.port());
	}
	if inference_failed_open
		&& let Some(target_port) = ep.port.values().choose(&mut rand::rng()).copied()
	{
		return Some(target_port);
	}
	if let Some(&ep_target_port) = ep.port.get(&svc_port) {
		// prefer endpoint port mapping
		return Some(ep_target_port);
	}
	if svc_target_port > 0 {
		// otherwise, see if the service has this port
		return Some(svc_target_port);
	}
	None
}

/// Combines workload identity with service SANs.
fn workload_and_service_sans(wl: &Workload, svc: &Service) -> Vec<Identity> {
	let wl_id = wl.identity();
	let mut ids = Vec::with_capacity(1 + svc.subject_alt_names.len());
	ids.push(wl_id.clone());
	for id in &svc.subject_alt_names {
		if *id != wl_id {
			ids.push(id.clone());
		}
	}
	ids
}

/// Selects a healthy endpoint for `svc` on `port` and returns its reachable socket address
/// (a real workload IP, not the service VIP), the accepted SPIFFE identities for mTLS
/// verification (workload identity + service SANs, matching ztunnel), and the backing workload.
fn resolve_service_endpoint(
	discovery: &store::DiscoveryStore,
	svc: &Service,
	port: u16,
) -> Option<(SocketAddr, Vec<Identity>, Arc<Workload>)> {
	let (ep, _handle, wl) = svc
		.endpoints
		.select_endpoint(&discovery.workloads, svc, port, None)?;
	// TODO: plumb `_handle` through the waypoint/gateway transports so endpoint selection
	// keeps EWMA, eviction, and latency feedback.
	let resolved_port = select_service_target_port(ep.as_ref(), svc, port, None, false)?;
	let ip = *wl.workload_ips.first()?;
	let identities = workload_and_service_sans(&wl, svc);
	Some((SocketAddr::new(ip, resolved_port), identities, wl))
}

/// Resolves the network gateway used to reach `remote_wl` from the local network via double
/// HBONE. Returns the gateway address and the accepted SPIFFE identities for the outer tunnel.
fn resolve_network_gateway(
	inputs: &ProxyInputs,
	discovery: &store::DiscoveryStore,
	remote_wl: &Workload,
	reason: &'static str,
) -> Option<(GatewayAddress, Vec<Identity>)> {
	let Some(gw_addr) = &remote_wl.network_gateway else {
		tracing::warn!(
			source_network = %inputs.cfg.network,
			dest_network = %remote_wl.network,
			"workload on remote network but no gateway configured"
		);
		return None;
	};
	let resolved = match &gw_addr.destination {
		types::discovery::gatewayaddress::Destination::Address(net_addr) => {
			let Some(gw_wl) = discovery.workloads.find_address(net_addr) else {
				tracing::warn!(
					gateway_address = ?net_addr,
					"network gateway address not found in workload store for remote workload"
				);
				return None;
			};
			// A direct gateway address gives us only the workload; no service SANs available.
			Some((gw_addr.clone(), vec![gw_wl.identity()]))
		},
		types::discovery::gatewayaddress::Destination::Hostname(hostname) => {
			let resolved = discovery
				.services
				.get_by_namespaced_host(&NamespacedHostname {
					namespace: hostname.namespace.clone(),
					hostname: hostname.hostname.clone(),
				})
				.and_then(|gw_svc| {
					let (addr, identities, gw_wl) =
						resolve_service_endpoint(discovery, &gw_svc, gw_addr.hbone_mtls_port)?;
					Some((
						GatewayAddress {
							destination: types::discovery::gatewayaddress::Destination::Address(NetworkAddress {
								network: gw_wl.network.clone(),
								address: addr.ip(),
							}),
							hbone_mtls_port: addr.port(),
						},
						identities,
					))
				});
			if resolved.is_none() {
				tracing::warn!(
					gateway_hostname = ?hostname,
					"no service / endpoint / IP for hostname-based network gateway"
				);
			}
			resolved
		},
	};
	if let Some((resolved_gw_addr, _)) = &resolved {
		tracing::debug!(
			source_network = %inputs.cfg.network,
			dest_network = %remote_wl.network,
			gateway = ?resolved_gw_addr,
			reason,
			"picked workload on remote network, using double hbone"
		);
	}
	resolved
}

fn resolved_workload_target_hostname<'a>(
	workload_hostname: &'a str,
	request_host: Option<&'a str>,
) -> Option<&'a str> {
	if workload_hostname.is_empty() {
		return None;
	}

	if let Some(wildcard_suffix) = workload_hostname.strip_prefix("*.") {
		let suffix = format!(".{wildcard_suffix}");
		request_host.filter(|host| host.ends_with(&suffix))
	} else {
		Some(workload_hostname)
	}
}

// Resolve both the initial request and any response-policy replacement without consuming
// response extensions. Final response fields must be captured once, after all policies run.
pub fn resolve_response(
	result: Result<Response, ProxyError>,
	log: &mut RequestLog,
	is_grpc_request: bool,
) -> (Response, ProxyResponseReason) {
	let reason = match &result {
		Ok(_) => ProxyResponseReason::Upstream,
		Err(failure) => failure.as_reason(),
	};
	let error = match &result {
		Err(error) if !matches!(error, ProxyError::DirectResponse { .. }) => Some(cel::ErrorContext {
			reason: reason.to_string(),
			message: match log.error.as_ref() {
				Some(original) => {
					format!("response policy failed: {error}; original request failed: {original}")
				},
				None => error.to_string(),
			},
		}),
		_ => log.error.as_ref().map(|message| cel::ErrorContext {
			reason: log.reason.unwrap_or(reason).to_string(),
			message: message.clone(),
		}),
	};
	log.reason = Some(reason);
	log.error = error.as_ref().map(|error| error.message.clone());
	let mut response = result.unwrap_or_else(|error| error.into_response_with_grpc(is_grpc_request));
	if let Some(error) = error {
		if let Some(context) = response.extensions_mut().get_mut::<cel::ProxyContext>() {
			context.error = Some(error);
		} else {
			response.extensions_mut().insert(cel::ProxyContext {
				error: Some(error),
				..Default::default()
			});
		}
	}
	(response, reason)
}

pub fn set_final_response_fields(
	log: &mut RequestLog,
	reason: &ProxyResponseReason,
	resp: &mut Response,
) {
	log.status = Some(resp.status());
	log.reason = Some(*reason);
	log.grpc_status.store(parse_grpc_status(resp.headers()));
	log.retry_after = http::outlierdetection::retry_after(resp.status(), resp.headers());
	log.response_snapshot = log.cel.cel_context.maybe_snapshot_response(resp);
}

#[cfg(test)]
mod tests {
	use std::collections::{HashMap, HashSet};
	use std::net::SocketAddr;
	use std::sync::Arc;

	use super::{
		SpiffeBackendTLS, apply_auto_hostname, apply_llm_request_policies,
		evaluate_dynamic_backend_target, hop_by_hop_headers, resolved_workload_target_hostname,
		select_service_target_port, spiffe_backend_alpns,
	};

	#[test]
	fn dynamic_backend_target_expression_rejects_unix_socket() {
		let request = ::http::Request::builder()
			.uri("http://example.com")
			.body(http::Body::empty())
			.unwrap();
		let executor = crate::cel::Executor::new_request(&request);
		let expression = crate::cel::Expression::new_strict("'unix:/run/admin.sock'").unwrap();

		let error = evaluate_dynamic_backend_target(&executor, &expression).unwrap_err();

		assert_eq!(
			error.to_string(),
			"processing failed: dynamic backend target \"unix:/run/admin.sock\" must be a host:port"
		);
	}

	#[test]
	fn spiffe_backend_alpns_explicit_alpn_is_fixed() {
		// An explicit ALPN list is used verbatim and is NOT narrowed by a per-request version hint.
		let spiffe_tls = SpiffeBackendTLS {
			alpn: Some(vec!["h2".to_string()]),
			verify_sans: vec![],
			trust_domains: vec![],
		};
		assert_eq!(
			spiffe_backend_alpns(&spiffe_tls, Some(::http::Version::HTTP_11)),
			vec![b"h2".to_vec()]
		);
		assert_eq!(
			spiffe_backend_alpns(&spiffe_tls, None),
			vec![b"h2".to_vec()]
		);
	}

	#[test]
	fn spiffe_backend_alpns_default_offers_both() {
		// No explicit ALPN and no version hint: offer the default h2,http/1.1 set.
		let spiffe_tls = SpiffeBackendTLS {
			alpn: None,
			verify_sans: vec![],
			trust_domains: vec![],
		};
		assert_eq!(
			spiffe_backend_alpns(&spiffe_tls, None),
			vec![b"h2".to_vec(), b"http/1.1".to_vec()]
		);
	}

	#[test]
	fn spiffe_backend_alpns_version_override_narrows_when_allowed() {
		let spiffe_tls = SpiffeBackendTLS {
			alpn: None,
			verify_sans: vec![],
			trust_domains: vec![],
		};
		assert_eq!(
			spiffe_backend_alpns(&spiffe_tls, Some(::http::Version::HTTP_11)),
			vec![b"http/1.1".to_vec()]
		);
		assert_eq!(
			spiffe_backend_alpns(&spiffe_tls, Some(::http::Version::HTTP_2)),
			vec![b"h2".to_vec()]
		);
	}

	use crate::http::filters::AutoHostname;
	use crate::llm::policy::{
		PromptGuard, PromptGuardStreamingMode, RegexRule, RegexRules, RequestRejection, ResponseGuard,
		ResponseGuardKind,
	};

	use crate::store::LLMRequestPolicies;

	use crate::types::agent::Target;
	use crate::types::discovery::{AppProtocol, Endpoint, HealthStatus, Service};

	use crate::{http, llm};

	#[test]
	fn configured_request_headers_are_marked_sensitive_at_ingress() {
		let mut request = ::http::Request::builder()
			.uri("https://example.com")
			.header("authorization", "Bearer built-in-secret")
			.header("my-mcp-token", "configured-secret")
			.header("x-visible", "visible-value")
			.body(http::Body::empty())
			.unwrap();

		crate::http::mark_sensitive_headers(
			&mut request,
			&[::http::HeaderName::from_static("my-mcp-token")],
		);

		assert!(request.headers()["authorization"].is_sensitive());
		assert!(request.headers()["my-mcp-token"].is_sensitive());
		assert!(!request.headers()["x-visible"].is_sensitive());
	}

	fn response_regex_guard() -> ResponseGuard {
		ResponseGuard {
			rejection: RequestRejection::default(),
			scope: crate::llm::policy::default_response_scope(),
			kind: ResponseGuardKind::Regex(RegexRules {
				action: Default::default(),
				rules: vec![RegexRule::Regex {
					pattern: regex::Regex::new("secret").unwrap(),
				}],
			}),
		}
	}

	fn llm_request() -> llm::LLMRequest {
		llm::LLMRequest {
			input_format: llm::InputFormat::Completions,
			cache_convention: llm::CacheTokenConvention::pending(),
			request_model: "test-model".into(),
			provider: "test-provider".into(),
			streaming: true,
			..Default::default()
		}
	}

	async fn response_prompt_guards_for_streaming_mode(
		streaming: PromptGuardStreamingMode,
	) -> crate::store::LLMResponsePolicies {
		let policy = llm::Policy {
			prompt_guard: Some(PromptGuard {
				streaming,
				request: vec![],
				response: vec![response_regex_guard()],
			}),
			..Default::default()
		};
		let policies = LLMRequestPolicies {
			llm: Some(Arc::new(policy)),
			..Default::default()
		};
		let mut req = ::http::Request::builder()
			.body(http::Body::empty())
			.unwrap();
		let mut response_headers = ::http::HeaderMap::new();

		apply_llm_request_policies(
			&policies,
			crate::test_helpers::policy_client(),
			&mut req,
			&llm_request(),
			&mut response_headers,
		)
		.await
		.expect("LLM request policies should apply")
	}

	#[tokio::test]
	async fn apply_llm_request_policies_skips_streaming_guardrails_when_disabled() {
		let policies =
			response_prompt_guards_for_streaming_mode(PromptGuardStreamingMode::Disabled).await;

		assert_eq!(policies.prompt_guard.len(), 1);
		assert!(!policies.streaming_prompt_guard_enabled);
	}

	#[tokio::test]
	async fn apply_llm_request_policies_includes_streaming_guardrails_when_enabled() {
		let policies =
			response_prompt_guards_for_streaming_mode(PromptGuardStreamingMode::Enabled).await;

		assert_eq!(policies.prompt_guard.len(), 1);
		assert!(policies.streaming_prompt_guard_enabled);
	}

	#[test]
	fn apply_auto_hostname_rewrites_authority_when_enabled() {
		let mut req = ::http::Request::builder()
			.uri("http://original.example.com/")
			.body(http::Body::empty())
			.unwrap();
		req.extensions_mut().insert(AutoHostname {
			explicit: false,
			target: None,
		});

		apply_auto_hostname(
			&mut req,
			&Target::Hostname("backend.example.com".into(), 80),
		)
		.expect("auto hostname rewrite should succeed");

		assert_eq!(
			req.uri().authority().map(|a| a.as_str()),
			Some("backend.example.com")
		);
	}

	#[test]
	fn apply_auto_hostname_preserves_authority_when_disabled() {
		let mut req = ::http::Request::builder()
			.uri("http://original.example.com/")
			.body(http::Body::empty())
			.unwrap();

		apply_auto_hostname(
			&mut req,
			&Target::Hostname("backend.example.com".into(), 80),
		)
		.expect("disabled auto hostname rewrite should succeed");

		assert_eq!(
			req.uri().authority().map(|a| a.as_str()),
			Some("original.example.com")
		);
	}

	#[test]
	fn resolved_workload_target_hostname_uses_explicit_workload_hostname() {
		assert_eq!(
			resolved_workload_target_hostname("api.example.com", Some("caller.example.com")),
			Some("api.example.com")
		);
		assert_eq!(
			resolved_workload_target_hostname("api.example.com", None),
			Some("api.example.com")
		);
	}

	#[test]
	fn resolved_workload_target_hostname_uses_request_host_for_matching_wildcard() {
		assert_eq!(
			resolved_workload_target_hostname("*.example.com", Some("api.example.com")),
			Some("api.example.com")
		);
		assert_eq!(
			resolved_workload_target_hostname("*.example.com", Some("deep.api.example.com")),
			Some("deep.api.example.com")
		);
	}

	#[test]
	fn resolved_workload_target_hostname_rejects_non_matching_wildcard() {
		assert_eq!(
			resolved_workload_target_hostname("*.example.com", Some("example.com")),
			None
		);
		assert_eq!(
			resolved_workload_target_hostname("*.example.com", Some("api.other.com")),
			None
		);
		assert_eq!(
			resolved_workload_target_hostname("*.example.com", None),
			None
		);
	}

	fn multi_port_inference_service() -> Service {
		Service {
			name: "gateway-pool".into(),
			namespace: "default".into(),
			hostname: "gateway-pool.default.inference.cluster.local".into(),
			vips: Vec::new(),
			ports: HashMap::from([(8000, 8000), (8001, 8001)]),
			app_protocols: HashMap::from([(8000, AppProtocol::Http2), (8001, AppProtocol::Http2)]),
			endpoints: Default::default(),
			subject_alt_names: Vec::new(),
			waypoint: None,
			weighted_waypoints: Vec::new(),
			load_balancer: None,
			ip_families: None,
			ingress_use_waypoint: false,
		}
	}

	#[tokio::test]
	async fn select_service_target_port_uses_override_destination_when_present() {
		let endpoint = Endpoint {
			workload_uid: "wl-1".into(),
			port: HashMap::from([(8000, 8000), (8001, 8001)]),
			status: HealthStatus::Healthy,
		};
		let service = multi_port_inference_service();
		let override_dest = SocketAddr::from(([10, 0, 0, 1], 8001));

		assert_eq!(
			select_service_target_port(&endpoint, &service, 8000, Some(override_dest), true),
			Some(8001)
		);
	}

	#[tokio::test]
	async fn select_service_target_port_uses_canonical_port_without_inference_fail_open() {
		let endpoint = Endpoint {
			workload_uid: "wl-1".into(),
			port: HashMap::from([(8000, 8000), (8001, 8001)]),
			status: HealthStatus::Healthy,
		};
		let service = multi_port_inference_service();

		assert_eq!(
			select_service_target_port(&endpoint, &service, 8000, None, false),
			Some(8000)
		);
	}

	#[tokio::test]
	async fn select_service_target_port_can_reach_all_ports_after_inference_fail_open() {
		let endpoint = Endpoint {
			workload_uid: "wl-1".into(),
			port: HashMap::from([(8000, 8000), (8001, 8001)]),
			status: HealthStatus::Healthy,
		};
		let service = multi_port_inference_service();
		let mut seen = HashSet::new();

		for _ in 0..64 {
			let target_port = select_service_target_port(&endpoint, &service, 8000, None, true)
				.expect("expected a target port");
			seen.insert(target_port);
			if seen.len() == 2 {
				break;
			}
		}

		assert_eq!(seen, HashSet::from([8000, 8001]));
	}

	#[test]
	fn hop_by_hop_headers_removes_connection_nominated_headers() {
		let mut req = ::http::Request::builder()
			.uri("http://app/")
			.header("connection", "x-internal-auth, x-original-url")
			.header("x-internal-auth", "1")
			.header("x-original-url", "/admin")
			.body(http::Body::empty())
			.expect("request should build");

		assert!(hop_by_hop_headers(&mut req).is_none());
		assert!(!req.headers().contains_key("connection"));
		assert!(!req.headers().contains_key("x-internal-auth"));
		assert!(!req.headers().contains_key("x-original-url"));
	}

	#[test]
	fn hop_by_hop_headers_preserves_upgrade_and_trailers_after_stripping() {
		let mut req = ::http::Request::builder()
			.uri("http://app/")
			.header("connection", "keep-alive, upgrade, x-original-url")
			.header("upgrade", "websocket")
			.header("te", "trailers")
			.header("x-original-url", "/admin")
			.body(http::Body::empty())
			.expect("request should build");

		assert!(hop_by_hop_headers(&mut req).is_none());
		assert_eq!(
			req
				.headers()
				.get("connection")
				.and_then(|v| v.to_str().ok()),
			Some("upgrade")
		);
		assert_eq!(
			req.headers().get("upgrade").and_then(|v| v.to_str().ok()),
			Some("websocket")
		);
		assert_eq!(
			req.headers().get("te").and_then(|v| v.to_str().ok()),
			Some("trailers")
		);
		assert!(!req.headers().contains_key("x-original-url"));
	}

	#[test]
	fn hop_by_hop_headers_strips_http2_upgrades() {
		let mut req = ::http::Request::builder()
			.uri("http://app/")
			.header("connection", "upgrade")
			.header("upgrade", "H2C, HTTP/2.0")
			.header("http2-settings", "AAMAAABkAAQAAP__")
			.body(http::Body::empty())
			.expect("request should build");
		assert!(hop_by_hop_headers(&mut req).is_none());
		assert!(!req.headers().contains_key("connection"));
		assert!(!req.headers().contains_key("upgrade"));
		assert!(!req.headers().contains_key("http2-settings"));

		let mut req = ::http::Request::builder()
			.uri("http://app/")
			.header("connection", "upgrade")
			.header("upgrade", "websocket")
			.header("upgrade", "h2c")
			.body(http::Body::empty())
			.expect("request should build");
		hop_by_hop_headers(&mut req);
		assert_eq!(
			req
				.headers()
				.get_all("upgrade")
				.iter()
				.map(|v| v.to_str().unwrap())
				.collect::<Vec<_>>(),
			vec!["websocket"]
		);
	}
}

pub fn maybe_set_grpc_status(status: &AsyncLog<u8>, headers: &HeaderMap) {
	if let Some(parsed) = parse_grpc_status(headers) {
		status.store(Some(parsed));
	}
}

pub use agent_http::parse_grpc_status;

pub fn spawn_mirrors(
	inputs: &Arc<ProxyInputs>,
	client: &PolicyClient,
	mirrors: &[filters::RequestMirror],
	req: &Request,
) {
	for mirror in mirrors {
		if !rand::rng().random_bool(mirror.percentage) {
			trace!(
				"skipping mirror, percentage {} not triggered",
				mirror.percentage
			);
			continue;
		}
		// TODO: mirror the body. For now, we just ignore the body
		let mut mirror_req = Request::new(http::Body::empty());
		*mirror_req.method_mut() = req.method().clone();
		*mirror_req.uri_mut() = req.uri().clone();
		*mirror_req.version_mut() = req.version();
		*mirror_req.headers_mut() = req.headers().clone();
		*mirror_req.extensions_mut() = req.extensions().clone();
		let inputs = inputs.clone();
		let client = client.clone();
		let mirror = mirror.clone();
		tokio::task::spawn(async move {
			if let Err(e) = send_mirror(inputs, client, mirror, mirror_req).await {
				warn!("error sending mirror request: {}", e);
			}
		});
	}
}

async fn send_mirror(
	inputs: Arc<ProxyInputs>,
	upstream: PolicyClient,
	mirror: filters::RequestMirror,
	mut req: Request,
) -> Result<(), ProxyError> {
	req.headers_mut().remove(http::header::CONTENT_LENGTH);
	let backend = super::resolve_simple_backend(&mirror.backend, inputs.as_ref())?;
	let _ = upstream
		.with_outbound(OutboundCallKind::Mirror, OutboundCallSubtype::Http)
		.call(req, backend)
		.await?;
	Ok(())
}

// Hop-by-hop headers. These are removed when sent to the backend.
// As of RFC 7230, hop-by-hop headers are required to appear in the
// Connection header field. These are the headers defined by the
// obsoleted RFC 2616 (section 13.5.1) and are used for backward
// compatibility.
//
// NOTE: `Proxy-Authorization` is considered hop-by-hop according to
// RFC 2616, but is deliberately absent here. It is not stripped so
// that request policies such as `basicAuth` can read it when the
// gateway acts as an authenticated forward proxy.
// Preserve Trailer so Hyper's HTTP/1 encoder can forward the declared trailer fields.
static HOP_HEADERS: [HeaderName; 8] = [
	header::CONNECTION,
	// non-standard but still sent by libcurl and rejected by e.g. google
	HeaderName::from_static("proxy-connection"),
	HeaderName::from_static("keep-alive"),
	header::PROXY_AUTHENTICATE,
	header::TE,
	header::TRANSFER_ENCODING,
	header::UPGRADE,
	HeaderName::from_static("http2-settings"),
];

fn connection_header_tokens(headers: &HeaderMap) -> Vec<HeaderName> {
	headers
		.get_all(header::CONNECTION)
		.into_iter()
		.filter_map(|value| value.to_str().ok())
		.flat_map(|value| value.split(','))
		.map(str::trim)
		.filter(|token| !token.is_empty())
		.filter_map(|token| HeaderName::from_bytes(token.as_bytes()).ok())
		.collect()
}

#[derive(Clone)]
pub struct RequestUpgrade {
	upgrade_type: HeaderValue,
	upgrade: OnUpgrade,
}

#[derive(Clone)]
struct ConnectTunnel {
	upgrade: OnUpgrade,
	upstream: Arc<Mutex<Option<Socket>>>,
}

#[derive(Clone)]
struct RealtimeGuardContext {
	prompt_guard: crate::llm::policy::PromptGuard,
	policy_client: PolicyClient,
	req_headers: ::http::HeaderMap,
	request_snapshot: Option<Arc<cel::RequestSnapshot>>,
}

pub fn hop_by_hop_headers(req: &mut Request) -> Option<RequestUpgrade> {
	let trailers = req
		.headers()
		.get(header::TE)
		.and_then(|h| h.to_str().ok())
		.map(|s| s.contains("trailers"))
		.unwrap_or(false);
	let connection_headers = connection_header_tokens(req.headers());
	let upgrade_type = get_request_upgrade_type(req.headers());
	for h in connection_headers {
		req.headers_mut().remove(h);
	}
	for h in HOP_HEADERS.iter() {
		req.headers_mut().remove(h);
	}
	// If the incoming request supports trailers, the downstream one will as well
	if trailers {
		req.headers_mut().typed_insert(headers::Te::trailers());
	}
	// After stripping all the hop-by-hop connection headers above, add back any
	// necessary for protocol upgrades, such as for websockets.
	if let Some(upgrade_type) = upgrade_type.clone() {
		req
			.headers_mut()
			.typed_insert(headers::Connection::upgrade());
		req.headers_mut().insert(header::UPGRADE, upgrade_type);
	}
	let on_upgrade = req.extensions_mut().remove::<OnUpgrade>();
	if let Some(t) = upgrade_type
		&& let Some(u) = on_upgrade
	{
		Some(RequestUpgrade {
			upgrade_type: t,
			upgrade: u,
		})
	} else {
		None
	}
}

// Collects the requested upgrade protocols across all Upgrade headers, dropping HTTP/2 upgrades.
// Once a backend accepts an upgrade the connection becomes an opaque tunnel; for HTTP/2 that would
// let the client send arbitrary requests to the backend that bypass routing and policies.
// Ignoring the upgrade is always safe: the client continues with HTTP/1.1.
pub fn get_request_upgrade_type(headers: &HeaderMap) -> Option<HeaderValue> {
	if !headers
		.typed_get::<headers::Connection>()
		.is_some_and(|con| con.contains(http::header::UPGRADE))
	{
		return None;
	}
	let protocols = headers
		.get_all(http::header::UPGRADE)
		.into_iter()
		.filter_map(|value| value.to_str().ok())
		.flat_map(|value| value.split(','))
		.map(str::trim)
		.filter(|p| {
			!p.is_empty()
				&& !p.eq_ignore_ascii_case("h2c")
				&& !p.eq_ignore_ascii_case("h2")
				&& !p.get(..6).is_some_and(|v| v.eq_ignore_ascii_case("http/2"))
		})
		.collect::<Vec<_>>();
	if protocols.is_empty() {
		return None;
	}
	HeaderValue::from_str(&protocols.join(", ")).ok()
}

pub fn get_upgrade_type(headers: &HeaderMap) -> Option<HeaderValue> {
	if let Some(con) = headers.typed_get::<headers::Connection>() {
		if con.contains(http::header::UPGRADE) {
			headers.get(http::header::UPGRADE).cloned()
		} else {
			None
		}
	} else {
		None
	}
}

fn apply_auto_hostname(req: &mut Request, target: &Target) -> Result<(), ProxyError> {
	let Some(auto) = req.extensions().get::<filters::AutoHostname>() else {
		return Ok(());
	};
	let ext_host = auto.target.as_ref().cloned();
	let backend_host = if let Target::Hostname(h, _) = target {
		Some(h)
	} else {
		None
	};
	let Some(host) = ext_host.as_ref().or(backend_host) else {
		return Ok(());
	};

	http::modify_req_uri(req, |uri| {
		uri.authority = Some(Authority::from_str(host)?);
		Ok(())
	})
	.map_err(ProxyError::Processing)
}

fn apply_internal_path(req: &mut Request, internal: &InternalBackend) -> Result<(), anyhow::Error> {
	let InternalBackend::Path(target) = internal else {
		return Ok(());
	};
	let target = if target.starts_with('/') {
		target.to_string()
	} else {
		format!("/{target}")
	};

	let query = req.uri().query().map(str::to_string);
	http::modify_req_uri(req, |uri| {
		uri.path_and_query = Some(match query.as_deref() {
			Some(query) => format!("{target}?{query}").parse()?,
			None => target.parse()?,
		});
		Ok(())
	})
}

pub struct BackendCall {
	static_target: bool,
	pub target: Target,
	pub span_target: Option<Target>,
	pub http_version_override: Option<::http::Version>,
	pub transport_override: Option<(InboundProtocol, Vec<Identity>)>,
	pub hbone_port: u16,
	connect_headers: Vec<(HeaderName, HeaderValue)>,
	advanced_routing: Option<Box<BackendCallAdvancedRouting>>,
	pub backend_policies: Arc<BackendPolicies>,
	tunnel_proxy: Option<Box<BackendCall>>,
	/// The target came from a dynamic backend, so loopback destinations are rejected unless allowed.
	pub(super) dynamic_backend: bool,
}

impl BackendCall {
	pub fn new(target: Target, backend_policies: BackendPolicies) -> Self {
		Self::from_shared(target, Arc::new(backend_policies))
	}

	pub fn from_shared(target: Target, backend_policies: Arc<BackendPolicies>) -> Self {
		let span_target = match &target {
			Target::Hostname(..) => Some(target.clone()),
			Target::Address(_) | Target::UnixSocket(_) => None,
		};
		Self {
			static_target: true,
			target,
			span_target,
			http_version_override: None,
			transport_override: None,
			hbone_port: agent_hbone::DEFAULT_HBONE_PORT,
			connect_headers: vec![],
			advanced_routing: None,
			backend_policies,
			tunnel_proxy: None,
			dynamic_backend: false,
		}
	}

	pub(super) fn set_tunnel_proxy(&mut self, call: BackendCall) {
		self.tunnel_proxy = Some(Box::new(call));
	}

	pub fn network_gateway(&self) -> Option<&(GatewayAddress, Vec<Identity>)> {
		self
			.advanced_routing
			.as_ref()
			.and_then(|routing| routing.network_gateway.as_ref())
	}

	pub fn waypoint(&self) -> Option<&WaypointTarget> {
		self
			.advanced_routing
			.as_ref()
			.and_then(|routing| routing.waypoint.as_ref())
	}
}

struct BackendCallAdvancedRouting {
	/// For double hbone: (gateway_address, gateway_identities)
	network_gateway: Option<(GatewayAddress, Vec<Identity>)>,
	/// For ingress waypoint routing.
	waypoint: Option<WaypointTarget>,
}

impl BackendCallAdvancedRouting {
	fn new(
		network_gateway: Option<(GatewayAddress, Vec<Identity>)>,
		waypoint: Option<WaypointTarget>,
	) -> Option<Box<Self>> {
		if network_gateway.is_none() && waypoint.is_none() {
			None
		} else {
			Some(Box::new(Self {
				network_gateway,
				waypoint,
			}))
		}
	}
}

/// Information needed to route through a waypoint proxy.
pub struct WaypointTarget {
	/// The socket address of the waypoint (IP:hbone_port).
	pub address: SocketAddr,
	/// Destination service hostname used as the inner HBONE CONNECT authority.
	pub service_hostname: Strng,
	/// Identities for mTLS verification (service SANs).
	pub identities: Vec<Identity>,
}

#[derive(Debug, Clone, Default)]
pub struct ServiceCallOverride {
	pub destination: Option<Target>,
	pub destination_passthrough: bool,
	pub inference_failed_open: bool,
	pub affinity_key: Option<u64>,
}

#[derive(Debug, Default)]
pub struct ResponsePolicies {
	pub timeout: Option<http::timeout::Policy>,
	pub route_response_header: ResponsePolicy<filters::HeaderModifier>,
	backend_response_header: ResponsePolicy<filters::HeaderModifier>,
	pub buffer: ResponsePolicy<Buffer>,
	pub transformation: ResponsePolicy<Transformation>,
	backend_transformation: ResponsePolicy<Transformation>,
	pub gateway_transformation: ResponsePolicy<Transformation>,
	response_headers: HeaderMap,
	// Headers from allowed rate-limit checks, skipped when a later check denies.
	pub rate_limit_headers: HeaderMap,
	pub ext_proc: Option<ExtProcRequest>,
	pub gateway_ext_proc: Option<ExtProcRequest>,
	// Applied after every response policy, see `ResponseCompressor::apply`.
	pub response_compressor: Option<http::compression::ResponseCompressor>,
	// Populated by the standard request-policy flow after conditional rate-limit policies are
	// evaluated. The later LLM path uses these selected policies and does not re-evaluate conditions.
	pub llm_request_policies: LLMRequestPolicies,
	a2a_type: a2a::RequestType,
}

impl ResponsePolicies {
	pub async fn finish(
		mut self,
		ret: Result<Response, SnapshottedProxyError>,
		mut log: DropOnLog,
		is_grpc_request: bool,
	) -> Response {
		let ret = ret.map_err(|e| e.0);
		let (mut resp, mut reason) = resolve_response(ret, log.as_mut().unwrap(), is_grpc_request);
		let is_upstream_response = reason == ProxyResponseReason::Upstream;
		if let Some(l) = log.as_mut() {
			l.cel.ctx().maybe_buffer_response_body(&mut resp).await;
		}

		if let Err(failure) = self
			.apply(&mut resp, log.as_mut().unwrap(), is_upstream_response)
			.await
		{
			(resp, reason) = resolve_response(Err(failure), log.as_mut().unwrap(), is_grpc_request);
		}
		// LLM buffering deliberately leaves decoded bodies plain so response policies can safely read
		// and replace them. Restore the upstream-selected encoding only after every such policy ran.
		llm::encode_deferred_response(&mut resp);
		if let Some(log) = log.as_mut() {
			dtrace::snapshot!(Response, "final response", log, &resp);
		}

		log.with(|l| {
			if let Some(start) = l.response_processing_start {
				l.response_processing_duration = Some(start.elapsed());
			}
		});

		// Pass the log into the body so it finishes once the stream is entirely complete.
		// We will also record trailer info there.
		log.with(|l| set_final_response_fields(l, &reason, &mut resp));
		// Compress after the log snapshot so logs see the plaintext body.
		if let Some(compressor) = self.response_compressor.take() {
			compressor.apply(&mut resp);
		}

		if let Some(connect) = resp.extensions_mut().remove::<ConnectTunnel>() {
			handle_connect_tunnel(connect, resp, log)
		} else if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
			let Some(req_upgrade) = resp.extensions_mut().remove::<RequestUpgrade>() else {
				return ProxyError::UpgradeFailed(None, None).into_response_with_grpc(is_grpc_request);
			};
			let realtime_guard_context = resp.extensions_mut().remove::<RealtimeGuardContext>();
			handle_upgrade(req_upgrade, resp, log, realtime_guard_context)
				.await
				.unwrap_or_else(|e| e.into_response_with_grpc(is_grpc_request))
		} else {
			resp.map(move |body| body.with_observer(log))
		}
	}

	pub fn headers(&mut self) -> &mut HeaderMap {
		&mut self.response_headers
	}

	pub fn take_ext_proc_body_immediate_response(&self) -> Option<http::Response> {
		for ep in [&self.ext_proc, &self.gateway_ext_proc]
			.into_iter()
			.flatten()
		{
			if let Some(resp) = ep.take_body_immediate_response() {
				return Some(resp);
			}
		}
		None
	}

	#[allow(clippy::result_large_err)]
	pub async fn apply(
		&mut self,
		resp: &mut Response,
		l: &mut RequestLog,
		is_upstream_response: bool,
	) -> Result<(), ProxyError> {
		// A denying policy already supplied its own rate-limit headers. Otherwise,
		// include the allowed checks' headers even on direct responses. Apply these
		// before response policies so explicit header modifiers can still override them.
		if resp.extensions().get::<super::RateLimitDenied>().is_none() {
			merge_in_headers(Some(self.rate_limit_headers.clone()), resp.headers_mut());
		}

		let rh = &mut self.response_headers;

		self
			.route_response_header
			.apply("response header modifier", l, resp, rh)
			.await?;
		self
			.backend_response_header
			.apply("backend response header modifier", l, resp, rh)
			.await?;
		self.buffer.apply("buffer", l, resp, rh).await?;
		self
			.transformation
			.apply("transformation", l, resp, rh)
			.await?;
		self
			.backend_transformation
			.apply("backend transformation", l, resp, rh)
			.await?;
		self
			.gateway_transformation
			.apply("gateway transformation", l, resp, rh)
			.await?;

		// ext_proc is only intended to run on responses from upstream
		if is_upstream_response {
			if let Some(x) = self.ext_proc.as_mut() {
				x.mutate_response(resp, l.request_snapshot.as_deref())
					.assert_size::<{ EXT_PROC_RESPONSE_FUTURE_SIZE }>()
					.boxed()
					.await?;
				dtrace::snapshot!(Response, "ext proc", l, &resp);
			};
			if let Some(x) = self.gateway_ext_proc.as_mut() {
				x.mutate_response(resp, l.request_snapshot.as_deref())
					.assert_size::<{ EXT_PROC_RESPONSE_FUTURE_SIZE }>()
					.boxed()
					.await?;
				dtrace::snapshot!(Response, "gateway ext proc", l, &resp);
			}
		}

		if !self.response_headers.is_empty() {
			merge_in_headers(Some(self.response_headers.clone()), resp.headers_mut());
			dtrace::snapshot!(Response, "response headers", l, &resp);
		}

		Ok(())
	}
}

/// Marks a request sent by the gateway on its own behalf, which uses the callout proxy.
#[derive(Clone, Copy)]
struct Callout;

#[derive(Debug, Clone)]
pub struct PolicyClient {
	pub inputs: Arc<ProxyInputs>,
	context: Option<Arc<PolicyClientContext>>,
}

#[derive(Debug)]
struct PolicyClientContext {
	outbound: Option<OutboundCallLabels>,
	span_writer: SpanWriter,
	dtrace_scope: Option<String>,
	buffer_limit: Option<http::BufferLimit>,
}

impl PolicyClient {
	#[allow(clippy::result_large_err)]
	pub fn connect_tunnel<'a>(
		&'a self,
		log: &'a mut RequestLog,
		upgrade: OnUpgrade,
		selected_backend: &'a RouteBackend,
		backend_policies: Arc<BackendPolicies>,
		response_policies: &'a mut ResponsePolicies,
		req: &'a mut Request,
	) -> futures_util::future::BoxFuture<'a, Result<Response, ProxyError>> {
		self
			.connect_tunnel_inner(
				log,
				upgrade,
				selected_backend,
				backend_policies,
				response_policies,
				req,
			)
			.boxed()
	}

	#[allow(clippy::result_large_err)]
	async fn connect_tunnel_inner(
		&self,
		log: &mut RequestLog,
		upgrade: OnUpgrade,
		selected_backend: &RouteBackend,
		backend_policies: Arc<BackendPolicies>,
		response_policies: &mut ResponsePolicies,
		req: &mut Request,
	) -> Result<Response, ProxyError> {
		let backend_call = build_connect_backend_call(
			self.inputs.as_ref(),
			&selected_backend.backend.backend,
			backend_policies,
			log,
			req,
		)?;
		let backend_info = auth::BackendInfo {
			target: selected_backend.backend.backend.target(),
			call_target: backend_call.target.clone(),
			inputs: self.inputs.clone(),
		};
		set_backend_cel_context(
			req,
			Some(&log),
			backend_call.static_target.then_some(&backend_call.target),
		);
		{
			let mut maybe_log = Some(&mut *log);
			apply_backend_policies(
				backend_info,
				self.clone(),
				&backend_call,
				req,
				&mut maybe_log,
				response_policies,
			)
			.await?;
		}
		log.endpoint = Some(backend_call.target.clone());
		log.request_snapshot = snapshot_connect_request(log, req).map(Arc::new);

		// CONNECT establishes a raw byte tunnel after any configured backend transport
		// has been established. Backend TLS applies to the gateway-to-backend leg.
		let transport = build_backend_transport(
			&self.inputs,
			&backend_call,
			req
				.extensions()
				.get::<WaypointService>()
				.is_some()
				.then_some(HboneSourceRole::Waypoint),
			None,
		)
		.await?;
		let upstream = self
			.inputs
			.upstream
			.connect_raw(
				backend_call.target,
				client::ConnectionConfig {
					transport,
					tcp: backend_call.backend_policies.tcp.clone(),
					max_connection_duration: None,
					backend: Some(selected_backend.backend.backend.name()),
				},
				matches!(&selected_backend.backend.backend, Backend::Dynamic(_, _)),
			)
			.await?;
		let mut resp = ::http::Response::builder()
			.status(StatusCode::OK)
			.body(http::Body::empty())
			.map_err(ProxyError::Http)?;
		resp.extensions_mut().insert(ConnectTunnel {
			upgrade,
			upstream: Arc::new(Mutex::new(Some(upstream))),
		});
		Ok(resp)
	}

	#[allow(clippy::too_many_arguments)]
	#[allow(clippy::large_enum_variant)]
	#[allow(clippy::result_large_err)]
	pub async fn attempt_upstream(
		&self,
		log: &mut RequestLog,
		req_upgrade: &mut Option<RequestUpgrade>,
		route_policies: Arc<store::LLMRequestPolicies>,
		selected_backend: &RouteBackend,
		backend_policies: Arc<BackendPolicies>,
		route_path: Option<RoutePath<'_>>,
		response_policies: &mut ResponsePolicies,
		mut req: Request,
		substrate_state: &mut Option<http::substrate::SubstrateRequestState>,
	) -> Result<Response, ProxyError> {
		if let Some(backend_timeout) = response_policies
			.timeout
			.as_ref()
			.and_then(|t| t.backend_request_timeout)
		{
			req
				.extensions_mut()
				.insert(BackendRequestTimeout(backend_timeout));
		}
		let upgrade_req_headers = req_upgrade.is_some().then(|| req.headers().clone());
		let mut req_opt = Some(req);
		let timeout = response_policies
			.timeout
			.as_ref()
			.and_then(|t| t.request_timeout);
		let start = log.start;
		let call = make_backend_call(
			self.inputs.clone(),
			route_policies.clone(),
			&selected_backend.backend.backend,
			backend_policies,
			route_path,
			MustSnapshot::new(&mut req_opt),
			Some(log),
			response_policies,
			substrate_state,
		)
		.assert_size::<{ MAKE_BACKEND_CALL_FUTURE_SIZE }>();

		// Setup timeout
		let call_result = if let Some(timeout) = timeout {
			let deadline = tokio::time::Instant::from_std(start.as_instant() + timeout);
			let fut = tokio::time::timeout_at(deadline, call);
			fut.await
		} else {
			Ok(call.await)
		};

		// Any path that sent the request upstream took (and snapshotted) it. If it is still here,
		// the response was generated locally (error, timeout, or direct response); snapshot it now.
		if let Some(mut req) = req_opt.take() {
			log.request_snapshot = log
				.cel
				.cel_context
				.maybe_snapshot_request(&mut req, true)
				.map(Arc::new);
		}

		// If ext_proc returned an ImmediateResponse during the request body phase, it stored
		// the response and dropped the body channel.  Return it regardless of whether the
		// upstream call succeeded (with empty body) or failed (body parse error).
		if let Some(resp) = response_policies.take_ext_proc_body_immediate_response() {
			return Err(ProxyError::direct_response_from(
				ProxyResponseReason::ExtProc,
				resp,
			));
		}

		// Run the actual call
		let mut resp = match call_result {
			Ok(Ok(resp)) => resp,
			Ok(Err(e)) => return Err(e),
			Err(_) => {
				return Err(ProxyError::RequestTimeout);
			},
		};
		if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
			let Some(upgrade) = req_upgrade.take() else {
				return Err(ProxyError::UpgradeFailed(None, None));
			};
			resp.extensions_mut().insert(upgrade);
			// Store prompt guard + policy client for the WebSocket upgrade path.
			if let Some(prompt_guard) = route_policies
				.llm
				.as_deref()
				.and_then(|p| p.prompt_guard.clone())
				.filter(|g| g.streaming.is_enabled())
			{
				let policy_client = self.with_parent_extensions(resp.extensions());
				resp.extensions_mut().insert(RealtimeGuardContext {
					prompt_guard,
					policy_client,
					req_headers: upgrade_req_headers.unwrap_or_default(),
					request_snapshot: log.request_snapshot.clone(),
				});
			}
		}

		// gRPC status can be in the initial headers or a trailer, add if they are here
		maybe_set_grpc_status(&log.grpc_status, resp.headers());

		Ok(resp)
	}

	pub fn new(inputs: Arc<ProxyInputs>) -> PolicyClient {
		PolicyClient {
			inputs,
			context: None,
		}
	}

	pub fn with_parent(&self, req: &http::Request) -> PolicyClient {
		self.with_parent_extensions(req.extensions())
	}

	pub(crate) fn with_parent_extensions(&self, extensions: &::http::Extensions) -> PolicyClient {
		let span_writer = extensions.get::<SpanWriter>();
		let buffer_limit = extensions.get::<http::BufferLimit>();
		let context = self.context.as_deref();
		if span_writer.is_none() && buffer_limit.is_none() {
			return self.clone();
		}
		PolicyClient {
			inputs: self.inputs.clone(),
			context: Some(Arc::new(PolicyClientContext {
				outbound: self.outbound(),
				span_writer: span_writer
					.or_else(|| context.map(|c| &c.span_writer))
					.cloned()
					.unwrap_or_default(),
				dtrace_scope: context.and_then(|c| c.dtrace_scope.clone()),
				buffer_limit: buffer_limit.cloned(),
			})),
		}
	}

	pub(crate) fn copy_parent_buffer_limit<B>(&self, req: &mut ::http::Request<B>) {
		if let Some(limit) = self.context.as_ref().and_then(|c| c.buffer_limit.clone()) {
			req.extensions_mut().insert(limit);
		}
	}

	pub fn with_outbound(
		&self,
		kind: OutboundCallKind,
		subtype: OutboundCallSubtype,
	) -> PolicyClient {
		PolicyClient {
			inputs: self.inputs.clone(),
			context: Some(Arc::new(PolicyClientContext {
				outbound: Some(OutboundCallLabels { kind, subtype }),
				span_writer: self
					.context
					.as_ref()
					.map(|context| context.span_writer.clone())
					.unwrap_or_default(),
				dtrace_scope: None,
				buffer_limit: self.context.as_ref().and_then(|c| c.buffer_limit.clone()),
			})),
		}
	}

	pub(crate) fn with_dtrace_scope(&self, scope: impl Into<String>) -> PolicyClient {
		PolicyClient {
			inputs: self.inputs.clone(),
			context: Some(Arc::new(PolicyClientContext {
				outbound: self.outbound(),
				span_writer: self
					.context
					.as_ref()
					.map(|context| context.span_writer.clone())
					.unwrap_or_default(),
				dtrace_scope: Some(scope.into()),
				buffer_limit: self.context.as_ref().and_then(|c| c.buffer_limit.clone()),
			})),
		}
	}

	fn outbound(&self) -> Option<OutboundCallLabels> {
		self.context.as_ref().and_then(|context| context.outbound)
	}

	fn dtrace_scope(&self) -> Option<&str> {
		let labels = self.outbound()?;
		if let Some(scope) = self
			.context
			.as_ref()
			.and_then(|context| context.dtrace_scope.as_deref())
		{
			return Some(scope);
		}
		Some(match labels.kind {
			OutboundCallKind::Mirror => "mirror",
			OutboundCallKind::Primary => match labels.subtype {
				OutboundCallSubtype::Http => "http",
				OutboundCallSubtype::Llm => "llm",
				OutboundCallSubtype::Mcp => "mcp",
				_ => labels.subtype.as_str(),
			},
			OutboundCallKind::Policy => match labels.subtype {
				OutboundCallSubtype::ExtAuthz => "ext_authz",
				OutboundCallSubtype::ExtProc => "ext_proc",
				OutboundCallSubtype::Guardrail => "guardrail",
				OutboundCallSubtype::RateLimit => "rate_limit",
				OutboundCallSubtype::Oidc => "oidc",
				OutboundCallSubtype::Callout => "callout",
				_ => labels.subtype.as_str(),
			},
		})
	}

	fn record_outbound(&self, req: &mut Request) {
		let Some(labels) = self.outbound() else {
			return;
		};
		let writer = req.extensions().get::<SpanWriter>().cloned().or_else(|| {
			self
				.context
				.as_ref()
				.map(|context| context.span_writer.clone())
		});
		if let Some(writer) = writer {
			writer.record_outbound(req.extensions_mut(), labels);
		}
	}

	fn start_outbound_span(&self, req: &mut Request) -> Option<Box<SpanWriteOnDrop>> {
		let labels = self.outbound()?;
		let writer = req.extensions().get::<SpanWriter>().cloned().or_else(|| {
			self
				.context
				.as_ref()
				.map(|context| context.span_writer.clone())
		})?;
		if !writer.is_enabled() {
			return None;
		}
		let mut span = Box::new(writer.start_outbound(labels));
		span.add_attribute(KeyValue::new(
			"http.method",
			req.method().as_str().to_owned(),
		));
		if let Some(host) = req.uri().host() {
			span.add_attribute(KeyValue::new("http.host", host.to_owned()));
		}
		span.add_attribute(KeyValue::new(
			"http.path",
			http::get_path_and_query(req.uri()).to_owned(),
		));
		span.inject_context(req);
		Some(span)
	}

	pub(crate) fn start_grpc_span<T>(
		&self,
		req: &mut tonic::Request<T>,
		backend_ref: &SimpleBackendReference,
		path: &'static str,
	) -> Option<Box<SpanWriteOnDrop>> {
		let labels = self.outbound()?;
		let writer = req.extensions().get::<SpanWriter>().cloned().or_else(|| {
			self
				.context
				.as_ref()
				.map(|context| context.span_writer.clone())
		})?;
		if !writer.is_enabled() {
			return None;
		}
		let mut span = Box::new(writer.start_outbound(labels));
		span.add_attribute(KeyValue::new("http.method", "POST"));
		if let Ok(backend) = resolve_simple_backend(backend_ref, self.inputs.as_ref()) {
			let hostport = backend.backend.hostport();
			if let Ok(authority) = Authority::try_from(hostport.as_str()) {
				span.add_attribute(KeyValue::new("http.host", authority.host().to_owned()));
			}
		}
		span.add_attribute(KeyValue::new("http.path", path));
		span.inject_grpc_context(req);
		Some(span)
	}

	fn finish_outbound_span(
		span: Option<&mut SpanWriteOnDrop>,
		result: &Result<Response, ProxyError>,
	) {
		let Some(span) = span else {
			return;
		};
		match result {
			Ok(response) => span.record_http_client_status(response.status()),
			Err(error) => span.set_error(error.as_reason().to_string(), error.to_string()),
		}
	}

	fn observe_outbound(&self, start: std::time::Instant) {
		if let Some(labels) = self.outbound() {
			self
				.inputs
				.metrics
				.upstream_call_duration
				.get_or_create(&labels)
				.observe(start.elapsed().as_secs_f64());
		}
	}

	pub(crate) async fn call_reference_with_policies_untraced(
		&self,
		mut req: Request,
		backend_ref: &SimpleBackendReference,
		policies: &[BackendTrafficPolicy],
	) -> Result<Response, ProxyError> {
		let start = std::time::Instant::now();
		let (backend, pols) = self.prepare_reference_call(&mut req, backend_ref, policies)?;
		let res = self.internal_call_with_policies(req, backend, pols).await;
		self.observe_outbound(start);
		res
	}

	fn prepare_reference_call(
		&self,
		req: &mut Request,
		backend_ref: &SimpleBackendReference,
		policies: &[BackendTrafficPolicy],
	) -> Result<(Backend, BackendPolicies), ProxyError> {
		let backend = resolve_simple_backend(backend_ref, self.inputs.as_ref())?;
		trace!("resolved {:?} to {:?}", backend_ref, &backend);

		http::modify_req_uri(req, |uri| {
			if uri.authority.is_none() {
				// If host is not set, set it to the backend
				uri.authority = Some(Authority::try_from(backend.backend.hostport())?);
			}
			if uri.scheme.is_none() {
				// Default to HTTP, if the policy is TLS it will get set correctly later
				uri.scheme = Some(Scheme::HTTP);
			}
			Ok(())
		})
		.map_err(ProxyError::Processing)?;

		let backend = BackendWithPolicies::from(backend);
		let pols = get_backend_policies(&self.inputs, &backend, policies, None);
		Ok((backend.backend, pols))
	}

	pub fn call_reference_with_policies<'a>(
		&'a self,
		mut req: Request,
		backend_ref: &'a SimpleBackendReference,
		policies: &'a [BackendTrafficPolicy],
	) -> Pin<Box<dyn Future<Output = Result<Response, ProxyError>> + Send + 'a>> {
		Box::pin(async move {
			let start = std::time::Instant::now();
			let (backend, pols) = match self.prepare_reference_call(&mut req, backend_ref, policies) {
				Ok(prepared) => prepared,
				Err(error) => {
					let mut span = self.start_outbound_span(&mut req);
					let result = Err(error);
					Self::finish_outbound_span(span.as_deref_mut(), &result);
					return result;
				},
			};
			let mut span = self.start_outbound_span(&mut req);
			let result = self.internal_call_with_policies(req, backend, pols).await;
			self.observe_outbound(start);
			Self::finish_outbound_span(span.as_deref_mut(), &result);
			result
		})
	}

	pub fn call_reference<'a>(
		&'a self,
		req: Request,
		backend_ref: &'a SimpleBackendReference,
	) -> Pin<Box<dyn Future<Output = Result<Response, ProxyError>> + Send + 'a>> {
		self.call_reference_with_policies(req, backend_ref, &[])
	}

	pub fn call(
		&self,
		mut req: Request,
		backend: SimpleBackendWithPolicies,
	) -> Pin<Box<dyn Future<Output = Result<Response, ProxyError>> + Send + '_>> {
		Box::pin(async move {
			let start = std::time::Instant::now();
			let backend = BackendWithPolicies::from(backend);
			let pols = get_backend_policies(&self.inputs, &backend, &[], None);
			let mut span = self.start_outbound_span(&mut req);
			let result = self
				.internal_call_with_policies(req, backend.backend, pols)
				.await;
			self.observe_outbound(start);
			Self::finish_outbound_span(span.as_deref_mut(), &result);
			result
		})
	}

	pub(crate) async fn call_with_explicit_policies_untraced(
		&self,
		req: Request,
		backend: &SimpleBackend,
		policies: BackendPolicies,
	) -> Result<Response, ProxyError> {
		let start = std::time::Instant::now();
		let backend = Backend::from(backend.clone());
		let res = self
			.internal_call_with_policies(req, backend, policies)
			.await;
		self.observe_outbound(start);
		res
	}

	pub fn call_with_explicit_policies_list(
		&self,
		mut req: Request,
		backend: Backend,
		policies: Vec<BackendTrafficPolicy>,
	) -> Pin<Box<dyn Future<Output = Result<Response, ProxyError>> + Send + '_>> {
		Box::pin(async move {
			let start = std::time::Instant::now();
			let pols = self
				.inputs
				.stores
				.read_binds()
				.inline_backend_policies(&policies);
			let mut span = self.start_outbound_span(&mut req);
			let result = self.internal_call_with_policies(req, backend, pols).await;
			self.observe_outbound(start);
			Self::finish_outbound_span(span.as_deref_mut(), &result);
			result
		})
	}

	fn internal_call_with_policies<'a>(
		&'a self,
		mut req: Request,
		backend: Backend,
		pols: BackendPolicies,
	) -> Pin<Box<dyn Future<Output = Result<Response, ProxyError>> + Send + '_>> {
		// Preserve caller timeouts; backend policies can override this fallback.
		req
			.extensions_mut()
			.get_or_insert(BackendRequestTimeout(Duration::from_secs(10)));
		self.record_outbound(&mut req);
		if !matches!(
			self.outbound(),
			Some(OutboundCallLabels {
				kind: OutboundCallKind::Primary | OutboundCallKind::Mirror,
				..
			})
		) {
			req.extensions_mut().insert(Callout);
		}
		let mut req = Some(req);
		Box::pin(async move {
			let mut response_policies = Default::default();
			let mut substrate_state = None;
			let call = Box::pin(
				make_backend_call(
					self.inputs.clone(),
					Arc::new(LLMRequestPolicies::default()),
					&backend,
					pols.into(),
					None,
					MustSnapshot::new(&mut req),
					// Here we don't have a log to pass. MCP and LLM flows expect there to always be a log.
					// As such, we ensure we ONLY call this with Simple backend type which cannot be MCP/LLM
					None,
					&mut response_policies,
					&mut substrate_state,
				)
				.assert_size::<{ MAKE_BACKEND_CALL_FUTURE_SIZE }>(),
			);
			dtrace::scope_future(self.dtrace_scope(), call).await
		})
	}

	pub fn simple_call(
		&self,
		mut req: Request,
	) -> Pin<Box<dyn Future<Output = Result<Response, ProxyError>> + Send + '_>> {
		req
			.extensions_mut()
			.get_or_insert(BackendRequestTimeout(Duration::from_secs(10)));
		self.record_outbound(&mut req);
		Box::pin(async move {
			let start = std::time::Instant::now();
			let mut span = self.start_outbound_span(&mut req);
			let call = Box::pin(self.inputs.upstream.simple_call(req));
			let result = dtrace::scope_future(self.dtrace_scope(), call).await;
			self.observe_outbound(start);
			Self::finish_outbound_span(span.as_deref_mut(), &result);
			result
		})
	}
}

impl agent_policy::BackendReferenceClient<SimpleBackendReference, BackendTrafficPolicy>
	for PolicyClient
{
	type Error = ProxyError;

	fn with_policy_call(&self, call: OutboundCallSubtype) -> Self {
		self.with_outbound(OutboundCallKind::Policy, call)
	}

	async fn call_reference_with_policies(
		&self,
		req: Request,
		backend_ref: &SimpleBackendReference,
		policies: &[BackendTrafficPolicy],
	) -> Result<Response, Self::Error> {
		self
			.call_reference_with_policies(req, backend_ref, policies)
			.await
	}
}

trait OptLogger {
	fn add<F>(&mut self, f: F)
	where
		F: FnOnce(&mut RequestLog);
}

impl OptLogger for Option<&mut RequestLog> {
	fn add<F>(&mut self, f: F)
	where
		F: FnOnce(&mut RequestLog),
	{
		if let Some(log) = self.as_mut() {
			f(log)
		}
	}
}
