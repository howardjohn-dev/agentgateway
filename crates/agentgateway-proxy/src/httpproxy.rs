use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use agent_core::prelude::AssertSize;
use agentgateway::types::agent::*;
use futures_util::FutureExt;
use hyper::upgrade::OnUpgrade;
use rand::seq::IndexedRandom;
use tracing::{debug, trace};

use agent_core::prelude::*;
use agentgateway::cel::{BackendContext, RequestTime};
use agentgateway::http;
use agentgateway::http::filters::AutoHostname;
use agentgateway::http::substrate::{ActorIdentity, EgressRequestProtocol};
use agentgateway::http::{
	Authority, HeaderName, HeaderValue, Request, Response, Scheme, Uri, retry,
};
use agentgateway::proxy::httpproxy::*;
use agentgateway::proxy::{ProxyError, WaypointService, dtrace};
use agentgateway::store::{FrontendPolices, GatewayPolicies, RoutePath};
use agentgateway::telemetry::log;
use agentgateway::telemetry::log::{DropOnLog, RequestLog, TraceSampler};
use agentgateway::telemetry::trc;
use agentgateway::telemetry::trc::TraceParent;
use agentgateway::transport::stream::{Extension, TCPConnectionInfo, TLSConnectionInfo};
use agentgateway::types::frontend;
use agentgateway::{ProxyInputs, cel, llm, mcp, store};

// Inline-awaited futures here can enlarge callers up to the per-request future; boxed ones
// allocate on every call. A larger future usually means some value is now held across an await.
const CONNECT_TUNNEL_FUTURE_SIZE: usize = 11 * 1024;
const EXT_PROC_REQUEST_FUTURE_SIZE: usize = 4 * 1024;

fn select_backend(route: &Route, _req: &Request) -> Option<RouteBackendReference> {
	route
		.backends
		.choose_weighted(&mut rand::rng(), |b| b.weight)
		.ok()
		.cloned()
}

#[derive(Debug)]
struct SelectedRouteChain {
	routes: Vec<Arc<Route>>,
	path_match: PathMatch,
	backend: Option<RouteBackendReference>,
}

fn select_route_chain(
	inputs: &ProxyInputs,
	target_address: SocketAddr,
	listener: &Listener,
	req: &Request,
) -> Result<SelectedRouteChain, ProxyError> {
	let (mut selected_route, mut path_match) =
		http::route::select_best_route(inputs.stores.clone(), target_address, listener, req)
			.ok_or(ProxyError::RouteNotFound)?;

	let mut routes = vec![selected_route.clone()];
	let mut seen = HashSet::from([selected_route.key.clone()]);
	loop {
		let Some(selected_backend) = select_backend(selected_route.as_ref(), req) else {
			return Ok(SelectedRouteChain {
				routes,
				path_match,
				backend: None,
			});
		};
		let RouteBackendTarget::RouteGroup(route_name) = &selected_backend.target else {
			return Ok(SelectedRouteChain {
				routes,
				path_match,
				backend: Some(selected_backend),
			});
		};

		let rg = {
			let binds = inputs.stores.binds.read();
			binds
				.lookup_route_group(route_name)
				.ok_or(ProxyError::RouteNotFound)?
		};
		(selected_route, path_match) =
			http::route::select_best_route_group(rg.as_ref(), req).ok_or(ProxyError::RouteNotFound)?;
		if !seen.insert(selected_route.key.clone()) {
			return Err(ProxyError::RouteCycleDetected);
		}
		routes.push(selected_route.clone());
	}
}

async fn apply_request_policies(
	pol: &store::RoutePolicies,
	c: &PolicyClient,
	l: &mut RequestLog,
	req: &mut Request,
	rp: &mut ResponsePolicies,
) -> Result<Option<Arc<retry::Policy>>, ProxyError> {
	// TODO we only need allow policies to be timeout-aware because we odn't have
	// a unified timeout guard that applies during policy evalutation
	rp.timeout = pol.timeout.select("timeout", req).as_deref().cloned();
	if let Some(timeout) = rp.timeout.as_ref().and_then(|t| t.request_timeout) {
		req.extensions_mut().insert(http::filters::RequestDeadline(
			l.start.as_instant() + timeout,
		));
	}

	// CORS must run before authentication, authorization and rate limiting so that:
	// 1. Preflight OPTIONS requests short-circuit without requiring credentials
	// 2. CORS response headers are queued even if the request is later rejected,
	//    allowing browsers to read error responses instead of seeing a CORS error
	pol
		.cors
		.apply_without_response("cors", c, l, req, rp.headers())
		.await?;

	pol
		.oidc
		.apply_without_response("oidc", c, l, req, rp.headers())
		.await?;
	http::strip_request_cookies_by_prefix(req, http::oidc::RESERVED_COOKIE_PREFIX);

	pol
		.jwt
		.apply_without_response("jwt auth", c, l, req, rp.headers())
		.await?;
	pol
		.basic_auth
		.apply_without_response("basic auth", c, l, req, rp.headers())
		.await?;
	pol
		.api_key
		.apply_without_response("api key", c, l, req, rp.headers())
		.await?;
	pol
		.budget
		.apply_without_response("budget", c, l, req, rp.headers())
		.await?;

	pol
		.ext_authz
		.apply_without_response("ext authz", c, l, req, rp.headers())
		.await?;

	pol
		.authorization
		.apply_without_response("authorization", c, l, req, rp.headers())
		.await?;
	let egress = pol
		.substrate_egress
		.apply_selected("substrate egress", c, l, req, rp.headers())
		.await?;
	if req.extensions().get::<ActorIdentity>().is_some() && egress.is_none() {
		return Err(ProxyError::SubstrateEgressDenied(
			"missing substrate egress request policy".to_owned(),
		));
	}
	pol
		.substrate_ingress
		.apply_without_response("substrate ingress", c, l, req, rp.headers())
		.await?;

	// Decompression runs after authentication and authorization so denied requests never pay for
	// it; those earlier policies observe the encoded body. Every later body-aware policy sees the
	// decoded body. Installing the decoder replaced the body content, dropping any inspection cached
	// from the encoded bytes, so re-buffer for CEL here.
	let compression = pol
		.compression
		.apply_selected("compression", c, l, req, rp.headers())
		.await?;
	if compression
		.as_ref()
		.is_some_and(|c| c.request.as_ref().is_some_and(|r| r.decompress.is_some()))
	{
		l.cel.ctx().maybe_buffer_request_body(req).await?;
	}
	// Capture Accept-Encoding before the request header modifier may strip it for the upstream.
	rp.response_compressor =
		compression.and_then(|c| Some(c.response.as_ref()?.compress.as_ref()?.for_request(req)));

	let route_retry = pol
		.retry
		.select("retry", req)
		.filter(|retry| retry.matches_request(req));
	l.retry_backoff = route_retry.as_ref().and_then(|r| r.backoff);

	rp.llm_request_policies.local_rate_limit = pol
		.local_rate_limit
		.apply_selected("local rate limit", c, l, req, &mut rp.rate_limit_headers)
		.await?;

	rp.llm_request_policies.remote_rate_limit = pol
		.remote_rate_limit
		.apply_selected("remote rate limit", c, l, req, &mut rp.rate_limit_headers)
		.await?;

	pol
		.concurrency_limit
		.apply_without_response("concurrency limit", c, l, req, rp.headers())
		.await?;

	rp.buffer = pol.buffer.apply("buffer", c, l, req, rp.headers()).await?;

	// ExtProc uses RequestPolicy for conditional selection and CEL registration only.
	// The selected config is built into per-request state, which must be retained for
	// the response mutation phase instead of applying ExtProc directly.
	rp.ext_proc = pol
		.ext_proc
		.select("ext proc", req)
		.map(|p| p.build(c.clone()));
	if let Some(x) = rp.ext_proc.as_mut() {
		x.mutate_request(req)
			.assert_size::<{ EXT_PROC_REQUEST_FUTURE_SIZE }>()
			.boxed()
			.await?;
		dtrace::snapshot!(Request, "ext proc", &req);
	}

	rp.transformation = pol
		.transformation
		.apply("transformation", c, l, req, rp.headers())
		.await?;

	pol
		.csrf
		.apply_without_response("csrf", c, l, req, rp.headers())
		.await?;

	// Select route response header filter now so request conditions are evaluated once, but run it
	// on the response path.
	rp.route_response_header = pol
		.response_header_modifier
		.select_response("response header modifier", req);
	pol
		.request_header_modifier
		.apply_without_response("request header modifier", c, l, req, rp.headers())
		.await?;

	// Enable Auto Hostname rewrite by default. This may be disabled by a URL Rewrite, or explicitly
	// setting hostname_rewrite = None
	let hostname_rewrite = pol.hostname_rewrite.select("hostname rewrite", req);
	if hostname_rewrite
		.as_deref()
		.copied()
		.unwrap_or(HostRedirectOverride::Auto)
		== HostRedirectOverride::Auto
	{
		req.extensions_mut().insert(AutoHostname {
			explicit: hostname_rewrite.is_some(),
			target: None,
		});
	}
	pol
		.url_rewrite
		.apply_without_response("url rewrite", c, l, req, rp.headers())
		.await?;
	pol
		.request_redirect
		.apply_without_response("request redirect", c, l, req, rp.headers())
		.await?;

	// delay should happen after auth but before direct response
	pol
		.delay
		.apply_without_response("delay", c, l, req, rp.headers())
		.await?;
	pol
		.direct_response
		.apply_without_response("direct response", c, l, req, rp.headers())
		.await?;

	// Mirror is handled separately
	agentgateway::http::mark_sensitive_headers(req, &c.inputs.cfg.sensitive_headers);
	Ok(route_retry)
}

#[allow(clippy::result_large_err)]
async fn apply_gateway_policies(
	policies: &GatewayPolicies,
	client: PolicyClient,
	l: &mut RequestLog,
	req: &mut Request,
	response_policies: &mut ResponsePolicies,
) -> Result<(), ProxyError> {
	let c = &client;

	// CORS must run before authentication so preflight requests can short-circuit
	// and rejected browser requests still receive the configured response headers.
	policies
		.cors
		.apply_without_response("gateway cors", c, l, req, response_policies.headers())
		.await?;

	policies
		.oidc
		.apply_without_response("gateway oidc", c, l, req, response_policies.headers())
		.await?;

	policies
		.jwt
		.apply_without_response("gateway jwt", c, l, req, response_policies.headers())
		.await?;

	policies
		.basic_auth
		.apply_without_response("gateway basic auth", c, l, req, response_policies.headers())
		.await?;
	policies
		.api_key
		.apply_without_response("gateway api key", c, l, req, response_policies.headers())
		.await?;
	policies
		.budget
		.apply_without_response("gateway budget", c, l, req, response_policies.headers())
		.await?;

	policies
		.ext_authz
		.apply_without_response("gateway ext authz", c, l, req, response_policies.headers())
		.await?;

	policies
		.authorization
		.apply_without_response(
			"gateway authorization",
			c,
			l,
			req,
			response_policies.headers(),
		)
		.await?;

	// ExtProc uses RequestPolicy for conditional selection and CEL registration only.
	// The selected config is built into per-request state, which must be retained for
	// the response mutation phase instead of applying ExtProc directly.
	let mut ext_proc = policies
		.ext_proc
		.select("gateway ext proc", req)
		.map(|p| p.build(client.clone()));
	if let Some(x) = ext_proc.as_mut() {
		x.mutate_request(req)
			.assert_size::<{ EXT_PROC_REQUEST_FUTURE_SIZE }>()
			.boxed()
			.await?;
		dtrace::snapshot!(Request, "gateway ext proc", &req);
	}
	response_policies.gateway_ext_proc = ext_proc;

	response_policies.gateway_transformation = policies
		.transformation
		.apply(
			"gateway transformation",
			c,
			l,
			req,
			response_policies.headers(),
		)
		.await?;

	agentgateway::http::mark_sensitive_headers(req, &client.inputs.cfg.sensitive_headers);
	Ok(())
}

#[derive(Clone)]
pub(super) struct HTTPProxy {
	pub(super) bind_name: BindKey,
	pub(super) client: PolicyClient,
	pub(super) selected_listener: Option<Arc<Listener>>,
	pub(super) target_address: SocketAddr,
}

impl HTTPProxy {
	fn is_https(&self) -> bool {
		self
			.selected_listener
			.as_ref()
			.is_some_and(|l| l.protocol.is_https())
	}

	pub async fn proxy(&self, connection: Arc<Extension>, mut req: Request) -> Response {
		let start = agent_core::Timestamp::now();

		dtrace::trace(|f| f.request_started());
		// Copy connection level attributes into request level attributes
		let tcp = connection
			.copy::<TCPConnectionInfo>(req.extensions_mut())
			.expect("tcp connection must be set")
			.clone();
		connection.copy::<TLSConnectionInfo>(req.extensions_mut());
		let is_https = self.is_https();
		if is_https {
			req.extensions_mut().insert(HttpsListener);
		}
		if connection
			.copy::<ActorIdentity>(req.extensions_mut())
			.is_some()
		{
			// Outer CONNECT TLS authenticates the actor but does not make inner HTTP HTTPS.
			let protocol = if is_https {
				EgressRequestProtocol::Https
			} else {
				EgressRequestProtocol::Http
			};
			req.extensions_mut().insert(protocol);
		}
		connection.copy::<cel::SourceContext>(req.extensions_mut());
		connection.copy::<agentgateway::transport::stream::ConnectAuthority>(req.extensions_mut());
		connection.copy::<cel::DestinationContext>(req.extensions_mut());
		connection.copy::<WaypointService>(req.extensions_mut());
		req
			.extensions_mut()
			.insert(RequestTime(start.as_datetime()));
		let log = RequestLog::new(
			log::CelLogging::new(
				self.client.inputs.cfg.logging.clone(),
				self.client.inputs.cfg.metrics.clone(),
			),
			self.client.inputs.metrics.clone(),
			self.client.inputs.model_catalog.clone(),
			start,
			tcp.clone(),
		);
		let mut log: DropOnLog = log.into();

		// Setup ResponsePolicies outside of proxy_internal, so we have can unconditionally run them even on errors
		// or direct responses
		let mut response_policies = ResponsePolicies::default();
		let is_grpc_request = http::is_grpc_request(&req);
		let ret = self
			.proxy_internal(req, log.as_mut().unwrap(), &mut response_policies)
			.await;
		response_policies.finish(ret, log, is_grpc_request).await
	}

	fn prepare_request(
		&self,
		req: &mut Request,
		log: &mut RequestLog,
	) -> Result<BindSnapshot, ProxyError> {
		log.tls_info = req.extensions().get::<TLSConnectionInfo>().cloned();
		log.backend_protocol = Some(cel::BackendProtocol::http);
		if let Some(actor) = req.extensions().get::<ActorIdentity>() {
			log.ate_actor_name = Some(actor.actor_name.clone());
			log.ate_actor_uid = actor.actor_uid.clone();
			log.ate_atespace = Some(actor.atespace.clone());
		}
		let bind_name = &self.bind_name;
		debug!(target: "agentgateway::proxy::httpproxy", bind=%bind_name, "route for bind");

		let bind = self
			.client
			.inputs
			.stores
			.read_binds()
			.bind(bind_name)
			.ok_or(ProxyError::BindNotFound)?;
		log.bind_name = Some(bind_name.clone());
		cel::ProxyContext::mutate(req, |ctx| {
			ctx.bind = Some(bind_name.clone());
		});

		agentgateway::http::mark_sensitive_headers(req, &self.client.inputs.cfg.sensitive_headers);
		normalize_uri(self.is_https(), req)?;
		let original_url = http::filters::OriginalUrl(req.uri().clone());
		req.extensions_mut().insert(original_url);
		set_destination_hostname(req);
		Ok(bind)
	}

	#[allow(clippy::result_large_err)]
	async fn proxy_internal(
		&self,
		mut req: Request,
		log: &mut RequestLog,
		response_policies: &mut ResponsePolicies,
	) -> Result<Response, SnapshottedProxyError> {
		let bind = self
			.prepare_request(&mut req, log)
			.snapshot_on_err(log, &mut req)?;
		let selected_listener = self.selected_listener.clone();
		let inputs = self.client.inputs.clone();
		let bind_name = self.bind_name.clone();
		let connect_upgrade = if req.method() == ::http::Method::CONNECT {
			req.extensions_mut().remove::<OnUpgrade>()
		} else {
			None
		};
		let substrate_upgrade = req
			.extensions()
			.get::<ActorIdentity>()
			.map(|_| agentgateway::http::substrate::reject_upgrade(&req));
		let mut req_upgrade = hop_by_hop_headers(&mut req);

		let host = http::get_host(&req)
			.map(|s| s.to_string())
			.snapshot_on_err(log, &mut req)?;
		log.host = Some(host.clone());
		log.server_port = req.uri().port_u16();
		log.scheme = req.uri().scheme().cloned();
		log.method = Some(req.method().clone());
		log.path = Some(
			if req.method() == ::http::Method::CONNECT && req.uri().path().is_empty() {
				"/".to_string()
			} else {
				req
					.uri()
					.path_and_query()
					.map(|pq| pq.to_string())
					.unwrap_or_else(|| req.uri().path().to_string())
			},
		);
		log.version = Some(req.version());
		http::session::apply(
			self.client.inputs.cfg.logging.session.load().as_deref(),
			&mut req,
		);
		dtrace::snapshot!(Request, "initial request", &req);

		// Now check if we actually have a listener - fail after tracing is set up
		let selected_listener = selected_listener
			.or_else(|| bind.listeners.best_match_http(&host))
			.ok_or(ProxyError::ListenerNotFound);
		let selected_listener = match selected_listener {
			Ok(l) => {
				debug!(target: "agentgateway::proxy::httpproxy", bind=%bind_name, listener=%l.key, "selected listener");
				log.listener_name = Some(l.name.clone());
				cel::ProxyContext::mutate(&mut req, |ctx| {
					ctx.gateway = Some(cel::ProxyGatewayContext {
						namespace: l.name.gateway_namespace.clone(),
						name: l.name.gateway_name.clone(),
					});
					ctx.listener = Some(cel::ProxyListenerContext {
						name: l.name.listener_name.clone(),
					});
				});
				let frontend_policies = inputs.stores.read_binds().listener_frontend_policies(
					&l.name,
					Some(bind.address.port()),
					req
						.extensions()
						.get::<WaypointService>()
						.map(WaypointService::as_policy_ref),
				);

				self
					.handle_frontend_policies(&frontend_policies, log, &mut req)
					.await
					.snapshot_on_err(log, &mut req)?;
				if let Some(result) = substrate_upgrade {
					result.snapshot_on_err(log, &mut req)?;
				}
				if req.method() == ::http::Method::CONNECT {
					let mode = frontend_policies
						.connect
						.as_ref()
						.map(|p| p.mode)
						.unwrap_or(frontend::ConnectMode::Deny);
					match mode {
						frontend::ConnectMode::Deny | frontend::ConnectMode::Tunnel => {
							return Err(ProxyError::MethodNotAllowed).snapshot_on_err(log, &mut req);
						},
						frontend::ConnectMode::Route => {},
					}
				}
				l
			},
			Err(e) => {
				let frontend_policies = inputs
					.stores
					.read_binds()
					.frontend_policies(self.client.inputs.cfg.gateway_port_ref(bind.address.port()));
				self
					.handle_frontend_policies(&frontend_policies, log, &mut req)
					.await
					.snapshot_on_err(log, &mut req)?;
				return Err(e).snapshot_on_err(log, &mut req);
			},
		};

		let (listener_error, gateway_policies) = {
			let binds = inputs.stores.read_binds();
			// The serving listener may be a snapshot from connection setup; use the current error.
			let listener_error = binds
				.get_bind_listener(&bind_name, &selected_listener.key)
				.map_or_else(|| selected_listener.error.clone(), |l| l.error.clone());
			(
				listener_error,
				binds.gateway_policies(&bind_name, &selected_listener),
			)
		};
		if let Some(e) = listener_error {
			return Err(ProxyError::InvalidListener(e)).snapshot_on_err(log, &mut req);
		}
		gateway_policies.register_cel_expressions(log.cel.ctx());
		// This is unfortunate but we record the request twice possibly; we want to record it as early as possible
		// (for logging, etc) and also after we register the expressions since new fields may be available.
		log
			.cel
			.ctx()
			.maybe_buffer_request_body(&mut req)
			.await
			.snapshot_on_err(log, &mut req)?;

		apply_gateway_policies(
			&gateway_policies,
			self.client.with_parent(&req),
			log,
			&mut req,
			response_policies,
		)
		.await
		.snapshot_on_err(log, &mut req)?;
		dtrace::snapshot!(Request, "gateway policies", &req);

		Self::detect_misdirected(&bind, &req, &selected_listener).snapshot_on_err(log, &mut req)?;

		let selected_route_chain =
			select_route_chain(&inputs, self.target_address, &selected_listener, &req)
				.snapshot_on_err(log, &mut req)?;
		let selected_route = selected_route_chain
			.routes
			.last()
			.expect("route chain always contains the initially selected route")
			.clone();
		let path_match = selected_route_chain.path_match.clone();
		log.route_name = Some(selected_route.name.clone());
		// Record the matched path for tracing/logging span names
		log.path_match = Some(match &path_match {
			PathMatch::Exact(p) => p.clone(),
			PathMatch::PathPrefix(p) => {
				if p == "/" {
					strng::literal!("/*")
				} else {
					strng::format!("{}/*", p)
				}
			},
			PathMatch::Regex(r) => PathMatch::regex_pattern(r).into(),
			PathMatch::Invalid => strng::literal!("<invalid>"),
		});
		cel::ProxyContext::mutate(&mut req, |ctx| {
			ctx.route = Some(cel::ProxyRouteContext {
				namespace: selected_route.name.namespace.clone(),
				name: selected_route.name.name.clone(),
				kind: selected_route.name.kind.clone(),
				rule: selected_route.name.rule_name.clone(),
			});
		});
		req.extensions_mut().insert(path_match);

		debug!(target: "agentgateway::proxy::httpproxy", bind=%bind_name, listener=%selected_listener.key, route=%selected_route.key, "selected route");

		let route_inlines = selected_route_chain
			.routes
			.iter()
			.map(|route| route.inline_policies.as_slice())
			.collect();
		let route_path = RoutePath {
			listener: &selected_listener.name,
			service: selected_route_chain
				.routes
				.last()
				.and_then(|route| route.service_key.as_ref()),
			routes: selected_route_chain
				.routes
				.iter()
				.map(|route| &route.name)
				.collect(),
			route_inlines,
		};
		let route_policies = inputs.stores.read_binds().route_policies(&route_path);
		// Register all expressions
		route_policies.register_cel_expressions(log.cel.ctx());
		let explicit_route_retry = !route_policies.retry.is_empty();

		// Resolve early so request policies can use the backend protocol. Defer any
		// error because backendless policies such as redirects and direct responses
		// must still be allowed to terminate the request successfully.
		let selected_backend = selected_route_chain
			.backend
			.map(|backend| resolve_backend(backend, self.client.inputs.as_ref()))
			.transpose();
		let request_protocol = selected_backend
			.as_ref()
			.ok()
			.and_then(Option::as_ref)
			.map(|backend| classify_request_protocol(&mut req, &backend.backend.backend))
			.unwrap_or(RequestProtocol::Http);
		if request_protocol == RequestProtocol::AI {
			req.extensions_mut().get_or_insert_with(|| {
				agentgateway::transport::BufferLimit::new(llm::DEFAULT_BUFFER_LIMIT)
			});
		}
		log
			.cel
			.ctx()
			.maybe_buffer_request_body(&mut req)
			.await
			.snapshot_on_err(log, &mut req)?;
		if let Ok(Some(selected_backend)) = selected_backend.as_ref() {
			let backend = &selected_backend.backend.backend;
			let info = backend.backend_info();
			req.extensions_mut().insert(BackendContext {
				name: info.backend_name,
				endpoint: None,
				backend_type: info.backend_type,
				protocol: backend
					.backend_protocol()
					.unwrap_or(cel::BackendProtocol::http),
			});
			set_protocol_cel_context(&mut req, request_protocol, backend, log.cel.ctx())
				.await
				.snapshot_on_err(log, &mut req)?;
		}

		let policy_client = self.client.with_parent(&req);
		let route_retry = apply_request_policies(
			&route_policies,
			&policy_client,
			log,
			&mut req,
			response_policies,
		)
		.await;
		let route_retry = mcp::maybe_convert_mcp_error(route_retry, request_protocol, &mut req).await;
		let route_retry = route_retry.snapshot_on_err(log, &mut req)?;
		dtrace::snapshot!(Request, "route policies", &req);
		// With no explicit retry policy, Substrate only retries stale actor assignments.
		let substrate_default_retry = !explicit_route_retry
			&& req
				.extensions()
				.get::<http::substrate::SubstrateRequestState>()
				.is_some();

		// No policy terminated the request, so forwarding now requires a valid backend.
		let selected_backend = selected_backend
			.snapshot_on_err(log, &mut req)?
			.ok_or(ProxyError::NoValidBackends)
			.snapshot_on_err(log, &mut req)?;
		let backend_policies = Arc::new(get_backend_policies(
			self.client.inputs.as_ref(),
			&selected_backend.backend,
			&selected_backend.inline_policies,
			Some(route_path.clone()),
		));
		backend_policies.register_cel_expressions(log.cel.ctx());
		match &selected_backend.backend.backend {
			Backend::Dynamic(_, Some(expr)) => log.cel.ctx().register_expression(expr),
			Backend::LLMRouter(_, router) => router.register_expressions(log.cel.ctx()),
			_ => {},
		}
		// Backend-policy expressions are registered only after route policies run, which may also
		// have changed the request, so refresh the protocol context.
		set_protocol_cel_context(
			&mut req,
			request_protocol,
			&selected_backend.backend.backend,
			log.cel.ctx(),
		)
		.await
		.snapshot_on_err(log, &mut req)?;
		log
			.cel
			.ctx()
			.maybe_buffer_request_body(&mut req)
			.await
			.snapshot_on_err(log, &mut req)?;
		log.health_policy = backend_policies.health.clone();
		log.backend_info = Some(selected_backend.backend.backend.backend_info());
		if let Some(bp) = selected_backend.backend.backend.backend_protocol() {
			log.backend_protocol = Some(bp)
		}

		if req.method() == ::http::Method::CONNECT {
			let connect_upgrade = connect_upgrade
				.ok_or_else(|| ProxyError::ProcessingString("CONNECT missing upgrade".to_string()))
				.snapshot_on_err(log, &mut req)?;
			if matches!(&selected_backend.backend.backend, Backend::LLMRouter(_, _)) {
				return Err(ProxyError::InvalidBackendType).snapshot_on_err(log, &mut req);
			}
			return self
				.client
				.connect_tunnel(
					log,
					connect_upgrade,
					&selected_backend,
					backend_policies,
					response_policies,
					&mut req,
				)
				.assert_size::<{ CONNECT_TUNNEL_FUTURE_SIZE }>()
				.await
				.snapshot_on_err(log, &mut req);
		}

		// Backend mirrors are sent from apply_backend_policies, after backend authorization.
		if let Some(mirrors) = route_policies.request_mirror.select("request mirror", &req) {
			spawn_mirrors(&inputs, &self.client, &mirrors, &req);
		}
		let route_llm = route_policies.llm.select("llm", &req);
		// Bodies up to the request buffer limit can be retried; `precondition` can opt out sooner.
		let max_buffered_bytes = http::buffer_limit(&req);
		let (head, body) = req.into_parts();
		let retries = route_retry;

		// LLM token rate limiting reuses the rate-limit policy selected above in the normal
		// request-policy flow. Conditional rate-limit expressions are evaluated only once there;
		// the LLM path must not re-run conditions against the provider-specific rewritten request.
		let mut llm_request_policies = std::mem::take(&mut response_policies.llm_request_policies);
		llm_request_policies.llm = route_llm;
		let llm_request_policies = Arc::new(llm_request_policies);

		let max_retries = if substrate_default_retry {
			2
		} else {
			retries.as_ref().map(|r| r.attempts).unwrap_or(0)
		};
		let retry_backoff = retries
			.as_ref()
			.and_then(|r| r.backoff)
			.or_else(|| substrate_default_retry.then_some(std::time::Duration::from_millis(100)));
		let request_timeout = response_policies
			.timeout
			.as_ref()
			.and_then(|t| t.request_timeout);
		let mut replay_state = None;
		let body = if max_retries > 0
			&& http_body::Body::size_hint(&body).lower() <= max_buffered_bytes as u64
		{
			// If we are going to attempt a retry we will need to track the incoming bytes for replay
			let (content, state) = body.into_replay_parts();
			replay_state = Some(state);
			Ok(
				http::retry::ReplayBody::try_new(content, max_buffered_bytes)
					.expect("body size was checked before separating replay state"),
			)
		} else {
			if max_retries > 0 {
				debug!(target: "agentgateway::proxy::httpproxy", "initial body is too large to retry, disabling retries");
			}
			Err(body)
		};
		let mut substrate_state = None;
		let mut next = match body {
			Ok(retry) => Some(retry),
			Err(body) => {
				trace!(target: "agentgateway::proxy::httpproxy", "no retries");
				// no retries at all, just send the request as normal
				let req = Request::from_parts(head, body);
				let response = self
					.client
					.attempt_upstream(
						log,
						&mut req_upgrade,
						llm_request_policies,
						&selected_backend,
						backend_policies,
						Some(route_path.clone()),
						response_policies,
						req,
						&mut substrate_state,
					)
					.await
					// attempt_upstream always snapshots
					.explicitly_skip_snapshot();
				// The body cannot be retried, but future requests must not reuse this assignment.
				let stale_assignment = is_stale_assignment(&response);
				if stale_assignment && let Some(state) = substrate_state.as_mut() {
					state.evict();
				}
				return if stale_assignment && substrate_state.is_some() {
					Ok(http::substrate::stale_assignment_unavailable())
				} else {
					response
				};
			},
		};
		let mut last_res: Option<Result<Response, SnapshottedProxyError>> = None;
		for n in 0..=max_retries {
			let last = n == max_retries;
			let this = next.take().expect("next should be set");
			debug!(target: "agentgateway::proxy::httpproxy", "attempt {n}/{max_retries}");
			if matches!(this.is_capped(), None | Some(true)) {
				// This could be either too much buffered, or it could mean we got a response before we read the request body.
				debug!(target: "agentgateway::proxy::httpproxy", "buffered too much to attempt a retry");
				return last_res.expect("should only be capped if we had a previous attempt");
			}
			if !last {
				// Stop cloning on our last
				next = Some(this.clone());
			}
			let mut head = head.clone();
			if let Some(state) = substrate_state.as_ref() {
				head.extensions.insert(state.clone());
			}
			if n > 0 {
				log.retry_attempt = Some(n);
				head.headers.insert(
					HeaderName::from_static("x-retry-attempt"),
					HeaderValue::try_from(format!("{n}")).expect("number is always a valid header value"),
				);
			}
			let body = replay_state
				.as_ref()
				.expect("retry state is initialized")
				.wrap(http::RawBody::new(this));
			let req = Request::from_parts(head, body);
			let mut res = self
				.client
				.attempt_upstream(
					log,
					&mut req_upgrade,
					llm_request_policies.clone(),
					&selected_backend,
					backend_policies.clone(),
					Some(route_path.clone()),
					response_policies,
					req,
					&mut substrate_state,
				)
				.await
				// attempt_upstream always snapshots
				.explicitly_skip_snapshot();
			let stale_assignment = is_stale_assignment(&res);
			if stale_assignment && let Some(state) = substrate_state.as_mut() {
				// Clear the request-local assignment and evict the same generation from the shared cache.
				state.evict();
			}
			let retryable = !last
				&& if substrate_default_retry {
					stale_assignment
				} else {
					should_retry(
						&res,
						retries.as_ref().unwrap(),
						log.request_snapshot.as_deref(),
					)
				};
			if !retryable {
				if !last {
					debug!(target: "agentgateway::proxy::httpproxy", "response not retry-able");
				}
				return if stale_assignment && substrate_state.is_some() {
					Ok(http::substrate::stale_assignment_unavailable())
				} else {
					res
				};
			}
			debug!(target: "agentgateway::proxy::httpproxy",
				backoff=?retry_backoff,
				"attempting another retry, last result was {} {:?}",
				res.is_err(),
				res.as_ref().map(|r| r.status())
			);
			finalize_attempt_for_retry(log, &mut res);
			last_res = Some(res);
			if let Some(bo) = retry_backoff {
				let fut = if let Some(request_timeout) = request_timeout {
					let deadline = tokio::time::Instant::from_std(log.start.as_instant() + request_timeout);
					tokio::time::timeout_at(deadline, tokio::time::sleep(bo)).await
				} else {
					tokio::time::sleep(bo).await;
					Ok(())
				};
				fut
					.map_err(|_| ProxyError::RequestTimeout)
					// attempt_upstream always snapshots
					.explicitly_skip_snapshot()?
			}
		}
		unreachable!()
	}

	async fn handle_frontend_policies(
		&self,
		frontend_policies: &FrontendPolices,
		log: &mut RequestLog,
		req: &mut Request,
	) -> Result<(), ProxyError> {
		// Deferred so rejected requests still get logging and tracing set up below.
		let normalized = frontend_policies.http.as_ref().map_or(Ok(()), |p| {
			http::normalize_path_for_proxy(req, &p.normalize)
		});

		frontend_policies.register_cel_expressions(log.cel.ctx());

		if let Some(lp) = &frontend_policies.access_log {
			apply_logging_policy_to_log(log, lp);
		}

		if let Some(mf) = &frontend_policies.metrics_fields
			&& !mf.add.is_empty()
		{
			log.cel.metric_fields = agentgateway::telemetry::log::MetricFields {
				add: mf.add.clone(),
			};
		}

		if let Some(alp) = frontend_policies.access_log_otlp.as_deref() {
			log.otel_logger = alp
				.get_or_init(self.client.clone())
				.map(|l| Some(l.clone()))
				.unwrap_or_else(|e| {
					warn!(target: "agentgateway::proxy::httpproxy", "failed to initialize OTLP access logger: {e}");
					None
				});
		}

		let mut sampler = TraceSampler::default();
		if let Some(tp) = frontend_policies.tracing.as_deref() {
			// Apply sampling overrides if present
			if let Some(rs) = &tp.config.random_sampling {
				sampler.random_sampling = Some(rs.clone());
				log.cel.cel_context.register_expression(rs.as_ref());
			}
			if let Some(cs) = &tp.config.client_sampling {
				sampler.client_sampling = Some(cs.clone());
				log.cel.cel_context.register_expression(cs.as_ref());
			}
			if let Some(pns) = &tp.config.parent_not_sampled {
				sampler.parent_not_sampled = Some(pns.clone());
				log.cel.cel_context.register_expression(pns.as_ref());
			}
			if let Some(f) = &tp.config.filter {
				log.cel.cel_context.register_log_expression(f.as_ref());
			}
		}

		let trace_parent = trc::TraceParent::from_request(req);
		// Recorded even when unsampled so the access log can still correlate by trace id
		log.incoming_span = trace_parent.clone();
		log.cel.ctx().maybe_buffer_request_body(req).await?;
		let (trace_sampled, trace_decision) = sampler.trace_sampled(req, trace_parent.as_ref());
		dtrace::trace(|trace| trace.trace_sampling(trace_decision));

		// Use dynamic tracer from frontend policy if available, otherwise use static tracer
		if trace_sampled {
			log.tracer = if let Some(tp) = frontend_policies.tracing.as_deref() {
				debug!(target: "agentgateway::proxy::httpproxy",
					resources_count=%tp.config.resources.len(),
					attrs_count=%tp.config.attributes.len(),
					"Using dynamic tracer from frontend policy"
				);

				tp.get_or_init(self.client.clone())
					.map(|t| Some(t.clone()))
					.unwrap_or_else(|e| {
						warn!(target: "agentgateway::proxy::httpproxy", "ignoring invalid tracing policy: {e}");
						None
					})
			} else {
				None
			};
			// Register CEL expressions from the tracer
			if let Some(tracer) = &log.tracer {
				log.cel.register(tracer.fields.as_ref());
			}

			// Now create outgoing span with the correct tracer already set
			let mut ns = match &trace_parent {
				// Build a new span off the existing trace
				Some(tp) => tp.new_span(),
				// Build an entirely new trace
				None => TraceParent::new(),
			};
			ns.set_sampled(true);
			ns.insert_header(req);
			log.outgoing_span = Some(ns);
		}
		log.insert_span_writer(req.extensions_mut());
		normalized
	}

	fn detect_misdirected(
		bind: &BindSnapshot,
		req: &Request,
		selected_listener: &Listener,
	) -> Result<(), ProxyError> {
		if !matches!(
			selected_listener.protocol,
			ListenerProtocol::HTTPS(_) | ListenerProtocol::TLS(_)
		) {
			return Ok(());
		}
		// Substrate checks each HTTP authority independently of the ClientHello SNI.
		if req.extensions().get::<ActorIdentity>().is_some() {
			return Ok(());
		}

		// From the spec:
		// * If another Listener has an exact match or more specific wildcard entry,
		//   the Gateway SHOULD return a 421.
		// * If the current Listener (selected by SNI matching during ClientHello)
		//   does not match the Host:
		//     * If another Listener does match the Host, the Gateway SHOULD return a
		//       421.
		//     * If no other Listener matches the Host, the Gateway MUST return a
		//       404.
		let host = http::get_host(req).map_err(|_| ProxyError::RouteNotFound)?;
		// Use protocol-filtered matching: since we're in a TLS context (checked
		// above), only compare against other TLS-capable listeners. Without this
		// filter, an HTTP listener with the same wildcard hostname could be
		// returned by best_match(), causing a spurious 421 when BindProtocol::auto
		// serves both HTTP and HTTPS listeners on the same bind.
		let new_best_listener = bind
			.listeners
			.best_match_tls(host)
			.filter(|l| l.key != selected_listener.key);

		// "If another listener has a more specific match..."
		if let Some(new_best) = new_best_listener {
			debug!(target: "agentgateway::proxy::httpproxy",
				"misdirected, more specific match for {host} ({})",
				new_best.key
			);
			return Err(ProxyError::MisdirectedRequest);
		}
		let host_matches_listener = selected_listener.matches(host);
		// "If the current Listener does not match the host..."
		if !host_matches_listener {
			debug!(target: "agentgateway::proxy::httpproxy",
				"misdirected, host {host} no longer matches ({})",
				selected_listener.key
			);
			Err(ProxyError::RouteNotFound)
		} else {
			Ok(())
		}
	}
}

fn finalize_attempt_for_retry(
	log: &mut RequestLog,
	res: &mut Result<Response, SnapshottedProxyError>,
) {
	let (status, retry_after, response_snapshot) = match res {
		Ok(resp) => (
			Some(resp.status()),
			http::outlierdetection::retry_after(resp.status(), resp.headers()),
			log.cel.cel_context.maybe_snapshot_response(resp),
		),
		Err(SnapshottedProxyError(_)) => (None, None, None),
	};
	let end_time = agent_core::Timestamp::now();
	// This is an intermediate retry snapshot, so a best-effort clone is fine here.
	let mut llm_response: Option<agentgateway::cel::LLMContext> =
		log.llm_response.load_clone().map(|llm_info| {
			agentgateway::cel::LLMContext::from_llm_info(llm_info, Some(log.model_catalog.as_ref()))
		});
	if let Some(llm_response) = llm_response.as_mut() {
		llm_response.set_token_timing(log.start.as_instant(), end_time.as_instant());
	}
	let mcp = log.mcp_status.load_clone();
	log.finalize_request_handle_for_attempt(
		end_time,
		status,
		retry_after,
		response_snapshot.as_ref(),
		llm_response.as_ref(),
		mcp.as_ref(),
	);
}

fn should_retry(
	res: &Result<Response, SnapshottedProxyError>,
	pol: &retry::Policy,
	req_snapshot: Option<&cel::RequestSnapshot>,
) -> bool {
	match res {
		Ok(resp) => pol.matches_response(req_snapshot, resp),
		Err(SnapshottedProxyError(e)) => e.is_retryable(),
	}
}

fn is_stale_assignment(res: &Result<Response, SnapshottedProxyError>) -> bool {
	match res {
		Ok(response) => http::substrate::is_stale_assignment(response),
		Err(SnapshottedProxyError(ProxyError::StaleAssignment)) => true,
		Err(SnapshottedProxyError(_)) => false,
	}
}

// Normalize the Host header into the URI authority so the rest of the code doesn't need to care
// whether the client supplied Host or :authority.
fn normalize_uri(is_https: bool, req: &mut Request) -> Result<(), ProxyError> {
	debug!(target: "agentgateway::proxy::httpproxy", "request before normalization: {req:?}");
	let host = match req.headers_mut().entry(http::header::HOST) {
		http::header::Entry::Occupied(e) => {
			let (_, mut values) = e.remove_entry_mult();
			let host = values.next();
			// RFC 9112 §3.2: more than one Host field line is a 400.
			if values.next().is_some() {
				return Err(ProxyError::InvalidRequest);
			}
			host
		},
		http::header::Entry::Vacant(_) => None,
	};
	if req.uri().authority().is_none()
		&& let Some(host) = host
	{
		let mut parts = std::mem::take(req.uri_mut()).into_parts();
		// TODO(https://github.com/hyperium/http/pull/811) actually make this shared
		let host = Authority::try_from(host.as_bytes()).map_err(|_| ProxyError::InvalidRequest)?;

		parts.authority = Some(host);
		if parts.path_and_query.is_some() && parts.scheme.is_none() {
			// TODO: or always do this?
			if is_https {
				parts.scheme = Some(Scheme::HTTPS);
			} else {
				parts.scheme = Some(Scheme::HTTP);
			}
		}
		*req.uri_mut() = Uri::from_parts(parts).map_err(|e| ProxyError::Processing(e.into()))?
	}
	debug!(target: "agentgateway::proxy::httpproxy", "request after normalization: {req:?}");
	Ok(())
}

/// Record the normalized HTTP request hostname in the destination CEL context.
fn set_destination_hostname(req: &mut Request) {
	let hostname = req
		.uri()
		.authority()
		.map(|authority| authority.host())
		.and_then(normalize_hostname);
	if let Some(destination) = req.extensions_mut().get_mut::<cel::DestinationContext>() {
		destination.hostname = hostname;
	}
}

fn normalize_hostname(hostname: &str) -> Option<Strng> {
	let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
	if hostname.is_empty() {
		None
	} else if hostname.bytes().any(|b| b.is_ascii_uppercase()) {
		Some(strng::new(hostname.to_ascii_lowercase()))
	} else {
		Some(strng::new(hostname))
	}
}

#[cfg(test)]
mod destination_context_tests {
	use super::*;

	#[test]
	fn http_host_populates_normalized_destination_hostname() {
		let mut req = ::http::Request::builder()
			.version(::http::Version::HTTP_11)
			.uri("/v1/models")
			.header(::http::header::HOST, "API.Example.com.:8443")
			.body(http::Body::empty())
			.unwrap();
		req.extensions_mut().insert(cel::DestinationContext {
			address: "192.0.2.1".parse().unwrap(),
			port: 443,
			hostname: None,
		});

		normalize_uri(false, &mut req).unwrap();
		set_destination_hostname(&mut req);

		assert_eq!(
			req.uri().authority().map(|authority| authority.as_str()),
			Some("API.Example.com.:8443")
		);
		assert_eq!(
			req
				.extensions()
				.get::<cel::DestinationContext>()
				.and_then(|destination| destination.hostname.as_deref()),
			Some("api.example.com")
		);
	}

	#[test]
	fn normalize_uri_scheme_controls_default_dynamic_port() {
		for (is_https, expected_scheme, expected_port) in
			[(false, Scheme::HTTP, 80), (true, Scheme::HTTPS, 443)]
		{
			let mut req = ::http::Request::builder()
				.version(::http::Version::HTTP_11)
				.uri("/plain")
				.header(::http::header::HOST, "example.internal")
				.body(http::Body::empty())
				.unwrap();
			normalize_uri(is_https, &mut req).unwrap();
			assert_eq!(req.uri().scheme(), Some(&expected_scheme));
			assert_eq!(
				target_from_request(&req).unwrap(),
				Target::from(("example.internal", expected_port))
			);
		}
	}
}

#[cfg(test)]
mod route_chain_tests {
	use agent_core::strng;

	use super::*;
	use crate::proxymock;

	fn route(name: &str, path: &str, target: RouteBackendTarget) -> Route {
		Route {
			key: strng::new(name),
			service_key: None,
			service_port: 0,
			name: RouteName {
				name: strng::new(name),
				namespace: strng::EMPTY,
				rule_name: None,
				kind: Some(strng::literal!("HTTPRoute")),
			},
			hostnames: Vec::new(),
			matches: vec![RouteMatch {
				headers: Vec::new(),
				path: PathMatch::PathPrefix(strng::new(path)),
				method: None,
				query: Vec::new(),
			}],
			backends: vec![RouteBackendReference {
				weight: 1,
				target,
				inline_policies: Vec::new(),
			}],
			llm_router: None,
			inline_policies: Vec::new(),
		}
	}

	fn route_without_backends(name: &str, path: &str) -> Route {
		Route {
			key: strng::new(name),
			service_key: None,
			service_port: 0,
			name: RouteName {
				name: strng::new(name),
				namespace: strng::EMPTY,
				rule_name: None,
				kind: Some(strng::literal!("HTTPRoute")),
			},
			hostnames: Vec::new(),
			matches: vec![RouteMatch {
				headers: Vec::new(),
				path: PathMatch::PathPrefix(strng::new(path)),
				method: None,
				query: Vec::new(),
			}],
			backends: Vec::new(),
			llm_router: None,
			inline_policies: Vec::new(),
		}
	}

	fn request(path: &str) -> Request {
		::http::Request::builder()
			.uri(format!("http://example.com{path}"))
			.header(::http::header::HOST, "example.com")
			.body(http::Body::empty())
			.unwrap()
	}

	fn bind() -> BindSnapshot {
		BindSnapshot {
			bind: Arc::new(Bind {
				key: proxymock::BIND_KEY,
				address: "127.0.0.1:0".parse().unwrap(),
				protocol: BindProtocol::http,
				tunnel_protocol: Default::default(),
				mode: Default::default(),
			}),
			listeners: Arc::new(ListenerSet::from_list([Listener {
				key: proxymock::LISTENER_KEY,
				name: Default::default(),
				hostname: Default::default(),
				protocol: ListenerProtocol::HTTP,
				..Default::default()
			}])),
		}
	}

	#[test]
	fn select_route_chain_follows_delegated_routes() {
		let backend: SocketAddr = "127.0.0.1:8080".parse().unwrap();
		let child = route(
			"child",
			"/",
			BackendReference::Backend(strng::format!("/{}", backend)).into(),
		);
		let parent = route(
			"parent",
			"/foo",
			RouteBackendTarget::RouteGroup(child.key.clone()),
		);
		let bind = bind();
		let listener = bind.listeners.get_exactly_one().unwrap();
		let proxy = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(backend)
			.with_bind(bind)
			.with_route(parent)
			.with_route_group(child.key.clone(), vec![child.clone()]);

		let selected = select_route_chain(
			proxy.inputs().as_ref(),
			listener_address(),
			&listener,
			&request("/foo"),
		)
		.expect("delegated route should resolve");

		assert_eq!(selected.routes.len(), 2);
		assert_eq!(selected.routes[0].name.name.as_str(), "parent");
		assert_eq!(selected.routes[1].name.name.as_str(), "child");
		match &selected.path_match {
			PathMatch::PathPrefix(prefix) => assert_eq!(prefix.as_str(), "/"),
			other => panic!("expected delegated path prefix match, got {other:?}"),
		}
		match selected.backend.unwrap().target {
			RouteBackendTarget::Backend(name) => assert_eq!(name.as_str(), format!("/{}", backend)),
			other => panic!("expected backend target, got {other:?}"),
		}
	}

	#[test]
	fn select_route_chain_rejects_cycles() {
		let parent = route(
			"parent",
			"/",
			RouteBackendTarget::RouteGroup(strng::literal!("child")),
		);
		let child = route(
			"child",
			"/",
			RouteBackendTarget::RouteGroup(strng::literal!("parent")),
		);
		let bind = bind();
		let listener = bind.listeners.get_exactly_one().unwrap();
		let proxy = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_bind(bind)
			.with_route(parent.clone())
			.with_route(child.clone())
			.with_route_group(strng::literal!("child"), vec![child])
			.with_route_group(strng::literal!("parent"), vec![parent]);

		let err = select_route_chain(
			proxy.inputs().as_ref(),
			listener_address(),
			&listener,
			&request("/"),
		)
		.expect_err("cycle should fail");
		assert!(matches!(err, ProxyError::RouteCycleDetected));
	}

	#[test]
	fn select_route_chain_allows_backendless_terminal_route() {
		let bind = bind();
		let listener = bind.listeners.get_exactly_one().unwrap();
		let proxy = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_bind(bind)
			.with_route(route_without_backends("direct", "/"));

		let selected = select_route_chain(
			proxy.inputs().as_ref(),
			listener_address(),
			&listener,
			&request("/"),
		)
		.expect("backendless route should still resolve");

		assert_eq!(selected.routes.len(), 1);
		assert!(selected.backend.is_none());
		match &selected.path_match {
			PathMatch::PathPrefix(prefix) => assert_eq!(prefix.as_str(), "/"),
			other => panic!("expected path prefix match, got {other:?}"),
		}
	}

	fn listener_address() -> SocketAddr {
		"127.0.0.1:80".parse().unwrap()
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::proxymock;
	use agentgateway::http;
	use agentgateway::proxy::request_builder::RequestBuilder;
	use agentgateway::types::local::LocalAIBackend;
	use serde_json::json;
	use wiremock::{Mock, ResponseTemplate};

	use ::http::Method;
	fn retry_policy(codes: &[u16], condition: Option<&str>) -> agentgateway::http::retry::Policy {
		agentgateway::http::retry::Policy {
			attempts: 2,
			backoff: None,
			codes: codes
				.iter()
				.map(|c| ::http::StatusCode::from_u16(*c).unwrap())
				.collect(),
			precondition: None,
			condition: condition
				.map(|e| std::sync::Arc::new(agentgateway::cel::Expression::new_strict(e).unwrap())),
		}
	}

	#[test]
	fn should_retry_matches_status_codes() {
		let pol = retry_policy(&[503], None);
		let resp = ::http::Response::builder()
			.status(503)
			.body(http::Body::empty())
			.unwrap();
		assert!(super::should_retry(&Ok(resp), &pol, None));

		let pol = retry_policy(&[503], None);
		let resp = ::http::Response::builder()
			.status(200)
			.body(http::Body::empty())
			.unwrap();
		assert!(!super::should_retry(&Ok(resp), &pol, None));
	}

	#[test]
	fn stale_assignment_error_is_detected() {
		let result = Err(super::SnapshottedProxyError(
			agentgateway::proxy::ProxyError::StaleAssignment,
		));
		assert!(super::is_stale_assignment(&result));
	}

	#[test]
	fn should_retry_condition_matches_on_200() {
		// Simulate an API that returns 200 but signals failure via a header.
		let pol = retry_policy(&[], Some(r#"response.headers["x-req-failed"] == "true""#));
		let failed = ::http::Response::builder()
			.status(200)
			.header("x-req-failed", "true")
			.body(http::Body::empty())
			.unwrap();
		assert!(super::should_retry(&Ok(failed), &pol, None));

		let pol = retry_policy(&[], Some(r#"response.headers["x-req-failed"] == "true""#));
		let ok = ::http::Response::builder()
			.status(200)
			.body(http::Body::empty())
			.unwrap();
		assert!(!super::should_retry(&Ok(ok), &pol, None));
	}

	#[tokio::test]
	async fn llm_session_affinity_pins_provider() {
		let first = wiremock::MockServer::start().await;
		let second = wiremock::MockServer::start().await;
		for mock in [&first, &second] {
			Mock::given(wiremock::matchers::any())
				.respond_with(ResponseTemplate::new(200).set_body_raw(
					include_bytes!("../../llm/src/tests/response/completions/basic.json").to_vec(),
					"application/json",
				))
				.mount(mock)
				.await;
		}

		let mut bind = proxymock::setup_proxy_test("{}").expect("proxy test harness");
		bind
			.attach_route(json!({
				"name": "route",
				"backends": [{
					"ai": {
						"groups": [{
							"providers": [
								{
									"name": "first",
									"hostOverride": first.address().to_string(),
									"provider": { "openAI": {} }
								},
								{
									"name": "second",
									"hostOverride": second.address().to_string(),
									"provider": { "openAI": {} }
								}
							]
						}]
					},
					"policies": {
						"sessionAffinity": {
							"source": "request.headers['codex-session-id']"
						},
						"ai": {
							"routes": { "/v1/chat/completions": "completions" }
						}
					}
				}]
			}))
			.await;
		bind = bind.with_bind(proxymock::simple_bind());
		let io = bind.serve_http(proxymock::BIND_KEY);

		for _ in 0..8 {
			let response = RequestBuilder::new(Method::POST, "http://lo/v1/chat/completions")
				.header("codex-session-id", "session-a")
				.body(http::Body::from(
					include_bytes!("../../llm/src/tests/requests/completions/basic.json").to_vec(),
				))
				.send(io.clone())
				.await
				.expect("request succeeds");
			assert_eq!(response.status(), 200);
			proxymock::read_body_raw(response.into_body()).await;
		}

		let first_requests = first
			.received_requests()
			.await
			.expect("first provider request recording")
			.len();
		let second_requests = second
			.received_requests()
			.await
			.expect("second provider request recording")
			.len();
		assert!(
			matches!((first_requests, second_requests), (8, 0) | (0, 8)),
			"expected one provider to receive every request, got {first_requests} and {second_requests}"
		);
	}

	#[rstest::rstest]
	#[case::default_health(503, json!({}))]
	#[case::custom_condition(429, json!({"health": {"unhealthyExpression": "response.code == 429"}}))]
	#[case::explicit_eviction(429, json!({"health": {
		"unhealthyExpression": "response.code == 429",
		"eviction": {"duration": "1s"}
	}}))]
	#[tokio::test]
	async fn llm_retry_records_failed_attempt_for_eviction(
		#[case] status: u16,
		#[case] policies: serde_json::Value,
	) {
		let primary = wiremock::MockServer::start().await;
		// Supply an eviction duration for the custom condition without adding a retry delay.
		Mock::given(wiremock::matchers::any())
			.respond_with(ResponseTemplate::new(status).insert_header("retry-after", "60"))
			.up_to_n_times(1)
			.with_priority(1)
			.expect(1)
			.mount(&primary)
			.await;

		let fallback = wiremock::MockServer::start().await;
		// The retry may reach either provider before the eviction worker processes the failure.
		// Both succeed, so only the failed first attempt can trigger eviction.
		for mock in [&primary, &fallback] {
			Mock::given(wiremock::matchers::any())
				.respond_with(ResponseTemplate::new(200).set_body_raw(
					include_bytes!("../../llm/src/tests/response/completions/basic.json").to_vec(),
					"application/json",
				))
				.with_priority(2)
				.mount(mock)
				.await;
		}

		let mut bind = proxymock::setup_proxy_test("{}").expect("proxy test harness");
		let local_backend: LocalAIBackend = serde_json::from_value(json!({
			"groups": [
				{
					"providers": [{
						"name": "primary",
						"hostOverride": primary.address().to_string(),
						"provider": {
							"openAI": {
								"model": null
							}
						},
						"policies": policies
					}]
				},
				{
					"providers": [{
						"name": "fallback",
						"hostOverride": fallback.address().to_string(),
						"provider": {
							"openAI": {
								"model": null
							}
						}
					}]
				}
			]
		}))
		.expect("local AI backend");
		let ai = local_backend
			.translate(&agentgateway::resource_manager::ResourceFetcher::direct(
				bind.pi.upstream.clone(),
			))
			.await
			.expect("translated backend");
		let providers = ai.providers.clone();
		let backend = Backend::AI(ResourceName::new("llm".into(), "".into()), ai);
		bind
			.pi
			.stores
			.binds
			.write()
			.insert_backend(backend.name(), backend.into());
		bind = bind
			.with_bind(proxymock::simple_bind())
			.with_route(proxymock::basic_named_route("/llm".into()));
		bind
			.attach_route_policy(json!({
				"retry": {
					"attempts": 1,
					"codes": [status]
				},
				"ai": {
					"routes": {
						"/v1/chat/completions": "completions"
					}
				}
			}))
			.await;
		let io = bind.serve_http(proxymock::BIND_KEY);

		let res = proxymock::send_request_body(
			io,
			Method::POST,
			"http://lo/v1/chat/completions",
			include_bytes!("../../llm/src/tests/requests/completions/basic.json"),
		)
		.await;

		assert_eq!(res.status(), 200);
		proxymock::read_body_raw(res.into_body()).await;

		tokio::time::timeout(std::time::Duration::from_secs(1), async {
			while !providers.iter().index().contains_key("fallback") {
				tokio::task::yield_now().await;
			}
		})
		.await
		.expect("failed attempt should eventually evict the primary provider");

		let primary_requests = primary
			.received_requests()
			.await
			.expect("primary request recording");

		let fallback_requests = fallback
			.received_requests()
			.await
			.expect("fallback request recording");
		assert_eq!(primary_requests.len() + fallback_requests.len(), 2);
		assert_eq!(
			primary_requests
				.iter()
				.chain(&fallback_requests)
				.filter(|r| r.headers.get("x-retry-attempt").is_some_and(|v| v == "1"))
				.count(),
			1
		);
	}
}
