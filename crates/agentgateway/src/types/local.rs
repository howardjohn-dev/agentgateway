use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use ::http::Uri;
use agent_core::prelude::Strng;
use anyhow::{Context, Error, anyhow, bail};
use itertools::Itertools;
use secrecy::SecretString;

use crate::http::auth::jwt_sign::LocalJwtSignAuth;
use crate::http::auth::{BackendAuth, BackendAuthKind};
use crate::http::backendtls::{LocalBackendTLS, ResolvedBackendTLS};
use crate::http::transformation_cel::{Transformation, TransformerConfig};
use crate::http::{filters, health, retry, timeout};
use crate::llm::policy::PromptGuard;
use crate::llm::{AIBackend, AIProvider, NamedAIProvider};
use crate::mcp::{FailureMode, McpAuthorization};
use crate::store::RequestPolicy;
use crate::telemetry::trc::{self, Protocol};
use crate::types::agent::{
	A2aPolicy, Authorization, Backend, BackendKey, BackendReference, BackendTrafficPolicy,
	BackendWithPolicies, FrontendPolicy, JwtAuthentication, ListenerKey, ListenerTarget,
	LocalMcpAuthentication, McpAuthentication, McpBackend, McpListCache, McpPrefixMode,
	McpServerOverrides, McpTarget, McpTargetName, McpTargetSpec, OpenAPITarget, PathMatch,
	PolicyTarget, ResourceName, RetryableBackend, Route, RouteBackendReference, RouteBackendTarget,
	RouteGroupKey, RouteMatch, RouteName, SimpleBackend, SimpleBackendReference,
	SimpleBackendWithPolicies, SseTargetSpec, StreamableHTTPTargetSpec, Target, TargetedPolicy,
	TracingConfig, TrafficPolicy, validate_mcp_target_name,
};
use crate::types::discovery::NamespacedHostname;
use crate::types::{backend, frontend};
use crate::{agentcore, apply, *};

#[cfg(test)]
#[path = "local_tests.rs"]
mod tests;

type LocalExtAuthzPolicy = LocalExplicitOrConditional<crate::http::ext_authz::ExtAuthz>;
type LocalDirectResponsePolicy = LocalExplicitOrConditional<filters::DirectResponse>;
type LocalExtProcPolicy = LocalExplicitOrConditional<crate::http::ext_proc::ExtProc>;
type LocalRemoteRateLimitPolicy =
	LocalExplicitOrConditional<crate::http::remoteratelimit::RemoteRateLimit>;
type LocalTransformationPolicy = LocalExplicitOrConditional<Transformation>;
type LocalMcpGuardrails = crate::mcp::guardrails::McpGuardrails;
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "LocalConditionalPolicy_{T}"))]
struct LocalConditionalPolicy<T> {
	/// condition must evaluate to true for this policy to execute. If unset, the policy is the fallback.
	#[serde(default)]
	condition: Option<Arc<crate::cel::Expression>>,
	/// Policy settings for this conditional entry.
	#[serde(flatten)]
	policy: T,
}

#[apply(schema_de!)]
#[cfg_attr(feature = "schema", schemars(rename = "LocalConditionalPolicies_{T}"))]
struct LocalConditionalPolicies<T> {
	/// conditional policy entries. An entry without a condition must be the final fallback.
	conditional: Vec<LocalConditionalPolicy<T>>,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(
	feature = "schema",
	schemars(
		untagged,
		deny_unknown_fields,
		rename = "LocalExplicitOrConditional_{T}"
	)
)]
enum LocalExplicitOrConditional<T> {
	Conditional(LocalConditionalPolicies<T>),
	Explicit(T),
}

// Select the untagged variant inside visit_map so YAML errors retain the
// field path and source location of the map.
struct ConfigMap<T>(fn(serde_json::Value) -> serde_json::Result<T>);

impl<'de, T> Visitor<'de> for ConfigMap<T> {
	type Value = T;

	fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		formatter.write_str("a map")
	}

	fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
		let value = serde_json::Value::deserialize(de::value::MapAccessDeserializer::new(map))?;
		(self.0)(value).map_err(de::Error::custom)
	}
}

impl<'de, T> Deserialize<'de> for LocalExplicitOrConditional<T>
where
	T: serde::de::DeserializeOwned,
{
	fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
	where
		D: Deserializer<'de>,
	{
		deserializer.deserialize_any(ConfigMap(|value| {
			if value.get("conditional").is_some() {
				serde_json::from_value(value).map(Self::Conditional)
			} else {
				serde_json::from_value(value).map(Self::Explicit)
			}
		}))
	}
}

impl<T> LocalExplicitOrConditional<T> {
	fn into_policy(self) -> anyhow::Result<RequestPolicy<T>> {
		match self {
			LocalExplicitOrConditional::Explicit(policy) => Ok(RequestPolicy::single(policy)),
			LocalExplicitOrConditional::Conditional(policies) => {
				validate_local_conditional_policies(&policies)?;
				Ok(RequestPolicy::from_policies(
					policies
						.conditional
						.into_iter()
						.map(|entry| (entry.policy, entry.condition)),
				))
			},
		}
	}
}

fn configure_ext_authz_cache_store(
	policy: LocalExtAuthzPolicy,
) -> anyhow::Result<LocalExtAuthzPolicy> {
	Ok(match policy {
		LocalExplicitOrConditional::Explicit(policy) => {
			policy.validate()?;
			LocalExplicitOrConditional::Explicit(policy.with_configured_cache_store())
		},
		LocalExplicitOrConditional::Conditional(mut policies) => {
			policies.conditional = policies
				.conditional
				.into_iter()
				.map(|entry| {
					entry.policy.validate()?;
					Ok(LocalConditionalPolicy {
						condition: entry.condition,
						policy: entry.policy.with_configured_cache_store(),
					})
				})
				.collect::<anyhow::Result<_>>()?;
			LocalExplicitOrConditional::Conditional(policies)
		},
	})
}

fn validate_local_conditional_policies<T>(
	policies: &LocalConditionalPolicies<T>,
) -> anyhow::Result<()> {
	if policies.conditional.is_empty() {
		bail!("conditional policies must have at least one entry");
	}
	if policies.conditional.len() > 64 {
		bail!("conditional policies may have at most 64 entries");
	}
	if let Some(unconditional_idx) = policies
		.conditional
		.iter()
		.position(|entry| entry.condition.is_none())
		&& unconditional_idx + 1 != policies.conditional.len()
	{
		bail!("conditional policy entries without condition must be last");
	}
	Ok(())
}

impl LocalExplicitOrConditional<Transformation> {
	fn into_transformation_policy(self) -> anyhow::Result<RequestPolicy<Transformation>> {
		match self {
			LocalExplicitOrConditional::Explicit(policy) => Ok(RequestPolicy::single(policy)),
			LocalExplicitOrConditional::Conditional(policies) => {
				validate_local_conditional_policies(&policies)?;
				Ok(RequestPolicy::from_policies(
					policies
						.conditional
						.into_iter()
						.map(|entry| (entry.policy, entry.condition))
						.collect::<Vec<_>>(),
				))
			},
		}
	}
}

/// A list of rules, given either as the list itself or as conditional entries that each carry
/// one rule.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(
	feature = "schema",
	schemars(untagged, deny_unknown_fields, rename = "LocalPolicyList_{T}")
)]
enum LocalPolicyList<T> {
	Conditional(LocalConditionalPolicies<T>),
	Explicit(Vec<T>),
}

type LocalRateLimitPolicy = LocalPolicyList<crate::http::localratelimit::RateLimit>;
type LocalConcurrencyLimitPolicy = LocalPolicyList<crate::http::concurrencylimit::ConcurrencyLimit>;

impl<T> LocalPolicyList<T> {
	fn is_empty(&self) -> bool {
		match self {
			LocalPolicyList::Conditional(policies) => policies.conditional.is_empty(),
			LocalPolicyList::Explicit(policies) => policies.is_empty(),
		}
	}

	/// The rules as a request policy, each set of them turned into the policy type by `wrap`.
	fn into_request_policy<P>(self, wrap: impl Fn(Vec<T>) -> P) -> anyhow::Result<RequestPolicy<P>> {
		match self {
			LocalPolicyList::Explicit(policies) => Ok(RequestPolicy::single(wrap(policies))),
			LocalPolicyList::Conditional(policies) => {
				validate_local_conditional_policies(&policies)?;
				Ok(RequestPolicy::from_policies(
					policies
						.conditional
						.into_iter()
						.map(|entry| (wrap(vec![entry.policy]), entry.condition)),
				))
			},
		}
	}
}

#[apply(schema_de!)]
pub struct LocalRouteName {
	/// Name identifying this route.
	#[serde(default)]
	pub name: Option<Strng>,
	/// Namespace scoping this route.
	#[serde(default)]
	pub namespace: Option<Strng>,
	/// Specific rule within this route.
	#[serde(default)]
	pub rule_name: Option<Strng>,
}

#[apply(schema_de!)]
pub struct LocalRoute {
	#[serde(flatten)]
	pub name: LocalRouteName,
	/// Can be a wildcard
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	hostnames: Vec<Strng>,
	/// Conditions (path, method, headers, query) that select this route.
	#[serde(default = "default_matches")]
	matches: Vec<RouteMatch>,
	/// Route-level policies applied before backend selection.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	policies: Option<FilterOrPolicy>,
	/// Weighted backends this route forwards traffic to.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	backends: Vec<LocalRouteBackend>,
}

#[apply(schema_de!)]
pub struct LocalRouteBackend {
	/// Relative weight for load balancing across backends. Defaults to 1.
	#[serde(default = "default_weight")]
	pub weight: usize,
	#[serde(flatten)]
	pub backend: LocalBackend,
	/// Backend-level policies such as TLS, authentication, and transformations.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub policies: Option<LocalBackendPolicies>,
}

pub fn default_weight() -> usize {
	1
}

#[apply(schema_de!)]
pub struct FullLocalBackend {
	/// Identifier for this backend, referenced by routes.
	pub name: BackendKey,
	#[serde(flatten)]
	pub spec: FullLocalBackendSpec,
	/// Backend-level policies such as TLS, authentication, transformations, and health checks.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub policies: Option<LocalBackendPolicies>,
}

#[apply(schema_de!)]
#[allow(clippy::large_enum_variant)]
pub enum FullLocalBackendSpec {
	/// Hostname or IP address of the upstream to route to.
	#[serde(rename = "host")]
	Opaque(Target),
	/// Resolve the dial target from request metadata using a CEL expression.
	Dynamic {
		#[serde(default, skip_serializing_if = "Option::is_none")]
		target: Option<Arc<crate::cel::Expression>>,
	},
	/// Route to the in-process admin service instead of a network upstream.
	#[serde(rename = "internal")]
	Internal(InternalBackend),
	#[serde(rename = "mcp")]
	MCP(LocalMcpBackend),
	#[serde(rename = "ai")]
	AI(LocalAIBackend),
	#[serde(rename = "aws")]
	Aws(LocalAwsBackend),
}

impl From<FullLocalBackendSpec> for LocalBackend {
	fn from(spec: FullLocalBackendSpec) -> Self {
		match spec {
			FullLocalBackendSpec::Opaque(t) => LocalBackend::Opaque(t),
			FullLocalBackendSpec::Dynamic { target } => LocalBackend::Dynamic { target },
			FullLocalBackendSpec::Internal(t) => LocalBackend::Internal(t),
			FullLocalBackendSpec::MCP(m) => LocalBackend::MCP(m),
			FullLocalBackendSpec::AI(a) => LocalBackend::AI(a),
			FullLocalBackendSpec::Aws(a) => LocalBackend::Aws(a),
		}
	}
}

#[apply(schema_de!)]
pub struct LocalAwsBackend {
	#[serde(flatten)]
	pub service: LocalAwsService,
}

#[apply(schema_de!)]
pub enum LocalAwsService {
	#[serde(rename = "agentCore")]
	AgentCore(LocalAgentCoreBackend),
}

#[apply(schema_de!)]
pub struct LocalAgentCoreBackend {
	/// ARN of the Bedrock AgentCore runtime (arn:aws:bedrock-agentcore:REGION:ACCOUNT:runtime/ID).
	pub agent_runtime_arn: String,
	/// Endpoint qualifier (version or alias) for the AgentCore runtime invocation.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub qualifier: Option<String>,
}

#[apply(schema!)]
/// Selects how an internal backend maps proxy requests to the admin API.
pub enum InternalBackend {
	/// Forward the request to the admin API using the request's current path and query.
	#[serde(rename = "forward")]
	Forward,
	/// Forward to the built-in UI, which is served under `base_path`. Set from `ui.basePath`.
	#[serde(skip_deserializing, rename_all = "camelCase")]
	#[cfg_attr(feature = "schema", schemars(skip))]
	Ui { base_path: Strng },
	/// Rewrite all requests to this admin API path, preserving the original query string.
	#[serde(untagged)]
	Path(Strng),
}

#[apply(schema_de!)]
#[allow(clippy::large_enum_variant)] // Size is not sensitive for local config
pub enum LocalBackend {
	// This one is a reference
	/// Route to a Service defined in the top-level `services` list.
	Service {
		/// Name of the target Service, as defined in the top-level `services` list.
		name: NamespacedHostname,
		/// Port on the target Service to route to.
		port: u16,
	},
	Backend(BackendKey),
	// Rest are inlined
	/// Hostname or IP address of the upstream to route to.
	#[serde(rename = "host")]
	Opaque(Target),
	/// Route to the in-process admin service instead of a network upstream.
	Internal(InternalBackend),
	Dynamic {
		/// CEL expression evaluated against the request to compute the dial
		/// target (e.g. `extproc.workerPodIp + ":" + string(extproc.workerPodPort)`
		/// to read dynamic metadata an extProc policy already set). Must
		/// evaluate to a `host:port` string. The expression and any policy that
		/// supplies its dynamic metadata are trusted to select the dial target.
		/// If unset, the target is read from the request's own :authority/URI, as
		/// today.
		#[serde(default, skip_serializing_if = "Option::is_none")]
		target: Option<Arc<crate::cel::Expression>>,
	},
	#[serde(rename = "mcp")]
	MCP(LocalMcpBackend),
	#[serde(rename = "ai")]
	AI(LocalAIBackend),
	#[serde(rename = "aws")]
	Aws(LocalAwsBackend),
	#[serde(rename = "routeGroup")]
	RouteGroup(RouteGroupKey),
	Invalid,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(untagged, deny_unknown_fields))]
#[allow(clippy::large_enum_variant)] // Size is not sensitive for local config
/// LLM backend. This backend is discouraged. Use `llm.models` for new configurations. Clients can then select a model by name on shared LLM endpoints.
pub enum LocalAIBackend {
	Provider(LocalNamedAIProvider),
	Groups { groups: Vec<LocalAIProviders> },
}

impl<'de> Deserialize<'de> for LocalAIBackend {
	fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
	where
		D: Deserializer<'de>,
	{
		deserializer.deserialize_any(ConfigMap(|value| {
			if let serde_json::Value::Object(map) = &value
				&& map.len() == 1
				&& let Some(groups) = map.get("groups")
			{
				Ok(Self::Groups {
					groups: Vec::<LocalAIProviders>::deserialize(groups)?,
				})
			} else {
				LocalNamedAIProvider::deserialize(&value).map(Self::Provider)
			}
		}))
	}
}

#[apply(schema_de!)]
pub struct LocalAIProviders {
	/// LLM providers in this group, load balanced together.
	providers: Vec<LocalNamedAIProvider>,
}

#[apply(schema_de!)]
pub struct LocalNamedAIProvider {
	/// Name identifying this provider, referenced by `llm.models[].provider`.
	pub name: Strng,
	/// The upstream LLM provider type and its configuration.
	pub provider: AIProvider,
	/// Override the upstream host for this provider.
	pub host_override: Option<Target>,
	/// Override the upstream path for this provider.
	pub path_override: Option<Strng>,
	/// Override the default base path prefix for this provider.
	pub path_prefix: Option<Strng>,
	/// Whether to tokenize on the request flow. This enables us to do more accurate rate limits,
	/// since we know (part of) the cost of the request upfront.
	/// This comes with the cost of an expensive operation.
	#[serde(default)]
	pub tokenize: bool,
	/// Backend policies applied to traffic to this provider.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub policies: Option<LocalBackendPolicies>,
}

impl LocalAIBackend {
	pub async fn translate(
		self,
		resources: &crate::resource_manager::ResourceFetcher,
	) -> anyhow::Result<AIBackend> {
		let providers = match self {
			LocalAIBackend::Provider(p) => {
				vec![vec![p]]
			},
			LocalAIBackend::Groups { groups } => groups.into_iter().map(|g| g.providers).collect_vec(),
		};
		let mut ep_groups = vec![];
		for g in providers {
			let mut group = vec![];
			for p in g {
				if let AIProvider::Bedrock(bedrock) = &p.provider
					&& (bedrock.guardrail_identifier.is_some() || bedrock.guardrail_version.is_some())
					&& matches!(
						bedrock.endpoint_preference,
						crate::llm::bedrock::BedrockEndpointPreference::MantlePreferred
							| crate::llm::bedrock::BedrockEndpointPreference::MantleOnly
					) {
					bail!("Bedrock guardrails cannot be used with MantlePreferred or MantleOnly");
				}
				validate_inference_routing_scope(
					p.policies.as_ref(),
					InferenceRoutingScope::AIProviderPolicies,
				)?;
				let policies = match p.policies {
					Some(p) => p.translate(resources).await?,
					None => Vec::new(),
				};
				group.push((
					p.name.clone(),
					NamedAIProvider {
						name: p.name,
						provider: p.provider,
						provider_backend: None,
						host_override: p.host_override,
						path_override: p.path_override,
						path_prefix: p.path_prefix,
						tokenize: p.tokenize,
						inline_policies: policies,
					},
				));
			}
			ep_groups.push(group);
		}
		let es = types::loadbalancer::EndpointSet::new(ep_groups);
		Ok(AIBackend::new(es))
	}
}

impl LocalBackend {
	async fn make_mcp_backend(
		b: Backend,
		policies: Option<SimpleLocalBackendPolicies>,
		tls: bool,
		resources: &crate::resource_manager::ResourceFetcher,
	) -> Result<BackendWithPolicies, anyhow::Error> {
		let mut inline_policies = match policies {
			Some(p) => {
				LocalBackendPolicies {
					simple: p,
					mcp_authorization: None,
					mcp_guardrails: None,
					a2a: None,
					inference_routing: None,
					session_affinity: None,
					ai: None,
					response_header_modifier: None,
					request_redirect: None,
					health: None,
					ext_authz: None,
					authorization: None,
				}
				.translate(resources)
				.await?
			},
			None => Vec::new(),
		};
		if tls {
			inline_policies.push(BackendTrafficPolicy::BackendTLS(
				LocalBackendTLS::default().try_into(resources).await?,
			));
		}
		Ok(BackendWithPolicies {
			backend: b,
			inline_policies,
		})
	}

	async fn process_mcp_backend(
		name: ResourceName,
		backend: McpBackendHost,
		policies: Option<SimpleLocalBackendPolicies>,
		resources: &crate::resource_manager::ResourceFetcher,
	) -> anyhow::Result<(
		SimpleBackendReference,
		Option<String>,
		Option<BackendWithPolicies>,
	)> {
		Ok(match backend.process()? {
			ProcessedMcpBackendHost::Inline { backend, path, tls } => {
				let (bref, be) = mcp_to_simple_backend_and_ref(name, backend);
				let be = match be {
					Some(b) => Some(Self::make_mcp_backend(b, policies, tls, resources).await?),
					None => None,
				};
				(bref, Some(path), be)
			},
			ProcessedMcpBackendHost::Reference { .. } if policies.is_some() => {
				anyhow::bail!("cannot use backend reference when policies are defined for an MCP target");
			},
			ProcessedMcpBackendHost::Reference { backend, path } => (backend, path, None),
		})
	}

	pub async fn as_backends(
		&self,
		name: ResourceName,
		resources: &crate::resource_manager::ResourceFetcher,
		mcp_session_ttl: Duration,
	) -> anyhow::Result<Vec<BackendWithPolicies>> {
		Ok(match self {
			LocalBackend::Service { .. } => vec![], // These stay as references
			LocalBackend::Backend(_) => vec![],     // These stay as references
			LocalBackend::Opaque(tgt) => vec![Backend::Opaque(name, tgt.clone()).into()],
			LocalBackend::Internal(tgt) => vec![Backend::Internal(name, tgt.clone()).into()],
			LocalBackend::Dynamic { target } => vec![Backend::Dynamic(name, target.clone()).into()],
			LocalBackend::MCP(tgt) => {
				if tgt.targets.len() <= 1 && tgt.targets.iter().any(|target| target.condition.is_some()) {
					bail!("mcp target condition requires at least two configured targets");
				}
				if let Some(dup) = tgt
					.targets
					.iter()
					.map(|t| t.name.as_str())
					.duplicates()
					.next()
				{
					bail!("duplicate mcp target name {dup:?}");
				}
				let mut targets = vec![];
				let mut backends = vec![];
				for (idx, t) in tgt.targets.iter().enumerate() {
					validate_mcp_target_name(t.name.as_str()).map_err(Error::msg)?;
					let name = strng::format!("mcp/{}/{}", name.clone(), idx);
					let spec = match t.spec.clone() {
						LocalMcpTargetSpec::Sse { backend } => {
							let (bref, path, be) = Self::process_mcp_backend(
								local_name(name.clone()),
								backend,
								t.policies.clone(),
								resources,
							)
							.await?;
							if let Some(be) = be {
								backends.push(be);
							}
							McpTargetSpec::Sse(SseTargetSpec {
								backend: bref,
								path: path.ok_or_else(|| anyhow!("path is required when backend is set"))?,
							})
						},
						LocalMcpTargetSpec::Mcp { backend } => {
							let (bref, path, be) = Self::process_mcp_backend(
								local_name(name.clone()),
								backend,
								t.policies.clone(),
								resources,
							)
							.await?;
							if let Some(be) = be {
								backends.push(be);
							}
							McpTargetSpec::Mcp(StreamableHTTPTargetSpec {
								backend: bref,
								path: path.ok_or_else(|| anyhow!("path is required when backend is set"))?,
							})
						},
						LocalMcpTargetSpec::Stdio {
							cmd,
							args,
							env,
							clear_env,
						} => {
							if t.policies.is_some() {
								anyhow::bail!(
									"stdio MCP target '{}': policies are not supported (stdio has no backend connection)",
									t.name,
								);
							}
							McpTargetSpec::Stdio {
								cmd,
								args,
								env,
								clear_env,
							}
						},
						LocalMcpTargetSpec::OpenAPI { backend, schema } => {
							let (bref, path, be) = Self::process_mcp_backend(
								local_name(name.clone()),
								backend,
								t.policies.clone(),
								resources,
							)
							.await?;
							if let Some(be) = be {
								backends.push(be);
							}

							let document = schema
								.load_string(resources, crate::resource_manager::ResourceKind::OpenApi)
								.await?;
							let openapi_schema = agent_mcp_openapi::parse_document(&document)?;
							// A root path is indistinguishable from an absent one in host URIs, so both use the schema.
							let prefix = match path.as_deref().filter(|p| !p.is_empty() && *p != "/") {
								Some(p) => validate_openapi_prefix(p)
									.map_err(|e| anyhow!("openapi MCP target '{}': {e}", t.name))?,
								None => agent_mcp_openapi::get_server_prefix(&openapi_schema)
									.map_err(|e| anyhow!("openapi MCP target '{}': {e}", t.name))?,
							};
							let tools = agent_mcp_openapi::parse_openapi_schema(&openapi_schema)
								.map_err(|e| anyhow!("openapi MCP target '{}': {e}", t.name))?;
							McpTargetSpec::OpenAPI(OpenAPITarget {
								backend: bref,
								tools: tools.into(),
								prefix,
							})
						},
					};
					if t.list_cache.as_ref().is_some_and(|lc| lc.ttl.is_zero()) {
						anyhow::bail!("MCP target '{}': listCache ttl must be positive", t.name);
					}
					let t = McpTarget {
						name: t.name.clone(),
						condition: t.condition.clone(),
						spec,
						list_cache: t.list_cache.clone(),
						list_responses: Default::default(),
					};
					targets.push(Arc::new(t));
				}
				let stateful = match &tgt.stateful_mode {
					McpStatefulMode::Stateless => false,
					McpStatefulMode::Stateful => true,
				};
				if let Some(server) = &tgt.server {
					server.validate().map_err(Error::msg)?;
				}
				let m = McpBackend {
					targets,
					stateful,
					prefix_mode: tgt.prefix_mode.unwrap_or_default(),
					failure_mode: tgt.failure_mode.unwrap_or_default(),
					session_idle_ttl: mcp_session_ttl,
					sse_keep_alive: tgt.sse_keep_alive,
					dns_rebinding_protection: tgt.dns_rebinding_protection,
					server: tgt.server.clone(),
				};
				backends.push(Backend::MCP(name, m).into());
				backends
			},
			LocalBackend::AI(tgt) => {
				let be = tgt.clone().translate(resources).await?;
				vec![Backend::AI(name, be).into()]
			},
			LocalBackend::Aws(aws_backend) => {
				let config = match &aws_backend.service {
					LocalAwsService::AgentCore(ac) => {
						let agentcore_config =
							agentcore::AgentCoreConfig::new(ac.agent_runtime_arn.clone(), ac.qualifier.clone())?;
						crate::aws::AwsBackendConfig {
							service: crate::aws::AwsService::AgentCore(agentcore_config),
						}
					},
				};
				vec![Backend::Aws(name, config).into()]
			},
			LocalBackend::RouteGroup(_) => vec![], // Route groups stay as references
			LocalBackend::Invalid => vec![Backend::Invalid.into()],
		})
	}
}

impl SimpleLocalBackend {
	pub fn as_backends(
		&self,
		name: ResourceName,
		policies: Vec<BackendTrafficPolicy>,
	) -> Option<SimpleBackendWithPolicies> {
		match self {
			SimpleLocalBackend::Service { .. } => None, // These stay as references
			SimpleLocalBackend::Opaque(tgt) => Some(SimpleBackendWithPolicies {
				backend: SimpleBackend::Opaque(name, tgt.clone()),
				inline_policies: policies,
			}),
			SimpleLocalBackend::Backend(_) => None,
			SimpleLocalBackend::Invalid => Some(SimpleBackend::Invalid.into()),
		}
	}
}

/// Whether to keep a persistent session across requests (Stateful) or create one per request (Stateless).
#[apply(schema_de!)]
#[derive(Default)]
pub enum McpStatefulMode {
	Stateless,
	#[default]
	Stateful,
}

#[apply(schema_de!)]
pub struct LocalMcpBackend {
	/// MCP server targets to multiplex together.
	#[serde(default)]
	pub targets: Vec<Arc<LocalMcpTarget>>,
	#[serde(default)]
	pub stateful_mode: McpStatefulMode,
	/// How to namespace tool names when multiplexing: `always` prefix with the target name, or only prefix when needed (`conditional`).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub prefix_mode: Option<McpPrefixMode>,
	/// Behavior when one or more MCP targets fail to initialize or fail during fanout.
	/// Defaults to `failClosed`.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub failure_mode: Option<FailureMode>,
	/// Interval at which SSE keep-alive comments are sent on long-lived MCP streams.
	/// Disabled when unset. Set this when a load balancer or API gateway sits in front
	/// of agentgateway and reaps connections that carry no traffic.
	#[serde(
		default,
		with = "crate::serdes::serde_dur_option",
		skip_serializing_if = "Option::is_none"
	)]
	#[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
	pub sse_keep_alive: Option<Duration>,
	/// Opt-in MCP DNS rebinding protection (Host/Origin must be localhost).
	/// Off by default; see https://github.com/agentgateway/agentgateway/issues/1855.
	#[serde(default, skip_serializing_if = "crate::serdes::is_default")]
	pub dns_rebinding_protection: bool,
	/// Overrides for the MCP `serverInfo` and gateway instructions reported to clients on
	/// `initialize`/`server/discover` when multiplexing multiple targets. Unset fields fall
	/// back to the normal defaults.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub server: Option<McpServerOverrides>,
}

#[apply(schema_de!)]
pub struct LocalMcpTarget {
	/// Name identifying this MCP target, used to prefix tool and resource names when multiplexing.
	pub name: McpTargetName,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub condition: Option<Arc<cel::Expression>>,
	#[serde(flatten)]
	pub spec: LocalMcpTargetSpec,
	/// Transport policies for connecting to this target's backend. Not supported
	/// on stdio targets. MCP policies (mcpAuthorization, mcpGuardrails) apply to
	/// the full target set and belong on the route or `mcp.policies`.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub policies: Option<SimpleLocalBackendPolicies>,
	/// Caching for list responses that the server does not mark as cacheable for everyone.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub list_cache: Option<McpListCache>,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "McpBackendHostSerde"))]
pub enum McpBackendHost {
	Host {
		host: String,
		port: Option<u16>,
		path: Option<String>,
	},
	Backend {
		backend: BackendKey,
		path: Option<String>,
	},
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(untagged)]
#[allow(dead_code)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
enum McpBackendHostSerde {
	HostUri {
		/// Hostname or URI of the MCP server, for example `https://example.com` or `example.com:443`.
		host: String,
	},
	HostParts {
		/// Hostname or IP address of the MCP server.
		host: String,
		/// Port on the MCP server to connect to.
		port: u16,
		/// Request path on the MCP server.
		path: String,
	},
	Backend {
		backend: BackendKey,
		#[serde(default, skip_serializing_if = "Option::is_none")]
		path: Option<String>,
	},
}

#[apply(schema_de!)]
struct McpBackendHostInput {
	host: Option<String>,
	port: Option<u16>,
	path: Option<String>,
	backend: Option<BackendKey>,
}

pub enum ProcessedMcpBackendHost {
	Inline {
		backend: Target,
		path: String,
		tls: bool,
	},
	Reference {
		backend: SimpleBackendReference,
		path: Option<String>,
	},
}

impl<'de> serde::Deserialize<'de> for McpBackendHost {
	fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
	where
		D: serde::Deserializer<'de>,
	{
		let raw = McpBackendHostInput::deserialize(deserializer)?;
		match (raw.host, raw.port, raw.path, raw.backend) {
			(Some(host), port, path, None) => Ok(Self::Host { host, port, path }),
			(None, None, path, Some(backend)) => Ok(Self::Backend { backend, path }),
			(None, Some(_), _, Some(_)) | (Some(_), _, _, Some(_)) => Err(serde::de::Error::custom(
				"cannot mix host/port with backend for MCP target backend configuration",
			)),
			(None, Some(_), _, None) => Err(serde::de::Error::custom(
				"host is required when port is set for MCP target backend configuration",
			)),
			(None, None, Some(_), None) => Err(serde::de::Error::custom(
				"host or backend is required when path is set for MCP target backend configuration",
			)),
			(None, None, None, None) => Err(serde::de::Error::custom(
				"host or backend is required for MCP target backend configuration",
			)),
		}
	}
}

// The prefix is formatted directly after the authority, so anything but a plain path could
// rewrite the upstream URL.
fn validate_openapi_prefix(prefix: &str) -> anyhow::Result<String> {
	if !prefix.starts_with('/')
		|| prefix.starts_with("//")
		|| prefix.contains(['?', '#', '\\'])
		|| prefix.parse::<::http::uri::PathAndQuery>().is_err()
	{
		anyhow::bail!(
			"path must start with a single '/' and must not contain a query, fragment, or backslash"
		);
	}
	Ok(prefix.to_string())
}

impl McpBackendHost {
	pub fn process(&self) -> anyhow::Result<ProcessedMcpBackendHost> {
		Ok(match self {
			McpBackendHost::Backend { backend, path } => ProcessedMcpBackendHost::Reference {
				backend: SimpleBackendReference::Backend(local_backend_reference(backend)),
				path: path.clone(),
			},
			McpBackendHost::Host { host, port, path } => match (host, port, path) {
				(host, Some(port), Some(path)) => {
					if host.parse::<IpAddr>().is_err() {
						let authority =
							::http::uri::Authority::try_from(host.as_str()).context("invalid MCP host")?;
						if authority.host() != host {
							anyhow::bail!("invalid MCP host: expected only a hostname or IP address");
						}
					}
					let b = Target::from((host.as_str(), *port));
					ProcessedMcpBackendHost::Inline {
						backend: b,
						path: path.clone(),
						tls: false,
					}
				},
				(host, None, None) => {
					let uri = Uri::try_from(host.as_str())?;
					let Some(host) = uri.host() else {
						anyhow::bail!("no host")
					};
					let scheme = uri.scheme().unwrap_or(&http::Scheme::HTTP);
					let port = uri.port_u16();
					let path = uri.path();
					let port = match (scheme, port) {
						(s, p) if s == &http::Scheme::HTTP => p.unwrap_or(80),
						(s, p) if s == &http::Scheme::HTTPS => p.unwrap_or(443),
						(_, _) => {
							anyhow::bail!("invalid scheme: {:?}", scheme);
						},
					};

					let b = Target::from((host, port));
					ProcessedMcpBackendHost::Inline {
						backend: b,
						path: path.to_string(),
						tls: scheme == &http::Scheme::HTTPS,
					}
				},
				_ => {
					anyhow::bail!("if port or path is set, both must be set; otherwise, use only host")
				},
			},
		})
	}
}

#[apply(schema_de!)]
pub enum LocalMcpTargetSpec {
	/// Connect to a remote MCP server over HTTP with Server-Sent Events (SSE) streaming.
	#[serde(rename = "sse")]
	Sse {
		#[serde(flatten)]
		backend: McpBackendHost,
	},
	#[serde(rename = "mcp")]
	Mcp {
		#[serde(flatten)]
		backend: McpBackendHost,
	},
	#[serde(rename = "stdio")]
	Stdio {
		cmd: String,
		#[serde(default, skip_serializing_if = "Vec::is_empty")]
		args: Vec<String>,
		#[serde(default, skip_serializing_if = "HashMap::is_empty")]
		env: HashMap<String, String>,
		#[serde(default, skip_serializing_if = "std::ops::Not::not")]
		clear_env: bool,
	},
	/// Expose the operations in an OpenAPI schema as MCP tools.
	/// A non-root path in `host` or `path` replaces the schema's server path.
	#[serde(rename = "openapi")]
	OpenAPI {
		#[serde(flatten)]
		backend: McpBackendHost,
		schema: serdes::FileInlineOrRemote,
	},
}

pub fn default_matches() -> Vec<RouteMatch> {
	vec![RouteMatch {
		headers: vec![],
		path: PathMatch::PathPrefix("/".into()),
		method: None,
		query: vec![],
	}]
}

#[apply(schema_de!)]
#[cfg_attr(feature = "schema", schemars(with = "SimpleLocalBackendSerde"))]
pub enum SimpleLocalBackendWithSchema {
	/// Service reference. Service must be defined in the top level services list.
	Service { name: NamespacedHostname, port: u16 },
	/// Hostname and port, with an optional scheme. Examples: `https://example.com`, `example.com:80`.
	#[serde(rename = "host")]
	Opaque(
		/// Hostname and port, with an optional scheme. Examples: `https://example.com`, `example.com:80`.
		TargetOrUri,
	),
	Backend(
		/// Explicit backend reference. Backend must be defined in the top level backends list
		BackendKey,
	),
	#[cfg_attr(feature = "schema", schemars(skip))]
	Invalid,
}

#[apply(schema_de!)]
#[cfg_attr(feature = "schema", schemars(with = "String"))]
#[serde(untagged)]
pub enum TargetOrUri {
	Target(Target),
	Uri(#[serde(with = "http_serde::uri")] Uri),
}

#[apply(schema_de!)]
#[cfg_attr(feature = "schema", schemars(with = "SimpleLocalBackendSerde"))]
pub enum SimpleLocalBackend {
	/// Service reference. Service must be defined in the top level services list.
	Service { name: NamespacedHostname, port: u16 },
	/// Hostname or IP address
	#[serde(rename = "host")]
	Opaque(
		/// Hostname or IP address
		Target,
	),
	Backend(
		/// Explicit backend reference. Backend must be defined in the top level backends list
		BackendKey,
	),
	#[serde(skip_deserializing)] // No need to deserialize an intentionally invalid entry
	#[cfg_attr(feature = "schema", schemars(skip))]
	Invalid,
}

#[allow(dead_code)]
#[apply(schema_de!)]
enum SimpleLocalBackendSerde {
	/// Service reference. Service must be defined in the top level services list.
	Service {
		/// Name of the target Service, as defined in the top-level `services` list.
		name: NamespacedHostname,
		/// Port on the target Service to route to.
		port: u16,
	},
	/// Hostname or IP address
	#[serde(rename = "host")]
	Opaque(
		/// Hostname or IP address
		Target,
	),
	Backend(
		/// Explicit backend reference. Backend must be defined in the top level backends list
		BackendKey,
	),
}

impl SimpleLocalBackend {
	pub fn as_backend(&self, name: ResourceName) -> Option<Backend> {
		match self {
			SimpleLocalBackend::Service { .. } => None, // These stay as references
			SimpleLocalBackend::Backend(_) => None,     // These stay as references
			SimpleLocalBackend::Opaque(tgt) => Some(Backend::Opaque(name, tgt.clone())),
			SimpleLocalBackend::Invalid => Some(Backend::Invalid),
		}
	}
}

#[apply(schema_de!)]
pub enum LocalTCPBackend {
	/// Service reference. Service must be defined in the top level services list.
	Service {
		/// Name of the target Service, as defined in the top-level `services` list.
		name: NamespacedHostname,
		/// Port on the target Service to route to.
		port: u16,
	},
	/// Hostname or IP address
	#[serde(rename = "host")]
	Opaque(Target),
	/// Resolve the dial target from downstream TLS SNI and the original destination port.
	Dynamic {
		/// CEL expression evaluated against TCP connection context to compute a
		/// `host:port` dial target. Available fields include `source.*` and
		/// `destination.*`; for TLS, `destination.hostname` is the sniffed SNI.
		#[serde(default, skip_serializing_if = "Option::is_none")]
		target: Option<Arc<crate::cel::Expression>>,
	},
	Backend(
		/// Explicit backend reference. Backend must be defined in the top level backends list
		BackendKey,
	),
	#[serde(skip_deserializing)]
	#[cfg_attr(feature = "schema", schemars(skip))]
	Invalid,
}

impl LocalTCPBackend {
	pub fn as_backend(
		&self,
		name: ResourceName,
		policies: Vec<BackendTrafficPolicy>,
	) -> Option<BackendWithPolicies> {
		let backend = match self {
			LocalTCPBackend::Service { .. } | LocalTCPBackend::Backend(_) => return None,
			LocalTCPBackend::Opaque(target) => Backend::Opaque(name, target.clone()),
			LocalTCPBackend::Dynamic { target } => Backend::Dynamic(name, target.clone()),
			LocalTCPBackend::Invalid => Backend::Invalid,
		};
		Some(BackendWithPolicies {
			backend,
			inline_policies: policies,
		})
	}
}

pub fn de_backend_auth<'de, D>(deserializer: D) -> Result<Option<LocalBackendAuth>, D::Error>
where
	D: Deserializer<'de>,
{
	fn validate_auth<E: serde::de::Error>(
		auth: LocalBackendAuthKind,
	) -> Result<LocalBackendAuthKind, E> {
		match auth {
			LocalBackendAuthKind::OAuthTokenExchange(auth) => {
				// OAuth has a few cross-field checks serde won't catch on its own.
				// Keep them here so untagged compat parsing still returns the real error.
				auth.validate_load().map_err(serde::de::Error::custom)?;
				Ok(LocalBackendAuthKind::OAuthTokenExchange(auth))
			},
			LocalBackendAuthKind::OAuthClientCredentials(auth) => {
				auth.validate_load().map_err(serde::de::Error::custom)?;
				Ok(LocalBackendAuthKind::OAuthClientCredentials(auth))
			},
			LocalBackendAuthKind::CrossAppAccess(auth) => {
				// The derived exchange is built on deserialize; validate here so untagged
				// compat parsing still returns the real cross-field error.
				auth.validate_load().map_err(serde::de::Error::custom)?;
				Ok(LocalBackendAuthKind::CrossAppAccess(auth))
			},
			auth => Ok(auth),
		}
	}

	Option::<BackendAuthCompat>::deserialize(deserializer)?
		.map(|auth| match auth {
			BackendAuthCompat::PlainKey { key, credentials } => Ok(LocalBackendAuth {
				kind: Some(LocalBackendAuthKind::Key {
					value: Some(key),
					expression: None,
					location: None,
				}),
				credentials,
			}),
			BackendAuthCompat::FullWithCredentials { auth, credentials } => Ok(LocalBackendAuth {
				kind: Some(validate_auth::<D::Error>(auth)?),
				credentials,
			}),
			BackendAuthCompat::CredentialsOnly { credentials } => Ok(LocalBackendAuth {
				kind: None,
				credentials,
			}),
			BackendAuthCompat::Full(auth) => Ok(LocalBackendAuth {
				kind: Some(validate_auth::<D::Error>(auth)?),
				credentials: Vec::new(),
			}),
		})
		.transpose()
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(untagged, deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub enum BackendAuthCompat {
	PlainKey {
		#[cfg_attr(feature = "schema", schemars(with = "FileOrInline"))]
		key: FileOrInline,
		#[serde(default)]
		credentials: Vec<LocalBackendAuthCredential>,
	},
	FullWithCredentials {
		#[serde(flatten)]
		auth: LocalBackendAuthKind,
		credentials: Vec<LocalBackendAuthCredential>,
	},
	CredentialsOnly {
		credentials: Vec<LocalBackendAuthCredential>,
	},
	Full(LocalBackendAuthKind),
}

#[derive(Debug, Clone)]
pub struct LocalBackendAuth {
	kind: Option<LocalBackendAuthKind>,
	credentials: Vec<LocalBackendAuthCredential>,
}

// Mirrors BackendAuthCredential but holds the credential unresolved, so a
// file-backed value is loaded through the resource manager rather than at
// deserialization time.
/// An additional credential to inject on the backend request.
#[apply(schema_de!)]
#[cfg_attr(feature = "schema", schemars(rename = "BackendAuthCredential"))]
pub struct LocalBackendAuthCredential {
	/// Where the credential is inserted on the backend request.
	pub location: crate::http::auth::AuthorizationLocation,
	/// Credential value. Exactly one of `key`, `expression`, or `gcp` must be set.
	#[serde(default)]
	#[cfg_attr(feature = "schema", schemars(with = "Option<FileOrInline>"))]
	pub key: Option<FileOrInline>,
	/// CEL expression evaluated against the request to produce the credential value.
	/// If it fails or does not return a string, the credential location is cleared instead.
	#[serde(default)]
	pub expression: Option<Arc<crate::cel::Expression>>,
	/// Fetch a Google Cloud access or ID token.
	#[serde(default)]
	pub gcp: Option<crate::http::auth::GcpAuth>,
}

impl LocalBackendAuth {
	pub async fn try_into(
		self,
		resources: &crate::resource_manager::ResourceFetcher,
	) -> anyhow::Result<BackendAuth> {
		let kind = match self.kind {
			Some(LocalBackendAuthKind::Passthrough { location }) => {
				Some(BackendAuthKind::Passthrough { location })
			},
			Some(LocalBackendAuthKind::Key {
				value,
				expression,
				location,
			}) => Some(BackendAuthKind::Key {
				value: load_backend_auth_value(value, expression, "value", resources).await?,
				location,
			}),
			Some(LocalBackendAuthKind::Gcp(auth)) => Some(BackendAuthKind::Gcp(auth)),
			Some(LocalBackendAuthKind::Aws(auth)) => Some(BackendAuthKind::Aws(auth)),
			Some(LocalBackendAuthKind::Azure(auth)) => Some(BackendAuthKind::Azure(auth)),
			Some(LocalBackendAuthKind::Copilot) => Some(BackendAuthKind::Copilot),
			Some(LocalBackendAuthKind::JwtSign(auth)) => Some(BackendAuthKind::JwtSign(Box::new(
				(*auth).try_into(resources).await?,
			))),
			Some(LocalBackendAuthKind::OAuthTokenExchange(auth)) => {
				Some(BackendAuthKind::OAuthTokenExchange(auth))
			},
			Some(LocalBackendAuthKind::OAuthClientCredentials(auth)) => {
				Some(BackendAuthKind::OAuthClientCredentials(auth))
			},
			Some(LocalBackendAuthKind::CrossAppAccess(auth)) => {
				Some(BackendAuthKind::CrossAppAccess(auth))
			},
			None => None,
		};
		let mut credentials = Vec::with_capacity(self.credentials.len());
		for credential in self.credentials {
			let sources = [
				credential.key.is_some(),
				credential.expression.is_some(),
				credential.gcp.is_some(),
			];
			if sources.into_iter().filter(|set| *set).count() != 1 {
				anyhow::bail!("backendAuth: exactly one of 'key', 'expression', or 'gcp' must be set");
			}
			let source = match credential.gcp {
				Some(gcp) => crate::http::auth::BackendAuthCredentialSource::Gcp(gcp),
				None => crate::http::auth::BackendAuthCredentialSource::Key(
					load_backend_auth_value(credential.key, credential.expression, "key", resources).await?,
				),
			};
			credentials.push(crate::http::auth::BackendAuthCredential {
				location: credential.location,
				source,
			});
		}
		Ok(BackendAuth { kind, credentials })
	}
}

async fn load_backend_auth_value(
	value: Option<FileOrInline>,
	expression: Option<Arc<crate::cel::Expression>>,
	value_field: &str,
	resources: &crate::resource_manager::ResourceFetcher,
) -> anyhow::Result<crate::http::auth::BackendAuthValue> {
	match (value, expression) {
		(Some(value), None) => Ok(load_secret(&value, resources).await?.into()),
		(None, Some(expression)) => Ok(crate::http::auth::BackendAuthValue::Expression { expression }),
		_ => anyhow::bail!("backendAuth: exactly one of '{value_field}' or 'expression' must be set"),
	}
}

/// Loads a secret through the resource manager, so a file-backed one is watched
/// and a change to it triggers a config reload rather than being read once at
/// parse time. Values are trimmed, matching the previous deserialize-time
/// behaviour: a file written by `echo` or a Kubernetes Secret commonly carries a
/// trailing newline.
async fn load_secret(
	value: &FileOrInline,
	resources: &crate::resource_manager::ResourceFetcher,
) -> anyhow::Result<SecretString> {
	let loaded = crate::serdes::load_file_or_inline(value, resources).await?;
	Ok(SecretString::from(loaded.trim().to_string()))
}

#[apply(schema_de!)]
#[cfg_attr(feature = "schema", schemars(rename = "BackendAuth"))]
pub enum LocalBackendAuthKind {
	/// Forward the validated incoming JWT to the backend.
	Passthrough {
		/// Where to place the forwarded credential in the backend request.
		#[serde(default, skip_serializing_if = "Option::is_none")]
		location: Option<crate::http::auth::AuthorizationLocation>,
	},
	/// Send a configured secret value, or a value computed from the request, to the backend.
	/// Exactly one of `value` or `expression` must be set.
	Key {
		/// Secret value to send to the backend. File references are watched, so
		/// rotating the file reloads it without a restart.
		#[serde(default)]
		#[cfg_attr(feature = "schema", schemars(with = "Option<FileOrInline>"))]
		value: Option<FileOrInline>,
		/// CEL expression evaluated against the request to produce the value to send.
		/// If it fails or does not return a string, the target location is cleared instead.
		#[serde(default)]
		expression: Option<Arc<crate::cel::Expression>>,
		/// Where to place the secret in the backend request.
		#[serde(default, skip_serializing_if = "Option::is_none")]
		location: Option<crate::http::auth::AuthorizationLocation>,
	},
	/// Authenticate to Google Cloud services.
	#[serde(rename = "gcp")]
	Gcp(crate::http::auth::GcpAuth),
	/// Sign backend requests with AWS credentials.
	#[serde(rename = "aws")]
	Aws(crate::http::auth::AwsAuth),
	/// Authenticate to Azure services.
	#[serde(rename = "azure")]
	Azure(crate::http::auth::AzureAuth),
	/// Authenticate to GitHub Copilot.
	#[serde(rename = "copilot")]
	Copilot,
	/// Sign a short-lived JWT with a private key on each request.
	#[serde(rename = "jwtSign")]
	JwtSign(Box<LocalJwtSignAuth>),
	/// Use OAuth token exchange flows to obtain a backend access token.
	#[serde(rename = "oauthTokenExchange")]
	OAuthTokenExchange(Box<crate::http::auth::OAuthTokenExchangeAuth>),
	/// Use OAuth client credentials grant (RFC 6749 §4.4) to obtain a backend access token.
	#[serde(rename = "oauthClientCredentials")]
	OAuthClientCredentials(Box<crate::http::auth::OAuthClientCredentialsAuth>),
	/// Use Cross App Access (Identity Assertion / ID-JAG) to obtain a backend access token.
	#[serde(rename = "crossAppAccess")]
	CrossAppAccess(Box<crate::http::auth::CrossAppAccessAuth>),
}

#[apply(schema_de!)]
#[derive(Default)]
pub struct LocalLLMPolicy {
	#[serde(flatten)]
	gateway: LocalGatewayPolicy,
	/// Guardrails to apply to every configured model.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	guardrails: Option<PromptGuard>,
	/// Local rate limits for incoming requests. Each gateway instance enforces its own limit. For a shared limit across instances, configure a remote rate limit service.
	#[serde(default)]
	local_rate_limit: Vec<crate::http::localratelimit::RateLimit>,
	/// Limits on in-flight requests, counted per key on this proxy instance.
	#[serde(default)]
	concurrency_limit: Vec<crate::http::concurrencylimit::ConcurrencyLimit>,
	/// Remote rate limit checks for incoming requests.
	#[serde(default)]
	remote_rate_limit: Option<crate::http::remoteratelimit::RemoteRateLimit>,
	/// Set request timeout limits.
	#[serde(default)]
	timeout: Option<timeout::Policy>,
	/// Retry matching failed upstream requests.
	#[serde(default)]
	retry: Option<retry::Policy>,
}

impl LocalLLMPolicy {
	pub fn into_policies(self) -> (FilterOrPolicy, FilterOrPolicy, Option<PromptGuard>) {
		let LocalLLMPolicy {
			gateway,
			guardrails,
			local_rate_limit,
			concurrency_limit,
			remote_rate_limit,
			timeout,
			retry,
		} = self;
		let route = FilterOrPolicy {
			local_rate_limit: (!local_rate_limit.is_empty())
				.then_some(LocalRateLimitPolicy::Explicit(local_rate_limit)),
			concurrency_limit: (!concurrency_limit.is_empty())
				.then_some(LocalConcurrencyLimitPolicy::Explicit(concurrency_limit)),
			remote_rate_limit: remote_rate_limit.map(LocalExplicitOrConditional::Explicit),
			timeout,
			retry,
			..Default::default()
		};
		(gateway.into(), route, guardrails)
	}
}

#[apply(schema_de!)]
#[derive(Default)]
pub struct LocalGatewayPolicy {
	/// Authenticate browser requests with OIDC authorization code flow.
	#[serde(default)]
	oidc: Option<crate::http::oidc::LocalOidcConfig>,
	/// Authenticate incoming requests with JWT bearer tokens.
	#[serde(default)]
	jwt_auth: Option<crate::http::jwt::LocalJwtConfig>,
	/// Authorization rules for incoming HTTP requests.
	#[serde(default)]
	authorization: Option<Authorization>,
	/// Authorize incoming requests by calling an external authorization service.
	#[serde(default)]
	ext_authz: Option<LocalExtAuthzPolicy>,
	/// Send request and response data to an external processing service.
	#[serde(default)]
	ext_proc: Option<LocalExtProcPolicy>,
	/// Handle CORS preflight requests and append configured CORS headers to applicable requests.
	#[serde(default)]
	cors: Option<http::cors::Cors>,
	/// Modify request and response headers, bodies, or metadata.
	#[serde(default)]
	#[cfg_attr(
		feature = "schema",
		schemars(with = "Option<LocalTransformationPolicy>")
	)]
	transformations: Option<LocalTransformationPolicy>,
	/// Authenticate incoming requests with Basic Auth credentials from an htpasswd user database.
	#[serde(default)]
	basic_auth: Option<crate::http::basicauth::LocalBasicAuth>,
	/// Authenticate incoming requests with API keys.
	#[serde(default)]
	api_key: Option<crate::http::apikey::LocalAPIKeys>,
}

impl From<LocalGatewayPolicy> for FilterOrPolicy {
	fn from(val: LocalGatewayPolicy) -> Self {
		let LocalGatewayPolicy {
			oidc,
			jwt_auth,
			authorization,
			ext_authz,
			ext_proc,
			cors,
			transformations,
			basic_auth,
			api_key,
		} = val;
		FilterOrPolicy {
			oidc,
			jwt_auth,
			authorization,
			ext_authz,
			ext_proc,
			cors,
			transformations,
			basic_auth,
			api_key,
			..Default::default()
		}
	}
}

impl LocalGatewayPolicy {
	pub fn is_empty(&self) -> bool {
		self.oidc.is_none()
			&& self.jwt_auth.is_none()
			&& self.authorization.is_none()
			&& self.ext_authz.is_none()
			&& self.ext_proc.is_none()
			&& self.cors.is_none()
			&& self.transformations.is_none()
			&& self.basic_auth.is_none()
			&& self.api_key.is_none()
	}
}

#[apply(schema_de!)]
#[derive(Default)]
pub struct LocalUIPolicy {
	/// Handle CORS preflight requests and append configured CORS headers to applicable requests.
	#[serde(default)]
	cors: Option<http::cors::Cors>,
	/// Authenticate browser requests with OIDC authorization code flow.
	#[serde(default)]
	pub oidc: Option<crate::http::oidc::LocalOidcConfig>,
	/// Authenticate incoming requests with JWT bearer tokens.
	#[serde(default)]
	jwt_auth: Option<crate::http::jwt::LocalJwtConfig>,
	/// Authorization rules for incoming HTTP requests.
	#[serde(default)]
	authorization: Option<Authorization>,
	/// Authorize incoming requests by calling an external authorization service.
	#[serde(default)]
	ext_authz: Option<LocalExtAuthzPolicy>,
	/// Authenticate incoming requests with Basic Auth credentials from an htpasswd user database.
	#[serde(default)]
	basic_auth: Option<crate::http::basicauth::LocalBasicAuth>,
	/// Authenticate incoming requests with API keys.
	#[serde(default)]
	api_key: Option<crate::http::apikey::LocalAPIKeys>,
	/// Handle CSRF protection by validating request origins against configured allowed origins.
	#[serde(default)]
	csrf: Option<http::csrf::Csrf>,
}

impl From<LocalUIPolicy> for FilterOrPolicy {
	fn from(val: LocalUIPolicy) -> Self {
		let LocalUIPolicy {
			cors,
			oidc,
			jwt_auth,
			authorization,
			ext_authz,
			basic_auth,
			api_key,
			csrf,
		} = val;
		FilterOrPolicy {
			cors,
			oidc,
			jwt_auth,
			authorization,
			ext_authz,
			basic_auth,
			api_key,
			csrf,
			..Default::default()
		}
	}
}

#[apply(schema_de!)]
#[derive(Default)]
pub struct SimpleLocalBackendPolicies {
	// Filters. Keep in sync with RouteFilter
	/// Modify request headers before forwarding to this backend.
	#[serde(default)]
	pub request_header_modifier: Option<filters::HeaderModifier>,

	/// Modify request and response data for this backend.
	#[serde(default)]
	pub transformations: Option<crate::http::transformation_cel::Transformation>,

	/// TLS settings used when connecting to this backend.
	#[serde(rename = "backendTLS", default)]
	pub backend_tls: Option<http::backendtls::LocalBackendTLS>,
	/// Authentication credentials sent to this backend.
	#[serde(default, deserialize_with = "de_backend_auth")]
	#[cfg_attr(feature = "schema", schemars(with = "Option<BackendAuthCompat>"))]
	pub backend_auth: Option<LocalBackendAuth>,

	/// HTTP protocol settings for this backend.
	#[serde(default)]
	pub http: Option<backend::HTTP>,
	/// TCP protocol settings for this backend.
	#[serde(default)]
	pub tcp: Option<backend::TCP>,

	/// Tunnel settings used when connecting to this backend.
	#[serde(default)]
	pub backend_tunnel: Option<backend::Tunnel>,
}

#[apply(schema_de!)]
#[derive(Default)]
pub struct LocalBackendPolicies {
	#[serde(flatten)]
	simple: SimpleLocalBackendPolicies,

	/// Modify response headers returned from this backend.
	#[serde(default)]
	pub response_header_modifier: Option<filters::HeaderModifier>,

	/// Return a redirect response instead of forwarding to this backend.
	#[serde(default)]
	pub request_redirect: Option<filters::RequestRedirect>,

	/// Detect unhealthy backend responses and temporarily remove unhealthy endpoints.
	#[serde(default)]
	pub health: Option<health::LocalHealthPolicy>,

	/// Authorize incoming requests by calling an external authorization service after this backend is selected.
	#[serde(default)]
	pub ext_authz: Option<crate::http::ext_authz::ExtAuthz>,
	/// Authorize incoming requests after this backend is selected.
	/// Runs before backend authentication and before backend request modifications,
	/// such as URL rewrites, header modifiers, and transformations.
	#[serde(default)]
	pub authorization: Option<Authorization>,

	/// Authorization rules for MCP requests.
	#[serde(default)]
	pub mcp_authorization: Option<McpAuthorization>,
	/// Remote and in-process CEL policy processors for MCP requests and responses.
	#[serde(default)]
	pub mcp_guardrails: Option<LocalMcpGuardrails>,
	/// Mark this traffic as A2A to enable A2A processing and telemetry.
	#[serde(default)]
	pub a2a: Option<A2aPolicy>,
	/// Route requests through an endpoint picker before forwarding to this backend.
	#[serde(default)]
	pub inference_routing: Option<crate::http::ext_proc::InferenceRouting>,
	/// Apply best-effort session affinity using a request value selected by a CEL expression.
	/// Requests with the same value are consistently load balanced to the same healthy service
	/// endpoint or AI provider, but may be remapped when the available backends change.
	#[serde(default)]
	pub session_affinity: Option<http::sessionaffinity::Policy>,
	/// Mark this as LLM traffic to enable LLM processing.
	#[serde(default)]
	pub ai: Option<llm::Policy>,
}

#[derive(Clone, Copy)]
pub enum InferenceRoutingScope {
	ServiceRouteBackend,
	NonServiceRouteBackend,
	NamedBackend,
	AIProviderPolicies,
}

pub fn validate_inference_routing_scope(
	policies: Option<&LocalBackendPolicies>,
	scope: InferenceRoutingScope,
) -> anyhow::Result<()> {
	let Some(policies) = policies else {
		return Ok(());
	};
	if policies.inference_routing.is_some() {
		let name = "inferenceRouting";
		match scope {
			InferenceRoutingScope::ServiceRouteBackend => {},
			InferenceRoutingScope::NonServiceRouteBackend => {
				bail!("{name} is only supported on service route backends")
			},
			InferenceRoutingScope::NamedBackend => {
				bail!("{name} is only supported on service route backends, not named backends")
			},
			InferenceRoutingScope::AIProviderPolicies => {
				bail!("{name} is only supported on service route backends, not AI provider policies")
			},
		}
	}
	Ok(())
}

fn validate_route_backend_policy_scope(
	backend: &LocalBackend,
	policies: Option<&LocalBackendPolicies>,
) -> anyhow::Result<()> {
	let is_service = matches!(backend, LocalBackend::Service { .. });
	validate_inference_routing_scope(
		policies,
		if is_service {
			InferenceRoutingScope::ServiceRouteBackend
		} else {
			InferenceRoutingScope::NonServiceRouteBackend
		},
	)
}

impl LocalBackendPolicies {
	pub async fn translate(
		self,
		resources: &crate::resource_manager::ResourceFetcher,
	) -> anyhow::Result<Vec<BackendTrafficPolicy>> {
		let LocalBackendPolicies {
			simple:
				SimpleLocalBackendPolicies {
					request_header_modifier,
					transformations,
					backend_tls,
					backend_auth,
					http,
					tcp,
					backend_tunnel,
				},
			mcp_authorization,
			mcp_guardrails,
			a2a,
			inference_routing,
			session_affinity,
			ai,
			response_header_modifier,
			request_redirect,
			health,
			ext_authz,
			authorization,
		} = self;
		let mut pols = vec![];
		if let Some(p) = tcp {
			pols.push(BackendTrafficPolicy::TCP(p));
		}
		if let Some(p) = backend_tunnel {
			pols.push(BackendTrafficPolicy::Tunnel(p));
		}
		if let Some(p) = http {
			pols.push(BackendTrafficPolicy::HTTP(p));
		}
		if let Some(p) = request_header_modifier {
			pols.push(BackendTrafficPolicy::RequestHeaderModifier(p));
		}
		if let Some(p) = response_header_modifier {
			pols.push(BackendTrafficPolicy::ResponseHeaderModifier(Arc::new(p)));
		}
		if let Some(p) = request_redirect {
			pols.push(BackendTrafficPolicy::RequestRedirect(p));
		}
		if let Some(p) = transformations {
			pols.push(BackendTrafficPolicy::Transformation(Arc::new(p)));
		}
		if let Some(p) = mcp_authorization {
			pols.push(BackendTrafficPolicy::McpAuthorization(p))
		}
		if let Some(p) = mcp_guardrails {
			for w in p.load_warnings() {
				tracing::warn!("{w}");
			}
			pols.push(BackendTrafficPolicy::McpGuardrails(Arc::new(p)))
		}
		if let Some(p) = a2a {
			pols.push(BackendTrafficPolicy::A2a(p))
		}
		if let Some(p) = inference_routing {
			pols.push(BackendTrafficPolicy::InferenceRouting(p))
		}
		if let Some(p) = session_affinity {
			pols.push(BackendTrafficPolicy::SessionAffinity(p))
		}
		if let Some(p) = backend_tls {
			pols.push(BackendTrafficPolicy::BackendTLS(
				p.try_into(resources).await?,
			))
		}
		if let Some(p) = backend_auth {
			pols.push(BackendTrafficPolicy::BackendAuth(
				p.try_into(resources).await?,
			))
		}
		if let Some(p) = ext_authz {
			p.validate()?;
			pols.push(BackendTrafficPolicy::ExtAuthz(Arc::new(
				p.with_configured_cache_store(),
			)))
		}
		if let Some(p) = authorization {
			pols.push(BackendTrafficPolicy::Authorization(p))
		}
		if let Some(mut p) = ai {
			if let Some(guard) = &p.prompt_guard {
				guard.validate().map_err(anyhow::Error::msg)?;
			}
			p.compile_model_alias_patterns();
			pols.push(BackendTrafficPolicy::AI(Arc::new(p)))
		}
		if let Some(p) = health {
			pols.push(BackendTrafficPolicy::Health(p.try_into().map_err(
				|e: crate::cel::Error| anyhow::anyhow!("health.unhealthyExpression: {}", e),
			)?));
		}
		Ok(pols)
	}
}

#[apply(schema_de!)]
#[derive(Default)]
pub struct LocalTCPBackendPolicies {
	/// TLS settings used when connecting to this backend.
	#[serde(rename = "backendTLS", default)]
	pub backend_tls: Option<http::backendtls::LocalBackendTLS>,
	/// Tunnel settings used when connecting to this backend.
	#[serde(default)]
	pub backend_tunnel: Option<backend::Tunnel>,
}

impl LocalTCPBackendPolicies {
	pub async fn translate(
		self,
		resources: &crate::resource_manager::ResourceFetcher,
	) -> anyhow::Result<Vec<BackendTrafficPolicy>> {
		let LocalTCPBackendPolicies {
			backend_tls,
			backend_tunnel,
		} = self;
		let mut pols = vec![];
		if let Some(p) = backend_tls {
			pols.push(BackendTrafficPolicy::BackendTLS(
				p.try_into(resources).await?,
			))
		}
		if let Some(p) = backend_tunnel {
			pols.push(BackendTrafficPolicy::Tunnel(p))
		}
		Ok(pols)
	}
}

#[apply(schema_de!)]
#[derive(Default)]
pub struct LocalFrontendPolicies {
	/// Settings for handling incoming HTTP requests.
	#[serde(default)]
	pub http: Option<frontend::HTTP>,
	/// Settings for handling incoming TLS connections.
	#[serde(default)]
	pub tls: Option<frontend::TLS>,
	/// Settings for handling incoming TCP connections.
	#[serde(default)]
	pub tcp: Option<frontend::TCP>,
	/// CEL authorization for downstream network connections.
	#[serde(default)]
	pub network_authorization: Option<frontend::NetworkAuthorization>,
	/// HTTP external authorization performed once for each downstream network connection.
	#[serde(default)]
	pub network_ext_authz: Option<crate::http::ext_authz::ExtAuthz>,
	/// Validate the originating actor before accepting a CONNECT tunnel.
	#[serde(default)]
	pub substrate_egress_actor_resolution: Option<crate::http::substrate::EgressActorResolution>,
	/// Enable downstream PROXY protocol handling on this gateway or port, including
	/// version matching and whether PROXY headers are required or optional.
	#[serde(default, rename = "proxyProtocol", alias = "proxy")]
	pub proxy_protocol: Option<frontend::Proxy>,
	/// Enable or disable downstream HTTP CONNECT handling.
	#[serde(default)]
	pub connect: Option<frontend::Connect>,
	/// Settings for request access logs.
	#[serde(default, alias = "logging")]
	pub access_log: Option<frontend::LoggingPolicy>,
	/// Settings for exporting request traces.
	#[serde(default)]
	pub tracing: Option<TracingConfig>,
}

#[apply(schema_de!)]
#[derive(Default)]
pub struct FilterOrPolicy {
	// Filters. Keep in sync with RouteFilter
	/// Modify request headers before forwarding.
	#[serde(default)]
	request_header_modifier: Option<filters::HeaderModifier>,

	/// Modify response headers before returning to the client.
	#[serde(default)]
	response_header_modifier: Option<filters::HeaderModifier>,

	/// Return a redirect response instead of forwarding the request.
	#[serde(default)]
	request_redirect: Option<filters::RequestRedirect>,

	/// Rewrite the request path or authority before forwarding.
	#[serde(default)]
	url_rewrite: Option<filters::UrlRewrite>,

	/// Send a copy of matching requests to another backend.
	#[serde(default)]
	request_mirror: Option<filters::RequestMirror>,

	/// Return a configured response instead of forwarding the request.
	#[serde(default)]
	direct_response: Option<LocalDirectResponsePolicy>,

	/// Handle CORS preflight requests and append configured CORS headers to applicable requests.
	#[serde(default)]
	cors: Option<http::cors::Cors>,

	// Policy
	/// Authorization rules for MCP requests.
	#[serde(default)]
	mcp_authorization: Option<McpAuthorization>,
	/// Remote and in-process CEL policy processors for MCP requests and responses.
	#[serde(default)]
	mcp_guardrails: Option<LocalMcpGuardrails>,
	/// Authorization rules for incoming HTTP requests.
	#[serde(default)]
	authorization: Option<Authorization>,
	/// Authenticate MCP clients.
	#[serde(default)]
	mcp_authentication: Option<LocalMcpAuthentication>,
	/// Mark this traffic as A2A to enable A2A processing and telemetry.
	#[serde(default)]
	a2a: Option<A2aPolicy>,
	/// Mark this as LLM traffic to enable LLM processing.
	#[serde(default)]
	ai: Option<llm::Policy>,
	/// TLS settings used when connecting to the backend.
	#[serde(rename = "backendTLS", default)]
	backend_tls: Option<http::backendtls::LocalBackendTLS>,
	/// Tunnel settings used when connecting to the backend.
	#[serde(rename = "backendTunnel", default)]
	backend_tunnel: Option<backend::Tunnel>,
	/// Authentication credentials sent to the backend.
	#[serde(default, deserialize_with = "de_backend_auth")]
	#[cfg_attr(feature = "schema", schemars(with = "Option<BackendAuthCompat>"))]
	backend_auth: Option<LocalBackendAuth>,
	/// Local rate limits for incoming requests. Each gateway instance enforces its own limit. For a shared limit across instances, configure a remote rate limit service.
	#[serde(default)]
	local_rate_limit: Option<LocalRateLimitPolicy>,
	/// Limits on in-flight requests, counted per key on this proxy instance.
	#[serde(default)]
	concurrency_limit: Option<LocalConcurrencyLimitPolicy>,
	/// Remote rate limit checks for incoming requests.
	#[serde(default)]
	remote_rate_limit: Option<LocalRemoteRateLimitPolicy>,
	/// Authenticate incoming requests with JWT bearer tokens.
	#[serde(default)]
	jwt_auth: Option<crate::http::jwt::LocalJwtConfig>,
	/// Authenticate browser requests with OIDC authorization code flow.
	#[serde(default)]
	oidc: Option<crate::http::oidc::LocalOidcConfig>,
	/// Authenticate incoming requests with Basic Auth credentials from an htpasswd user database.
	#[serde(default)]
	basic_auth: Option<crate::http::basicauth::LocalBasicAuth>,
	/// Authenticate incoming requests with API keys.
	#[serde(default)]
	api_key: Option<crate::http::apikey::LocalAPIKeys>,
	/// Authorize incoming requests by calling an external authorization service.
	#[serde(default)]
	ext_authz: Option<LocalExtAuthzPolicy>,
	/// Send request and response data to an external processing service.
	#[serde(default)]
	ext_proc: Option<LocalExtProcPolicy>,
	/// Resolve Substrate actor hostnames for dynamic route backends on ingress.
	#[serde(default)]
	substrate_ingress: Option<crate::http::substrate::SubstrateIngress>,
	/// Enforce the CONNECT-pinned effective Substrate egress policy.
	#[serde(default)]
	substrate_egress: Option<crate::http::substrate::SubstrateEgress>,
	/// Modify request and response headers, bodies, or metadata.
	#[serde(default)]
	#[cfg_attr(
		feature = "schema",
		schemars(with = "Option<LocalTransformationPolicy>")
	)]
	transformations: Option<LocalTransformationPolicy>,

	/// Handle CSRF protection by validating request origins against configured allowed origins.
	#[serde(default)]
	csrf: Option<http::csrf::Csrf>,

	// TrafficPolicy
	/// Buffer request and response bodies.
	#[serde(default)]
	buffer: Option<http::buffer::Buffer>,
	/// Compress responses and decompress request bodies.
	#[serde(default)]
	compression: Option<http::compression::Compression>,
	/// Set request timeout limits.
	#[serde(default)]
	timeout: Option<timeout::Policy>,
	/// Retry matching failed upstream requests.
	#[serde(default)]
	retry: Option<retry::Policy>,
	/// Inject artificial latency before forwarding requests.
	#[serde(default)]
	delay: Option<crate::http::delay::Policy>,
}

pub async fn convert_route(
	resources: &crate::resource_manager::ResourceFetcher,
	config: &crate::Config,
	lr: LocalRoute,
	idx: usize,
	listener_key: ListenerKey,
) -> anyhow::Result<(Route, Vec<BackendWithPolicies>)> {
	let LocalRoute {
		name,
		hostnames,
		matches,
		policies,
		backends,
	} = lr;

	let route_name = name.name.unwrap_or_else(|| strng::format!("route{}", idx));
	let namespace = name.namespace.unwrap_or_else(|| strng::new("default"));
	let key = strng::format!("{listener_key}/{namespace}/{route_name}");

	let is_prefix = |p: Option<&crate::types::agent::PathRedirect>| {
		matches!(p, Some(crate::types::agent::PathRedirect::Prefix(_)))
	};
	let uses_prefix_rewrite = policies.as_ref().is_some_and(|p| {
		is_prefix(p.url_rewrite.as_ref().and_then(|r| r.path.as_ref()))
			|| is_prefix(p.request_redirect.as_ref().and_then(|r| r.path.as_ref()))
	}) || backends.iter().any(|b| {
		is_prefix(
			b.policies
				.as_ref()
				.and_then(|p| p.request_redirect.as_ref()?.path.as_ref()),
		)
	});
	// Delegated routes apply the filter against the child route's match, which is not known here.
	let delegates = backends
		.iter()
		.any(|b| matches!(b.backend, LocalBackend::RouteGroup(_)));
	if uses_prefix_rewrite
		&& !delegates
		&& let Some(m) = matches
			.iter()
			.find(|m| !matches!(m.path, PathMatch::PathPrefix(_)))
	{
		bail!(
			"route {route_name}: path prefix rewrite requires every match to be a path prefix match, got {:?}",
			m.path
		);
	}

	let mut backend_refs = Vec::new();
	let mut external_backends = Vec::new();
	for (idx, b) in backends.iter().enumerate() {
		validate_route_backend_policy_scope(&b.backend, b.policies.as_ref())?;
		let backend_key = strng::format!("{key}/backend{idx}");
		let policies = b
			.policies
			.clone()
			.map(|p| async { p.translate(resources).await });
		let policies = match policies {
			Some(policies) => policies.await?,
			None => Vec::new(),
		};
		let be_name = local_name(backend_key.clone());
		let target = match &b.backend {
			LocalBackend::RouteGroup(rg) => RouteBackendTarget::RouteGroup(rg.clone()),
			other => {
				let bref = match other {
					LocalBackend::Service { name, port } => BackendReference::Service {
						name: name.clone(),
						port: *port,
					},
					LocalBackend::Backend(n) => BackendReference::Backend(local_backend_reference(n)),
					LocalBackend::Invalid => BackendReference::Invalid,
					_ => BackendReference::Backend(strng::format!("/{}", backend_key)),
				};
				bref.into()
			},
		};
		let backends = b
			.backend
			.as_backends(be_name.clone(), resources, config.mcp.session_ttl)
			.await?;
		let bref = RouteBackendReference {
			weight: b.weight,
			target,
			inline_policies: policies,
		};
		backend_refs.push(bref);
		external_backends.extend_from_slice(&backends);
	}
	let resolved = if let Some(pol) = policies {
		split_policies(
			resources,
			pol,
			Some(AttachedPolicyContext {
				oidc_policy_id: crate::http::oidc::PolicyId::route(&key),
				oidc_cookie_encoder: config.oidc_cookie_encoder.as_ref(),
				budget_policy: &config.budget_policy,
				database_configured: config.database.is_some(),
			}),
		)
		.await?
	} else {
		ResolvedPolicies::default()
	};
	for br in backend_refs.iter_mut() {
		br.inline_policies
			.extend_from_slice(&resolved.backend_policies);
	}
	let inline_policies = resolved.route_policies;
	let route = Route {
		key,
		service_key: None,
		service_port: 0,
		name: RouteName {
			name: route_name,
			namespace,
			rule_name: None,
			kind: None,
		},
		hostnames,
		matches,
		backends: backend_refs,
		llm_router: None,
		inline_policies,
	};
	Ok((route, external_backends))
}

#[derive(Default)]
pub struct ResolvedPolicies {
	pub backend_policies: Vec<BackendTrafficPolicy>,
	pub route_policies: Vec<TrafficPolicy>,
}

pub struct AttachedPolicyContext<'a> {
	pub oidc_policy_id: crate::http::oidc::PolicyId,
	pub oidc_cookie_encoder: Option<&'a crate::http::sessionpersistence::Encoder>,
	pub budget_policy: &'a Arc<crate::http::budget::BudgetPolicy>,
	pub database_configured: bool,
}

pub fn expand_env(s: &str) -> anyhow::Result<String> {
	// Avoid shell expanding the comment for schema. Probably there are better ways to do this!
	let s = s.replace("# yaml-language-server: $schema", "#");
	Ok(shellexpand::full(&s)?.into_owned())
}

pub fn has_deprecated_frontend_log_fields(log: &crate::telemetry::log::Config) -> bool {
	!log.fields.add.is_empty() || !log.fields.remove.is_empty() || log.filter.is_some()
}

pub fn merge_deprecated_frontend_policies(
	deprecated: &crate::Config,
	frontend_policies: &mut LocalFrontendPolicies,
) -> anyhow::Result<()> {
	let log = &deprecated.logging;
	let has_deprecated_log = has_deprecated_frontend_log_fields(log);
	if has_deprecated_log {
		for _ in 0..5 {
			tracing::warn!(
				"config.logging.filter and config.logging.fields are deprecated; migrate to frontendPolicies.accessLog"
			);
		}
		if frontend_policies.access_log.is_some() {
			anyhow::bail!(
				"cannot use deprecated config.logging together with frontendPolicies.accessLog"
			);
		}
		frontend_policies.access_log = Some(frontend::LoggingPolicy {
			preset: None,
			filter: log.filter.clone(),
			add: log.fields.add.clone(),
			remove: log.fields.remove.clone(),
			otlp: None,
			database: None,
			access_log_policy: None,
		});
	}
	if let Some(tracing) = deprecated.tracing.clone() {
		for _ in 0..5 {
			tracing::warn!("config.tracing is deprecated; migrate to frontendPolicies.tracing");
		}
		if frontend_policies.tracing.is_some() {
			anyhow::bail!("cannot use deprecated config.tracing together with frontendPolicies.tracing");
		}
		let trc::DeprecatedConfig {
			endpoint,
			headers,
			protocol,
			fields,
			random_sampling,
			client_sampling,
			path,
		} = tracing;

		let mut policies = if !headers.is_empty() {
			let backend_xfm = Transformation {
				request: Some(Arc::new(TransformerConfig {
					set: headers
						.into_iter()
						.map(|(k, v)| {
							Ok((
								http::HeaderOrPseudo::try_from(k.as_str())?,
								cel::Expression::new_strict(&v)?,
							))
						})
						.collect::<anyhow::Result<_>>()?,
					..Default::default()
				})),
				..Default::default()
			};
			vec![BackendTrafficPolicy::Transformation(Arc::new(backend_xfm))]
		} else {
			Vec::new()
		};
		if let Some(ep) = endpoint {
			let (backend, use_tls) = parse_deprecated_tracing_endpoint(&ep)
				.with_context(|| format!("failed parsing tracing endpoint: {}", ep))?;
			if use_tls {
				policies.push(BackendTrafficPolicy::BackendTLS(
					ResolvedBackendTLS::default().try_into()?,
				));
			}
			frontend_policies.tracing = Some(TracingConfig {
				target: RetryableBackend {
					target: Arc::new(SimpleBackendReference::InlineBackend(backend)),
					policies: policies.into(),
				},
				export: None,
				attributes: Arc::unwrap_or_clone(fields.add),
				resources: Default::default(), // Not supported in the old config
				filter: None,                  // Not supported in the old config
				remove: Arc::unwrap_or_clone(fields.remove).into_iter().collect(),
				random_sampling,
				client_sampling,
				parent_not_sampled: None,
				path,
				protocol: match protocol {
					Protocol::Grpc => crate::types::agent::TracingProtocol::Grpc,
					Protocol::Http => crate::types::agent::TracingProtocol::Http,
				},
			});
		}
	}
	Ok(())
}

fn parse_deprecated_tracing_endpoint(endpoint: &str) -> anyhow::Result<(Target, bool)> {
	if !endpoint.contains("://") {
		return Ok((Target::try_from(endpoint)?, false));
	}

	let uri = Uri::try_from(endpoint)?;
	let Some(scheme) = uri.scheme_str() else {
		return Ok((Target::try_from(endpoint)?, false));
	};
	if !matches!(scheme, "http" | "https" | "grpc") {
		anyhow::bail!("unsupported tracing endpoint scheme: {scheme}");
	}
	let host = uri
		.host()
		.with_context(|| format!("tracing endpoint {endpoint} must include a host"))?;
	let port = uri.port_u16().or_else(|| match scheme {
		"http" => Some(80),
		"https" => Some(443),
		"grpc" => Some(4317),
		_ => unreachable!("unsupported tracing endpoint scheme checked above"),
	});
	let Some(port) = port else {
		anyhow::bail!("unsupported tracing endpoint scheme: {scheme}");
	};
	Ok((Target::from((host, port)), scheme == "https"))
}

pub async fn split_frontend_policies(
	gateway: ListenerTarget,
	pol: LocalFrontendPolicies,
) -> Result<Vec<TargetedPolicy>, Error> {
	let mut pols = Vec::new();

	let mut add = |p: FrontendPolicy, name: &str| {
		let key = strng::format!("frontend/{name}");
		pols.push(TargetedPolicy {
			key: key.clone(),
			name: None,
			target: PolicyTarget::Gateway(gateway.clone()),
			creation_timestamp: 0,
			inheritance: Default::default(),
			policy: p.into(),
		});
	};
	let LocalFrontendPolicies {
		http,
		tls,
		tcp,
		network_authorization,
		network_ext_authz,
		substrate_egress_actor_resolution,
		proxy_protocol,
		connect,
		access_log,
		tracing,
	} = pol;
	if let Some(p) = http {
		p.validate()?;
		add(FrontendPolicy::HTTP(p), "http");
	}
	if let Some(p) = tls {
		add(FrontendPolicy::TLS(p), "tls");
	}
	if let Some(p) = tcp {
		add(FrontendPolicy::TCP(p), "tcp");
	}
	if let Some(p) = network_authorization {
		add(
			FrontendPolicy::NetworkAuthorization(p),
			"networkAuthorization",
		);
	}
	if let Some(p) = network_ext_authz {
		if !matches!(p.protocol, crate::http::ext_authz::Protocol::Http { .. }) {
			bail!("frontendPolicies.networkExtAuthz only supports protocol.http");
		}
		add(
			FrontendPolicy::NetworkExtAuthz(Arc::new(p.with_configured_cache_store())),
			"networkExtAuthz",
		);
	}
	if let Some(p) = substrate_egress_actor_resolution {
		add(
			FrontendPolicy::SubstrateEgressActorResolution(p),
			"substrateEgressActorResolution",
		);
	}
	if let Some(p) = proxy_protocol {
		add(FrontendPolicy::Proxy(p), "proxy");
	}
	if let Some(p) = connect {
		add(FrontendPolicy::Connect(p), "connect");
	}
	if let Some(mut p) = access_log {
		p.init_access_log_policy();
		add(FrontendPolicy::AccessLog(p), "accessLog");
	}
	if let Some(tracing_config) = tracing {
		// Build logging fields from attributes for lazy tracer creation
		let logging_fields = Arc::new(crate::telemetry::log::LoggingFields {
			remove: Arc::new(tracing_config.remove.iter().cloned().collect()),
			add: Arc::new(tracing_config.attributes.clone()),
		});

		add(
			FrontendPolicy::Tracing(Arc::new(crate::types::agent::TracingPolicy {
				config: tracing_config,
				fields: logging_fields,
				tracer: once_cell::sync::OnceCell::new(),
			})),
			"tracing",
		);
	}
	Ok(pols)
}
pub async fn split_policies(
	resources: &crate::resource_manager::ResourceFetcher,
	pol: FilterOrPolicy,
	attached: Option<AttachedPolicyContext<'_>>,
) -> Result<ResolvedPolicies, Error> {
	split_policies_for_target(resources, pol, attached, false).await
}

/// Like [`split_policies`], but when `backend_target` is true dual-role policy
/// types (transformations, header modifiers, etc.) become [`BackendTrafficPolicy`]
/// so top-level `policies` with `target.backend` apply via `as_backend()`.
pub async fn split_policies_for_target(
	resources: &crate::resource_manager::ResourceFetcher,
	pol: FilterOrPolicy,
	attached: Option<AttachedPolicyContext<'_>>,
	backend_target: bool,
) -> Result<ResolvedPolicies, Error> {
	let budget_policy = attached.as_ref().map(|context| {
		(
			Arc::clone(context.budget_policy),
			context.database_configured,
		)
	});
	let mut resolved = ResolvedPolicies::default();
	let ResolvedPolicies {
		backend_policies,
		route_policies,
	} = &mut resolved;
	let FilterOrPolicy {
		request_header_modifier,
		response_header_modifier,
		request_redirect,
		url_rewrite,
		request_mirror,
		direct_response,
		cors,
		mcp_authorization,
		mcp_guardrails,
		mcp_authentication,
		a2a,
		ai,
		backend_tls,
		backend_tunnel,
		backend_auth,
		authorization,
		local_rate_limit,
		concurrency_limit,
		remote_rate_limit,
		jwt_auth,
		oidc: oidc_config,
		basic_auth,
		api_key,
		transformations,
		csrf,
		ext_authz,
		ext_proc,
		substrate_ingress,
		substrate_egress,
		buffer,
		compression,
		timeout,
		retry,
		delay,
	} = pol;
	if let Some(p) = request_header_modifier {
		if backend_target {
			backend_policies.push(BackendTrafficPolicy::RequestHeaderModifier(p));
		} else {
			route_policies.push(TrafficPolicy::RequestHeaderModifier(RequestPolicy::single(
				p,
			)));
		}
	}
	if let Some(p) = response_header_modifier {
		if backend_target {
			backend_policies.push(BackendTrafficPolicy::ResponseHeaderModifier(Arc::new(p)));
		} else {
			route_policies.push(TrafficPolicy::ResponseHeaderModifier(
				RequestPolicy::single(p),
			));
		}
	}
	if let Some(p) = request_redirect {
		if backend_target {
			backend_policies.push(BackendTrafficPolicy::RequestRedirect(p));
		} else {
			route_policies.push(TrafficPolicy::RequestRedirect(RequestPolicy::single(p)));
		}
	}
	if let Some(p) = url_rewrite {
		route_policies.push(TrafficPolicy::UrlRewrite(RequestPolicy::single(p)));
	}
	if let Some(p) = request_mirror {
		if backend_target {
			backend_policies.push(BackendTrafficPolicy::RequestMirror(vec![p]));
		} else {
			route_policies.push(TrafficPolicy::RequestMirror(vec![p]));
		}
	}

	// Filters
	if let Some(p) = direct_response {
		match &p {
			LocalExplicitOrConditional::Explicit(dr) => dr.validate()?,
			LocalExplicitOrConditional::Conditional(c) => {
				c.conditional.iter().try_for_each(|e| e.policy.validate())?
			},
		}
		route_policies.push(TrafficPolicy::DirectResponse(p.into_policy()?));
	}
	if let Some(p) = cors {
		route_policies.push(TrafficPolicy::CORS(RequestPolicy::single(p)));
	}

	// Backend policies
	if let Some(p) = mcp_authorization {
		backend_policies.push(BackendTrafficPolicy::McpAuthorization(p))
	}
	if let Some(p) = mcp_guardrails {
		for w in p.load_warnings() {
			tracing::warn!("{w}");
		}
		backend_policies.push(BackendTrafficPolicy::McpGuardrails(Arc::new(p)))
	}
	if let Some(p) = mcp_authentication {
		let authn: McpAuthentication = p.translate(resources).await?;
		route_policies.push(TrafficPolicy::JwtAuth(RequestPolicy::single(
			JwtAuthentication {
				jwt: authn.jwt_validator.as_ref().clone(),
				mcp: Some(authn),
			},
		)));
	}
	if let Some(p) = a2a {
		backend_policies.push(BackendTrafficPolicy::A2a(p))
	}
	if let Some(p) = backend_tls {
		backend_policies.push(BackendTrafficPolicy::BackendTLS(
			p.try_into(resources).await?,
		))
	}
	if let Some(p) = backend_tunnel {
		backend_policies.push(BackendTrafficPolicy::Tunnel(p))
	}
	if let Some(p) = backend_auth {
		backend_policies.push(BackendTrafficPolicy::BackendAuth(
			p.try_into(resources).await?,
		))
	}

	// Route policies (AI is dual-role when targeting a backend)
	if let Some(mut p) = ai {
		if let Some(guard) = &p.prompt_guard {
			guard.validate().map_err(anyhow::Error::msg)?;
		}
		p.compile_model_alias_patterns();
		if backend_target {
			backend_policies.push(BackendTrafficPolicy::AI(Arc::new(p)));
		} else {
			route_policies.push(TrafficPolicy::AI(Arc::new(p)));
		}
	}
	if let Some(p) = jwt_auth {
		route_policies.push(TrafficPolicy::JwtAuth(RequestPolicy::single(
			JwtAuthentication {
				jwt: p.try_into(resources).await?,
				mcp: None,
			},
		)));
	}
	let compiled_oidc = if let Some(oidc) = oidc_config {
		let Some(AttachedPolicyContext {
			oidc_policy_id,
			oidc_cookie_encoder,
			..
		}) = attached
		else {
			return Err(Error::msg("oidc policies must be attached"));
		};
		let Some(oidc_cookie_encoder) = oidc_cookie_encoder else {
			return Err(Error::msg(
				"OIDC_COOKIE_SECRET is required when oidc is configured",
			));
		};
		Some(TrafficPolicy::Oidc(RequestPolicy::single(
			crate::http::oidc::OidcAuthentication::Valid(Box::new(
				oidc
					.compile(resources, oidc_policy_id, oidc_cookie_encoder)
					.await?,
			)),
		)))
	} else {
		None
	};
	if let Some(p) = basic_auth {
		route_policies.push(TrafficPolicy::BasicAuth(RequestPolicy::single(
			p.try_into(resources).await?,
		)));
	}
	if let Some(p) = api_key {
		let (budget_policy, database_configured) =
			budget_policy.ok_or_else(|| Error::msg("API key policies must be attached"))?;
		let api_key = p.compile()?;
		budget_policy.register(&api_key, database_configured)?;
		route_policies.push(TrafficPolicy::APIKey(RequestPolicy::single(api_key)));
		route_policies.push(TrafficPolicy::Budget(RequestPolicy::single_arc(
			budget_policy,
		)));
	}
	if let Some(p) = transformations {
		if backend_target {
			let LocalExplicitOrConditional::Explicit(cfg) = p else {
				bail!("conditional transformations are not supported on backend-targeted policies");
			};
			backend_policies.push(BackendTrafficPolicy::Transformation(Arc::new(cfg)));
		} else {
			route_policies.push(TrafficPolicy::Transformation(
				p.into_transformation_policy()?,
			));
		}
	}
	if let Some(p) = csrf {
		route_policies.push(TrafficPolicy::Csrf(RequestPolicy::single(p)))
	}
	if let Some(p) = authorization {
		if backend_target {
			backend_policies.push(BackendTrafficPolicy::Authorization(p));
		} else {
			route_policies.push(TrafficPolicy::Authorization(p));
		}
	}
	if let Some(p) = ext_authz {
		if backend_target {
			let LocalExplicitOrConditional::Explicit(cfg) = configure_ext_authz_cache_store(p)? else {
				bail!("conditional extAuthz is not supported on backend-targeted policies");
			};
			backend_policies.push(BackendTrafficPolicy::ExtAuthz(Arc::new(cfg)));
		} else {
			route_policies.push(TrafficPolicy::ExtAuthz(
				configure_ext_authz_cache_store(p)?.into_policy()?,
			));
		}
	}
	if let Some(p) = ext_proc {
		route_policies.push(TrafficPolicy::ExtProc(p.into_policy()?))
	}
	if let Some(p) = substrate_ingress {
		route_policies.push(TrafficPolicy::SubstrateIngress(RequestPolicy::single(p)))
	}
	if let Some(p) = substrate_egress {
		route_policies.push(TrafficPolicy::SubstrateEgress(RequestPolicy::single(p)))
	}
	if let Some(p) = local_rate_limit
		&& !p.is_empty()
	{
		route_policies.push(TrafficPolicy::LocalRateLimit(
			p.into_request_policy(crate::http::localratelimit::RateLimits)?,
		))
	}
	if let Some(p) = concurrency_limit
		&& !p.is_empty()
	{
		route_policies.push(TrafficPolicy::ConcurrencyLimit(
			p.into_request_policy(crate::http::concurrencylimit::ConcurrencyLimits)?,
		))
	}
	if let Some(p) = remote_rate_limit {
		route_policies.push(TrafficPolicy::RemoteRateLimit(p.into_policy()?))
	}

	// Traffic policies
	if let Some(p) = buffer {
		route_policies.push(TrafficPolicy::Buffer(RequestPolicy::single(p)));
	}
	if let Some(p) = compression {
		route_policies.push(TrafficPolicy::Compression(RequestPolicy::single(p)));
	}
	if let Some(p) = timeout {
		route_policies.push(TrafficPolicy::Timeout(p));
	}
	if let Some(p) = retry {
		route_policies.push(TrafficPolicy::Retry(p));
	}
	if let Some(p) = delay {
		route_policies.push(TrafficPolicy::Delay(p));
	}
	if let Some(oidc) = compiled_oidc {
		route_policies.push(oidc);
	}
	Ok(resolved)
}

// For most local backends we can just use `InlineBackend`. However, for MCP we allow `https://domain/path`
// which implies adding inline policies + parsing the path. So we need to use references.
fn mcp_to_simple_backend_and_ref(
	name: ResourceName,
	b: Target,
) -> (SimpleBackendReference, Option<Backend>) {
	let bref = SimpleBackendReference::Backend(name.to_string().into());
	let backend = SimpleLocalBackend::Opaque(b).as_backend(name);
	(bref, backend)
}

pub fn local_name(name: Strng) -> ResourceName {
	ResourceName::new(name, "".into())
}

/// Local config backend references are written as bare names (`backend: my-backend`),
/// but backend store keys render as `namespace/name` (see `Backend::name`), and
/// top-level backends are registered with an empty namespace, yielding `/my-backend`.
/// Normalize a bare reference to that empty-namespace key; references that already
/// carry a namespace prefix (`namespace/name` or `/name`) pass through unchanged.
pub fn local_backend_reference(name: &Strng) -> BackendKey {
	if name.as_str().contains('/') {
		name.clone()
	} else {
		strng::format!("/{}", name)
	}
}

pub fn de_from_local_backend_policy<'de: 'a, 'a, D>(
	deserializer: D,
) -> Result<Vec<BackendTrafficPolicy>, D::Error>
where
	D: Deserializer<'de>,
{
	let s = SimpleLocalBackendPolicies::deserialize(deserializer)?;
	translate_simple_backend_policies(s).map_err(serde::de::Error::custom)
}

fn translate_simple_backend_policies(
	simple: SimpleLocalBackendPolicies,
) -> anyhow::Result<Vec<BackendTrafficPolicy>> {
	// Serde hooks cannot take arguments; the fetcher comes from the enclosing parse.
	// Not ideal but greatly simplifies the code
	let resources = crate::resource_manager::parse_fetcher();
	futures::executor::block_on(
		LocalBackendPolicies {
			simple,
			..Default::default()
		}
		.translate(&resources),
	)
}

/// Backend policies for an HTTP callout that supports retries: the simple backend policies
/// plus `retry`.
#[apply(schema_de!)]
#[derive(Default)]
pub struct CalloutLocalBackendPolicies {
	#[serde(flatten)]
	pub simple: SimpleLocalBackendPolicies,
	/// Retry the callout. Each attempt has its own request timeout, so a callout that keeps
	/// timing out can take `(attempts + 1) × timeout` plus backoffs. Retries multiply with route
	/// retries, since each route attempt re-runs its callouts.
	#[serde(default)]
	pub retry: Option<retry::Policy>,
}

impl<'de> Deserialize<'de> for crate::types::agent::RetryableBackendPolicies {
	fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
	where
		D: Deserializer<'de>,
	{
		let CalloutLocalBackendPolicies { simple, retry } =
			CalloutLocalBackendPolicies::deserialize(deserializer)?;
		let policies = translate_simple_backend_policies(simple).map_err(serde::de::Error::custom)?;
		Ok(Self::new(policies, retry.map(Arc::new)))
	}
}
