mod binds;

use std::sync::Arc;

use agent_discovery::store as discovery;
pub use binds::{
	BackendPolicies, BindEvent, BindListeners, FrontendPolices, GatewayPolicies, LLMRequestPolicies,
	LLMResponsePolicies, RoutePath, RoutePolicies, Store as BindStore,
	StoreUpdater as BindStoreUpdater,
};
use serde::{Serialize, Serializer};
mod policy;

pub use agent_core::read_guard::ReadGuard;
use std::sync::RwLock;

pub use binds::{Dump as BindsDump, PreviousState as BindPreviousState};
pub use discovery::{
	Dump as DiscoveryDump, LocalWorkload, PreviousState as DiscoveryPreviousState, SelfWorkload,
	Store as DiscoveryStore, StoreUpdater as DiscoveryStoreUpdater, WorkloadStore,
};
pub use policy::{
	BackendPolicy, BackendPolicyTrait, HasExpressions, PolicyExpressions, RequestPolicy,
	RequestPolicyTrait, ResponsePolicy, ResponsePolicyTrait,
};

use crate::{apply, schema_ser_schema, store};

#[derive(Clone, Debug)]
pub struct Stores {
	pub discovery: discovery::StoreUpdater,
	pub binds: binds::StoreUpdater,
}

impl Default for Stores {
	fn default() -> Self {
		Self::with_ipv6_enabled(true)
	}
}

impl Stores {
	/// Resolve the source workload from the discovery store by IP address.
	pub fn source_workload(
		&self,
		network: &agent_core::strng::Strng,
		addr: std::net::IpAddr,
	) -> Option<crate::cel::WorkloadContext> {
		let discovery = self.read_discovery();
		discovery
			.workloads
			.find_address(&crate::types::discovery::NetworkAddress {
				network: network.clone(),
				address: addr,
			})
			.map(|w| crate::cel::WorkloadContext {
				name: w.name.clone(),
				namespace: w.namespace.clone(),
				service_account: w.service_account.clone(),
			})
	}

	pub fn with_ipv6_enabled(ipv6_enabled: bool) -> Stores {
		Self::new(ipv6_enabled, crate::ThreadingMode::Multithreaded)
	}

	pub fn new(ipv6_enabled: bool, threading_mode: crate::ThreadingMode) -> Stores {
		Self::build(ipv6_enabled, threading_mode, Default::default(), None)
	}

	pub fn from_config(config: &crate::Config) -> Stores {
		Self::build(
			config.ipv6_enabled,
			config.threading_mode,
			config.dynamic_ca_cert_cache.clone(),
			config.oidc_cookie_encoder.clone(),
		)
	}

	fn build(
		ipv6_enabled: bool,
		threading_mode: crate::ThreadingMode,
		dynamic_ca_cert_cache: crate::DynamicCaCertCacheConfig,
		oidc_cookie_encoder: Option<crate::http::sessionpersistence::Encoder>,
	) -> Stores {
		Stores {
			discovery: discovery::StoreUpdater::new(Arc::new(RwLock::new(discovery::Store::new()))),
			binds: binds::StoreUpdater::new(Arc::new(RwLock::new(binds::Store::new(
				ipv6_enabled,
				threading_mode,
				dynamic_ca_cert_cache,
				oidc_cookie_encoder,
			)))),
		}
	}
	#[track_caller]
	pub fn read_binds(&self) -> ReadGuard<'_, store::BindStore> {
		self.binds.read()
	}

	#[track_caller]
	pub fn read_discovery(&self) -> ReadGuard<'_, store::DiscoveryStore> {
		self.discovery.read()
	}
}

#[apply(schema_ser_schema!)]
pub struct StoresDump {
	#[serde(flatten)]
	pub discovery: discovery::Dump,
	#[serde(flatten)]
	pub binds: binds::Dump,
}

impl Serialize for Stores {
	fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
	where
		S: Serializer,
	{
		let serializable = StoresDump {
			discovery: self.discovery.dump(),
			binds: self.binds.dump(),
		};
		serializable.serialize(serializer)
	}
}
