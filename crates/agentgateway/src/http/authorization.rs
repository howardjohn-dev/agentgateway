pub use agent_policy_authorization::*;
use serde::Serialize;

use crate::proxy::ProxyError;
use crate::{cel, http};

#[derive(Clone, Debug, Serialize)]
pub struct HTTPAuthorizationSet(RuleSets);

impl HTTPAuthorizationSet {
	pub fn new(rs: RuleSets) -> Self {
		Self(rs)
	}
	pub fn merge(self, other: Self) -> Self {
		Self(self.0.merge(other.0))
	}
	pub fn expressions(&self) -> impl Iterator<Item = &cel::Expression> {
		self.0.expressions()
	}
	pub fn apply(&self, req: &http::Request) -> anyhow::Result<()> {
		tracing::debug!(info=?http::DebugExtensions(req), "Checking HTTP request");
		let exec = cel::Executor::new_request(req);
		let allowed = self.0.validate(&exec);
		if !allowed {
			anyhow::bail!("HTTP authorization denied");
		}
		Ok(())
	}
}

impl crate::store::HasExpressions for HTTPAuthorizationSet {
	fn expressions(&self) -> impl Iterator<Item = &cel::Expression> {
		self.0.expressions()
	}
}

impl crate::store::RequestPolicyTrait for HTTPAuthorizationSet {
	async fn apply(
		&self,
		_client: &crate::proxy::httpproxy::PolicyClient,
		_log: &mut crate::telemetry::log::RequestLog,
		req: &mut http::Request,
	) -> Result<http::PolicyResponse, ProxyError> {
		self
			.apply(req)
			.map_err(|_| ProxyError::AuthorizationFailed)?;
		Ok(http::PolicyResponse::default())
	}
}

impl crate::store::BackendPolicyTrait for HTTPAuthorizationSet {
	async fn apply(
		&self,
		_client: &crate::proxy::httpproxy::PolicyClient,
		_log: &mut Option<&mut crate::telemetry::log::RequestLog>,
		req: &mut http::Request,
	) -> Result<http::PolicyResponse, ProxyError> {
		self
			.apply(req)
			.map_err(|_| ProxyError::AuthorizationFailed)?;
		Ok(http::PolicyResponse::default())
	}

	fn expressions(&self) -> impl Iterator<Item = &cel::Expression> {
		self.0.expressions()
	}
}
