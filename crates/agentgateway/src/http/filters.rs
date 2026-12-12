use crate::http::{PolicyResponse, Response};
use crate::proxy;
use crate::proxy::ProxyError;
use crate::store;
use crate::telemetry::log::RequestLog;
use crate::types::agent::SimpleBackendReference;
use crate::{apply, schema};

pub use agent_policy_filters::*;

impl store::ResponsePolicyTrait for HeaderModifier {
	async fn apply(
		&self,
		_log: &mut RequestLog,
		resp: &mut Response,
	) -> Result<PolicyResponse, ProxyError> {
		self
			.apply(resp.headers_mut())
			.map_err(proxy::ProxyError::from)?;
		Ok(PolicyResponse::default())
	}
}

#[apply(schema!)]
pub struct RequestMirror {
	/// Backend that receives mirrored request copies.
	pub backend: SimpleBackendReference,
	/// Fraction of matching requests to mirror, from 0.0 to 1.0.
	#[serde(deserialize_with = "de_mirror_percentage")]
	pub percentage: f64,
}

fn de_mirror_percentage<'de, D: serde::Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
	let percentage = <f64 as serde::Deserialize>::deserialize(d)?;
	if !(0.0..=1.0).contains(&percentage) {
		return Err(serde::de::Error::custom(format!(
			"requestMirror percentage must be between 0.0 and 1.0, got {percentage}"
		)));
	}
	Ok(percentage)
}
