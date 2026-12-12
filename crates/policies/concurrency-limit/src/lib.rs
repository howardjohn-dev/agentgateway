//! In-flight request limits, counted per key on this proxy instance.
//!
//! A rate limit asks how many requests started in a window. This asks how many are running right
//! now: a slot is taken when the request is admitted and given back once its response body has
//! been sent, or when the client goes away. Keys are computed with CEL, so a limit can be per
//! caller, per model, or both. Counters are local to one proxy instance.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};

use agent_core::strng::{self, Strng};
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;

use agent_core::serdes::*;

define_schema_aliases!();

use agent_http::Request;
use agent_policy::{Expression, PolicyCel};
use tracing::debug;

#[derive(Debug, thiserror::Error)]
#[error("concurrency limit exceeded")]
pub struct Error {
	pub limit: u32,
	pub in_flight: u32,
}

impl agent_policy::PolicyError for Error {
	fn status(&self) -> agent_http::StatusCode {
		agent_http::StatusCode::TOO_MANY_REQUESTS
	}
}

#[derive(Debug, Default)]
struct Counters {
	/// Requests without a key: every request of a rule without a key, and requests whose key is
	/// empty or cannot be evaluated.
	shared: AtomicU32,
	/// One counter per key value. A key is removed once nothing is in flight for it, so the map
	/// never holds more keys than there are requests in flight. Created on the first keyed request,
	/// so a rule without a key never allocates its shards.
	keyed: OnceLock<DashMap<Strng, u32>>,
}

impl Counters {
	fn keyed(&self) -> &DashMap<Strng, u32> {
		self.keyed.get_or_init(DashMap::new)
	}
}

/// The counter a permit holds a slot in.
#[derive(Debug)]
enum Slot {
	Shared,
	Keyed(Strng),
}

/// A slot taken from a counter. The slot is returned when the permit is dropped.
#[derive(Debug)]
pub struct Permit {
	counters: Arc<Counters>,
	slot: Slot,
}

impl Drop for Permit {
	fn drop(&mut self) {
		match &self.slot {
			Slot::Shared => {
				self.counters.shared.fetch_sub(1, Ordering::Relaxed);
			},
			Slot::Keyed(key) => {
				// Decrement and remove under the same shard lock, so a concurrent take cannot see a
				// removed key with a stale count.
				if let Entry::Occupied(mut in_flight) = self.counters.keyed().entry(key.clone()) {
					if *in_flight.get() <= 1 {
						in_flight.remove();
					} else {
						*in_flight.get_mut() -= 1;
					}
				}
			},
		}
	}
}

/// Limits how many requests may be in flight at once for a key.
#[apply(schema!)]
pub struct ConcurrencyLimit {
	/// Maximum number of in-flight requests allowed per key. Requests over the limit are rejected
	/// with a 429.
	pub limit: u32,
	/// CEL expression selecting the counter, for example `jwt.sub` or
	/// `jwt.sub + "/" + llm.requestModel`. Each distinct value gets its own counter. Requests
	/// without a key, or whose key is empty or cannot be evaluated, share one counter.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub key: Option<Arc<Expression>>,
	#[serde(skip)]
	#[cfg_attr(feature = "schema", schemars(skip))]
	counters: Arc<Counters>,
}

impl ConcurrencyLimit {
	pub fn new(limit: u32, key: Option<Arc<Expression>>) -> Self {
		Self {
			limit,
			key,
			counters: Default::default(),
		}
	}

	pub fn expressions(&self) -> impl Iterator<Item = &Expression> {
		self.key.iter().map(|e| e.as_ref())
	}

	/// The key this request counts against, or `None` for the shared counter: when there is no
	/// key, or it is empty, or it does not evaluate to a string.
	fn evaluate_key(&self, cel: &dyn PolicyCel, req: &Request) -> Option<Strng> {
		let expr = self.key.as_ref()?;
		let value = cel.eval_request(expr, req);
		let key = value.as_ref().ok().and_then(|v| v.as_str().ok());
		let Some(key) = key.as_deref().filter(|k| !k.is_empty()) else {
			debug!(target: "agentgateway::http::concurrencylimit", expression = %expr.original_expression, "no concurrency key for this request; using the shared counter");
			return None;
		};
		Some(strng::new(key))
	}

	/// Take a slot for this request, or reject it.
	pub fn take(&self, cel: &dyn PolicyCel, req: &Request) -> Result<Permit, Error> {
		let limit = self.limit;
		let exceeded = |in_flight| Error { limit, in_flight };
		let slot = match self.evaluate_key(cel, req) {
			None => {
				self
					.counters
					.shared
					.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
						(n < limit).then_some(n + 1)
					})
					.map_err(exceeded)?;
				Slot::Shared
			},
			Some(key) => {
				match self.counters.keyed().entry(key.clone()) {
					Entry::Occupied(mut in_flight) => {
						let n = in_flight.get_mut();
						if *n >= limit {
							return Err(exceeded(*n));
						}
						*n += 1;
					},
					Entry::Vacant(_) if limit == 0 => return Err(exceeded(0)),
					Entry::Vacant(entry) => {
						entry.insert(1);
					},
				}
				Slot::Keyed(key)
			},
		};
		Ok(Permit {
			counters: self.counters.clone(),
			slot,
		})
	}

	#[cfg(test)]
	pub fn in_flight(&self, key: Option<&str>) -> u32 {
		match key {
			None => self.counters.shared.load(Ordering::Relaxed),
			Some(key) => self.counters.keyed().get(key).map(|n| *n).unwrap_or(0),
		}
	}
}

/// The concurrency limits of one policy; every one of them must admit the request.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(transparent)]
pub struct ConcurrencyLimits(pub Vec<ConcurrencyLimit>);

impl std::ops::Deref for ConcurrencyLimits {
	type Target = Vec<ConcurrencyLimit>;

	fn deref(&self) -> &Self::Target {
		&self.0
	}
}

impl agent_policy::RequestPolicy for ConcurrencyLimits {
	type ResponseState = Vec<Permit>;
	type Error = Error;

	async fn apply(
		&self,
		ctx: agent_policy::PolicyContext<'_>,
		req: &mut agent_http::Request,
	) -> Result<agent_policy::RequestAction<Self::ResponseState>, Self::Error> {
		// Take every slot before keeping any: if one rule rejects, the slots already taken are
		// dropped, and so released, right here.
		let permits = self
			.iter()
			.map(|limit| limit.take(ctx.cel, req))
			.collect::<Result<Vec<_>, _>>()?;
		Ok(agent_policy::RequestAction::with_response_state(permits))
	}

	fn expressions(&self) -> impl Iterator<Item = &Expression> {
		self.iter().flat_map(|l| l.expressions())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn acquire(limit: &ConcurrencyLimit, req: &agent_http::Request) -> Result<Permit, Error> {
		limit.take(&agent_policy::testing::JsonCel::default(), req)
	}

	fn request(user: &str) -> agent_http::Request {
		::http::Request::builder()
			.uri("http://localhost/v1/chat/completions")
			.header("x-user", user)
			.body(agent_http::Body::empty())
			.unwrap()
	}

	fn keyed(limit: u32, key: &str) -> ConcurrencyLimit {
		ConcurrencyLimit::new(limit, Some(Arc::new(Expression::new_strict(key).unwrap())))
	}

	#[test]
	fn slots_are_counted_per_key_and_released_on_drop() {
		let limit = keyed(1, r#"request.headers["x-user"]"#);
		let alice = request("alice");
		let bob = request("bob");
		let first = acquire(&limit, &alice).unwrap();
		assert_eq!(limit.in_flight(Some("alice")), 1);
		let err = acquire(&limit, &alice).unwrap_err();
		assert!(matches!(
			err,
			Error {
				limit: 1,
				in_flight: 1
			}
		));
		let other = acquire(&limit, &bob).unwrap();
		assert_eq!(limit.in_flight(Some("bob")), 1);
		drop(first);
		assert_eq!(limit.in_flight(Some("alice")), 0);
		assert!(limit.counters.keyed().get("alice").is_none());
		acquire(&limit, &alice).unwrap();
		drop(other);
		assert!(limit.counters.keyed().is_empty());
	}

	#[test]
	fn a_rule_without_a_key_counts_on_the_shared_counter() {
		let limit = ConcurrencyLimit::new(1, None);
		let held = acquire(&limit, &request("alice")).unwrap();
		assert_eq!(limit.in_flight(None), 1);
		assert!(acquire(&limit, &request("bob")).is_err());
		drop(held);
		assert_eq!(limit.in_flight(None), 0);
		acquire(&limit, &request("bob")).unwrap();
		assert!(limit.counters.keyed.get().is_none());
	}

	#[test]
	fn missing_or_empty_keys_share_one_counter() {
		let limit = keyed(1, r#"request.headers["x-user"]"#);
		let missing = ::http::Request::builder()
			.uri("http://localhost/")
			.body(agent_http::Body::empty())
			.unwrap();
		let _held = acquire(&limit, &missing).unwrap();
		assert_eq!(limit.in_flight(None), 1);
		// An empty key is a missing key, not a key of its own.
		assert!(acquire(&limit, &request("")).is_err());
		assert!(limit.counters.keyed().is_empty());
		// Requests with a key are unaffected.
		acquire(&limit, &request("alice")).unwrap();
	}

	#[test]
	fn a_zero_limit_admits_nothing() {
		let limit = keyed(0, r#"request.headers["x-user"]"#);
		assert!(acquire(&limit, &request("alice")).is_err());
		assert!(limit.counters.keyed().is_empty());
		assert!(acquire(&ConcurrencyLimit::new(0, None), &request("alice")).is_err());
	}
}
