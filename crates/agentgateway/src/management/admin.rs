use std::fmt;

use agent_http::Body;
use axum::Router;
use tower::ServiceExt;

#[derive(Clone)]
pub struct AdminService(pub Router);

impl fmt::Debug for AdminService {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("AdminService").finish_non_exhaustive()
	}
}

impl AdminService {
	pub async fn handle(&self, req: agent_http::Request) -> agent_http::Response {
		self
			.0
			.clone()
			.oneshot(req.map(Body::into_boxed))
			.await
			.unwrap_or_else(|never| match never {})
			.map(Body::new)
	}
}
