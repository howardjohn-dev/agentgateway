use agent_core::serdes::*;

define_schema_aliases!();

use tracing::{debug, trace, warn};

#[derive(Debug, thiserror::Error)]
pub enum Error {
	#[error("request body buffering failed: {0}")]
	Request(anyhow::Error),
	#[error("response body buffering failed: {0}")]
	Response(anyhow::Error),
}

impl agent_policy::PolicyError for Error {
	fn status(&self) -> agent_http::StatusCode {
		match self {
			Self::Request(_) => agent_http::StatusCode::PAYLOAD_TOO_LARGE,
			Self::Response(_) => agent_http::StatusCode::BAD_GATEWAY,
		}
	}
	fn external_message(&self) -> std::borrow::Cow<'static, str> {
		match self {
			Self::Request(_) => "request body too large",
			Self::Response(_) => "upstream response too large",
		}
		.into()
	}
}

#[cfg(test)]
#[path = "buffer_tests.rs"]
mod buffer_tests;

#[apply(schema!)]
#[derive(Default, Copy, PartialEq, Eq)]
pub enum FailureMode {
	// Return error if body is larger than maxBytes.
	#[default]
	FailClosed,
	// Continue streaming if body is larger than maxBytes.
	FailOpen,
}

#[apply(schema!)]
#[derive(Default)]
pub struct BufferBody {
	/// Maximum body size to buffer in bytes.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub max_bytes: Option<usize>,
	/// Behavior when the body exceeds maxBytes: failClosed (reject) or failOpen (continue).
	#[serde(default)]
	pub failure_mode: FailureMode,
}

#[apply(schema!)]
pub struct Buffer {
	/// Buffer incoming request bodies before forwarding.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub request: Option<BufferBody>,
	/// Buffer upstream response bodies before sending them to the client.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub response: Option<BufferBody>,
}

impl Buffer {
	/// Applies request body buffering before forwarding.
	/// No-op when buffering is disabled or for upgrade requests (whose "body" only exists
	/// post-handshake as the upgraded byte stream).
	pub async fn apply_to_request(&self, req: &mut agent_http::Request) -> Result<(), Error> {
		let Some(request) = self.request.as_ref() else {
			trace!(target: "agentgateway::http::buffer", "request buffering disabled");
			return Ok(());
		};
		if req.headers().contains_key(::http::header::UPGRADE) {
			debug!(target: "agentgateway::http::buffer", "skipping request buffer for upgrade request");
			return Ok(());
		}

		let limit = request
			.max_bytes
			.unwrap_or_else(|| agent_http::buffer_limit(req));
		match buffer_body(req.body_mut(), limit, request.failure_mode).await {
			Ok(()) => {},
			Err(e) => {
				warn!(target: "agentgateway::http::buffer", limit, error = %e, "failed to buffer request body");
				return Err(Error::Request(e));
			},
		}
		// Explicit policy limits override the request's default.
		if let Some(limit) = request.max_bytes {
			req
				.extensions_mut()
				.insert(agent_http::BufferLimit::new(limit));
		}
		Ok(())
	}

	/// Applies response body buffering before sending it to the client.
	/// No-op when buffering is disabled or for protocol-switching (101) responses whose
	/// "body" is the upgraded byte stream.
	pub async fn apply_to_response(&self, resp: &mut agent_http::Response) -> Result<(), Error> {
		let Some(response) = self.response.as_ref() else {
			trace!(target: "agentgateway::http::buffer", "response buffering disabled");
			return Ok(());
		};
		if resp.status() == ::http::StatusCode::SWITCHING_PROTOCOLS {
			debug!(target: "agentgateway::http::buffer", "skipping response buffer for protocol-switching response");
			return Ok(());
		}

		let limit = response
			.max_bytes
			.unwrap_or_else(|| agent_http::response_buffer_limit(resp));
		match buffer_body(resp.body_mut(), limit, response.failure_mode).await {
			Ok(()) => {},
			Err(e) => {
				warn!(target: "agentgateway::http::buffer", limit, error = %e, "failed to buffer response body");
				return Err(Error::Response(e));
			},
		}
		resp
			.extensions_mut()
			.insert(agent_http::BufferLimit::new(limit));

		Ok(())
	}
}

// Buffers `body` up to `limit`, picking what to do on overflow.
//
// `FailClosed` fails (so the caller can send a 413/502) if the body is bigger than `limit`.
// `FailOpen` buffers up to `limit` and streams the rest.
async fn buffer_body(
	body: &mut agent_http::Body,
	limit: usize,
	failure_mode: FailureMode,
) -> anyhow::Result<()> {
	if failure_mode == FailureMode::FailOpen && limit == 0 {
		return Ok(());
	}
	match body.inspect(limit).await? {
		agent_http::BodyInspection::Complete(body) => {
			debug!(target: "agentgateway::http::buffer", b = body.len(), "buffered body");
			Ok(())
		},
		agent_http::BodyInspection::Partial(_) if failure_mode == FailureMode::FailClosed => {
			anyhow::bail!("body exceeds buffer limit of {limit} bytes")
		},
		agent_http::BodyInspection::Partial(_) => {
			debug!(target: "agentgateway::http::buffer", limit, "buffered up to limit, streaming the rest");
			Ok(())
		},
	}
}

impl agent_policy::RequestPolicy for Buffer {
	type ResponseState = std::convert::Infallible;
	type Error = Error;

	async fn apply(
		&self,
		_ctx: agent_policy::PolicyContext<'_>,
		req: &mut agent_http::Request,
	) -> Result<agent_policy::RequestAction<Self::ResponseState>, Self::Error> {
		self.apply_to_request(req).await?;
		Ok(Default::default())
	}
}
