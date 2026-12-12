mod arc;
pub mod assertions;
pub mod bow;
pub mod copy;
pub mod drain;
pub mod durfmt;
pub mod env;
mod error;
pub use error::ErrorContext;
pub mod metrics;
pub mod prelude;
pub mod read_guard;
pub mod readiness;
pub mod responsechannel;
pub mod serdes;
pub mod signal;
pub mod strng;
pub mod telemetry;
pub mod test_helpers;
pub mod timestamp;
mod tokio_metrics;
pub mod version;
pub use timestamp::Timestamp;

#[derive(Debug, Clone)]
pub struct TCPConnectionInfo {
	pub peer_addr: std::net::SocketAddr,
	pub local_addr: std::net::SocketAddr,
	pub start: std::time::Instant,
	/// Original TCP peer address before PROXY protocol parsing.
	/// For PROXY protocol connections, this is ztunnel's address (useful for debugging).
	/// For regular connections, this is None.
	pub raw_peer_addr: Option<std::net::SocketAddr>,
}
