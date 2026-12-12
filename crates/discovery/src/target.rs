use std::path::PathBuf;

use agent_core::prelude::*;
use agent_core::serdes;
#[cfg(feature = "schema")]
use schemars::JsonSchema;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "String"))]
pub enum Target {
	Address(SocketAddr),
	Hostname(Strng, u16),
	/// Unix domain socket path (e.g., "unix:/path/to/socket")
	UnixSocket(PathBuf),
}

impl<'de> serde::Deserialize<'de> for Target {
	fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
	where
		D: serde::Deserializer<'de>,
	{
		serdes::de_parse(deserializer)
	}
}

impl serde::Serialize for Target {
	fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
	where
		S: serde::Serializer,
	{
		serializer.serialize_str(&self.to_string())
	}
}

impl From<(&str, u16)> for Target {
	fn from((host, port): (&str, u16)) -> Self {
		let ip = host
			.strip_prefix('[')
			.and_then(|h| h.strip_suffix(']'))
			.unwrap_or(host);
		match ip.parse::<IpAddr>() {
			Ok(target) => Target::Address(SocketAddr::new(target, port)),
			Err(_) => Target::Hostname(host.into(), port),
		}
	}
}

impl TryFrom<&str> for Target {
	type Error = anyhow::Error;

	fn try_from(hostport: &str) -> Result<Self, Self::Error> {
		// Check for unix socket prefix
		if let Some(path) = hostport.strip_prefix("unix:") {
			return Ok(Target::UnixSocket(PathBuf::from(path)));
		}
		// Handles bracketed IPv6 (e.g. [::1]:80), which a plain split on ':' cannot.
		if let Ok(addr) = hostport.parse::<SocketAddr>() {
			return Ok(Target::Address(addr));
		}
		let Some((host, port)) = hostport.split_once(":") else {
			anyhow::bail!("invalid host:port: {hostport}");
		};
		let port: u16 = port.parse()?;
		Ok((host, port).into())
	}
}

impl Display for Target {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Target::Address(addr) => write!(f, "{addr}"),
			Target::Hostname(hostname, port) => write!(f, "{hostname}:{port}"),
			Target::UnixSocket(path) => write!(f, "unix:{}", path.display()),
		}
	}
}

impl Target {
	pub fn hostport(&self) -> String {
		match self {
			Target::Address(addr) => addr.to_string(),
			Target::Hostname(hostname, port) => format!("{hostname}:{port}"),
			Target::UnixSocket(path) => path
				.file_name()
				.and_then(|os| os.to_str())
				.unwrap_or_default()
				.to_string(),
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn test_target_unix_socket_parse() {
		// Test parsing a Unix socket path
		let target = Target::try_from("unix:/var/run/test.sock").unwrap();
		assert!(
			matches!(target, Target::UnixSocket(ref path) if path == std::path::Path::new("/var/run/test.sock"))
		);
	}

	#[test]
	fn test_target_unix_socket_display() {
		// Test Display implementation for UnixSocket
		let target = Target::UnixSocket(PathBuf::from("/var/run/test.sock"));
		assert_eq!(target.to_string(), "unix:/var/run/test.sock");
	}

	#[test]
	fn test_target_unix_socket_roundtrip() {
		// Test that parsing and display are consistent
		let original = "unix:/tmp/my-socket.sock";
		let target = Target::try_from(original).unwrap();
		assert_eq!(target.to_string(), original);
	}

	#[test]
	fn test_target_address_still_works() {
		// Ensure regular host:port still works
		let target = Target::try_from("127.0.0.1:8080").unwrap();
		assert!(matches!(target, Target::Address(_)));
	}

	#[test]
	fn test_target_hostname_still_works() {
		// Ensure hostname:port still works
		let target = Target::try_from("example.com:443").unwrap();
		assert!(matches!(target, Target::Hostname(h, 443) if h.as_str() == "example.com"));
	}

	#[test]
	fn test_target_ipv6_roundtrip() {
		let target = Target::try_from("[::1]:8080").unwrap();
		assert!(matches!(target, Target::Address(addr) if addr.to_string() == "[::1]:8080"));
		let json = serde_json::to_value(&target).unwrap();
		let target: Target = serde_json::from_value(json).unwrap();
		assert_eq!(target.to_string(), "[::1]:8080");
	}

	#[test]
	fn test_target_from_bracketed_ipv6() {
		assert_eq!(
			Target::from(("[::1]", 80)),
			Target::Address("[::1]:80".parse().unwrap())
		);
	}

	#[test]
	fn test_target_deserializes_from_json_value() {
		let target: Target = serde_json::from_value(serde_json::json!("127.0.0.1:8080")).unwrap();
		assert!(matches!(target, Target::Address(addr) if addr.to_string() == "127.0.0.1:8080"));
	}
}
