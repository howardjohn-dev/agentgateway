use std::num::NonZeroU16;

use agent_core::serdes::*;
use agent_core::strng;
use agent_core::strng::Strng;

#[apply(schema!)]
pub enum PathMatch {
	Exact(Strng),
	PathPrefix(Strng),
	Regex(
		#[serde(with = "serde_path_regex")]
		#[cfg_attr(feature = "schema", schemars(with = "String"))]
		regex::Regex,
	),
	Invalid,
}

const PATH_REGEX_PREFIX: &str = "^(?:";
const PATH_REGEX_SUFFIX: &str = ")$";

impl PathMatch {
	/// Compiles a path regex that must match the entire path.
	pub fn regex(pattern: &str) -> Result<regex::Regex, regex::Error> {
		// Validate the pattern on its own so it cannot escape the anchoring group.
		regex::Regex::new(pattern)?;
		regex::Regex::new(&format!("{PATH_REGEX_PREFIX}{pattern}{PATH_REGEX_SUFFIX}"))
	}

	/// Returns the user provided pattern of a regex built with [`PathMatch::regex`].
	pub fn regex_pattern(r: &regex::Regex) -> &str {
		r.as_str()
			.strip_prefix(PATH_REGEX_PREFIX)
			.and_then(|p| p.strip_suffix(PATH_REGEX_SUFFIX))
			.unwrap_or(r.as_str())
	}
}

mod serde_path_regex {
	use serde::{Deserialize, Deserializer, Serializer};

	use super::PathMatch;

	pub fn serialize<S: Serializer>(r: &regex::Regex, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_str(PathMatch::regex_pattern(r))
	}

	pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<regex::Regex, D::Error> {
		let pattern = String::deserialize(d)?;
		PathMatch::regex(&pattern).map_err(serde::de::Error::custom)
	}
}

#[apply(schema!)]
#[derive(Eq, PartialEq)]
pub enum HostRedirect {
	/// Replace the full authority, including host and optional port.
	Full(
		#[serde(serialize_with = "ser_display", deserialize_with = "de_parse")]
		#[cfg_attr(feature = "schema", schemars(with = "String"))]
		::http::uri::Authority,
	),
	/// Replace only the host and preserve the effective port.
	Host(
		#[serde(serialize_with = "ser_display", deserialize_with = "de_parse")]
		#[cfg_attr(feature = "schema", schemars(with = "String"))]
		::http::uri::Authority,
	),
	/// Replace only the port.
	Port(NonZeroU16),
	/// Use the selected backend host when possible.
	Auto,
	/// Leave the authority unchanged.
	None,
}

#[apply(schema!)]
#[derive(Eq, PartialEq, Copy)]
pub enum HostRedirectOverride {
	/// Use the selected backend host when possible.
	Auto,
	/// Leave the authority unchanged.
	None,
}

#[apply(schema!)]
#[derive(Eq, PartialEq)]
pub enum PathRedirect {
	/// Replace the full request path.
	Full(#[serde(deserialize_with = "de_redirect_path")] Strng),
	/// Replace only the matched path prefix.
	Prefix(#[serde(deserialize_with = "de_redirect_path")] Strng),
}

fn de_redirect_path<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Strng, D::Error> {
	let path = <std::borrow::Cow<'de, str> as serde::Deserialize>::deserialize(d)?;
	if !path.is_empty() && !path.starts_with('/') {
		return Err(serde::de::Error::custom(format!(
			"path {path:?} must start with '/'"
		)));
	}
	::http::uri::PathAndQuery::try_from(path.as_ref()).map_err(serde::de::Error::custom)?;
	Ok(strng::new(path))
}

/// Strips a path prefix using segment-aware matching per the Gateway API spec.
///
/// The prefix is matched at a path segment boundary: after stripping the prefix,
/// the remainder must either be empty or start with '/'. A trailing '/' in the
/// prefix is ignored (except for the root prefix "/").
///
/// Returns the remainder of the path after stripping the prefix, or None if the
/// path does not start with the given prefix at a segment boundary.
///
/// # Examples
/// ```ignore
/// assert_eq!(strip_path_prefix("/foo/bar", "/foo"), Some("/bar"));
/// assert_eq!(strip_path_prefix("/foo", "/foo"), Some(""));
/// assert_eq!(strip_path_prefix("/foo/", "/foo"), Some("/"));
/// assert_eq!(strip_path_prefix("/foobar", "/foo"), None);
/// assert_eq!(strip_path_prefix("/anything", "/"), Some("/anything"));
/// ```
pub fn strip_path_prefix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
	let prefix = prefix.trim_end_matches('/');
	let rest = path.strip_prefix(prefix)?;
	if prefix.is_empty() || rest.is_empty() || rest.starts_with('/') {
		Some(rest)
	} else {
		None
	}
}
