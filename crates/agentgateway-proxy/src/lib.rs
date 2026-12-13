//! Listener lifecycle, route selection, and HTTP request handling.

#![allow(clippy::result_large_err)]
#![cfg_attr(all(test, target_os = "macos"), allow(linker_messages))]

mod gateway;
mod httpproxy;

pub use gateway::Gateway;
#[cfg(any(test, feature = "test-helpers"))]
pub mod proxymock;

#[cfg(test)]
mod localratelimit_tests;

#[cfg(test)]
mod concurrencylimit_tests;

#[cfg(all(test, unix))]
mod spiffe_tests;

#[cfg(test)]
mod llm_tests;

#[cfg(test)]
mod substrate_tests;

#[cfg(test)]
mod ext_proc_tests;

#[cfg(test)]
mod mcp_tests;
