//! Gateway startup, local configuration, and the management API.
//! Keeping these together lets server changes reuse the compiled proxy and its unit tests.

#![allow(clippy::result_large_err)]

pub mod admin;
pub mod app;
pub mod config_store;
pub mod import;
pub mod local;
pub mod state_manager;
mod ui;
