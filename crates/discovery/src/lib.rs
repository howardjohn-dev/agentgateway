//! Workload and service discovery, endpoint selection and locality-aware load balancing.

pub mod loadbalancer;
pub mod store;
mod target;
pub mod types;

pub use target::Target;
