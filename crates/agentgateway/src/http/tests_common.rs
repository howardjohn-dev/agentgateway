pub use agent_http::tests_common::*;

#[macro_export]
macro_rules! read_body {
	($body:expr) => {
		$crate::http::tests_common::read_body_for_test($body).await
	};
}
