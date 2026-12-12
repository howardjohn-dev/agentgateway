use super::basicauth::{BasicAuthentication, Claims, Mode};
use crate::http::auth::AuthorizationLocation;

fn create_test_htpasswd() -> String {
	r#"testuser:$2y$05$rhjrEU0aFts7v/4WVz20uOlkI3eekXwvBRV6Q3TcYX46DhOhC42au
admin:$apr1$Q/5qL8KZ$IZqKxM0kZQPsQqH9Lp9bL.
	"#
	.to_string()
}

fn proxy_authorization_location() -> AuthorizationLocation {
	AuthorizationLocation::Header {
		name: ::http::header::PROXY_AUTHORIZATION,
		prefix: Some("Basic ".into()),
	}
}

/// A forward proxy reading `Proxy-Authorization` must challenge with 407 + `Proxy-Authenticate`,
/// otherwise browsers will not prompt for credentials or retry.
#[tokio::test]
async fn test_proxy_authorization_missing_returns_407() {
	let auth = BasicAuthentication::new(
		&create_test_htpasswd(),
		Some("proxy".to_string()),
		Mode::Strict,
		proxy_authorization_location(),
	);

	let mut req = ::http::Request::builder()
		.method(::http::Method::CONNECT)
		.uri("example.com:443")
		.body(crate::http::Body::empty())
		.unwrap();

	let err = crate::test_helpers::test_policy(&auth, &mut req)
		.await
		.expect_err("should reject");
	let resp = err.into_response_with_grpc(false);
	assert_eq!(
		resp.status(),
		::http::StatusCode::PROXY_AUTHENTICATION_REQUIRED
	);
	assert_eq!(
		resp
			.headers()
			.get(::http::header::PROXY_AUTHENTICATE)
			.unwrap(),
		"Basic realm=\"proxy\""
	);
	assert!(
		resp
			.headers()
			.get(::http::header::WWW_AUTHENTICATE)
			.is_none()
	);
}

#[tokio::test]
async fn test_proxy_authorization_invalid_returns_407() {
	let auth = BasicAuthentication::new(
		&create_test_htpasswd(),
		None,
		Mode::Strict,
		proxy_authorization_location(),
	);

	let mut req = ::http::Request::builder()
		.method(::http::Method::CONNECT)
		.uri("example.com:443")
		// testuser:wrongpass
		.header("Proxy-Authorization", "Basic dGVzdHVzZXI6d3JvbmdwYXNz")
		.body(crate::http::Body::empty())
		.unwrap();

	let err = crate::test_helpers::test_policy(&auth, &mut req)
		.await
		.expect_err("should reject");
	let resp = err.into_response_with_grpc(false);
	assert_eq!(
		resp.status(),
		::http::StatusCode::PROXY_AUTHENTICATION_REQUIRED
	);
	assert_eq!(
		resp
			.headers()
			.get(::http::header::PROXY_AUTHENTICATE)
			.unwrap(),
		"Basic realm=\"Restricted\""
	);
}

#[tokio::test]
async fn test_proxy_authorization_valid_credentials() {
	let auth = BasicAuthentication::new(
		&create_test_htpasswd(),
		None,
		Mode::Strict,
		proxy_authorization_location(),
	);

	let mut req = ::http::Request::builder()
		.method(::http::Method::CONNECT)
		.uri("example.com:443")
		// testuser:test123
		.header("Proxy-Authorization", "Basic dGVzdHVzZXI6dGVzdDEyMw==")
		.body(crate::http::Body::empty())
		.unwrap();

	let _ = crate::test_helpers::test_policy(&auth, &mut req)
		.await
		.expect("basic auth should validate");
	assert!(req.extensions().get::<Claims>().is_some());
	// The credential is consumed by the policy and must not survive into the upstream request.
	assert!(
		req
			.headers()
			.get(::http::header::PROXY_AUTHORIZATION)
			.is_none()
	);
}

/// Ordinary API requests must keep the existing 401 + `WWW-Authenticate` behavior.
#[tokio::test]
async fn test_ordinary_request_still_returns_401() {
	let auth = BasicAuthentication::new(
		&create_test_htpasswd(),
		None,
		Mode::Strict,
		AuthorizationLocation::basic_header(),
	);

	let mut req = ::http::Request::builder()
		.uri("http://example.com")
		.body(crate::http::Body::empty())
		.unwrap();

	let err = crate::test_helpers::test_policy(&auth, &mut req)
		.await
		.expect_err("should reject");
	let resp = err.into_response_with_grpc(false);
	assert_eq!(resp.status(), ::http::StatusCode::UNAUTHORIZED);
	assert_eq!(
		resp
			.headers()
			.get(::http::header::WWW_AUTHENTICATE)
			.unwrap(),
		"Basic realm=\"Restricted\""
	);
	assert!(
		resp
			.headers()
			.get(::http::header::PROXY_AUTHENTICATE)
			.is_none()
	);
}
