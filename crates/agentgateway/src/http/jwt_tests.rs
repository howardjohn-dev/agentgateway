use super::jwt::testing::{build_signed_token, setup_test_jwt};
use super::jwt::{Jwt, Mode, TokenError};

// RFC 6750 §3: a request with no credentials is challenged, but without an error code.
#[test]
fn test_missing_token_response_has_bare_bearer_challenge() {
	let jwt = Jwt::from_providers(
		Vec::new(),
		Mode::Strict,
		agent_credentials::AuthorizationLocation::bearer_header(),
		false,
	);

	let mut req = agent_http::Request::new(agent_http::Body::empty());

	let err = jwt
		.authenticate(&mut req, &crate::proxy::policy_host::GatewayCel, |_| {})
		.expect_err("strict mode should reject a request without a token");
	let resp = crate::proxy::ProxyError::JwtAuthenticationFailure(err).into_response_with_grpc(false);

	assert_eq!(resp.status(), ::http::StatusCode::UNAUTHORIZED);
	assert_eq!(
		resp
			.headers()
			.get(::http::header::WWW_AUTHENTICATE)
			.unwrap(),
		"Bearer"
	);
}

// RFC 6750 §3.1: a rejected token is reported as `invalid_token` so clients know to refresh.
#[test]
pub fn test_expired_token_response_reports_invalid_token() {
	use std::time::{SystemTime, UNIX_EPOCH};

	let (jwt, kid, issuer, allowed_aud) = setup_test_jwt();
	let now = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.unwrap()
		.as_secs();
	let expired = build_signed_token(kid, issuer, allowed_aud, now - 100_000);

	let err = jwt
		.validate_claims(&expired)
		.expect_err("an expired token should be rejected");
	assert!(matches!(err, TokenError::Invalid(_)));
	let resp = crate::proxy::ProxyError::JwtAuthenticationFailure(err).into_response_with_grpc(false);

	assert_eq!(resp.status(), ::http::StatusCode::UNAUTHORIZED);
	assert_eq!(
		resp
			.headers()
			.get(::http::header::WWW_AUTHENTICATE)
			.unwrap(),
		r#"Bearer error="invalid_token", error_description="The bearer token has expired""#
	);
}
