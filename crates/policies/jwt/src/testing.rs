use std::collections::HashSet;

use serde_json::json;

use super::{JWTValidationOptions, Jwt, Mode, Provider};

pub fn setup_test_jwt() -> (Jwt, &'static str, &'static str, &'static str) {
	setup_test_jwt_with_required_claims(JWTValidationOptions::default().required_claims)
}

pub(super) fn setup_test_jwt_with_required_claims(
	required_claims: HashSet<String>,
) -> (Jwt, &'static str, &'static str, &'static str) {
	let jwks = json!({
		"keys": [
			{
				"use": "sig",
				"kty": "EC",
				"kid": "XhO06x8JjWH1wwkWkyeEUxsooGEWoEdidEpwyd_hmuI",
				"crv": "P-256",
				"alg": "ES256",
				"x": "WM7udBHga09KxC5kxq6GhrZ9M3Y8S9ZThq_XxsOcDhk",
				"y": "xc7T4afkXmwjEbJMzQXCdQcU3PZKiLFlHl23GE1z4ug"
			}
		]
	});
	let jwks = serde_json::from_value(jwks).unwrap();

	let issuer = "https://example.com";
	let allowed_aud = "allowed-aud";
	let kid = "XhO06x8JjWH1wwkWkyeEUxsooGEWoEdidEpwyd_hmuI";

	let provider = Provider::from_jwks(
		jwks,
		issuer.to_string(),
		Some(vec![allowed_aud.to_string()]),
		JWTValidationOptions { required_claims },
	)
	.unwrap();

	(
		Jwt {
			mode: Mode::Strict,
			providers: vec![provider],
			location: agent_credentials::AuthorizationLocation::bearer_header(),
			preserve_token: false,
		},
		kid,
		issuer,
		allowed_aud,
	)
}

pub fn build_signed_token(kid: &str, iss: &str, aud: &str, exp: u64) -> String {
	build_signed_token_with_payload(kid, json!({ "iss": iss, "aud": aud, "exp": exp }))
}

pub fn build_signed_token_with_payload(kid: &str, payload: serde_json::Value) -> String {
	// Test key matching the P-256 public coordinates in the JWKS fixtures.
	const TEST_PRIVATE_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgltxBTVDLg7C6vE1T
7OtwJIZ/dpm8ygE2MBTjPCY3hgahRANCAARYzu50EeBrT0rELmTGroaGtn0zdjxL
1lOGr9fGw5wOGcXO0+Gn5F5sIxGyTM0FwnUHFNz2SoixZR5dtxhNc+Lo
-----END PRIVATE KEY-----
";
	agent_crypto::jwt::init();
	let header = jsonwebtoken::Header {
		alg: jsonwebtoken::Algorithm::ES256,
		kid: Some(kid.to_string()),
		..Default::default()
	};
	let key = jsonwebtoken::EncodingKey::from_ec_pem(TEST_PRIVATE_KEY_PEM.as_bytes()).unwrap();
	jsonwebtoken::encode(&header, &payload, &key).unwrap()
}
