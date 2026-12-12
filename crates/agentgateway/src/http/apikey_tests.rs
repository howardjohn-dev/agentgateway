use super::apikey::*;

#[tokio::test]
async fn test_apikey_sha256_extracts_and_strips() {
	let local: LocalAPIKeys = serde_json::from_value(serde_json::json!({
		"keys": [
			{
				"keyHash": "sha256:4C806362B613F7496ABF284146EFD31DA90E4B16169FE001841CA17290F427C4",
				"metadata": {"group": "eng"}
			},
			{
				"key": "plaintext-api-key",
				"metadata": {"group": "sales"}
			}
		],
		"mode": "strict"
	}))
	.expect("mixed API key config should deserialize");
	let auth = local.into();

	let mut req = ::http::Request::builder()
		.header(crate::http::header::AUTHORIZATION, "Bearer test-api-key")
		.body(crate::http::Body::empty())
		.unwrap();

	let _ = crate::test_helpers::test_policy(&auth, &mut req)
		.await
		.expect("hashed API key should validate");

	let claims = req
		.extensions()
		.get::<Claims>()
		.expect("claims should be inserted");
	assert_eq!(claims.metadata["group"], "eng");
	let expr = crate::cel::Expression::new_strict("apiKey.key.unredacted()").unwrap();
	assert_eq!(
		crate::cel::Executor::new_request(&req)
			.eval(&expr)
			.unwrap()
			.json()
			.unwrap(),
		serde_json::json!("test-api-key")
	);
	assert!(
		req
			.headers()
			.get(crate::http::header::AUTHORIZATION)
			.is_none()
	);

	let mut req = ::http::Request::builder()
		.header(
			crate::http::header::AUTHORIZATION,
			"Bearer plaintext-api-key",
		)
		.body(crate::http::Body::empty())
		.unwrap();

	let _ = crate::test_helpers::test_policy(&auth, &mut req)
		.await
		.expect("plaintext API key should validate");

	let claims = req
		.extensions()
		.get::<Claims>()
		.expect("claims should be inserted");
	assert_eq!(claims.metadata["group"], "sales");
	let expr = crate::cel::Expression::new_strict("apiKey.key.unredacted()").unwrap();
	assert_eq!(
		crate::cel::Executor::new_request(&req)
			.eval(&expr)
			.unwrap()
			.json()
			.unwrap(),
		serde_json::json!("plaintext-api-key")
	);
	assert!(
		req
			.headers()
			.get(crate::http::header::AUTHORIZATION)
			.is_none()
	);
}
