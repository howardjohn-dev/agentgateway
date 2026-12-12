#[test]
fn test_de_backend_auth_accepts_each_shape() {
	use serde::de::IntoDeserializer;

	let parse = |v: serde_json::Value| -> super::LocalBackendAuth {
		super::de_backend_auth::<serde_json::Value>(v.into_deserializer())
			.unwrap()
			.unwrap()
	};

	let copilot_scalar = parse(serde_json::json!("copilot"));
	assert!(matches!(
		copilot_scalar.kind,
		Some(super::LocalBackendAuthKind::Copilot)
	));
	assert!(copilot_scalar.credentials.is_empty());

	let plain_key = parse(serde_json::json!({"key": "plain-secret"}));
	assert!(matches!(
		plain_key.kind,
		Some(super::LocalBackendAuthKind::Key { location: None, .. })
	));
	assert!(plain_key.credentials.is_empty());

	let full_key = parse(serde_json::json!({"key": {"value": "explicit-secret"}}));
	assert!(matches!(
		full_key.kind,
		Some(super::LocalBackendAuthKind::Key { .. })
	));
	assert!(full_key.credentials.is_empty());

	let expression_key = parse(serde_json::json!({"key": {"expression": "jwt.sub"}}));
	assert!(matches!(
		expression_key.kind,
		Some(super::LocalBackendAuthKind::Key {
			value: None,
			expression: Some(_),
			..
		})
	));

	let full_with_credentials = parse(serde_json::json!({
		"key": {"value": "explicit-secret"},
		"credentials": [{"location": {"header": {"name": "x-token"}}, "key": "tok"}],
	}));
	assert!(matches!(
		full_with_credentials.kind,
		Some(super::LocalBackendAuthKind::Key { .. })
	));
	assert_eq!(full_with_credentials.credentials.len(), 1);

	let plain_key_with_credentials = parse(serde_json::json!({
		"key": "plain-secret",
		"credentials": [{"location": {"header": {"name": "x-token"}}, "key": "tok"}],
	}));
	assert!(matches!(
		plain_key_with_credentials.kind,
		Some(super::LocalBackendAuthKind::Key { location: None, .. })
	));
	assert_eq!(plain_key_with_credentials.credentials.len(), 1);

	let credentials_only = parse(serde_json::json!({
		"credentials": [{"location": {"header": {"name": "x-token"}}, "key": "tok"}],
	}));
	assert!(credentials_only.kind.is_none());
	assert_eq!(credentials_only.credentials.len(), 1);
}

#[test]
fn test_de_backend_auth_rejects_unknown_fields() {
	use serde::de::IntoDeserializer;

	let cred = serde_json::json!([{"location": {"header": {"name": "x-token"}}, "key": "tok"}]);
	let location = serde_json::json!({"header": {"name": "x-api-key"}});
	for v in [
		serde_json::json!({"key": "main-key", "credentials": [], "credentails": []}),
		serde_json::json!({"key": "main-key", "credentials": cred, "credentails": cred}),
		serde_json::json!({"key": "main-key", "credentials": cred, "location": location}),
		serde_json::json!({"key": {"file": "/tmp/key"}, "credentials": cred, "location": location}),
		serde_json::json!({"credentials": cred, "credentails": cred}),
		serde_json::json!({"key": {"value": "main-key"}, "credentials": cred, "credentails": cred}),
		serde_json::json!({"key": "plain-secret", "credentails": cred}),
		serde_json::json!({"key": "plain-secret", "location": location}),
	] {
		let res = super::de_backend_auth::<serde_json::Value>(v.clone().into_deserializer());
		assert!(res.is_err(), "expected {v} to be rejected");
	}
}
