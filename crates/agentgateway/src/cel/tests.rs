use http::Method;
use serde_json::json;

use super::*;
use crate::http::Body;

#[test]
fn custom_functions_eval_and_register_from_config() {
	fn eval(expr: &str) -> Result<serde_json::Value, Error> {
		let exec_serde = full_example_executor();
		let exec = exec_serde.as_executor();
		let exp = Expression::new_strict(expr)?;
		exec
			.eval(&exp)?
			.json()
			.map_err(|e| Error::Variable(format!("{e}")))
	}

	let config = crate::config::parse_config(
		r#"
config:
  customFunctions: |
    agwCustomHi() { "hi" }
    agwCustomAdd(a, b) { a + b }
    this.agwCustomMix(a, rest...) { this + a + rest[0] + rest[1] }
    agwCustomIsGet() { request.method == "GET" }
    agwCustomNestedIsGet() { agwCustomIsGet() }
    agwCustomFromConfig(name) { "hello " + name }
"#
		.to_string(),
		None,
	);
	if let Err(err) = config {
		assert!(
			err
				.to_string()
				.contains("custom CEL functions must be registered before CEL is used"),
			"unexpected custom function registration error: {err}"
		);
		return;
	}

	assert_eq!(eval("agwCustomHi()").unwrap(), json!("hi"));
	assert_eq!(eval("agwCustomAdd(2, 3)").unwrap(), json!(5));
	assert_eq!(
		eval(r#""a".agwCustomMix("b", "c", "d")"#).unwrap(),
		json!("abcd")
	);

	let exp = Expression::new_strict("agwCustomNestedIsGet()").unwrap();
	let mut cb = ContextBuilder::new();
	cb.register_expression(&exp);
	let mut req = ::http::Request::builder()
		.method(Method::GET)
		.body(Body::empty())
		.unwrap();
	assert!(cb.maybe_snapshot_request(&mut req, false).is_some());

	let exec = Executor::new_request(&req);
	assert_eq!(exec.eval(&exp).unwrap().json().unwrap(), json!(true));

	assert_eq!(
		eval(r#"agwCustomFromConfig("world")"#).unwrap(),
		json!("hello world")
	);

	let err = register_custom_functions("agwCustomTooLate() { true }").unwrap_err();
	assert!(
		err
			.to_string()
			.contains("custom CEL functions must be registered before CEL is used")
	);
}

#[tokio::test]
async fn request_body_expression_fails_when_body_read_fails() {
	let exp = Expression::new_strict("request.body").unwrap();
	let mut cb = ContextBuilder::new();
	cb.register_expression(&exp);
	let mut req = ::http::Request::builder()
		.method(Method::POST)
		.uri("http://example.com")
		.body(Body::from_stream(tokio_stream::iter([
			Ok("hel"),
			Err(std::io::Error::other("body stream broke")),
		])))
		.unwrap();

	let err =
		crate::proxy::ProxyError::from(cb.maybe_buffer_request_body(&mut req).await.unwrap_err());

	assert!(
		matches!(err, crate::proxy::ProxyError::RequestBodyReadFailed(_)),
		"expected RequestBodyReadFailed, got {err:?}"
	);
	assert_eq!(
		err.as_reason(),
		crate::proxy::ProxyResponseReason::RequestBodyReadFailed
	);
}
