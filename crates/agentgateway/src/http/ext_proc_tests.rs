use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use ::http::{Method, Request};
use http_body::Frame;
use protos::envoy::service::ext_proc::v3::{ProcessingMode, processing_mode, processing_response};
use tokio::sync::mpsc;

use crate::cel::Expression;
use crate::http::ext_proc::proto::ProcessingResponse;
use crate::http::ext_proc::{ExtProcDynamicMetadata, proto};
use crate::http::{Body, ext_proc};
use crate::*;

// Processing-option decoding and default behavior.
mod processing_option_defaults {
	use super::*;

	#[test]
	fn mode_state_forces_trailers_send_for_full_duplex() {
		let processing_options = ext_proc::ProcessingOptions {
			request_body_mode: ext_proc::BodySendMode::FullDuplexStreamed,
			response_body_mode: ext_proc::BodySendMode::FullDuplexStreamed,
			request_trailer_mode: ext_proc::TrailerSendMode::Skip,
			response_trailer_mode: ext_proc::TrailerSendMode::Skip,
			..Default::default()
		};

		let mode_state = super::super::ModeStateMachine::from(processing_options);

		assert!(matches!(
			mode_state.request_trailer_mode,
			ext_proc::TrailerSendMode::Send
		));
		assert!(matches!(
			mode_state.response_trailer_mode,
			ext_proc::TrailerSendMode::Send
		));
	}

	#[test]
	fn mode_override_to_full_duplex_forces_corresponding_trailers_send() {
		let processing_options = ext_proc::ProcessingOptions {
			request_body_mode: ext_proc::BodySendMode::None,
			response_body_mode: ext_proc::BodySendMode::None,
			request_trailer_mode: ext_proc::TrailerSendMode::Skip,
			response_trailer_mode: ext_proc::TrailerSendMode::Skip,
			..Default::default()
		};
		let mut mode_state = super::super::ModeStateMachine::from(processing_options);

		mode_state.apply_envoy_mode_override(
			super::super::HeaderPhase::Request,
			&ProcessingMode {
				request_body_mode: processing_mode::BodySendMode::FullDuplexStreamed as i32,
				response_body_mode: processing_mode::BodySendMode::FullDuplexStreamed as i32,
				..Default::default()
			},
		);

		assert!(matches!(
			mode_state.request_trailer_mode,
			ext_proc::TrailerSendMode::Send
		));
		assert!(matches!(
			mode_state.response_trailer_mode,
			ext_proc::TrailerSendMode::Send
		));
	}
}

mod dynamic_metadata_flow {
	use super::*;
	#[tokio::test]
	async fn response_dynamic_metadata_is_attached_to_response_extensions() {
		use prost_wkt_types::value::Kind;
		use prost_wkt_types::{Struct, Value};

		let metadata = Struct {
			fields: [
				(
					"auth_user".to_string(),
					Value {
						kind: Some(Kind::StringValue("test-user".to_string())),
					},
				),
				(
					"is_admin".to_string(),
					Value {
						kind: Some(Kind::BoolValue(true)),
					},
				),
			]
			.into(),
		};
		let presp = ProcessingResponse {
			response: Some(processing_response::Response::ResponseHeaders(
				proto::HeadersResponse { response: None },
			)),
			dynamic_metadata: Some(metadata),
			..Default::default()
		};
		let mut resp = http::Response::new(Body::empty());
		let (mut tx_chunk, _rx_chunk) = mpsc::channel(1);
		let response_trailers = Mutex::new(None);

		let (headers_done, eos) = super::super::handle_response_for_response_mutation(
			false,
			true,
			false,
			Some(&mut resp),
			&mut tx_chunk,
			&response_trailers,
			presp,
		)
		.await
		.expect("response mutation should succeed");

		assert!(headers_done);
		assert!(!eos);
		let metadata = resp
			.extensions()
			.get::<ExtProcDynamicMetadata>()
			.expect("response dynamic metadata should be attached to response extensions");
		assert_eq!(metadata.0.get("auth_user").unwrap(), "test-user");
		assert_eq!(metadata.0.get("is_admin").unwrap(), true);
	}

	#[tokio::test]
	async fn unmatched_response_trailers_ack_does_not_end_response_flow() {
		let presp = ProcessingResponse {
			response: Some(processing_response::Response::ResponseTrailers(
				proto::TrailersResponse::default(),
			)),
			..Default::default()
		};
		let mut tx_chunk = mpsc::channel(1).0;
		let response_trailers = Mutex::new(None);

		let (headers_done, eos) = super::super::handle_response_for_response_mutation(
			true,
			false,
			false,
			None,
			&mut tx_chunk,
			&response_trailers,
			presp,
		)
		.await
		.expect("unmatched trailers ACK should be ignored");

		assert!(!headers_done);
		assert!(!eos);
	}
}
mod header_mutations {
	use super::*;
	#[test]
	fn test_req_to_header_map() {
		let req = Request::builder()
			.header("host", "foo.com")
			.header("content-type", "application/json")
			.uri("/path?query=param")
			.method("GET")
			.body(http::Body::empty())
			.unwrap();
		let headers = super::super::req_to_header_map(&req).unwrap();
		// 2 regular headers, 4 pseudo headers (method, scheme, authority, path)
		assert_eq!(headers.headers.len(), 6);
	}
}
// Dynamic metadata container and extraction unit tests.
mod dynamic_metadata_extraction {
	use super::*;

	#[test]
	fn test_dynamic_metadata_extraction() {
		let mut metadata = ExtProcDynamicMetadata::default();

		metadata
			.0
			.insert("user_id".to_string(), serde_json::json!("12345"));
		metadata
			.0
			.insert("role".to_string(), serde_json::json!("admin"));
		assert_eq!(metadata.0.get("user_id").unwrap(), "12345");
		assert_eq!(metadata.0.get("role").unwrap(), "admin");
	}

	mod extract_dynamic_metadata_tests {
		use std::collections::HashMap;

		use prost_wkt_types::value::Kind;
		use prost_wkt_types::{Struct, Value};

		use super::super::super::extract_dynamic_metadata;
		use super::*;

		#[test]
		fn test_extract_creates_extension() {
			let metadata = Struct {
				fields: [(
					"user_id".to_string(),
					Value {
						kind: Some(Kind::StringValue("12345".to_string())),
					},
				)]
				.into(),
			};
			let mut req = ::http::Request::builder()
				.uri("http://test.com")
				.body(Body::empty())
				.unwrap();

			extract_dynamic_metadata(&mut req, &metadata).unwrap();

			let extracted = req
				.extensions()
				.get::<ExtProcDynamicMetadata>()
				.expect("metadata should be in extensions");
			assert_eq!(
				extracted.0.get("user_id"),
				Some(&serde_json::json!("12345"))
			);
		}

		#[test]
		fn test_extract_merges_with_existing() {
			let mut req = ::http::Request::builder()
				.uri("http://test.com")
				.body(Body::empty())
				.unwrap();

			let existing = ExtProcDynamicMetadata(
				[("existing".to_string(), serde_json::json!("value"))]
					.into_iter()
					.collect(),
			);
			req.extensions_mut().insert(existing);

			let metadata = Struct {
				fields: [(
					"new_key".to_string(),
					Value {
						kind: Some(Kind::StringValue("new_value".to_string())),
					},
				)]
				.into(),
			};
			extract_dynamic_metadata(&mut req, &metadata).unwrap();

			let extracted = req.extensions().get::<ExtProcDynamicMetadata>().unwrap();
			assert_eq!(extracted.0.len(), 2);
			assert_eq!(
				extracted.0.get("existing"),
				Some(&serde_json::json!("value"))
			);
			assert_eq!(
				extracted.0.get("new_key"),
				Some(&serde_json::json!("new_value"))
			);
		}

		#[test]
		fn test_extract_overwrites_existing_keys() {
			let mut req = ::http::Request::builder()
				.uri("http://test.com")
				.body(Body::empty())
				.unwrap();

			let existing = ExtProcDynamicMetadata(
				[("key".to_string(), serde_json::json!("old_value"))]
					.into_iter()
					.collect(),
			);
			req.extensions_mut().insert(existing);

			let metadata = Struct {
				fields: [(
					"key".to_string(),
					Value {
						kind: Some(Kind::StringValue("new_value".to_string())),
					},
				)]
				.into(),
			};
			extract_dynamic_metadata(&mut req, &metadata).unwrap();

			let extracted = req.extensions().get::<ExtProcDynamicMetadata>().unwrap();
			assert_eq!(extracted.0.len(), 1);
			assert_eq!(
				extracted.0.get("key"),
				Some(&serde_json::json!("new_value"))
			);
		}

		#[test]
		fn test_extract_empty_metadata_no_extension() {
			let metadata = Struct {
				fields: HashMap::new(),
			};
			let mut req = ::http::Request::builder()
				.uri("http://test.com")
				.body(Body::empty())
				.unwrap();

			extract_dynamic_metadata(&mut req, &metadata).unwrap();

			assert!(req.extensions().get::<ExtProcDynamicMetadata>().is_none());
		}

		#[test]
		fn test_extract_string_and_bool_values() {
			let metadata = Struct {
				fields: [
					(
						"string_val".to_string(),
						Value {
							kind: Some(Kind::StringValue("hello".to_string())),
						},
					),
					(
						"bool_true".to_string(),
						Value {
							kind: Some(Kind::BoolValue(true)),
						},
					),
					(
						"bool_false".to_string(),
						Value {
							kind: Some(Kind::BoolValue(false)),
						},
					),
				]
				.into(),
			};

			let mut req = ::http::Request::builder()
				.uri("http://test.com")
				.body(Body::empty())
				.unwrap();

			extract_dynamic_metadata(&mut req, &metadata).unwrap();

			let extracted = req.extensions().get::<ExtProcDynamicMetadata>().unwrap();

			assert_eq!(extracted.0.len(), 3);
			assert_eq!(
				extracted.0.get("string_val"),
				Some(&serde_json::json!("hello"))
			);
			assert_eq!(extracted.0.get("bool_true"), Some(&serde_json::json!(true)));
			assert_eq!(
				extracted.0.get("bool_false"),
				Some(&serde_json::json!(false))
			);
		}

		#[test]
		fn test_extract_multiple_calls_accumulate() {
			let mut req = ::http::Request::builder()
				.uri("http://test.com")
				.body(Body::empty())
				.unwrap();

			let metadata1 = Struct {
				fields: [(
					"key1".to_string(),
					Value {
						kind: Some(Kind::StringValue("value1".to_string())),
					},
				)]
				.into(),
			};
			extract_dynamic_metadata(&mut req, &metadata1).unwrap();

			let metadata2 = Struct {
				fields: [(
					"key2".to_string(),
					Value {
						kind: Some(Kind::BoolValue(true)),
					},
				)]
				.into(),
			};
			extract_dynamic_metadata(&mut req, &metadata2).unwrap();

			let extracted = req.extensions().get::<ExtProcDynamicMetadata>().unwrap();
			assert_eq!(extracted.0.len(), 2);
			assert_eq!(extracted.0.get("key1"), Some(&serde_json::json!("value1")));
			assert_eq!(extracted.0.get("key2"), Some(&serde_json::json!(true)));
		}
	}
}

mod body_streaming_and_trailers {
	use super::*;
	#[tokio::test]
	async fn handle_body_stream_skips_trailers_when_send_trailers_is_false() {
		let mut trailers = ::http::HeaderMap::new();
		trailers.insert("x-test-trailer", "value".parse().unwrap());
		let frames = tokio_stream::iter(vec![
			Ok::<Frame<bytes::Bytes>, Infallible>(Frame::data(bytes::Bytes::from_static(b"hello"))),
			Ok::<Frame<bytes::Bytes>, Infallible>(Frame::trailers(trailers)),
		]);
		let body = Body::new(http_body_util::StreamBody::new(frames));

		let (tx, mut rx) = mpsc::channel(8);
		super::super::ExtProcInstance::handle_body_stream(
			None,
			body,
			tx,
			super::super::BodyStreamDirection::Request,
			false,
			None,
			super::super::FirstExtProcMessage::default(),
		)
		.await;

		let mut saw_trailers = false;
		while let Some(req) = rx.recv().await {
			if matches!(
				req.request,
				Some(proto::processing_request::Request::RequestTrailers(_))
			) {
				saw_trailers = true;
			}
		}
		assert!(!saw_trailers);
	}

	#[tokio::test]
	async fn handle_body_stream_sends_trailers_when_send_trailers_is_true() {
		let mut trailers = ::http::HeaderMap::new();
		trailers.insert("x-test-trailer", "value".parse().unwrap());
		let frames = tokio_stream::iter(vec![
			Ok::<Frame<bytes::Bytes>, Infallible>(Frame::data(bytes::Bytes::from_static(b"hello"))),
			Ok::<Frame<bytes::Bytes>, Infallible>(Frame::trailers(trailers.clone())),
		]);
		let body = Body::new(http_body_util::StreamBody::new(frames));

		let (tx, mut rx) = mpsc::channel(8);
		super::super::ExtProcInstance::handle_body_stream(
			None,
			body,
			tx,
			super::super::BodyStreamDirection::Request,
			true,
			None,
			super::super::FirstExtProcMessage::default(),
		)
		.await;

		let mut saw_expected_trailer = false;
		let mut saw_body_after_trailers = false;
		let mut saw_non_terminal_body = false;
		while let Some(req) = rx.recv().await {
			match req.request {
				Some(proto::processing_request::Request::RequestBody(body)) => {
					assert!(!body.end_of_stream, "trailers must terminate the stream");
					saw_non_terminal_body = true;
					if saw_expected_trailer {
						saw_body_after_trailers = true;
					}
				},
				Some(proto::processing_request::Request::RequestTrailers(ts)) => {
					if let Some(map) = ts.trailers
						&& map
							.headers
							.iter()
							.any(|h| h.key.eq_ignore_ascii_case("x-test-trailer"))
					{
						saw_expected_trailer = true;
					}
				},
				_ => {},
			}
		}
		assert!(saw_non_terminal_body);
		assert!(saw_expected_trailer);
		assert!(
			!saw_body_after_trailers,
			"trailers should be the final message for a body stream"
		);
	}

	#[tokio::test]
	async fn handle_body_stream_marks_last_body_chunk_as_end_of_stream_without_trailers() {
		let body = Body::from("hello");
		let (tx, mut rx) = mpsc::channel(8);
		super::super::ExtProcInstance::handle_body_stream(
			None,
			body,
			tx,
			super::super::BodyStreamDirection::Request,
			true,
			None,
			super::super::FirstExtProcMessage::default(),
		)
		.await;

		let request = rx.recv().await.expect("body request should be sent");
		let Some(proto::processing_request::Request::RequestBody(body)) = request.request else {
			panic!("expected request body");
		};
		assert_eq!(body.body, "hello");
		assert!(body.end_of_stream);
		assert!(
			rx.recv().await.is_none(),
			"no terminal body message is needed"
		);
	}
}
mod metadata_context_and_attributes {
	use super::*;
	#[test]
	fn test_request_attributes_can_be_supplied_by_cel() {
		let mut req = Request::builder()
			.method(Method::GET)
			.uri("http://lo/foo")
			.version(::http::Version::HTTP_2)
			.body(Body::empty())
			.unwrap();
		let tcp = crate::transport::stream::TCPConnectionInfo {
			peer_addr: "192.168.0.1:12345".parse().unwrap(),
			local_addr: "10.0.0.1:8080".parse().unwrap(),
			start: std::time::Instant::now(),
			raw_peer_addr: None,
		};
		req
			.extensions_mut()
			.insert(crate::cel::SourceContext::from_tcp_connection(
				&tcp, None, None,
			));
		req
			.extensions_mut()
			.insert(crate::cel::DestinationContext::from_tcp_connection(&tcp));

		let exec = crate::cel::Executor::new_request(&req);
		let attrs = HashMap::from([
			(
				"source.address".to_string(),
				Arc::new(Expression::new_strict("source.address").unwrap()),
			),
			(
				"source.port".to_string(),
				Arc::new(Expression::new_strict("source.port").unwrap()),
			),
			(
				"destination.address".to_string(),
				Arc::new(Expression::new_strict("destination.address").unwrap()),
			),
			(
				"destination.port".to_string(),
				Arc::new(Expression::new_strict("destination.port").unwrap()),
			),
			(
				"request.protocol".to_string(),
				Arc::new(Expression::new_strict("request.version").unwrap()),
			),
		]);

		let built = super::super::build_request_attributes(&exec, Some(&attrs));
		let ext_proc = built
			.get("envoy.filters.http.ext_proc")
			.expect("envoy ext_proc namespace");

		match &ext_proc.fields.get("source.address").unwrap().kind {
			Some(prost_wkt_types::value::Kind::StringValue(s)) => assert_eq!(s, "192.168.0.1"),
			invalid => panic!("expected source.address string, got {invalid:?}"),
		}
		match &ext_proc.fields.get("source.port").unwrap().kind {
			Some(prost_wkt_types::value::Kind::NumberValue(n)) => assert_eq!(*n, 12345.0),
			invalid => panic!("expected source.port number, got {invalid:?}"),
		}
		match &ext_proc.fields.get("destination.address").unwrap().kind {
			Some(prost_wkt_types::value::Kind::StringValue(s)) => assert_eq!(s, "10.0.0.1"),
			invalid => panic!("expected destination.address string, got {invalid:?}"),
		}
		match &ext_proc.fields.get("destination.port").unwrap().kind {
			Some(prost_wkt_types::value::Kind::NumberValue(n)) => assert_eq!(*n, 8080.0),
			invalid => panic!("expected destination.port number, got {invalid:?}"),
		}
		match &ext_proc.fields.get("request.protocol").unwrap().kind {
			Some(prost_wkt_types::value::Kind::StringValue(s)) => assert_eq!(s, "HTTP/2"),
			invalid => panic!("expected request.protocol string, got {invalid:?}"),
		}
	}
}
