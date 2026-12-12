//! Test CA and in-process SPIFFE Workload API server.
#![cfg(unix)]

use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use futures::StreamExt;
use protos::spiffe_workload_api::spiffe_workload_api_server::{
	SpiffeWorkloadApi, SpiffeWorkloadApiServer,
};
use protos::spiffe_workload_api::*;
use tokio::sync::mpsc;
use tonic::{Request, Response, Status};

/// A throwaway CA for minting SPIFFE SVIDs in tests. Every SVID it issues chains to this CA, so
/// they validate against `cert_der`/`cert_pem` when used as the trust bundle.
pub struct TestCa {
	kp: rcgen::KeyPair,
	params: rcgen::CertificateParams,
	/// The CA certificate (the trust bundle), DER- and PEM-encoded.
	pub cert_der: Vec<u8>,
	pub cert_pem: String,
}

/// A minted leaf SVID in the encodings tests need: DER for the Workload API response, PEM for an
/// mTLS client config.
pub struct IssuedSvid {
	pub leaf_der: Vec<u8>,
	pub key_der: Vec<u8>,
	pub leaf_pem: String,
	pub key_pem: String,
}

impl Default for TestCa {
	fn default() -> Self {
		Self::new()
	}
}

impl TestCa {
	pub fn new() -> Self {
		use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

		let now = std::time::SystemTime::now();
		let not_after = now + Duration::from_secs(3600);
		let kp = KeyPair::generate().unwrap();
		let mut params = CertificateParams::default();
		params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
		params.not_before = now.into();
		params.not_after = not_after.into();
		let cert = params.self_signed(&kp).unwrap();
		Self {
			cert_der: cert.der().to_vec(),
			cert_pem: cert.pem(),
			kp,
			params,
		}
	}

	/// Issue a leaf SVID for `spiffe_id`, signed by this CA.
	pub fn issue(&self, spiffe_id: &str) -> IssuedSvid {
		self.issue_with_dns(spiffe_id, &[])
	}

	pub fn issue_with_dns(&self, spiffe_id: &str, dns_names: &[&str]) -> IssuedSvid {
		use rcgen::{
			CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
			SerialNumber,
		};

		let now = std::time::SystemTime::now();
		let not_after = now + Duration::from_secs(3600);
		let leaf_kp = KeyPair::generate().unwrap();
		let mut params = CertificateParams::default();
		// SPIFFE SVIDs must carry an explicit basicConstraints (CA:FALSE); the spiffe crate
		// rejects leaves that omit it (OID 2.5.29.19).
		params.is_ca = IsCa::ExplicitNoCa;
		params.not_before = now.into();
		params.not_after = not_after.into();
		params.serial_number = Some(SerialNumber::from_slice(&[1]));
		params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
		params.extended_key_usages = vec![
			ExtendedKeyUsagePurpose::ServerAuth,
			ExtendedKeyUsagePurpose::ClientAuth,
		];
		params.subject_alt_names = vec![SanType::URI(spiffe_id.try_into().unwrap())];
		params.subject_alt_names.extend(
			dns_names
				.iter()
				.map(|name| SanType::DnsName((*name).try_into().unwrap())),
		);
		let issuer = Issuer::from_params(&self.params, &self.kp);
		let leaf = params.signed_by(&leaf_kp, &issuer).unwrap();
		IssuedSvid {
			leaf_der: leaf.der().to_vec(),
			key_der: leaf_kp.serialize_der(),
			leaf_pem: leaf.pem(),
			key_pem: leaf_kp.serialize_pem(),
		}
	}
}

type RespStream<T> = futures::stream::BoxStream<'static, Result<T, Status>>;

/// A fake SPIFFE Workload API server. Only `FetchX509SVID` is implemented (the rest return
/// `unimplemented`); it streams the initial response, then any responses pushed through
/// `rotations` (for the rotation test), and finally holds the stream open so the `X509Source`
/// treats the SVID as live rather than reconnecting.
///
/// The spiffe crate opens two separate streams: the first for initial sync (reads one item and
/// drops the stream) and the second for ongoing supervisor updates. The `rotations` receiver is
/// therefore given to the **second** connection so the supervisor can receive rotations.
struct FakeWorkloadApi {
	resp: X509svidResponse,
	rotations: Mutex<Option<mpsc::Receiver<X509svidResponse>>>,
	connection_count: AtomicU32,
}

#[tonic::async_trait]
impl SpiffeWorkloadApi for FakeWorkloadApi {
	type FetchX509SVIDStream = RespStream<X509svidResponse>;
	async fn fetch_x509svid(
		&self,
		_request: Request<X509svidRequest>,
	) -> Result<Response<Self::FetchX509SVIDStream>, Status> {
		let resp = self.resp.clone();
		// The spiffe crate opens two streams: the first for initial sync (reads one item and
		// closes), the second for the ongoing supervisor. Only give rotations to the second
		// connection so they reach the supervisor rather than the short-lived initial-sync stream.
		let conn = self.connection_count.fetch_add(1, Ordering::SeqCst);
		let tail: RespStream<X509svidResponse> = if conn >= 1 {
			match self.rotations.lock().unwrap().take() {
				Some(rx) => tokio_stream::wrappers::ReceiverStream::new(rx)
					.map(Ok::<_, Status>)
					.chain(futures::stream::pending())
					.boxed(),
				None => futures::stream::pending().boxed(),
			}
		} else {
			futures::stream::pending().boxed()
		};
		let stream = futures::stream::once(async move { Ok::<_, Status>(resp) }).chain(tail);
		Ok(Response::new(stream.boxed()))
	}
	type FetchX509BundlesStream = RespStream<X509BundlesResponse>;
	async fn fetch_x509_bundles(
		&self,
		_request: Request<X509BundlesRequest>,
	) -> Result<Response<Self::FetchX509BundlesStream>, Status> {
		Err(Status::unimplemented("not used in test"))
	}
	async fn fetch_jwtsvid(
		&self,
		_request: Request<JwtsvidRequest>,
	) -> Result<Response<JwtsvidResponse>, Status> {
		Err(Status::unimplemented("not used in test"))
	}
	type FetchJWTBundlesStream = RespStream<JwtBundlesResponse>;
	async fn fetch_jwt_bundles(
		&self,
		_request: Request<JwtBundlesRequest>,
	) -> Result<Response<Self::FetchJWTBundlesStream>, Status> {
		Err(Status::unimplemented("not used in test"))
	}
	async fn validate_jwtsvid(
		&self,
		_request: Request<ValidateJwtsvidRequest>,
	) -> Result<Response<ValidateJwtsvidResponse>, Status> {
		Err(Status::unimplemented("not used in test"))
	}
}

/// Spawn the fake Workload API on a fresh unix socket. Returns the temp dir (keep it alive for
/// the socket's lifetime), the `unix://` endpoint, and the server task handle. Pass `rotations`
/// to stream further SVIDs after the initial one (drive rotation); `None` just holds the stream
/// open.
pub async fn spawn_fake_workload_api(
	initial_response: X509svidResponse,
	rotations: Option<mpsc::Receiver<X509svidResponse>>,
) -> (
	tempfile::TempDir,
	String,
	tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
) {
	let dir = tempfile::tempdir().unwrap();
	let sock = dir.path().join("agent.sock");
	let listener = tokio::net::UnixListener::bind(&sock).unwrap();
	let incoming = tokio_stream::wrappers::UnixListenerStream::new(listener);
	let server = tonic::transport::Server::builder()
		.add_service(SpiffeWorkloadApiServer::new(FakeWorkloadApi {
			resp: initial_response,
			rotations: Mutex::new(rotations),
			connection_count: AtomicU32::new(0),
		}))
		.serve_with_incoming(incoming);
	let endpoint = format!("unix://{}", sock.display());
	let handle = tokio::spawn(server);
	(dir, endpoint, handle)
}

/// Build a single-SVID `X509SVIDResponse` (leaf + key + bundle, all DER).
pub fn x509_svid_response(
	spiffe_id: &str,
	leaf: Vec<u8>,
	key: Vec<u8>,
	bundle: Vec<u8>,
) -> X509svidResponse {
	X509svidResponse {
		svids: vec![X509svid {
			spiffe_id: spiffe_id.to_string(),
			x509_svid: leaf,
			x509_svid_key: key,
			bundle,
			hint: String::new(),
		}],
		crl: vec![],
		federated_bundles: Default::default(),
	}
}

/// Like `x509_svid_response`, but also advertises federated trust bundles (trust-domain name →
/// bundle DER). The spiffe crate folds these into `X509Context::bundle_set()`, which is what a
/// federated trust domain needs before it can be accepted.
pub fn x509_svid_response_with_federated(
	spiffe_id: &str,
	leaf: Vec<u8>,
	key: Vec<u8>,
	bundle: Vec<u8>,
	federated: std::collections::HashMap<String, Vec<u8>>,
) -> X509svidResponse {
	let mut resp = x509_svid_response(spiffe_id, leaf, key, bundle);
	resp.federated_bundles = federated;
	resp
}
