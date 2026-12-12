use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use std::{env, thread};

use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;
use tracing::{debug, warn};

use crate::database::DatabaseConfig;

pub use agent_log_store::*;

static REQUEST_LOG_STORE: OnceLock<RequestLogStore> = OnceLock::new();
static REQUEST_LOG_STORE_BACKLOG: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone)]
pub struct RequestLogStore {
	tx: UnboundedSender<LogStoreMsg>,
}

impl RequestLogStore {
	pub(super) fn emit(&self, record: PendingRequestLog) {
		REQUEST_LOG_STORE_BACKLOG.fetch_add(1, Ordering::Relaxed);
		if let Err(err) = self.tx.send(LogStoreMsg::Record(record)) {
			REQUEST_LOG_STORE_BACKLOG.fetch_sub(1, Ordering::Relaxed);
			warn!(target: "request", ?err, "failed to enqueue request log database record");
		}
	}

	async fn request<T: Send + 'static>(
		&self,
		msg: impl FnOnce(QueryResponse<T>) -> LogStoreMsg,
	) -> anyhow::Result<T> {
		let (tx, rx) = oneshot::channel();
		self
			.tx
			.send(msg(tx))
			.map_err(|_| anyhow::anyhow!("request log database worker is stopped"))?;
		rx.await
			.map_err(|_| anyhow::anyhow!("request log database worker is stopped"))?
	}
}

pub async fn setup(cfg: &DatabaseConfig) -> anyhow::Result<RequestLogStoreGuard> {
	setup_with_pool(cfg, None).await
}

pub async fn setup_with_pool(
	cfg: &DatabaseConfig,
	pool: Option<crate::database::DatabasePool>,
) -> anyhow::Result<RequestLogStoreGuard> {
	let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
	let (ready_tx, ready_rx) = oneshot::channel();
	let writer = LogStoreWorker::new(rx, cfg.clone(), pool, ready_tx)
		.worker_thread("request-log-db-writer".to_string())?;
	ready_rx
		.await
		.map_err(|_| anyhow::anyhow!("request log database worker stopped during startup"))??;
	let store = RequestLogStore { tx: tx.clone() };
	let _ = REQUEST_LOG_STORE.set(store);
	Ok(RequestLogStoreGuard {
		tx,
		writer: Some(writer),
	})
}

pub(super) fn emit(record: PendingRequestLog) {
	if let Some(store) = REQUEST_LOG_STORE.get() {
		store.emit(record);
	}
}

pub fn enabled() -> bool {
	REQUEST_LOG_STORE.get().is_some()
}

/// Returned when no request log store is running.
pub const STORE_DISABLED: &str =
	"request log storage is not running (disabled, or no database configured)";

pub async fn search(request: SearchRequest) -> anyhow::Result<SearchResponse> {
	let store = REQUEST_LOG_STORE
		.get()
		.ok_or_else(|| anyhow::anyhow!(STORE_DISABLED))?;
	store
		.request(|tx| LogStoreMsg::Search { request, tx })
		.await
}

pub async fn get(request: GetRequest) -> anyhow::Result<GetResponse> {
	let store = REQUEST_LOG_STORE
		.get()
		.ok_or_else(|| anyhow::anyhow!(STORE_DISABLED))?;
	store.request(|tx| LogStoreMsg::Get { request, tx }).await
}

pub async fn analytics_summary(
	request: AnalyticsSummaryRequest,
) -> anyhow::Result<AnalyticsSummaryResponse> {
	let store = REQUEST_LOG_STORE
		.get()
		.ok_or_else(|| anyhow::anyhow!(STORE_DISABLED))?;
	store
		.request(|tx| LogStoreMsg::AnalyticsSummary { request, tx })
		.await
}

pub async fn tail(request: TailRequest) -> anyhow::Result<TailResponse> {
	let store = REQUEST_LOG_STORE
		.get()
		.ok_or_else(|| anyhow::anyhow!(STORE_DISABLED))?;
	store.request(|tx| LogStoreMsg::Tail { request, tx }).await
}

pub struct RequestLogStoreGuard {
	tx: UnboundedSender<LogStoreMsg>,
	writer: Option<thread::JoinHandle<()>>,
}

impl RequestLogStoreGuard {
	pub async fn shutdown_and_wait(mut self) {
		let _ = self.tx.send(LogStoreMsg::Shutdown);
		if let Some(writer) = self.writer.take() {
			match tokio::task::spawn_blocking(move || writer.join()).await {
				Ok(Ok(())) => {},
				Ok(Err(_)) => {
					warn!(target: "request", "request log database writer panicked");
				},
				Err(err) => {
					warn!(target: "request", ?err, "failed to join request log database writer");
				},
			};
		}
	}
}

impl Drop for RequestLogStoreGuard {
	fn drop(&mut self) {
		let _ = self.tx.send(LogStoreMsg::Shutdown);
	}
}

// Testing shows this to achieve a pretty good throughput for both postgres and sqlite
const DEFAULT_LOG_STORE_BATCH_SIZE: usize = 16384;
const LOG_STORE_BATCH_SIZE_ENV: &str = "REQUEST_LOG_STORE_BATCH_SIZE";

#[allow(clippy::large_enum_variant)] // The StoredRequestLog, which is used 99.9% of the time, is the large one
enum LogStoreMsg {
	Record(PendingRequestLog),
	Search {
		request: SearchRequest,
		tx: QueryResponse<SearchResponse>,
	},
	Get {
		request: GetRequest,
		tx: QueryResponse<GetResponse>,
	},
	AnalyticsSummary {
		request: AnalyticsSummaryRequest,
		tx: QueryResponse<AnalyticsSummaryResponse>,
	},
	Tail {
		request: TailRequest,
		tx: QueryResponse<TailResponse>,
	},
	Shutdown,
}

type QueryResponse<T> = oneshot::Sender<anyhow::Result<T>>;

struct LogStoreWorker {
	receiver: UnboundedReceiver<LogStoreMsg>,
	cfg: DatabaseConfig,
	pool: Option<crate::database::DatabasePool>,
	ready_tx: Option<oneshot::Sender<anyhow::Result<()>>>,
}

impl LogStoreWorker {
	fn new(
		receiver: UnboundedReceiver<LogStoreMsg>,
		cfg: DatabaseConfig,
		pool: Option<crate::database::DatabasePool>,
		ready_tx: oneshot::Sender<anyhow::Result<()>>,
	) -> Self {
		Self {
			receiver,
			cfg,
			pool,
			ready_tx: Some(ready_tx),
		}
	}

	fn worker_thread(self, name: String) -> anyhow::Result<thread::JoinHandle<()>> {
		thread::Builder::new()
			.name(name)
			.spawn(move || self.work())
			.map_err(Into::into)
	}

	fn work(mut self) {
		let runtime = match tokio::runtime::Builder::new_current_thread()
			.enable_all()
			.build()
		{
			Ok(runtime) => runtime,
			Err(err) => {
				warn!(target: "request", ?err, "failed to start request log database worker runtime");
				self.notify_ready(Err(anyhow::Error::new(err)));
				return;
			},
		};
		runtime.block_on(self.work_async());
		debug!(target: "request", "request log database writer stopped");
	}

	fn notify_ready(&mut self, result: anyhow::Result<()>) {
		if let Some(tx) = self.ready_tx.take() {
			let _ = tx.send(result);
		}
	}

	async fn work_async(mut self) {
		let batch_size = match log_store_batch_size() {
			Ok(batch_size) => batch_size,
			Err(err) => {
				self.notify_ready(Err(err));
				return;
			},
		};
		let backend = match Backend::connect(&self.cfg, self.pool.take()).await {
			Ok(backend) => backend,
			Err(err) => {
				self.notify_ready(Err(err));
				return;
			},
		};
		self.notify_ready(Ok(()));
		let mut batch = Vec::with_capacity(batch_size);
		loop {
			match self.receiver.recv().await {
				Some(msg) => {
					if process_log_store_msg(&backend, &mut batch, msg).await {
						self.drain_available_messages(&backend, &mut batch).await;
						break;
					}
				},
				None => {
					self.drain_available_messages(&backend, &mut batch).await;
					break;
				},
			}

			let mut shutdown = false;
			while batch.len() < batch.capacity() {
				match self.receiver.try_recv() {
					Ok(msg) => {
						if process_log_store_msg(&backend, &mut batch, msg).await {
							shutdown = true;
							break;
						}
					},
					Err(TryRecvError::Disconnected) => {
						shutdown = true;
						break;
					},
					Err(TryRecvError::Empty) => break,
				}
			}
			flush_log_store_batch(&backend, &mut batch).await;
			if shutdown {
				self.drain_available_messages(&backend, &mut batch).await;
				break;
			}
		}
	}

	async fn drain_available_messages(
		&mut self,
		backend: &Backend,
		batch: &mut Vec<StoredRequestLog>,
	) {
		loop {
			match self.receiver.try_recv() {
				Ok(msg) => {
					let _ = process_log_store_msg(backend, batch, msg).await;
				},
				Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
			}
			if batch.len() == batch.capacity() {
				flush_log_store_batch(backend, batch).await;
			}
		}
		flush_log_store_batch(backend, batch).await;
	}
}

fn log_store_batch_size() -> anyhow::Result<usize> {
	let Ok(value) = env::var(LOG_STORE_BATCH_SIZE_ENV) else {
		return Ok(DEFAULT_LOG_STORE_BATCH_SIZE);
	};
	let batch_size = value.parse::<usize>().map_err(|err| {
		anyhow::anyhow!(
			"invalid env var {LOG_STORE_BATCH_SIZE_ENV}={value} ({})",
			err
		)
	})?;
	if batch_size == 0 {
		anyhow::bail!("invalid env var {LOG_STORE_BATCH_SIZE_ENV}=0 (must be greater than 0)");
	}
	Ok(batch_size)
}

async fn process_log_store_msg(
	backend: &Backend,
	batch: &mut Vec<StoredRequestLog>,
	msg: LogStoreMsg,
) -> bool {
	match msg {
		LogStoreMsg::Record(pending) => {
			let mut record = pending.record;
			record.payload = super::log::database_llm_payload(
				pending.llm_mode,
				pending.input_messages.as_deref().map(Vec::as_slice),
				pending.llm_response.as_ref(),
			);
			record.has_payload = record.payload.is_some();
			batch.push(record);
			false
		},
		LogStoreMsg::Search { request, tx } => {
			flush_log_store_batch(backend, batch).await;
			let _ = tx.send(backend.search(request).await);
			false
		},
		LogStoreMsg::Get { request, tx } => {
			flush_log_store_batch(backend, batch).await;
			let _ = tx.send(backend.get(request).await);
			false
		},
		LogStoreMsg::AnalyticsSummary { request, tx } => {
			flush_log_store_batch(backend, batch).await;
			let _ = tx.send(backend.analytics_summary(request).await);
			false
		},
		LogStoreMsg::Tail { request, tx } => {
			flush_log_store_batch(backend, batch).await;
			let _ = tx.send(backend.tail(request).await);
			false
		},
		LogStoreMsg::Shutdown => true,
	}
}

async fn flush_log_store_batch(backend: &Backend, batch: &mut Vec<StoredRequestLog>) {
	if batch.is_empty() {
		return;
	}
	let t0 = Instant::now();
	let count = batch.len();
	if let Err(err) = backend.insert_batch(batch).await {
		warn!(target: "request", ?err, count, "failed to persist request log batch");
	}
	let backlog = REQUEST_LOG_STORE_BACKLOG.fetch_sub(count, Ordering::Relaxed) - count;
	let latency = t0.elapsed();
	let throughput = count as f64 / latency.as_secs_f64();
	debug!(
		count,
		backlog,
		?latency,
		throughput,
		"flushed request log database batch"
	);
	batch.clear();
}

// Keep captured content in its original form until it reaches the database worker.
// Normalization and JSON serialization can be expensive for large prompts and completions.
pub(super) struct PendingRequestLog {
	pub record: StoredRequestLog,
	pub llm_mode: Option<crate::types::frontend::DatabaseLlmMode>,
	pub input_messages: Option<Arc<Vec<agent_llm::types::NormalizedMessage>>>,
	pub llm_response: Option<crate::cel::LLMContext>,
}
