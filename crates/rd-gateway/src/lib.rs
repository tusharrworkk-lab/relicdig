// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 TestRelic AI and RelicDig contributors

//! The gateway: the only thing the browser talks to.
//!
//! It serves static files (serve mode) or fronts a dev server (proxy mode),
//! puts a counter call at the top of every block in the JavaScript it serves
//! (mapped back to the original files through source maps in proxy mode),
//! collects block hits on a private per-run endpoint, forwards backend routes
//! with a per-test `traceparent`, records those requests and tracks idleness
//! for the settle window.

pub mod csp;
mod frontend;
mod html;
pub mod instrument;
mod proxy;
mod serve;
pub mod srcmap;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxPath, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};
use bytes::Bytes;
use rd_model::RequestRecord;
use rd_scan::ScannedFile;
use tokio::sync::oneshot;

/// Private prefix for gateway endpoints; the nonce follows it.
pub const PRIVATE_PREFIX: &str = "/__relicdig";

#[derive(thiserror::Error, Debug)]
pub enum GatewayError {
    #[error("cannot bind the gateway on {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("frontend.proxy.upstream {0}")]
    Upstream(String),
}

/// Static frontend served in serve mode.
#[derive(Debug, Clone)]
pub struct ServeConfig {
    /// Folder whose files are served.
    pub dir: PathBuf,
    pub index: String,
    /// Source name and folder, for block IDs that match the scanner's.
    pub source: String,
    pub source_dir: PathBuf,
    /// Only JavaScript under this folder (`frontend.root`) gets counters.
    pub root: PathBuf,
}

/// A dev or preview server fronted in proxy mode.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// `http://host:port` of the dev server.
    pub upstream: String,
    /// Source name and folder, for block IDs that match the scanner's.
    pub source: String,
    pub source_dir: PathBuf,
    /// `frontend.root`: only code that maps here gets counters.
    pub root: PathBuf,
    /// Map generated JavaScript back through its source map.
    pub sourcemaps: bool,
    /// Rewrite the source map instead of dropping it (slower).
    pub keep_devtools_maps: bool,
    /// The scanned files under the root.
    pub originals: Arc<Originals>,
}

/// One scanned frontend file and its text.
#[derive(Debug)]
pub struct Original {
    pub file: ScannedFile,
    pub text: String,
    /// Byte offset where each line starts.
    pub starts: Vec<usize>,
}

impl Original {
    /// The innermost block containing byte `pos`.
    pub fn innermost(&self, pos: usize) -> Option<&str> {
        self.file
            .blocks
            .iter()
            .filter(|b| b.start_byte <= pos && pos < b.end_byte)
            .max_by_key(|b| b.start_byte)
            .map(|b| b.id.as_str())
    }
}

/// The frontend's scanned files, by absolute path.
#[derive(Debug, Default)]
pub struct Originals {
    files: Vec<Original>,
    by_key: HashMap<String, usize>,
}

impl Originals {
    /// From `(absolute path, scanned file, text)`.
    pub fn new(files: Vec<(PathBuf, ScannedFile, String)>) -> Originals {
        let mut o = Originals::default();
        for (path, file, text) in files {
            o.by_key.insert(frontend::path_key(&path), o.files.len());
            o.files.push(Original {
                starts: srcmap::line_starts(&text),
                file,
                text,
            });
        }
        o
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn by_path(&self, path: &Path) -> Option<&Original> {
        self.by_key
            .get(&frontend::path_key(path))
            .map(|i| &self.files[*i])
    }

    /// The one file whose path ends with `suffix` (whole segments), if exactly one does.
    pub fn by_suffix(&self, suffix: &str) -> Option<&Original> {
        let mut want = suffix.replace('\\', "/");
        while let Some(rest) = want.strip_prefix("./").or_else(|| want.strip_prefix('/')) {
            want = rest.to_string();
        }
        if cfg!(windows) {
            want = want.to_ascii_lowercase();
        }
        if want.is_empty() {
            return None;
        }
        let tail = format!("/{want}");
        let mut found = self
            .by_key
            .iter()
            .filter(|(k, _)| k.ends_with(&tail) || **k == want);
        let first = found.next()?;
        if found.next().is_some() {
            return None;
        }
        Some(&self.files[*first.1])
    }
}

/// A backend the gateway forwards matching paths to.
#[derive(Debug, Clone)]
pub struct BackendRoute {
    pub name: String,
    /// Path prefixes, matched on whole segments.
    pub prefixes: Vec<String>,
    /// `127.0.0.1:<port>`.
    pub upstream: SocketAddr,
}

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub host: IpAddr,
    /// 0 picks a free port.
    pub port: u16,
    /// Random per run; part of every private endpoint path.
    pub nonce: String,
    pub serve: Option<ServeConfig>,
    pub proxy: Option<ProxyConfig>,
    pub backends: Vec<BackendRoute>,
}

impl GatewayConfig {
    pub fn new(nonce: String) -> GatewayConfig {
        GatewayConfig {
            host: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            nonce,
            serve: None,
            proxy: None,
            backends: Vec::new(),
        }
    }
}

/// Something the gateway could not instrument as asked, for `results.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayWarning {
    pub code: String,
    pub file: String,
    pub message: String,
}

/// What the gateway saw during one test window.
#[derive(Debug, Clone, Default)]
pub struct WindowData {
    pub test_id: String,
    pub trace_id: String,
    /// Block IDs hit in the browser.
    pub hits: BTreeSet<String>,
    pub requests: Vec<RequestRecord>,
}

/// Idleness, for the settle window.
#[derive(Debug, Clone, Copy)]
pub struct Activity {
    pub inflight: usize,
    pub last_activity: Instant,
}

struct Window {
    test_id: String,
    trace_id: String,
    hits: HashSet<String>,
    requests: Vec<RequestRecord>,
}

/// Instrumented files: index -> block IDs (`None` = no counter).
#[derive(Default)]
struct Registry {
    files: Vec<Vec<Option<String>>>,
    /// sha256(path + external map digest + content) -> (file index, instrumented body)
    cache: HashMap<String, (u32, Bytes)>,
    /// sha256(path + external map digest + content) of scripts served unchanged (nothing of ours in them).
    passthrough: HashSet<String>,
    /// (code, file) -> message, once per file.
    warnings: BTreeMap<(String, String), String>,
}

struct Inner {
    cfg: GatewayConfig,
    prelude: String,
    /// CSP hash of the prelude as injected into HTML.
    prelude_hash: String,
    /// Proxy mode's dev server.
    upstream: Option<frontend::Upstream>,
    window: Mutex<Option<Window>>,
    registry: RwLock<Registry>,
    inflight: AtomicUsize,
    last_activity: Mutex<Instant>,
    between_tests_hits: AtomicU64,
    /// Requests that finished after their test's window closed.
    late_requests: AtomicU64,
    /// Backend requests still in flight, by request number.
    pending: Mutex<HashMap<u64, Pending>>,
    next_request: AtomicU64,
    client: proxy::Client,
}

/// A backend request that has not finished yet.
struct Pending {
    test_id: String,
    started: Instant,
    method: String,
    path: String,
    backend: String,
    traceparent: String,
}

impl Inner {
    /// Record a warning, once per (code, file).
    fn warn(&self, code: &str, file: &str, message: &str) {
        if let Ok(mut reg) = self.registry.write() {
            reg.warnings
                .entry((code.to_string(), file.to_string()))
                .or_insert_with(|| message.to_string());
        }
    }

    fn touch(&self) {
        if let Ok(mut t) = self.last_activity.lock() {
            *t = Instant::now();
        }
    }

    /// The open window's test ID and trace ID, if any.
    fn window_ids(&self) -> Option<(String, String)> {
        self.window
            .lock()
            .ok()?
            .as_ref()
            .map(|w| (w.test_id.clone(), w.trace_id.clone()))
    }

    /// Record a request in the window it started in; a request that outlives
    /// its test's window is dropped rather than credited to the next test.
    fn record(&self, started_in: &str, rec: RequestRecord) {
        if let Ok(mut w) = self.window.lock() {
            match w.as_mut() {
                Some(w) if w.test_id == started_in => w.requests.push(rec),
                _ => {
                    self.late_requests.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    }
}

/// A running gateway.
pub struct Gateway {
    addr: SocketAddr,
    inner: Arc<Inner>,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

/// 32 random hex characters.
pub fn new_trace_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// 16 random hex characters.
pub fn new_span_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..16].to_string()
}

/// Whole-segment prefix match: `/api` matches `/api` and `/api/x`, never `/api.js`.
pub fn route_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

impl Gateway {
    pub async fn start(cfg: GatewayConfig) -> Result<Gateway, GatewayError> {
        let addr = SocketAddr::new(cfg.host, cfg.port);
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|source| GatewayError::Bind { addr, source })?;
        let addr = listener
            .local_addr()
            .map_err(|source| GatewayError::Bind { addr, source })?;
        let upstream = match &cfg.proxy {
            Some(p) => Some(frontend::parse_upstream(&p.upstream).map_err(GatewayError::Upstream)?),
            None => None,
        };
        let prelude = instrument::prelude(&cfg.nonce);
        let inner = Arc::new(Inner {
            prelude_hash: csp::script_hash(&prelude),
            prelude,
            upstream,
            cfg,
            window: Mutex::new(None),
            registry: RwLock::new(Registry::default()),
            inflight: AtomicUsize::new(0),
            last_activity: Mutex::new(Instant::now()),
            between_tests_hits: AtomicU64::new(0),
            late_requests: AtomicU64::new(0),
            pending: Mutex::new(HashMap::new()),
            next_request: AtomicU64::new(0),
            client: proxy::client(),
        });
        let app = Router::new()
            .route("/__relicdig/{nonce}/hits", post(hits))
            .route("/__relicdig/{nonce}/{*rest}", any(private_unknown))
            .fallback(handle)
            .with_state(inner.clone());
        let (tx, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });
        tracing::info!(%addr, "gateway listening");
        Ok(Gateway {
            addr,
            inner,
            shutdown: Some(tx),
            task: Some(task),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Base URL the suite should use.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Open a test window: new trace ID, empty hit set and request log.
    pub fn open_window(&self, test_id: &str) -> String {
        let trace_id = new_trace_id();
        if let Ok(mut w) = self.inner.window.lock() {
            *w = Some(Window {
                test_id: test_id.to_string(),
                trace_id: trace_id.clone(),
                hits: HashSet::new(),
                requests: Vec::new(),
            });
        }
        self.inner.touch();
        trace_id
    }

    /// Close the window and return what it collected. Backend requests still
    /// in flight are reported with status 0 (no response yet).
    pub fn close_window(&self) -> WindowData {
        let w = self.inner.window.lock().ok().and_then(|mut w| w.take());
        match w {
            Some(mut w) => {
                if let Ok(pending) = self.inner.pending.lock() {
                    let mut open: Vec<&Pending> = pending
                        .values()
                        .filter(|p| p.test_id == w.test_id)
                        .collect();
                    open.sort_by_key(|p| p.started);
                    for p in open {
                        w.requests.push(RequestRecord {
                            method: p.method.clone(),
                            path: p.path.clone(),
                            status: 0,
                            ms: p.started.elapsed().as_millis() as u64,
                            backend: p.backend.clone(),
                            traceparent: p.traceparent.clone(),
                        });
                    }
                }
                WindowData {
                    test_id: w.test_id,
                    trace_id: w.trace_id,
                    hits: w.hits.into_iter().collect(),
                    requests: w.requests,
                }
            }
            None => WindowData::default(),
        }
    }

    pub fn activity(&self) -> Activity {
        Activity {
            inflight: self.inner.inflight.load(Ordering::SeqCst),
            last_activity: self
                .inner
                .last_activity
                .lock()
                .map(|t| *t)
                .unwrap_or_else(|_| Instant::now()),
        }
    }

    /// Hits that arrived with no window open (dropped).
    pub fn between_tests_hits(&self) -> u64 {
        self.inner.between_tests_hits.load(Ordering::SeqCst)
    }

    /// Backend requests that finished after their test's window closed.
    pub fn late_requests(&self) -> u64 {
        self.inner.late_requests.load(Ordering::SeqCst)
    }

    /// Files served without (some) counters, with the reason.
    pub fn warnings(&self) -> Vec<GatewayWarning> {
        self.inner
            .registry
            .read()
            .map(|r| {
                r.warnings
                    .iter()
                    .map(|((code, file), message)| GatewayWarning {
                        code: code.clone(),
                        file: file.clone(),
                        message: message.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

async fn hits(
    State(inner): State<Arc<Inner>>,
    AxPath(nonce): AxPath<String>,
    body: Bytes,
) -> Response {
    if nonce != inner.cfg.nonce {
        return StatusCode::NOT_FOUND.into_response();
    }
    inner.touch();
    let Ok(pairs) = serde_json::from_slice::<Vec<(u32, u32)>>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let ids: Vec<String> = match inner.registry.read() {
        Ok(reg) => pairs
            .iter()
            .filter_map(|(f, b)| {
                reg.files
                    .get(*f as usize)
                    .and_then(|blocks| blocks.get(*b as usize))
                    .cloned()
                    .flatten()
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    let mut recorded = false;
    if let Ok(mut w) = inner.window.lock() {
        if let Some(w) = w.as_mut() {
            w.hits.extend(ids.iter().cloned());
            recorded = true;
        }
    }
    if !recorded {
        inner
            .between_tests_hits
            .fetch_add(ids.len() as u64, Ordering::SeqCst);
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn private_unknown() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

async fn handle(State(inner): State<Arc<Inner>>, req: Request<Body>) -> Response {
    inner.touch();
    let path = req.uri().path().to_string();
    if path.starts_with(PRIVATE_PREFIX) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(backend) = inner
        .cfg
        .backends
        .iter()
        .find(|b| b.prefixes.iter().any(|p| route_matches(p, &path)))
        .cloned()
    {
        return proxy::forward(&inner, &backend, req).await;
    }
    if let Some(p) = &inner.cfg.proxy {
        return frontend::proxy(&inner, p, req).await;
    }
    if inner.cfg.serve.is_some() {
        return serve::serve(&inner, req).await;
    }
    (
        StatusCode::NOT_FOUND,
        "RelicDig gateway: no frontend configured",
    )
        .into_response()
}

/// HTTP status of `GET <upstream><path>`, or `None` when nothing answers.
pub async fn upstream_status(upstream: &str, path: &str) -> Option<u16> {
    let up = frontend::parse_upstream(upstream).ok()?;
    let uri = format!(
        "http://{}{}",
        up.authority,
        if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        }
    )
    .parse::<hyper::Uri>()
    .ok()?;
    let req = hyper::Request::get(uri)
        .body(http_body_util::Full::new(Bytes::new()))
        .ok()?;
    let resp = tokio::time::timeout(Duration::from_secs(5), proxy::client().request(req))
        .await
        .ok()?
        .ok()?;
    Some(resp.status().as_u16())
}

#[cfg(test)]
mod tests;
