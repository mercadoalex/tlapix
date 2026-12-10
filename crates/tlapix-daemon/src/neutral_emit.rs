//! Emitters for the neutral titanops event.
//!
//! Status: built and tested with local mock servers; not run against a real receiver. The
//! gateway ingest endpoint and channel authentication arrive with F3 (F3.8), so every event
//! sent from here is `unauthenticated`.
//!
//! Safe by default: with no `TITANOPS_EVENTS_*` variable the mode is `disabled`, no queue,
//! no task and no network call exist, and [`NeutralPipeline::publish`] returns at once.
//!
//! | Variable                      | Meaning                                              |
//! |-------------------------------|------------------------------------------------------|
//! | `TITANOPS_EVENTS_MODE`        | `disabled` (default), `dryrun`, `http`. Other = error |
//! | `TITANOPS_EVENTS_URL`         | `http` only. https, or http to a loopback host        |
//! | `TITANOPS_EVENTS_TOKEN_FILE`  | `http` only. File with the bearer token (max 4 KiB)   |
//! | `TITANOPS_EVENTS_FILE`        | `dryrun` only, optional. One JSON line per event      |
//!
//! The HTTP emitter reads the token file at send time (rotation works), sends nothing
//! without a readable, non-empty, control-character-free token, follows no redirect, ignores proxy environment variables, has a
//! 5 s timeout, bounds request and response, and never puts the token or the URL in an error.

use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tracing::{debug, warn};

use tlapix_common::neutral_event::cloudevent::MarshalError;
use tlapix_common::neutral_event::validate::has_control;
use tlapix_common::neutral_event::{
    marshal_cloud_event, Event, TrustLevel, CLOUD_EVENTS_CONTENT_TYPE, MAX_CLOUD_EVENT_BYTES,
};

use crate::neutral_map::{
    map_action, map_near_expiry, map_shadow_risk, ActionOutput, EventContext, MapError,
};

/// Largest token file accepted.
pub const MAX_TOKEN_FILE_BYTES: usize = 4096;
/// Largest response body read before it is discarded.
pub const MAX_RESPONSE_BYTES: usize = 4096;
/// Request timeout.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Events waiting for the sender task. A full queue drops the new event.
pub const QUEUE_CAPACITY: usize = 64;

/// Errors from an emitter. Messages never contain the token, the URL or event content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EmitError {
    #[error("event is not valid for emission")]
    Invalid,
    #[error("trust level internal is not allowed")]
    TrustInternal,
    #[error("serialized event is larger than the limit")]
    TooLarge,
    #[error("no bearer token available: nothing was sent")]
    NoToken,
    #[error("bearer token file is unusable: nothing was sent")]
    BadToken,
    #[error("request timed out")]
    Timeout,
    #[error("request failed")]
    Transport,
    #[error("receiver answered with status {0}")]
    Status(u16),
    #[error("local output failed")]
    Io,
}

/// Configuration errors at startup (fail closed).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("TITANOPS_EVENTS_MODE must be disabled, dryrun or http")]
    UnknownMode,
    #[error("TITANOPS_EVENTS_URL is required in http mode")]
    MissingUrl,
    #[error("TITANOPS_EVENTS_TOKEN_FILE is required in http mode")]
    MissingTokenFile,
    #[error("TITANOPS_EVENTS_URL must be https, or http to a loopback host, without credentials")]
    BadUrl,
}

/// Boxed future, so `Emitter` is object safe without an extra crate.
pub type EmitFuture<'a> = Pin<Box<dyn Future<Output = Result<(), EmitError>> + Send + 'a>>;

/// Sends one event. Implementations must call [`prepare`] and send only its output.
pub trait Emitter: Send + Sync {
    fn emit<'a>(&'a self, event: &'a Event) -> EmitFuture<'a>;
}

/// The checked bytes that may leave the process: never `internal`, passes `check` (inside
/// `marshal_cloud_event`), at most `MAX_CLOUD_EVENT_BYTES`.
pub fn prepare(event: &Event) -> Result<Vec<u8>, EmitError> {
    if event.trust_level == TrustLevel::Internal {
        return Err(EmitError::TrustInternal);
    }
    marshal_cloud_event(event).map_err(|e| match e {
        MarshalError::TooLarge => EmitError::TooLarge,
        _ => EmitError::Invalid,
    })
}

/// Default emitter: does nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NopEmitter;

impl Emitter for NopEmitter {
    fn emit<'a>(&'a self, _event: &'a Event) -> EmitFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

/// Dry run: one JSON line per event to a file, or to the log. No network.
#[derive(Debug, Clone)]
pub struct DryRunEmitter {
    file: Option<PathBuf>,
}

impl DryRunEmitter {
    pub fn new(file: Option<PathBuf>) -> Self {
        Self { file }
    }
}

impl Emitter for DryRunEmitter {
    fn emit<'a>(&'a self, event: &'a Event) -> EmitFuture<'a> {
        Box::pin(async move {
            let mut line = prepare(event)?;
            match &self.file {
                Some(path) => {
                    line.push(b'\n');
                    let mut f = tokio::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)
                        .await
                        .map_err(|_| EmitError::Io)?;
                    f.write_all(&line).await.map_err(|_| EmitError::Io)?;
                    // tokio::fs::File writes in the background; flush before it is dropped.
                    f.flush().await.map_err(|_| EmitError::Io)?;
                }
                None => {
                    // prepare() output is valid UTF-8 JSON.
                    tracing::info!(target: "titanops_events_dryrun", event = %String::from_utf8_lossy(&line));
                }
            }
            Ok(())
        })
    }
}

/// True for `https`, or `http` with a loopback host; false for credentials in the URL.
pub fn url_allowed(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => match url.host_str() {
            Some(h) => {
                let h = h.trim_start_matches('[').trim_end_matches(']');
                h.eq_ignore_ascii_case("localhost")
                    || h.parse::<IpAddr>()
                        .map(|ip| ip.is_loopback())
                        .unwrap_or(false)
            }
            None => false,
        },
        _ => false,
    }
}

/// Read the bearer token: at most 4 KiB, trimmed, non-empty, no control characters.
pub async fn read_token(path: &Path) -> Result<String, EmitError> {
    let f = tokio::fs::File::open(path)
        .await
        .map_err(|_| EmitError::NoToken)?;
    let mut buf = Vec::new();
    f.take(MAX_TOKEN_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .await
        .map_err(|_| EmitError::NoToken)?;
    if buf.len() > MAX_TOKEN_FILE_BYTES {
        return Err(EmitError::BadToken);
    }
    let s = std::str::from_utf8(&buf).map_err(|_| EmitError::BadToken)?;
    let t = s.trim();
    if t.is_empty() {
        return Err(EmitError::NoToken);
    }
    if has_control(t) || t.chars().any(char::is_whitespace) {
        return Err(EmitError::BadToken);
    }
    Ok(t.to_string())
}

/// HTTP emitter. Build with [`HttpEmitter::new`], which enforces the URL policy.
pub struct HttpEmitter {
    client: reqwest::Client,
    url: reqwest::Url,
    token_file: PathBuf,
}

impl HttpEmitter {
    pub fn new(url: &str, token_file: PathBuf) -> Result<Self, ConfigError> {
        Self::with_timeout(url, token_file, REQUEST_TIMEOUT)
    }

    /// As [`HttpEmitter::new`] with a custom timeout (tests).
    pub fn with_timeout(
        url: &str,
        token_file: PathBuf,
        timeout: Duration,
    ) -> Result<Self, ConfigError> {
        if !url_allowed(url) {
            return Err(ConfigError::BadUrl);
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .map_err(|_| ConfigError::BadUrl)?;
        Ok(Self {
            client,
            url: reqwest::Url::parse(url).map_err(|_| ConfigError::BadUrl)?,
            token_file,
        })
    }
}

impl Emitter for HttpEmitter {
    fn emit<'a>(&'a self, event: &'a Event) -> EmitFuture<'a> {
        Box::pin(async move {
            let body = prepare(event)?;
            // No token, no request.
            let token = read_token(&self.token_file).await?;
            let mut auth = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| EmitError::BadToken)?;
            auth.set_sensitive(true);
            let mut resp = self
                .client
                .post(self.url.clone())
                .header(reqwest::header::AUTHORIZATION, auth)
                .header(reqwest::header::CONTENT_TYPE, CLOUD_EVENTS_CONTENT_TYPE)
                .body(body)
                .send()
                .await
                .map_err(|e| {
                    if e.is_timeout() {
                        EmitError::Timeout
                    } else {
                        EmitError::Transport
                    }
                })?;
            let status = resp.status();
            // Read a bounded part of the body and discard it.
            let mut read = 0usize;
            while read < MAX_RESPONSE_BYTES {
                match resp.chunk().await {
                    Ok(Some(c)) => read += c.len(),
                    _ => break,
                }
            }
            if status.is_success() {
                Ok(())
            } else {
                Err(EmitError::Status(status.as_u16()))
            }
        })
    }
}

/// Mode from `TITANOPS_EVENTS_MODE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    #[default]
    Disabled,
    DryRun,
    Http,
}

/// Emitter settings from the environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EmitConfig {
    pub mode: Mode,
    pub url: Option<String>,
    pub token_file: Option<PathBuf>,
    pub file: Option<PathBuf>,
}

impl EmitConfig {
    /// Parse through `get` (pass `|k| std::env::var(k).ok()`). An unknown mode is an error.
    /// Empty values count as unset.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let val = |k: &str| {
            get(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let mode = match val("TITANOPS_EVENTS_MODE").as_deref() {
            None | Some("disabled") => Mode::Disabled,
            Some("dryrun") => Mode::DryRun,
            Some("http") => Mode::Http,
            Some(_) => return Err(ConfigError::UnknownMode),
        };
        let cfg = Self {
            mode,
            url: val("TITANOPS_EVENTS_URL"),
            token_file: val("TITANOPS_EVENTS_TOKEN_FILE").map(PathBuf::from),
            file: val("TITANOPS_EVENTS_FILE").map(PathBuf::from),
        };
        if mode == Mode::Http {
            let url = cfg.url.as_deref().ok_or(ConfigError::MissingUrl)?;
            if cfg.token_file.is_none() {
                return Err(ConfigError::MissingTokenFile);
            }
            if !url_allowed(url) {
                return Err(ConfigError::BadUrl);
            }
        }
        Ok(cfg)
    }
}

/// Counters for events that did not leave. Read them with the accessors.
#[derive(Debug, Default)]
pub struct Counters {
    sent: AtomicU64,
    dropped_queue_full: AtomicU64,
    dropped_rejected: AtomicU64,
    failed: AtomicU64,
}

impl Counters {
    pub fn sent(&self) -> u64 {
        self.sent.load(Ordering::Relaxed)
    }
    pub fn dropped_queue_full(&self) -> u64 {
        self.dropped_queue_full.load(Ordering::Relaxed)
    }
    pub fn dropped_rejected(&self) -> u64 {
        self.dropped_rejected.load(Ordering::Relaxed)
    }
    pub fn failed(&self) -> u64 {
        self.failed.load(Ordering::Relaxed)
    }
}

/// Maps tlapix output to events and hands them to a bounded queue. `publish_*` never
/// blocks and never fails the caller. In `disabled` mode there is no queue and no mapping.
pub struct NeutralPipeline {
    ctx: EventContext,
    queue: Option<mpsc::Sender<Event>>,
    counters: Arc<Counters>,
}

impl NeutralPipeline {
    /// A pipeline that does nothing. This is the default.
    pub fn disabled() -> Self {
        Self {
            ctx: EventContext::default(),
            queue: None,
            counters: Arc::default(),
        }
    }

    /// Build from configuration. Must run inside a tokio runtime when the mode is not
    /// `disabled` (it spawns the sender task).
    pub fn from_config(cfg: &EmitConfig, ctx: EventContext) -> Result<Self, ConfigError> {
        let emitter: Arc<dyn Emitter> = match cfg.mode {
            Mode::Disabled => {
                return Ok(Self {
                    ctx,
                    ..Self::disabled()
                })
            }
            Mode::DryRun => Arc::new(DryRunEmitter::new(cfg.file.clone())),
            Mode::Http => Arc::new(HttpEmitter::new(
                cfg.url.as_deref().ok_or(ConfigError::MissingUrl)?,
                cfg.token_file
                    .clone()
                    .ok_or(ConfigError::MissingTokenFile)?,
            )?),
        };
        Ok(Self::with_emitter(emitter, ctx, QUEUE_CAPACITY))
    }

    /// Run `emitter` behind a bounded queue of `capacity` events.
    pub fn with_emitter(emitter: Arc<dyn Emitter>, ctx: EventContext, capacity: usize) -> Self {
        let (tx, mut rx) = mpsc::channel::<Event>(capacity.max(1));
        let counters = Arc::new(Counters::default());
        let c = counters.clone();
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                match emitter.emit(&ev).await {
                    Ok(()) => {
                        c.sent.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        c.failed.fetch_add(1, Ordering::Relaxed);
                        // Error text and event type only: no payload, no token, no URL.
                        warn!(event_type = %ev.event_type, error = %e, "neutral event not delivered");
                    }
                }
            }
        });
        Self {
            ctx,
            queue: Some(tx),
            counters,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.queue.is_some()
    }

    pub fn counters(&self) -> &Counters {
        &self.counters
    }

    fn submit(&self, mapped: Result<Event, MapError>) {
        let Some(q) = &self.queue else { return };
        match mapped {
            Ok(ev) => {
                if q.try_send(ev).is_err() {
                    self.counters
                        .dropped_queue_full
                        .fetch_add(1, Ordering::Relaxed);
                    warn!("neutral event dropped: queue full or closed");
                }
            }
            Err(e) => {
                self.counters
                    .dropped_rejected
                    .fetch_add(1, Ordering::Relaxed);
                // Only the error kind, and violation field and code. Never the value.
                match &e {
                    MapError::Rejected(v) => {
                        let list: Vec<String> = v.iter().map(|(f, c)| format!("{f}:{c}")).collect();
                        warn!(violations = %list.join(","), "neutral event dropped");
                    }
                    other => debug!(reason = %other, "neutral event dropped"),
                }
            }
        }
    }

    /// Map and queue the output of an action.
    pub fn publish_action(&self, out: &ActionOutput<'_>) {
        if self.queue.is_some() {
            self.submit(map_action(&self.ctx, out));
        }
    }

    /// Map and queue a near-expiry finding.
    pub fn publish_near_expiry(
        &self,
        fingerprint: &str,
        days_remaining: u32,
        severity: tlapix_common::types::Severity,
    ) {
        if self.queue.is_some() {
            self.submit(map_near_expiry(
                &self.ctx,
                fingerprint,
                days_remaining,
                severity,
                chrono::Utc::now(),
            ));
        }
    }

    /// Map and queue a shadow certificate risk.
    pub fn publish_shadow_risk(&self, fingerprint: &str, risk: tlapix_common::types::RiskLevel) {
        if self.queue.is_some() {
            self.submit(map_shadow_risk(
                &self.ctx,
                fingerprint,
                risk,
                chrono::Utc::now(),
            ));
        }
    }
}

/// Build the pipeline from the process environment.
pub fn pipeline_from_env() -> Result<NeutralPipeline, ConfigError> {
    let get = |k: &str| std::env::var(k).ok();
    let cfg = EmitConfig::from_env(get)?;
    NeutralPipeline::from_config(&cfg, EventContext::from_env(get))
}

// Keep the size constant referenced so a change to the bound shows up in this module's docs.
const _: () = assert!(MAX_CLOUD_EVENT_BYTES > 0);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::neutral_map::map_action_with;
    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const FP: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const SECRET_TOKEN: &str = "tok-s3cr3t-value-0123456789";

    fn ctx() -> EventContext {
        EventContext {
            node: Some("node-a".into()),
            ..EventContext::default()
        }
    }

    fn event() -> Event {
        let out = ActionOutput {
            correlation_id: "c1",
            cert_fingerprint: FP,
            action_type: "alert",
            severity: "high",
            timestamp: "2026-12-10T12:00:00Z",
            reasoning: None,
            failed: false,
        };
        map_action_with(&ctx(), &out, "018f3c1e-7b2a-7c3d-9e4f-5a6b7c8d9e0f".into()).unwrap()
    }

    fn token_file(content: &str) -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("token");
        std::fs::write(&p, content).unwrap();
        (d, p)
    }

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    }

    // ---- config -------------------------------------------------------------

    #[test]
    fn default_mode_is_disabled_and_has_no_queue() {
        let cfg = EmitConfig::from_env(env(&[])).unwrap();
        assert_eq!(cfg.mode, Mode::Disabled);
        let p = NeutralPipeline::from_config(&cfg, ctx()).unwrap();
        assert!(!p.is_enabled());
        // Publishing does nothing, not even counting.
        p.publish_shadow_risk(FP, tlapix_common::types::RiskLevel::High);
        assert_eq!(p.counters().dropped_rejected() + p.counters().sent(), 0);
        // from_config works outside a runtime in disabled mode (no task is spawned).
    }

    #[test]
    fn explicit_disabled_and_empty_values() {
        let cfg = EmitConfig::from_env(env(&[("TITANOPS_EVENTS_MODE", " disabled ")])).unwrap();
        assert_eq!(cfg.mode, Mode::Disabled);
        let cfg = EmitConfig::from_env(env(&[("TITANOPS_EVENTS_MODE", "")])).unwrap();
        assert_eq!(cfg.mode, Mode::Disabled);
    }

    #[test]
    fn unknown_mode_fails_closed() {
        for m in ["Http", "on", "true", "1", "http2", "off"] {
            let m: &'static str = Box::leak(m.to_string().into_boxed_str());
            let r =
                EmitConfig::from_env(move |k| (k == "TITANOPS_EVENTS_MODE").then(|| m.to_string()));
            assert_eq!(r.unwrap_err(), ConfigError::UnknownMode, "{m}");
        }
    }

    #[test]
    fn http_mode_needs_url_token_file_and_allowed_url() {
        assert_eq!(
            EmitConfig::from_env(env(&[("TITANOPS_EVENTS_MODE", "http")])).unwrap_err(),
            ConfigError::MissingUrl
        );
        let r = EmitConfig::from_env(env(&[
            ("TITANOPS_EVENTS_MODE", "http"),
            ("TITANOPS_EVENTS_URL", "https://e.example/in"),
        ]));
        assert_eq!(r.unwrap_err(), ConfigError::MissingTokenFile);
        let r = EmitConfig::from_env(env(&[
            ("TITANOPS_EVENTS_MODE", "http"),
            ("TITANOPS_EVENTS_URL", "http://example.com/in"),
            ("TITANOPS_EVENTS_TOKEN_FILE", "/t"),
        ]));
        assert_eq!(r.unwrap_err(), ConfigError::BadUrl);
        let r = EmitConfig::from_env(env(&[
            ("TITANOPS_EVENTS_MODE", "http"),
            ("TITANOPS_EVENTS_URL", "https://e.example/in"),
            ("TITANOPS_EVENTS_TOKEN_FILE", "/t"),
        ]))
        .unwrap();
        assert_eq!(r.mode, Mode::Http);
    }

    #[test]
    fn url_policy() {
        for ok in [
            "https://events.example.com/ingest",
            "https://10.0.0.5:8443/x",
            "http://127.0.0.1:8080/x",
            "http://127.1.2.3/x",
            "http://localhost:9/x",
            "http://LOCALHOST/x",
            "http://[::1]:8080/x",
        ] {
            assert!(url_allowed(ok), "{ok}");
        }
        for bad in [
            "http://example.com/x",
            "http://10.0.0.5/x",
            "http://127.0.0.1.example.com/x",
            "http://localhost.example.com/x",
            "ftp://localhost/x",
            "file:///etc/passwd",
            "https://user:pw@events.example.com/x",
            "http://user@127.0.0.1/x",
            "https://",
            "not a url",
            "",
        ] {
            assert!(!url_allowed(bad), "{bad}");
        }
    }

    // ---- token ----------------------------------------------------------------

    #[tokio::test]
    async fn token_file_rules() {
        let (_d, p) = token_file("  abc123\n");
        assert_eq!(read_token(&p).await.unwrap(), "abc123");
        for bad in ["", "   \n", "ab\ncd", "ab cd", "ab\u{0007}cd", "ab\u{202e}"] {
            let (_d, p) = token_file(bad);
            assert!(read_token(&p).await.is_err(), "{bad:?}");
        }
        let (_d, p) = token_file(&"a".repeat(MAX_TOKEN_FILE_BYTES + 1));
        assert_eq!(read_token(&p).await.unwrap_err(), EmitError::BadToken);
        let (_d, p) = token_file(&"a".repeat(MAX_TOKEN_FILE_BYTES));
        assert!(read_token(&p).await.is_ok());
        assert_eq!(
            read_token(Path::new("/nonexistent/token"))
                .await
                .unwrap_err(),
            EmitError::NoToken
        );
    }

    // ---- http emitter ---------------------------------------------------------

    #[tokio::test]
    async fn http_sends_bearer_and_cloudevents_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/in"))
            .and(header(
                "authorization",
                format!("Bearer {SECRET_TOKEN}").as_str(),
            ))
            .and(header("content-type", "application/cloudevents+json"))
            .and(body_string_contains("\"type\":\"io.titanops.event.v1\""))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&server)
            .await;
        let (_d, p) = token_file(SECRET_TOKEN);
        let em = HttpEmitter::new(&format!("{}/in", server.uri()), p).unwrap();
        em.emit(&event()).await.unwrap();
    }

    #[tokio::test]
    async fn token_is_read_at_send_time() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(header("authorization", "Bearer second"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let (_d, p) = token_file("first");
        let em = HttpEmitter::new(&server.uri(), p.clone()).unwrap();
        std::fs::write(&p, "second").unwrap();
        em.emit(&event()).await.unwrap();
    }

    #[tokio::test]
    async fn no_token_means_no_request() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let d = tempfile::tempdir().unwrap();
        let missing = d.path().join("nope");
        let em = HttpEmitter::new(&server.uri(), missing).unwrap();
        assert_eq!(em.emit(&event()).await.unwrap_err(), EmitError::NoToken);

        for content in ["", "\n  \n", "a b", "a\nb"] {
            let (_d, p) = token_file(content);
            let em = HttpEmitter::new(&server.uri(), p).unwrap();
            assert!(em.emit(&event()).await.is_err(), "{content:?}");
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn redirect_is_not_followed() {
        let target = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&target)
            .await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", format!("{}/steal", target.uri()).as_str()),
            )
            .expect(1)
            .mount(&server)
            .await;
        let (_d, p) = token_file(SECRET_TOKEN);
        let em = HttpEmitter::new(&server.uri(), p).unwrap();
        assert_eq!(em.emit(&event()).await.unwrap_err(), EmitError::Status(307));
        assert!(target.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn proxy_environment_is_ignored() {
        let proxy = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&proxy)
            .await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(header(
                "authorization",
                format!("Bearer {SECRET_TOKEN}").as_str(),
            ))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let (_d, p) = token_file(SECRET_TOKEN);
        // reqwest reads the proxy variables when the client is built, so the window is short.
        std::env::set_var("HTTP_PROXY", proxy.uri());
        std::env::set_var("http_proxy", proxy.uri());
        let em = HttpEmitter::new(&server.uri(), p);
        std::env::remove_var("HTTP_PROXY");
        std::env::remove_var("http_proxy");
        em.unwrap().emit(&event()).await.unwrap();
        assert!(proxy.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn non_2xx_is_an_error_without_token_or_url() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(500).set_body_string(format!("echo {SECRET_TOKEN}")),
            )
            .mount(&server)
            .await;
        let (_d, p) = token_file(SECRET_TOKEN);
        let em = HttpEmitter::new(&server.uri(), p).unwrap();
        let err = em.emit(&event()).await.unwrap_err();
        assert_eq!(err, EmitError::Status(500));
        let text = format!("{err} {err:?}");
        assert!(!text.contains(SECRET_TOKEN) && !text.contains(&server.uri()));
    }

    #[tokio::test]
    async fn timeout_and_transport_errors_hide_token_and_url() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(3)))
            .mount(&server)
            .await;
        let (_d, p) = token_file(SECRET_TOKEN);
        let em = HttpEmitter::with_timeout(&server.uri(), p.clone(), Duration::from_millis(200))
            .unwrap();
        let err = em.emit(&event()).await.unwrap_err();
        assert_eq!(err, EmitError::Timeout);
        assert!(!format!("{err:?}").contains(SECRET_TOKEN));

        // Nothing listens on port 1.
        let em = HttpEmitter::new("http://127.0.0.1:1/x", p).unwrap();
        let err = em.emit(&event()).await.unwrap_err();
        assert_eq!(err, EmitError::Transport);
        assert!(!err.to_string().contains("127.0.0.1"));
    }

    #[tokio::test]
    async fn large_response_is_bounded_and_discarded() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(5 * 1024 * 1024)))
            .mount(&server)
            .await;
        let (_d, p) = token_file(SECRET_TOKEN);
        let em = HttpEmitter::new(&server.uri(), p).unwrap();
        em.emit(&event()).await.unwrap();
    }

    #[test]
    fn http_emitter_refuses_bad_urls() {
        for bad in [
            "http://example.com/x",
            "ftp://127.0.0.1/",
            "https://u:p@h.example/",
        ] {
            assert!(HttpEmitter::new(bad, PathBuf::from("/t")).is_err(), "{bad}");
        }
    }

    // ---- prepare / guards -----------------------------------------------------

    #[tokio::test]
    async fn internal_trust_is_never_sent() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let (_d, p) = token_file(SECRET_TOKEN);
        let em = HttpEmitter::new(&server.uri(), p).unwrap();
        let mut e = event();
        e.trust_level = TrustLevel::Internal;
        assert_eq!(prepare(&e).unwrap_err(), EmitError::TrustInternal);
        assert_eq!(em.emit(&e).await.unwrap_err(), EmitError::TrustInternal);
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn invalid_event_is_never_sent() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let (_d, p) = token_file(SECRET_TOKEN);
        let em = HttpEmitter::new(&server.uri(), p).unwrap();
        // A credential-looking attribute key, set after mapping (bypassing the mapper).
        let mut e = event();
        e.evidence[0]
            .attributes
            .insert("api_token".into(), "1".into());
        assert_eq!(em.emit(&e).await.unwrap_err(), EmitError::Invalid);
        let mut e = event();
        e.evidence[0].summary = "password=hunter2".into();
        assert_eq!(prepare(&e).unwrap_err(), EmitError::Invalid);
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    // ---- dry run --------------------------------------------------------------

    #[tokio::test]
    async fn dryrun_writes_one_line_per_event_and_no_network() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("events.jsonl");
        let em = DryRunEmitter::new(Some(f.clone()));
        em.emit(&event()).await.unwrap();
        em.emit(&event()).await.unwrap();
        let text = std::fs::read_to_string(&f).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("{\"specversion\":\"1.0\""));
        let mut e = event();
        e.trust_level = TrustLevel::Internal;
        assert!(em.emit(&e).await.is_err());
        assert_eq!(std::fs::read_to_string(&f).unwrap().lines().count(), 2);
    }

    #[tokio::test]
    async fn nop_emitter_accepts_everything_and_sends_nothing() {
        assert!(NopEmitter.emit(&event()).await.is_ok());
    }

    // ---- pipeline -------------------------------------------------------------

    struct Slow(tokio::sync::Notify);
    impl Emitter for Slow {
        fn emit<'a>(&'a self, _e: &'a Event) -> EmitFuture<'a> {
            Box::pin(async move {
                self.0.notified().await;
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn full_queue_drops_with_counter_and_does_not_block() {
        let slow = Arc::new(Slow(tokio::sync::Notify::new()));
        let p = NeutralPipeline::with_emitter(slow.clone(), ctx(), 1);
        let out = ActionOutput {
            correlation_id: "c",
            cert_fingerprint: FP,
            action_type: "alert",
            severity: "low",
            timestamp: "2026-12-10T12:00:00Z",
            reasoning: None,
            failed: false,
        };
        // First is taken by the worker (blocked), second fills the queue, rest drop.
        for _ in 0..10 {
            p.publish_action(&out);
            tokio::task::yield_now().await;
        }
        assert!(
            p.counters().dropped_queue_full() >= 7,
            "{}",
            p.counters().dropped_queue_full()
        );
        slow.0.notify_waiters();
    }

    #[tokio::test]
    async fn pipeline_drops_rejected_events_and_counts_them() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("e.jsonl");
        let p =
            NeutralPipeline::with_emitter(Arc::new(DryRunEmitter::new(Some(f.clone()))), ctx(), 8);
        let mut out = ActionOutput {
            correlation_id: "c",
            cert_fingerprint: FP,
            action_type: "renew",
            severity: "high",
            timestamp: "2026-12-10T12:00:00Z",
            reasoning: Some("failed, token=abcdefgh"),
            failed: true,
        };
        p.publish_action(&out);
        assert_eq!(p.counters().dropped_rejected(), 1);
        out.reasoning = Some("acme order failed");
        p.publish_action(&out);
        for _ in 0..50 {
            if p.counters().sent() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(p.counters().sent(), 1);
        let text = std::fs::read_to_string(&f).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(!text.contains("abcdefgh"));
    }

    #[tokio::test]
    async fn http_pipeline_end_to_end_with_loopback_server() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(header("authorization", "Bearer pipe-token"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let (_d, tf) = token_file("pipe-token");
        let cfg = EmitConfig {
            mode: Mode::Http,
            url: Some(server.uri()),
            token_file: Some(tf),
            file: None,
        };
        let p = NeutralPipeline::from_config(&cfg, ctx()).unwrap();
        assert!(p.is_enabled());
        p.publish_shadow_risk(FP, tlapix_common::types::RiskLevel::High);
        for _ in 0..100 {
            if p.counters().sent() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(p.counters().sent(), 1);
    }

    #[tokio::test]
    async fn export_service_default_has_no_neutral_pipeline() {
        // Attaching a disabled pipeline leaves ExportService unchanged.
        let svc = crate::export::ExportService::new(
            &tlapix_common::config::ObservabilityConfig {
                otlp_endpoint: None,
                otlp_auth_token: None,
                otlp_export_interval_secs: 60,
                prometheus_bind: None,
                statsd_endpoint: None,
                audit_retention_days: 90,
                metrics_auth: Default::default(),
            },
            vec![],
        )
        .unwrap();
        let svc = svc.with_neutral(NeutralPipeline::disabled());
        assert!(svc.neutral().is_none());
        assert!(!svc.has_any_channel());
    }
}
