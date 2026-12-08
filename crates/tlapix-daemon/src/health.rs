//! Health endpoint for Kubernetes liveness and readiness probes.
//!
//! `/healthz` answers 200 while the process is running. `/readyz` answers 200 only once
//! every service has started, and 503 before that and during shutdown. Both return a
//! fixed word and nothing about the system, so the endpoint is safe to leave unauthenticated.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::{http::StatusCode, routing::get, Router};
use tokio_util::sync::CancellationToken;
use tracing::info;

/// Builds the health router. `ready` is the readiness flag the daemon flips.
pub fn health_router(ready: Arc<AtomicBool>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(
            "/readyz",
            get(move || {
                let ready = ready.clone();
                async move {
                    if ready.load(Ordering::SeqCst) {
                        (StatusCode::OK, "ready")
                    } else {
                        (StatusCode::SERVICE_UNAVAILABLE, "not ready")
                    }
                }
            }),
        )
}

/// Binds the health endpoint and serves it until `cancel` fires.
///
/// Binding happens before this returns, so a port conflict is reported at startup
/// instead of surfacing later as failing probes.
pub async fn start_health_server(
    bind: SocketAddr,
    ready: Arc<AtomicBool>,
    cancel: CancellationToken,
) -> Result<tokio::task::JoinHandle<()>> {
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("cannot bind health endpoint on {bind}"))?;
    info!(addr = %bind, "Health endpoint listening (/healthz, /readyz)");

    let app = health_router(ready);
    Ok(tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move { cancel.cancelled().await })
            .await
            .ok();
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn get_status(addr: SocketAddr, path: &str) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        let status = response.split_whitespace().nth(1).unwrap().parse().unwrap();
        let body = response.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        (status, body)
    }

    async fn start() -> (SocketAddr, Arc<AtomicBool>, CancellationToken) {
        // Reserve a free port, then let the server bind it.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let ready = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        start_health_server(addr, ready.clone(), cancel.clone())
            .await
            .unwrap();
        (addr, ready, cancel)
    }

    #[tokio::test]
    async fn healthz_is_ok_before_the_daemon_is_ready() {
        let (addr, _ready, cancel) = start().await;
        assert_eq!(get_status(addr, "/healthz").await, (200, "ok".to_string()));
        cancel.cancel();
    }

    #[tokio::test]
    async fn readyz_follows_the_readiness_flag() {
        let (addr, ready, cancel) = start().await;
        assert_eq!(get_status(addr, "/readyz").await.0, 503);
        ready.store(true, Ordering::SeqCst);
        assert_eq!(
            get_status(addr, "/readyz").await,
            (200, "ready".to_string())
        );
        ready.store(false, Ordering::SeqCst);
        assert_eq!(get_status(addr, "/readyz").await.0, 503);
        cancel.cancel();
    }

    #[tokio::test]
    async fn only_the_two_health_paths_exist_and_nothing_leaks() {
        let (addr, ready, cancel) = start().await;
        ready.store(true, Ordering::SeqCst);
        for path in ["/", "/metrics", "/api", "/healthz/extra"] {
            assert_eq!(get_status(addr, path).await.0, 404, "{path}");
        }
        let (_, body) = get_status(addr, "/readyz").await;
        assert_eq!(body, "ready");
        cancel.cancel();
    }

    #[tokio::test]
    async fn a_port_conflict_is_reported_at_startup() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = taken.local_addr().unwrap();
        let err = start_health_server(
            addr,
            Arc::new(AtomicBool::new(false)),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("cannot bind health endpoint"),
            "{err}"
        );
    }
}
