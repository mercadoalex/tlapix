//! Lightweight built-in web UI for the Tlapix Certificate Guardian.
//!
//! Provides a server-rendered HTML dashboard with htmx for interactivity.
//! This is an optional component, only started when `WebUiConfig` is present.
//!
//! Hardening:
//! - Every dynamic value is HTML-escaped with [`escape_html`] before it is placed in
//!   a page (certificate subjects and issuers come from the network).
//! - htmx 1.9.12 and the stylesheet are served from the daemon itself under
//!   `/static/`, so no third-party script is loaded. The htmx file is embedded in
//!   the binary and the tag also carries a Subresource Integrity hash.
//! - A strict Content-Security-Policy (no inline script or style) and other
//!   security headers are added to every response.
//! - Pages require a bearer token with role `ui` (see [`crate::auth`]). The
//!   `/static/` assets are public because a browser cannot attach the header to a
//!   `<script>` or `<link>` request; they contain no data.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::{
    extract::State,
    http::{header, HeaderName, HeaderValue},
    middleware,
    response::{Html, IntoResponse, Response},
    routing::get,
    Router,
};
use tlapix_common::storage::Storage;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing;

use crate::auth::{require_auth, AuthState, Authenticator, Role};

/// htmx 1.9.12 (`dist/htmx.min.js` from unpkg), embedded in the binary.
const HTMX_JS: &[u8] = include_bytes!("../assets/htmx.min.js");
/// Subresource Integrity hash of [`HTMX_JS`] (matches the published htmx 1.9.12 hash).
const HTMX_SRI: &str = "sha384-ujb1lZYygJmzgSwoxRggbCHcjc0rB2XoQrxeTUQyRjrOnlCoYta87iKBWq3EsdM2";
const STYLES_CSS: &str = include_str!("../assets/tlapix.css");

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

// ---------------------------------------------------------------------------
// State shared across all handlers
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct AppState {
    storage: Storage,
}

// ---------------------------------------------------------------------------
// WebUiServer
// ---------------------------------------------------------------------------

/// Lightweight web UI server for operator dashboards.
pub struct WebUiServer;

impl WebUiServer {
    /// Build the router: authenticated pages, public static assets, security headers.
    pub fn router(storage: Storage, auth: Arc<Authenticator>) -> Router {
        let pages = Router::new()
            .route("/", get(dashboard_handler))
            .route("/certificates", get(certificates_handler))
            .route("/anomalies", get(anomalies_handler))
            .route("/actions", get(actions_handler))
            .route("/predictions", get(predictions_handler))
            .with_state(Arc::new(AppState { storage }))
            .layer(middleware::from_fn_with_state(
                AuthState {
                    auth,
                    role: Role::Ui,
                },
                require_auth,
            ));

        let assets = Router::new()
            .route("/static/htmx.min.js", get(htmx_handler))
            .route("/static/tlapix.css", get(css_handler));

        pages
            .merge(assets)
            .layer(middleware::map_response(security_headers))
    }

    /// Bind the listener and serve the web UI on the given address.
    ///
    /// Binding happens before this returns, so a bind failure is an error the caller
    /// can act on. The returned `JoinHandle` resolves when the server shuts down; the
    /// server stops gracefully when `cancel` is cancelled.
    pub async fn start(
        bind_addr: SocketAddr,
        storage: Storage,
        auth: Arc<Authenticator>,
        cancel: CancellationToken,
    ) -> Result<JoinHandle<()>> {
        let app = Self::router(storage, auth);
        let listener = tokio::net::TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("Web UI failed to bind to {bind_addr}"))?;
        tracing::info!("Web UI listening on http://{}", bind_addr);

        Ok(tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    cancel.cancelled().await;
                    tracing::info!("Web UI shutting down");
                })
                .await
                .unwrap_or_else(|e| {
                    tracing::error!("Web UI server error: {}", e);
                });
        }))
    }
}

/// Add the security headers to every response, including 401s.
pub(crate) async fn security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    let set = |h: &mut header::HeaderMap, name: HeaderName, value: &'static str| {
        h.insert(name, HeaderValue::from_static(value));
    };
    set(h, header::CONTENT_SECURITY_POLICY, CSP);
    set(h, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(h, header::X_FRAME_OPTIONS, "DENY");
    set(h, header::REFERRER_POLICY, "no-referrer");
    if !h.contains_key(header::CACHE_CONTROL) {
        set(h, header::CACHE_CONTROL, "no-store");
    }
    resp
}

// ---------------------------------------------------------------------------
// Static assets
// ---------------------------------------------------------------------------

async fn htmx_handler() -> impl IntoResponse {
    (
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        HTMX_JS,
    )
}

async fn css_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        STYLES_CSS,
    )
}

// ---------------------------------------------------------------------------
// Route Handlers
// ---------------------------------------------------------------------------

async fn dashboard_handler(State(state): State<Arc<AppState>>) -> Html<String> {
    let cert_count = state.storage.count_certificates().await.unwrap_or(0);
    let anomaly_count = state.storage.count_pending_directives().await.unwrap_or(0);
    let recent_actions = state
        .storage
        .list_recent_directives(5)
        .await
        .unwrap_or_default();

    let actions_html: String = if recent_actions.is_empty() {
        empty_row(4, "No recent actions")
    } else {
        recent_actions
            .iter()
            .map(|d| {
                format!(
                    "<tr><td>{}</td><td><span class=\"badge badge-{}\">{}</span></td><td>{}</td><td>{}</td></tr>",
                    escape_html(&d.action_type),
                    escape_html(&d.severity),
                    escape_html(&d.severity),
                    escape_html(&d.status),
                    escape_html(&format_timestamp(d.executed_at.unwrap_or(d.created_at))),
                )
            })
            .collect()
    };

    let body = format!(
        r#"<h1>Dashboard</h1>
        <div class="stats">
            <div class="stat-card">
                <div class="stat-value">{cert_count}</div>
                <div class="stat-label">Certificates</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{anomaly_count}</div>
                <div class="stat-label">Active Anomalies</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{action_count}</div>
                <div class="stat-label">Recent Actions</div>
            </div>
        </div>
        <h2>Recent Actions</h2>
        <div hx-get="/actions" hx-trigger="every 30s" hx-select="table" hx-swap="outerHTML">
            <table>
                <thead><tr><th>Action</th><th>Severity</th><th>Status</th><th>Time</th></tr></thead>
                <tbody>{actions_html}</tbody>
            </table>
        </div>"#,
        action_count = recent_actions.len(),
    );

    Html(page("Tlapix Certificate Guardian", &body))
}

async fn certificates_handler(State(state): State<Arc<AppState>>) -> Html<String> {
    let certs = state
        .storage
        .list_all_certificates(100)
        .await
        .unwrap_or_default();

    let rows_html: String = if certs.is_empty() {
        empty_row(6, "No certificates discovered")
    } else {
        certs
            .iter()
            .map(|c| {
                let fp_hex = hex_short(&c.fingerprint);
                let days_left = (c.not_after - chrono::Utc::now()).num_days();
                let expiry_class = if days_left < 0 {
                    "expired"
                } else if days_left < 14 {
                    "critical"
                } else if days_left < 30 {
                    "warning"
                } else {
                    "ok"
                };
                format!(
                    "<tr><td title=\"{}\">{}</td><td>{}</td><td>{}</td><td class=\"{}\">{} days</td><td>{}</td><td>{}</td></tr>",
                    hex_full(&c.fingerprint),
                    fp_hex,
                    escape_html(&c.subject),
                    escape_html(&c.issuer),
                    expiry_class,
                    days_left,
                    escape_html(&c.key_algorithm),
                    c.connection_count,
                )
            })
            .collect()
    };

    let body = format!(
        r#"<h1>Certificate Inventory</h1>
        <div hx-get="/certificates" hx-trigger="every 30s" hx-swap="outerHTML" hx-select="table">
            <table>
                <thead><tr><th>Fingerprint</th><th>Subject</th><th>Issuer</th><th>Expires</th><th>Algorithm</th><th>Connections</th></tr></thead>
                <tbody>{rows_html}</tbody>
            </table>
        </div>"#
    );

    Html(page("Certificates - Tlapix", &body))
}

async fn anomalies_handler(State(state): State<Arc<AppState>>) -> Html<String> {
    let anomalies = state
        .storage
        .list_directives_by_status("pending")
        .await
        .unwrap_or_default();

    let rows_html: String = if anomalies.is_empty() {
        empty_row(5, "No active anomalies")
    } else {
        anomalies
            .iter()
            .map(|d| {
                let fp_hex = hex_short(&d.cert_fingerprint);
                format!(
                    "<tr><td title=\"{}\">{}</td><td>{}</td><td><span class=\"badge badge-{}\">{}</span></td><td>{}</td><td>{}</td></tr>",
                    hex_full(&d.cert_fingerprint),
                    fp_hex,
                    escape_html(&d.action_type),
                    escape_html(&d.severity),
                    escape_html(&d.severity),
                    escape_html(d.reasoning.as_deref().unwrap_or("-")),
                    escape_html(&format_timestamp(d.created_at)),
                )
            })
            .collect()
    };

    let body = format!(
        r#"<h1>Active Anomalies</h1>
        <div hx-get="/anomalies" hx-trigger="every 30s" hx-swap="outerHTML" hx-select="table">
            <table>
                <thead><tr><th>Certificate</th><th>Action</th><th>Severity</th><th>Reason</th><th>Detected</th></tr></thead>
                <tbody>{rows_html}</tbody>
            </table>
        </div>"#
    );

    Html(page("Anomalies - Tlapix", &body))
}

async fn actions_handler(State(state): State<Arc<AppState>>) -> Html<String> {
    let actions = state
        .storage
        .list_recent_directives(50)
        .await
        .unwrap_or_default();

    let rows_html: String = if actions.is_empty() {
        empty_row(6, "No actions recorded")
    } else {
        actions
            .iter()
            .map(|d| {
                let fp_hex = hex_short(&d.cert_fingerprint);
                let status_class = match d.status.as_str() {
                    "executed" => "ok",
                    "failed" => "critical",
                    "expired" => "warning",
                    _ => "",
                };
                format!(
                    "<tr><td title=\"{}\">{}</td><td>{}</td><td><span class=\"badge badge-{}\">{}</span></td><td class=\"{}\">{}</td><td>{}</td><td>{}</td></tr>",
                    hex_full(&d.cert_fingerprint),
                    fp_hex,
                    escape_html(&d.action_type),
                    escape_html(&d.severity),
                    escape_html(&d.severity),
                    status_class,
                    escape_html(&d.status),
                    escape_html(d.failure_reason.as_deref().unwrap_or("-")),
                    escape_html(&format_timestamp(d.executed_at.unwrap_or(d.created_at))),
                )
            })
            .collect()
    };

    let body = format!(
        r#"<h1>Recent Actions</h1>
        <div hx-get="/actions" hx-trigger="every 30s" hx-swap="outerHTML" hx-select="table">
            <table>
                <thead><tr><th>Certificate</th><th>Action</th><th>Severity</th><th>Status</th><th>Reason</th><th>Time</th></tr></thead>
                <tbody>{rows_html}</tbody>
            </table>
        </div>"#
    );

    Html(page("Actions - Tlapix", &body))
}

async fn predictions_handler(State(state): State<Arc<AppState>>) -> Html<String> {
    let predictions = state
        .storage
        .list_all_renewal_predictions()
        .await
        .unwrap_or_default();

    let rows_html: String = if predictions.is_empty() {
        empty_row(5, "No active predictions")
    } else {
        predictions
            .iter()
            .map(|p| {
                let fp_hex = hex_short(&p.cert_fingerprint);
                let prob_class = if p.failure_probability >= 0.7 {
                    "critical"
                } else if p.failure_probability >= 0.5 {
                    "warning"
                } else {
                    "ok"
                };
                let renewal_icon = if p.renewal_activity_detected {
                    "&#10003;"
                } else {
                    "&#10007;"
                };
                format!(
                    "<tr><td title=\"{}\">{}</td><td>{} days</td><td class=\"{}\">{:.0}%</td><td><span class=\"badge badge-{}\">{}</span></td><td>{}</td></tr>",
                    hex_full(&p.cert_fingerprint),
                    fp_hex,
                    p.days_until_expiry,
                    prob_class,
                    p.failure_probability * 100.0,
                    escape_html(&p.severity),
                    escape_html(&p.severity),
                    renewal_icon,
                )
            })
            .collect()
    };

    let body = format!(
        r#"<h1>Renewal Predictions</h1>
        <div hx-get="/predictions" hx-trigger="every 30s" hx-swap="outerHTML" hx-select="table">
            <table>
                <thead><tr><th>Certificate</th><th>Expires In</th><th>Failure Prob.</th><th>Severity</th><th>Renewal Activity</th></tr></thead>
                <tbody>{rows_html}</tbody>
            </table>
        </div>"#
    );

    Html(page("Predictions - Tlapix", &body))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Escape a string for use in HTML text and in double- or single-quoted attributes.
pub(crate) fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Shared page layout. `title` and `body` are trusted markup built by the handlers;
/// every dynamic value inside `body` has already been escaped. The title is escaped here.
fn page(title: &str, body: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="htmx-config" content='{{"allowEval":false,"includeIndicatorStyles":false}}'>
    <title>{title}</title>
    <script src="/static/htmx.min.js" integrity="{HTMX_SRI}" crossorigin="anonymous"></script>
    <link rel="stylesheet" href="/static/tlapix.css">
</head>
<body>
    {NAV}
    <main>
        {body}
    </main>
</body>
</html>"#,
        title = escape_html(title),
    )
}

fn empty_row(cols: usize, text: &str) -> String {
    format!(
        "<tr><td colspan=\"{cols}\" class=\"empty\">{}</td></tr>",
        escape_html(text)
    )
}

fn hex_short(bytes: &[u8; 32]) -> String {
    format!(
        "{}..{}",
        hex::encode(&bytes[..3]),
        hex::encode(&bytes[29..])
    )
}

fn hex_full(bytes: &[u8; 32]) -> String {
    hex::encode(bytes)
}

fn format_timestamp(ms: i64) -> String {
    use chrono::TimeZone;
    chrono::Utc
        .timestamp_millis_opt(ms)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| "-".to_string())
}

// ---------------------------------------------------------------------------
// Static content
// ---------------------------------------------------------------------------

const NAV: &str = r#"<nav>
    <a href="/" class="brand">&#128026; Tlapix</a>
    <a href="/certificates">Certificates</a>
    <a href="/anomalies">Anomalies</a>
    <a href="/actions">Actions</a>
    <a href="/predictions">Predictions</a>
</nav>"#;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use tlapix_common::storage::{ActionDirectiveRow, RenewalPredictionRow};
    use tlapix_common::types::CertificateMetadata;

    const UI_TOKEN: &str = "ui-token-for-tests";
    const METRICS_TOKEN: &str = "metrics-token-for-tests";

    const PAYLOADS: [&str; 3] = [
        "<script>alert(1)</script>",
        "\"><img src=x onerror=alert(2)>",
        "' onmouseover=alert(3) x='",
    ];

    fn test_auth() -> Arc<Authenticator> {
        let h = |t: &str| hex::encode(Sha256::digest(t.as_bytes()));
        let json = format!(
            r#"[{{"id":"ui","role":"ui","sha256":"{}"}},{{"id":"m","role":"metrics","sha256":"{}"}}]"#,
            h(UI_TOKEN),
            h(METRICS_TOKEN)
        );
        Arc::new(Authenticator::from_json(&json).unwrap())
    }

    async fn serve(storage: Storage) -> (String, CancellationToken) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = WebUiServer::router(storage, test_auth());
        let cancel = CancellationToken::new();
        let c = cancel.clone();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move { c.cancelled().await })
                .await
                .unwrap();
        });
        (format!("http://{addr}"), cancel)
    }

    async fn get_with(url: &str, token: Option<&str>) -> reqwest::Response {
        let mut req = reqwest::Client::new().get(url);
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        req.send().await.unwrap()
    }

    fn cert(subject: &str, issuer: &str, alg: &str) -> CertificateMetadata {
        let now = chrono::Utc::now();
        CertificateMetadata {
            fingerprint: [7u8; 32],
            subject: subject.to_string(),
            issuer: issuer.to_string(),
            serial_number: "01".to_string(),
            not_before: now - chrono::Duration::days(30),
            not_after: now + chrono::Duration::days(335),
            sans: vec![],
            key_algorithm: alg.to_string(),
            key_size: 2048,
            chain_depth: 1,
            issuer_fingerprint: None,
            first_seen: now,
            last_seen: now,
            connection_count: 1,
            source_ip: None,
            destination_ip: None,
            sni_hostname: None,
            completeness_flags: 0,
        }
    }

    fn directive(id: &str, payload: &str, status: &str) -> ActionDirectiveRow {
        ActionDirectiveRow {
            id: id.to_string(),
            correlation_id: format!("corr-{id}"),
            cert_fingerprint: [7u8; 32],
            action_type: payload.to_string(),
            severity: payload.to_string(),
            reasoning: Some(payload.to_string()),
            status: status.to_string(),
            attempt_count: 0,
            created_at: 1_700_000_000_000,
            executed_at: None,
            expired_at: None,
            failure_reason: Some(payload.to_string()),
        }
    }

    #[test]
    fn escape_html_escapes_the_five_characters() {
        assert_eq!(
            escape_html(r#"<a href="x" onclick='y'>&"#),
            "&lt;a href=&quot;x&quot; onclick=&#39;y&#39;&gt;&amp;"
        );
        assert_eq!(escape_html("plain text 1.2"), "plain text 1.2");
    }

    #[tokio::test]
    async fn stored_xss_payloads_are_escaped_on_every_page() {
        let storage = Storage::open_in_memory().await.unwrap();
        for (i, p) in PAYLOADS.iter().enumerate() {
            let mut c = cert(p, p, p);
            c.fingerprint = [i as u8 + 1; 32];
            storage.upsert_certificate(&c).await.unwrap();
        }
        storage
            .upsert_certificate(&cert("ok", "ok", "ok"))
            .await
            .unwrap();
        for (i, p) in PAYLOADS.iter().enumerate() {
            // "pending" feeds the anomalies page, "failed" the actions page.
            storage
                .insert_action_directive(&directive(&format!("p{i}"), p, "pending"))
                .await
                .unwrap();
            storage
                .insert_action_directive(&directive(&format!("f{i}"), p, "failed"))
                .await
                .unwrap();
            storage
                .upsert_renewal_prediction(&RenewalPredictionRow {
                    cert_fingerprint: [i as u8 + 1; 32],
                    failure_probability: 0.9,
                    severity: p.to_string(),
                    days_until_expiry: 3,
                    renewal_activity_detected: false,
                    reasoning: Some(p.to_string()),
                    last_evaluated: 1_700_000_000_000,
                    created_at: 1_700_000_000_000,
                })
                .await
                .unwrap();
        }
        let (base, cancel) = serve(storage).await;

        for path in [
            "/",
            "/certificates",
            "/anomalies",
            "/actions",
            "/predictions",
        ] {
            let resp = get_with(&format!("{base}{path}"), Some(UI_TOKEN)).await;
            assert_eq!(resp.status(), 200, "{path}");
            let body = resp.text().await.unwrap();
            for p in PAYLOADS {
                assert!(!body.contains(p), "{path} contains raw payload {p:?}");
            }
            assert!(!body.contains("<script>alert"), "{path}");
            assert!(!body.contains("<img src=x"), "{path}");
            // Each page really rendered data (not an empty table), and escaped it.
            assert!(
                body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
                "{path}"
            );
        }
        cancel.cancel();
    }

    #[tokio::test]
    async fn pages_carry_security_headers_and_no_third_party_script() {
        let (base, cancel) = serve(Storage::open_in_memory().await.unwrap()).await;
        let resp = get_with(&format!("{base}/"), Some(UI_TOKEN)).await;
        assert_eq!(resp.status(), 200);
        let h = resp.headers().clone();
        let csp = h["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("script-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(!csp.contains("unsafe-inline") && !csp.contains("unsafe-eval"));
        assert_eq!(h["x-content-type-options"], "nosniff");
        assert_eq!(h["x-frame-options"], "DENY");
        assert_eq!(h["referrer-policy"], "no-referrer");
        assert_eq!(h["cache-control"], "no-store");

        let body = resp.text().await.unwrap();
        assert!(
            !body.contains("unpkg.com") && !body.contains("http://") && !body.contains("https://")
        );
        assert!(body.contains(r#"src="/static/htmx.min.js""#));
        assert!(body.contains(&format!(r#"integrity="{HTMX_SRI}""#)));
        assert!(!body.contains("<style") && !body.contains(" style="));

        // The embedded htmx matches the pinned integrity hash.
        use base64::Engine as _;
        let digest = sha2::Sha384::digest(HTMX_JS);
        let b64 = base64::engine::general_purpose::STANDARD.encode(digest);
        assert_eq!(format!("sha384-{b64}"), HTMX_SRI);

        // Errors carry the headers too.
        let resp = get_with(&format!("{base}/"), None).await;
        assert_eq!(resp.status(), 401);
        assert!(resp.headers().contains_key("content-security-policy"));
        cancel.cancel();
    }

    #[tokio::test]
    async fn static_assets_are_served_without_a_token() {
        let (base, cancel) = serve(Storage::open_in_memory().await.unwrap()).await;
        let js = get_with(&format!("{base}/static/htmx.min.js"), None).await;
        assert_eq!(js.status(), 200);
        assert_eq!(js.headers()["cache-control"], "public, max-age=86400");
        assert_eq!(js.bytes().await.unwrap().as_ref(), HTMX_JS);
        let css = get_with(&format!("{base}/static/tlapix.css"), None).await;
        assert_eq!(css.status(), 200);
        cancel.cancel();
    }

    #[tokio::test]
    async fn pages_require_a_ui_token() {
        let (base, cancel) = serve(Storage::open_in_memory().await.unwrap()).await;
        for path in [
            "/",
            "/certificates",
            "/anomalies",
            "/actions",
            "/predictions",
        ] {
            let url = format!("{base}{path}");
            let none = get_with(&url, None).await;
            assert_eq!(none.status(), 401, "{path} without token");
            assert!(none.headers().contains_key("www-authenticate"));
            assert_eq!(get_with(&url, Some("wrong")).await.status(), 401, "{path}");
            assert_eq!(
                get_with(&url, Some(METRICS_TOKEN)).await.status(),
                401,
                "{path} with a metrics token"
            );
            assert_eq!(get_with(&url, Some(UI_TOKEN)).await.status(), 200, "{path}");
        }
        cancel.cancel();
    }

    #[tokio::test]
    async fn start_returns_an_error_when_the_port_is_taken() {
        let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = taken.local_addr().unwrap();
        let r = WebUiServer::start(
            addr,
            Storage::open_in_memory().await.unwrap(),
            test_auth(),
            CancellationToken::new(),
        )
        .await;
        assert!(r.is_err());
    }
}
