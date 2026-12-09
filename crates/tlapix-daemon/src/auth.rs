//! Bearer-token authentication for the web UI and the Prometheus endpoint.
//!
//! Design (mirrors the Earthworm and Quack auth work):
//! - Tokens are random secrets; only their SHA-256 is configured, so a leaked
//!   configuration file does not reveal a usable token.
//! - Each token has a role (`ui` or `metrics`). An endpoint accepts only tokens of
//!   its own role, so a metrics scraper cannot read the UI and vice versa.
//! - The digest comparison is constant time ([`subtle`]) and runs against every
//!   configured credential, so timing does not reveal which one matched.
//! - Startup fails closed: without a token list the endpoint refuses to start,
//!   unless authentication is explicitly disabled AND the bind address is loopback.
//!
//! Create a token and its digest with:
//!
//! ```text
//! TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
//! printf %s "$TOKEN" | sha256sum
//! ```
//!
//! The token list is a JSON array: `[{"id":"ops","role":"ui","sha256":"<hex>"}]`.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use axum::{
    extract::{Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tlapix_common::config::AuthConfig;

/// What a credential may access. The roles never overlap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// The web UI.
    Ui,
    /// The Prometheus `/metrics` endpoint.
    Metrics,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Role::Ui => "ui",
            Role::Metrics => "metrics",
        }
    }
}

/// One entry of the token list.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenEntry {
    pub id: String,
    pub role: Role,
    /// Lowercase hex SHA-256 of the token.
    pub sha256: String,
}

#[derive(Debug, Clone)]
struct Credential {
    role: Role,
    hash: [u8; 32],
}

/// Checks bearer tokens against the configured credentials.
#[derive(Debug, Clone)]
pub struct Authenticator {
    creds: Vec<Credential>,
    disabled: bool,
}

impl Authenticator {
    /// Authenticator that accepts every request. Only [`resolve`] hands one out,
    /// and only for an explicit opt-in on a loopback bind.
    fn disabled() -> Self {
        Self {
            creds: Vec::new(),
            disabled: true,
        }
    }

    /// Build from token entries. Rejects an empty list, bad ids, duplicate ids and
    /// malformed digests.
    pub fn from_entries(entries: &[TokenEntry]) -> Result<Self> {
        if entries.is_empty() {
            bail!("no tokens configured");
        }
        let mut seen = std::collections::HashSet::new();
        let mut creds = Vec::with_capacity(entries.len());
        for (i, e) in entries.iter().enumerate() {
            let valid_id = !e.id.is_empty()
                && e.id.len() <= 64
                && e.id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._@-".contains(&b));
            if !valid_id {
                bail!("token entry {i}: id must be 1-64 characters of [A-Za-z0-9._@-]");
            }
            if !seen.insert(e.id.clone()) {
                bail!("token entry {i}: duplicate id {:?}", e.id);
            }
            let is_lower_hex = e
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            if e.sha256.len() != 64 || !is_lower_hex {
                bail!(
                    "token entry {:?}: sha256 must be 64 lowercase hex characters",
                    e.id
                );
            }
            let raw = hex::decode(&e.sha256).context("decoding sha256")?;
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&raw);
            creds.push(Credential { role: e.role, hash });
        }
        Ok(Self {
            creds,
            disabled: false,
        })
    }

    /// Parse a JSON token list.
    pub fn from_json(raw: &str) -> Result<Self> {
        let entries: Vec<TokenEntry> = serde_json::from_str(raw).context("parsing tokens")?;
        Self::from_entries(&entries)
    }

    /// True when authentication is switched off.
    pub fn is_disabled(&self) -> bool {
        self.disabled
    }

    fn has_role(&self, role: Role) -> bool {
        self.creds.iter().any(|c| c.role == role)
    }

    /// Decide whether an `Authorization` header value grants access to `role`.
    pub fn authorize(&self, authorization: Option<&str>, role: Role) -> bool {
        if self.disabled {
            return true;
        }
        let Some(token) = authorization.and_then(bearer_token) else {
            return false;
        };
        let sum: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        // Compare against every credential; do not stop at the first match.
        let mut ok = subtle::Choice::from(0);
        for c in &self.creds {
            let same = sum.ct_eq(&c.hash);
            let role_ok = subtle::Choice::from(u8::from(c.role == role));
            ok |= same & role_ok;
        }
        ok.into()
    }
}

/// Extract the token of an `Authorization: Bearer <token>` value.
fn bearer_token(header_value: &str) -> Option<&str> {
    const PREFIX: &str = "Bearer ";
    if header_value.len() > PREFIX.len()
        && header_value.as_bytes()[..PREFIX.len()].eq_ignore_ascii_case(PREFIX.as_bytes())
    {
        let t = header_value[PREFIX.len()..].trim();
        (!t.is_empty()).then_some(t)
    } else {
        None
    }
}

/// Build the authenticator for one endpoint, failing closed.
///
/// - `allow_unauthenticated` with a loopback bind: auth disabled.
/// - `allow_unauthenticated` with a non-loopback bind: error.
/// - `allow_unauthenticated` together with a token source: error (ambiguous).
/// - Otherwise a token list from `tokens_file` (preferred) or `tokens_env` must
///   exist, parse, and contain at least one token of `role`.
pub fn resolve(
    cfg: &AuthConfig,
    role: Role,
    bind: SocketAddr,
    getenv: impl Fn(&str) -> Option<String>,
) -> Result<Authenticator> {
    let has_source = cfg.tokens_file.is_some() || cfg.tokens_env.is_some();
    if cfg.allow_unauthenticated {
        if has_source {
            bail!(
                "{} auth: allow_unauthenticated cannot be combined with tokens_file or tokens_env",
                role.as_str()
            );
        }
        if !bind.ip().is_loopback() {
            bail!(
                "{} auth: allow_unauthenticated is only accepted on a loopback address such as 127.0.0.1, but the bind address is {bind}",
                role.as_str()
            );
        }
        return Ok(Authenticator::disabled());
    }
    let raw = if let Some(path) = &cfg.tokens_file {
        read_token_file(path)?
    } else if let Some(var) = &cfg.tokens_env {
        getenv(var).ok_or_else(|| anyhow!("environment variable {var} is not set"))?
    } else {
        bail!(
            "{} auth is not configured: set tokens_file (preferred) or tokens_env, or set allow_unauthenticated = true for loopback development",
            role.as_str()
        );
    };
    let auth = Authenticator::from_json(&raw)
        .with_context(|| format!("invalid {} token list", role.as_str()))?;
    if !auth.has_role(role) {
        bail!(
            "the token list has no token with role {:?}, so the endpoint would be unreachable",
            role.as_str()
        );
    }
    Ok(auth)
}

fn read_token_file(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("reading token file {}", path.display()))
}

/// State of the authentication middleware.
#[derive(Clone)]
pub struct AuthState {
    pub auth: Arc<Authenticator>,
    pub role: Role,
}

/// axum middleware: require a bearer token of the endpoint's role.
pub async fn require_auth(State(state): State<AuthState>, req: Request, next: Next) -> Response {
    let header_value = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if state.auth.authorize(header_value, state.role) {
        next.run(req).await
    } else {
        unauthorized()
    }
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [
            (
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"tlapix\""),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        "unauthorized\n",
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn digest(token: &str) -> String {
        hex::encode(Sha256::digest(token.as_bytes()))
    }

    fn entry(id: &str, role: &str, token: &str) -> String {
        format!(
            r#"{{"id":"{id}","role":"{role}","sha256":"{}"}}"#,
            digest(token)
        )
    }

    fn list(entries: &[String]) -> String {
        format!("[{}]", entries.join(","))
    }

    fn auth() -> Authenticator {
        Authenticator::from_json(&list(&[
            entry("ops", "ui", "ui-secret-token"),
            entry("prom", "metrics", "metrics-secret-token"),
        ]))
        .unwrap()
    }

    const LOOPBACK: &str = "127.0.0.1:8080";
    const ANY: &str = "0.0.0.0:8080";

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn right_token_is_accepted() {
        let a = auth();
        assert!(a.authorize(Some("Bearer ui-secret-token"), Role::Ui));
        assert!(a.authorize(Some("bearer metrics-secret-token"), Role::Metrics));
    }

    #[test]
    fn missing_or_wrong_token_is_rejected() {
        let a = auth();
        assert!(!a.authorize(None, Role::Ui));
        assert!(!a.authorize(Some("Bearer nope"), Role::Ui));
        assert!(!a.authorize(Some("ui-secret-token"), Role::Ui));
        assert!(!a.authorize(Some("Basic dXNlcjpwYXNz"), Role::Ui));
        assert!(!a.authorize(Some("Bearer "), Role::Ui));
        assert!(!a.authorize(Some("Bearer ui-secret-token-x"), Role::Ui));
    }

    #[test]
    fn a_token_of_the_other_role_is_rejected() {
        let a = auth();
        assert!(!a.authorize(Some("Bearer metrics-secret-token"), Role::Ui));
        assert!(!a.authorize(Some("Bearer ui-secret-token"), Role::Metrics));
    }

    #[test]
    fn several_tokens_per_role_work() {
        let a = Authenticator::from_json(&list(&[
            entry("a", "ui", "token-aaaaaaaa"),
            entry("b", "ui", "token-bbbbbbbb"),
        ]))
        .unwrap();
        assert!(a.authorize(Some("Bearer token-aaaaaaaa"), Role::Ui));
        assert!(a.authorize(Some("Bearer token-bbbbbbbb"), Role::Ui));
    }

    #[test]
    fn invalid_token_lists_are_rejected() {
        assert!(Authenticator::from_json("[]").is_err());
        assert!(Authenticator::from_json("not json").is_err());
        let bad_hash = r#"[{"id":"a","role":"ui","sha256":"abc"}]"#;
        assert!(Authenticator::from_json(bad_hash).is_err());
        let upper = format!(
            r#"[{{"id":"a","role":"ui","sha256":"{}"}}]"#,
            digest("x").to_uppercase()
        );
        assert!(Authenticator::from_json(&upper).is_err());
        let bad_role = format!(
            r#"[{{"id":"a","role":"admin","sha256":"{}"}}]"#,
            digest("x")
        );
        assert!(Authenticator::from_json(&bad_role).is_err());
        let bad_id = format!(r#"[{{"id":"a b","role":"ui","sha256":"{}"}}]"#, digest("x"));
        assert!(Authenticator::from_json(&bad_id).is_err());
        let dup = list(&[entry("a", "ui", "x"), entry("a", "metrics", "y")]);
        assert!(Authenticator::from_json(&dup).is_err());
    }

    #[test]
    fn token_file_is_loaded() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        write!(f, "{}", list(&[entry("ops", "ui", "file-token")])).unwrap();
        let cfg = AuthConfig {
            tokens_file: Some(f.path().to_path_buf()),
            ..Default::default()
        };
        let a = resolve(&cfg, Role::Ui, ANY.parse().unwrap(), no_env).unwrap();
        assert!(a.authorize(Some("Bearer file-token"), Role::Ui));
    }

    #[test]
    fn token_env_is_loaded() {
        let cfg = AuthConfig {
            tokens_env: Some("TLAPIX_TOKENS".into()),
            ..Default::default()
        };
        let json = list(&[entry("ops", "ui", "env-token")]);
        let a = resolve(&cfg, Role::Ui, ANY.parse().unwrap(), |k| {
            (k == "TLAPIX_TOKENS").then(|| json.clone())
        })
        .unwrap();
        assert!(a.authorize(Some("Bearer env-token"), Role::Ui));
        // A missing variable is an error, not an open endpoint.
        assert!(resolve(&cfg, Role::Ui, ANY.parse().unwrap(), no_env).is_err());
    }

    #[test]
    fn missing_token_file_is_an_error() {
        let cfg = AuthConfig {
            tokens_file: Some("/nonexistent/tlapix-tokens.json".into()),
            ..Default::default()
        };
        assert!(resolve(&cfg, Role::Ui, LOOPBACK.parse().unwrap(), no_env).is_err());
    }

    #[test]
    fn a_list_without_the_endpoint_role_is_an_error() {
        let cfg = AuthConfig {
            tokens_env: Some("T".into()),
            ..Default::default()
        };
        let json = list(&[entry("prom", "metrics", "metrics-token")]);
        let r = resolve(&cfg, Role::Ui, ANY.parse().unwrap(), |_| Some(json.clone()));
        assert!(r.is_err());
    }

    #[test]
    fn fail_closed_policy_matrix() {
        let none = AuthConfig::default();
        let open = AuthConfig {
            allow_unauthenticated: true,
            ..Default::default()
        };
        let lo: SocketAddr = LOOPBACK.parse().unwrap();
        let lo6: SocketAddr = "[::1]:8080".parse().unwrap();
        let any: SocketAddr = ANY.parse().unwrap();
        // No auth and not explicitly disabled: refuse, wherever it binds.
        assert!(resolve(&none, Role::Ui, any, no_env).is_err());
        assert!(resolve(&none, Role::Ui, lo, no_env).is_err());
        // Explicitly disabled: only on loopback.
        assert!(resolve(&open, Role::Ui, lo, no_env).unwrap().is_disabled());
        assert!(resolve(&open, Role::Metrics, lo6, no_env)
            .unwrap()
            .is_disabled());
        assert!(resolve(&open, Role::Ui, any, no_env).is_err());
        assert!(resolve(&open, Role::Ui, "10.0.0.5:8080".parse().unwrap(), no_env).is_err());
        // Disabled plus a token source is ambiguous.
        let both = AuthConfig {
            allow_unauthenticated: true,
            tokens_env: Some("T".into()),
            ..Default::default()
        };
        assert!(resolve(&both, Role::Ui, lo, no_env).is_err());
    }

    #[test]
    fn disabled_authenticator_accepts_everything() {
        let a = Authenticator::disabled();
        assert!(a.authorize(None, Role::Ui));
    }
}
