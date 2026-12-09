//! Configuration types for the Tlapix Certificate Guardian.
//!
//! These types are deserialized from TOML/YAML configuration files and
//! control the behavior of all system components.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize, Serializer};

/// A credential read from configuration (an API token, for example).
///
/// It reads from TOML or JSON as a plain string, but never prints its value:
/// `Debug` and `Serialize` both write `[redacted]`, so logging a config struct with
/// `{:?}` or dumping it to JSON cannot leak the token. Call [`Secret::expose`] at the one
/// place the value is actually needed.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    /// Wraps a credential.
    pub fn new(value: impl Into<String>) -> Self {
        Secret(value.into())
    }

    /// The credential itself. Do not log it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str("[redacted]")
    }
}

/// Top-level configuration for the Tlapix daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlapixConfig {
    /// Collector layer configuration
    pub collector: CollectorConfig,
    /// Analyzer layer configuration
    pub analyzer: AnalyzerConfig,
    /// Executor layer configuration
    pub executor: ExecutorConfig,
    /// Observability and metrics configuration
    pub observability: ObservabilityConfig,
    /// Optional built-in web UI configuration
    pub web_ui: Option<WebUiConfig>,
    /// Address of the health endpoint (`/healthz` and `/readyz`) used by Kubernetes probes.
    /// It answers only "ok" and exposes nothing else. Default: `0.0.0.0:9091`.
    #[serde(default = "default_health_bind")]
    pub health_bind: SocketAddr,
}

/// Configuration for the eBPF Collector layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorConfig {
    /// Network interfaces to monitor (e.g., ["eth0", "lo"])
    pub interfaces: Vec<String>,
    /// Ring buffer size in megabytes (default: 16)
    #[serde(default = "default_ring_buffer_size_mb")]
    pub ring_buffer_size_mb: u32,
    /// Maximum number of metadata records to buffer locally when the Analyzer
    /// is unavailable (default: 10,000)
    #[serde(default = "default_local_buffer_capacity")]
    pub local_buffer_capacity: usize,
    /// Number of days to retain certificate metadata (default: 90)
    #[serde(default = "default_metadata_retention_days")]
    pub metadata_retention_days: u32,
}

/// Configuration for the Analyzer layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzerConfig {
    /// Path to the ONNX model file for AI-powered anomaly detection
    pub ai_model_path: PathBuf,
    /// Timeout in seconds for AI model backend connection (default: 5)
    #[serde(default = "default_ai_timeout_secs")]
    pub ai_timeout_secs: u64,
    /// Source for the certificate inventory
    pub inventory_source: InventorySource,
    /// Interval in seconds between inventory polls (default: 300 = 5 minutes)
    #[serde(default = "default_inventory_poll_interval_secs")]
    pub inventory_poll_interval_secs: u64,
    /// Interval in hours between renewal prediction re-evaluations (default: 24)
    #[serde(default = "default_prediction_reevaluation_hours")]
    pub prediction_reevaluation_hours: u64,
    /// Failure probability threshold that triggers a "renew" action (default: 0.7)
    #[serde(default = "default_renewal_threshold_probability")]
    pub renewal_threshold_probability: f64,
}

/// Source for the certificate inventory used in shadow certificate detection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum InventorySource {
    /// File-based inventory (e.g., CSV or JSON file)
    File { path: PathBuf },
    /// API-based inventory with authentication
    Api {
        endpoint: String,
        auth_token: Secret,
    },
}

/// Configuration for the Executor layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutorConfig {
    /// Maximum number of entries per BPF action map (default: 10,000)
    #[serde(default = "default_max_map_entries")]
    pub max_map_entries: u32,
    /// Maximum total BPF map memory allocation in megabytes (default: 64)
    #[serde(default = "default_max_map_memory_mb")]
    pub max_map_memory_mb: u32,
    /// Optional ACME configuration for automated certificate renewal
    pub acme_config: Option<AcmeConfig>,
    /// Webhook endpoints for alert delivery
    #[serde(default)]
    pub webhooks: Vec<WebhookConfig>,
    /// Hours after which a directive expires if the certificate is not seen (default: 72)
    #[serde(default = "default_directive_expiry_hours")]
    pub directive_expiry_hours: u64,
    /// Maximum number of retry attempts for failed actions (default: 3)
    #[serde(default = "default_retry_max_attempts")]
    pub retry_max_attempts: u8,
    /// Base delay in milliseconds for exponential backoff retries (default: 100)
    #[serde(default = "default_retry_base_ms")]
    pub retry_base_ms: u64,
}

/// ACME (Automatic Certificate Management Environment) configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeConfig {
    /// ACME directory URL (e.g., Let's Encrypt production or staging)
    pub directory_url: String,
    /// Contact email for the ACME account
    pub contact_email: String,
    /// Path to store ACME account credentials
    pub credentials_path: PathBuf,
}

/// Configuration for a webhook notification endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookConfig {
    /// HTTP endpoint URL for webhook delivery
    pub endpoint: String,
    /// Request timeout in seconds (default: 10)
    #[serde(default = "default_webhook_timeout_secs")]
    pub timeout_secs: u64,
    /// Maximum number of delivery retry attempts (default: 3)
    #[serde(default = "default_webhook_retry_max")]
    pub retry_max: u8,
    /// Base delay in seconds for exponential backoff retries (default: 1)
    #[serde(default = "default_webhook_retry_base_secs")]
    pub retry_base_secs: u64,
}

/// Configuration for the observability and metrics layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservabilityConfig {
    /// OTLP exporter endpoint URL (e.g., "http://localhost:4317")
    pub otlp_endpoint: Option<String>,
    /// Authentication token for the OTLP endpoint
    pub otlp_auth_token: Option<Secret>,
    /// Interval in seconds between OTLP metric exports (default: 60)
    #[serde(default = "default_otlp_export_interval_secs")]
    pub otlp_export_interval_secs: u64,
    /// Socket address for the Prometheus metrics endpoint (e.g., "0.0.0.0:9090")
    pub prometheus_bind: Option<SocketAddr>,
    /// StatsD endpoint for metric export (e.g., "localhost:8125")
    pub statsd_endpoint: Option<String>,
    /// Number of days to retain audit log entries (default: 90)
    #[serde(default = "default_audit_retention_days")]
    pub audit_retention_days: u32,
    /// Authentication for the Prometheus `/metrics` endpoint (role `metrics`).
    #[serde(default)]
    pub metrics_auth: AuthConfig,
}

/// Configuration for the optional built-in web UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebUiConfig {
    /// Socket address to bind the web UI server
    pub bind: SocketAddr,
    /// Authentication for the web UI (role `ui`).
    #[serde(default)]
    pub auth: AuthConfig,
}

/// Bearer-token authentication settings for an HTTP endpoint.
///
/// The token list is a JSON array of `{"id", "role", "sha256"}` entries. Only the
/// SHA-256 of each token is stored. Roles are `ui` and `metrics`; an endpoint only
/// accepts tokens of its own role. With neither source set the endpoint refuses to
/// start, unless `allow_unauthenticated` is true and the bind address is loopback.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthConfig {
    /// Path of the JSON token list (preferred; mount it from a Secret).
    #[serde(default)]
    pub tokens_file: Option<PathBuf>,
    /// Name of an environment variable holding the JSON token list.
    #[serde(default)]
    pub tokens_env: Option<String>,
    /// Explicitly run without authentication. Accepted only on a loopback bind.
    #[serde(default)]
    pub allow_unauthenticated: bool,
}

// ---------------------------------------------------------------------------
// Default value functions for serde
// ---------------------------------------------------------------------------

fn default_ring_buffer_size_mb() -> u32 {
    16
}

fn default_local_buffer_capacity() -> usize {
    10_000
}

fn default_metadata_retention_days() -> u32 {
    90
}

fn default_ai_timeout_secs() -> u64 {
    5
}

fn default_inventory_poll_interval_secs() -> u64 {
    300
}

fn default_prediction_reevaluation_hours() -> u64 {
    24
}

fn default_renewal_threshold_probability() -> f64 {
    0.7
}

fn default_max_map_entries() -> u32 {
    10_000
}

fn default_max_map_memory_mb() -> u32 {
    64
}

fn default_directive_expiry_hours() -> u64 {
    72
}

fn default_retry_max_attempts() -> u8 {
    3
}

fn default_retry_base_ms() -> u64 {
    100
}

fn default_webhook_timeout_secs() -> u64 {
    10
}

fn default_webhook_retry_max() -> u8 {
    3
}

fn default_webhook_retry_base_secs() -> u64 {
    1
}

fn default_otlp_export_interval_secs() -> u64 {
    60
}

fn default_audit_retention_days() -> u32 {
    90
}

fn default_health_bind() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 9091))
}

#[cfg(test)]
mod secret_tests {
    use super::*;

    const FILE_INVENTORY: &str = "type = \"file\"\npath = \"/i.json\"";

    /// A complete minimal configuration. `inventory` fills [analyzer.inventory_source];
    /// `observability` is appended under [observability]; `top` goes before all tables.
    fn config_toml(top: &str, inventory: &str, observability: &str) -> String {
        format!(
            "{top}\n[collector]\ninterfaces = [\"eth0\"]\n\n[analyzer]\nai_model_path = \"/m.onnx\"\n\n[analyzer.inventory_source]\n{inventory}\n\n[executor]\n\n[observability]\n{observability}\n"
        )
    }

    #[test]
    fn debug_never_shows_the_value() {
        let s = Secret::new("super-secret-value");
        assert!(!format!("{s:?}").contains("super-secret-value"));
        assert!(format!("{s:?}").contains("redacted"));
    }

    #[test]
    fn serialize_never_writes_the_value() {
        let s = Secret::new("super-secret-value");
        assert_eq!(serde_json::to_string(&s).unwrap(), "\"[redacted]\"");
    }

    #[test]
    fn deserializes_from_a_plain_string_and_exposes_it() {
        let src = config_toml("", FILE_INVENTORY, "otlp_auth_token = \"tok-123\"");
        let cfg: TlapixConfig = toml::from_str(&src).unwrap();
        assert_eq!(
            cfg.observability.otlp_auth_token.as_ref().unwrap().expose(),
            "tok-123"
        );
    }

    #[test]
    fn a_whole_config_never_prints_its_tokens() {
        let inventory =
            "type = \"api\"\nendpoint = \"https://inv.example\"\nauth_token = \"inv-456\"";
        let src = config_toml("", inventory, "otlp_auth_token = \"tok-123\"");
        let cfg: TlapixConfig = toml::from_str(&src).unwrap();

        // The values are really loaded (not silently dropped)...
        match &cfg.analyzer.inventory_source {
            InventorySource::Api { auth_token, .. } => assert_eq!(auth_token.expose(), "inv-456"),
            other => panic!("expected the api source, got {other:?}"),
        }
        // ...but neither Debug nor Serialize output contains them.
        let dumped = format!("{cfg:?}");
        assert!(
            !dumped.contains("tok-123") && !dumped.contains("inv-456"),
            "{dumped}"
        );
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(
            !json.contains("tok-123") && !json.contains("inv-456"),
            "{json}"
        );
    }

    #[test]
    fn health_bind_defaults_and_can_be_overridden() {
        let cfg: TlapixConfig = toml::from_str(&config_toml("", FILE_INVENTORY, "")).unwrap();
        assert_eq!(cfg.health_bind, SocketAddr::from(([0, 0, 0, 0], 9091)));
        let cfg: TlapixConfig = toml::from_str(&config_toml(
            "health_bind = \"127.0.0.1:9999\"",
            FILE_INVENTORY,
            "",
        ))
        .unwrap();
        assert_eq!(cfg.health_bind.port(), 9999);
    }

    #[test]
    fn auth_settings_default_to_closed_and_existing_configs_still_parse() {
        let cfg: TlapixConfig = toml::from_str(&config_toml("", FILE_INVENTORY, "")).unwrap();
        let a = &cfg.observability.metrics_auth;
        assert!(a.tokens_file.is_none() && a.tokens_env.is_none() && !a.allow_unauthenticated);
        let src = config_toml("[web_ui]\nbind = \"127.0.0.1:8080\"", FILE_INVENTORY, "");
        // `[web_ui]` placed before the tables is part of the top-level block.
        let cfg: TlapixConfig = toml::from_str(&src).unwrap();
        let ui = cfg.web_ui.unwrap();
        assert!(ui.auth.tokens_file.is_none() && !ui.auth.allow_unauthenticated);
    }

    #[test]
    fn auth_settings_parse() {
        let obs = "prometheus_bind = \"0.0.0.0:9090\"\n\n[observability.metrics_auth]\ntokens_file = \"/etc/tlapix/tokens.json\"\ntokens_env = \"TLAPIX_TOKENS\"\nallow_unauthenticated = false";
        let cfg: TlapixConfig = toml::from_str(&config_toml("", FILE_INVENTORY, obs)).unwrap();
        let a = cfg.observability.metrics_auth;
        assert_eq!(
            a.tokens_file.unwrap().to_str(),
            Some("/etc/tlapix/tokens.json")
        );
        assert_eq!(a.tokens_env.as_deref(), Some("TLAPIX_TOKENS"));
    }

    #[test]
    fn web_ui_auth_parses() {
        let top =
            "[web_ui]\nbind = \"127.0.0.1:8080\"\n\n[web_ui.auth]\nallow_unauthenticated = true";
        let cfg: TlapixConfig = toml::from_str(&config_toml(top, FILE_INVENTORY, "")).unwrap();
        assert!(cfg.web_ui.unwrap().auth.allow_unauthenticated);
    }
}
