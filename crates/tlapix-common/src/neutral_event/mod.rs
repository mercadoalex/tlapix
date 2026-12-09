//! Neutral titanops event (schema v1), Rust port of `titanops-events` v0.2.0.
//!
//! Source of truth: `shared/titanops-events` in the titanops repository (tag
//! `shared/titanops-events/v0.2.0`). This module mirrors the Go types, the
//! validation limits and the CloudEvents JSON encoding so that an event built here
//! is byte-identical to the Go golden files (see `tests/neutral_event_compat.rs`).
//!
//! - [`validate`] mirrors `validate.go`: limits, formats, secret screens, time window.
//! - [`cloudevent`] mirrors `cloudevents.go`: `marshal_cloud_event` and `parse_cloud_event`.
//!
//! Status: built and tested against the Go goldens, not run against a real receiver.

pub mod cloudevent;
pub mod validate;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub use cloudevent::{
    marshal_cloud_event, parse_cloud_event, to_cloud_event, CloudEvent, CloudEventData,
    CLOUD_EVENTS_CONTENT_TYPE, CLOUD_EVENT_TYPE, MAX_CLOUD_EVENT_BYTES,
};
pub use validate::{
    check, validate, Options, ValidationError, Violation, DEFAULT_MODULES, MAX_ATTRIBUTES,
    MAX_ATTRIBUTE_VALUE_LEN, MAX_ENCODED_SIZE, MAX_EVIDENCE, MAX_LABELS, MAX_SUMMARY_LEN,
};

/// Schema version carried in [`Event::schema_version`].
pub const SCHEMA_VERSION: u32 = 1;

/// Platform severity scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Wire string, the same as the serde form.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Informational => "informational",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// 1 (informational) to 5 (critical).
    pub fn rank(self) -> u8 {
        match self {
            Severity::Informational => 1,
            Severity::Low => 2,
            Severity::Medium => 3,
            Severity::High => 4,
            Severity::Critical => 5,
        }
    }
}

/// How much the core knows about the origin of an event. It does not say the content is true.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    /// The sender is not authenticated or cannot be attributed.
    Unauthenticated,
    /// The core authenticated the channel and set the module from that identity.
    ChannelAuthenticated,
    /// Produced inside the core process. A module such as tlapix never sets this.
    Internal,
}

impl TrustLevel {
    /// Wire string, the same as the serde form.
    pub fn as_str(self) -> &'static str {
        match self {
            TrustLevel::Unauthenticated => "unauthenticated",
            TrustLevel::ChannelAuthenticated => "channel_authenticated",
            TrustLevel::Internal => "internal",
        }
    }
}

/// Identifies the emitter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub module: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub instance: String,
}

/// What the event is about.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub namespace: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub node: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pod: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resource_kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resource_name: String,
}

impl Subject {
    /// True when no subject field is set.
    pub fn is_zero(&self) -> bool {
        self.namespace.is_empty()
            && self.node.is_empty()
            && self.pod.is_empty()
            && self.resource_kind.is_empty()
            && self.resource_name.is_empty()
    }
}

/// One small structured observation supporting the event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
}

/// The neutral event. `id` and `time` are the CloudEvents id and time attributes in JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub schema_version: u32,
    pub id: String,
    pub time: DateTime<Utc>,
    pub event_type: String,
    pub severity: Severity,
    pub source: Source,
    pub trust_level: TrustLevel,
    pub subject: Subject,
    pub evidence: Vec<Evidence>,
    pub labels: BTreeMap<String, String>,
}

/// A new lower-case UUID v7 (RFC 9562). Returns the empty string if no id could be made,
/// which fails validation, so a failure is never silent.
pub fn new_uuid_v7() -> String {
    uuid::Uuid::now_v7().hyphenated().to_string()
}
