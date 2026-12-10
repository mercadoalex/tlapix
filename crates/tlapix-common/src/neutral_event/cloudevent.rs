//! CloudEvents 1.0 structured-mode JSON, mirroring `cloudevents.go`.
//!
//! Field order, omitempty rules, RFC 3339 nano time and the lack of HTML escaping match
//! `MarshalCloudEvent`. serde_json never escapes `<`, `>` and `&`, like the Go encoder
//! with `SetEscapeHTML(false)`. Go still writes U+2028 and U+2029 as `\u2028`/`\u2029`;
//! validation rejects both characters, so they cannot reach the encoder.

use std::collections::BTreeMap;

use chrono::{DateTime, Datelike, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use super::validate::{check, Options, ValidationError, Violation, MAX_ENCODED_SIZE};
use super::{Event, Evidence, Severity, Source, Subject, TrustLevel};

/// CloudEvents type for this schema.
pub const CLOUD_EVENT_TYPE: &str = "io.titanops.event.v1";
/// Content-Type for structured-mode JSON.
pub const CLOUD_EVENTS_CONTENT_TYPE: &str = "application/cloudevents+json";
/// Bound for the JSON accepted by [`parse_cloud_event`] and sent by emitters.
pub const MAX_CLOUD_EVENT_BYTES: usize = 2 * MAX_ENCODED_SIZE + 16 * 1024;

const SOURCE_PREFIX: &str = "/titanops/";

/// The envelope. Field order is the JSON order. The extension attributes (severity,
/// trustlevel, namespace) must match `data` on input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudEvent {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub time: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub subject: String,
    pub datacontenttype: String,
    pub data: CloudEventData,
    pub severity: String,
    pub trustlevel: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub namespace: String,
}

/// The body inside the envelope. The event id and time are the envelope's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudEventData {
    pub schema_version: u32,
    pub event_type: String,
    pub severity: Severity,
    pub source: Source,
    pub trust_level: TrustLevel,
    pub subject: Subject,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

/// Go `time.RFC3339Nano` in UTC: fractional seconds only when non-zero, trailing zeros trimmed.
fn format_time(t: &DateTime<Utc>) -> String {
    let base = t.to_rfc3339_opts(SecondsFormat::Secs, true);
    let nanos = t.timestamp_subsec_nanos() % 1_000_000_000;
    if nanos == 0 {
        return base;
    }
    let frac = format!("{nanos:09}");
    let base = base.trim_end_matches('Z');
    format!("{base}.{}Z", frac.trim_end_matches('0'))
}

/// Readable CloudEvents subject derived from the subject fields (`subjectString`).
fn subject_string(s: &Subject) -> String {
    let parts: Vec<&str> = if !s.pod.is_empty() {
        vec!["pod", &s.namespace, &s.pod]
    } else if !s.node.is_empty() {
        vec!["node", &s.node]
    } else if !s.resource_kind.is_empty() {
        // Go uses strings.ToLower on the kind.
        return [
            s.resource_kind.to_lowercase().as_str(),
            &s.namespace,
            &s.resource_name,
        ]
        .iter()
        .filter(|p| !p.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join("/");
    } else if !s.namespace.is_empty() {
        vec!["namespace", &s.namespace]
    } else {
        vec![]
    };
    parts
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

/// Wrap a valid event in a CloudEvents envelope. The event is judged at its own time, so an
/// old event can still be exported (`ToCloudEvent`).
pub fn to_cloud_event(e: &Event) -> Result<CloudEvent, ValidationError> {
    let year = e.time.year();
    if !(1..=9999).contains(&year) {
        return Err(ValidationError {
            violations: vec![Violation::new(
                "time",
                super::validate::CODE_INVALID_FORMAT,
                "year must be between 0001 and 9999",
            )],
        });
    }
    check(
        e,
        &Options {
            now: Some(e.time),
            ..Options::default()
        },
    )?;
    Ok(CloudEvent {
        specversion: "1.0".into(),
        id: e.id.clone(),
        source: format!("{SOURCE_PREFIX}{}", e.source.module),
        event_type: CLOUD_EVENT_TYPE.into(),
        time: format_time(&e.time),
        subject: subject_string(&e.subject),
        datacontenttype: "application/json".into(),
        data: CloudEventData {
            schema_version: e.schema_version,
            event_type: e.event_type.clone(),
            severity: e.severity,
            source: e.source.clone(),
            trust_level: e.trust_level,
            subject: e.subject.clone(),
            evidence: e.evidence.clone(),
            labels: e.labels.clone(),
        },
        severity: e.severity.as_str().into(),
        trustlevel: e.trust_level.as_str().into(),
        namespace: e.subject.namespace.clone(),
    })
}

/// Errors from [`marshal_cloud_event`].
#[derive(Debug, thiserror::Error)]
pub enum MarshalError {
    #[error(transparent)]
    Invalid(#[from] ValidationError),
    #[error("encode cloud event: {0}")]
    Encode(#[from] serde_json::Error),
    #[error("cloud event is larger than {MAX_CLOUD_EVENT_BYTES} bytes")]
    TooLarge,
}

/// Compact structured-mode JSON for a valid event, with no trailing newline.
pub fn marshal_cloud_event(e: &Event) -> Result<Vec<u8>, MarshalError> {
    let ce = to_cloud_event(e)?;
    let b = serde_json::to_vec(&ce)?;
    if b.len() > MAX_CLOUD_EVENT_BYTES {
        return Err(MarshalError::TooLarge);
    }
    Ok(b)
}

/// Decode structured-mode JSON into an [`Event`]. It checks the envelope (size, spec version,
/// type, content type, unknown fields, trailing data, and that source, subject and the
/// extension attributes agree with `data`) but does not validate the event: call [`check`]
/// with the receiver's clock. Known gap against Go: a duplicate key inside `labels` or
/// `attributes` takes the last value instead of failing.
pub fn parse_cloud_event(b: &[u8]) -> Result<Event, String> {
    if b.len() > MAX_CLOUD_EVENT_BYTES {
        return Err(format!(
            "cloud event is larger than {MAX_CLOUD_EVENT_BYTES} bytes"
        ));
    }
    let ce: CloudEvent =
        serde_json::from_slice(b).map_err(|_| "decode cloud event: invalid JSON".to_string())?;
    let d = &ce.data;
    if ce.specversion != "1.0" {
        return Err("unsupported specversion".into());
    }
    if ce.event_type != CLOUD_EVENT_TYPE {
        return Err("unsupported cloud event type".into());
    }
    if ce.datacontenttype != "application/json" {
        return Err("unsupported datacontenttype".into());
    }
    if ce.source != format!("{SOURCE_PREFIX}{}", d.source.module) {
        return Err("source does not match data.source.module".into());
    }
    if ce.subject != subject_string(&d.subject) {
        return Err("subject does not match data.subject".into());
    }
    if ce.severity != d.severity.as_str() {
        return Err("severity extension does not match data.severity".into());
    }
    if ce.trustlevel != d.trust_level.as_str() {
        return Err("trustlevel extension does not match data.trust_level".into());
    }
    if ce.namespace != d.subject.namespace {
        return Err("namespace extension does not match data.subject.namespace".into());
    }
    let t = DateTime::parse_from_rfc3339(&ce.time)
        .map_err(|_| "time is not RFC 3339".to_string())?
        .with_timezone(&Utc);
    Ok(Event {
        schema_version: d.schema_version,
        id: ce.id,
        time: t,
        event_type: d.event_type.clone(),
        severity: d.severity,
        source: d.source.clone(),
        trust_level: d.trust_level,
        subject: d.subject.clone(),
        evidence: d.evidence.clone(),
        labels: d.labels.clone(),
    })
}
