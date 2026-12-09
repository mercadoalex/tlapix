//! Mapping from tlapix output to the neutral titanops event (schema v1).
//!
//! Pure functions, no I/O. Rules (COMMON DESIGN of task F2.3):
//!
//! - `source.module` is `tlapix`. `trust_level` is always `unauthenticated`: this module
//!   never claims `channel_authenticated` (channel identity arrives with F3.8) and never
//!   `internal`.
//! - Event types start with `tlapix.` (see [`EVENT_TYPES`]).
//! - Severity mapping is explicit. tlapix has four levels (`Severity` and `RiskLevel`,
//!   numeric 0 to 3), the neutral scale has five:
//!
//!   | tlapix            | neutral        |
//!   |-------------------|----------------|
//!   | Low (0, "low")    | `low`          |
//!   | Medium (1)        | `medium`       |
//!   | High (2)          | `high`         |
//!   | Critical (3)      | `critical`     |
//!   | unknown string    | conversion fails (no default) |
//!
//!   `informational` is not produced by tlapix today.
//! - Subject: node, namespace, pod come from the downward API environment
//!   (`NODE_NAME`, `POD_NAMESPACE`, `POD_NAME`); the certificate is
//!   `resource_kind=Certificate`, `resource_name=<sha256 fingerprint, lower hex>`. A value
//!   that is not a valid identifier is dropped, never echoed. No subject field left means
//!   no event.
//! - Evidence holds identifiers and measurements only. Key material is never read here.
//!   The free text `reasoning` becomes the summary after control and format characters are
//!   stripped and the text is cut at a UTF-8 boundary. If the secret screen still rejects
//!   the event, it is dropped (fail closed).

use chrono::{DateTime, Utc};
use std::collections::BTreeMap;

use tlapix_common::neutral_event::validate::{is_dns_label, is_dns_name, strip_format};
use tlapix_common::neutral_event::{
    self as ne, check, new_uuid_v7, Event, Evidence, Options, Source, Subject, TrustLevel,
    MAX_ATTRIBUTE_VALUE_LEN, MAX_SUMMARY_LEN, SCHEMA_VERSION,
};
use tlapix_common::types::{RiskLevel, Severity as NativeSeverity};

use crate::export::{ExportEvent, MetricName};
use crate::webhooks::WebhookEvent;

/// Source module name in the titanops module registry.
pub const MODULE: &str = "tlapix";

/// Event types this module emits.
pub const EVENT_TYPES: &[&str] = &[
    "tlapix.certificate.risk_detected",
    "tlapix.certificate.expiring",
    "tlapix.certificate.protected",
    "tlapix.certificate.isolated",
    "tlapix.renewal.executed",
    "tlapix.renewal.failed",
    "tlapix.action.failed",
];

/// Why an event was not produced. Messages never contain the offending value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MapError {
    #[error("unknown severity")]
    UnknownSeverity,
    #[error("unknown action type")]
    UnknownAction,
    #[error("timestamp is not RFC 3339")]
    BadTimestamp,
    #[error("no valid subject field")]
    NoSubject,
    #[error("event id could not be generated")]
    IdUnavailable,
    /// The event failed validation. Holds (field, code) only.
    #[error("event rejected by validation")]
    Rejected(Vec<(String, String)>),
}

/// Where this tlapix instance runs. Every field is optional and validated before use.
#[derive(Debug, Clone, Default)]
pub struct EventContext {
    pub instance: Option<String>,
    pub node: Option<String>,
    pub namespace: Option<String>,
    pub pod: Option<String>,
}

impl EventContext {
    /// Read `NODE_NAME`, `POD_NAMESPACE` and `POD_NAME` through `get`.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Self {
        let pod = get("POD_NAME");
        Self {
            instance: pod.clone(),
            node: get("NODE_NAME"),
            namespace: get("POD_NAMESPACE"),
            pod,
        }
    }
}

/// Native severity to the neutral scale. See the table in the module docs.
pub fn severity_from_native(s: NativeSeverity) -> ne::Severity {
    match s {
        NativeSeverity::Low => ne::Severity::Low,
        NativeSeverity::Medium => ne::Severity::Medium,
        NativeSeverity::High => ne::Severity::High,
        NativeSeverity::Critical => ne::Severity::Critical,
    }
}

/// Shadow certificate risk to the neutral scale (same table as severity).
pub fn severity_from_risk(r: RiskLevel) -> ne::Severity {
    match r {
        RiskLevel::Low => ne::Severity::Low,
        RiskLevel::Medium => ne::Severity::Medium,
        RiskLevel::High => ne::Severity::High,
        RiskLevel::Critical => ne::Severity::Critical,
    }
}

/// The severity string used by `ExportEvent` and `WebhookEvent`. Unknown values fail.
pub fn severity_from_str(s: &str) -> Result<ne::Severity, MapError> {
    match s {
        "low" => Ok(ne::Severity::Low),
        "medium" => Ok(ne::Severity::Medium),
        "high" => Ok(ne::Severity::High),
        "critical" => Ok(ne::Severity::Critical),
        _ => Err(MapError::UnknownSeverity),
    }
}

/// The part of `ExportEvent` and `WebhookEvent` the mapper reads.
#[derive(Debug, Clone)]
pub struct ActionOutput<'a> {
    pub correlation_id: &'a str,
    pub cert_fingerprint: &'a str,
    pub action_type: &'a str,
    pub severity: &'a str,
    pub timestamp: &'a str,
    pub reasoning: Option<&'a str>,
    /// True when the action failed. Only `ExportEvent` carries this today.
    pub failed: bool,
}

impl<'a> From<&'a ExportEvent> for ActionOutput<'a> {
    fn from(e: &'a ExportEvent) -> Self {
        Self {
            correlation_id: &e.correlation_id,
            cert_fingerprint: &e.cert_fingerprint,
            action_type: &e.action_type,
            severity: &e.severity,
            timestamp: &e.timestamp,
            reasoning: e.reasoning.as_deref(),
            failed: e.metric_name == MetricName::ActionsFailed,
        }
    }
}

impl<'a> From<&'a WebhookEvent> for ActionOutput<'a> {
    fn from(e: &'a WebhookEvent) -> Self {
        Self {
            correlation_id: &e.correlation_id,
            cert_fingerprint: &e.cert_fingerprint,
            action_type: &e.action_type,
            severity: &e.severity,
            timestamp: &e.timestamp,
            reasoning: e.reasoning.as_deref(),
            failed: false,
        }
    }
}

/// Event type for an executed or failed action. Unknown actions fail.
fn action_event_type(action: &str, failed: bool) -> Result<&'static str, MapError> {
    Ok(match (action, failed) {
        ("renew", true) => "tlapix.renewal.failed",
        ("alert" | "protect" | "isolate", true) => "tlapix.action.failed",
        ("alert", false) => "tlapix.certificate.risk_detected",
        ("renew", false) => "tlapix.renewal.executed",
        ("protect", false) => "tlapix.certificate.protected",
        ("isolate", false) => "tlapix.certificate.isolated",
        _ => return Err(MapError::UnknownAction),
    })
}

/// Lower-case hex SHA-256 fingerprint, or `None` if it is not exactly 64 hex digits.
fn clean_fingerprint(fp: &str) -> Option<String> {
    (fp.len() == 64 && fp.bytes().all(|b| b.is_ascii_hexdigit())).then(|| fp.to_ascii_lowercase())
}

/// Strip control and format characters (replaced by a space, then trimmed) and cut at a
/// UTF-8 boundary at `max` bytes.
pub fn sanitize_text(s: &str, max: usize) -> String {
    let stripped = strip_format(s);
    let cleaned: String = stripped
        .chars()
        .map(|c| {
            if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.len() <= max {
        return cleaned.to_string();
    }
    let mut end = max;
    while !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    cleaned[..end].trim_end().to_string()
}

fn build_subject(ctx: &EventContext, fingerprint: Option<&str>) -> Result<Subject, MapError> {
    let mut s = Subject::default();
    if let Some(ns) = ctx.namespace.as_deref().filter(|v| is_dns_label(v)) {
        s.namespace = ns.to_string();
    }
    if let Some(n) = ctx.node.as_deref().filter(|v| is_dns_name(v)) {
        s.node = n.to_string();
    }
    // A pod needs its namespace.
    if let (Some(p), false) = (
        ctx.pod.as_deref().filter(|v| is_dns_name(v)),
        s.namespace.is_empty(),
    ) {
        s.pod = p.to_string();
    }
    if let Some(fp) = fingerprint {
        s.resource_kind = "Certificate".to_string();
        s.resource_name = fp.to_string();
    }
    if s.is_zero() {
        return Err(MapError::NoSubject);
    }
    Ok(s)
}

fn build_event(
    ctx: &EventContext,
    id: String,
    time: DateTime<Utc>,
    event_type: &str,
    severity: ne::Severity,
    subject: Subject,
    evidence: Vec<Evidence>,
) -> Result<Event, MapError> {
    if id.is_empty() {
        return Err(MapError::IdUnavailable);
    }
    finalize(Event {
        schema_version: SCHEMA_VERSION,
        id,
        time,
        event_type: event_type.to_string(),
        severity,
        source: Source {
            module: MODULE.to_string(),
            instance: ctx
                .instance
                .as_deref()
                .filter(|v| is_dns_name(v))
                .unwrap_or_default()
                .to_string(),
        },
        trust_level: TrustLevel::Unauthenticated,
        subject,
        evidence,
        labels: BTreeMap::new(),
    })
}

/// The gate every mapped event passes: core-side `check` at the event's own time. A
/// failure drops the event and reports only field and code, never a value.
pub fn finalize(e: Event) -> Result<Event, MapError> {
    // tlapix only ever claims `unauthenticated`. The emitter repeats this guard.
    if e.trust_level != TrustLevel::Unauthenticated {
        return Err(MapError::Rejected(vec![(
            "trust_level".to_string(),
            "not_allowed".to_string(),
        )]));
    }
    check(
        &e,
        &Options {
            now: Some(e.time),
            ..Options::default()
        },
    )
    .map_err(|err| {
        MapError::Rejected(
            err.violations
                .into_iter()
                .map(|v| (v.field, v.code.to_string()))
                .collect(),
        )
    })?;
    Ok(e)
}

/// Map the output of an executed (or failed) action.
pub fn map_action(ctx: &EventContext, out: &ActionOutput<'_>) -> Result<Event, MapError> {
    map_action_with(ctx, out, new_uuid_v7())
}

/// [`map_action`] with a caller-supplied id, for deterministic tests.
pub fn map_action_with(
    ctx: &EventContext,
    out: &ActionOutput<'_>,
    id: String,
) -> Result<Event, MapError> {
    let severity = severity_from_str(out.severity)?;
    let event_type = action_event_type(out.action_type, out.failed)?;
    let time = DateTime::parse_from_rfc3339(out.timestamp)
        .map_err(|_| MapError::BadTimestamp)?
        .with_timezone(&Utc);
    let fp = clean_fingerprint(out.cert_fingerprint);
    let subject = build_subject(ctx, fp.as_deref())?;

    let mut attributes = BTreeMap::new();
    attributes.insert("action_type".to_string(), out.action_type.to_string());
    if let Some(fp) = &fp {
        attributes.insert("fingerprint_sha256".to_string(), fp.clone());
    }
    let corr = sanitize_text(out.correlation_id, MAX_ATTRIBUTE_VALUE_LEN);
    if !corr.is_empty() {
        attributes.insert("correlation_id".to_string(), corr);
    }
    let evidence = vec![Evidence {
        kind: "certificate_action".to_string(),
        summary: out
            .reasoning
            .map(|r| sanitize_text(r, MAX_SUMMARY_LEN))
            .unwrap_or_default(),
        attributes,
    }];
    build_event(ctx, id, time, event_type, severity, subject, evidence)
}

/// Map a certificate that is close to expiry (`AnomalyType::NearExpiry`).
pub fn map_near_expiry(
    ctx: &EventContext,
    cert_fingerprint: &str,
    days_remaining: u32,
    severity: NativeSeverity,
    now: DateTime<Utc>,
) -> Result<Event, MapError> {
    let fp = clean_fingerprint(cert_fingerprint);
    let subject = build_subject(ctx, fp.as_deref())?;
    let mut attributes = BTreeMap::new();
    attributes.insert("days_to_expiry".to_string(), days_remaining.to_string());
    if let Some(fp) = fp {
        attributes.insert("fingerprint_sha256".to_string(), fp);
    }
    build_event(
        ctx,
        new_uuid_v7(),
        now,
        "tlapix.certificate.expiring",
        severity_from_native(severity),
        subject,
        vec![Evidence {
            kind: "certificate_expiry".to_string(),
            summary: String::new(),
            attributes,
        }],
    )
}

/// Map a shadow certificate classification (`ShadowClassification::Shadow`).
pub fn map_shadow_risk(
    ctx: &EventContext,
    cert_fingerprint: &str,
    risk: RiskLevel,
    now: DateTime<Utc>,
) -> Result<Event, MapError> {
    let fp = clean_fingerprint(cert_fingerprint);
    let subject = build_subject(ctx, fp.as_deref())?;
    let severity = severity_from_risk(risk);
    let mut attributes = BTreeMap::new();
    attributes.insert("risk_level".to_string(), severity.as_str().to_string());
    if let Some(fp) = fp {
        attributes.insert("fingerprint_sha256".to_string(), fp);
    }
    build_event(
        ctx,
        new_uuid_v7(),
        now,
        "tlapix.certificate.risk_detected",
        severity,
        subject,
        vec![Evidence {
            kind: "shadow_certificate".to_string(),
            summary: String::new(),
            attributes,
        }],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use tlapix_common::neutral_event::marshal_cloud_event;

    const FP: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const ID: &str = "018f3c1e-7b2a-7c3d-9e4f-5a6b7c8d9e0f";

    fn ctx() -> EventContext {
        EventContext {
            instance: Some("tlapix-x7k2p".into()),
            node: Some("node-a".into()),
            namespace: Some("tlapix-system".into()),
            pod: Some("tlapix-x7k2p".into()),
        }
    }

    fn out<'a>(action: &'a str, sev: &'a str, failed: bool) -> ActionOutput<'a> {
        ActionOutput {
            correlation_id: "c-123",
            cert_fingerprint: FP,
            action_type: action,
            severity: sev,
            timestamp: "2026-12-10T12:00:00Z",
            reasoning: Some("certificate is self-signed"),
            failed,
        }
    }

    fn golden(name: &str) -> String {
        let p = format!("{}/tests/testdata/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(p).unwrap()
    }

    #[test]
    fn golden_alert_event_is_byte_stable() {
        let e = map_action_with(&ctx(), &out("alert", "high", false), ID.into()).unwrap();
        let got = String::from_utf8(marshal_cloud_event(&e).unwrap()).unwrap();
        if std::env::var("UPDATE_GOLDEN").is_ok() {
            let p = format!(
                "{}/tests/testdata/tlapix_alert.cloudevent.json",
                env!("CARGO_MANIFEST_DIR")
            );
            std::fs::write(p, format!("{got}\n")).unwrap();
        }
        assert_eq!(format!("{got}\n"), golden("tlapix_alert.cloudevent.json"));
    }

    #[test]
    fn every_action_maps_to_a_valid_unauthenticated_event() {
        let cases = [
            ("alert", false, "tlapix.certificate.risk_detected"),
            ("renew", false, "tlapix.renewal.executed"),
            ("renew", true, "tlapix.renewal.failed"),
            ("protect", false, "tlapix.certificate.protected"),
            ("isolate", false, "tlapix.certificate.isolated"),
            ("alert", true, "tlapix.action.failed"),
            ("protect", true, "tlapix.action.failed"),
            ("isolate", true, "tlapix.action.failed"),
        ];
        for (action, failed, want) in cases {
            for sev in ["low", "medium", "high", "critical"] {
                let e = map_action(&ctx(), &out(action, sev, failed)).unwrap();
                assert_eq!(e.event_type, want);
                assert!(EVENT_TYPES.contains(&e.event_type.as_str()));
                assert_eq!(e.trust_level, TrustLevel::Unauthenticated);
                assert_ne!(e.trust_level, TrustLevel::Internal);
                assert_eq!(e.source.module, "tlapix");
                // Passes the core check, and serializes.
                check(
                    &e,
                    &Options {
                        now: Some(e.time),
                        ..Options::default()
                    },
                )
                .unwrap();
                marshal_cloud_event(&e).unwrap();
            }
        }
    }

    #[test]
    fn unknown_action_and_severity_fail() {
        assert_eq!(
            map_action(&ctx(), &out("explode", "high", false)).unwrap_err(),
            MapError::UnknownAction
        );
        for sev in ["", "LOW", "urgent", "informational", "4"] {
            assert_eq!(
                map_action(&ctx(), &out("alert", sev, false)).unwrap_err(),
                MapError::UnknownSeverity,
                "{sev}"
            );
        }
    }

    #[test]
    fn severity_mapping_is_exhaustive() {
        use ne::Severity as N;
        let native = [
            (NativeSeverity::Low, N::Low),
            (NativeSeverity::Medium, N::Medium),
            (NativeSeverity::High, N::High),
            (NativeSeverity::Critical, N::Critical),
        ];
        for (n, want) in native {
            assert_eq!(severity_from_native(n), want);
            // The numeric BPF value and the string form agree.
            assert_eq!(
                severity_from_str(match n.to_bpf_value() {
                    0 => "low",
                    1 => "medium",
                    2 => "high",
                    _ => "critical",
                })
                .unwrap(),
                want
            );
        }
        let risks = [
            (RiskLevel::Low, N::Low),
            (RiskLevel::Medium, N::Medium),
            (RiskLevel::High, N::High),
            (RiskLevel::Critical, N::Critical),
        ];
        for (r, want) in risks {
            assert_eq!(severity_from_risk(r), want);
        }
    }

    #[test]
    fn invalid_subject_fields_are_dropped_not_echoed() {
        let bad = EventContext {
            instance: Some("Bad Instance!".into()),
            node: Some("NODE_A".into()),
            namespace: Some("ns with space".into()),
            pod: Some("pod-1".into()),
        };
        // The fingerprint is still valid, so the subject is the certificate only.
        let e = map_action(&bad, &out("alert", "low", false)).unwrap();
        assert!(e.subject.namespace.is_empty() && e.subject.node.is_empty());
        assert!(e.subject.pod.is_empty(), "pod needs a valid namespace");
        assert!(e.source.instance.is_empty());
        assert_eq!(e.subject.resource_kind, "Certificate");
        let json = String::from_utf8(marshal_cloud_event(&e).unwrap()).unwrap();
        assert!(!json.contains("NODE_A") && !json.contains("Bad Instance"));

        // No usable subject field at all: no event.
        let mut o = out("alert", "low", false);
        o.cert_fingerprint = "not-a-fingerprint";
        assert_eq!(map_action(&bad, &o).unwrap_err(), MapError::NoSubject);
        assert_eq!(
            map_action(&EventContext::default(), &o).unwrap_err(),
            MapError::NoSubject
        );
    }

    #[test]
    fn fingerprint_is_normalized_to_lower_hex() {
        let mut o = out("alert", "low", false);
        let upper = FP.to_ascii_uppercase();
        o.cert_fingerprint = &upper;
        let e = map_action(&ctx(), &o).unwrap();
        assert_eq!(e.subject.resource_name, FP);
    }

    #[test]
    fn secret_in_reasoning_drops_the_event() {
        for r in [
            "renewal failed, password=hunter2",
            "used Bearer abcdefghijklmnopqrstuvwx",
            "-----BEGIN RSA PRIVATE KEY-----",
            "pass\u{200b}word=hunter2",
        ] {
            let mut o = out("renew", "high", true);
            o.reasoning = Some(r);
            match map_action(&ctx(), &o) {
                Err(MapError::Rejected(v)) => {
                    assert!(v
                        .iter()
                        .any(|(f, c)| f == "evidence[0].summary" && c == "possible_secret"));
                    // Violations carry field and code only.
                    assert!(!format!("{v:?}").contains("hunter2"));
                }
                other => panic!("{r}: {other:?}"),
            }
        }
    }

    #[test]
    fn control_characters_in_reasoning_are_stripped() {
        let mut o = out("alert", "low", false);
        o.reasoning = Some("line1\nline2\u{202e}\u{0000}end");
        let e = map_action(&ctx(), &o).unwrap();
        let s = &e.evidence[0].summary;
        assert!(!s.contains('\n') && !s.contains('\u{202e}') && !s.contains('\0'));
        assert!(s.starts_with("line1") && s.ends_with("end"));
    }

    #[test]
    fn truncation_is_at_a_utf8_boundary() {
        // 3-byte characters: 1024 is not a multiple of 3.
        let long = "é€".repeat(1000);
        let t = sanitize_text(&long, MAX_SUMMARY_LEN);
        assert!(t.len() <= MAX_SUMMARY_LEN && t.len() > MAX_SUMMARY_LEN - 4);
        assert!(std::str::from_utf8(t.as_bytes()).is_ok());
        let mut o = out("alert", "low", false);
        o.reasoning = Some(&long);
        let e = map_action(&ctx(), &o).unwrap();
        assert!(e.evidence[0].summary.len() <= MAX_SUMMARY_LEN);
        assert_eq!(sanitize_text("short", 1024), "short");
        assert_eq!(sanitize_text("ab€", 4), "ab");
    }

    #[test]
    fn bad_timestamp_fails() {
        let mut o = out("alert", "low", false);
        o.timestamp = "yesterday";
        assert_eq!(map_action(&ctx(), &o).unwrap_err(), MapError::BadTimestamp);
    }

    #[test]
    fn evidence_keys_the_screen_rejects_refuse_the_event() {
        let good = map_action(&ctx(), &out("alert", "low", false)).unwrap();
        for key in ["api_token", "secret_name", "password", "token", "auth"] {
            let mut e = good.clone();
            e.evidence[0]
                .attributes
                .insert(key.to_string(), "1".to_string());
            match finalize(e) {
                Err(MapError::Rejected(v)) => {
                    assert!(
                        v.iter()
                            .any(|(f, c)| f.ends_with(key) && c == "possible_secret"),
                        "{key}: {v:?}"
                    );
                }
                other => panic!("{key}: {other:?}"),
            }
        }
        // Accepted measurement names pass.
        let mut e = good;
        for key in ["days_to_expiry", "risk_score", "token_count"] {
            e.evidence[0]
                .attributes
                .insert(key.to_string(), "1".to_string());
        }
        finalize(e).unwrap();
    }

    #[test]
    fn finalize_refuses_any_trust_level_but_unauthenticated() {
        let good = map_action(&ctx(), &out("alert", "low", false)).unwrap();
        for t in [TrustLevel::Internal, TrustLevel::ChannelAuthenticated] {
            let mut e = good.clone();
            e.trust_level = t;
            assert!(matches!(finalize(e), Err(MapError::Rejected(_))));
        }
    }

    #[test]
    fn near_expiry_and_shadow_risk_map() {
        let now = chrono::Utc
            .with_ymd_and_hms(2026, 12, 10, 12, 0, 0)
            .unwrap();
        let e = map_near_expiry(&ctx(), FP, 12, NativeSeverity::High, now).unwrap();
        assert_eq!(e.event_type, "tlapix.certificate.expiring");
        assert_eq!(e.severity, ne::Severity::High);
        assert_eq!(e.evidence[0].attributes["days_to_expiry"], "12");
        let e = map_shadow_risk(&ctx(), FP, RiskLevel::Critical, now).unwrap();
        assert_eq!(e.event_type, "tlapix.certificate.risk_detected");
        assert_eq!(e.severity, ne::Severity::Critical);
        assert_eq!(e.evidence[0].attributes["risk_level"], "critical");
        assert!(
            map_near_expiry(&EventContext::default(), "zz", 1, NativeSeverity::Low, now).is_err()
        );
    }

    #[test]
    fn from_export_and_webhook_events() {
        let ex = ExportEvent {
            correlation_id: "c".into(),
            cert_fingerprint: FP.into(),
            action_type: "renew".into(),
            severity: "medium".into(),
            timestamp: "2026-12-10T12:00:00Z".into(),
            metric_name: MetricName::ActionsFailed,
            reasoning: None,
        };
        let e = map_action(&ctx(), &ActionOutput::from(&ex)).unwrap();
        assert_eq!(e.event_type, "tlapix.renewal.failed");
        let wh = WebhookEvent {
            correlation_id: "c".into(),
            cert_fingerprint: FP.into(),
            action_type: "renew".into(),
            severity: "medium".into(),
            timestamp: "2026-12-10T12:00:00Z".into(),
            reasoning: None,
        };
        let e = map_action(&ctx(), &ActionOutput::from(&wh)).unwrap();
        assert_eq!(e.event_type, "tlapix.renewal.executed");
    }

    #[test]
    fn context_from_env_reads_downward_api_names() {
        let c = EventContext::from_env(|k| match k {
            "NODE_NAME" => Some("n1".into()),
            "POD_NAMESPACE" => Some("ns".into()),
            "POD_NAME" => Some("p1".into()),
            _ => None,
        });
        assert_eq!(
            (c.node.as_deref(), c.namespace.as_deref(), c.pod.as_deref()),
            (Some("n1"), Some("ns"), Some("p1"))
        );
    }
}
