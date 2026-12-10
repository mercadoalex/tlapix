//! Cross-language compatibility with titanops-events v0.2.0 (Go).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use chrono::{DateTime, Duration, TimeZone, Utc};
use serde::Deserialize;
use tlapix_common::neutral_event::validate::{
    looks_like_secret, secret_key, CODE_CONTROL_CHARS, CODE_POSSIBLE_SECRET, CODE_REQUIRED,
    CODE_TOO_LARGE, CODE_TOO_LONG, CODE_TOO_MANY,
};
use tlapix_common::neutral_event::*;

fn data(name: &str) -> Vec<u8> {
    let p: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "testdata", name]
        .iter()
        .collect();
    fs::read(p).unwrap()
}

const GOLDENS: [&str; 4] = [
    "full.cloudevent.json",
    "minimal.cloudevent.json",
    "resource.cloudevent.json",
    "incident.cloudevent.json",
];

/// Re-indent compact JSON the way Go's json.Indent(…, "", "  ") plus "\n" does.
fn indent(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut depth, mut in_str, mut esc) = (0usize, false, false);
    let nl = |out: &mut Vec<u8>, d: usize| {
        out.push(b'\n');
        out.extend(std::iter::repeat_n(b' ', 2 * d));
    };
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
        } else {
            match c {
                b'"' => {
                    in_str = true;
                    out.push(c);
                }
                b'{' | b'[' => {
                    out.push(c);
                    let close = if c == b'{' { b'}' } else { b']' };
                    if b.get(i + 1) == Some(&close) {
                        out.push(close);
                        i += 1;
                    } else {
                        depth += 1;
                        nl(&mut out, depth);
                    }
                }
                b'}' | b']' => {
                    depth -= 1;
                    nl(&mut out, depth);
                    out.push(c);
                }
                b',' => {
                    out.push(c);
                    nl(&mut out, depth);
                }
                b':' => out.extend_from_slice(b": "),
                _ => out.push(c),
            }
        }
        i += 1;
    }
    out.push(b'\n');
    out
}

/// A clock for the golden event time, so the 1 h age window does not apply.
fn opts_at(e: &Event) -> Options {
    Options {
        now: Some(e.time),
        ..Options::default()
    }
}

#[test]
fn goldens_reserialize_byte_identical() {
    for name in GOLDENS {
        let golden = data(name);
        let e = parse_cloud_event(&golden).unwrap_or_else(|err| panic!("{name}: {err}"));
        check(&e, &opts_at(&e)).unwrap_or_else(|err| panic!("{name}: {err}"));
        let compact = marshal_cloud_event(&e).unwrap();
        assert_eq!(
            String::from_utf8(indent(&compact)).unwrap(),
            String::from_utf8(golden.clone()).unwrap(),
            "{name}: indented re-serialization differs from Go golden"
        );
        // The Go golden is the indented form of the compact wire bytes; the compact form
        // must also parse back to the same event.
        assert_eq!(parse_cloud_event(&compact).unwrap(), e, "{name}");
    }
}

/// The protobuf goldens give the exact encoded size Go computes for the same events.
#[test]
fn encoded_size_equals_go_protobuf_length() {
    let b64 = |s: &str| {
        let t: Vec<u8> = s.bytes().filter(|c| *c != b'\n').collect();
        // length of the decoded bytes without a base64 dependency
        let pad = t.iter().rev().take_while(|c| **c == b'=').count();
        t.len() / 4 * 3 - pad
    };
    for name in ["full", "minimal", "resource", "incident"] {
        let e = parse_cloud_event(&data(&format!("{name}.cloudevent.json"))).unwrap();
        let want = b64(&String::from_utf8(data(&format!("{name}.pb.b64"))).unwrap());
        assert_eq!(
            tlapix_common::neutral_event::validate::encoded_size(&e),
            want,
            "{name}"
        );
    }
}

#[test]
fn goldens_hold_expected_content() {
    let e = parse_cloud_event(&data("resource.cloudevent.json")).unwrap();
    // Nanosecond time survives, trailing zeros are not added.
    assert_eq!(e.time.timestamp_subsec_nanos(), 123_456_789);
    assert_eq!(e.subject.resource_kind, "Deployment");
    let e = parse_cloud_event(&data("incident.cloudevent.json")).unwrap();
    assert_eq!(e.evidence.len(), 3);
    assert_eq!(e.labels["tier"], "backend");
}

#[test]
fn time_format_matches_go_rfc3339nano() {
    let mut e = parse_cloud_event(&data("minimal.cloudevent.json")).unwrap();
    for (nanos, want) in [
        (0, "2026-12-10T12:00:00Z"),
        (500_000_000, "2026-12-10T12:00:00.5Z"),
        (120_000_000, "2026-12-10T12:00:00.12Z"),
        (1, "2026-12-10T12:00:00.000000001Z"),
        (123_456_789, "2026-12-10T12:00:00.123456789Z"),
    ] {
        e.time =
            Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap() + Duration::nanoseconds(nanos);
        let ce = to_cloud_event(&e).unwrap();
        assert_eq!(ce.time, want);
    }
}

fn base_event() -> Event {
    let mut e = parse_cloud_event(&data("minimal.cloudevent.json")).unwrap();
    e.time = Utc::now();
    e.id = new_uuid_v7();
    e
}

#[test]
fn no_html_escaping_in_output() {
    let mut e = base_event();
    e.evidence = vec![Evidence {
        kind: "note".into(),
        summary: "a<b>&c \"q\" \\ end".into(),
        attributes: BTreeMap::new(),
    }];
    let b = marshal_cloud_event(&e).unwrap();
    let s = String::from_utf8(b).unwrap();
    assert!(s.contains(r#""summary":"a<b>&c \"q\" \\ end""#), "{s}");
    assert!(!s.contains("\\u003c") && !s.contains("\\u0026"));
}

#[test]
fn envelope_extension_mismatch_is_rejected() {
    let golden = String::from_utf8(data("minimal.cloudevent.json")).unwrap();
    for (from, to) in [
        (
            "\"severity\": \"informational\",\n  \"trustlevel\"",
            "\"severity\": \"high\",\n  \"trustlevel\"",
        ),
        (
            "\"trustlevel\": \"unauthenticated\"",
            "\"trustlevel\": \"internal\"",
        ),
        (
            "\"namespace\": \"default\"\n}",
            "\"namespace\": \"other\"\n}",
        ),
        (
            "\"source\": \"/titanops/tlapix\"",
            "\"source\": \"/titanops/quack\"",
        ),
        ("\"specversion\": \"1.0\"", "\"specversion\": \"0.3\""),
    ] {
        assert!(golden.contains(from), "{from}");
        assert!(
            parse_cloud_event(golden.replace(from, to).as_bytes()).is_err(),
            "{to}"
        );
    }
    // Unknown field and trailing data.
    assert!(parse_cloud_event(golden.replace("\"id\"", "\"x\": 1, \"id\"").as_bytes()).is_err());
    assert!(parse_cloud_event(format!("{golden} {{}}").as_bytes()).is_err());
    // Duplicate envelope key and a different key case are refused by serde.
    assert!(parse_cloud_event(golden.replace("\"id\"", "\"ID\"").as_bytes()).is_err());
    assert!(
        parse_cloud_event(golden.replace("\"id\"", "\"id\": \"a\", \"id\"").as_bytes()).is_err()
    );
}

// ---- validation -------------------------------------------------------------------

fn codes(e: &Event) -> Vec<(String, &'static str)> {
    validate(e, &Options::default())
        .into_iter()
        .map(|v| (v.field, v.code))
        .collect()
}

#[test]
fn base_event_is_valid() {
    assert!(codes(&base_event()).is_empty());
}

#[test]
fn limits_are_enforced() {
    let mut e = base_event();
    e.evidence = (0..=MAX_EVIDENCE)
        .map(|_| Evidence {
            kind: "k".into(),
            ..Evidence::default()
        })
        .collect();
    assert!(codes(&e).contains(&("evidence".into(), CODE_TOO_MANY)));

    let mut e = base_event();
    e.evidence = vec![Evidence {
        kind: "k".into(),
        summary: "x".repeat(MAX_SUMMARY_LEN + 1),
        attributes: BTreeMap::new(),
    }];
    assert!(codes(&e).contains(&("evidence[0].summary".into(), CODE_TOO_LONG)));
    e.evidence[0].summary = "x".repeat(MAX_SUMMARY_LEN);
    assert!(codes(&e).is_empty());

    let mut e = base_event();
    let attrs = (0..=MAX_ATTRIBUTES)
        .map(|i| (format!("a{i}"), "1".to_string()))
        .collect();
    e.evidence = vec![Evidence {
        kind: "k".into(),
        summary: String::new(),
        attributes: attrs,
    }];
    assert!(codes(&e).contains(&("evidence[0].attributes".into(), CODE_TOO_MANY)));

    let mut e = base_event();
    e.evidence = vec![Evidence {
        kind: "k".into(),
        summary: String::new(),
        attributes: [("a".to_string(), "v".repeat(MAX_ATTRIBUTE_VALUE_LEN + 1))].into(),
    }];
    assert!(codes(&e).contains(&("evidence[0].attributes.a".into(), CODE_TOO_LONG)));

    let mut e = base_event();
    e.labels = (0..=MAX_LABELS)
        .map(|i| (format!("l{i}"), "v".to_string()))
        .collect();
    assert!(codes(&e).contains(&("labels".into(), CODE_TOO_MANY)));
}

#[test]
fn encoded_size_limit_matches_go_bound() {
    // 16 evidence x 16 attributes x 512 bytes = 128 KiB of values: over the 64 KiB bound.
    let mut e = base_event();
    e.evidence = (0..MAX_EVIDENCE)
        .map(|i| Evidence {
            kind: format!("k{i}"),
            summary: String::new(),
            attributes: (0..MAX_ATTRIBUTES)
                .map(|j| (format!("a{j}"), "v".repeat(MAX_ATTRIBUTE_VALUE_LEN)))
                .collect(),
        })
        .collect();
    assert!(codes(&e)
        .iter()
        .any(|(f, c)| f == "event" && *c == CODE_TOO_LARGE));
    assert!(marshal_cloud_event(&e).is_err());
}

#[test]
fn control_and_format_characters_are_rejected() {
    for s in [
        "a\nb",
        "a\u{0085}b",
        "a\u{200b}b",
        "a\u{202e}b",
        "a\u{2028}b",
        "a\u{feff}b",
        "a\u{7f}b",
    ] {
        let mut e = base_event();
        e.evidence = vec![Evidence {
            kind: "k".into(),
            summary: s.into(),
            attributes: BTreeMap::new(),
        }];
        assert!(
            codes(&e).contains(&("evidence[0].summary".into(), CODE_CONTROL_CHARS)),
            "{s:?}"
        );
    }
}

#[test]
fn time_window_and_registry() {
    let mut e = base_event();
    e.time = Utc::now() - Duration::hours(2);
    assert!(codes(&e).iter().any(|(f, _)| f == "time"));
    e.time = Utc::now() + Duration::minutes(10);
    assert!(codes(&e).iter().any(|(f, _)| f == "time"));
    // to_cloud_event judges the event at its own time, so an old event still exports.
    e.time = Utc::now() - Duration::days(30);
    assert!(marshal_cloud_event(&e).is_ok());

    let mut e = base_event();
    e.source.module = "nope".into();
    assert!(codes(&e).iter().any(|(f, _)| f == "source.module"));
    let o = Options {
        modules: Some(vec!["nope".into()]),
        ..Options::default()
    };
    assert!(validate(&e, &o).is_empty());
}

#[test]
fn subject_rules() {
    let mut e = base_event();
    e.subject = Subject::default();
    assert!(codes(&e).contains(&("subject".into(), CODE_REQUIRED)));
    e.subject = Subject {
        pod: "p".into(),
        ..Subject::default()
    };
    assert!(codes(&e).contains(&("subject.namespace".into(), CODE_REQUIRED)));
    e.subject = Subject {
        namespace: "default".into(),
        resource_kind: "Certificate".into(),
        ..Subject::default()
    };
    assert!(codes(&e).contains(&("subject.resource_kind".into(), CODE_REQUIRED)));
}

#[test]
fn secret_values_in_free_text_are_rejected() {
    for v in [
        "password=hunter2",
        "Bearer abcdefghijklmnopqrstuvwx",
        "-----BEGIN PRIVATE KEY-----",
    ] {
        let mut e = base_event();
        e.evidence = vec![Evidence {
            kind: "k".into(),
            summary: v.into(),
            attributes: BTreeMap::new(),
        }];
        assert!(
            codes(&e).contains(&("evidence[0].summary".into(), CODE_POSSIBLE_SECRET)),
            "{v}"
        );
        // The violation text never contains the value.
        let msg = check(&e, &Options::default()).unwrap_err().to_string();
        assert!(!msg.contains(v));
    }
}

// ---- cross-language secret screen ------------------------------------------------

#[derive(Deserialize)]
struct Ref {
    keys: Vec<RefKey>,
    values: Vec<RefVal>,
}
#[derive(Deserialize)]
struct RefKey {
    #[serde(rename = "K")]
    k: String,
    #[serde(rename = "Secret")]
    secret: bool,
}
#[derive(Deserialize)]
struct RefVal {
    #[serde(rename = "V")]
    v: String,
    #[serde(rename = "Secret")]
    secret: bool,
}

#[test]
fn rust_screen_matches_go_reference() {
    let r: Ref = serde_json::from_slice(&data("go_screen_reference.json")).unwrap();
    assert!(r.keys.len() > 50 && r.values.len() > 40);
    for k in &r.keys {
        assert_eq!(secret_key(&k.k), k.secret, "key {:?}", k.k);
    }
    for v in &r.values {
        assert_eq!(looks_like_secret(&v.v), v.secret, "value {:?}", v.v);
    }
}

#[test]
fn key_names_accepted_and_rejected_like_go() {
    for k in [
        "token_count",
        "prompt_tokens",
        "secretary",
        "days_to_expiry",
        "token_id",
        "key_id",
        "cache_key",
    ] {
        assert!(!secret_key(k), "{k} must be accepted");
    }
    for k in [
        "api_token",
        "secret_name",
        "key",
        "token",
        "password",
        "auth",
        "private_key",
    ] {
        assert!(secret_key(k), "{k} must be rejected");
    }
    // Through a full event: an attribute key the screen rejects refuses the event.
    for (k, bad) in [
        ("api_token", true),
        ("token_count", false),
        ("secret_name", true),
        ("secretary", false),
    ] {
        let mut e = base_event();
        e.evidence = vec![Evidence {
            kind: "k".into(),
            summary: String::new(),
            attributes: [(k.to_string(), "1".to_string())].into(),
        }];
        assert_eq!(!codes(&e).is_empty(), bad, "{k}");
    }
}

#[test]
fn uuid_v7_is_valid_and_lower_case() {
    let a = new_uuid_v7();
    let b = new_uuid_v7();
    assert_eq!(a.len(), 36);
    assert_eq!(a, a.to_lowercase());
    assert_eq!(a.as_bytes()[14], b'7');
    assert_ne!(a, b);
    let t: DateTime<Utc> = Utc::now();
    let mut e = base_event();
    e.id = a;
    e.time = t;
    assert!(codes(&e).is_empty());
}
