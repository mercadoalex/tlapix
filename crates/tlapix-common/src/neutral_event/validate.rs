//! Validation for the neutral event, mirroring `validate.go` of titanops-events v0.2.0.
//!
//! The limits, formats, secret screens (key names and values), control and format
//! character rejection, time window and module registry are the same as in Go. Regexes
//! use ASCII classes where Go's RE2 does (`\s`, `\S`, `\b`), so both sides accept and
//! reject the same values (see `tests/neutral_event_compat.rs`). Differences from Go:
//!
//! - Severity and trust level are enums, so the "unknown value" violation for them
//!   cannot occur; parsing an unknown string fails earlier.
//! - The Go value screen has a guard layer for speed; here every pattern always runs,
//!   which Go documents as equivalent.
//! - Violations never contain the rejected value.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::LazyLock;

use chrono::{DateTime, Datelike, Duration, Utc};
use regex::Regex;

use super::{Event, SCHEMA_VERSION};

pub const MAX_ENCODED_SIZE: usize = 64 * 1024;
pub const MAX_EVIDENCE: usize = 16;
pub const MAX_ATTRIBUTES: usize = 16;
pub const MAX_LABELS: usize = 32;
pub const MAX_TYPE_LEN: usize = 128;
pub const MAX_NAME_LEN: usize = 253;
pub const MAX_LABEL_VALUE_LEN: usize = 63;
pub const MAX_SUMMARY_LEN: usize = 1024;
pub const MAX_ATTRIBUTE_VALUE_LEN: usize = 512;

/// How far ahead of the receiver's clock an event time may be.
pub const DEFAULT_MAX_FUTURE_SKEW_SECS: i64 = 5 * 60;
/// How old an event time may be.
pub const DEFAULT_MAX_AGE_SECS: i64 = 60 * 60;

pub const CODE_REQUIRED: &str = "required";
pub const CODE_TOO_LONG: &str = "too_long";
pub const CODE_TOO_MANY: &str = "too_many";
pub const CODE_TOO_LARGE: &str = "too_large";
pub const CODE_INVALID_FORMAT: &str = "invalid_format";
pub const CODE_UNKNOWN_VALUE: &str = "unknown_value";
pub const CODE_CONTROL_CHARS: &str = "control_characters";
pub const CODE_POSSIBLE_SECRET: &str = "possible_secret";
pub const CODE_TIME_SKEW: &str = "time_skew";

/// Module registry used when [`Options::modules`] is `None`.
pub const DEFAULT_MODULES: &[&str] = &[
    "tlapix",
    "earthworm",
    "ebeecontrol",
    "quack",
    "correlation",
    "ollinai",
    "db-sensor-operator",
    "titanops",
];

/// Tunes [`validate`]. The default is valid and uses the defaults.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// The receiver's clock. `None` means now.
    pub now: Option<DateTime<Utc>>,
    /// Allowed `source.module` values. `None` means [`DEFAULT_MODULES`].
    pub modules: Option<Vec<String>>,
    pub max_future_skew: Option<Duration>,
    pub max_age: Option<Duration>,
}

/// One failed rule. It never contains the rejected value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub field: String,
    pub code: &'static str,
    pub message: String,
}

impl Violation {
    pub fn new(field: &str, code: &'static str, message: &str) -> Self {
        Self {
            field: field.to_string(),
            code,
            message: message.to_string(),
        }
    }
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {} ({})", self.field, self.message, self.code)
    }
}

/// Returned by [`check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub violations: Vec<Violation>,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self.violations.iter().map(|v| v.to_string()).collect();
        write!(f, "invalid event: {}", parts.join("; "))
    }
}

impl std::error::Error for ValidationError {}

/// Run [`validate`] and return a [`ValidationError`] if there is any violation.
pub fn check(e: &Event, opts: &Options) -> Result<(), ValidationError> {
    let v = validate(e, opts);
    if v.is_empty() {
        Ok(())
    } else {
        Err(ValidationError { violations: v })
    }
}

fn re(p: &str) -> Regex {
    Regex::new(p).expect("static regex")
}

// ASCII-only whitespace like RE2: [\t\n\f\r ].
const WS: &str = r"[ \t\n\x0C\r]";
const NWS: &str = r"[^ \t\n\x0C\r]";

static RE_UUID: LazyLock<Regex> = LazyLock::new(|| {
    re(r"^[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
});
static RE_TYPE: LazyLock<Regex> =
    LazyLock::new(|| re(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,5}$"));
static RE_MODULE: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z][a-z0-9-]{1,31}$"));
static RE_DNS_LABEL: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"));
static RE_DNS_NAME: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$"));
static RE_KIND: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z][A-Za-z0-9]{0,62}$"));
static RE_SNAKE: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z][a-z0-9_]{0,63}$"));
static RE_LABEL_KEY: LazyLock<Regex> = LazyLock::new(|| {
    re(r"^([a-z0-9]([-a-z0-9.]*[a-z0-9])?/)?[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$")
});
static RE_LABEL_VAL: LazyLock<Regex> =
    LazyLock::new(|| re(r"^([A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?)?$"));
static RE_SAFE_NAME: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z0-9_./-]{1,64}$"));

/// The same 14 patterns, in the same order, as `secretValue` in validate.go.
static SECRET_VALUE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    let ws = WS;
    let nws = NWS;
    vec![
        re(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        re(&format!(r"(?i)(?-u:\b)bearer{ws}+[a-z0-9._~+/=-]{{16,}}")),
        re(r"(?-u:\b)AKIA[0-9A-Z]{16}(?-u:\b)"),
        re(r"(?-u:\b)eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}"),
        // A JWT whose payload does not start with eyJ is still header.payload.signature.
        re(r"(?-u:\b)eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        re(&format!(
            r"(?i)(password|passwd|pwd|secret|token|api[_-]?key){ws}*[=:]{ws}*{nws}{{4,}}"
        )),
        re(r"gh[pousr]_[A-Za-z0-9]{20,}"),
        re(r"github_pat_[A-Za-z0-9_]{20,}"),
        re(r"(?-u:\b)xox[abposr]-[A-Za-z0-9-]{10,}"),
        re(r"(?-u:\b)glpat-[A-Za-z0-9_-]{20,}"),
        re(r"(?-u:\b)sk-[A-Za-z0-9_-]{20,}"),
        // A URL with user:password@host.
        re(r"(?i)(?-u:\b)[a-z][a-z0-9+.-]*://[^ \t\n\x0C\r/@:]+:[^ \t\n\x0C\r/@]+@"),
        re(&format!(
            r"(?i)(?-u:\b)authorization{ws}*[:=]{ws}*(basic|bearer|digest|negotiate|token){ws}+{nws}{{6,}}"
        )),
        re(&format!(r"(?i)(?-u:\b)pwd{ws}+is{ws}+{nws}+")),
    ]
});

/// Key words matched anywhere in the key with separators removed.
const SECRET_KEY_SUBSTRINGS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "credential",
    "privatekey",
    "apikey",
    "authorization",
    "accesskey",
    "authtoken",
    "accesstoken",
    "apitoken",
    "refreshtoken",
    "bearertoken",
    "sshkey",
    "jwt",
    "creds",
];
/// Key words matched as a whole segment, so token_count is accepted and api_token is not.
const SECRET_KEY_SEGMENTS: &[&str] = &[
    "token",
    "tokens",
    "pwd",
    "auth",
    "cookie",
    "cookies",
    "bearer",
    "passphrase",
    "cred",
];
/// A segment after a secret segment that shows the key is a measurement, a status or an
/// identifier of the credential, not the credential itself.
const BENIGN_AFTER_SECRET: &[&str] = &[
    "count",
    "counts",
    "total",
    "limit",
    "max",
    "min",
    "per",
    "rate",
    "size",
    "length",
    "len",
    "usage",
    "ttl",
    "age",
    "failures",
    "failure",
    "errors",
    "error",
    "attempts",
    "status",
    "result",
    "type",
    "method",
    "used",
    "budget",
    "in",
    "out",
    "id",
    "expiry",
    "expires",
    "expiration",
    "valid",
    "denied",
    "user",
];
/// A word before token or tokens that makes it an LLM usage counter.
const BENIGN_BEFORE_TOKEN: &[&str] = &[
    "prompt",
    "completion",
    "input",
    "output",
    "total",
    "cached",
    "reasoning",
    "max",
    "num",
];
/// "key" alone is a credential only bare or after one of these words.
const KEY_PREFIXES: &[&str] = &[
    "api",
    "private",
    "secret",
    "access",
    "ssh",
    "signing",
    "encryption",
    "master",
    "auth",
    "session",
];

/// Unicode category Cf (format) ranges, Unicode 15.0 as shipped with Go 1.26
/// (generated from Go's `unicode.Cf`). Rust's std has no category tables.
const CF_RANGES: &[(u32, u32)] = &[
    (0xAD, 0xAD),
    (0x600, 0x605),
    (0x61C, 0x61C),
    (0x6DD, 0x6DD),
    (0x70F, 0x70F),
    (0x890, 0x891),
    (0x8E2, 0x8E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

fn is_format_char(c: char) -> bool {
    let u = c as u32;
    CF_RANGES.iter().any(|&(lo, hi)| (lo..=hi).contains(&u))
}

/// Control and format characters: C0 and C1 controls, DEL, U+2028, U+2029 and every
/// Unicode Cf character (zero-width characters, bidi controls).
pub fn has_control(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || is_format_char(c) || c == '\u{2028}' || c == '\u{2029}')
}

/// Remove format characters, so that "pass\u{200b}word" is screened as "password".
pub fn strip_format(s: &str) -> String {
    s.chars().filter(|c| !is_format_char(*c)).collect()
}

/// Screens a value for credentials (`looksLikeSecret`).
pub fn looks_like_secret(s: &str) -> bool {
    let s = strip_format(s);
    SECRET_VALUE.iter().any(|r| r.is_match(&s))
}

fn key_segments(k: &str) -> Vec<String> {
    let mut segs = Vec::new();
    let mut cur = String::new();
    let mut prev = '\0';
    let flush = |cur: &mut String, segs: &mut Vec<String>| {
        if !cur.is_empty() {
            segs.push(cur.to_lowercase());
            cur.clear();
        }
    };
    for r in strip_format(k).chars() {
        if r == '_' || r == '-' || r == '.' || r == '/' || r.is_whitespace() {
            flush(&mut cur, &mut segs);
        } else if r.is_uppercase() && (prev.is_lowercase() || prev.is_numeric()) {
            flush(&mut cur, &mut segs);
            cur.push(r);
        } else {
            cur.push(r);
        }
        prev = r;
    }
    flush(&mut cur, &mut segs);
    segs
}

/// Reports whether a key name suggests a credential (`secretKey`). Best effort. Rules:
/// strong words anywhere in the joined key (`secretary` is not one); weak words as a whole
/// segment unless the next segment is a measurement or status, or the previous one marks
/// an LLM usage counter; "key" when bare or after api, private, secret, access, ssh, etc.
pub fn secret_key(k: &str) -> bool {
    let segs = key_segments(k);
    let mut joined = segs.join("");
    for w in ["secretariat", "secretary", "secretaries"] {
        joined = joined.replace(w, "");
    }
    if SECRET_KEY_SUBSTRINGS.iter().any(|w| joined.contains(w)) {
        return true;
    }
    for (i, s) in segs.iter().enumerate() {
        let next = segs.get(i + 1).map(String::as_str).unwrap_or("");
        if SECRET_KEY_SEGMENTS.contains(&s.as_str()) && !BENIGN_AFTER_SECRET.contains(&next) {
            if (s == "token" || s == "tokens")
                && i > 0
                && BENIGN_BEFORE_TOKEN.contains(&segs[i - 1].as_str())
            {
                continue;
            }
            return true;
        }
        if s == "key"
            && (segs.len() == 1 || (i > 0 && KEY_PREFIXES.contains(&segs[i - 1].as_str())))
        {
            return true;
        }
    }
    false
}

#[derive(Default)]
struct Collector {
    v: Vec<Violation>,
}

impl Collector {
    fn add(&mut self, field: &str, code: &'static str, msg: &str) {
        self.v.push(Violation::new(field, code, msg));
    }

    /// Common rules for a free text value. Returns false if it failed.
    fn text(&mut self, field: &str, s: &str, max_len: usize) -> bool {
        if s.len() > max_len {
            self.add(
                field,
                CODE_TOO_LONG,
                &format!("longer than {max_len} bytes"),
            );
        } else if has_control(s) {
            self.add(field, CODE_CONTROL_CHARS, "contains control characters");
        } else if looks_like_secret(s) {
            self.add(
                field,
                CODE_POSSIBLE_SECRET,
                "looks like a credential; events must not carry secrets",
            );
        } else {
            return true;
        }
        false
    }

    fn pattern(&mut self, field: &str, s: &str, re: &Regex, max_len: usize, what: &str) {
        if s.is_empty() {
            self.add(field, CODE_REQUIRED, "required");
        } else if s.len() > max_len {
            self.add(
                field,
                CODE_TOO_LONG,
                &format!("longer than {max_len} bytes"),
            );
        } else if !re.is_match(s) {
            self.add(field, CODE_INVALID_FORMAT, &format!("must be {what}"));
        }
    }
}

/// Makes an untrusted map key safe to put in a field path in an error.
fn safe_name(k: &str) -> String {
    if RE_SAFE_NAME.is_match(k) && !looks_like_secret(k) {
        k.to_string()
    } else {
        "<invalid key>".to_string()
    }
}

/// True if `s` is a DNS label as the Go subject rules define it (at most 63 bytes).
pub fn is_dns_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_LABEL_VALUE_LEN && RE_DNS_LABEL.is_match(s)
}

/// True if `s` is a DNS-style name as the Go subject rules define it (at most 253 bytes).
pub fn is_dns_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_NAME_LEN && RE_DNS_NAME.is_match(s)
}

fn validate_subject(c: &mut Collector, s: &super::Subject) {
    if s.is_zero() {
        c.add(
            "subject",
            CODE_REQUIRED,
            "at least one subject field is required",
        );
        return;
    }
    if !s.namespace.is_empty() {
        c.pattern(
            "subject.namespace",
            &s.namespace,
            &RE_DNS_LABEL,
            MAX_LABEL_VALUE_LEN,
            "a DNS label",
        );
    }
    if !s.node.is_empty() {
        c.pattern(
            "subject.node",
            &s.node,
            &RE_DNS_NAME,
            MAX_NAME_LEN,
            "a DNS-style name",
        );
    }
    if !s.pod.is_empty() {
        c.pattern(
            "subject.pod",
            &s.pod,
            &RE_DNS_NAME,
            MAX_NAME_LEN,
            "a DNS-style name",
        );
        if s.namespace.is_empty() {
            c.add(
                "subject.namespace",
                CODE_REQUIRED,
                "required when pod is set",
            );
        }
    }
    if s.resource_kind.is_empty() != s.resource_name.is_empty() {
        c.add(
            "subject.resource_kind",
            CODE_REQUIRED,
            "resource_kind and resource_name must be set together",
        );
    }
    if !s.resource_kind.is_empty() {
        c.pattern(
            "subject.resource_kind",
            &s.resource_kind,
            &RE_KIND,
            63,
            "a Kubernetes kind such as Pod or Deployment",
        );
    }
    if !s.resource_name.is_empty() {
        c.pattern(
            "subject.resource_name",
            &s.resource_name,
            &RE_DNS_NAME,
            MAX_NAME_LEN,
            "a DNS-style name",
        );
    }
}

// --- encoded size -------------------------------------------------------------------
// The Go core bounds the protobuf encoding (MaxEncodedSize). There is no protobuf
// dependency here, so the size is computed from the schema in
// proto/titanops/events/v1/events.proto (proto3, all fields below).

fn varint_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

/// Tag (1 byte, field numbers below 16) plus length prefix plus payload.
fn len_field(payload: usize) -> usize {
    1 + varint_len(payload as u64) + payload
}

fn str_field(s: &str) -> usize {
    if s.is_empty() {
        0
    } else {
        len_field(s.len())
    }
}

fn map_size(m: &BTreeMap<String, String>) -> usize {
    // A map entry always carries both key and value fields.
    m.iter()
        .map(|(k, v)| len_field(len_field(k.len()) + len_field(v.len())))
        .sum()
}

/// Size of the protobuf encoding of the event. Returns 0 when a count limit is already
/// exceeded, because that is reported separately.
pub fn encoded_size(e: &Event) -> usize {
    if e.evidence.len() > MAX_EVIDENCE
        || e.labels.len() > MAX_LABELS
        || e.evidence
            .iter()
            .any(|ev| ev.attributes.len() > MAX_ATTRIBUTES)
    {
        return 0;
    }
    let mut n = 0;
    if e.schema_version != 0 {
        n += 1 + varint_len(u64::from(e.schema_version));
    }
    n += str_field(&e.id);
    // google.protobuf.Timestamp: seconds (int64), nanos (int32).
    let secs = e.time.timestamp();
    let nanos = e.time.timestamp_subsec_nanos();
    let mut ts = 0;
    if secs != 0 {
        ts += 1 + if secs < 0 {
            10
        } else {
            varint_len(secs as u64)
        };
    }
    if nanos != 0 {
        ts += 1 + varint_len(u64::from(nanos));
    }
    n += len_field(ts);
    n += str_field(&e.event_type);
    n += 1 + varint_len(u64::from(e.severity.rank())); // never zero for a known severity
    n += len_field(str_field(&e.source.module) + str_field(&e.source.instance));
    n += 2; // trust level, always 1..3, one varint byte plus tag
    let s = &e.subject;
    n += len_field(
        str_field(&s.namespace)
            + str_field(&s.node)
            + str_field(&s.pod)
            + str_field(&s.resource_kind)
            + str_field(&s.resource_name),
    );
    for ev in &e.evidence {
        n += len_field(str_field(&ev.kind) + str_field(&ev.summary) + map_size(&ev.attributes));
    }
    n += map_size(&e.labels);
    n
}

/// Checks an event that may come from outside the core. It returns every violation found.
/// An empty result means the event is acceptable. It bounds size and shape; it does not
/// make the content true.
pub fn validate(e: &Event, opts: &Options) -> Vec<Violation> {
    let mut c = Collector::default();
    let now = opts.now.unwrap_or_else(Utc::now);
    let skew = opts
        .max_future_skew
        .filter(|d| *d > Duration::zero())
        .unwrap_or_else(|| Duration::seconds(DEFAULT_MAX_FUTURE_SKEW_SECS));
    let max_age = opts
        .max_age
        .filter(|d| *d > Duration::zero())
        .unwrap_or_else(|| Duration::seconds(DEFAULT_MAX_AGE_SECS));

    if e.schema_version != SCHEMA_VERSION {
        c.add(
            "schema_version",
            CODE_UNKNOWN_VALUE,
            &format!("must be {SCHEMA_VERSION}"),
        );
    }
    c.pattern(
        "id",
        &e.id,
        &RE_UUID,
        36,
        "a lower-case UUID of version 4 or 7",
    );

    let year = e.time.year();
    if !(1..=9999).contains(&year) {
        c.add(
            "time",
            CODE_INVALID_FORMAT,
            "year must be between 0001 and 9999",
        );
    } else if e.time > now + skew {
        c.add(
            "time",
            CODE_TIME_SKEW,
            &format!("more than {}s in the future", skew.num_seconds()),
        );
    } else if e.time < now - max_age {
        c.add(
            "time",
            CODE_TIME_SKEW,
            &format!("older than {}s", max_age.num_seconds()),
        );
    }

    c.pattern(
        "type",
        &e.event_type,
        &RE_TYPE,
        MAX_TYPE_LEN,
        "dotted lower-case words, for example earthworm.heartbeat.missed",
    );

    c.pattern(
        "source.module",
        &e.source.module,
        &RE_MODULE,
        32,
        "a module name",
    );
    let in_registry = match &opts.modules {
        Some(m) => m.contains(&e.source.module),
        None => DEFAULT_MODULES.contains(&e.source.module.as_str()),
    };
    if !e.source.module.is_empty() && RE_MODULE.is_match(&e.source.module) && !in_registry {
        c.add(
            "source.module",
            CODE_UNKNOWN_VALUE,
            "not in the module registry",
        );
    }
    if !e.source.instance.is_empty() {
        c.pattern(
            "source.instance",
            &e.source.instance,
            &RE_DNS_NAME,
            MAX_NAME_LEN,
            "a DNS-style name",
        );
    }

    validate_subject(&mut c, &e.subject);

    if e.evidence.len() > MAX_EVIDENCE {
        c.add(
            "evidence",
            CODE_TOO_MANY,
            &format!("more than {MAX_EVIDENCE} items"),
        );
    }
    for (i, ev) in e.evidence.iter().enumerate() {
        if i >= MAX_EVIDENCE {
            break;
        }
        let f = format!("evidence[{i}]");
        c.pattern(
            &format!("{f}.kind"),
            &ev.kind,
            &RE_SNAKE,
            64,
            "lower snake case",
        );
        if !ev.summary.is_empty() {
            c.text(&format!("{f}.summary"), &ev.summary, MAX_SUMMARY_LEN);
        }
        if ev.attributes.len() > MAX_ATTRIBUTES {
            c.add(
                &format!("{f}.attributes"),
                CODE_TOO_MANY,
                &format!("more than {MAX_ATTRIBUTES} attributes"),
            );
            continue;
        }
        for (k, v) in &ev.attributes {
            let fk = format!("{f}.attributes.{}", safe_name(k));
            c.pattern(&fk, k, &RE_SNAKE, 64, "lower snake case");
            if secret_key(k) {
                c.add(
                    &fk,
                    CODE_POSSIBLE_SECRET,
                    "key name suggests a credential; events must not carry secrets",
                );
            }
            c.text(&fk, v, MAX_ATTRIBUTE_VALUE_LEN);
        }
    }

    if e.labels.len() > MAX_LABELS {
        c.add(
            "labels",
            CODE_TOO_MANY,
            &format!("more than {MAX_LABELS} labels"),
        );
    } else {
        for (k, v) in &e.labels {
            let fk = format!("labels.{}", safe_name(k));
            c.pattern(
                &fk,
                k,
                &RE_LABEL_KEY,
                MAX_NAME_LEN + 64,
                "a Kubernetes-style label key",
            );
            if secret_key(k) {
                c.add(
                    &fk,
                    CODE_POSSIBLE_SECRET,
                    "key name suggests a credential; events must not carry secrets",
                );
            }
            if v.len() > MAX_LABEL_VALUE_LEN {
                c.add(
                    &fk,
                    CODE_TOO_LONG,
                    &format!("value longer than {MAX_LABEL_VALUE_LEN} bytes"),
                );
            } else if !RE_LABEL_VAL.is_match(v) {
                c.add(
                    &fk,
                    CODE_INVALID_FORMAT,
                    "value must be a Kubernetes-style label value",
                );
            } else if looks_like_secret(v) {
                c.add(
                    &fk,
                    CODE_POSSIBLE_SECRET,
                    "looks like a credential; events must not carry secrets",
                );
            }
        }
    }

    if encoded_size(e) > MAX_ENCODED_SIZE {
        c.add(
            "event",
            CODE_TOO_LARGE,
            &format!("encodes to more than {MAX_ENCODED_SIZE} bytes"),
        );
    }
    c.v
}
