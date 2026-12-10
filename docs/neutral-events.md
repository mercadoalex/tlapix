# Neutral titanops events

Tlapix can convert its action output into the neutral titanops event (schema v1,
`titanops-events` v0.2.0) and send it as CloudEvents JSON. **It is off by default.** With no
`TITANOPS_EVENTS_*` variable set, no queue, task or network call is created and the daemon
behaves as before.

## Status

Labels: 🟢 measured, 🟡 built (code and tests, not run end to end), ⚪ planned.

| Part | Status | Notes |
|------|--------|-------|
| CloudEvents JSON identical to the Go goldens | 🟡 built | The four titanops goldens re-serialize byte for byte (compact and indented). A tlapix event was also parsed, checked and re-marshaled by the Go library with identical bytes (one-off check, not in CI). |
| Validation (limits, formats, secret screens, time window, module registry) | 🟡 built | Same rules as `validate.go`; key and value screens checked against Go results for a fixed table (`tests/testdata/go_screen_reference.json`). |
| Mapping of tlapix output (`ExportEvent`, `WebhookEvent`, near expiry, shadow risk) | 🟡 built | Unit tests, golden JSON. Only action events are wired into `ExportService::record_event`. |
| `dryrun` and `http` emitters | 🟡 built | Tested with local mock servers (wiremock) on loopback. |
| Sending to a real receiver | ⚪ planned | The gateway ingest endpoint and channel authentication arrive with F3 (F3.8). |
| Proxy environment | 🟡 built | The HTTP emitter ignores `HTTP_PROXY` and similar variables, so the bearer token is never sent to a proxy. Covered by a test. |
| Near expiry and shadow risk events from the analyzer | ⚪ planned | The mapper functions exist (`map_near_expiry`, `map_shadow_risk`), no analyzer code calls them yet. |

Nothing is wired end to end. Every event is `trust_level: unauthenticated`: the receiver
cannot yet identify the sender. Tlapix never sets `channel_authenticated` or `internal`, and
the emitter refuses an `internal` event.

## Configuration

| Variable | Meaning |
|----------|---------|
| `TITANOPS_EVENTS_MODE` | `disabled` (default), `dryrun` or `http`. Any other value stops the daemon at startup. |
| `TITANOPS_EVENTS_URL` | `http` mode. `https://...`, or `http://` only for `localhost`, `127.0.0.0/8` and `::1`. No credentials in the URL. |
| `TITANOPS_EVENTS_TOKEN_FILE` | `http` mode. File holding the bearer token (at most 4 KiB, trimmed, no whitespace or control characters inside). Read at every send, so rotation works. |
| `TITANOPS_EVENTS_FILE` | `dryrun` mode, optional. Appends one JSON line per event. Without it, the line goes to the log (target `titanops_events_dryrun`). |
| `NODE_NAME`, `POD_NAMESPACE`, `POD_NAME` | Optional downward API values used for `subject` and `source.instance`. A value that is not a valid DNS name is dropped. |

HTTP rules: no token, no request (an unreadable, empty or malformed token file sends
nothing). No redirect is followed. Timeout 5 s. The body is the checked CloudEvents JSON
(at most 144 KiB), `Content-Type: application/cloudevents+json`. At most 4 KiB of the
response is read and discarded. Any non-2xx status is an error. Errors and logs never
contain the token, the URL or the payload.

Delivery never blocks the daemon: events go through a bounded queue (64). When it is full,
the new event is dropped and counted. A failed send is logged (event type and error kind)
and counted.

## Event types and severity

| Event type | When |
|------------|------|
| `tlapix.certificate.risk_detected` | action `alert` |
| `tlapix.certificate.protected` | action `protect` |
| `tlapix.certificate.isolated` | action `isolate` |
| `tlapix.renewal.executed` | action `renew` succeeded |
| `tlapix.renewal.failed` | action `renew` failed |
| `tlapix.action.failed` | any other action failed |
| `tlapix.certificate.expiring` | near expiry finding (mapper only) |

An unknown action type or severity string fails the conversion. Severity mapping (tlapix
has four levels, `Severity` and `RiskLevel`, 0 to 3):

| tlapix | neutral |
|--------|---------|
| low (0) | `low` |
| medium (1) | `medium` |
| high (2) | `high` |
| critical (3) | `critical` |

`informational` is not produced.

## Subject and evidence

- Subject: `node`, `namespace`, `pod` from the environment; `resource_kind` `Certificate`
  and `resource_name` the lower-case hex SHA-256 fingerprint. Invalid values are dropped;
  with no subject field left, no event is produced.
- Evidence: `certificate_action` (attributes `action_type`, `correlation_id`,
  `fingerprint_sha256`; summary is the sanitized `reasoning`), `certificate_expiry`
  (`days_to_expiry`), `shadow_certificate` (`risk_level`). No key material is read.
- Limits (same as titanops): 16 evidence items, 16 attributes per item, summary 1024 bytes
  (cut at a UTF-8 boundary), attribute value 512 bytes, 64 KiB protobuf size. Control and
  format characters are stripped from free text.
- Summary text: the `reasoning` is kept as the summary on purpose, because it is the only
  human-readable explanation a receiver sees. It is analyzer generated, stripped of control
  and format characters, cut, and screened for secrets. If the screen rejects it, the event is
  dropped and counted (`dropped_rejected`), never sent. Reasoning that contains tenant text
  is therefore a known residual risk, accepted while the channel is off by default and
  unauthenticated receivers do not exist yet (⚪ F3).
- Known divergence from Go: `parse_cloud_event` does not reject duplicate keys inside
  `labels` and `attributes` (last wins). Emission is unaffected. Do not use the parser on
  untrusted input until this is closed.
- Free text can hold secrets. After sanitizing, the event is checked with the titanops
  secret screens. If a screen still rejects it, the event is dropped, counted, and only the
  field and code are logged.

## Code

- `crates/tlapix-common/src/neutral_event/`: types, validation, CloudEvents encoding.
- `crates/tlapix-daemon/src/neutral_map.rs`: mapping. `neutral_emit.rs`: emitters, config, queue.
- Compatibility tests and Go goldens: `crates/tlapix-common/tests/` (see `testdata/README.md`).
