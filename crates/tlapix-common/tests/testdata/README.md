# Neutral event test data

Copied from the titanops repository, `shared/titanops-events/testdata/` at tag
`shared/titanops-events/v0.2.0`:

- `full.cloudevent.json`, `minimal.cloudevent.json`, `resource.cloudevent.json`,
  `incident.cloudevent.json`: Go golden files (2-space indented, trailing newline).
  `tests/neutral_event_compat.rs` parses them with the Rust types, re-serializes and
  asserts byte equality, in compact form and indented form.

Generated with the Go reference (same tag):

- `*.pb.b64`: Go protobuf goldens, used only for their decoded length (Go encoded size).
- `go_screen_reference.json`: the results of Go's `secretKey` (key names) and
  `looksLikeSecret` (values) for a fixed list of inputs. The Rust screen must give the
  same answer for every entry. To regenerate, copy the Go module, add a test that calls
  the two unexported functions on the inputs in this file, and write the JSON.

Do not edit these files by hand.
