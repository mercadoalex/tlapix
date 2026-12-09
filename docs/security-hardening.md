# Security Hardening

What the Helm chart and daemon do to limit the damage a compromised Tlapix pod can do, and what is still open.

## Permissions (Helm)

| Permission | Default | Why |
|---|---|---|
| Read Secrets cluster-wide | **None** | A compromised pod would expose every Secret in the cluster, including service account tokens and TLS private keys. |
| Read Secrets in chosen namespaces | Off. Set `rbac.secretsReadNamespaces` | Only needed for certificate inventory from Kubernetes Secrets. Each listed namespace gets its own Role. |
| Read cert-manager resources | Cluster-wide, read only | Renewal tracking. |
| Service account token in the pod | **Not mounted** (`rbac.automountServiceAccountToken: false`) | Tlapix does not call the Kubernetes API yet. Turn it on when a feature needs it. |

Kubernetes RBAC cannot grant part of a Secret. Tlapix needs only `tls.crt`, but a Role that reads Secrets can read `tls.key` too, which is why this is opt-in per namespace.

## Agent pod (DaemonSet)

- Capabilities: `BPF`, `NET_ADMIN`, `PERFMON`. All others are dropped. `SYS_ADMIN` is removed (not needed on kernels 5.8 and later).
- `allowPrivilegeEscalation: false`, read-only root filesystem, `seccompProfile: RuntimeDefault`, and a writable `/tmp` volume.
- Runs as root, because loading eBPF programs needs it. `hostNetwork: true` is still required to attach to host interfaces.
- The default toleration (`operator: Exists`) still schedules agents on every node, including control-plane nodes. Narrow `agent.tolerations` if that is not wanted.

## Central pod (Deployment)

Non-root, read-only root filesystem, all capabilities dropped, `seccompProfile: RuntimeDefault`.

## Health endpoint

`/healthz` and `/readyz` on `health.port` (default 9091). They return a fixed word and nothing else, and no other path exists on that port. `/readyz` returns 503 until every service has started and again during shutdown. The chart's probes use it. (Earlier the chart passed an unsupported `--mode` flag, which made the daemon exit, and probed an endpoint that did not exist.)

## Web UI and metrics authentication

The web UI (`[web_ui]`) and the Prometheus endpoint (`prometheus_bind`) require `Authorization: Bearer <token>`.

- Roles: `ui` for the web UI, `metrics` for `/metrics`. A token only opens the endpoint of its own role.
- The token list is a JSON array, `[{"id":"ops","role":"ui","sha256":"<hex>"}]`. Only the SHA-256 of each token is stored. Create one with `TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(32))'); printf %s "$TOKEN" | sha256sum`. Digests are compared in constant time against every entry.
- Where the list comes from: `web_ui.auth` and `observability.metrics_auth` each take `tokens_file` (preferred; mount it from a Secret) or `tokens_env` (the name of an environment variable holding the JSON), and `allow_unauthenticated` (default `false`).
- Fails closed: without a token list the daemon exits at startup. `allow_unauthenticated = true` is accepted only on a loopback bind address, and not together with a token source. A token list with no token for the endpoint's role is also an error.
- Unauthenticated, wrong-token and wrong-role requests get `401` with `WWW-Authenticate: Bearer`. `/healthz` and `/readyz` stay open.
- Browsers cannot send a bearer header on navigation, so reach the UI through a proxy or ingress that adds it, or with `curl`/a client that sets it. `/static/*` (embedded htmx and CSS) is public because a `<script>` tag cannot carry the header.

Web UI content: every dynamic value is HTML-escaped (certificate subjects and issuers come from the network). htmx 1.9.12 is embedded in the binary and served from `/static/htmx.min.js` with a Subresource Integrity hash, so no third-party script loads. Responses carry `Content-Security-Policy` (`default-src 'none'`, scripts, styles and connections from `'self'` only, no inline script or style), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.

For the threat model, token rotation and the Helm chart (token Secrets, ServiceMonitor, Ingress), see [Security](security.md).

## Secrets in configuration

Tokens (`analyzer.inventory_source.auth_token`, `observability.otlp_auth_token`) are a `Secret` type. They load from TOML as plain strings, but `Debug` and `Serialize` print `[redacted]`, so logging or dumping a config cannot leak them.

The chart still renders the inventory API token into a ConfigMap, which anyone who can read ConfigMaps can see. Prefer a file inventory source until the token can come from a Secret.

## ACME account key

The ACME credentials file holds the account private key. It is created with mode `0600` (directories `0700`) from the start, and an existing file that others can read is tightened before it is used.

## Terraform (demo environment)

`allowed_ssh_cidrs` and `allowed_web_cidrs` no longer default to `0.0.0.0/0`. They are required, and `0.0.0.0/0` and `::/0` are rejected. Copy `terraform.tfvars.example` and set your own address.

## Still open

- No TLS on `/metrics` and the Web UI (bearer tokens travel in clear text). Terminate TLS in front of them or use a service mesh.
- The daemon's collector, analyzer and executor services are not wired (they log and wait), the eBPF programs are not loaded from userspace, and storage is in memory. The privileges above are what loading will need, but nothing uses them yet.
- ACME renewal does not solve the challenge and discards the key it generates, so a renewed certificate would be unusable.
- Webhook URLs (which can carry PagerDuty or Opsgenie keys) are logged, and webhooks are not signed.
- `unsafe`: `read_unaligned` on a kernel buffer in `ring_buffer.rs`, and a panic handler in the eBPF crate that uses `unreachable_unchecked()`. Not changed here (the eBPF crate needs a nightly `bpf` toolchain to build).
- CI has no `cargo audit` or `cargo deny`.
- Clippy with a newer toolchain reports 5 `to_string_in_format_args` errors in `tlapix-analyzer` test code (present before this change).
