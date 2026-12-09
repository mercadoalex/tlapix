# Security

How Tlapix protects its web UI and metrics endpoint, and how to operate it safely. The daemon settings and the exact response behavior are in [Security Hardening](security-hardening.md#web-ui-and-metrics-authentication). This page covers the threat model, token handling and the Helm chart.

## Threat model

The web UI and `/metrics` expose certificate subjects, issuers, renewal decisions and failure reasons for your cluster. Anyone who can read them learns your TLS inventory and which certificates are about to fail.

| Risk | Control |
| --- | --- |
| Anonymous reads of the UI or `/metrics` | Bearer token required, fail closed at startup |
| Stored XSS through attacker-controlled certificate fields | All dynamic values HTML-escaped, strict CSP without inline script |
| Third-party script compromise | htmx 1.9.12 embedded in the binary and served from `/static/htmx.min.js` |
| Token theft from the Secret or the daemon config | Only SHA-256 digests are stored; compared in constant time |
| One leaked token opens everything | Separate roles: `ui` tokens cannot read `/metrics`, `metrics` tokens cannot open the UI |
| Token sent in clear text | Keep Ingress off, or terminate TLS in front of it |

Out of scope: TLS termination (use an Ingress or service mesh), per-user identity and audit of UI reads.

## Roles and fail-closed rules

- `ui` opens the web UI. `metrics` opens `/metrics`. One token list file can hold both.
- Only the `Bearer` scheme is accepted. `/static/*` is public. `/healthz` and `/readyz` on the health port stay open.
- The daemon exits at startup if the UI or `/metrics` is enabled without a token source.
- `allow_unauthenticated = true` is only accepted on a loopback bind address and without a token source. The Helm chart binds to `0.0.0.0` and does not offer it.

## Create tokens

```bash
TOKEN=$(openssl rand -hex 32)
printf %s "$TOKEN" | sha256sum | cut -d' ' -f1   # digest, goes into the token list
```

Token list (JSON, one entry per token):

```json
[
  {"id": "ops",  "role": "ui",      "sha256": "<64 lowercase hex>"},
  {"id": "prom", "role": "metrics", "sha256": "<64 lowercase hex>"}
]
```

Keep the plaintext in your password manager or secret store. Tlapix cannot recover it.

## Helm chart

There are no default tokens. `helm template` and `helm install` fail with `Authentication is required` until you provide one of:

**1. Existing Secret (preferred).** You create the hashed list, the chart only mounts it read-only at `/etc/tlapix-auth/tokens.json`.

```bash
kubectl create secret generic tlapix-auth --from-file=tokens.json=./tokens.json
helm install tlapix helm/tlapix --set auth.existingSecret=tlapix-auth
```

**2. Inline tokens.** The chart hashes the plaintext with `sha256sum` and creates the Secret. Use a values file kept out of git. The plaintext stays in the Helm release state, so prefer option 1 in production. Tokens must be at least 32 characters with at least 10 distinct characters.

```yaml
auth:
  tokens:
    - {id: ops,  role: ui,      token: "<openssl rand -hex 32>"}
    - {id: prom, role: metrics, token: "<openssl rand -hex 32>"}
```

The agent DaemonSet runs on the host network, so it gets its own `agent.toml` without `[web_ui]` and `prometheus_bind`, and does not mount the token Secret. Only the central Deployment serves the UI and `/metrics`.

### Prometheus scrape

Prometheus must send the plaintext metrics token, not the digest, so it needs a separate Secret:

```bash
kubectl create secret generic tlapix-scrape --from-literal=token="$METRICS_TOKEN"
helm upgrade tlapix helm/tlapix --set auth.existingSecret=tlapix-auth \
  --set observability.prometheus.serviceMonitor.enabled=true \
  --set observability.prometheus.serviceMonitor.tokenSecret.name=tlapix-scrape
```

The ServiceMonitor then carries `authorization: {type: Bearer, credentials: {name, key}}`. With inline tokens and no `tokenSecret.name`, the chart creates `<release>-tlapix-scrape` from the first `metrics` token. With `existingSecret`, `tokenSecret.name` is required. Without the Prometheus Operator, set `authorization.credentials_file` in the scrape config instead.

### Ingress

`webUi.ingress.enabled` is `false` by default and the chart refuses to render it without a token source. The UI needs the `Authorization` header, which browsers do not send on navigation. Put a proxy in front that injects it, or use `curl`. Terminate TLS at the Ingress (`webUi.ingress.tls`), since tokens travel in the header.

## Rotation

1. Add a new entry (new `id`, new digest) next to the old one in the token list and update the Secret. Several tokens per role are supported.
2. Restart the pods (the chart restarts them on a change of inline tokens; with `existingSecret`, run `kubectl rollout restart`).
3. Switch clients and the scrape Secret to the new token.
4. Remove the old entry and restart again.

## Browser protections

Responses carry `Content-Security-Policy` (`default-src 'none'`; script, style and connect from `'self'` only), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. htmx is pinned at 1.9.12, embedded with `include_bytes!`, and referenced with a Subresource Integrity hash. To upgrade it, replace `crates/tlapix-daemon/assets/htmx.min.js`, update the hash constant in `web_ui.rs` and run the tests.
