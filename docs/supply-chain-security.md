# Supply-chain security

CI controls for F1.12 and how to operate them. The workflow is `.github/workflows/supply-chain.yml`.

**Status: built, not yet run on GitHub Actions.** Every tool was run locally and the decision scripts have tests.
Until the first green run on a real runner this is not "done".

## Controls

| Control | What it does | Blocks | Where |
|---|---|---|---|
| Actions pinned by SHA | Every external `uses:` carries the 40-character SHA and the version in a comment | Review | `ci.yml`, `release.yml`, `supply-chain.yml` |
| `cargo audit` | RustSec advisories for `Cargo.lock` and `crates/tlapix-ebpf/Cargo.lock`. Only vulnerabilities gate; unmaintained, unsound and yanked are printed | Yes | job `cargo-audit`, `scripts/vuln_gate.py` |
| `cargo deny` | Licenses, bans (wildcard requirements) and sources (crates.io only, no git dependencies) for both manifests | Yes | job `cargo-deny`, `deny.toml` |
| Secret scan | gitleaks over the full history and the working tree | Yes | job `secrets`, `.gitleaks.toml` |
| DCO | Every commit of a pull request has a `Signed-off-by` matching the author or committer | Yes (PRs only) | job `dco`, `scripts/check-dco.sh` |
| SBOM | CycloneDX JSON from syft: a run artifact on every run, and an asset on every GitHub Release | n/a | job `sbom`; `sbom` job in `release.yml` |
| Expiring exceptions | A finding is tolerated only by an entry naming the id, reason, owner and a date | Yes | `.github/security-exceptions.yml`, `scripts/vuln_gate.py` |
| Dependabot | Weekly updates for actions, both Cargo manifests and the demo Dockerfile | No | `.github/dependabot.yml` |

The workflow runs on pull requests to `main`, pushes to `main`, every Monday 05:41 UTC (new advisories appear without a
code change) and on demand. It does not use `pull_request_target`. Every job asks for `contents: read` only. In
`release.yml`, `packages: write` is held only by the image job and `contents: write` only by the jobs that upload
release assets.

The SBOM is attached by `release.yml`, not by `supply-chain.yml`: a release created with `GITHUB_TOKEN` does not
trigger other workflows, so a `release: published` trigger would never fire.

## Tool versions

Versions and checksums are in the `env:` block of `supply-chain.yml` (and `release.yml` for syft). Change a version and
its checksum in the same pull request. Nothing is piped into a shell: `scripts/install-verified.sh` downloads,
compares the SHA-256 and only then installs.

| Tool | Version | Source |
|---|---|---|
| cargo-audit | 0.23.0 | rustsec release (musl). The release publishes no checksum, so the pinned value was computed at pin time |
| cargo-deny | 0.22.3 | EmbarkStudios release (musl). Pinned value matches the published `.sha256` |
| gitleaks | 8.30.1 | GitHub release, checksum matches the release `checksums.txt` |
| syft | 1.57.2 | GitHub release, checksum matches the release `checksums.txt` |

## Rust toolchain action

`dtolnay/rust-toolchain` has no version tags for its channels: `@stable` and `@nightly` are branches that move. Each
use is pinned to the branch tip SHA at pin time (stable `39008827`, nightly `6a52aad7`) and the channel is chosen by
the explicit `toolchain:` input. The SHA fixes the action's own code. The toolchain it installs still floats with the
channel, as it did before. Dependabot proposes new SHAs.

## Updating action SHAs

1. Resolve the tag without the API: `git ls-remote https://github.com/OWNER/ACTION refs/tags/vX.Y.Z "refs/tags/vX.Y.Z^{}"`.
2. If a line ends in `^{}` (annotated tag) use that SHA, otherwise the only one listed.
3. Write `uses: OWNER/ACTION@<sha40> # vX.Y.Z`.

Check: `grep -rn 'uses:' .github/workflows | grep -vE '@[0-9a-f]{40}( |$)'` must print nothing.

## Exceptions

`.github/security-exceptions.yml` is the only way to tolerate a finding. `scripts/vuln_gate.py` enforces:

- One entry per finding id and tool. No wildcards, no blanket ignore.
- Required fields: `id`, `tool`, `reason`, `owner`, `expires`. An unknown or misspelled field is an error.
- `expires` is `YYYY-MM-DD` and at most 90 days away.
- An expired exception fails the job even if the finding is gone. Fix the finding or renew it with a new reason.
- An exception that matches nothing produces a warning: delete it.
- Tolerated findings are still printed with owner and date.

### Current exceptions (2026-12-09)

| Id | Tool | What | Why it is not fixed now | Expires |
|---|---|---|---|---|
| RUSTSEC-2026-0459 | cargo-audit | `libsqlite3-sys` 0.28.0 bundles SQLite older than 3.54.0 (via `rusqlite` 0.31, `bundled`). A crafted database plus `-wal` file can return stale process memory | The fix is `libsqlite3-sys` >= 0.39.0, shipped with `rusqlite` 0.41 (ten minor versions, Rust 1.89, storage code in four crates). Local attack vector, the daemon opens only its own database | 2027-02-28 |

Fixed without an exception on 2026-12-09 (lockfile-only `cargo update`, build, clippy and tests green): `h2`
(RUSTSEC-2026-0258), `quinn-proto` (seven advisories), `quinn-udp`, `rustls` (four), `rustls-webpki`, `serde_json`
(three, in both lockfiles), `url`, `webpki-roots` and `webpki-root-certs`.

Warnings that are listed but do not gate: `chrono` unmaintained (RUSTSEC-2026-0543); unsound `anyhow`, `lru` (two),
`rustix`, `tokio`; yanked `der` 0.8.0 and `pin-project-lite` 0.2.17.

## Licenses (`deny.toml`)

Allowed: Apache-2.0 (and with LLVM exception), MIT, BSD-2/3-Clause, ISC, Unicode-3.0, Zlib, CC0-1.0 and
CDLA-Permissive-2.0 (Mozilla root certificate data in `webpki-roots`). Copyleft licenses (GPL, AGPL, LGPL, MPL) fail in
userspace.

The kernel-side eBPF crate (`crates/tlapix-ebpf`) is excluded from the userspace workspace, built for
`bpfel-unknown-none` and loaded into the kernel. BPF programs need a GPL-compatible license to use GPL-only helpers, so
`deny.toml` has a scoped exception: only the crate `tlapix-ebpf` may use GPL-2.0 licenses. Today its manifest declares
no license and it has no GPL dependency, so cargo-deny prints "license exception was not encountered". That warning is
expected. Declaring the crate's license is a maintainer decision and was not made here.

The workspace manifests now declare `license` (inherited Apache-2.0) and `publish = false`. cargo-deny needs both:
without a license it reported the workspace crates as unlicensed, and without `publish = false` it rejected path
dependencies as wildcards.

## What this does not cover

- No image signing or provenance: the release workflow pushes an image to GHCR without cosign.
- The eBPF crate is not scanned for reachable code, only for known advisories in its lockfile.
- Releases are not gated on the scan. ``release.yml` (tag push)` does not depend on `supply-chain.yml`, so a tag cut on a red `main` still ships. Branch protection on `main` (required status checks) is the only barrier, and it is a repository setting.
- Exceptions are keyed by advisory id and tool, not by package or path. An entry written for a dev dependency also covers the same id if it later shows up in a production dependency. Name the package in `reason` and review entries when dependencies move.
- DCO checks that the trailer matches the author or committer email. It does not verify identity. The bot exemption needs both an exact dependabot or renovate noreply author email and `noreply@github.com` as committer, but git metadata is free text, so someone who forges both still skips the check. Review and branch protection remain the control.
- Branch protection and required status checks must be set in repository settings.
- Advisory data is fetched at run time, so results change without a code change. That is intended.
