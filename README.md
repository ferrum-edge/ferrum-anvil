<p align="center">
  <img src="apps/desktop/src/assets/ferrum-anvil-logo.webp" alt="Ferrum Anvil" width="420" />
</p>

<h1 align="center">Ferrum Anvil</h1>

<p align="center"><b>Put your APIs to the test.</b></p>

<p align="center">
  <a href="https://github.com/ferrum-edge/ferrum-anvil/actions/workflows/ci.yml"><img src="https://github.com/ferrum-edge/ferrum-anvil/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
  <a href="https://github.com/ferrum-edge/ferrum-anvil/actions/workflows/e2e.yml"><img src="https://github.com/ferrum-edge/ferrum-anvil/actions/workflows/e2e.yml/badge.svg?branch=main" alt="Desktop E2E" /></a>
  <a href="https://github.com/ferrum-edge/ferrum-anvil/actions/workflows/lab.yml"><img src="https://github.com/ferrum-edge/ferrum-anvil/actions/workflows/lab.yml/badge.svg?branch=main" alt="Lab" /></a>
  <a href="https://github.com/ferrum-edge/ferrum-anvil/actions/workflows/release.yml"><img src="https://github.com/ferrum-edge/ferrum-anvil/actions/workflows/release.yml/badge.svg" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue" alt="License" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey" alt="Windows, macOS, Linux" />
</p>

A local-first API client for desktop and the command line. Send requests,
run tests and load tests, and get failure explanations based on what actually
happened on the wire. No account, works offline.

> **Code signing:** installers are published on the
> [Releases](https://github.com/ferrum-edge/ferrum-anvil/releases) page.
> Check downloads against `SHA256SUMS` and, for releases after 1.4.0, their
> [build provenance](SECURITY.md#release-integrity); each release's notes and
> `release-evidence.json` state per platform whether its installers are signed
> (unsigned installers trigger macOS Gatekeeper or Windows SmartScreen
> warnings). You can also build from source (see
> [docs/release.md](docs/release.md)).

## Features

- **Every protocol you need** — HTTP/1.1, HTTP/2, HTTP/3, WebSocket, gRPC,
  gRPC-Web, SSE, TCP/TLS, UDP/DTLS and MCP (Streamable HTTP), with live
  interactive sessions.
- **Clear failure diagnosis** — every response is checked against the DNS,
  connect, TLS and protocol evidence, and Anvil tells you what went wrong,
  how sure it is, and what to try next.
- **Load testing** — arrival-rate, virtual-user and iteration workloads with
  percentiles, timelines, run comparison and HTML/JSON/CSV reports.
- **Auth and TLS built in** — API key, Basic, Bearer, JWT, OAuth 2.0 (incl.
  PKCE), HMAC, DPoP, mTLS, private CAs and SPIFFE identities.
- **Import from anywhere** — OpenAPI, WSDL, Postman, Insomnia, cURL and HAR.
- **API standards** — check OpenAPI descriptions (Swagger 2.0 to OpenAPI
  3.2) against your company's own ruleset, with the line to edit and how to
  fix each finding; SARIF output for CI.
- **Contract drift** — compare what your API actually did (your sends, or a
  HAR capture) with its OpenAPI description: undeclared paths, statuses,
  media types and properties, schema mismatches, slow or oversized calls,
  with suggested revisions you can apply and reimport.
- **Private by default** — everything is encrypted on disk, with optional
  passphrase, auto-lock and encrypted backups.
- **Ferrum Edge aware** — deeper troubleshooting for Ferrum Edge gateways
  and mesh features such as HBONE tunnels.

## Install with Homebrew

The [Ferrum Edge Homebrew tap](https://github.com/ferrum-edge/homebrew-tap) installs the `anvil` CLI from the release
archives on macOS (Apple Silicon and Intel) and Linux x86_64, and builds Anvil
Desktop from the tagged source on Apple Silicon Macs:

CLI (Apple Silicon and Intel macOS, Linux x86_64):

```bash
brew install ferrum-edge/tap/ferrum-anvil-cli       # the anvil command
```

Desktop (Apple Silicon macOS only):

```bash
brew install ferrum-edge/tap/ferrum-anvil-desktop
```

Use the fully qualified name the first time; it trusts just that formula. Linux
ARM64 has no upstream CLI build, and on an Intel Mac the desktop app comes from the
x86_64 DMG on [Releases](https://github.com/ferrum-edge/ferrum-anvil/releases).
The tap verifies every artifact against a pinned SHA-256 digest; that is not Apple
Developer ID signing or notarization. Homebrew owns upgrades of what it installs:
update the desktop app with `brew upgrade ferrum-edge/tap/ferrum-anvil-desktop`. Installing through Homebrew does not change the
terms (see [License](#license)).

## Getting started

You need [Rust](https://rustup.rs) (stable; the desktop app needs 1.94 or
later), Node.js (22.23.5, the version CI uses, is recommended; building alone
works from 22.12, and the tests need the [versions listed for
them](docs/ci.md#nodejs-versions)) and npm 11.21.3, the version `packageManager` pins in
`apps/desktop/package.json` (`npm install --global npm@11.21.3`). On Linux, also install
[Tauri's WebKitGTK dependencies](https://tauri.app/start/prerequisites/).

```bash
cd apps/desktop
npm ci
npm run build    # the desktop crate embeds dist/ at compile time
npx tauri dev    # run the desktop app
```

Prefer the terminal? Install the `anvil` CLI from crates.io
(`cargo install ferrum-anvil-cli`) or from a checkout:

```bash
cargo install --path crates/anvil-cli

anvil profile create me          # passphrase via --passphrase-stdin or ANVIL_PASSPHRASE
anvil workspace create Demo
anvil add Demo "Health" --url https://example.com/health --folder Smoke
anvil send Health --workspace Demo
anvil send Health --workspace Demo --trust-ferrum example.com   # trust its host as a Ferrum gateway for this send only; --save-trust keeps it
anvil gateway list Demo                                    # Ferrum gateway profiles; `anvil gateway remove Demo NAME` removes one
anvil import-spec Demo --file openapi.yaml
anvil env list Demo                                        # the environments the import brought
anvil env set Demo token --env local --secret --value-env API_TOKEN   # fill in {{token}}; import-spec prints the command
anvil reimport-spec Demo --file openapi.yaml --dry-run      # what a changed spec would update; apply with the --plan-sha256 it prints
anvil lint-spec openapi.yaml --ruleset api-standards.yaml
anvil spec-drift openapi.yaml --har traffic.har --revised openapi.revised.yaml
anvil run Demo --folder Smoke --junit report.xml
anvil jwt "$TOKEN"                                          # decode a JWT locally; never verifies it
anvil export --workspace Demo --mode share --out demo.anvil
# Add --include-standards to include the profile's API standards (off by default).
```

[docs/cli.md](docs/cli.md) has the common options, the exit codes and the MCP
options.

<details>
<summary><b>For contributors: tests and the failure lab</b></summary>

```bash
(cd apps/desktop && npm ci && npm run build)   # the desktop crate embeds dist/
cargo build --workspace
cargo test --workspace --exclude anvil-desktop
```

The full CI command list is in [docs/ci.md](docs/ci.md#reproducing-locally).

The failure lab runs real, pinned Ferrum Edge releases on loopback
(v1.7.0, the default pin, v1.6.0, v1.5.0, v1.4.0, v1.2.0, v1.1.0 and v1.0.1, all source-audited; hosted Anvil qualification status in the
[source audit](docs/audit/gateway-1.7.0-delta.md#qualification-status); see `lab/gateway/RELEASE.lock`):

```bash
lab/scripts/fetch-gateway.sh                      # download + verify the pinned gateway
cargo run -p anvil-lab -- run all --untrusted-pass
cargo run -p anvil-lab -- up core                 # keep a lab up for manual testing
```

</details>

## Documentation

| Topic | Where |
|---|---|
| Protocols | [docs/protocols.md](docs/protocols.md) |
| Request settings and dynamic variables | [docs/requests.md](docs/requests.md) |
| Failure diagnostics | [docs/diagnostics.md](docs/diagnostics.md) |
| Load testing | [docs/load.md](docs/load.md) |
| Collection runner | [docs/runner.md](docs/runner.md) |
| CLI reference | [docs/cli.md](docs/cli.md) |
| Imports | [docs/import.md](docs/import.md) |
| API standards and contract drift | [docs/contract.md](docs/contract.md) |
| Identities and sign-in | [docs/identity.md](docs/identity.md) |
| Storage and recovery | [docs/storage-and-recovery.md](docs/storage-and-recovery.md) |
| Architecture | [docs/architecture.md](docs/architecture.md) |
| Security model | [docs/threat-model.md](docs/threat-model.md) |
| Cookie, redirect and OAuth token policy | [docs/security/http-state-and-destination-policy.md](docs/security/http-state-and-destination-policy.md) |
| Failure lab | [docs/lab/](docs/lab/) |
| CI and releases | [docs/ci.md](docs/ci.md), [docs/release.md](docs/release.md) |
| What's built and what's open | [docs/completion-report.md](docs/completion-report.md) |
| Sample workspace | [samples/](samples/) |

## Contracts

Ferrum Edge contracts are maintained in the organization's central store:
[ferrum-contracts](https://github.com/ferrum-edge/ferrum-contracts), which
publishes shared vocabularies, JSON schemas and fixtures.
Anvil consumes gateway vocabularies and headers, the DiagnosticFinding schema
and fixtures, the diagnostic-ref v1 schema and fixtures, and the diagnostic-report
v1 schema and its shared import fixtures. These files are pinned to
`contracts-edge-1.7.0` (`bdc4689f733ce70b4fcd4c60344712774216f67e`) in
[`contracts/ferrum-contracts/PIN`](contracts/ferrum-contracts/PIN) and vendored
under [`contracts/ferrum-contracts`](contracts/ferrum-contracts).
The published pin records the accepted unchanged shared v1 freeze; diagnostic
preview remains read-only, unverified and unknown. See
[docs/ferrum-contracts.md](docs/ferrum-contracts.md) for the pin and update process.
Shared contract changes belong in ferrum-contracts first, then are re-vendored here; they are never edited locally.

## License

Copyright 2026 Ferrum Edge LLC. Ferrum Anvil is licensed under the
[Apache License 2.0](LICENSE), so you can use, modify and distribute it, at work and in
commercial products too. This covers the contract files from ferrum-contracts that this
repository carries. Third-party components keep their own licenses
([THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)).

It applies to `main` and to every release after `1.7.0`; releases up to and including
`1.7.0` were published under PolyForm Noncommercial 1.0.0. It does not cover Ferrum Edge
itself, which has its own license: see [licensing](https://ferrumedge.com/licensing).
