# Completion report

Ferrum Anvil — "Put your APIs to the test". This report covers the build from
the handoff (`docs/handoff/`) to this point. It states what exists, what was
executed, and what is still blocked or missing. A skip is never reported as a
pass.

## References

| What | Where |
|---|---|
| Source | `ferrum-edge/ferrum-anvil`, branch `main`, as of 2027-01-01 (`anvil-v1.7.0`, `d8137cf0`) |
| Website | `ferrum-edge/ferrumedge`, branch `main` (the live site); as of 2026-12-30 (`17d142d`) the Anvil pages describe the published `anvil-v1.6.0` (unsigned installers). |
| Gateway compatibility targets | Ferrum Edge v1.7.0 (source `4b51062`, the default pin in `lab/gateway/RELEASE.lock`, checksum-pinned, source-audited and qualified by the hosted Lab; see `docs/audit/gateway-1.7.0-delta.md`), v1.6.0 (source `2c97e58`, `lab/gateway/releases/v1.6.0.lock`; see `docs/audit/gateway-1.6.0-delta.md`), v1.5.0 (source `bb0ac8d`, `lab/gateway/releases/v1.5.0.lock`; see `docs/audit/gateway-1.5.0-delta.md`), v1.4.0 (source `51db83b`, `lab/gateway/releases/v1.4.0.lock`; see `docs/audit/gateway-1.4.0-delta.md`), v1.2.0 (source `409d89d`, `lab/gateway/releases/v1.2.0.lock`; see `docs/audit/gateway-1.2.0-delta.md`), v1.1.0 (source `2835498`, `lab/gateway/releases/v1.1.0.lock`; see `docs/audit/gateway-1.1.0-delta.md`) and v1.0.1 (source `a2974b9`, `lab/gateway/releases/v1.0.1.lock`; see `docs/audit/gateway-1.0.1-delta.md`). Pre-1.0 releases (`0.9.x`) and their catalogs and lab locks are retired in Anvil `1.0.0`. |
| Gateway changes | G01, the authorized diagnostic reference, ships in Ferrum Edge v0.9.9 (`ferrum-edge/ferrum-edge#5767`; #5845, #5857/#5862 and #5868), and `ferrum-contracts` `contracts-edge-0.9.9` publishes its header and `ferrum.diagnostic_ref.v1` schema (that tag also covers v0.9.10, which changed no contract source). Anvil looks references up for gateway profiles that configure the lookup; only a record bound to the response raises a finding above "likely". The contract is in `docs/g01-gateway-diagnostic-contract.md`; Anvil's use of it is in `docs/diagnostics.md`. |
| Published assets and checksums | The newest public release is [`anvil-v1.7.0`](https://github.com/ferrum-edge/ferrum-anvil/releases/tag/anvil-v1.7.0) (2027-01-01), after `anvil-v1.6.0` (2026-12-30), `anvil-v1.5.0` (2026-12-29), `anvil-v1.4.0` (2026-12-26), `anvil-v1.2.0` (2026-12-22), `anvil-v1.1.0` (2026-12-07) and `anvil-v1.0.0` (2026-12-05); there is no `1.3.0`. Its library crates and CLI are on crates.io, and the Homebrew tap has `ferrum-anvil-cli` and `ferrum-anvil-desktop` 1.7.0 since 2027-01-01. Like every release from `anvil-v0.1.0` on, it has downloadable CLI and desktop installers, `SHA256SUMS`, SBOMs and `latest.json` with minisign updater signatures, and its desktop installers are not platform-signed: no Apple or Azure signing credentials are configured. The release workflow supports macOS Developer ID signing and notarization and Windows Azure Artifact Signing, and publishes tagged releases automatically once all build, verification, updater-signing and website-evidence checks pass (see `docs/release.md`). From `anvil-v1.5.0` on, every file of a release also has a build provenance attestation. A later release's notes and `release-evidence.json` state per platform whether its installers are signed. |

## Implemented

- **Desktop app (Tauri 2 + React/TypeScript) and CLI (`anvil`).**
  - Both run on one Rust engine.
  - Typed IPC only and a strict CSP; the webview does no I/O.
  - The lock is enforced in the backend.
  - Architecture decisions are recorded in `docs/adr/0001–0011`.
- **Build and send.**
  - Workspaces with nested folders, saved requests with immutable revisions, environments, variables and history.
  - Effective-request preview.
  - Live lint.
  - Timing and sizes.
  - Protocols: HTTP/1.1, HTTP/2, h2c and HTTP/3 (forced or with fallback); WebSocket (HTTP/1.1, HTTP/2 and HTTP/3, with opt-in permessage-deflate); gRPC in four modes over HTTP/2 or HTTP/3; gRPC-Web (binary and text); SSE over HTTP/1.1, HTTP/2 or HTTP/3; TCP/TLS; UDP and DTLS, direct, through an HTTP/3 CONNECT-UDP (MASQUE) proxy or through a mesh HBONE datagram tunnel; MCP over Streamable HTTP.
  - Opt-in 0-RTT early data (QUIC for HTTP/3, TLS 1.3 over TCP) for replay-safe methods, with `425 Too Early` handled per RFC 8470 and session tickets kept in memory only.
  - Mesh and edge features: HBONE tunnels (HTTP/2 CONNECT over mTLS) for TCP and, as Ferrum Mesh datagram tunnels, UDP and DTLS; SPIFFE ID or trust-domain server verification with X.509-SVID client identities (from files or a SPIFFE Workload API); SNI override; PROXY protocol v1/v2 headers (TCP/TLS and HTTP-family requests over TCP) and datagram envelopes (UDP/DTLS).
  - Interactive sessions for the session protocols.
  - See `docs/protocols.md`.
- **Auth and TLS.**
  - Auth types: API key, Basic, Bearer, JWT, OAuth 2.0 (client credentials, refresh, authorization code + PKCE in the system browser), Ferrum HMAC v2, DPoP, WS-Security (UsernameToken, a verbatim user-supplied SAML assertion, and X.509 XML signatures over Body, Timestamp and UsernameToken with RSA-SHA256 or ECDSA-P256-SHA256, see `docs/wsse-signing.md`), JWT-SVID (from a SPIFFE Workload API, a file or a variable, checked locally before sending), and multi-auth.
  - Private CAs and mTLS with PEM or PKCS#12.
  - Verification is on by default; a bypass is scoped to a profile and warned about.
  - Auth is applied after final serialization, and the load engine reuses it unchanged.
- **Evidence-based diagnostics.**
  - Deterministic rules run over typed evidence.
  - Each finding has a confidence (confirmed/likely/unknown/conflicting), a scope (the leg it concerns), an owner, what it does not prove, alternatives and next steps.
  - Source-audited catalogs back the Ferrum-specific findings: `ferrum-edge-1.7.0` (the default) carries 645 IDs (verified across the `v1.6.0` → `v1.7.0` delta against `4b51062` and `contracts-edge-1.7.0`), `ferrum-edge-1.6.0` carries 645 IDs (verified across the `v1.5.0` → `v1.6.0` delta against `2c97e58` and `contracts-edge-1.6.0`), `ferrum-edge-1.5.0` carries 643 IDs (verified across the `v1.4.0` → `v1.5.0` delta against `bb0ac8d` and `contracts-edge-1.5.0`), `ferrum-edge-1.4.0` carries 643 IDs (verified across the `v1.2.0` → `v1.4.0` delta against `51db83b` and `contracts-edge-1.4.0`), `ferrum-edge-1.2.0` carries 643 IDs (verified across the `v1.1.0` → `v1.2.0` delta against `409d89d` and `contracts-edge-1.2.0`), `ferrum-edge-1.1.0` carries 632 (verified across the `v1.0.1` → `v1.1.0` delta against `2835498` and `contracts-edge-1.1.0`), and `ferrum-edge-1.0.1` carries 630 (verified across the `v0.9.21` → `v1.0.1` delta against `a2974b9` and `contracts-edge-1.0.1`). A declared gateway uses the catalog of its own release; a release without a catalog gets no outcome matching and an explicit finding saying so.
  - Markers count only for declared gateways and are capped at "likely". The coarse `X-Gateway-Error` values (seven in 0.9.5 and 0.9.7; eight from 0.9.8 with `request_timeout`; nine from 0.9.20 with `loop_detected`) are never refined into precise causes.
  - No cloud service or LLM is involved.
  - See `docs/diagnostics.md` and `catalog/`.
- **Data.**
  - Encrypted local store (XChaCha20-Poly1305). Unlock with a passphrase (plus a recovery key) or the OS keychain.
  - Portable share-safe or encrypted workspace bundles, and full backups that restore into a clean install without the original keychain.
  - Imports are previewed, validated and atomic, with rollback. Imported scenarios, plans and insecure settings stay untrusted until reviewed.
  - See `docs/storage-and-recovery.md`.
- **Import.** OpenAPI 2.0–3.2, WSDL 1.1, Postman, Insomnia, cURL and HAR, with credential redaction and re-import. See `docs/import.md`.
- **Collection runner.** Datasets, extraction, assertions, and JUnit/HTML/JSON reports. See `docs/runner.md`.
- **Native load engine.**
  - Runs in a separate worker process and needs an explicit authorization acknowledgement.
  - Workloads: open, closed and fixed-iteration.
  - One load unit per protocol (LOAD-013): HTTP requests (HTTP/1.1, HTTP/2, HTTP/3 with separately counted fallback attempts), unary gRPC calls and server-streaming gRPC streams (native and gRPC-Web, pooled channels per virtual user), client-streaming and bidirectional gRPC streams (native only), SSE streams, WebSocket sessions, TCP exchanges, UDP/DTLS exchanges and MCP sessions, with typed denominators (status codes, messages, sessions, frames, datagrams sent vs received) and typed refusals for combinations without a unit.
  - Reports: HDR percentiles, balanced ledgers, generator health, comparison (never across protocols), and exports.
  - Locking the app stops the run and keeps a partial report.
  - See `docs/load.md`.
- **Real-gateway failure lab.**
  - 14 profiles (core, policy, admission, drain, tls, auth, streams, cpdp, h3x, mesh, proxyproto, workload, early, mcp) drive a pinned gateway binary with controllable fixtures: the default pin in `lab/gateway/RELEASE.lock` (v1.7.0), or v1.6.0, v1.5.0, v1.4.0, v1.2.0, v1.1.0 or v1.0.1, the other supported releases. Pre-1.0 releases (`0.9.x`) are retired; `--release` selects a release by its lock. The mesh profile runs the gateway in mesh mode (HBONE for TCP and UDP, SPIFFE); h3x covers SSE over HTTP/3 and CONNECT-UDP (UDP and DTLS in the tunnel); proxyproto covers PROXY protocol listeners (TCP, UDP/DTLS, and HTTP listeners that do not expect a header); workload covers the SPIFFE Workload API (X.509-SVIDs and JWT-SVIDs); early covers TLS 1.3 / QUIC 0-RTT early data and `425 Too Early`; mcp covers MCP over Streamable HTTP through the gateway's `mcp_gateway` (allow, deny, hide, schema validation, per-consumer tool grants, a call the OpenAPI bridge runs against its route's backend).
  - Ground truth is independent of the diagnosis.
  - Every scenario runs twice: trusted, and with the gateway untrusted.
  - See `docs/lab/`.
- **Release engineering.**
  - CI covers macOS, Linux and Windows.
  - The release workflow publishes releases with SBOMs, a license report, `SHA256SUMS`, `release-evidence.json`, and a check that release artifacts contain no WebDriver server or test hooks.
  - See `docs/ci.md` and `docs/release.md`.
- **Samples.** A portable sample workspace and saved sample run/load reports in `samples/`.
- **Measured resource budgets.** See `docs/performance.md`.

## Executed verification (historical, 2026-09-26; macOS arm64 unless stated)

This is the original local verification of 2026-09-26, recorded before PR #1
merged. Exact commands are in
[release.md → Local verification record](release.md#local-verification-record).

| Check | Result |
|---|---|
| `cargo fmt --check`, `cargo clippy --workspace --all-targets -D warnings` | clean |
| `cargo test --workspace --exclude anvil-desktop` | 93 test binaries, 716 passed, 0 failed, 2 ignored (the real OS keychain round trip, run by CI on each OS; the Python `websockets` interop check) |
| Renderer (`tsc`, `vitest`) | clean; 78 passed |
| Native desktop E2E (WebdriverIO, real app, real engine, core lab gateway on Ferrum Edge 0.9.7) | 9 spec files, 18 tests passed (earlier also on the release-profile e2e build) |
| `anvil-lab [--release v0.9.5] run <profile> --untrusted-pass` (13 profiles) | v0.9.7 and v0.9.5 each: 530 passed, 0 failed, 19 skipped with stated reasons. This local record predates the v0.9.8, v0.9.9 and v0.9.10 default pins; those releases are exercised by the nightly lab in CI, which runs every supported release. |
| Release check on the production `.app`, `.dmg`, raw binary and CLI, with runtime probe | pass. The e2e build fails as required. |
| Plaintext-at-rest audit (profile files, WAL/SHM side files, temp files) | no leak |
| `cargo deny`, license inventory, `gitleaks` over the branch | clean |

### Failure matrix (182 seed cases)

`docs/verification/matrix-coverage.md` is generated from test names, lab
results and reasoned statuses. Its lab evidence is hosted Lab run
[53057768590](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/53057768590)
(`workflow_dispatch`, attempt 1, `main` at `d8137cf0`, the `anvil-v1.7.0` release commit;
macos-15, all profiles on the default v1.7.0 pin, results 2027-01-01), that release's hosted
qualification ([audit](audit/gateway-1.7.0-delta.md#qualification-status)).

- **180 cases have executed evidence:**
  - 100 live against the real gateway (including TRUST-009/010/011, the G01 lookup cases);
  - 76 automated tests (LOAD-012, the JMeter adapter, with a hosted round trip through a real Apache JMeter 5.6.3; REL-003, signed update integrity, among them: built desktop bundles on Linux, macOS and Windows (NSIS and MSI installs) refuse an update signed by another key, with a corrupted signature or altered after signing, and install a validly signed one; release-profile bundles without the e2e feature do the same on Linux and Windows, driven through the official tauri-driver);
  - 4 executed release checks:
    - REL-002, production driver absence: the release check on every installer and archive.
    - REL-006/007/008, download manifest match, website navigation and website feature truth: the hosted website check in [verification/website-evidence.md](verification/website-evidence.md), the one record of its pin, command, runs and counts. `website-evidence.yml`, which `release.yml` calls on every release run (gating tagged release publishing), re-runs the website repository's tests at a pinned ferrum-edge/ferrumedge commit. The newest recorded run is workflow_dispatch run [52815945413](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/52815945413), at the current pin `17d142d`, whose Anvil pages describe `anvil-v1.6.0`: it passes 742 of 744 with none failed (the two skipped are live CDN checks unrelated to Anvil). The `anvil-v1.6.0` release run used the pin `cacf014`, whose Anvil pages describe `anvil-v1.5.0`.
      - REL-006: each download row's OS, architecture and package label matches the asset it links, every displayed download is that platform's installer or CLI archive in the release evidence, and the listed asset digests match SHA256SUMS, whose recorded lines match GitHub's digest of the published file. Assets and digests are compared as recorded in the website's audit fixture, not re-fetched on each run.
      - REL-007: the Anvil links in the desktop Tools menu, the mobile menu and the footer resolve to `/anvil` from root, extensionless, `.html`, guide and nested page paths; on the Anvil page Tools is active and the Anvil links carry `aria-current="page"`; local links in Anvil content are extensionless and resolve with their anchors. The nav is rendered in Node with a minimal DOM, not a browser, and accessibility is checked for aria-current, aria-controls and alt text, not by a full audit.
      - REL-008: every claim element on the Anvil pages and blocks (body text, headings, table cells, labels, alt text and page metadata) that makes a claim names its capabilities (reviewed decorative labels need none), and each is backed by evidence the website records from the release its pages describe: a verified matrix case, catalog counts and tokens, a quoted line from a named test, or a doc or code quote. Untested variants and behaviors are qualified in the copy, unbuilt or refused capabilities appear only as limits, and claims resting on tests outside this matrix carry the evidence mark. The check is word-level; its residual limits are listed in ferrumedge's README, and screenshot pixels are not compared with the current app.
      - All three cover the website at the commit a run was pinned to; a later release's pages are covered once the pin moves and a run at it passes.
- **None is blocked.**
- **1 is not applicable:**
  - TRUST-012: Anvil does not correlate gateway logs.
- **1 is partial:**
  - REL-001, clean native installs. The release smoke ran against the published unsigned `anvil-v0.1.9` packages on fresh hosted runners: run [45094846414](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/45094846414), which publishing the release started, on the release commit `2331979e`. Each target installs natively and launches the app, then imports the sample workspace through the release CLI, makes a loopback call and relaunches; it stops at its first failed step.
    - All seven targets pass every step: macOS arm64 and native Intel DMG, Windows NSIS and MSI, Ubuntu 26.04 `.deb` and AppImage, and `.rpm` in a Fedora 44 container on an Ubuntu 26.04 runner.
    - The AppImage, which failed at its first launch on `anvil-v0.1.5` (its WebKit web process aborted with `EGL_BAD_PARAMETER`), passes with the fix from ferrum-edge/ferrum-anvil#463.
    - The GUI was not driven.
    - Gatekeeper's first-launch check and SmartScreen were never exercised (no quarantine attribute or Mark-of-the-Web; the macOS results record a diagnostic `spctl --assess`, which fails on both: exit 1 with a sealed-resources error on the ad-hoc-signed arm64 app, exit 3 with `no usable signature` on the unsigned Intel app), and installers ran silently. Each result records these bypasses.
    - Still blocked: signed and notarized first run on macOS and Windows, which needs owner credentials (ferrum-edge/ferrum-anvil#2).
- **UP-017 (port exhaustion) and UP-019 (trust withdrawn)** are covered by public-signal contract tests only. UP-017 needs a gateway dial hook. UP-019 is mesh-only; the mesh lab now reproduces the unauthenticated-peer refusal, but not a trust withdrawal on a live tunnel.

## Defects found and fixed during verification (selection)

- History retention deleted stored attachments (datasets, binary bodies, spec sources) on the next send.
- An OIDC login page reached through a redirect was reported as an API success.
- Load reports showed `0 µs` percentiles when no send succeeded.
- A backend's own connection close after a full request write was classified as a write failure, and the retry rule blocked a safe GET retry.
- Anvil's own HTTP/2 frame rejections were reported as a peer GOAWAY.
- WebSocket closes started by Anvil were blamed on the peer.
- The release check could not open license-agreement DMGs.
- Lab expectations that claimed a leg for `backend_error` were corrected.
- On Windows, `anvil run` overflowed the 1 MiB main-thread stack in deep engine futures. The CLI, the load worker and the desktop runtime now run on large-stack threads.
- A first address that never answers (for example `::1` on a Windows host) used up the whole connect budget. Connects now use Happy Eyeballs (RFC 8305) and record superseded attempts as canceled.
- The lab's operator-log checks read a stream session's transaction line before the gateway had written it (it is written at teardown); they now wait for it.
- `anvil load run` never exited after a normal completion (the worker waited on stdin after its runtime was dropped).
- TLS session resumption never happened: rustls resumes only with the same verifier instance and Anvil built one per connection. Resumption is now used under the 0-RTT opt-in; other connections keep a full handshake.
- A `425 Too Early` from Ferrum Edge arrives after the gateway stops reading the request body, which Anvil reported as a write failure; the response is now read after a stopped HTTP/3 write.
- UDP and DTLS load units were initially unaware of the tunnels added in parallel; UDP/DTLS through HBONE is now refused for load like MASQUE, and pooled gRPC channels are keyed by the PROXY header plan.

## Known limitations and unimplemented features

- **Installers are not platform-signed.** No release so far, 0.1.x or 1.x (`anvil-v0.1.0` to [`anvil-v1.7.0`](https://github.com/ferrum-edge/ferrum-anvil/releases/tag/anvil-v1.7.0), the newest), has macOS Developer ID signing and notarization or Windows Authenticode signing, so macOS Gatekeeper and Windows SmartScreen warn. Each has CLI and desktop installers, `SHA256SUMS`, SBOMs and minisign-signed updater artifacts. The website states that the installers are unsigned. The release workflow implements every signing route; buying or enrolling the Apple and Azure accounts and storing their values is the owner step that turns it on (`docs/release.md`, ferrum-edge/ferrum-anvil#2). Each release's notes and `release-evidence.json` state per platform whether its installers are signed.
- **Platforms.** Only macOS arm64 was built and exercised locally. Linux and Windows are covered by CI only. The macOS floor is 11.0 (the bundle's `minimumSystemVersion` and the CLI's deployment target); Linux packages are built on Ubuntu 26.04; no Windows floor has been established.
- **Confirmed gateway attribution needs the G01 lookup** (Ferrum Edge v0.9.9 and later, `ferrum-edge/ferrum-edge#5767`): it is off by default on the gateway (`FERRUM_DIAGNOSTIC_REFS`) and needs a dedicated `diagnostics:read` token with an `ns` claim in the gateway profile. Without both, or for a reference that expired, gateway attribution stays at "likely". Anvil looks a reference up only as the response arrives; there is no later re-lookup from the history view (see [diagnostics.md](diagnostics.md#gateway-diagnostic-references-g01)).
- **No social sign-in.** Google, GitHub and Facebook are not offered: they would need owner app registrations and an identity broker, and are not planned (ferrum-edge/ferrum-anvil#3, closed as not planned 2026-11-09). The Settings dialog shows no sign-in provider section in release builds; the backend still reports the three as unavailable. See `docs/identity.md`.
- **Protocol and load gaps:**
  - WebSocket over HTTP/3 relies on a vendored `h3` 0.0.8 carrying one upstream commit (hyperium/h3#236) until an `h3` release includes it (`vendor/README.md`).
  - Canceling an HTTP/3 stream while a read waits for data relies on a vendored `h3-quinn` 0.0.10 patched to stop the stream with the requested code (0.0.10 panicked; later releases defer the code, hyperium/h3#361) until an `h3-quinn` release applies it at once (`vendor/README.md`).
  - WebSocket permessage-deflate (opt-in) relies on a vendored tungstenite 0.30.0 with an Anvil-written codec patch until a tungstenite release has one (`vendor/README.md`). Ferrum Edge strips the offer by default, and since v0.9.9 a proxy can opt in to compression (`websocket_permessage_deflate: passthrough` or `terminate`). The lab covers only the default, so compressed sessions are proven against fixtures and Python `websockets`, and through the gateway only as "offered, not negotiated".
  - Load testing runs one worker on one machine. gRPC with server reflection, gRPC calls the engine refuses on every send (`grpc_unsupported_combination`), UDP through a MASQUE proxy while a proxy profile routes the request (`masque_through_proxy`), SSE with reconnection, requests with 0-RTT early data, HTTP/gRPC through HBONE in persistent mode, mixed-protocol plans and datagram plans that mix direct and tunneled exchanges are refused for load; there is no load action that holds sessions open while messages flow at a rate (see `docs/load.md`).
  - The Apache JMeter adapter exports HTTP request plans only, and refuses what JMeter cannot reproduce: strict certificate verification (JMeter accepts any certificate), redirects that could reach such a target or change a method, HTTP/2 and HTTP/3, auth generated per send, ramp-downs, abort rules, open workloads whose in-flight cap could bind, and the other settings listed in `docs/load.md` (JMeter adapter). Its secret output is refused on Windows, where no owner-only file is created.
  - Not built, and not offered by Ferrum Edge either: double HBONE, HBONE over QUIC, CONNECT-IP and WebTransport; CONNECT-UDP over HTTP/2. PROXY headers are refused over HTTP/3 and through proxies.
  - The SPIFFE Workload API client's Windows named-pipe endpoint is implemented but only compiled and tested by CI; SPIRE itself is not in the lab (the Workload API is exercised against Ferrum Edge's dev-mode implementation and an independent fixture).
  - gRPC-Web carries only unary and server streaming (the protocol's limit) and cannot use server reflection; a manually sent gRPC call over HTTP/3 opens a fresh QUIC connection (load runs reuse pooled channels).
  - See `docs/protocols.md` §5.
- **XML signing.** Anvil signs WS-Security envelopes with an X.509 key (exclusive C14N, SHA-256, RSA or ECDSA P-256; `docs/wsse-signing.md`). AUTH-030 runs live with envelopes Anvil signs; Ferrum Edge v1.0.1, v1.1.0, v1.2.0, v1.4.0, v1.5.0, v1.6.0 and v1.7.0 verify RSA only, so ECDSA signatures are verified by xmlsec1 in the `xmldsig-interop` workflow. Anvil does not mint SAML assertions: AUTH-031 embeds a lab-issued assertion verbatim.
- **Supported gateway releases: the default pin in `lab/gateway/RELEASE.lock`, Ferrum Edge v1.7.0, and v1.6.0, v1.5.0, v1.4.0, v1.2.0, v1.1.0 and v1.0.1.** The hosted Lab evidence for v1.7.0 is in `docs/audit/gateway-1.7.0-delta.md` (Qualification status). Pre-1.0 releases (`0.9.x`) and their catalogs and lab locks are retired in Anvil `1.0.0`. `ferrum-edge-1.7.0` (see `docs/audit/gateway-1.7.0-delta.md`), `ferrum-edge-1.6.0` (see `docs/audit/gateway-1.6.0-delta.md`), `ferrum-edge-1.5.0` (see `docs/audit/gateway-1.5.0-delta.md`), `ferrum-edge-1.4.0` (see `docs/audit/gateway-1.4.0-delta.md`), `ferrum-edge-1.2.0` (see `docs/audit/gateway-1.2.0-delta.md`), `ferrum-edge-1.1.0` (see `docs/audit/gateway-1.1.0-delta.md`) and `ferrum-edge-1.0.1` (see `docs/audit/gateway-1.0.1-delta.md`) are the embedded source-audited catalogs, and the scheduled lab runs the default pin only. Earlier historical release audits (`docs/audit/gateway-0.9.*-delta.md`) remain as archived history. Other gateway versions have no catalog and get no outcome matching; v1.1.1 changed no outcome, so a gateway on it uses `ferrum-edge-1.1.0`; for a gateway on v1.2.1, use `ferrum-edge-1.2.0` ([lab run](audit/gateway-1.2.0-delta.md#qualification-status)); for a gateway on v1.3.0, use `ferrum-edge-1.4.0` (no lab run covers that pair). The gateway relays plain-HTTP/2 trailers inconsistently in the lab (observed on v0.9.5 and v0.9.7; not re-checked on later releases).
- **Gateway defects and gaps found by the lab** are filed upstream with source citations and reproductions: ferrum-edge/ferrum-edge#5758 (gRPC-Web pass-through gets an extra trailer frame), #5759 (backend-spoofable gateway markers), #5760 (HTTP/2 trailers dropped depending on dispatch path), #5761 (HTTP/3 0-RTT classification race), #5762 (route-timeout 504 labelled `backend_timeout`), #5763 (relay refusal 404 vs documented 403), #5764 (Workload API `ValidateJWTSVID` claims format), #5765 (HBONE UDP relay failures invisible), #5766 (Ambient registry default), and feature requests #5767 (gateway diagnostic contract, G01), #5768 (PROXY protocol on HTTP listeners), #5769 (WebSocket compression).
- **Measurements.** The resource figures in the first table of `docs/performance.md` come from one machine. `perf.yml` measures cold start and webview helper memory every week on macOS, Linux and Windows.

## Reproducing

```bash
cargo build --workspace
lab/scripts/fetch-gateway.sh                     # pinned Ferrum Edge release, checksum-verified
cargo run -p anvil-lab -- run all --untrusted-pass
(cd apps/desktop && npm ci && npm run e2e:build && npm run e2e)
```
