# Changelog

All notable changes to Ferrum Anvil are documented here. From `1.0.0` onward,
releases follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html)
and the [security and support policy](SECURITY.md#supported-versions).

## [Unreleased]

### Added

- **crates.io packages:** The library crates and the CLI are published to
  crates.io as `ferrum-anvil-*` (`cargo install ferrum-anvil-cli` installs
  `anvil`), together with the patched forks they need
  (`ferrum-anvil-h3`, `ferrum-anvil-h3-quinn`, `ferrum-anvil-tungstenite`,
  `ferrum-anvil-tokio-tungstenite`). The release workflow publishes them after
  the GitHub release and its clean-install smoke (REL-001, now called from
  `release.yml`) succeed. Its preflight builds every package without the
  token, so the publish uploads with `--no-verify`; a version already on
  crates.io is skipped only with this checkout's checksum, and the first
  release waits out crates.io's new-crate rate limit
  ([docs/release.md](docs/release.md#cratesio)). The h3-quinn fork drops
  upstream's `datagram` feature, which needs upstream h3 and could not build.

### Changed

- **Package names:** The workspace packages other than `anvil-desktop`,
  `anvil-lab` and `anvil-fixtures` are renamed `ferrum-anvil-*` (the `anvil-*`
  names are taken on crates.io); use the new names with `cargo -p`. Library and
  binary names are unchanged. The vendored h3, h3-quinn and tungstenite forks
  are dependencies under `ferrum-anvil-*` names instead of `[patch.crates-io]`
  entries, and tokio-tungstenite 0.30.0 is vendored unchanged on top of the
  tungstenite fork.

### Fixed

- **CLI errors print each sentence once:** When an error's message is
  exactly its cause's message (a wrong profile passphrase, a modified bundle,
  a wrong export passphrase, a bundle that does not match its schema), the
  CLI no longer prints that cause again after a colon. Every other cause is
  still printed (#650).

- **A workspace or profile name several share is refused, not guessed:**
  Every CLI command that takes a workspace (`add`, `send`, `run`, `scenario`,
  `export`, `history`, `workspace tree`, `import-spec`, `reimport-spec`,
  `load`, `mcp-discover --workspace`, as `env` and `gateway` already did; `workspace delete` and
  `workspace allow-device-identity` also still require the exact spelling)
  and `--profile` now refuse a name (case ignored) that more than one
  workspace or profile has, listing their ids, instead of silently using
  whichever came first. `workspace create` and `profile create` say when the
  name is already taken, or is another one's id (which selects that one), and a bundle import (not a full-backup restore) or
  `import-spec --new-workspace` that adds a workspace whose name the profile
  already has stores it as `Name (imported)`, then
  `Name (imported 2)` and so on (`anvil import --dry-run` lists the names),
  so every copy stays reachable by name; a Merge or Replace import that adds
  a workspace whose id is another workspace's name (case ignored) says so in
  its preview and result, quoting the id, which then selects the imported
  workspace. A Merge import whose bundle workspace has the id of another
  kind of stored object, which Merge cannot add, now says in its preview
  that it will be refused and is refused cleanly, instead of failing with
  "not found"; a preview that can already tell the import will be refused
  (that Merge, imported API standards past the profile limits, or a Replace
  that would overwrite an object of another workspace) announces no selector
  change and no workspace sealed from this device's workload identity (its
  other notes, names and counts are still listed). A workspace named with its own id
  keeps that name through a Replace, unless another workspace keeps it
  (#647).
- **The desktop's "Use workspace credentials?" dialog describes the request
  as it is:** For a new request (saved with no URL) in a workspace with a
  secret variable, it claimed the saved destination was one Anvil "cannot
  work out before sending" and that a Host header named another server,
  though no Host header was set. It now says the saved request has no URL
  (also when it holds only the `https://` placeholder), names a Host header
  difference only when the Host headers (or API keys that write one) are
  known to differ (also when the authority they give is unchanged; raw TCP and UDP
  send no Host, so even a per-send Host leaves their authority known), saying that they differ rather than that they name another server,
  calls an authority it cannot work out before sending (for a known URL) the
  request authority rather than a Host header, does not compare with a saved
  authority it cannot work out (nor call one unknown for a saved request with
  no URL), does not claim a difference when it asks although none can be
  shown, or when all it can say is what cannot be worked out before sending,
  such as a destination, MASQUE proxy, authority or OAuth endpoint (it says
  it cannot confirm the credentials are used as before; so do the save
  dialogs), names a fixed Host added beside a configured header or API key
  whose per-send name cannot be Host (`X-Trace-{{$uuid}}`, or a variable
  known before sending in place of `X-Trace-`), or before a
  configured header whose per-send name may be Host (the first Host header
  names the authority, and is the one compared; a configured later one,
  which not every transport sends, is named only as one that may differ; a
  request that cannot send one counts as having none, whatever its first
  Host: any gRPC request, an HTTP, MCP or event-stream request forced to
  HTTP/2 or HTTP/3, a WebSocket over extended CONNECT, or raw TCP or UDP;
  and a first Host whose value changes per send, or an API key, JWT or
  JWT-SVID that writes Host, leaves the later ones known), compares each OAuth token
  and authorization endpoint in its place so one it cannot work out never
  hides a known change to another (an OAuth profile added or removed is
  named as such), never shows a Host value, and names the secret variables in scope that made it ask (up to
  five, with a count of the rest) (#652).

- **A redirect Anvil refuses to follow no longer reads as a successful call:**
  When a redirect is not followed (it would resend a body holding a secret to
  another origin, or its hop's proxy route or TLS settings cannot be
  prepared), the outcome now carries a `redirect_not_followed` warning giving
  the reason in fixed words (never the redirect's target), shown by
  `anvil send` and the desktop; the
  application outcome is `not_evaluated` instead of `success`; and a
  collection-runner step (`anvil run`, JUnit, HTML) records a failed
  application dimension with the reason as its message, which fails the step
  under the default `FailOn` (#649). A hop that is refused this way is no
  longer reported as having been sent without credentials.

- **Ferrum Edge outcomes that differ only in their challenge are told apart:**
  A trusted gateway's 401 `Invalid credentials` from `hmac_auth` was reported
  as "Several known causes" with a "common, safe conclusion" that named
  `basic_auth`. Catalog matching now uses the response's `WWW-Authenticate`
  challenge (when the field follows the RFC 9110 challenge grammar and
  offers a scheme the audited release's catalog names) to rule out
  outcomes, and their look-alikes, that answer with another scheme; the
  finding cites the deciding scheme names. The `ferrum-edge-1.0.1` catalog's
  merged jwks_auth/hmac_auth record for a malformed `Authorization` field is
  split into `plugin.jwks_auth.invalid_authorization_header` and the new
  `plugin.hmac_auth.invalid_authorization_header`, whose challenges differ,
  so the outcome ID and the alternatives follow the challenge as the
  explanation does. Because a gateway response-header policy can replace the
  challenge, an attribution or a list of alternatives the challenge decided
  is stated as holding only if the response carries the challenge Edge
  generated for it; the catalog's authentication-phase outcomes (such as a
  missing credential) are attributed to the authentication phase, not to a
  plugin, and a gRPC deadline that expires while an authenticate or
  authorize plugin runs to the gateway's deadline handler in either phase. An ambiguous finding's common conclusion is a diagnosis only
  when every candidate states it; otherwise it says one of the listed
  outcomes produced the response, instead of repeating the first one's
  diagnosis (#651).

- **The contributor test command passes on hosts that reset a full loopback
  backlog:** `cargo test --workspace --exclude anvil-desktop` failed on
  macOS 27.2 because the connect-deadline test could not stall a loopback dial
  there (the host resets the connection instead of dropping it). Outside CI
  the test now skips when the host resets or refuses either probe (the note
  shows with `-- --show-output`; the harness reports the skip as `ok`); with
  `CI` set it still fails, so a hosted runner that changes the behavior is
  noticed (#648).

## [1.0.0] - 2026-12-04

First stable release of Ferrum Anvil (`anvil-v1.0.0`), the local-first desktop
and CLI API client, load runner, contract verifier, and wire-evidence diagnostic
workbench. Anvil `1.0.0` pins to published Ferrum Edge `v1.0.1`
(`a2974b9f1594de32fec3722612f899946486a8ab`), signed `contracts-edge-1.0.1`
(`fe3d0661d5262fb920fe44c481b73f1bd1c5df7d`), and published Ferrum Alloy `v1.0.0`
(`d95e7aecd526c8973be7b1369519c342b086b3bf`). Pre-1.0 compatibility shims and
retired `0.9.x` gateway catalogs have been removed; read the Breaking section
below and the [upgrade guide](docs/upgrade-guide.md#100) before upgrading an
existing `0.1.x` profile.

### Added

- **Ferrum Edge `v1.0.1` compatibility catalog and lab pin:** Added the
  source-audited `ferrum-edge-1.0.1` catalog (`629` client-observable outcomes
  with `1,827` source citations remapped to `a2974b9f1594de32fec3722612f899946486a8ab`)
  as the default gateway compatibility target, pinned `lab/gateway/RELEASE.lock`
  and `lab/gateway/releases/v1.0.1.lock` to the published Edge `v1.0.1` release
  binaries, adopted `contracts-edge-1.0.1` byte-exact, and synced the Alloy
  diagnostic import fixtures to Ferrum Alloy `v1.0.0`
  (`d95e7aecd526c8973be7b1369519c342b086b3bf`).
- **Apache JMeter adapter (`LOAD-012`):** Export Anvil load plans to `.jmx`
  and import JMeter `.jtl` (CSV and XML) result files with explicit mapping
  notes and bounded streaming XML parsing (#635).
- **X.509 WS-Security envelope signing:** Sign SOAP WS-Security envelopes with
  X.509 keys using XML-DSig and exclusive canonicalization (C14N), alongside
  replay, audience, expiry, issuer, and key-trust diagnostics (#634).
- **MCP (Streamable HTTP) completion:** Stop cleanly at the response answer,
  support paginated tool/prompt/resource discovery, JSON-RPC batches, load
  units, Lab file-grant enforcement, and OpenAPI bridge refusal diagnostics
  (#631).
- **Desktop startup and memory measurement:** Automated desktop cold-start and
  webview helper memory benchmarks across macOS, Linux, and Windows (#628).
- **Full protocol, diagnostics, load, contract, and import workbench:**
  HTTP/1.1, HTTP/2, HTTP/3, WebSocket, gRPC, gRPC-Web, SSE, TCP/TLS, UDP/DTLS,
  and MCP; encrypted local profiles with optional passphrase, auto-lock, and
  `ANVILBAK` full backups; OpenAPI/WSDL/Postman/Insomnia/cURL/HAR import and
  in-place spec reimport; API standards linting with SARIF output and live/HAR
  contract drift analysis; and read-only shared `ferrum.diagnostic_report` v1
  import previews.

### Changed

- **Pinned npm toolchain (`11.21.3`):** CI, release builds, local development,
  and Dependabot share a single pinned npm version (`11.21.3`) with dependency
  install scripts disabled via `allowScripts` (#643).
- **Release and updater signing pipeline:** Updater artifact signing runs in a
  dedicated job isolated from platform bundlers (#630), and the `REL-003`
  updater E2E suite exercises TLS delivery and the published `latest.json`
  manifest shape against release-profile bundles on Linux AppImage and Windows
  NSIS/MSI installs, alongside the instrumented `e2e` bundle lane on macOS
  (#629, #632, #633).
- **Dependency and runtime updates:** Updated `jsonwebtoken` to `12.0.0` (#618),
  `jsonschema` to `0.63.2` (#639), and refreshed Rust, desktop, and
  third-party license notices (#619, #638, #640, #641, #642).

### Fixed

- Closed residual catalog wording, WebSocket `permessage-deflate` window-bits
  validation, and Windows load-generator health issues (#636), and made the
  explicit-port DNS fixture test deterministic (#626).
- Checked out the workflow run's own commit across release jobs (#622).

### Removed

- Removed pre-1.0 compatibility shims and retired `0.9.x` gateway catalogs
  (`ferrum-edge-0.9.5` through `ferrum-edge-0.9.21`), keeping only
  `ferrum-edge-1.0.1` as the supported 1.0 compatibility catalog (#644).

### Security

- Platform and updater release signing remain strictly separated and verified
  on the build runners before publication, with full `SHA256SUMS`,
  `release-evidence.json`, CycloneDX SBOMs, and third-party license reports
  attached to every release (#620, #630).
- `1.0.0` begins the GA support policy: security fixes ship in new releases of
  the newest `1.Y` line, and `0.x` preview releases are no longer supported
  ([SECURITY.md](SECURITY.md#supported-versions)).

### Breaking

- **Legacy HMAC v1 and `Digest` header removed (#644):** Saved workspace,
  folder, request, and request-revision records (and bundles or `ANVILBAK`
  backups) using `profile: "ferrum_v1_legacy"` or `digest_header:
  "legacy_digest"` no longer decode. Migrate affected HMAC configurations in
  `0.1.9` to `profile: "ferrum_v2"` with `digest_header: "content_digest"` (or
  remove legacy revisions per the [upgrade guide](docs/upgrade-guide.md#100))
  before upgrading.
- **Pre-1.0 profile, ruleset, and legacy ZIP backup shims removed (#644):**
  Profiles storing API standards rulesets inline inside `app_settings`,
  pre-catalogue unlinked policy profiles (`anvil profile enroll-policy`), and
  legacy ZIP full backups are rejected; migrate them in `0.1.9` or restore from
  an `ANVILBAK` backup before upgrading.
- **Retired `0.9.x` Ferrum Edge gateway catalogs removed (#644):** Only
  `ferrum-edge-1.0.1` is embedded. Existing gateway integration profiles pinned
  to a `0.9.x` compatibility id fall back to release-independent baseline
  tokens until updated to `ferrum-edge-1.0.1`.
