# Changelog

All notable changes to Ferrum Anvil are documented here. From `1.0.0` onward,
releases follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html)
and the [security and support policy](SECURITY.md#supported-versions).

## [Unreleased]

### Changed

- **License:** Ferrum Anvil is now licensed under the Apache License 2.0
  instead of PolyForm Noncommercial 1.0.0, so commercial use no longer needs a
  separate license. `LICENSE-COMMERCIAL.md` is gone from the repository, the
  installers and the CLI archives, and the crates declare `Apache-2.0` and ship
  the license text. Releases up to and including `1.7.0` were published under
  PolyForm Noncommercial 1.0.0.
- **Hosted Lab results for Ferrum Edge `v1.7.0`:** The `ferrum-edge-1.7.0`
  catalog records its hosted Lab qualification against the published Edge
  binaries. No outcome changed.

### Fixed

- **Third-party license texts:** `THIRD_PARTY_LICENSES.md`, which the installers
  and CLI archives ship, now includes the license texts and copyright notices of
  the bundled dependencies. Releases up to and including `1.7.0` listed each
  license but reproduced only `NOTICE` files.
- **License texts of code outside the lockfiles:** `THIRD_PARTY_LICENSES.md` now
  also covers the Rust standard library and what the packaging tools add to the
  installers: the NSIS setup program and plugins, the WiX dialogs, the GStreamer
  plugin in the `.deb` and `.rpm`, and the AppImage runtime. The AppImage also
  carries the copyright file of every system package that it contains and the
  license texts that those files refer to. Earlier AppImages lacked some of
  them.
- **Source code of the AppImage's libraries:** Each release now has
  `Ferrum-Anvil_<version>_appimage-sources.tar`, with the source code of the
  Ubuntu libraries in the AppImage, such as WebKitGTK and GTK, and of its runtime
  and libfuse. Its README explains how to use a changed library. You do not need
  it to run Anvil.

### Security

- **Dependency advisory on Linux:** `zbus` moves to `5.19.3`
  (RUSTSEC-2026-0752). The deadlock that it fixes affects only programs that
  offer a D-Bus service through `zbus`. Anvil only calls other services with it,
  so earlier releases are not affected.

## [1.7.0] - 2027-01-01

Minor release: Anvil `1.7.0` adds the `ferrum-edge-1.7.0` gateway
compatibility catalog and pins to Ferrum Edge `v1.7.0`
(`4b510626b22ca87b3625f7d3db5a550a617899a8`) and `contracts-edge-1.7.0`
(`bdc4689f733ce70b4fcd4c60344712774216f67e`); the catalogs for Edge `v1.6.0`, `v1.5.0`, `v1.4.0`,
`v1.2.0`, `v1.1.0` and `v1.0.1` stay embedded and supported. Token times with a
fraction are read, a redirect that drops the body no longer sends the headers
about it, and assertions compare large whole numbers exactly. Read the
[upgrade guide](docs/upgrade-guide.md#170) if a request with such headers is
redirected, or if you compare numbers above 2^53.

### Added

- **Ferrum Edge `v1.7.0` compatibility:** The `ferrum-edge-1.7.0` catalog
  (645 outcomes, source-audited against Edge `v1.7.0`; see
  [docs/audit/gateway-1.7.0-delta.md](docs/audit/gateway-1.7.0-delta.md)) is
  the default for new gateway profiles. Edge has no new error token, status or
  response body: `v1.7.0` changes only AI plugins. The catalog records which
  requests and answers they refuse or redact that earlier releases let through.
  These are custom tool calls of the OpenAI Responses API in `ai_tool_governor`,
  and the sources that an answer cites and the data of Gemini tools in the
  plugins that inspect AI text.

### Changed

- **Hosted Lab results for Ferrum Edge `v1.6.0`:** The `ferrum-edge-1.6.0`
  catalog records its hosted Lab qualification against the published Edge
  binaries. No outcome changed.
- **Smaller app and CLI:** The gateway catalogs are stored compressed in the app
  and the CLI. The installed macOS app (Apple silicon) is about 9 MiB smaller
  than `1.6.0`. What a catalog says did not change.

### Fixed

- **JWTs with fractional times:** The fraction of a token's `exp` or `nbf`, such
  as `1767225600.5`, is read. Before, the JWT inspector and the local credential
  check ignored such a claim, which could show a wrong status or miss a warning,
  and the JWT-SVID checks dropped the fraction, so a token counted as expired,
  or as valid, up to a second early. The times shown have the fraction.
- **Redirects that drop the body:** When a redirect turns a request into a `GET`
  without its body, configured headers about the body (`Content-Encoding`,
  `Content-Language`, `Content-Location`, `Content-Range`,
  `Content-Disposition`, `Content-MD5`, `Last-Modified` and the digest headers)
  and `Expect` are no longer sent with it. `Content-Type` already was not.
- **Assertions on large whole numbers:** `less_than` and `greater_than` compare
  whole numbers of up to 64 bits exactly, if both are written without a decimal
  point and an exponent. Before, two different numbers above 2^53 could count as
  equal.
- **Think time of a canceled run:** A step canceled during its think time reports
  the time it waited (`delay_ms`), not the whole planned time.
- **JWT hint in the auth editor:** It no longer says that a signed JWT gets a
  `jti`, or that a token without a lifetime is always fresh. Anvil adds `iat`
  and, with a lifetime, `exp`; a `jti` can be set as an extra claim.

### Security

- **Test tooling:** `domutils` moves to `4.1.2` for denial of service
  advisories, through a temporary local shim until cheerio supports it. `glob`
  moves to `15.0.20` and `js-yaml` 4 to `4.3.3` for their advisories. None of
  them is part of the shipped app.

## [1.6.0] - 2026-12-30

Minor release: Anvil `1.6.0` adds the `ferrum-edge-1.6.0` gateway
compatibility catalog and pins to Ferrum Edge `v1.6.0`
(`2c97e5870c91b6bef1e553496b6722a6fdb5f832`) and `contracts-edge-1.6.0`
(`844e283df52724a5ca98255224d44b702e5bc9ac`); the catalogs for Edge `v1.5.0`, `v1.4.0`, `v1.2.0`,
`v1.1.0` and `v1.0.1` stay embedded and supported. WSDL imports read more type
facets and overloaded operations, browser sign-ins send the OAuth audience, and
Settings no longer deletes history because of an emptied limit. Read the
[upgrade guide](docs/upgrade-guide.md#160) if you use `$randomInt` with
arguments, or an OAuth audience in browser sign-ins.

### Added

- **Ferrum Edge `v1.6.0` compatibility:** The `ferrum-edge-1.6.0` catalog
  (645 outcomes, source-audited against Edge `v1.6.0`; see
  [docs/audit/gateway-1.6.0-delta.md](docs/audit/gateway-1.6.0-delta.md)) is
  the default for new gateway profiles. Edge has no new error token. New are the
  `500` and gRPC status `13` for a host whose Istio VirtualService was refused.
  The `503` for a route without a target also covers mesh tunnels and
  destinations that a refused DestinationRule closed, and the `ai_federation`
  `503` for open provider circuits has a new text. The catalog also records which
  requests and answers the AI, mesh authorization, gRPC-Web, WAF and `jwks_auth`
  plugins of `v1.6.0` treat differently.

### Changed

- **Hosted Lab results for Ferrum Edge `v1.5.0`:** The `ferrum-edge-1.5.0`
  catalog records its hosted Lab qualification against the published Edge
  binaries. No outcome changed.
- **`$randomInt` arguments:** `{{$randomInt …}}` with arguments that are not two
  whole numbers now fails the send (`local.unresolved_variable`). Before, a
  mistyped bound silently became 0 or 1000. A JMeter export refuses it as well.
- **Finding texts:** Findings about size limits and DNS no longer recommend
  settings that neither the app nor the CLI has.

### Fixed

- **WSDL samples and facets:** Sample values follow the facets of every type a
  type derives from, the narrower one winning. Exclusive bounds, `totalDigits`,
  `fractionDigits` and the lengths of `hexBinary`, `base64Binary` and `anyURI`
  values are applied. Of a type that lists its values, the first one found to
  satisfy them is chosen; the lengths of listed binary values and the bounds of
  listed `float` and `double` values are not checked, only reported. A type
  with text and attributes that derives from another such type gets its text and
  attributes. A facet that the sample may not satisfy is reported
  (`schema_keyword_not_enforced`), and so is padding cut at 4,096 characters
  (`sample_size_limit`), in OpenAPI imports too. A reimport can show these
  samples as changed once.
- **WSDL solicit-response operations** (output first) are reported as
  `wsdl_notification_operation` instead of being imported as requests.
- **Overloaded WSDL operations** are matched by the binding's input and output
  names. One that these do not select is reported (`unresolved_operation`) and
  skipped; before, the first operation of that name was used. More than 64
  operations of one name are not compared, but reported (`overload_limit`).
- **Credential-like values in samples:** An OpenAPI number with a credential's
  name (`pin`, `otp`) is `0` and such a boolean is `false`. A WSDL credential
  element with attributes, or with a type that lists its values, is left empty.
- **OAuth audience in browser sign-ins:** The audience of an authorization-code
  profile is sent to the authorization endpoint, unless the authorization URL
  has an audience of its own. Before, it was ignored. A browser sign-in that
  would send an audience with a secret variable is refused, because the browser
  would show it.
- **History limits in Settings:** An emptied or invalid history limit can no
  longer be saved as 0, which deleted all history on the next send. For a 0,
  Settings says that the recorded history of every workspace will be deleted,
  and asks before it saves. A limit of 0 days now also deletes records dated in
  the future. Saving another setting no longer changes a size cap above 2^53
  bytes.
- **`anvil workload probe --audience`** refuses a blank value. Before, it
  skipped the JWT-SVID check without saying so.
- **Documentation:** New pages list the request settings with their defaults and
  the dynamic variables ([docs/requests.md](docs/requests.md)), and the CLI's
  common options, exit codes and MCP options ([docs/cli.md](docs/cli.md)). The
  docs no longer say that app or CLI bundles can carry history.

### Security

- **D-Bus denial of service on Linux:** `zbus` moves to `5.19.2`
  (RUSTSEC-2026-0740) and `zvariant` to `5.15.2` (RUSTSEC-2026-0741). One message
  from another program could cut Anvil off from the session bus, which it uses for
  the system keyring, or use up its memory.
- **Test tooling:** `minimatch` moves to `11.0.31` for a denial of service advisory.
  It is not part of the shipped app.

## [1.5.0] - 2026-12-29

Minor release: Anvil `1.5.0` adds the `ferrum-edge-1.5.0` gateway
compatibility catalog and pins to Ferrum Edge `v1.5.0`
(`bb0ac8d7ef7b4730503da236ac2ec4ede0a83366`) and `contracts-edge-1.5.0`
(`80d0953bc4bc35a27a6a1c84fd8b2db7ae4cdce1`); the catalogs for Edge `v1.4.0`, `v1.2.0`, `v1.1.0` and
`v1.0.1` stay embedded and supported. Imports keep more form text as the source
has it, and credentials in raw form bodies are recognized by their field names.
The files uploaded to the GitHub release have signed build provenance. Read the
[upgrade guide](docs/upgrade-guide.md#150) if you send raw form bodies with
credentials.

### Added

- **Ferrum Edge `v1.5.0` compatibility:** The `ferrum-edge-1.5.0` catalog
  (643 outcomes, source-audited against Edge `v1.5.0`; see
  [docs/audit/gateway-1.5.0-delta.md](docs/audit/gateway-1.5.0-delta.md)) is
  the default for new gateway profiles. Edge has no new error token or response
  text since `v1.4.0`. The catalog records that the `request_deduplication`
  plugin now keeps some stored responses that a cleanup or an eviction could drop
  before, so a retry can get the replay instead of a `409`.
- **Build provenance:** The files uploaded to the GitHub release have a signed
  build provenance attestation, from this release on. Verify a download with
  `gh attestation verify` (see [SECURITY.md](SECURITY.md)).

### Changed

- **Release profile stays at `opt-level = 3`:** In the hosted comparison,
  optimizing for size cost the load worker about 14% of its requests per second
  on Linux, and a hybrid profile made the worker larger without making it faster
  (#753).
- **Hosted Lab results for Ferrum Edge `v1.4.0`:** The `ferrum-edge-1.4.0`
  catalog records its hosted Lab qualification against the published Edge
  binaries. No outcome changed.

### Fixed

- **In-app updates on Windows retry until the app is replaced:** The installer
  could still stop with "Error opening file for writing" and wait for the user:
  `1.4.0` checked first whether the file was free, but Windows could refuse the
  write right after that. The installer now repeats the write itself for up to
  15 seconds.
- **Form text in imports:** HAR, Postman and Insomnia import keeps URL-encoded
  form text as the source has it where Anvil's form fields would encode it
  differently, or where it holds a variable. Text with a credential name still
  becomes fields, and the import reports when that can change what is sent
  (`form_text_reencoded`).
- **Credentials in raw form bodies:** A raw body with a URL-encoded form type is
  judged by its decoded field names, under the current redaction names. When a
  field is named as a credential, a 307 or 308 redirect to another origin does
  not resend the body, and a JMeter export refuses it (`body_credential`). This
  also covers cURL form data that `1.4.0` imported as text. White space around a
  form field's name no longer hides a credential name from the redirect check.
- **Insomnia form parameters without a name** are imported, as Insomnia sends
  them.
- **Escaped closing braces in imports:** A value with an escaped `}}` that belongs
  to no reference (`%7D%7D`) is decoded, and no longer encoded twice when sent. A
  cURL form password of this kind gets a new placeholder: fill it in once more
  after a new import.

### Security

- **D-Bus denial of service on Linux:** `zbus` moves to `5.19.1`
  (RUSTSEC-2026-0724). A message with an unknown header field could cut Anvil
  off from the session bus, which it uses for the system keyring.
- **Yanked `field-offset`:** The Linux GTK stack moves to `field-offset`
  `0.3.8`, which fixes a use-after-free reachable from safe code.
- **Test tooling:** `parse5` moves to `8.1.1` and `ws` to `8.23.4` for denial of
  service advisories. Neither is part of the shipped app.

## [1.4.0] - 2026-12-26

Minor release: Anvil `1.4.0` adds the `ferrum-edge-1.4.0` gateway
compatibility catalog and pins to Ferrum Edge `v1.4.0`
(`51db83be5d135b3d0351914a5555d52622a98865`) and `contracts-edge-1.4.0`
(`8f10c57c3293cae0a578bc73a908a60deaeea2f6`); the catalogs for Edge `v1.2.0`, `v1.1.0` and
`v1.0.1` stay embedded and supported. Load runs do less work per request,
large profiles list faster, and the desktop app stays responsive with large
requests, plans and reports. cURL import sends form data as the command has it,
and exports no longer keep credentials inside form text. There is no Anvil
`1.3.0`: all Ferrum products move to `1.4.0` together. Read the
[upgrade guide](docs/upgrade-guide.md#140) before you share encrypted bundles
with someone on an older version: Anvil `1.2.0` and older refuse an encrypted
bundle that holds an extracted form body.

### Added

- **Ferrum Edge `v1.4.0` compatibility:** The `ferrum-edge-1.4.0` catalog
  (643 outcomes, source-audited against Edge `v1.4.0`; see
  [docs/audit/gateway-1.4.0-delta.md](docs/audit/gateway-1.4.0-delta.md)) is
  the default for new gateway profiles. Edge has no new error token or
  response text since `v1.2.0`. The catalog records when known failures now
  appear: a response that an HTTP/2 backend cuts short fails instead of passing
  as complete, an HTTP/3 backend body that does not match its `Content-Length`
  is reset, and a sidecar request that the peer refused carries
  `connection_failure` instead of `backend_error`. A gateway on Edge `v1.3.0`
  uses `ferrum-edge-1.4.0`, one on `v1.2.1` uses `ferrum-edge-1.2.0`.
- **Release profile comparison:** A manual workflow compares the throughput, p99
  latency and CPU of the load worker across release-profile optimization levels
  (#753).

### Changed

- **Less work per request in load runs:** Assertion and extraction patterns,
  JSONPaths and JSON Schemas are compiled once per run and reused. Very large
  patterns, schemas that contain one, rules beyond the run's 64 MiB budget and the
  patterns inside JSONPath filters are still compiled at each use. A response body
  is parsed at most once as JSON and once as XML for all its checks. Saved requests
  are read once when a run is prepared, stage boundaries and sensitive dataset
  columns are worked out once, and a weighted mix picks its request by binary
  search. Results, messages and limits are unchanged (#782, #783, #793, #794,
  #795, #796, #797).
- **Faster lists on large profiles:** Listing saved objects, the history of a
  workspace, the workspace tree and load report summaries reads less from the
  database and holds less in memory. `anvil scenario create` and
  `anvil load create` look up all their requests in one listing, and a contract
  drift check reads the workspace and the imported description once (#780, #781,
  #786, #789, #790, #792, #798).
- **Less work in the desktop app with large requests, plans and reports:**
  Progress and session events no longer serialize every open request again, the
  scenario and load plan editors no longer search all saved requests for each
  step, and the Reports list of the collection runner receives summaries instead
  of whole reports (#784, #791, #799).
- **DTLS uses dimpl 0.10:** The ClientHello also lists the post-quantum hybrid
  group X25519MLKEM768. A DTLS 1.3 server that prefers this group costs one more
  round trip (#774).
- **cURL import keeps form data as text when fields would change it:** Data such
  as `word=caf%E9` is imported as text and sent as written (#787).

### Fixed

- **Ferrum Edge diagnoses match the response more closely:** A `431` for
  oversized headers or trailers no longer says that nothing was sent: before
  oversized trailers, the headers and body may have reached the backend. A
  backend hostname that the egress policy refuses on a retry is a candidate of
  the `502` with `backend_error`. A refusal that Edge sends before it contacts a
  backend no longer matches a gRPC call that already received a message, and a
  gRPC-Web trailer frame refusal no longer matches native trailers. Each detail
  text of the `ai_request_guard` "Request body uninspectable" refusal is
  recognized, in every catalog.
- **Upgrade guide for `1.2.0`:** It names `--location-trusted`, `Authorization`
  schemes Anvil does not know, report paths that are only opened after a load
  run, and the schema an empty JSON response needs to count as drift.
- **cURL import sends data as written:** Literal `-d`, `--data-*`, `--json` and
  `-F` data arrives byte for byte, `-G` data as the command has it, and the cases
  that cannot are reported (#787). An import also reports that `--http1.0` and
  `-0` are sent with HTTP/1.1 (#788).
- **Exports extract credentials from URL-encoded form text:** In a raw body with
  the form content type, each value under a credential or redaction name becomes a
  placeholder, also for a name added after the import. Anvil `1.2.0` and older
  refuse an encrypted bundle that holds such a body (#787).
- **`anvil spec-drift` no longer overwrites its own files:** `--revised` and
  `--patch` that lead to the same file, or an output that is the description or
  the `--har` capture being read, are refused with exit code `3` before anything
  is written. Before, the JSON Patch silently replaced the revised description.
  An in-place update of the description is refused too: write to a new file
  (#779).
- **In-app updates on Windows wait until the installed app can be replaced:**
  The installer could stop with "Error opening file for writing" and wait for the
  user when Windows had not yet released the file of the app that had just closed.
  It now waits for that as well, within the same 15 seconds.
- **DTLS no longer offers DTLS-SRTP,** which some servers refuse (#774).
- **Node.js versions for building from source:** The README and the CI guide list
  the versions that the build, the frontend tests and the native E2E tooling
  accept, and `apps/desktop/package.json` declares the range that covers all of
  them (#785).

## [1.2.0] - 2026-12-22

Minor release: Anvil `1.2.0` adds the `ferrum-edge-1.2.0` gateway
compatibility catalog and pins to Ferrum Edge `v1.2.0`
(`409d89d65fa3df52f014e669d43735337dbd9865`) and `contracts-edge-1.2.0`
(`119cafd9bb306fb0bad461cd97b5189134538935`); `ferrum-edge-1.1.0` and
`ferrum-edge-1.0.1` stay embedded and supported. The desktop app asks before
more actions that would send a saved request's credentials or vault secrets to
another destination, `anvil spec-drift` fails when it could not check a
response body, and a request that never reached the API no longer counts as a
success in a collection or load run. It adds a Microsoft Store build
and the Homebrew install channel, moves the desktop app
to Tauri 2.13, and bounds the work and memory of JSONPath queries, linter
reports and gRPC messages. Read the [upgrade guide](docs/upgrade-guide.md#120)
for the behavior changes.

### Added

- **Ferrum Edge `v1.2.0` compatibility:** The `ferrum-edge-1.2.0` catalog
  (643 outcomes, source-audited against Edge `v1.2.0`; see
  [docs/audit/gateway-1.2.0-delta.md](docs/audit/gateway-1.2.0-delta.md)) is
  embedded beside `ferrum-edge-1.1.0` and `ferrum-edge-1.0.1` and offered in
  the desktop's compatibility list. It adds 12 outcomes, among them an HTTP
  version the backend does not serve, request headers above an HTTP/3
  backend's limit, a route whose upstream has no selectable target, and gRPC
  bodies that are not complete frames. It records that a policy refusal before
  connecting carries `connection_failure` instead of `backend_error`, that a
  failed backend name lookup answers with the general `Backend unavailable`
  body, and that an upload the client stalls is a `408`. A gateway on Edge
  `v1.1.1` uses `ferrum-edge-1.1.0`.

- **Homebrew install channel:** a desktop build compiled with
  `ANVIL_INSTALL_CHANNEL=homebrew` (the `ferrum-anvil-desktop` Homebrew
  formula) never installs updates in the app; its update dialog says
  "Managed by Homebrew — run `brew upgrade ferrum-edge/tap/ferrum-anvil-desktop`". Builds
  without the variable (the DMG and other release downloads) behave as before.
- **Anvil explains Ferrum Edge's new error classes.** Ferrum Edge `v1.2.0`
  records `request_header_too_large` when a request's headers or trailers
  exceed an HTTP/3 backend's `SETTINGS_MAX_FIELD_SECTION_SIZE` (HTTP `431`, or
  gRPC `RESOURCE_EXHAUSTED`), and `backend_protocol_mismatch` when the backend
  does not serve the HTTP version the request needs. A diagnostic-reference
  lookup confirms both instead of capping them at *likely*. For the first it
  says that the request was too large and names the caller as its owner
  ([#757](https://github.com/ferrum-edge/ferrum-anvil/issues/757)).
- **`anvil load trust <workspace> <plan>`:** marks a reviewed load plan as
  yours so `anvil load run` can start it. Imported plans arrive untrusted and
  could only be trusted by saving them in the desktop app, so an imported plan
  could not run from the CLI at all. The command shows the plan's
  destinations, workload, duration and load unit with a review code, and
  `--reviewed <code>` then trusts exactly that version (a plan changed since is
  refused); nothing is sent. `anvil load run` on an untrusted plan now names
  this command in its refusal (still exit 3, nothing sent). (#714)
- **Microsoft Store package (MSIX):** A Store build of the desktop app,
  packaged as an unsigned x64 MSIX that the Microsoft Store signs after
  certification, so this channel needs no code-signing certificate. The new
  `Microsoft Store package` workflow builds, validates and test-installs it
  (ephemeral development signature, launch, upgrade, uninstall) without any
  credential; the separate, manually started `Microsoft Store submission`
  workflow submits a validated package from a release tag. The GitHub
  installers and their signing are unchanged, and the Store's signature is
  recorded apart from them ([docs/microsoft-store.md](docs/microsoft-store.md)).
- **Distribution channel:** Builds now know how they were distributed
  (`ANVIL_DISTRIBUTION`: `standalone` or `microsoft-store`, fixed at compile
  time; a build with `ANVIL_INSTALL_CHANNEL=homebrew` is the Homebrew
  channel). Only the standalone build runs the in-app updater; a Store build
  never checks GitHub or installs an update, and Settings → Updates says the
  Microsoft Store updates it. A standalone build running inside an MSIX
  package also leaves updating to the package. Settings → About shows the
  distribution.
- **`anvil add --no-follow-redirects` / `--max-redirects N`:** The CLI can
  now save a request that does not follow redirects (or follows at most N).
  Every request saved with `anvil add` used to follow redirects, so
  `anvil load export-jmx` refused every plan built from CLI-created requests
  (`redirect_destination_policy`) with no CLI way to apply its remedy; the
  refusal now names the option (#692).

### Changed

- **Default gateway compatibility and pins:** New Ferrum integration profiles
  default to `ferrum-edge-1.2.0`; existing profiles keep the compatibility id
  they name. The vendored contracts are re-pinned to `contracts-edge-1.2.0`
  (two added error classes, the token of `dispatch_policy_rejected`, and two
  diagnostic-reference fixtures; the nine tokens are unchanged), and the
  real-gateway Lab runs against the published Edge `v1.2.0` binaries
  (`lab/gateway/RELEASE.lock`), keeping `lab/gateway/releases/v1.1.0.lock` and
  `lab/gateway/releases/v1.0.1.lock`.
- **Token explanations follow the gateway's release.** The text beside
  `connection_failure` and `backend_error` names a policy refusal before
  connecting where the profile's release reports it.

- **`anvil spec-drift` fails closed when it could not check response bodies.**
  A report now counts, in `unchecked_bodies`, the responses whose body went
  unchecked against a declared schema (a schema in another file or using an
  unsupported feature, a body that was not captured or kept, past a work
  limit). The CLI then exits with `3` and no longer prints "No drift: every
  exchange matches the description", unless `--allow-incomplete` is passed;
  the desktop Live traffic badge says how many bodies were not checked. A
  body sent under a JSON media type that is not valid JSON (an HTML error
  page from a proxy, say) is now a `response_schema_mismatch` error instead
  of a note ([#685](https://github.com/ferrum-edge/ferrum-anvil/issues/685)).
- **Smaller desktop app and CLI.** Release builds compile each crate as one
  codegen unit (`codegen-units = 1`, thin LTO kept). The macOS arm64
  `anvil-desktop` binary measured 54.7 MiB instead of 62.8 MiB and its `.dmg`
  25.5 MiB instead of 27.3 MiB on the same source. Where the size since
  September comes from (product code and embedded Ferrum Edge catalogs, not
  debug info or the toolchain) is in `docs/performance.md`
  ([#744](https://github.com/ferrum-edge/ferrum-anvil/issues/744)).
- **The release workflow fails a macOS build over its size budget.** Each
  macOS `.dmg` (32 MiB) and the raw `anvil-desktop` binary (64 MiB arm64,
  70 MiB x64) are checked against `scripts/release/size-budget.json`, the
  ceilings `docs/performance.md` documents; raising one is a reviewed change
  to both
  ([#744](https://github.com/ferrum-edge/ferrum-anvil/issues/744)).

### Fixed

- **In-app updates on Windows wait until the old executable is free:** The
  installer checked once whether anything still had Anvil's executable open.
  If it could not end that program, for example a Windows service reading the
  file at that moment, it stopped with "Failed to kill Ferrum Anvil" and waited
  for the user; the installed version and the profile stayed as they were. An
  update now first waits up to 15 seconds for the file to be free.
- **Destination-policy refusals are worded as such:** A request to a
  reserved, documentation, multicast or transition address (`192.0.2.1`,
  `224.0.0.1`, `2002::1`) was reported as "These settings cannot be
  combined" with a fix-it step about `settings.redirects`. It now gets
  `local.destination_refused`, naming the address and its range, with the
  field `url`; a refused redirect hop gets `local.redirect_destination_refused`.
  The record keeps `UnsupportedCombination` / `NotDispatched` (#697).
- **JMeter export writes the host name as literal text:** The sampler's host
  was the one field written without the escaping for JMeter's function syntax
  that the path, headers and body get, so a host name containing `${` was not
  the same host in JMeter as in Anvil. It is now escaped too, and the
  test-plan writer accepts run-time text only through that escaping. Ordinary
  host names and addresses are written as before.
- **Import redaction keeps the `Authorization` scheme:** A literal
  `Authorization: Bearer <token>` (cURL, HAR, Postman, Insomnia) was
  replaced whole by `{{secret_…}}`, so filling in the token as the report
  asks sent it without `Bearer`. Only the credential after a known scheme
  word (`Bearer`, `Basic`, `Token`, `Digest`, …) is now redacted
  (`Bearer {{secret_…}}`); `Proxy-Authorization` likewise. Reimporting an
  earlier import shows the new placeholder as a change (#696).
- **Redaction finds a secret that decoding changes:** The effective-request
  preview replaced secret variables in a JSON body, a GraphQL request's
  variables, MCP arguments or a gRPC message only after the JSON was
  decoded, so a value that was part of a number or of an escape sequence was
  no longer recognised. Values are now replaced in the text as it is written.
  A host or port that a URL's parser rewrites (an integer IPv4 host) is
  withheld in the preview and in the stored record when a secret variable is
  part of it, and a parser's error message that quotes only part of a secret
  is left out. GraphQL variables are now sent exactly as they are written
  (whitespace, key order and number spelling), not re-serialized, so large
  integers keep their digits.
- **`anvil spec-drift` names the operation and status that showed a
  difference:** A finding about a declaration several operations or statuses
  share (a Path Item parameter, a `components.responses` entry, a `2XX`
  range) was reported once, under the first operation and status seen, with
  the calls of all of them counted together. Each operation and status now
  gets its own finding and count; a suggested patch for the shared
  declaration is still made once (#709).

- **gRPC messages and schemas have a limit on their decoded size:** Anvil
  limited the bytes of a gRPC message, but not the memory its decoded form
  takes, which can be hundreds of times more for a long list of small
  messages. The decoded size is now estimated first. A received message that
  would take more than 256 MiB, or that nests deeper than 100 levels
  (`google.protobuf.Any` payloads included), is shown as hex with a
  `decode_error` note, and the call goes on. A schema from server reflection
  or a descriptor set is refused past 256 MiB or 5,000 files, or when it
  redefines a well-known type. A descriptor set's source info is no longer
  kept, and public imports are followed through any number of files.
- **A closed output pipe no longer crashes the CLI:** `anvil send … | head -1`,
  `| grep -q` and other readers that stop early made `anvil` panic with
  "failed printing to stdout: Broken pipe" and exit 101. Output to a closed
  pipe now stops quietly and the command exits with its own status (#687).
- **JSONPath assertions, extractions and linter rules have a work and size
  limit:** A path with several `..` on a deeply nested document, or one `..`
  that selects large values inside each other, could take gigabytes of memory
  on a small body. Anvil now evaluates JSONPath itself, without a list per
  segment, and stops at 100,000,000 steps, 1,000,000 selected values, or 16 MiB
  of JSON (or the size of the body, if larger) for several values. The
  assertion or extraction then fails with an error that names the limit. The
  JSONPath rules of a lint share 200,000,000 steps; a rule that is stopped
  reports a finding and makes the report `incomplete`. A path may be 16 KiB
  long with 64 segments and nest filters, parentheses and functions 8 deep. The
  result of an assertion on the body shows at most 65,536 characters of the
  value. Filters now follow RFC 9535 where they did not: a negative index in a
  comparison (`@[-1] == 3`) counts from the end, `<=` and `>=` hold for equal
  values of any kind and otherwise, like `>`, only between numbers or texts
  ([docs/runner.md](docs/runner.md#jsonpath-limits)).
- **`anvil spec-drift` reads the `Content-Type` header behind a blank HAR
  `mimeType`:** A HAR entry whose `postData.mimeType` was `""` (or, for either
  side, only whitespace) hid its `Content-Type` header, so a JSON response
  body was not checked against its schema and a request body of an
  undeclared media type was not reported. A blank `mimeType` now counts as
  missing and the header decides (#707).
- **DTLS through a MASQUE proxy notes dropped items once per kind:** Each
  capsule type or context ID the tunnel dropped was added to the request's
  notes as a separate line, in memory and in the saved record, without a
  limit. The notes now name the first item of each kind, and the total is
  counted as before. Capsules are also decoded one at a time instead of a
  whole chunk ahead.

- **Postman collection and folder `protocolProfileBehavior`:** Settings set
  on the collection or a folder were ignored: `followRedirects: false`,
  `maxRedirects` and `disableCookies` did not reach the requests under it, and
  a `strictSSL: false` there was not listed in `inactive_settings`. They now
  apply to every request below, key by key with the nearest level winning,
  and each `strictSSL: false` is reported at its own pointer (#695).
- **Linter messages have a maximum length:** A rule's `message` inserted the
  checked text in full for each placeholder, and the default messages repeated
  long patterns and lists of a ruleset, so a few findings could take hundreds
  of megabytes. A placeholder now inserts at most 2,000 characters, a message
  has at most 8,000 (a cut is marked with `…`), and the findings collected
  for a report take at most 128 MiB of text; later ones are only counted. A
  ruleset with a `description`, `message`, `how_to_fix` or `docs_url` of more
  than 8,000 characters is refused.
- **A redirect chain cut short is not an application success:** A chain
  stopped by the request's redirect limit (a redirect loop, or a chain
  longer than the limit), a redirect whose `Location` is not an http(s) URL
  (`ftp://…`), and a redirect hop whose auth or headers could not be prepared
  kept the last `3xx` as an application success, and `anvil run` passed the
  step, although the API was never reached. They now
  carry the `redirect_not_followed` warning with the reason, the application
  outcome is `not_evaluated`, and `anvil run` fails the step, as for a
  redirect Anvil refuses to follow (#712).

- **A bundle's request digests match the requests it carries:** An imported
  request keeps a digest of its spec as it was imported, and a workspace
  bundle carried it as it was, also when the export had replaced a value with
  a placeholder or the request had been edited since. The readable objects now
  hold it only when it is the digest of the spec the bundle carries, and
  history records travel without the digest of the body they sent. An
  encrypted transfer restores each import digest. After a share-safely import,
  reimporting the source lists such a request as a conflict when it differs
  from the source, and keeps it unless you approve the update.

- **A request that never reached the API is not a success in a load run:**
  `anvil load run` counted a redirect Anvil refused to follow and a chain
  that stopped at an interactive login (application `not_evaluated`) as
  successful units, in the success latency, with exit code 0. They are now
  application failures (`application_failure: redirect_not_followed` /
  `application_failure: auth.browser_session_required`), and `anvil run`
  fails a step that stopped at a login as it already failed a refused
  redirect (#713).

- **A busy session no longer fills the desktop window's event queue:** In an
  interactive session, each message was sent to the window as an event of its
  own, however far behind the window was. Messages now go in batches, the next
  one only after the window has drawn the last. Meanwhile the newest 5,000
  messages wait (at most 4 MiB of text) and older ones are left out of the
  console, which shows how many. The console draws the newest 500 rows and
  more on request, counts all messages of the session, and scrolls on only
  while the end of the list is in view. The session's record is unchanged.

- The load preflight's maximum duration (the desktop's preflight table) no
  longer adds the warm-up to the stages: the warm-up is the start of the
  schedule, not extra time. (#714)

- `anvil load run --json/--html/--csv` checks that each report path can be
  written before it sends anything, and refuses an unwritable one (a missing
  directory, a directory, a read-only location) with exit 3, naming the option
  and the file. Before, the paths were only written after the whole load had
  been sent; the first failure skipped the summary and the other files, gave
  an error that did not name the file, and exited 3 ("could not start"). A
  write that still fails after the run now comes after the summary, names the
  file and the saved report's id, does not stop the other files, and exits 1.
  (#715)
- **`anvil spec-drift` no longer accepts a body without a media type, or an
  empty body, where the description declares JSON content.** A response body
  sent without a `Content-Type` header where the status declares content is
  an `undeclared_content_type` warning (a redacted header is not missing),
  and an empty body where the media type the server named (or, without one,
  every media type the status declares) is JSON with a schema is a
  `response_schema_mismatch` error (`HEAD`, `1xx`, `204`, `205`, `304` and a
  successful `CONNECT` excepted; a body cut short is unchecked, not empty).
  Both were skipped with no finding or note, so the report said "No drift"
  ([#686](https://github.com/ferrum-edge/ferrum-anvil/issues/686)).
- **WebSocket and the HTTP version policy:** A WebSocket request ignored
  `settings.http_version`: with forced HTTP/3 and the default bootstrap it
  opened TCP and sent an HTTP/1.1 Upgrade. A bootstrap the effective policy
  forbids (for example the HTTP/1.1 Upgrade under forced HTTP/3 or
  HTTP/2-only) is now refused before traffic as `unsupported_combination`
  (field `websocket.bootstrap`) (#688).

- **An SSE stream stopped by `max_events` is an application success:** A
  `200` event stream that Anvil stopped on `max_events` (or the idle limit)
  reported application `not_evaluated`, while the same stream ended by the
  server reported `success`. Both now take the application state from the
  HTTP status, as documented; a canceled stream stays not evaluated (#689).
- **`anvil spec-drift` reads exploded object query parameters:** A required
  object parameter sent as `filter[state]=open` (`style: deepObject`) or as
  `state=open` (`style: form`, `explode`) was reported as a missing
  `filter` plus an undeclared `filter[state]` / `state`, and the suggested
  patch added the key as a separate parameter. A key of a declared object
  parameter now counts as that parameter, so an operation with a free-form
  exploded object query parameter (`schema: {type: object}`, the default
  `form` style) now reports no undeclared query parameters (#708).
- **HTTP/3 tries every resolved address:** QUIC dialled only the first
  resolved address, so forced HTTP/3 to `https://localhost:…` spent the whole
  handshake budget on `::1` against a server listening on IPv4 only and
  reported that the QUIC listener did not answer. The addresses are now tried
  in order, each silent one with a share of the budget; the tries are listed
  in `connect_attempts` (#690).
- **spec-drift strips the declared server base path first:** Under a server
  with a base path (`https://shop.example/v1`), a request for `/v1/orders`
  is now checked against `/orders`, as OpenAPI composes it, instead of a
  path key `/v1/orders` that only matched because the base path was ignored
  (that operation's URL is `/v1/v1/orders`); a schema violation it hid now
  fails the check and coverage is credited to the right operation. Each
  operation's own servers count (operation, then Path Item, then the
  description). A path taken whole is still matched when nothing fits a
  declared base path, and gateway prefixes and root servers work as before (#681).
- **OpenAPI external references in responses:** An external `$ref` used
  only by a response schema (or a webhook, or an unused component) was
  missing from `report.external_refs`, and a reference shared by a request
  and a response listed only the request location. The importer now scans the
  whole document, so every external reference is listed with every location
  (#694).

- **A close or reset before the request was sent is worded as such:** When
  the peer closed or reset a connection before any of the request was
  written (`dispatch: not_dispatched`), the finding still said the request
  "was sent", "may or may not have been processed", and to check whether it
  took effect. Such failures now get `exchange.closed_before_request` /
  `exchange.reset_before_request` ("the server cannot have processed this
  attempt"), and a broken pipe is no longer labelled "after the request was
  fully written" when no byte of it left (#691).
- **Assertion comparison rules are documented.** `docs/runner.md` has a new
  "How assertions compare" section: a JSONPath assertion compares the
  selected node as text, so `equals 123` also passes for the string `"123"`
  (use a JSON Schema assertion to check a type), and header and trailer
  assertions read only the first value of a repeated field
  ([#706](https://github.com/ferrum-edge/ferrum-anvil/issues/706)).

- **spec-drift decodes the text beside a path parameter:** A path whose
  segment mixes percent-encoded text and a parameter
  (`/files/report%20{id}.json`) now matches the requests it describes, so
  they are checked against that operation instead of a more generic one
  (`/files/{name}`) that let a schema violation pass with exit 0. A `+`
  stays a plus and an encoded brace is text (#680).
- **cURL import follows redirects only with `-L`:** A command without
  `-L`/`--location` was imported as a redirect-following request (Anvil's
  default), so it answered with the redirect's target where curl shows the
  3xx. Such a request now has `redirects.follow = false`; with `-L` it
  follows up to `--max-redirs` (curl's default, 50). Reimporting an earlier
  cURL import shows the change as a source-driven settings change (#693).

### Security

- **Gateway diagnostic lookups could send a vault secret to a renderer-chosen
  URL without confirmation.** `integration_save` wrote any Ferrum gateway
  profile the webview sent, so a compromised renderer could create (or
  redirect) a profile whose diagnostic reference lookup sends a vault secret
  to a server it controls. Saving a gateway profile now asks in the backend's
  native dialog when its lookup would send a vault secret or a credential
  template to a new or changed admin URL, for other frontend hosts, or for
  another gateway namespace; the dialog names the admin URL (its full
  `scheme://host:port` and path), the secret by its stored label, each host
  whole and the namespace, and the save is re-checked under the persistence
  lock. A vault-backed lookup whose admin URL is not a valid http or https URL
  without a query is refused. A draft send, or a request being saved, whose
  response can start the lookup (HTTP, MCP, WebSocket, gRPC, SSE, or UDP
  through a MASQUE proxy, to a profile's host) now counts as carrying vault
  authority, like auth or a secret variable, and its confirmation names the
  lookup, its admin URL, the request's DNS overrides for the gateway's hosts
  (each whole) and whether its TLS profile adds trust roots. Interactive
  sessions and OAuth sign-ins, which never look a reference up, run without
  the lookup and are not asked about it.
  Workspace, folder, environment, TLS-profile, proxy-profile and app-default
  saves, and now request and folder moves, ask when they alter a request to a
  gateway profile's host, and a request whose origin does not resolve in some
  reachable environment is asked about. A move that changes nothing a request
  inherits is not asked about.
  Deleting the active environment, isolating an imported collection from its
  workspace again, importing a spec or collection into an existing workspace
  (whose environments the workspace's own requests can be sent with), and
  applying a spec or drift reimport now ask the same way
  when they change where, or with what, a saved request that carries vault
  authority connects (for example a reimport whose new server URL would
  receive auth the user kept on the collection). Deleting any other
  environment, an import into a new workspace or whose environments define
  nothing such a request uses, and a reimport that only adds operations going
  where the collection's requests already go, are not asked about. Every save is also
  checked as each request resolves with no environment, which an environment
  that defines none of its variables resolves too, so a workspace or folder
  variable that the active environment shadows is asked about when such a
  request uses it; saving a new environment asks when its own variables would
  send such a request elsewhere, or with something else, than it goes today
  with the active environment or with none. These questions list every new
  or changed destination the change would send such authority to, each once
  with the number of requests going there, and count in one line the saved
  requests that keep their destinations (a timeout, an app default or a
  shared TLS or proxy profile change only how they connect). They also name
  each distinct change to how any affected request connects (its proxy, DNS
  overrides, DNS resolver, TLS profile, including a server name (SNI)
  override, and whether credentials follow a redirect to another origin), not
  just one request's, with proxy addresses and DNS overrides named whole and
  the overrides for the hosts a request resolves (its own, its proxy's, its
  MASQUE proxy's and its OAuth endpoints') listed first, also when only those
  hosts change. A change that would reach more than 12 new or changed
  destinations, or change how requests connect in more than 24 different
  ways, is refused, to be made where it reaches fewer requests, such as on a
  folder, and so is one that would use such authority with a proxy address,
  DNS override, resolver or server name past the limit the confirmation
  shows (a host name past 253 characters, an address past 64, a proxy address
  past 261, more than 16 addresses), whether the change sets that value or
  only reaches a request that inherits it. Saving or creating a single
  request asks the same way: its question lists the destination the request
  would send such authority to under every environment it can be sent with,
  each with the environments that send it there, not only the active
  environment's, and the same limits apply.
  In the desktop app, a collection run or a load run now asks in the same
  native dialog, before it sends anything, when a value the run supplies (a
  dataset column, or a value a step extracts from a response) is named like a
  variable that decides where, or with what, a saved request that carries
  vault authority connects; the dialog groups those requests by where they go
  today and names the run values that can change it. A run whose values reach
  only paths, queries, ordinary headers or bodies is not asked about (unless
  such a request sees more than 64 run values, or the run's check has used up
  its budget of 4,096 bindings, which is asked about without the check), and
  the command-line runner is unchanged.
  A lookup now starts only when the request was sent to a host of the same
  gateway profile that answered: a request redirected into a gateway from
  another origin (including `http://` to `https://` when the profile's host
  binding pins one port) no longer starts one, and its record says why. A
  scenario or load step whose run values (extracted, dataset or load-plan
  variables) send it to another origin than its saved request, or give it
  other connection settings, runs without the lookup, its record says why,
  and the run's report carries one note saying that lookups were not run for
  some steps. A lookup whose request selects a TLS profile with trust roots of its
  own still trusts those roots, but now resolves the admin host with the
  system resolver and connects without the request's proxy: it no longer
  uses the request's DNS overrides, custom resolver or proxy for the admin
  host. Profiles saved before this release are not asked about again: after
  upgrading, review the admin URL and the hosts of every Ferrum gateway
  profile in each workspace.
- **The desktop app no longer contains glib 0.18 (RUSTSEC-2024-0429,
  GHSA-wrw7-89jp-8q8g).** Tauri moves from 2.12 to 2.13.1, whose Linux stack
  is gtk-rs 0.19 / glib 0.22 with webkit2gtk 3, so the unsound glib 0.18
  `VariantStrIter` code is out of the dependency graph and `deny.toml` no
  longer ignores the advisory. With it move tauri-build 2.8.1,
  tauri-plugin-dialog 2.9.0, tauri-plugin-opener 2.7.3, `@tauri-apps/api`
  2.13.0, `@tauri-apps/cli` 2.13.1 (and the NSIS template, refreshed from that
  CLI), and the test-only E2E driver, `tauri-plugin-wdio-webdriver` 2.0.0 with
  `@wdio/tauri-service` 2.0.0, the first stable releases built for the new
  stack. The Linux system libraries the packages need are unchanged. Building
  the desktop app now needs Rust 1.94, and CI uses Node.js 22.23.5 (#233,
  #752).

- **Release builds compile without a restored build cache.** Every
  `release.yml` job and the Microsoft Store package build restored the shared
  Rust build cache (`~/.cargo` and `target/`) before compiling, and a cache
  entry is not verified against the source being built. They now neither
  restore nor save one, so shipped binaries compile from the tagged source
  only. No published release is known to be affected: the `anvil-v1.1.0`
  build legs found no cache.

## [1.1.0] - 2026-12-07

Minor release: Anvil `1.1.0` adds the `ferrum-edge-1.1.0` gateway
compatibility catalog and pins to Ferrum Edge `v1.1.0`
(`2835498fa6b0f270ea3e1110553fed55e2fc3c0c`) and `contracts-edge-1.1.0`
(`d773575ae688a5c66f5a0b36949c52700d8a871c`); `ferrum-edge-1.0.1` stays embedded and supported.
It publishes the library crates and the CLI to crates.io as `ferrum-anvil-*`,
fixes four security issues (a server could word part of a 429, 503 or 405
explanation, a credential-named query parameter in a URL was exported as
written, sensitive response extractions are now redacted and bounded across
single send, runner, history and load runs, and JSON Schema assertions enforce
draft-2020-12 work budgets and linear regexes), and refuses ambiguous
workspace, profile and load-plan names instead of guessing. Read the [upgrade guide](docs/upgrade-guide.md#110) for the package
renames and behavior changes.

### Added

- **Ferrum Edge `v1.1.0` compatibility:** The `ferrum-edge-1.1.0` catalog
  (632 outcomes, source-audited against Edge `v1.1.0`; see
  [docs/audit/gateway-1.1.0-delta.md](docs/audit/gateway-1.1.0-delta.md)) is
  embedded beside `ferrum-edge-1.0.1` and offered in the desktop's
  compatibility list. It records what Edge `v1.1.0` changes on the wire:
  `key_auth`, `jwt_auth`, `jwks_auth` and `oauth2_introspection` refuse a
  query credential name repeated in more than one `&` pair with their
  ambiguous-query 401; `oidc_relying_party` refuses a callback that repeats
  `state`, `code` or `error` with 400 `Repeated callback parameter`
  (`plugin.oidc_relying_party.callback_repeated_parameter`); and
  `ai_rate_limiter` refuses a request whose own estimate exceeds the limit
  with a 400 and no `Retry-After`
  (`plugin.ai_rate_limiter.request_exceeds_token_limit`), while a budget 429
  caused by the reservation names the estimate.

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

- **Default gateway compatibility and pins:** New Ferrum integration profiles
  default to `ferrum-edge-1.1.0`; existing profiles keep the compatibility id
  they name. The vendored contracts are re-pinned to `contracts-edge-1.1.0`
  (only the error and header vocabularies change, with the same tokens,
  classes and headers), and the real-gateway Lab runs against the published
  Edge `v1.1.0` binaries (`lab/gateway/RELEASE.lock`), keeping
  `lab/gateway/releases/v1.0.1.lock`.

- **Package names:** The workspace packages other than `anvil-desktop`,
  `anvil-lab` and `anvil-fixtures` are renamed `ferrum-anvil-*` (the `anvil-*`
  names are taken on crates.io); use the new names with `cargo -p`. Library and
  binary names are unchanged. The vendored h3, h3-quinn and tungstenite forks
  are dependencies under `ferrum-anvil-*` names instead of `[patch.crates-io]`
  entries, and tokio-tungstenite 0.30.0 is vendored unchanged on top of the
  tungstenite fork.

- **Releases publish without a manual step:** Pushing an `anvil-v*` tag now
  publishes a non-draft GitHub release once every installer is built and
  verified, instead of leaving a draft to publish by hand (#646).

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

- **Load-plan lookup refuses ambiguous duplicate names:** `anvil load` now
  resolves load plans by exact UUID first and then Unicode case-insensitive
  name matching, refusing ambiguous duplicates and listing their IDs instead of
  silently picking the first match (#666, #672).

- **cURL import handles `--option=value` and POSIX `--`:** Recognized
  value-taking long options written as `--option=value` are split cleanly and
  the `--` end-of-options delimiter is honored during flag cluster expansion
  and cURL option parsing (#667, #672).

- **Load `--abort-failure-pct` is validated to `0..=100`:** Out-of-range
  failure-rate percentages are rejected at CLI parsing and load-plan creation
  before converting to permille (#668, #672).

- **One canonical DNS timing phase per pinned HTTP/HTTP3 attempt:** Pinned
  HTTP and HTTP/3 attempts record a single `Phase::Dns` entry, marking literal
  IPs and overrides `NotApplicable` and preserving real lookup timing without
  appending duplicate connector or reused DNS phases (#669, #672).

### Security

- **Retry-After and Allow are no longer restated:** The 429, 503 and 405
  explanations copied the header's text as it came, so a server could word
  part of Anvil's explanation. They now say only that the header is there,
  in fixed words ("the evidence has its value", or, for an empty `Allow`,
  that the resource allows no method); the value stays in the finding's
  evidence (rule `http.status` version 3), which `anvil send` now prints
  beneath the finding, quoted as a JSON string that decodes to the value
  (with terminal-unsafe characters as JSON escapes;
  `evidence: Retry-After header as received: "31"`), or, for a field that
  is empty or only spaces and tabs, as `evidence: Allow header (empty)`
  (likewise for `Retry-After`). Header evidence is now
  redacted as the response's headers are: a header name added to the
  redaction names, or a hidden authentication parameter, masks it too, and
  a value hiding a secret once percent-decoded is withheld whole.

- **Credential-named query parameters in a URL are extracted on export:** A
  request URL typed with its query (`anvil add --url '…?api_key=…'`) kept a
  literal value under a credential-named parameter (`api_key`,
  `access_token`, …) as written in share-safely and encrypted-transfer
  bundles. Such a URL field (`url`, any `*_url`), including a fragment
  parameter, is now extracted whole like a URL with a password: it reads as
  a placeholder in the bundle (`{{secret_url}}` for a request URL, for
  example), the preview warns and names the standard credential parameters
  (never a value, nor a name that may hold one), and an encrypted-transfer
  import restores it (a gateway profile's diagnostic reference lookup,
  whose `base_url` is extracted the same way, is still removed by every
  import, and its warning says so). In a templated URL the query is read from its literal
  text; literal text after a template whose value may supply a `?`, `#`,
  `&` or `=` (any definition of it in the bundle, through its aliases, a
  vault-backed one, a response extraction's variable or a dataset's
  sensitive column), or a `$randomFrom` choice holding one or following
  such a template, withholds the URL too. A saved revision
  whose spec the export changes no longer carries the digest of its
  original spec; an encrypted-transfer import computes it again from the
  restored spec, unless the export also put a linked file in place of a
  stored file it left out, or the revision already had a zero digest (the
  vault lists those revisions), which keeps the zero digest, through any
  number of transfers. When history is included, such a URL in a history record
  (a structured URL field, a URL-valued header such as a relative
  `Location`, a `Link` target or `anchor`, or a `Refresh` URL, or a
  diagnostic finding's URL evidence such as a problem report's relative
  `instance`, judged whole, with its copies in that finding's text,
  overlapping ones included, or past a bound each string of the finding's
  text long enough to hold one (or holding too many) whole, or a
  URL in its text, each read from its own start, and any URL kept as written with a template by a
  request that failed before it was sent) is withheld in either mode and
  the export says how many it withheld (a copy of withheld evidence in a
  finding's text counts only when the scan for URLs in that text finds it
  on its own); only the records that change are
  copied, and the export stops with its size error as soon as the history
  it would carry passes the entry budget.
  A Duplicate import computes a revision's digest again for the copy's
  remapped ids when it matched the revision's spec; an export's zero digest
  (a share-safely revision whose URL was extracted, for one) is kept. A
  share-safely import leaves a gateway profile's console link unset, with a
  note, where its manifest lists that profile's link and the link is
  exactly the listed placeholder, so the profile can still be saved; any
  other link is imported as the bundle has it.

- **Sensitive response extractions are redacted and capped at 64 KiB across
  engine, history, runner, and load runs:** Response extractions now run before
  diagnostics and assertions, the 64 KiB sensitive-extraction bound fails
  closed across single sends, collection runs, and load tests, history body
  recording scrubs matched sensitive extraction values consistently, and
  sensitive extraction names and values are propagated before load failure
  examples are assembled (GHSA-g36h-q6vf-ph52, #672).

- **JSON Schema assertions enforce draft-2020-12 work budgets and linear
  regex evaluation:** `AssertionKind::JsonSchema` now validates standalone
  schemas through `anvil-contract`'s schema-size measurement, linear regex
  matching, and validation work budgets, reporting refused schemas cleanly
  (GHSA-h566-7pr9-ghfc, #672).

- **Updated `serde_json` to `1.0.157`:** Picks up upstream fixes for
  `RUSTSEC-2026-0649` and `RUSTSEC-2026-0650`.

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
