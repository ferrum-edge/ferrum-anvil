# Changelog

## [Unreleased]

### Changed

- Development: CI, release builds, local development and Dependabot now use one npm, 11.21.3,
  pinned by `packageManager` (and `engines.npm`) in `apps/desktop/package.json`, so
  `package-lock.json` no longer drifts between the npm bundled with Node.js 22 (10.9.9) in CI and
  the npm 11 used locally. `.github/actions/pinned-npm` installs the pinned npm in every job that
  runs npm. The lockfile's dependencies are unchanged. npm 11.21.3 skips dependency install scripts
  unless `allowScripts` allows them; the four packages that have one (`edgedriver`, `esbuild`,
  `fsevents`, `geckodriver`) are denied, as none is needed. See
  [docs/ci.md](docs/ci.md#npm-version).

## [0.1.9] - 2026-11-22

Security release: it fixes two high-severity Anvil advisories. Workspace bundles no longer write
the stored data of a dataset with `sensitive_columns` as a plaintext entry: an encrypted transfer
that includes the dataset seals it inside the encrypted vault, and a share-safe bundle leaves it
out and lists the dataset among its excluded items
([GHSA-7p29-5g2w-wwq4](https://github.com/ferrum-edge/ferrum-anvil/security/advisories/GHSA-7p29-5g2w-wwq4)).
Desktop saves that establish or change a vault-backed authority binding (creating or saving a
request, saving a workspace, folder, environment, TLS or proxy profile, or the default connection
settings) now need native OS confirmation, so a compromised renderer can no longer bind or redirect
vault-backed credentials without the user
([GHSA-qxwm-425v-8xgf](https://github.com/ferrum-edge/ferrum-anvil/security/advisories/GHSA-qxwm-425v-8xgf)).
`url` 2.5.9 fixes RUSTSEC-2026-0592. Document-level OpenAPI server variables whose names sanitize alike,
`anvil import-spec` given both a workspace and `--new-workspace`, and Workbench shortcuts pressed
right after switching tabs are fixed too. 0.1.9 keeps 0.1.8's profile database and settings
format. Anvil 0.1.8 and earlier cannot read the sealed dataset data of an encrypted transfer made by
0.1.9, so upgrade the receiving Anvil first, and `anvil import-spec` now refuses a workspace
argument passed with `--new-workspace`: read the Breaking section below and the
[upgrade guide](docs/upgrade-guide.md#019).

### Security

- Workspace bundles no longer write the stored data of a dataset with `sensitive_columns` as a
  plaintext `attachments/` entry, in either mode and even when a request uses the same file
  (#602, GHSA-7p29-5g2w-wwq4). An encrypted transfer that includes the dataset carries it inside
  the encrypted vault (a file missing on the exporting device travels without it, as before), and the import stores it while a dataset with sensitive columns in the
  receiving profile uses it (a Merge that keeps an existing dataset in place can leave it unstored,
  and the preview says so). A share-safe bundle leaves it out and lists the dataset (and any such
  request) among its excluded items; the imported dataset (and any such request) names a linked
  file to choose on the target machine. A bundle of only another workspace whose request uses the
  same file leaves it out in both modes. An Anvil without this change cannot read the sealed data:
  see the [upgrade guide](docs/upgrade-guide.md#019).
- Desktop persistence mutations (`request_create`, `request_save`, `workspace_save`, `folder_save`,
  `environment_save`, `tls_profile_save`, `proxy_profile_save`, and app default connection settings)
  now require native OS confirmation (`crate::presence`) whenever they establish or alter a
  vault-backed authority binding, including when `request_create` places a request outside an
  isolated import root where it would gain workspace-scope vault authority. Ordinary edits that do
  not establish or change a vault-backed authority binding continue without prompting (#607,
  GHSA-qxwm-425v-8xgf).
- `url` is updated to 2.5.9 for RUSTSEC-2026-0592 (stack overflow in `Url::origin()` on nested
  `blob:` URLs) (#609).

### Fixed

- Workbench keyboard shortcuts (`Cmd/Ctrl+Enter`, `Cmd/Ctrl+S`, `Cmd/Ctrl+N`, `Escape`,
  `Cmd/Ctrl+B`, `Cmd/Ctrl+L`) now stay bound to the committed render via a layout effect instead of
  re-registering the `window` listener in a passive `useEffect`, preventing a keypress right after
  opening or switching a tab from running against the previous tab's stale closure (#608).
- `anvil import-spec` refuses a workspace argument passed with `--new-workspace` as a usage error
  (exit 3), and its usage line shows the two as alternatives (`<WORKSPACE|--new-workspace>`). The
  argument was ignored and the new workspace named after the source, so later commands naming it
  failed (#603).
- Document-level OpenAPI server variables whose names sanitize to the same environment name
  (`{release-name}` and `{release_name}`) each keep their own value: the import gives each a
  distinct name (`release_name_2`, `release_name`), never naming one `baseUrl` or, for a relative
  URL, `origin`. Both used to be written as `release_name`, so a request ran against the wrong path
  (#580).

### Breaking

- `anvil import-spec` given both a workspace argument and `--new-workspace` now exits 3 (usage
  error) instead of ignoring the workspace argument (#603). Scripts must pass exactly one of the
  two.

## [0.1.8] - 2026-11-21

Security release: it fixes five Anvil advisories. The default Postman, Insomnia, cURL and HAR
import redacts URL userinfo and credential-named fields, import report messages no longer quote
source values, report pointers and imported names redact recognised credential patterns, and
share-safely and encrypted-transfer exports extract more credential-named
fields and URL credentials from the readable `workspace/objects.json` (GHSA-c236-7r9g-c9p2,
GHSA-8fmc-h49v-mh7f, GHSA-84pr-239v-mv8x). A credential in free text, such as an XML or SOAP
body or a variable not marked secret, can still be kept as written. A server under test can no longer crash Anvil with a long QUIC
close reason or a large DTLS certificate (GHSA-c825-hqr8-8gj8, GHSA-62g8-g8px-5xm3), and CLI text
and JSON output no longer pass on GitHub Actions workflow commands or terminal escapes from the
traffic. The supported Ferrum Edge release moves to v0.9.20, now the lab and new-profile default,
with a source-audited catalog of 620 outcomes and wording for the `loop_detected` gateway error
token. Earlier releases are no longer supported; the previously supported ones keep their embedded
diagnostics catalogs. A changed spec or collection can be reimported into the import it came from,
and workspaces and load datasets can be deleted. Import placeholders and reports, `anvil load run`
exit codes and CSVs, and gateway console links change incompatibly: read the Breaking section below
and the [upgrade guide](https://github.com/ferrum-edge/ferrum-anvil/blob/anvil-v0.1.8/docs/upgrade-guide.md#018) before upgrading. 0.1.7 profiles open without a
migration or enrollment, but going back is not supported: once 0.1.8 saves the app settings, 0.1.7
cannot read them, so keep a copy of each profile if you may need to downgrade.

### Added

- A weekly, non-required **Edge main drift** workflow (`.github/workflows/edge-main-drift.yml`)
  checks Anvil against unreleased Ferrum Edge `main` (ferrum-edge/ferrum-contracts#76) with three
  new ignored tests in `contracts_adoption.rs`:
  - `edge_main_vocabulary_matches_anvils_reader` compares the `X-Gateway-Error` tokens and
    `ErrorClass` labels in Edge main's `src/retry.rs` with Anvil's lookup reader and wording.
    ferrum-contracts records main's changes only in prose.
  - `contracts_main_vocabularies_match_anvil` and
    `contracts_main_diagnostic_ref_matches_anvils_reader` run the pinned parity assertions against
    ferrum-contracts `main`: every `PIN` path plus every diagnostic fixture main has. These
    assertions are now factored into `assert_vocabularies_match_anvil` and
    `assert_diagnostic_ref_contract_matches_anvils_reader`, minus the byte, PIN and provenance
    checks, and the DiagnosticFinding fixtures are enumerated from the directory.

  The workflow refuses to run when a test name no longer matches. A finding, or a check that could
  not run, opens or updates the one `edge-main-drift` issue carrying the workflow's marker, with
  the `main_branch_delta` commit and summaries, and only a clean run closes it. Pull-request and
  branch runs fail on a finding instead. Only that job holds `issues: write`, with the repository's
  own `GITHUB_TOKEN`.
- Adopt published `contracts-edge-0.9.20` (`39da322083044c2e92617209e62983c92387f0ad`)
  byte-exact. Four vendored files change: the gateway error and header vocabularies (v0.9.20
  provenance; the closed token vocabulary adds `loop_detected`, the 19 error classes and their
  mappings are unchanged), the diagnostic-ref schema (`loop_detected` in `gateway_error` and
  `detail.rejection_phase`, accepted by Anvil's reader) and the negative-expectations manifest.
  Ten new diagnostic-ref fixtures are vendored and exercised, five valid and five invalid, because
  the manifest names the invalid ones. The pinned vocabulary now covers only the 0.9.20 catalog;
  the older catalogs keep their own contracts tags.
- Add the separately source-audited Edge v0.9.20 catalog and release-asset locks at
  `e4a606a00352674daaef08636e3e359e6c48ba18` (release 432463173), selected as the lab and
  new-profile default. Hosted all-profile Lab run 41810892175 (`workflow_dispatch`,
  `profile=all`, `main` at `cfd4e196`) qualified it on all 14 profiles: macOS 558 passed /
  0 failed / 19 skipped, Ubuntu 554 passed / 0 failed / 21 skipped; the failure-matrix coverage
  now cites its macOS results. The audit also covers v0.9.17 and v0.9.19 (v0.9.16 and v0.9.18
  were tagged but never published). See `docs/audit/gateway-0.9.20-delta.md`.
- Gateway catalog 0.9.20 has 620 outcomes: the 556 of 0.9.15, less two removed, plus 66 new,
  among them the proxy hop limit 508 `{"error":"Proxy hop limit exceeded"}` and the malformed
  `X-Ferrum-Hops` 400, the backend connect timeout's 504 and the pooled connection ceiling's 503
  (both `connection_failure`), and the OIDC relying party's "state cache full" 503, which v0.9.19
  answers again. It removes `protocol.grpc.request_body_read_failed` (no emitter since v0.9.17)
  and `plugin.response_mock.status_101_non_websocket` (a 101 mock is refused at load since
  v0.9.19).
- Wording for the ninth `X-Gateway-Error` token, `ferrum.token.loop_detected`: a gateway-admission
  refusal before routing because the received `X-Ferrum-Hops` count reached the hop limit. It
  names a routing loop, a long gateway chain and a caller-supplied count as possible causes, and
  does not claim how many gateways the request passed through.
- The desktop load plan editor can delete the selected dataset (**Delete dataset…**, confirmed in
  the window). That removes its linked-file binding, and its stored file if nothing else uses it. A
  plan or scenario still naming it is refused when it runs (#530).
- Delete a workspace: **Delete this workspace…** in the workspace picker (confirmed by typing the
  workspace's name; its open sessions and requests in flight are stopped first) and `anvil workspace
  delete <workspace> --confirm-delete` (an id, or an exact name no other workspace has) (#544).
- Reimport a changed spec or collection file into the import it came from. In the desktop,
  **Reimport a changed spec…** in the workspace picker: pick the import and its new version (a
  file, or pasted text), review what changes, and apply. Requests and configuration you edited
  that changed in the source too, and what the source no longer has, are kept unless you tick
  them, and ticking asks once more before applying. The Contract view then checks the new version.
  On the CLI, `anvil reimport-spec <workspace> --file <new version>`: `--dry-run` prints the plan and
  its `plan_sha256` (`--json` for JSON; with `--plan-sha256` it checks the plan is unchanged), an
  apply needs `--plan-sha256` (refused unless the reimport still plans exactly that) or `--yes`,
  and `--overwrite`/`--delete` (with their `-scope` and `-all` forms) choose what to replace or
  delete. `--import` names the import when the workspace has several. Both use the same reviewed
  plan/apply path, and nothing is sent (#544).
- Gateway profiles: the desktop's Connection profiles dialog has **Open console** for a saved
  console link (opened read-only in the system browser by the backend), and `anvil gateway list`
  prints the link (#567).

### Security

- Import report text and imported names no longer leak a credential through the free-text
  redaction (#584, #593, #595, #596, GHSA-84pr-239v-mv8x). Report entries no longer quote source
  values at all. The redaction that remains for pointer tokens, external references, redaction
  field names and imported names fails closed: from the first credential indicator, everything to
  the end of the text becomes `<redacted>`.
  - An indicator is a credential name (possibly quoted) followed by a separator (`:`, `:=`, `=`,
    `==`, `===`, with any whitespace between them, Unicode spaces and vertical tabs included), or
    an auth scheme word (`Bearer`, `Basic`, `Token`, `Digest`, any case) followed by whitespace or
    a separator.
  - The rest is kept only when the whole of it is exactly plain `{{…}}` references holding no JWT,
    or exactly a redaction marker. Nothing in a value (a quote, an escape, punctuation, padding, a
    marker, another field) can end the redaction early, and a plain word is not kept.
  - A JWT before the first indicator, including a bare JWT pointer token, is redacted on its own.

  It stays linear. Auth placeholder names no longer carry any part of a collection, folder or
  request name, which could repeat a credential URL.
- An import's report no longer keeps the credential key or external references as written in
  memory, and debug formatting of import results, previews and imports shows neither (#596,
  GHSA-84pr-239v-mv8x).
- `chrono` is no longer a dependency (RUSTSEC-2026-0543, unmaintained), and the `deny.toml`
  ignore is removed (#576). Timestamps now use `anvil_domain::Timestamp`, built on `time` 0.3. It
  writes exactly what chrono wrote (RFC 3339 in UTC with `Z` and a 0/3/6/9-digit fraction) and reads
  everything chrono read, except years outside -9999..=9999, which Anvil never writes. chrono still
  appears in `Cargo.lock` through `serde_with`'s optional features (via `tauri-utils`) but is not
  built.
- quinn-udp is updated from 0.5.15 to 0.5.16 for RUSTSEC-2026-0538 (GHSA-6pp4-4cxf-xf88): on
  targets that read one datagram per `recvmsg` (Apple platforms without `fast-apple-datapath`,
  the BSDs, Solaris and illumos), the receive loop could spin after a truncated datagram instead
  of returning `WouldBlock`. Anvil's HTTP/3 and QUIC client sockets on macOS took that path.
- Share-safely and encrypted-transfer exports no longer keep a literal credential in the readable
  `workspace/objects.json` when it sits under a header, query parameter or form field name that
  the engine, the importer or the OAuth token request treats as a credential but the export
  sanitizer's own, narrower list did not: `Ocp-Apim-Subscription-Key`, `X-Functions-Key`, `DPoP`,
  names ending in `-key` or `_key` (`X-Master-Key`, `DD-Application-Key`, `tenant_key`), names
  containing `auth` or `access_key`, the short names `key`, `sig`, `pwd`, `pass`, `otp` and `pin`,
  the token-request fields `code`, `assertion` and `client_assertion`, and the user's extra
  redaction names. A value with literal text after a reference (`{{tenant}}-key…`), a helper
  argument (`{{$randomFrom a|b}}`) or a templated field name is extracted too. The engine, the
  importer, the OAuth token request and the export sanitizer now read one set of lists
  (`anvil_domain::credential_names`), and export extracts a literal under any of them. Such a value
  now becomes a `{{placeholder}}` the recipient fills in (share safely; different values get
  different placeholders), or travels in the encrypted vault and is restored on import (encrypted
  transfer). Treat a credential of this kind in a bundle an earlier build exported as disclosed,
  and rotate it (GHSA-8fmc-h49v-mh7f).
- The human-readable output of `anvil run` and `anvil send` (and of `anvil scenario`, `anvil
  workspace list` and `tree`, `anvil history`, `anvil mcp-discover`, `anvil workload probe`,
  `anvil load`, the import and export notes, and command errors) escapes control characters and
  bidirectional overrides in text from the collection, a spec or the traffic, as `anvil lint-spec`,
  `anvil spec-drift`, `anvil env` and `anvil gateway` already did. A server under test could
  answer with a newline and a GitHub Actions workflow command (`::error::`, `::add-mask::`,
  `::stop-commands::`) or a terminal escape sequence, and a failed JSONPath assertion printed the
  value it read as it was, so the CI log ran the command or the terminal the sequence.
- All of that text output, `lint-spec`, `spec-drift`, `env` and `gateway` included, now also
  breaks the workflow-command introducers with a visible backslash: `::` prints as `:\:` and
  `##[` as `#\#[`. Escaping control characters alone left a command that needs none: the legacy
  `##[error]` syntax, which a runner reads anywhere in a line, and a folder or scenario named
  `::error::…`, which starts the run report's first line. Text without these sequences prints
  unchanged; an IPv6 address such as `[::1]` prints as `[:\:1]`. `anvil workload probe` quotes
  the Workload API's status message and the JWT-SVID audiences (Rust Debug quoting, which escapes
  control characters but not these sequences); they go through the same escaping now.
- JSON printed to stdout (`anvil send --json`, `workload probe --json`, `jwt`, `mcp-discover
  --json`, `storage-cleanup --json`, `export --preview`, `import`, `import-spec --dry-run`,
  `load check` and `load preflight`) escapes C1 controls, line separators,
  bidirectional overrides and the `[` of `##[` as `\uXXXX`, as `lint-spec` and `spec-drift` JSON
  do (which now escape `##[` too). The parsed JSON is unchanged.
- The auth label in an execution record (`prepared.auth_label`, which `anvil send --json` prints and
  history keeps) and in the effective-request preview is redacted by secret value like the other
  request fields. It names the resolved Basic, HMAC or WS-Security username or the API key name,
  so a username or key name taken from a secret variable used to appear there in plain text. The
  preview's notes, among them "the request would not be sent", which quotes the label, and its
  lint warning are redacted as the stored record's are. A username that is not a secret is still
  shown.
- A username or API key name that took a secret variable is hidden in the auth label and in auth
  refusals (multi-auth conflicts, invalid header or cookie values) by where it came from, so a
  secret shorter than 4 characters, which exact-value redaction ignores, is not shown there
  either. The same goes for every structured place it can come back: a header name or value, a
  `Cookie` or `Set-Cookie` name, a URL path segment or query or fragment part (as written,
  percent-decoded, form-decoded or doubly encoded, in any letter case, with or without the
  whitespace around it), in the record and the preview, and the WS-Security
  username in the preview's body, which is hidden before anything else in the body is replaced,
  also when the preview's window ends inside it (its content is then withheld whole).
  A response cookie named by it is not kept in the cookie jar, so a later request does not send
  it. The whole parameter is hidden when its template adds literal text. The same value from a
  plain variable is still shown, and the request sent is unchanged.
- The effective-request preview tells a JSON body by the `Content-Type` media type
  (`application/json`, `+json`, `-json`, JSON Lines and NDJSON), not by "json" anywhere in the
  header: a SOAP 1.2 `action` naming JSON no longer makes a SOAP body previewed as JSON. A
  preview no longer shows a code point split by the end of the captured body as U+FFFD.
- When the effective-request preview cannot be prepared, its error is redacted like the stored
  record's copy of it, ignoring letter case. Under the default lint policy, an XML body refused by
  the linter used to return the parser's message, which quotes tag names, with a secret value
  still in it; a session request's refusal (a gRPC metadata key, quoted lowercased) was redacted
  only in the secret's own letter case.
- Secret values are also redacted in the other forms Anvil writes them in: Rust's string escaping,
  as a refusal quotes a header, cookie or API key name (a NUL as `\0`); XML escaping, as the
  WS-Security header writes a username (a secret username with `&` or `<` was shown in the
  preview's body); and a multipart part name, whose `"` is written as `%22`. They were already
  redacted raw, percent-encoded, as hex and JSON-escaped.
- A QUIC peer's close reason (or any TLS, HTTP or Workload API error text) of a few hundred bytes
  of non-ASCII text no longer panics Anvil when the failure is recorded: the error text is cut at
  600 bytes on a character boundary instead of inside a character. The server under test, or
  anything answering on its UDP port before the handshake completed, could end `anvil send` or
  `anvil run` with exit status 101 and no execution record, or end a load worker, for HTTP/3,
  WebSocket, SSE and gRPC over HTTP/3, and MASQUE CONNECT-UDP (GHSA-c825-hqr8-8gj8).
- A DTLS server whose leaf certificate is over 2 KiB (a long SAN list, or any blob the server or
  something answering on its UDP port sends in the unauthenticated DTLS 1.2 Certificate flight) no
  longer panics Anvil inside the DTLS library before the certificate is verified, which ended
  `anvil send` or `anvil run` with exit status 101 and no record, or a load worker. The handshake
  now offers the library a buffer that holds any certificate it can assemble. After the handshake,
  a datagram over 2 KiB is sent and received: one to send was silently never sent, and a larger
  answer was never read and blocked every later one, so the exchange recorded "no response
  observed" (`datagrams_received: 0`) although the answer had arrived (GHSA-62g8-g8px-5xm3).
- The default Postman, Insomnia, cURL and HAR import no longer keeps a literal credential as
  plaintext, and no import report or imported name shows one (GHSA-c236-7r9g-c9p2):
  - URL userinfo (`https://user:password@host/`) is found without parsing templates. When no `{{`
    (in Insomnia also no `{%` tag) comes before the end of the authority (the first `/`, `?` or `#`
    after `://`), the userinfo is everything before the authority's last `@`, so a password holding
    `@` is removed whole. A userinfo of exactly variable references (`{{user}}:{{password}}`) is
    kept as Basic auth. Anything else, a literal user name or a token alone included, becomes Basic
    auth with fresh `{{username}}` and `{{password}}` placeholders (`url_userinfo_replaced`); with
    `include_credentials`, only the password keeps the literal. This now covers Postman's string,
    raw and rebuilt URL forms and Insomnia request URLs, as it did cURL and HAR.
  - A URL with a template before the end of its authority and an `@` anywhere cannot be split safely
    and is quarantined (`url_quarantined`). By default it is not imported: the request's URL becomes
    `{{url-needs-review}}`, a reference no variable defines, and the original text is stored
    nowhere. With `include_credentials` it is kept as written. Its host never changes, and its
    request name, folder and operation key never come from its text. A URL whose whole authority is
    one reference (`{{baseUrl}}/x?email=a@b`) is kept as written.
  - Auth of the request's own (a cURL `-u`, a Postman or Insomnia auth helper) or auth explicitly
    off now wins over URL userinfo, which is dropped (`url_credentials_dropped`). cURL URL userinfo
    used to replace `-u`.
  - Postman and Insomnia OAuth 2 token and authorization URLs, and OpenAPI and Swagger OAuth flow
    URLs, follow the same rule: a userinfo that is not exactly references is removed and reported
    (`url_credentials_removed`), and an ambiguous URL is quarantined.
  - Credential-named Postman path variables and Insomnia path parameters (`:webhook_token`) become
    placeholders, and so does every value (string, number or boolean) under a credential-named
    member of an Insomnia environment array (`{"accounts": [{"api_key": "…"}]}`).
  - Whether a credential-named value is a reference to keep or a literal to redact follows the
    source's own template syntax, on import and export alike. In Postman, cURL and HAR, which never
    evaluate `{{…}}`, any brace-free name is a reference; only a dynamic helper with arguments
    (`{{$randomFrom a|b}}`) is literal. In Insomnia (Nunjucks) and on export, a reference is only an
    identifier or a dotted path of them, optionally after `_.`; a quoted string (`{{ 'key' }}`), a
    number, an operator such as `-`, a filter or a helper inside `{{…}}` is literal.
  - A placeholder the import makes never takes a name the source defines, references or derives:
    collection, folder and environment variables, `{{…}}` references (also when a JSON or YAML
    escape, shell quoting or percent-encoding hides them), path parameters and cURL `$NAME`
    variables. It takes a suffix instead (`{{password_2}}`), so a source variable can never fill a
    redacted credential. One field name still gets one placeholder across the import. (#584 then
    replaced these names with ones bound to the literal; see Breaking.)
  - A credential moved out of a query kept in the URL keeps an escaped name encoded, and its
    placeholder is named after the name as written, so escaped braces never make it read an existing
    variable.
  - Every string in the import report (messages, each pointer token, inactive settings, redactions,
    required-variable reasons, external references, and retained scripts with their metadata) and
    every imported request, folder, environment and workspace name and operation key is redacted: a
    URL userinfo that is not exactly references becomes `<redacted>`, an ambiguous URL `<url
    redacted>`, a `{{…}}` that is not a plain name `{{…}}`, and the value of a credential-named
    `name=value` or `name: value` pair, the token after `Bearer`, `Basic`, `Token` or `Digest`, and
    a JWT become `<redacted>`. cURL diagnostics no longer echo an ignored URL, a connection option's
    value (a proxy password) or the rest of the command line. (#584 then stopped quoting source
    values in report messages and dropped retained script bodies; see Breaking.)
  - Each redaction is listed in `report.redactions` unless `include_credentials` is set.
  - Before, such a password, key or token was stored in the request or shown in the report, and left
    the machine in share-safely and encrypted-transfer exports. Re-import affected collections, and
    treat a credential of this kind in a workspace, bundle or import report made by an earlier build
    as disclosed.
- Share-safely and encrypted-transfer exports no longer leave a URL credential readable in
  `workspace/objects.json` (GHSA-c236-7r9g-c9p2):
  - A URL field (`url`, or any `*_url` such as an OAuth `token_url` or `authorization_url`) whose
    userinfo is not exactly references, or whose authority mixes a template with an `@` (an import
    kept it as written), is extracted whole: the exported field reads `{{secret_url}}`
    (`{{secret_token_url}}`, …), an encrypted-transfer import restores it, and a share-safely
    recipient re-enters it.
  - A literal Basic user name whose password is empty (a token in the user name) is extracted and
    restored.
  - Free text (a body, a non-secret variable) is still exported as written, with a preview warning
    for URL userinfo that is not exactly references: any `@` after `://` is flagged, an email in a
    query included, and quotes or an embedded `://` do not end the scan. A variable whose JSON text
    holds a literal under a credential-named member is warned about too.

### Changed

- `contracts/ferrum-contracts/PIN` uses the canonical ferrum-contracts consumer format
  (`docs/consumer-pins.md`): `tag`, `commit`, then `<sha256>  <path>` rows sorted by path, so
  `grep -E '^[0-9a-f]{64}  ' PIN | sha256sum -c` checks it. `contracts_adoption.rs` now parses it
  strictly and refuses duplicate, unsorted or legacy `sha256 ` rows, a `PIN` self-row, and a
  symbolic link or other non-regular entry under the vendored tree (#591).
- Reimport keeps every filled credential with the secret it was filled for, whatever the source
  reordered, inserted, repeated or moved, with or without item ids (#584). A request imported by an
  earlier build moves to the new names and asks for its credentials again. So does every request
  after a reimport in another profile, or after a library import with no `credential_key`.
- New Ferrum gateway profiles and the lab default to Ferrum Edge v0.9.20
  (`ferrum-edge-0.9.20`); existing profiles keep the release they declare.
- `auth.browser_session_required` fires on a 401 only when every `WWW-Authenticate` challenge it
  offers is the OIDC one. From v0.9.19 a route that chains OIDC with another mechanism lists every
  challenge on each 401, a rejected API key's included, which does not mean a login is needed.
- Lab: AUTH-001 expects `WWW-Authenticate: ApiKey realm="ferrum-edge"` from v0.9.19. UP-007
  expects 504 `{"error":"Backend timeout"}` from v0.9.19 and diagnoses it as
  `upstream.connect.timeout`. UP-018's direct-H1 lane expects 503 `{"error":"Backend connection
  limit exceeded"}` with `connection_failure` from v0.9.19 and the single outcome
  `upstream.connection_limit.pooled`. MESH-008 relays to a new workload-only `tcp` port 17808
  with its own echo fixture, because v0.9.17 refuses a bare CONNECT to the HTTP port 17801. Each
  earlier release keeps its own expectations.
- Gateway catalog 0.9.20 corrections (#483): `plugin.a2a_gateway.agent_card_rewrite_failed`
  records grpc-status 13, which its gRPC binding sets itself (HTTP 200, empty body), beside the
  HTTP bindings' JSON 502. The `body_validator` and `openapi_validator` capacity refusals are split
  by side: the request side carries no `X-Gateway-Error`, and the new
  `plugin.body_validator.response_decode_capacity` and
  `plugin.openapi_validator.response_decode_capacity` carry the `backend_error` that the final
  response builder writes on their 503, so they match with `gateway.capacity.response_buffer`.
  The same refusal of a gateway-generated (plugin short-circuit) response is finalized on the
  reject path without a token: the new `gateway.capacity.synthetic_response_buffer` is its
  capacity-only diagnosis (no plugin, decompression or backend named), linked with the new
  `plugin.openapi_validator.synthetic_response_decode_capacity`, and
  `gateway.capacity.response_buffer` now covers only the backend-response form. body_validator has
  no synthetic form (synthetic gRPC and gRPC-Web bodies are not validated as HTTP responses).
  `gateway.capacity.request_decode` and `plugin.compression.decode_capacity` list each other. The
  OpenAPI parameter violation's diagnosis names the default status configuration, and four
  outcomes with an empty body are marked as catalogued for completeness (not matchable from their
  public signal). The audit now describes `shared_signal_with` as conservative candidate links
  over the matcher's fields, not a full-wire equivalence or a complete list.
- Docs: the `loop_detected` token row says only that the received hop count reached the limit;
  the mesh lab notes say the nightly runs only the v0.9.20 pin, so the pre-0.9.8 branch of
  `mesh::synthesis_refusal` is retained but unrun and v0.9.8 itself never ran (#484). The UP-018-H2
  skip text names the 0.9.19+ 503 contract test, and the failure-matrix coverage header names the
  release its recorded results ran on.
- Docs: the imported-spec drift scan reads 20 history entries per exchange asked for (10,000 at
  the default limit of 500, 20,000 at most), not always 20,000; the samples README says the
  samples are a frozen 2026-09-25 capture against v0.9.5; PROTO-004's status names the GOAWAY
  fixtures that now exist; and the v0.9.20 delta audit marks its per-area sections as pre-merge
  working notes, with the two that contradicted the outcome corrected (#545).
- The gitleaks allowlist for the soap_ws_security mechanism names covers only the 0.9.20 catalog
  and the `generic-api-key` rule.
- Diagnostics catalog version 2026.11.17-1.
- The History panel and `anvil history` decrypt each listed record once and read only the fields
  they show, instead of decrypting it again with its stored response body. The listing still
  fails on a record that does not authenticate, naming it. Two kinds of entry the History panel
  used to leave out (and `anvil history` failed on) are now listed, and fail only when opened:
  one whose stored response body no longer opens, and an authentic record whose listed fields
  decode but whose other fields do not. No storage format change.
- A complete 2xx response body over the 256 KiB the diagnosis inspects is no longer an application
  `success` when it could hide a fault. A SOAP envelope that large (in any response), the response
  to a request with a SOAP or GraphQL body, and an MCP operation's JSON-RPC response now give
  `not_evaluated` (for SOAP and GraphQL requests, "not determined") with a `partial_visibility`
  warning. Large plain JSON, files and other XML are still judged by their status. Load runs count
  such SOAP and GraphQL units as `application.not_determined_from_body` (#510).
- Rulesets refuse the rule key `recommended` as unknown. It was accepted but had no effect, so a
  ported Spectral rule marked `recommended: false` still ran (#520).
- With unsaved edits, the Runner's Run saves the shown run options before running, as the load
  editor's Run… does. Previously it ran the stored options (#518).
- A drop on a request row in the request tree files the dragged node in that request's folder.
  Previously the drop fell through to the sidebar and moved the node to the end of the root (#517).
- `anvil load run` returns exit code 2 whenever a unit failed an assertion, and 1 only otherwise (a
  transport failure, timeout or application failure, or a partial or unfinished run), the same order
  as `anvil send` and `anvil run`. Before, 1 took precedence over 2. `docs/load.md` lists the exit
  codes (#528).
- Recording a send skips the history-retention scan and blob sweep when no record is too old and all
  fit the size budget. Opening a profile releases history bodies that no record uses (#531).
- Request-context checks decrypt a queried kind's objects only when one of them changed since the
  context was built, and then once per check instead of twice per query. Folder runs no longer
  decrypt the workspace once per folder (#531).
- Collection runs scrub remembered sensitive values from a response body in one pass instead of one
  pass per value. Overlapping values are now redacted as one span (#532).
- Reimport scope diffs and applying a scope plan look units, environments, folders and variables up
  by key instead of scanning lists (#532).
- The worker → controller `error` message carries the refusal kind (`WorkerMessage::Error { error:
  WorkerError }`) (#537).
- The AUTH-X04/X05, AUTH-017 and 425 diagnostics regression tests run against every embedded Ferrum
  catalog, not only 0.9.5/0.9.7 (#540).
- `docs/completion-report.md` dates its source and website rows 2026-11-10 (#545).
- Import placeholders and report text (#575, #583): a credential placeholder whose natural name the
  source already uses gets a suffix (`{{password_2}}`); an ambiguous request URL imports as
  `{{url-needs-review}}` (with `{{url-needs-review_2}}` when the source uses that name, a
  `:url-needs-review` path segment included); and report messages, pointers, retained scripts and
  imported names show `<redacted>`, `<url redacted>` or `{{…}}` where the source had credential
  material. A changed pointer token carries a `#` and a digest of the original. See the Security
  entries. #584 then replaced the placeholder names with literal-bound ones and made the report
  messages and retained-script entries structured (see Breaking).

### Removed

- Ferrum Edge v0.9.5, v0.9.7, v0.9.8, v0.9.9, v0.9.10, v0.9.11, v0.9.14 and v0.9.15 are no
  longer supported: v0.9.20 is the only supported release. Their lab locks
  (`lab/gateway/releases/`) are removed, so `anvil-lab --release` refuses them, and the nightly
  lab runs only the default pin. Their diagnostics catalogs stay embedded, so profiles and
  imports that name them keep their diagnoses.
- The vendored dimpl (`vendor/dimpl-0.8.0-empty-ca`): Anvil uses dimpl from crates.io again
  (0.9.0 since #482). That copy accepted the empty `certificate_authorities` list that Ferrum Edge DTLS 1.3
  listeners requiring client certificates sent before v0.9.20 (ferrum-edge/ferrum-edge#7001).
  Against those releases, DTLS 1.3 with a client certificate now times out again
  (`client.dtls.handshake_timeout`) without presenting the identity; DTLS 1.2, and listeners
  that do not request a certificate, are unaffected. `dtls_edge_interop.rs` now runs Anvil's
  client against a DTLS 1.3 listener that omits the extension, as v0.9.20 does, and the
  `dimpl-edge` (0.6.1) test dependency is gone.
- The lock policy's `clear_clipboard_on_lock` and `run_policy` settings and the `autosave` app
  setting, which nothing read. Turning off clipboard clearing is no longer reported or confirmed as
  weakening the lock policy. Locking never cleared the clipboard, and the storage docs now say so.
  Stored settings that carry the fields still open (#529).
- `App::run_dataset`, `App::export`, `App::export_preview`, `App::import`,
  `App::create_environment`, `App::save_folder`, `App::release_attachment`, `App::worker_job`,
  `App::oauth_sign_in`, `LoadRunGuard::is_stopped`, `anvil_portability::bundle::prepare` and
  `anvil_portability::bundle::preview`, which only tests called; use `export_with_standards`,
  `export_preview_with_standards`, `import_approved`, `save_environment`, `save_folder_in_place`,
  `worker_job_with_authority`, `build_context_off_runtime` + `oauth_sign_in_with` and the
  `*_redacting` bundle functions. `bundle::write` stays: the bundle resource qualification also
  builds its harness against released snapshots that have only that entry point (#534).
- Lab: the scenario branches, helpers (`release_at_least`, `release_from_through_pin`) and
  early-data relay settle time for retired Ferrum Edge releases (v0.9.5–v0.9.15); the lab expects
  v0.9.20's signals only (#540).
- The unused `search` and `drift_revise` IPC commands (and `App::search`). The sidebar filters the
  tree itself, and saving a revised description uses `drift_revise_exact` (#544).
- `scripts/cli-vertical-slice.sh`, `apps/desktop/assets/icon-source.png` and the twelve application
  icons not in `bundle.icon` (`64x64.png`, `icon.png`, `StoreLogo.png`, the `Square*Logo.png` set)
  (#546).

### Fixed

- Workspace bundle export previews list every JWT-SVID token-file path (`file` source) the exported
  workspaces, folders and requests name, nested multi-auth sets included, and every linked-file or
  token-file path only a saved request revision names. The manifest's device bindings note that
  token-file paths are this machine's, and opening such a bundle lists them in a warning. They
  were exported with no listing or note (#590).
- Spec drift attributes traffic to the declared path whose empty segments match the request's
  (`GET /items/` to `/items/`, `GET /a//b` to `/a//b`) when the description declares both that
  path and one without them. Matching dropped empty segments, so the other operation took the
  calls, coverage and status findings (#581).
- An MCP request's protocol tag in the sidebar and tab bar uses the protocol colour of the
  other non-HTTP requests instead of the `GET` colour.
- HTTP/3 requests, WebSocket over HTTP/3, SSE over HTTP/3, gRPC over HTTP/3 and MASQUE CONNECT-UDP
  no longer send `Proxy-Connection`, a `TE` other than `trailers`, or a field a `Connection` value
  names. RFC 9114 makes such a request malformed, so the server reset the stream where the same
  request over HTTP/2 succeeded. Every HTTP/2 and HTTP/3 builder now applies one rule, the one
  hyper applies on HTTP/2, and the effective-request preview of WebSocket, SSE and gRPC sessions
  over HTTP/2 or HTTP/3 no longer lists those fields. Where ALPN or an HTTP/3 fallback picks the
  version when the request is sent, the preview keeps showing them and a note names the ones HTTP/2
  and HTTP/3 leave out (#499).
- An HBONE `CONNECT` refusal whose body the endpoint held open or trickled past the total deadline,
  or that was canceled while the body was read, keeps its evidence: the endpoint's status, response
  headers and the body captured so far stay in the tunnel record, and `hbone.tunnel_refused` (or
  `hbone.tunnel_unavailable`) still reports the refusal. The attempt ends as `total_timeout` in
  `proxy_tunnel` (`deadline_ms` = `total_ms`) or as `canceled`, as MASQUE and WebSocket refusals do.
  The refusal used to be lost: the attempt reported a generic connection-setup timeout. This
  covers the byte-stream tunnel and the UDP datagram tunnel (#500).
- The lock screen no longer gets stuck on "Set a new passphrase" when an idle or sleep lock lands
  after a recovery-key unlock: any lock returns to the unlock form, and so does "Not now" when the
  profile locked meanwhile. A new profile's one-time recovery key is shown even if the form was
  switched while the profile was created, and after a lock the "continue" button leads to
  unlocking the new profile. A lock after a failed integrity check is now announced at once and
  shown as such ("a stored record failed its integrity check") instead of "manually" or
  "inactivity".
- Cmd/Ctrl+Enter no longer sends a request beside the tab's open WebSocket, SSE or gRPC session
  (the Send button was already disabled).
- A WebSocket canceled, or reaching its total deadline, while waiting for the peer's answer to its
  Close frame no longer tries to write a second Close: the connection is not reset, the transcript
  has no false "Close frame could not be written" note, and the recorded close code is the one sent
  (not 1001).
- An interactive SSE stream closed while it waited to reconnect sends no further request; a
  cancel or deadline in that wait records who ended the stream.
- A MASQUE CONNECT-UDP exchange canceled or timed out while the tunnel was not taking a datagram
  records who closed the tunnel instead of "not closed".
- Deleting a workspace while its stopped load run is still draining kills the worker at once, as
  a delete does for a running load run.
- Workspace, environment and `anvil gateway` profile names match with one case rule, Unicode
  lowercase, so `Café` now names a workspace or environment called `CAFÉ` (workspaces and
  environments used to ignore ASCII case only). `anvil env create` refuses a name that matches an
  existing environment's by the same rule. An id still wins over another item's name (#471).
- The desktop Connection profiles dialog waits for the request settings' copy of the profiles to
  refresh after a save or a gateway removal, and reports it when that fails, instead of leaving the
  removed gateway offered with an unhandled error. A profile re-created under the id of one removed
  in the open dialog, there or elsewhere, is listed by the next read of the list (#471).
- A request, folder or workspace setting that names a removed Ferrum gateway profile shows it as
  "removed profile" with **Clear**, instead of an empty select. Until the workspace's profiles
  have been read, the id is shown as it is (#471).
- Escape and Cmd/Ctrl+Enter in a dialog a view opened itself (for example the JWT inspector) no
  longer also cancel or send the request in the active tab; Cmd/Ctrl+L still locks (#471).
- `scripts/release-check.sh` now fails the dependency-graph check when `anvil-identity`'s
  CI-only `mock-provider` feature is in the release graph, as ADR 0009 and `docs/identity.md`
  already said it did. The unused `anvil_identity::MOCK_PROVIDER_COMPILED` constant those
  documents named is removed (#525).
- `anvil scenario create` no longer saves the scenario before checking the rest of the command.
  A `--sensitive-column` without `--dataset`, an unreadable, malformed or unrecognised dataset
  file, or too many `--iterations` used to leave a trusted scenario without the requested
  settings, and re-running the corrected command then made the name ambiguous. The command now
  checks everything first and saves the complete scenario once; a dataset stored for a scenario
  that is then refused is removed again (#527).
- `anvil profile rotate-key` and `anvil profile enroll-policy` refuse an empty or missing stdin
  line for the current recovery key (`--recovery-key-stdin`), the new passphrase and the
  recovery key acknowledgment with "provide the … on stdin", before anything is generated. An
  empty new-passphrase line used to be taken as an empty passphrase. The code also named
  `ANVIL_RECOVERY_KEY` and `ANVIL_NEW_PASSPHRASE` as fallbacks it never read; those names are
  gone (stdin is the only source, as documented) (#528).
- Deleting a request, folder, dataset or workspace now also deletes this device's linked-file
  bindings for the requests and datasets it deletes, in the same transaction. They used to stay
  in the vault for good, and a request a reimport brought back under its old id could pick up
  the old binding without the file being chosen again (#530).
- Clearing history (all of it or a workspace's) and deleting a workspace now also delete the
  stored response bodies no remaining history record uses, in the same transaction. They used to
  stay encrypted in `anvil.db` until a later recorded send ran retention, and for good once
  history was turned off. Stored attachments are not affected (#530).
- A DNS override that leaves no address to dial (an empty address list, or only IPv4 addresses
  under `ipv6_only` and the reverse) fails the DNS phase as `dns_no_records`, naming
  `settings.dns_overrides`. HTTP/3, WebSocket, SSE and gRPC over HTTP/3 and MASQUE used to panic
  (exit status 101 and no record), and TCP reported a connect timeout although nothing was dialled
  (#509).
- cURL and HAR import read URL userinfo only inside the authority, which ends at the first `/`,
  `?` or `#`. `curl 'https://api.example.com?email=a@b.com'` used to import as a request to
  `https://b.com` with Basic auth for the user `api.example.com?email=a` (#511).
- The desktop response Body tab opens each result in a view its body has (Pretty, Raw or Hex).
  Switching between request tabs used to keep the previous result's mode, so an image after a
  JSON response, or the reverse, showed an empty body until a mode button was clicked (#512).
- Cmd/Ctrl+Enter, Cmd/Ctrl+S, Cmd/Ctrl+N and Escape act only while the desktop Requests view is
  shown. In the Runner, Load tests or Contract view they used to send, save or cancel the hidden
  active request tab, or create a "New request". Cmd/Ctrl+B and Cmd/Ctrl+L still work in every
  view (#513).
- Desktop list fields keep the text as typed, so a second item can be entered from the keyboard:
  JWT-SVID audiences, WebSocket subprotocols and messages, gRPC messages, the "Status is one of"
  assertion, a TLS profile's "Present only to these hosts", gateway frontend hosts, HBONE extra
  CONNECT headers and the redaction names in Settings. Each keystroke used to render the list
  back, which dropped the separator or empty line just typed (`200, 404` became `200404`, and
  `X-Foo: bar` became the header `X` with the value `-Foo: bar`). The load plan's number fields
  keep a decimal point and an emptied field while typing, so "Max failures (%)" accepts `12.5`
  (#514).
- A desktop load plan whose delete the backend refuses (a locked profile, a storage error) stays
  open with its unsaved edits and shows why. It used to close and drop the unsaved draft while the
  plan stayed in the list. The export dialog clears an earlier preview's error when the options
  change, and shows only the preview for the options now chosen, not a slower earlier one (#515).
- The desktop Body tab shows a body that is not UTF-8 as binary (hex) instead of as text with its
  last three bytes missing, and a text body over the 2 MiB display cap stays text when the cap cuts
  a multi-byte character, instead of turning into a hex dump (#516).
- Enter, F2, Delete or Backspace on a sidebar row's Rename, Duplicate, Folder settings or Delete
  button no longer also opens, toggles, renames or deletes the row, and opening a request twice
  while it is read opens one tab (#517).
- Switching a PROXY protocol header from v2 to v1 in the desktop editor drops the v2 LOCAL command
  and TLVs, which v1 does not show and the engine refuses, instead of keeping a header that could
  not be sent (#518).
- Contract drift judges the latency and size budgets of an operation that several paths share
  through one Path Item (`$ref`) on the calls to all of those paths, once. The finding and its
  "Raise the budget" suggestion used to describe only the last such path in the document, even an
  uncalled one: "in 0 call(s) (largest 0 bytes)", with a patch lowering the budget to 1 byte (#519).
- `anvil lint-spec` checks every path that shares a Path Item (`$ref`) with another, so
  `path-trailing-slash` and `path-no-query-string` no longer see only the first such path, and
  checks an operation's own `servers` (`server-https`), as `docs/contract.md` lists them. A string
  example under `text/json` is checked as a JSON value, as drift reads that media type, instead of
  being skipped. A rule turned off (`severity: off`) still has its `description`, `message`,
  `how_to_fix` and `docs_url` type-checked (#520).
- An HTTP/3 request, and gRPC over HTTP/3, ends at the attempt's total deadline (`total_ms`) while
  its QUIC connection is set up, while the request is written and while a 0-RTT handshake
  completes, as `total_timeout`, as HTTP/1.1 and HTTP/2 do. With `total_ms: 5000` an HTTP/3
  attempt to a UDP port that never answers used to end after the handshake deadline (about 10 s)
  as `quic_handshake_timeout`, and a stalled upload after the write deadline (#521).
- Session transcripts no longer drop send failures: a UDP datagram the OS refused to send (on the
  retry after an ICMP port-unreachable, or from an interactive Send) and an interactive DTLS
  datagram DTLS could not send are noted as "datagram not sent"; a TLS alert that ends an
  interactive raw TLS write (a post-handshake mTLS rejection) is classified by the alert, as on the
  scripted path; and a WebSocket Pong whose write failed is no longer recorded as sent, and ends the
  session as a failed send does. UDP through an HBONE or MASQUE tunnel counts echoed datagrams
  as direct UDP does, so a load run's `echoed_payloads` is no longer 0 through a tunnel (#522).
- A JWT auth profile whose `expires_in_secs` or `not_before_offset_secs` puts `exp` or `nbf` out of
  range is refused ("JWT expires-in offset is out of range") instead of panicking in a debug build
  or wrapping to an already-expired token in a release build. A JWT-SVID whose `exp` is far out of
  range fails its expiry check instead of wrapping into a pass, and its cache refresh time no longer
  overflows (#523).
- A URL without a scheme that carries a URL in its query
  (`localhost:8080/cb?next=https://example.com`) gets the inferred `http://` instead of failing
  with "scheme 'localhost:8080/cb?next=https' is not supported": only a leading `scheme://` is a
  scheme, in request preparation and in the load and OAuth worker preflights' origin split. A
  `tls://` TCP session or a UDP/DTLS session with the early-data setting on now notes that 0-RTT
  is not used for sessions, as WebSocket, SSE and gRPC sessions do (#524).
- A bundle import lists every vault secret the bundle leaves behind, as a full backup's restore
  does: a proxy profile's password, an integration's credentials and the secrets of datasets,
  scenarios and load plans were missing from the list (#535).
- An export with history that has more than 1,000 records for a workspace lists the older ones
  among its excluded items instead of leaving them out silently (#535).
- A send whose stored attachment no longer opens fails with the storage error, and an integrity
  failure locks the profile as other context reads do; it used to report the file as missing
  from the workspace (#536).
- A load run's confirmation lists each destination once, in the order the plan first reaches
  it; a destination that recurred after another step's was listed again (#536).
- Export and full-backup passphrases need 8 characters, as their messages say, not 8 bytes (#536).
- A load plan whose chain has more than 64 steps is refused when it is saved; it used to save and
  be refused only when run (#537).
- The load report's timeline table shows "—" for the p50 and p99 of a second with no successful
  unit, as the chart and the summary tiles do, instead of "0 µs" (#537).
- cURL import: `--max-redirs -1` (curl's "unlimited") follows up to 255 redirects, with a
  `curl_unlimited_redirects` warning; it was imported as "follow at most 0 redirects" (#538).
- OpenAPI import: a request body declared only as a media range (`*/*`, `text/*`, `application/*`,
  or Swagger 2.0 `consumes: ["*/*"]`) no longer sends the range as its `Content-Type`; the body's
  own type applies (`application/json` for a generated JSON body) (#538).
- WSDL import: integer and decimal facets bound the sample outside the default sample range
  (`minInclusive=-100 maxInclusive=-1` on `xsd:int` gave `1`), a lone `maxInclusive` included, and
  facets no value of the type satisfies are reported as `contradictory_schema` (#538).
- With send anyway, GraphQL variables that are not valid JSON are reported as a `lint_bypassed`
  warning ("…; the request was sent without variables") instead of being dropped silently (#524).
- Contract drift merges the undeclared status, media type, query parameter and request type
  observations of every path that shares a Path Item into one suggestion. Previously the last path's
  inferred body replaced the others' (#519).
- History rows without an HTTP status (TCP/UDP sessions, transport failures) are shown in the error
  colour only when the exchange failed. The history listing now carries each record's transport and
  application outcome (#517).
- The desktop app reports backend refusals that about 40 actions and loaders ignored. Affected:
  reports, Settings, folder settings, environments, profiles, scenarios, OAuth sign-out, DPoP key
  generation, Store in vault, the file and certificate pickers, and the Workbench tree, history and
  list refreshes. Before, these showed nothing or stayed "Loading…" forever. A refused environment
  or scenario delete keeps the item open (#515).
- A PKCS#12 import that was stored just before the profile locked is no longer reported as `LOCKED`,
  so picking the file again after unlocking no longer stores a second copy. Like the private-key
  import, the write is fenced inside the vault transaction (#515).
- MCP executions no longer redact findings and inferred notes a second time after the full metadata
  pass (#526).
- A share-safely export, and its preview, lists each vault secret it leaves out by label (`secret
  'label' (id)`), never its value; the list was always empty (#534).
- An import, full-backup restore, spec import or spec reimport that its checks refuse no longer
  leaves a `VACUUM INTO` checkpoint of the whole database behind; a committed one keeps its
  checkpoint (#536).
- A load run the worker refuses reaches the app with its own kind and message (no doubled "invalid
  load plan:" prefix; a LOAD-013 refusal stays typed; a host/worker mismatch reads "worker protocol:
  …") (#537).
- The load report's WebSocket close table is bounded: codes outside 1000–4999, and any past the
  first 16 distinct ones, are counted under "other" (code 0), so a peer cannot grow it with a code
  per session (#537).
- The load timeline CSV leaves `success_p50_us`/`success_p99_us` empty for a second with no
  successful unit instead of writing 0 (#537).
- cURL import never takes an option's value for the URL: about 80 more value-taking curl options
  (`--unix-socket`, `--retry-max-time`, `--proxy-header`, `--tls-max`, `-K`/`--config`, `--noproxy`,
  …) are skipped with their value and reported, and a bare word after an unknown option is taken as
  its value when a URL follows (#538).
- `plugin.trigger.query_semicolon_refused` (Ferrum Edge 0.9.20 catalog) is addressed to the caller;
  its owner was misspelled `client` and read as unknown (#539).
- PROXY-protocol header findings (`protocol.proxy_header`) report rule version 2, the version that
  covers HTTP-family connections (#539).
- Ferrum catalog outcomes of the `generic`, `l4`, `proxy` and `size_limit` families get their own
  titles instead of "Ferrum Edge outcome" (#539).
- Lab: PROTO-002, PROTO-014, PROTO-016 and PROTO-019 ground-truth checks only count fixture traffic
  from their own run (#542).
- HTTP/3 responses keep bytes the server already sent when it closes the connection before ending
  the stream. The vendored h3 now delivers buffered frames and body before it reports the connection
  error (ferrum-edge's h3 patch 001). Trailers that arrive before a late end of stream (FIN) are
  recorded when the body idle deadline, the total deadline or a cancel ends the wait, instead of
  being dropped (patch 003). A gRPC call over HTTP/3 keeps the status in those trailers, and its
  deadline failure no longer says the status is unknown when one was received (#547).
- Tests that claimed more than they checked: which secrets a context looks up when it is built (the
  selected proxy profile's password only; an OAuth client secret or vault variable only for a fixed
  endpoint that passes its policy) is now tested directly, and the AUTH-002 redaction test checks
  the literal password it plants (#543).
- `anvil load run` decides its exit code from the send (unit) ledger, so a chain whose step failed
  an assertion exits 2 even when a later step timed out or failed at transport; the summary line is
  labelled `iterations` and a `sends:` line reports the unit counts, assertion failures included
  (#565).
- Load reports no longer show unmeasured values as 0 µs: the summary CSV leaves an empty latency
  distribution's values (and `timeouts_censored,elapsed_max_us` without timeouts) empty, and closed
  and iteration runs export empty start-lag cells, with "not measured" in the HTML report and the
  desktop (#566).
- Failure lab: the policy profile no longer sets `ip_restriction` `mode`, and `lint-profiles.rb`
  refuses `hmac_auth.allow_unsafe_replayable_v1`, `ip_restriction.mode` and
  `jwks_auth.providers[].audience`, which Ferrum Edge after v0.9.20 rejects;
  `discovery.hide_denied_items` is allowed only while the lab runs v0.9.20, where the mcp profile
  still needs it (#569).
- gRPC and gRPC-Web diagnostics: a status with no message before it no longer names the API owner;
  Ferrum Edge's message-less gRPC outcomes are listed as candidates (`ferrum.grpc_status_outcomes`);
  the marker rules judge the response shape (a token on a gRPC request's 4xx or beside grpc-status 0
  is inconsistent, an unmarked 5xx is reported, and `overload`/`config_stale` count on a gRPC error
  only over HTTP/3); the diagnostic reference lookup reads trailers; and the catalogs give
  `plugin.grpc_web.invalid_request` its real grpc-status 3 (#570).
- In a query kept in the URL as written (one with a bare `flag` segment, one whose escapes would
  decode into a `{{reference}}`, or one written into an Insomnia URL), a credential-named
  `name=value` pair is now a sensitive parameter. Before, its placeholder was written into the URL
  text, where a supplied value was sent unencoded (an `&` in it added a parameter), and a literal
  kept with `include_credentials` was neither marked sensitive nor extracted on export.
- A Postman `query` list value or Insomnia parameter with percent escapes was stored as written and
  encoded again when sent, so `redirect_uri=https%3A%2F%2F…` went out as `%253A…` (#563):
  - It is now stored decoded when encoding the decoded text gives back exactly the source and
    decoding adds no `{{reference}}`.
  - Any other value with escapes is kept as written and reported (`query_value_not_decoded`).
  - For a cURL, HAR or Postman raw URL query, a `+` (sent as `%2B` where the source sends `+`) and
    an escape that is not UTF-8 (replaced by U+FFFD) are now reported (`query_plus_sent_encoded`,
    `query_not_utf8`).
  - A URL query whose decoding would make or change a `{{reference}}` stays in the URL as written.
- A cURL command whose data is read from a file (`-d @order.json`, `--json @order.json`,
  `--data-urlencode comment@notes.txt`) imports as POST, as curl sends it, instead of GET. The file
  is still not read (`curl_data_file`); `-G`, `-I` and an explicit `-X` keep precedence (#564).

### Breaking

- Import report text and imported names with a credential indicator are redacted to the
  end of the text, not just to the end of the value (#595, GHSA-84pr-239v-mv8x). Over-redaction is
  the price: an imported name such as `Basic auth` becomes `Basic <redacted>`, and `auth: none`
  becomes `auth: <redacted>`. An operation key or external reference that redaction changes now
  ends in a keyed digest (`#<16 hex digits>`), so distinct ones never merge. Requests imported by
  an earlier build whose operation keys held a credential indicator get new keys on reimport: they
  show as removed and added.
- Import reports are structured (#584). Messages, required-variable reasons and
  inactive-setting values are the importer's own words plus the counts and limits it computed. They
  never quote a source value: no option, header or setting name, media type, body mode, auth type,
  grant, resource type, template, version, scheme, `$ref`, pattern, constraint, default, location or
  URL. The entry's pointer locates what it is about, and codes and pointers are unchanged (apart from
  the pointer-token redaction described under Security). A
  callback's inactive-setting value is now a count of its URL expressions. `report.scripts[]` no
  longer carries the script body (`source`) or the owner's name. It has `owner` (`collection`,
  `folder`, `request`, `test_suite`), `event` and `language` from a fixed vocabulary (`other`
  otherwise), `bytes` and `lines`.
- Every placeholder an import makes for a redacted credential literal is bound to the literal it
  replaced (#584). A credential the source never supplied, such as an OpenAPI or Swagger security
  scheme's key, keeps its scheme-derived variable name.
  Sensitive header, query, form, body, path and environment values import as `{{secret_<16 hex
  digits>}}` instead of a name taken from the field (`{{Authorization}}`, `{{api_key}}`, `{{pin}}`,
  `_2`, …). Postman and Insomnia auth secrets, URL userinfo (every importer) and cURL `-u` /
  `--oauth2-bearer` import as `{{auth_<16 hex digits>_<field>}}` instead of `{{<owner
  name>_password}}`, `{{username}}` and `{{password}}`. Quarantined URLs import as `{{url_<16 hex
  digits>}}` instead of `{{url-needs-review}}`. The digits are the start of HMAC-SHA256 over the
  kind, the field and the literal, keyed by a key derived from the profile's data key. That key is
  never stored in workspace files or exports. The same secret in the same field shares one variable
  across the import and every reimport while the credential key stays the same (the same
  profile and data key); a changed secret gets a new variable to fill in. Empty
  secrets are left empty. `ImportResult::credential_names` lists the names the import made. A
  secret variable definition keeps its own name: its literal is dropped and the variable is listed
  as required.
- Importing a source that itself uses a variable or reference named `auth_`, `secret_` or
  `url_` followed by 16 hex digits now fails with an invalid-document error asking to rename it
  (#584).
- A gateway profile's console link must be an absolute `https` or `http` URL with a host
  and no user name or password; any other link is refused when the profile is saved (#567).
- `anvil load run` can now exit 2 where it exited 1 (chained plans), and the summary CSV
  writes empty cells instead of `0` for unmeasured values (#565, #566).
- Ferrum Edge v0.9.20 is the only supported release (#481). `anvil-lab --release` refuses v0.9.5
  to v0.9.15. With the vendored dimpl gone, DTLS 1.3 with a client certificate fails again against
  an Edge listener older than v0.9.20 that requests one (it sends an empty
  `certificate_authorities` list): the handshake times out (`client.dtls.handshake_timeout`)
  without presenting the identity. Profiles and imports that name an earlier release with an
  embedded catalog (v0.9.5, v0.9.7 to v0.9.11, v0.9.14, v0.9.15) keep its diagnoses. See Removed
  in the CHANGELOG.

## [0.1.7] - 2026-11-03

Hardening release: the Linux AppImage no longer shows a blank window on hosts whose Mesa needs a
newer `libwayland-client` (Ubuntu 26.04), rustls, rustls-webpki, zip and ctutils are updated for
published advisories, JWT and DTLS signing move to AWS-LC, a collection run no longer sends a vault
secret in place of an ordinary variable, `anvil send --trust-ferrum` no longer saves a trusted
gateway profile without saying so, `anvil env` fills in imported variables from the command line,
and saved Ferrum gateway profiles can be listed and removed. Each existing profile must be enrolled
before first use: enrollment rotates its data key, needs a new passphrase and recovery key, and
moves the profile to database schema 6, which earlier builds cannot open. Linux installers now
target Ubuntu 26.04, and Windows 7 is no longer supported. Read the Breaking section below and the
[upgrade guide](https://github.com/ferrum-edge/ferrum-anvil/blob/anvil-v0.1.7/docs/upgrade-guide.md#017) before upgrading. The `anvil-v0.1.6` tag was never
released (its release run failed before a draft was made), so 0.1.7 is the first release with these
changes.

### Added

- Ferrum gateway profiles can be removed. `anvil gateway list WORKSPACE`
  lists a workspace's profiles, `anvil gateway remove WORKSPACE PROFILE`
  removes one (by id, or by a name no other profile has), and the desktop
  app's Connection profiles dialog has **Remove gateway** on a saved profile.
  A send to the removed profile's hosts is no longer trusted as a Ferrum
  gateway unless another profile matches them. Use it to remove a
  "Ferrum gateway HOST" profile that `anvil send --trust-ferrum HOST` saved
  before it stopped saving one (see Security).
- `anvil env` lists, shows and edits a workspace's environments from the
  command line (`list`, `show`, `create`, `use`, `set`, `unset`), so the
  variables an import asks for can be filled in without the desktop app.
  `anvil env set NAME --secret` reads the value from stdin or a process
  environment variable, never from an argument, and keeps it in the vault;
  a secret is never made plain. `anvil import-spec`
  now names the workspace and the environments it brought and prints the
  `anvil env set` command for each variable to fill in.

### Security

- `anvil send --trust-ferrum HOST` trusts `HOST` as a Ferrum gateway for that
  send only. It used to save a "Ferrum gateway HOST" profile in the workspace
  without saying so, so every later send, `anvil run` and export trusted the
  host as well, though the flag's help said "for this send". Pass the new
  `--save-trust` with `--trust-ferrum` to save the profile on purpose; Anvil
  then says it saved it, and saves nothing when the send fails before anything
  is sent or never reaches the host. When a saved profile already covers the
  host on every port (as the engine matches hosts, wildcards and case
  included), the flag adds nothing and the saved profiles apply as without it;
  one bound to another port no longer silently cancels the flag. Profiles the
  old behavior saved stay in their workspace and are still trusted until
  removed.
- rustls is updated to 0.23.46 for RUSTSEC-2026-0346, -0347, -0348 and -0349
  (client session `Debug` output, data buffered across an ECH rejection,
  pre-authentication Brotli certificate decompression and a key-exchange
  downgrade).
- rustls-webpki is updated to 0.103.16 and webpki-root-certs to 1.0.10 for
  RUSTSEC-2026-0382 and -0383 (paths through, and the root of, the distrusted
  emSign CA, whose private keys are public). RUSTSEC-2026-0381 is the same
  issue in `webpki-roots`, which Anvil does not build (#433).
- ctutils is updated to 0.4.6 for RUSTSEC-2026-0385 (constant-time `Choice`
  helpers could compile to branches on secret values) (#433).
- zip is updated from 8.6.0 to 9.2.0 for RUSTSEC-2026-0367, -0368 and -0369 (extraction
  preserving SUID/SGID bits and symlink targets escaping the destination).
- The in-app updater (`tauri-plugin-updater`) is updated from 2.12.0 to
  2.14.1, its first release on `zip` 9 (it shares Anvil's `zip` 9.2.0). This
  removes the `zip` 4.6.1 copy that updater 2.12.0 held (GHSA-m665-v7pm-7grj,
  a header parser differential that can overwrite files on extraction;
  GHSA-q7v9-x93c-xqv3, unbounded symlink targets; GHSA-8hxf-qr8p-62x4, an AES
  authentication bypass on a truncated entry) and the three `deny.toml`
  ignores (RUSTSEC-2026-0367, -0368 and -0369) that covered it. In-app
  installs still download the whole update and verify its minisign
  signature, and the version it was signed for (`requireSignedVersion`),
  before anything is extracted or installed; signature errors read as
  before. The plugin needs Tauri 2.12, so the desktop app moves to Tauri 2.12
  (see Changed).
- JWT signing (`jsonwebtoken`) and DTLS (`dimpl`) now use their AWS-LC
  backends instead of the RustCrypto ones. This removes `crypto-bigint`
  0.5.5 (RUSTSEC-2026-0387: operations meant to be constant-time could branch
  on secret values) and `rsa` 0.9.10 (RUSTSEC-2023-0071, Marvin timing side
  channel). Both were on the paths that sign ES256/RS256 JWTs, DPoP proofs
  and DTLS handshakes with your keys. The `rsa` ignore in `deny.toml` is
  removed, and `crypto-bigint` 0.7 is updated to 0.7.10 for the same
  advisory. Behavior changes:
  - RSA keys must be 2048–8192 bits for both signing and verification; see
    Breaking.
  - ES256 signatures are randomized rather than RFC 6979 deterministic; both
    are valid ES256.
  - DTLS handshake signatures use each key's native hash only (P-256 with
    SHA-256, P-384 with SHA-384). Anvil's client already signed that way. The
    DTLS 1.2 fixture server can no longer sign P-256 with SHA-384 or P-384
    with SHA-256. Peer signatures are still verified with all four
    combinations.
  - Building now compiles AWS-LC (C) through `aws-lc-sys`. Every crate that
    reaches it selects `aws-lc-rs/prebuilt-nasm`, so Windows x86_64 needs no
    NASM install.
- A collection run no longer sends a vault secret in place of an ordinary
  variable (#362). When a sensitive extraction over 64 KiB removed a variable
  from later steps, a context with OAuth enabled kept its vault references by
  the original layer and entry positions, so removing an earlier vault
  variable could make an ordinary `{{label}}` resolve to that secret and send
  it without its sensitivity metadata. Surviving variables now keep their own
  vault identity when others are removed.
- The desktop E2E toolchain (WebdriverIO, Mocha, archiver) now resolves
  minimatch 11.0.3 for GHSA-g3hv-75wg-m249 and glob 14.0.3 for
  GHSA-3g3m-2fjr-6pw4, through nested npm overrides; glob 10/13 cannot use
  minimatch 11. Development-only; the shipped UI dependencies are unchanged.

### Changed

- The desktop app is built with Tauri 2.12 (`tauri` 2.12.5, CLI and
  `@tauri-apps/api` 2.12.4, `tauri-plugin-updater` 2.14.1). The test-only
  E2E WebDriver stack moves with it (`tauri-plugin-wdio-webdriver` 1.5.1,
  `@wdio/tauri-service` 1.5.1); release builds still never include it.
  Tauri 2.12 includes GHSA-w28w-mhc8-qvjv (queued channel data and large
  command responses are bound to the webview that created them). Behavior
  changes:
  - Windows builds use `windows` 0.62 and WebView2 `webview2-com` 0.39, which
    drop Windows 7 support; see Breaking.
  - The Linux AppImage no longer forces `GDK_BACKEND=x11`: on a Wayland
    session it uses GTK's Wayland backend. Setting `GDK_BACKEND=x11`
    restores the old behavior.
  - On macOS, restarting into an installed update relaunches the app through
    LaunchServices, so the new instance no longer inherits the terminal it
    was started from. A failed in-app install no longer deletes the installed
    app: the bundles are swapped in one step, or the previous app is kept as
    `Ferrum Anvil (previous version).app` and the error says so.
  - On Linux, an AppImage update that is not an AppImage (or a compressed
    one) is refused before the installed AppImage is touched.
- The generic HTTP status findings (`http.*`) now quote an RFC 9457 problem
  report (`application/problem+json`) when the error response carries one:
  its `type`, `title`, `detail`, `status` and `instance` are recorded as
  body evidence; the explanation quotes the type (unless `about:blank`),
  title and detail as escaped JSON strings; a remediation step names the
  type and instance to quote to the API owner; and a status that differs
  from the response status is stated, with an intermediary change and an
  inconsistent report as alternatives. `type` and `instance` are redacted as
  URLs, and appear in the wording only when they are URI references. A
  member that is over its length limit or carries a control, line-separator
  or invisible formatting character is withheld whole and named
  (`body.problem.withheld`); no member is cut or rewritten. Two 503s a
  Ferrum Alloy service sends for different reasons (a handler deadline,
  `request-timeout`, and a full admission limit, `overloaded`) were
  previously the same "Service unavailable" finding with no body evidence,
  as were a Ferrum Edge `openapi_validator` 400 and any other 400. The
  report never changes a finding's code, confidence, scope, owner or
  severity: any server on the path can send one. Generic finding wording no
  longer collapses spaces inside a substituted value, so quoted response text
  keeps its spacing. Diagnostics catalog version 2026.10.31-1.
- `--env` on `anvil send`, `run` and `mcp-discover` takes an environment's
  id as well as its name (`send` and `mcp-discover` took only a name), and
  one that names no environment lists the workspace's environments. A name two environments of
  the workspace share is refused; see Breaking.
- Schema checks of examples, drift bodies and custom ruleset values charge
  `uniqueItems`, text-reading assertions (`pattern`, `enum`, `const`, length
  and format checks), property-name lookups and `format: regex` only where
  they can apply, when the whole-instance estimate is over its limit: a
  list response whose items have a `uniqueItems` tag array, or a large
  `enum` used in a few properties of a large body, is checked instead of
  reported as not checked. A nullable reference (`anyOf`/`oneOf` of a
  `$ref` and `null`, including converted OpenAPI 3.0 `nullable`) inside a
  recursive schema is accepted, with detailed errors limited by instance
  depth. Recursive schemas with `uniqueItems` always use per-application
  accounting, counting descendant subtrees again at every array level;
  bodies exceeding the 4-million-unit uniqueness budget are not checked.
- Record-integrity checks now cost what an operation touches instead of the
  profile size. The protected-record catalogue is stored per entry under a
  bucketed authenticated root (database schema 6; see Breaking), so a write updates only its
  entries; the open store keeps the verified catalogue and row verification
  until another connection commits. Restoring a checkpoint into an enrolled
  profile now requires the checkpoint's own catalogue authority, and a damaged
  vault secret can be overwritten with a new value.

- Cached execution contexts now retain authenticated dependency proofs: relevant
  configuration, credential and permission changes refuse their next checked
  use, while unrelated saves and collection-run reports preserve them. Full
  profile integrity verification remains required, including unrelated tampering.

- Password changes, keychain conversion and identity-policy mutations now rotate
  the local data key and re-encrypt active data, with replacement recovery-key
  acknowledgment before commit. New profiles authenticate explicit policy state;
  existing profiles must be enrolled before use (see Breaking). Offline portable backups
  remain compatible; complete authentic local snapshot rollback is not prevented.

- The desktop E2E Tauri service (`@wdio/tauri-service`, now 1.5.1 with Tauri
  2.12) uses WebdriverIO dependencies with patched deepmerge-ts 8.0.2. This removes
  the development-only GHSA-ggr8-5vv4-36mx dependency exception without overriding
  deepmerge-ts across a major version. Production UI dependencies are unchanged;
  `@wdio/local-runner` stays at 9.32.0, while `@wdio/cli`, `@wdio/mocha-framework`,
  `@wdio/spec-reporter` and `@wdio/types` are at 10.1.0.

- Pin Linux CI and installer builds to Ubuntu 26.04. Linux installers now target
  modern system libraries; see Breaking.

- Bounded specification analysis copies less and stops later on large ordinary descriptions (#351):
  - Lint rules on `raw.` fields read the selected value in place instead of copying it once
    for each path that reaches it.
  - `spec-drift` builds the key of a finding about an operation (which copies the operation's
    pointer) once per operation, not once per call, and makes a finding's message, operation
    and pointer only when the finding is new.
  - Schema compiles for example and body checks are also charged for the bytes of member
    names and strings they copy, not only for members: a schema and the schemas it references
    may hold 16 MiB of them, and the compiles of one lint or analysis 320 MiB. A schema with
    few members and a very long text (a multi-megabyte description, say) is no longer
    copied by every compile; its examples are counted as not checked. A `$ref` whose value is
    not a string is counted like any other member, since compiles copy it too. Lint and
    `spec-drift` each count against their own budget of these sizes. About 16 bytes per member
    is an estimate, still to be checked on large public descriptions.
  - `spec-drift` notes a response schema refused for its size apart from one with an external
    or broken reference.
  - The `spec-drift` budget for what walking bodies along their schemas for suggestions copies
    is raised from 256 MiB to 1 GiB. Those copies last only while a body is walked, and on a
    large ordinary description 256 MiB stopped suggestions earlier than before 0.1.4. What the
    walks keep until the analysis ends (the pointers, names and owners of suggested fixes, of
    required-property tallies and of their links to findings, and the enum values to add) is
    charged to a separate 256 MiB budget. Past it, walks record nothing new, with a note, so
    what an analysis keeps stays about where it was; the calls each recorded fix was seen in
    are still counted exactly. Fixes no longer keep the ids of the calls they were seen in,
    only a count. A fix is kept together with its first enum value or not at all, and a
    missing required property is linked to its suggestion only once it is tallied.
- Release workflow: the draft GitHub release is created with the final release notes as its
  body, generated by `scripts/release-notes.mjs` from the version's CHANGELOG section and the
  release evidence (signing warning, summary, Security line, upgrade notes repeating the Breaking
  items, links to the CHANGELOG and the security advisories). Draft-only text goes to the run
  summary; the release job refuses notes or a created draft body that contain it, and notes whose
  signing status is not the evidence's. Preflight refuses a version without a CHANGELOG section
  and summary, with an unknown `###` heading or with an empty Breaking section. The owner
  checklist in `docs/release.md` checks the body before publishing (#356).

- In-app update refusal is now covered by automated tests (REL-003). The new
  Updater E2E workflow builds the desktop bundle (AppImage on Linux, `.app` on
  macOS) with the test-only `e2e` feature, a test updater key and a local
  update endpoint, and calls the app's own install command. An update signed by
  another key, with a corrupted signature or altered after signing is refused;
  during each refusal the bundle, the version it reports and the persistent
  profile files (SQLite's `-shm` read index aside) stay unchanged, and after a
  relaunch the bundle is unchanged and the same profile unlocks with the same
  workspaces. A validly signed update installs and the relaunched app reports
  the new version. Unit tests run more signature variants through the
  same updater code against a placeholder bundle. Windows and release-profile
  bundles are not covered.

### Fixed

- DTLS to a Ferrum Edge listener that requires client certificates keeps
  working with dimpl 0.8. dimpl 0.8.0, taken during this release cycle, makes
  a DTLS 1.3 client drop a CertificateRequest with an empty
  `certificate_authorities` extension without an alert. Every supported Ferrum
  Edge release sends one, so the handshake timed out
  (`client.dtls.handshake_timeout`) instead of presenting the client identity.
  Anvil now builds a vendored dimpl 0.8.0 that accepts the empty list
  (`vendor/dimpl-0.8.0-empty-ca`, see `vendor/README.md`), keeping 0.8.0's
  other client fixes. 0.1.5, which uses dimpl 0.7.4, is not affected.
- The Linux AppImage no longer bundles `libwayland-client`. With the bundled
  copy, a host whose Mesa needs a newer `libwayland-client` (Ubuntu 26.04 for
  the 0.1.5 AppImage) could not load its EGL driver: the window opened, but
  WebKit's web process aborted with `Could not create default EGL display:
  EGL_BAD_PARAMETER` and the app stayed blank. The AppImage now uses the
  host's `libwayland-client`: like `libEGL`, it is a host prerequisite
  (distribution Mesa EGL packages depend on it). The `.deb` and `.rpm`
  already used the host's copy.
- `anvil import` no longer reads a whole file before checking it against the
  import limits: as in the desktop, the file's start decides how much is read
  (a full backup's header is checked first, and anything else is read only up
  to the 320 MiB bundle limit), a larger file is refused unread, also with
  `--dry-run`, and the file must be a regular file. `anvil import-spec` and
  run or scenario datasets enforce their 32 MiB and 16 MiB limits while
  reading, so a pipe or a file that grows is not buffered past them.
- A DTLS handshake no longer fails when a record from an earlier DTLS
  association on the same client address (a server's late `close_notify` to
  a reused port, say) arrives before the server's first flight: a whole
  DTLS 1.0/1.2 record of a nonzero epoch, or an encrypted DTLS 1.3 record, at
  that point is discarded and noted once, and the handshake goes on (RFC 6347
  section 4.1.2.7). It failed about one loopback handshake in a few thousand
  with `UnrecognizedAutoServerResponse`. A CertificateRequest in a discarded
  datagram is not reported as the server's.
- Lab: on Ferrum Edge releases before 0.9.8, EARLY-005 accepts the
  gateway's 425 for a POST sent after the handshake as the known
  misclassification only when the gateway logged its 0-RTT refusal of the
  POST, the 425 was not retried, its exchange completed without a transport
  failure and the backend received nothing. Anvil
  never retries a 425 for a method outside its early-data opt-in, so the
  earlier tolerance (a 425 followed by one retry) could not match.
- Lab: CTRL-AUTH and the other auth scenarios that check the gateway's
  transaction line, and EXT-RL-001's rejection-phase check, wait (up to
  three seconds) for the line instead of reading the log once right after
  the response.
- Execution records no longer keep a known secret that a server reflects into
  response metadata outside header values: header and trailer names (response,
  CONNECT-UDP tunnel and prepared headers), and the `Content-Type`,
  `Content-Encoding` and decoding detail stored with the body are scrubbed
  with the record's redactor before history or export. Names and codings are
  compared ignoring ASCII case, as are warnings, findings and the summary;
  finding text that quotes metadata with a reversibly encoded secret is
  withheld like the metadata itself. The
  request's `Content-Type` is scrubbed in the record and the preview, and the
  reason phrase in every copy the record keeps. Engine and collection-run
  metadata now use one scrubber, including newly extracted secrets and
  overlapping matches. Live protocol handling uses a separate in-memory copy;
  historical drift reports redacted metadata as unavailable evidence rather
  than inventing a media-type mismatch. This applies to new records; existing
  stored history is not rewritten.
- A user cancel or vault lock that arrives after a load schedule has ended,
  while in-flight iterations drain, now stops their chains before the next
  step, shortens the drain to `cancel_drain_ms`, and is reported as the run's
  completion. Before, the cancel/lock observer stopped with the schedule, so a
  chain could send its next request after the lock and the report said
  `completed`.
- Schema reference-expansion limits count text bytes and scalar members as
  well as containers, including overlapping copies retained by inline
  `not` validators, bounding repeated schema payload copies. Compiler
  preflight caps retained locations, property-pattern and union-analysis
  products, distinct regexes, aggregate regex-translation work and
  legacy-dependency error copies, and checks
  malformed string arrays before metaschema or compiler uniqueness work. Instance
  preflight bounds validation work, repeated text and property-name scans,
  quadratic regex-format parsing of values and object keys, and unique-item
  comparisons; invalid values use generic mismatches when detailed error
  contexts, including nested reference paths, could retain too much, and checks beyond the work limit are
  reported as incomplete.
- A custom ruleset's `schema` function is checked when the ruleset loads with
  the limits OpenAPI schemas already have: a reference cycle that does not
  descend into the value, more than 100,000 schema nodes with references
  expanded, or references nested too deeply make the ruleset fail to load,
  instead of a small schema fanning out into exponential work during lint.
  References must be plain `#`/`#/…` pointers within the schema, and `$id` or
  `$schema` below the root, a root `$schema` other than draft 2020-12,
  `$anchor`, `$dynamicRef` and `$recursiveRef` are refused; keywords inside
  literal data (`const`, `enum`, `default`, `examples`) are not read as schema
  keywords or references, here or for OpenAPI schemas.
  Recursive reference components with non-structural applicators
  (composition, including a nullable self-reference spelled as `anyOf`,
  conditions, negation, dependencies, overlapping property patterns,
  `contains`), and `unevaluatedProperties`/`unevaluatedItems` even without
  references, are conservatively refused as too complex to check; recursion
  through properties and array items stays checked with any number of
  references. Shared OpenAPI validation also refuses resource/dialect changes and references
  to reserved bundle fields; literal and annotation references cannot make
  bundling copy unmeasured targets. Refused examples and bodies are reported
  as not checked. Copied bundle targets are charged once against the
  expanded-node limit.
- Migration imports (HAR, cURL, Postman, Insomnia) bound the JSON documents
  embedded in string fields and apply the credential policy more evenly:
  - HAR, cURL and Insomnia JSON bodies and Insomnia GraphQL payloads are parsed
    with the bounded import parser, and their nodes share one `max_nodes`
    budget per import. A body that does not fit is kept as text with a
    `body_not_scanned` warning; the GraphQL payload is no longer copied.
  - cURL short-option clusters count against the 10,000-argument limit after
    expansion, not only as shell words.
  - Postman and Insomnia raw JSON bodies and Postman/Insomnia GraphQL
    variables have credential-like members redacted like HAR and cURL bodies,
    and Insomnia form bodies parsed from text have credential-like fields
    redacted. Numbers under credential names (`pin`, `otp`, …) are redacted
    too, and a body that repeats a member name is rewritten so an earlier,
    unscanned value does not survive. XML, SOAP, other text and unparsable
    JSON bodies get `body_not_scanned` in every migration format.
  - An Insomnia GraphQL envelope over the budget, malformed, or without a
    `query` string is kept as a raw JSON body instead of becoming the query
    text; a bare GraphQL query stays a query.
  - cURL `-G` data with a bare flag (`flag&api_key=…`) becomes one query
    parameter per segment, so credential-like values are redacted.
  - An OpenAPI JSON example given as a string is validated as JSON without
    building it (it used to be parsed in full outside the node budget).
  - Credential-like values in a URL query that is kept verbatim (it has a bare
    `flag` segment, or it is written into an Insomnia URL) are redacted in
    place in cURL, Postman and Insomnia imports, as HAR already did; a kept
    value keeps its original encoding.
- Desktop: an API standards check that stopped early (`incomplete`, or
  operations skipped, $refs not followed, examples not checked) without
  errors now shows "not completely checked"
  instead of "meets the standards", and no longer says the description meets
  every rule.
- Desktop: **Start load** starts one run per confirmation, even on a double
  click. Every accepted run keeps its own Stop control until it finishes, and a
  run that finishes before its start reply arrives is not shown as live.
- Desktop: a load-plan save, or a workspace-variable or environment save in the
  Environments dialog, no longer puts the saved (older) values over edits typed
  while the save was on its way. A list reload no longer resets the
  workspace-variable editor to the workspace's previous values.
- Bundle import preview checks folder parent links for cycles in one pass over
  the folders. It used to walk each folder's whole ancestry, so a long folder
  chain cost quadratic time on the import worker before the preview appeared.

- Browser sign-in (identity and target-API authorization code + PKCE) no longer
  accepts plain `http` authorization endpoints on the DNS name `localhost`
  (#391). Like the token endpoint, cleartext now requires a literal loopback
  address (`127.0.0.0/8`, `::1` or IPv4-mapped loopback); use
  `http://127.0.0.1:<port>` for a local test issuer. The CI mock provider
  requires a literal loopback address for all its endpoints, over `http` or
  `https`. See Breaking.

- The loopback sign-in listener no longer lets the first request on its
  `/callback` path end the attempt (#392). A request without exactly one
  `state` equal to the attempt's state is ignored (`callback_ignored`) and the
  attempt keeps waiting for the bound callback, so a local process cannot
  cancel a pending sign-in. A browser callback with a mismatched state now ends
  at the timeout instead of with `CallbackRejected`.

- The WebSocket bootstrap stays within the attempt's total deadline: when it
  expires first, the HTTP/2 and HTTP/3 waits for SETTINGS enabling extended
  CONNECT end as `total_timeout`, the HTTP/3 QUIC connection races the
  deadline, and a rejected handshake's body that is held open or trickled ends
  the attempt as `total_timeout` with the status, headers and captured body
  kept (#389).

- The MASQUE (CONNECT-UDP) tunnel bootstrap stays within the attempt's total
  deadline for UDP and DTLS: when the total deadline expires first, waiting for
  the proxy's HTTP/3 SETTINGS ends as `total_timeout`, and a refusal body that
  is held open or trickled ends the attempt as `total_timeout` with the proxy's status, headers
  and captured body kept (#386).

- Load and transport correctness fixes (#365–#374, #384):
  - Load failure counts in desktop live progress, CLI progress and saved-report
    summaries include assertion-only failures and count each failed unit once;
    the saved-report rate is labelled iterations/s.
  - Timeline `peak_in_flight` carries sends still in flight across buckets with
    no begin/end event.
  - Held load reports are kept after a retryable storage error at unlock flush
    instead of being discarded.
  - Contract drift path matching keeps a literal `+` as a plus (form/query
    decoding is unchanged).
  - WS-Security insertion finds the Header start tag with a quote-aware scan and
    bounds and re-parses the rewritten envelope, including a configured SAML
    assertion, before sending it.
  - A gRPC `grpc-status` from initial headers is discarded when message data
    follows without a terminal status.
  - Direct UDP setup, scripted sends and the ICMP retry observe cancellation and
    the total deadline.
  - HTTP/1.1 and HTTP/2 pooled connections are keyed by the response-header
    budget.
  - `docs/load.md` names the actual MASQUE refusal (`masque_through_proxy`).
  - Follow-ups: HTML load reports count each failed unit once; server
    reflection discards a header `grpc-status` followed by data without
    trailers; interactive UDP sends observe cancellation (scripted UDP,
    including through HBONE, also observes the total deadline); timeline peaks are timestamped under the ledger lock; direct DTLS
    applies one total deadline across DNS, handshake and exchange (and MASQUE
    and HBONE DTLS no longer restart it after the handshake).

- Key rotation removes the old key's material it kept outside the database once
  the rotation commits: `profile.json` no longer holds passphrase and recovery
  wraps of the old key, checkpoints sealed with an earlier key and interrupted
  restore copies are deleted, the WAL is truncated, and a legacy `identity.json`
  is deleted. An interrupted scrub never risks the new key (unlock reads the
  committed database) and is repeated at the next unlock. Pre-rotation
  checkpoints are no longer kept in the profile; keep a portable backup first.

- Attaching the same file again after a data-key rotation no longer leaves the
  file's pre-rotation blob pinned with nothing able to release it. The new
  blob replaces it in the attachment index, and the old one is released in the
  same transaction.

- An OS-keychain profile can rotate its data key and stay keychain-protected:
  `anvil profile rotate-key --confirm-rotation` without `--new-passphrase-stdin`,
  `App::rotate_keychain_data_key` and `PolicyRotation::Keychain` (identity link,
  unlink and enrollment) store the new key in a new OS credential entry before the commit and
  retire the old entry after it; retired credentials are recorded as
  `RotationPolicy::retired_keychain`. Data-key rotation and `PolicyRotation` are
  new in 0.1.7. The desktop and CLI enroll a legacy profile with a new
  passphrase, so enrollment there makes an OS-keychain profile a passphrase
  profile (see Breaking).

- `app.mcp_tool_error` no longer says the call reached the tool or assigns
  it to the API owner. A Ferrum mcp_gateway OpenAPI bridge writes the same
  `isError: true` result when the gateway fails or refuses the call it makes for
  the tool. The error result stays confirmed, scope and owner are unknown, and
  the finding lists both explanations.

- A transient storage error no longer locks an unlocked profile. The per-operation
  key check drops the key only on evidence against it (a canary or catalogue that
  does not authenticate, or a rotated key); SQLite contention, I/O errors and a
  full disk keep the key and return a retryable error (`StoreError::Busy` for
  contention). Waiting for the profile's key-change fence is bounded at 15 seconds
  with a "profile is busy" error instead of waiting forever, and a file system
  without file locks is refused once, when the profile is opened, with an error
  naming it.
- An export's free-text credential warning (a credential in a body, URL or
  other unextracted text) no longer recommends encrypted transfer: that mode
  seals only the vault, so the text stays readable in either bundle mode. The
  warning now says so and advises removing the literal or moving it into a
  secret variable or sensitive field.

- The import preview counts request revisions: a new revision is created, and
  one already stored is a conflict that Merge skips and Replace overwrites, as
  the import already did.

- A request whose JWT-SVID auth is acquired from the Workload API, a value or a
  file again resolves the context's deferred vault variables. The resolver that
  carries the acquired token did not forward vault-variable bindings, so such a
  request failed with an unresolved variable. `SecretResolver` methods no longer
  have default implementations; see Breaking.

- The lab refuses `--scenario` selectors that name no scenario of the selected
  profile (or of any profile for `run all`) before starting fixtures, instead
  of reporting an empty run as a success. Explicitly skipped scenarios stay
  selectable, and the `policy` and `admission` listings now include them. The
  MCP lab's "did not forward" ground truth now requires zero upstream calls, so
  a refused call forwarded twice fails.

- The GW-020-BUDGET lab scenario waits up to three seconds for the gateway's
  budget-rejection log entry, and reports a clear timeout if it never appears
  (#352). PROTO-022 DTLS recovery retries a lost datagram up to three times
  with a short backoff and records the attempt count (#355).

### Breaking

- Enrollment: 0.1.7 does not unlock a profile created by an earlier build until
  it is enrolled, and recovery unlock does not skip it. Enrollment rotates the
  data key and re-encrypts active data, and needs a new passphrase and a saved
  replacement recovery key; the old passphrase and recovery key stop working,
  and an OS-keychain profile becomes a passphrase profile. A verified linked
  identity is kept, and a profile linked with a fresh-login requirement enrolls
  with its current recovery key; with no surviving identity policy you confirm
  replacing it with an unlinked one. Enroll from the desktop lock screen or with
  `anvil profile enroll-policy`; see the
  [upgrade guide](https://github.com/ferrum-edge/ferrum-anvil/blob/anvil-v0.1.7/docs/upgrade-guide.md#017) (#364, #375).
- Storage: enrollment moves the profile database from schema 3 to schema 6.
  Earlier builds (0.1.5 and before) then refuse the database, and a full backup
  made by 0.1.7, as written by a newer version. Portable bundles keep their
  format (2), so a bundle exported by 0.1.7 still imports into earlier builds.
  The `before-schema-<version>` checkpoint taken before the migration is sealed
  with the old key and deleted when enrollment rotates the key, so it is not a
  way back. To keep one, before opening the profile with 0.1.7 export a full
  backup with the earlier build (desktop **Export** → **Whole app backup**, or
  `anvil export --mode backup` with `ANVIL_EXPORT_PASSPHRASE`). It keeps
  everything, is encrypted with the export passphrase apart from a short
  header, and needs only that passphrase to restore. Restore it with the
  earlier build into a new, empty profile with `anvil import FILE --policy
  replace`: the default Merge policy keeps the target profile's app settings.
  An encrypted-transfer bundle (`--mode encrypted`) keeps workspaces but not
  app settings or load reports, and encrypts only its vault (vault secrets and
  extracted sensitive values): workspace text and attachments stay readable,
  so store it as sensitive. A **Share safely** export, the CLI default, drops
  vault secrets. A copy of the profile directory also works for a passphrase profile
  (it keeps the old passphrase and recovery-key wraps), but not for an
  OS-keychain profile: its only unlock credential is the OS keychain entry,
  which enrollment deletes or overwrites with a keyless marker. See the
  [upgrade guide](https://github.com/ferrum-edge/ferrum-anvil/blob/anvil-v0.1.7/docs/upgrade-guide.md#before-you-upgrade) (#375, #377, #378).
- RSA keys must be 2048–8192 bits for both signing and verification. RS256
  signing with a shorter key fails. A JWT-SVID signed by a bundle key under
  2048 bits (or over 8192) no longer verifies, and Anvil reports "the signature
  does not verify". Previously keys of any size up to 4096 bits verified (#437).
- `--env` on `anvil send`, `run` and `mcp-discover` refuses a name that two
  environments of the workspace share (two imports of one spec each bring a
  `local`), listing their ids; pass the id. Before, the first one found was
  used (#454).
- Linux installers are built on Ubuntu 26.04 and may need its newer glibc and
  system libraries; Ubuntu 22.04 and 24.04 are no longer release targets (#361).
- Windows 7 is no longer supported: Windows builds use `windows` 0.62 and
  `webview2-com` 0.39 with Tauri 2.12 (#468).
- `anvil send --trust-ferrum HOST` no longer saves a "Ferrum gateway HOST"
  profile: later sends, `anvil run` and exports no longer trust the host unless
  a saved profile covers it. Add `--save-trust` to save the profile on purpose.
  Profiles saved by earlier builds stay trusted until removed with
  `anvil gateway remove` or the desktop **Remove gateway** (#464, #465).
- Rust consumers: `anvil_engine` `SecretResolver` methods no longer have
  default implementations, so a wrapping resolver must forward each one (#376).
- A browser sign-in authorization URL on `http://localhost` is now refused as
  a configuration error. Use `http://127.0.0.1:<port>`, or `https`, for a local
  test issuer (#391). The CI mock provider's authorization, token and userinfo
  endpoints must be on a literal loopback address under either scheme, so
  `https://localhost` is refused there too.

## [0.1.5] - 2026-10-08

Compatibility release: Anvil adopts Ferrum Edge v0.9.15 and `contracts-edge-0.9.15`, now the lab
and new-profile default after hosted all-profile Lab qualification (run 37847538911). HTTP/3 0-RTT
keeps and presents QUIC address-validation tokens, which v0.9.15 requires before it serves a
0-RTT request ahead of the handshake. The database schema and the bundle and backup formats are unchanged.

### Added

- Adopt published `contracts-edge-0.9.15` (`6fb64c5dc2e014204c17609fc717d976f3b4589e`)
  byte-exact. Three vendored files change: the gateway error vocabulary (v0.9.15 provenance and
  a note that the new `route_protocol_admission` phase maps to no token), the header vocabulary
  (the new `X-Authenticated-Identity` gateway assertion and the narrower `X-Consumer-Username`;
  the three diagnostic headers Anvil reads are unchanged) and the negative-expectations manifest.
  The two new diagnostic-ref fixtures for `route_protocol_admission` are vendored and exercised.
- Add the separately source-audited Edge v0.9.15 catalog and release-asset locks at
  `25b37395ff61bfea0f3ffd189d9011c4984fa755` (release 407222520), selected as the lab and
  new-profile default, qualified by hosted all-profile Lab run 37847538911 (see the audit).
  v0.9.14 and the earlier catalogs and locks stay supported, and the nightly lab now also runs
  v0.9.14. See `docs/audit/gateway-0.9.15-delta.md`.
- Gateway catalog 0.9.15 adds four outcomes for new v0.9.15 refusals: the route protocol
  admission 403 `{"error":"Request protocol not permitted on this route"}` (native gRPC
  `PERMISSION_DENIED`), the HTTP/1.1 WebSocket non-GET 405 `{"error":"WebSocket upgrades require
  GET"}`, and `request_deduplication`'s Brotli fingerprint 400 and decode-capacity 503.

### Changed

- Gateway catalog 0.9.15 records, on the existing outcomes and without changing their public
  signals: HTTP/2 and HTTP/3 WebSockets evaluated as GET by method policy, the HTTP/3 CONNECT-UDP
  per-client tunnel cap, per-IP IPv6 prefix grouping, `mcp_gateway` per-principal session caps
  (a full store now refuses instead of evicting another caller), Layer-4 authorization of mesh
  CONNECT relays, external identities no longer mapped to Consumers, `Connection`-nominated fields
  removed at ingress, per-principal replay capacity, strict MTOM framing, QUIC address validation
  and the 0.5-RTT path reserved for validated sources.
- Gateway catalog 0.9.15 drops the OIDC relying party's "state cache full" 503: v0.9.15 falls back
  to the sealed state cookie instead of refusing the login, so the outcome is recorded under
  `removed_outcomes`.
- HTTP/3 0-RTT: Anvil keeps the QUIC address-validation (`NEW_TOKEN`) tokens a server issues with
  its session tickets, in the same isolated, in-memory context, and presents one on the resumed
  connection. Ferrum Edge v0.9.15 serves a 0-RTT request before its handshake completes only for
  a validated client address.
- Lab: the mesh sidecar's MeshPolicy denies a dedicated identity on `/denied/*`, and MESH-007
  presents it. Ferrum Edge v0.9.15 authorizes a relayed CONNECT as a Layer-4 session, where a
  DENY on the lab client identity would ignore `paths` and refuse every HBONE tunnel. UP-018
  expects the direct-H1 signal from v0.9.11 through the v0.9.15 pin.

## [0.1.4] - 2026-10-08

Hardening release: Anvil adopts Ferrum Edge v0.9.14 and `contracts-edge-0.9.14`, bounds variable
expansion, text redaction, specification routing and reference resolution, refuses MCP initialize
redirects, keeps `localhost` names on loopback and redacts gateway diagnostic values before
cutting them. Some of these change behaviour; read the Breaking section below before upgrading.

### Security

- Release creation reads the uploaded release-evidence file as JSON data and validates its
  format before using it in draft notes; it no longer loads it as code (#333).
- Response extractions and dataset cells are treated as literal values, total variable
  references are capped at 16,384 per resolver, text redaction is bounded to one pass over the
  input, MCP initialize redirects are refused and MCP session headers are withheld on
  cross-origin redirects, and everything the lint model copies out of a document is charged
  before it is copied, with an operation shared by several paths resolved once (#343).
  ([GHSA-7x9p-q728-cff3](https://github.com/ferrum-edge/ferrum-anvil/security/advisories/GHSA-7x9p-q728-cff3))
  ([GHSA-hcvh-g6w5-64xx](https://github.com/ferrum-edge/ferrum-anvil/security/advisories/GHSA-hcvh-g6w5-64xx))
  ([GHSA-hhpp-h9wj-mqv2](https://github.com/ferrum-edge/ferrum-anvil/security/advisories/GHSA-hhpp-h9wj-mqv2))
  ([GHSA-m9rg-fq2w-rr43](https://github.com/ferrum-edge/ferrum-anvil/security/advisories/GHSA-m9rg-fq2w-rr43))
  ([GHSA-q9v8-676j-6cj7](https://github.com/ferrum-edge/ferrum-anvil/security/advisories/GHSA-q9v8-676j-6cj7))
- Resource use when routing and resolving references in untrusted specifications is bounded.
  Each `$ref` string's chain is followed once per spec, and a Path Item that many paths `$ref`
  is read once and shared by them. Every use of a reference (reading the value it ends at and
  copying its pointer) is charged before it is made: in `lint-spec` to the 256 MiB copy budget,
  and in `spec-drift` to a 256 MiB budget for resolving each operation's parameters, body,
  responses and required headers, which happens once per operation rather than once per call.
  Named example references are charged too, and rules on `raw.` fields no longer copy the whole
  object for each path that reaches it. Walking observed bodies along their schemas for
  suggestions has its own 256 MiB budget, suggestions for undeclared methods read each Path
  Item's parameters once, and a schema validator reads each referenced required property's
  target once. The operations `spec-drift` matches against are capped at 256 MiB of their
  paths, pointers and declared statuses; any left out are counted in a note and in
  `spec.operations`. A lint whose copy budget runs out reports `incomplete` (as do the text,
  SARIF and desktop outputs); see Breaking for the `lint-spec` exit code (#349).
  ([GHSA-q9v8-676j-6cj7](https://github.com/ferrum-edge/ferrum-anvil/security/advisories/GHSA-q9v8-676j-6cj7))
- Gateway diagnostic-reference findings redact a malformed `X-Ferrum-Diagnostic-Ref` value and a
  mismatched record's value before cutting them to 80 characters, so a known secret that crosses
  the cut is replaced whole in findings and saved history. Findings that quote an
  `X-Gateway-Error` value redact it as received, before it is split or cut, so a known secret in
  it is replaced in its own case (#337).

### Breaking

- Response extractions and dataset cells containing `{{...}}` are sent literally instead of being
  expanded. If a workflow needs template expansion, store the intended template in an ordinary
  workspace or request variable (#343).
- MCP initialize redirects are refused. Point the request at the final MCP endpoint (#343).
- Rust consumers that construct `anvil_engine::vars::VarEntry` directly must now set `literal`
  to `false` for template-backed variables or `true` for values that must remain data (#343).
- `anvil lint-spec` exits with 3 when its report is `incomplete` (a copy budget ran out), as it
  already did when operations were left out. Pass `--allow-incomplete` to accept an incomplete
  report; the exit code then follows the findings (#349).
- System DNS resolves `localhost` and `*.localhost` only to loopback. Only loopback answers
  are kept, so a name whose hosts-file or resolver answers include no loopback address now
  fails; use a DNS override to target a non-loopback address (#338).
- A sensitive extraction larger than 64 KiB now fails its step: the response is discarded
  and the value is not passed to later steps (#343).
- Findings that quote `X-Gateway-Error` marker values show them as received (redacted), no
  longer lowercased. Anything that matches the quoted text in findings or saved history must
  expect the received case (#337).

### Added

- Adopt published `contracts-edge-0.9.14` (`ddbdd845733b7046c4393ac951011dafb774db33`)
  byte-exact. Four vendored files change: the gateway error and header vocabularies
  (v0.9.14 provenance and reclassification notes, with the same tokens, classes and diagnostic
  headers), diagnostic-ref provenance and the canonical negative-expectations manifest. The
  diagnostic-report schema and every diagnostic fixture are unchanged.
- Add the separately source-audited Edge v0.9.14 catalog and release-asset locks at
  `9bd4d5f9caa4ebe8f0ea13e76d8a6e2172eaca7d` (release 405571232), selected as the lab and
  new-profile default, qualified by hosted Lab runs (see the audit). v0.9.12 and v0.9.13 are covered by
  the audit, not pinned. v0.9.11 and the earlier catalogs and locks stay supported, and the
  nightly lab now also runs v0.9.11. See `docs/audit/gateway-0.9.14-delta.md`.

### Changed

- Full backup Replace restores keep local API rulesets when the backup has no app-settings
  section, and the preview explains that choice (#336).
- Gateway catalog 0.9.14: a buffered-collector read error answers the eager collector's
  502 `{"error":"Backend response body read failed"}`, so that body is ambiguous between the two
  collectors on 0.9.14 and the old `{"error":"Backend response read error"}` body is matched only
  on earlier releases. Backend HTTP/2 resets now logged `protocol_error`, the early-upload
  route-timeout phase, request-buffer `RESOURCE_EXHAUSTED` alignment, HTTP/3 buffer admission and
  client-reset upload handling are recorded on the existing outcomes without changing their
  public signals.
- Lab UP-018 expects the direct-H1 connection-ceiling signal from v0.9.11 through the pinned
  release instead of on the pinned release only, so the retained v0.9.11 keeps its signal now
  that the pin is v0.9.14.
- Name Ferrum Edge LLC as the copyright holder and commercial licensor in `LICENSE` (Required
  Notice, previously "Ferrum Foundry"), `LICENSE-COMMERCIAL.md` and the desktop bundle
  copyright.

### Fixed

- System DNS keeps `localhost` and `*.localhost` destinations on loopback, matching the load
  preflight's local classification; see Breaking (#338).
- The draft confirmation counts every DNS override that differs, including one whose change is
  hidden by the shortened address list (#335).
- Ruleset details reload their source text after Replace (#339).
- `spec-drift --har` names path parameters in time bounded by the path length. A URL with many
  colliding parameter segments could stall the analysis (#334).
- Lab MESH-011 reaches the Ambient gateway again (#341). Its TEST-NET target `192.0.2.10` was
  refused locally by the destination policy added in #308, before the CONNECT was sent, so the
  scenario failed instead of proving the gateway's refusal. It now targets the unrouted
  benchmarking address `198.18.0.10`, which the policy admits and no lab workload declares, and
  asserts that no local refusal occurred. The policy itself is unchanged.

## [0.1.3] - 2026-10-06

Storage and desktop hardening release: request revisions, history records and load reports are
bound to the workspace that owns them (database schema 3, which earlier builds cannot open), the
desktop's native dialogs are shown only by the backend, and bundle and backup imports check a
file before reading all of it. Read the Breaking section below before upgrading.

### Security

- Request revisions are sealed together with the workspace and request that own them, and are
  read only while that request still belongs to that workspace. History records and load
  reports are read only under the workspace (and, for history, the request) sealed in them, on
  every read path, and a write must index them under that owner. A history record is also
  sealed together with the response body it references and is read only with that body. A
  write never replaces a stored history record or load report under another owner. See
  [docs/security/workspace-owner-binding.md](docs/security/workspace-owner-binding.md).
  - The database schema moves from 2 to 3. At the first open or unlock (or when a checkpoint
    from an earlier schema is restored), each existing revision whose request authenticates and
    belongs to the workspace it is filed under is sealed again under that workspace, and each
    existing history record that opens under its owner is sealed again with its body, in one
    transaction with the version bump. Every revision that schema 2 could read, and every history
    record an earlier build wrote, stays readable. Any other revision or record is left as it
    was, is refused and is never adopted; the number left is logged and recorded in the
    database's `meta` table (`revisions_left_at_v3`, `history_left_at_v3`). A database whose
    recorded version was set back below 3 is refused and the profile stays locked.
  - Before that step, a `before-schema-3` checkpoint of the database is taken in the profile's
    `checkpoints` folder. If it cannot be written (for example, the disk is full), the
    migration does not run and the profile does not open or unlock until space is freed.
  - A profile-wide read that meets a history record or load report failing these checks names
    its id, so it can be found and deleted.
- The desktop webview no longer holds the dialog plugin's `allow-message` and `allow-ask`
  permissions; native dialogs are shown only by the backend. The webview's confirmations
  (closing a tab with live work or unsaved edits, sending an invalid body, deleting, relocating
  a linked file over unsaved edits) are drawn inside the window, and the desktop UI no longer
  depends on the `@tauri-apps/plugin-dialog` npm package (#319).

### Breaking

- Storage: earlier builds (0.1.0 to 0.1.2, database schema 2) refuse a profile database once
  0.1.3 has opened or unlocked it, and a full backup made by 0.1.3, as written by a newer
  version. Portable bundles keep their format (2) and object schema, so a bundle exported by
  0.1.3 still imports into earlier builds. Close every earlier build before upgrading: one that
  still has the profile open keeps writing revisions and history records the old way, and once
  the database is at schema 3 those rows are refused until they are deleted. To go back to an
  earlier build, restore the `before-schema-3` checkpoint as described in
  [Going back to an earlier build](docs/storage-and-recovery.md#going-back-to-an-earlier-build);
  everything changed since the upgrade is lost.

### Added

- Settings → Storage shows the last storage cleanup on request, runs one now, and lists
  stored revisions whose own payload does not decode. Such a revision survives its request's
  or workspace's delete and blocks every cleanup release. A damaged one (it decrypts under
  neither the schema 3 nor the schema 1 revision seal) can now be removed, alone or all
  together, once the user confirms it in the backend's native dialog, behind one checkpoint of
  the profile that keeps them; one that decrypts under either seal but that this version cannot
  read (a newer Anvil may have written it) is kept (`App::undecodable_revisions`,
  `App::remove_undecodable_revisions`; desktop `storage_undecodable_revisions`,
  `storage_revisions_remove`, `storage_cleanup_now`) (#319).

### Changed

- Importing a bundle or full backup checks the start of the chosen file before reading the
  rest: a backup whose header cannot be opened, or chosen without a passphrase, is refused
  unread, and anything else is read only up to the largest bundle (the 256 MiB budget plus
  64 MiB of zip framing, `MAX_BUNDLE_FILE_BYTES`, also enforced by `bundle::open`) instead of
  2 GiB (#319).
- Stored objects are decoded once per read instead of twice (the identity check's decode is
  reused), and a list of revisions reads each revision's request once (#319).
- The storage cleanup decrypts no revision to look for orphans while no revision or request row
  has been added, removed or written since a pass that left none (#319).

### Fixed

- The workbench forgets the session attempts whose end it waits for when the profile locks, so
  a closed tab's session whose end event the lock kept from the window is not kept for the rest
  of the session. An open aborted while still pending is still cancelled once it resolves (#319).

## [0.1.2] - 2026-10-06

Security hardening release covering renderer authority and native confirmations, linked-file and
export path handling, OAuth HTTPS-only policy, redirect and cookie policy, bundle and spec limits,
and diagnostic import off the UI thread.

### Security

- Bound retained HTTP state and authorize resolved destinations (PR #308;
  GHSA-jq6r-57w6-qp5w, GHSA-8g83-498m-r38r, GHSA-xmww-2phg-v997). The policy is in
  [docs/security/http-state-and-destination-policy.md](docs/security/http-state-and-destination-policy.md).
  No released version is claimed patched.
  - Cookie jars are bounded: 4 KiB per incoming `Set-Cookie` value, 8 KiB per retained
    cookie, 180 cookies / 128 KiB per registrable site and 3,000 cookies / 2 MiB per
    workspace. Expired cookies are purged on access, and the least recently used are
    evicted first. All outgoing `Cookie` fields together are capped at 8 KiB after
    signing, on every HTTP attempt, SSE reconnection, gRPC reflection call and MASQUE
    CONNECT.
  - OAuth token requests for every grant and refresh require HTTPS, or literal-loopback
    HTTP on a direct connection. The check runs before any credential is resolved, in
    the engine sink, the App load preflight, the load producer and worker, and browser
    sign-in/status.
  - Every direct HTTP attempt resolves once, validates the whole answer and pins it
    into the dial and the connection pool key. The key sorts the answer, so round-robin
    DNS keeps connection reuse. The original request is authorized for the network
    zones of its answer, so Tailscale, mDNS, NAT64 and fake-IP first requests work.
    Redirects stay within those zones or go wholly public. After any public hop, only
    public hops follow. A fake-IP redirect must return to the original host. Well-known
    NAT64 addresses are classified by their embedded IPv4; operator-specific NAT64
    prefixes are treated as public.
  - Vault variables that are deferred until the OAuth endpoint is validated fail
    closed with a clear error in resolvers that lack the context's secrets, instead of
    resolving to an empty string.
  - **BREAKING:** cookie eviction and output omission can end sessions or change load
    results, and unknown suffixes use host-only cookies.
  - **BREAKING:** `localhost`, DNS names, loopback DNS overrides and proxied routes no
    longer qualify for a cleartext OAuth token endpoint. Use HTTPS, or a literal
    loopback address that the proxy's `NO_PROXY` list bypasses.
  - **BREAKING:** the following are refused: redirects through any proxy (including
    same-host redirects), redirect answers that mix public and non-public zones,
    returns to a non-public zone after a public hop, and original requests to special
    or reserved addresses (including `0.0.0.0`). A load plan whose unit depends on an
    OAuth-deferred vault URL is refused before traffic.
- Linked-file reads and granted file reads and exports no longer follow a symlinked
  ancestor directory. The chosen path is walked one folder at a time without following
  a link (on Unix `openat` with `O_NOFOLLOW | O_DIRECTORY`, then the file is opened,
  created and renamed relative to the opened folder). On macOS a single open refuses a
  link at any folder on the path (`O_NOFOLLOW_ANY`): a file is read by opening it
  directly and an export opens only its own folder, so no folder above a chosen file
  (such as Documents, Desktop or a removable volume) is opened. This needs macOS 11 or
  later, which the desktop bundle now requires. On Windows each folder on the path is
  opened as itself, refused if it is a symbolic link or junction, and held without
  delete sharing until the operation is done. An export also checks that its folder is
  still the one chosen, and a failed export removes only a temporary file it created.
  Size limits, grant semantics and error messages are unchanged. On Windows and on Unix
  other than Linux and macOS, every folder on a chosen path must be one Anvil can list
  (on Windows, open for reading): a path through a folder it may traverse but not list
  is refused.

- Portable bundles (GHSA-jqq4-v58m-6fcw): an untrusted bundle can no longer
  make preview or import exhaust memory. The owner-delegate policy of
  2026-10-06 ([bundle resource policy](docs/security/bundle-resource-policy.md))
  sets these limits for import and export:
  - 256 MiB total and 128 MiB per entry, down from 1 GiB and 512 MiB. The
    manifest, checksum list, objects, history, attachments and sealed vault
    share the per-entry limit.
  - 4,194,304 JSON values across every JSON entry, counted from the text
    before anything is parsed. A bundle of about 1 MiB could otherwise
    expand to about 5 GiB of parsed JSON.
  - The ZIP end record's entry count and directory size are checked before
    the directory is indexed, and ZIP64 archives are refused.

  Every limit is inclusive: one byte, value or entry over is refused. An
  export over any limit is refused in preview and write, naming the entry,
  and is never split. A file over 128 MiB is now refused when it is attached.
  An export that holds such a file attached earlier fails, naming the file
  and the request or dataset that holds it. So does an export whose attached
  file is a ZIP64 archive that would carry its end records into the bundle,
  which import would refuse.

  **Migration:** bundles exported by 0.1.x that are over 256 MiB, have an
  entry over 128 MiB, or hold more than 4 Mi JSON values no longer import.
  The error reads "archive exceeds safety limits" and names the entry. To
  move such a workspace, open it in the Anvil that exported it and export
  again in smaller parts:
  - one workspace per bundle;
  - without history;
  - with large files linked rather than attached.
- Desktop: session, send and collection-run payloads (live messages, final
  responses and detailed errors) from work started before a lock or profile
  switch are no longer delivered after it, even once the profile is unlocked
  again. Cancelling a session also interrupts a send waiting on its command
  queue (GHSA-mg45-vx3j-wmq8).
- Desktop: a spec import or reimport applies exactly the source bytes and
  plan that were reviewed, for the same profile session and destination. A
  source that changed after review, or a stale review, is refused before
  anything is written (GHSA-3793-f3j3-mjpr).
- Desktop: replacing the profile passphrase, converting a keychain profile to
  a passphrase, lifting a workspace's device-identity seal, opening an
  imported collection to its workspace, moving a request or folder out of an
  imported collection that is not open to its workspace, and weakening the
  lock policy (a longer or no idle timeout, no lock on sleep, no clipboard
  clearing) now go ahead only once the user confirms them in a native dialog
  that the backend shows itself. A full-backup restore keeps the profile's
  lock policy when the backup's is weaker, and the desktop then offers the
  backup's in the same kind of dialog. Saving a folder no longer moves it.
  Names from the webview (profile, workspace, folder, request) appear in
  these dialogs on one line, without control or format characters, with at
  most two Unicode Mn/Me combining marks in a row, and cut to 64 characters. Declining refuses the change with `NOT_CONFIRMED`; no
  webview argument stands in for the answer, each answer covers one change,
  and a lock while the dialog is open refuses it. Strengthening changes are
  not asked about, and the passphrase change right after a recovery-key
  unlock needs no extra confirmation. The webview's activity reports now
  postpone the idle lock only within four hours (or the idle timeout, if
  longer) of the last native sign of the user: an unlock, a native
  confirmation or the window gaining focus (GHSA-hrwp-5q93-w52f).
- Desktop: a request draft sent from the webview (send, interactive session
  or OAuth sign-in) that carries vault-backed authority (auth in effect,
  vault references, secret variables or a TLS client identity) uses it only
  where its saved request would: the same destination origin, request
  authority (an explicit Host header included), MASQUE route, auth and
  connection settings, worked out in the backend from the very context it
  then executes. A destination, Host or MASQUE route that a per-send value
  (`{{$randomFrom}}`, `{{$randomInt}}`, `{{$counter}}`, `{{$uuid}}`, a
  timestamp) reaches is never taken as matching, since each send draws it
  again. Otherwise, and for a draft without a saved request, the user must
  confirm it in a native dialog for that one use; the dialog names the
  destination first, then the workspace and what differs from the saved
  request (destination, Host, DNS overrides, proxy, TLS profile and
  verification, auth kind and placement). An OAuth sign-in runs exactly the
  context that was checked. The desktop's send, preview and session
  commands no longer take a per-send settings override (`run_override`,
  which the desktop UI never set; the CLI keeps its own). A draft's
  request-level connection settings come from the webview and are compared
  against the saved request; workspace and profile settings apply to both.
  Secrets are resolved only in the backend and never returned to the webview.
  Drafts without vault-backed authority retain existing behavior.
- Desktop development dependencies: an npm override moves WebdriverIO's
  `@puppeteer/browsers` from 2.13.2 to 3.2.3, which drops `extract-zip`
  2.0.1 (GHSA-7pqw-9j4j-h8q3, GHSA-jmr9-qjv8-65gv; no patched release) and
  its `yauzl` chain, plus 2.x's `proxy-agent`, `tar-fs` and `progress`
  subtrees, from the lockfile (#232). It is used only by the E2E tooling and
  is not shipped. `@puppeteer/browsers` 3.x requires Node.js 22.12 or newer,
  so the desktop app's `engines` floor is now `>=22.12`.

### Breaking

- Desktop IPC: `session_open`, `session_send` and `session_cancel` require an
  `attemptId` (a fresh, non-nil UUID for each open) alongside `executionId`,
  and SEND/CANCEL must pass the `attemptId` of the open they control.
  Interactive-session `execution-event` and `session-ended` packets carry the
  matching `attempt_id`. Calls without it are rejected before any work starts.
  OPEN still returns the execution-id string; session command bodies and the
  domain and CLI event shapes are unchanged. The bundled Workbench already
  does this. See the
  [upgrade guide](https://github.com/ferrum-edge/ferrum-anvil/blob/anvil-v0.1.2/docs/upgrade-guide.md#interactive-session-attempts).
- Desktop IPC: spec import and reimport apply only what was reviewed.
  `spec_preview` requires `target` and returns an `approval`, which
  `spec_import` now requires. `spec_reimport_plan` returns `{ plan, approval }`
  instead of a bare plan, and `spec_reimport_apply` takes the overwrite/delete
  choices as `decisions` (previously `approval`) plus that `approval`. The
  bundled import dialog already does this; the CLI is unchanged. See the
  [upgrade guide](https://github.com/ferrum-edge/ferrum-anvil/blob/anvil-v0.1.2/docs/upgrade-guide.md#spec-import-review-approvals).

### Fixed

- Storage: validate sealed object IDs, workspace owners and parents against
  row metadata, and reject existing-owner changes in transactional saves.
  Folder/request moves retain their relationship checks. User-visible
  changes: full backups exclude authentic orphan revisions (listed in the manifest); saving
  a request with a changed workspace now errors; creating or saving a folder
  refuses a foreign parent; spec reimport now deletes the removed requests'
  revisions and releases their attachments; undecodable revisions are kept and
  block attachment cleanup. See `docs/security/workspace-owner-binding.md`.
- Repair Edge 0.9.11 adoption controls: use a deliberately unsupported release sentinel,
  assert all six supported record catalogs and include 0.9.11 in timeout/token expectations.
  UP-018 now requires the exact version-specific H1 ceiling signal and keeps independent
  no-probe/recovery evidence, ambiguous diagnosis, confidence ceilings and lookalikes.
  Untrusted marker observations are explicitly confirmed with unknown scope, without
  gateway token/outcome attribution; all other public Ferrum findings stay at most likely.
  Apply the hosted Linux formatter diff to the changed Rust files.
  Correct the new catalog's shipping panic citations and retained reqwest condition.
  Record hosted qualification of source `28876cc6623fdba01289b450fe12c7c16649b655` with
  [CI run 37245583522](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/37245583522)
  (all applicable gates successful) and
  [Desktop E2E run 37245583544](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/37245583544)
  (Ubuntu, macOS and Windows successful). The
  [PR Lab run 37245583561](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/37245583561)
  passed `core` only. Root's actual manual `all` / `v0.9.11`
  [Lab run 37245804710, attempt 1](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/37245804710/attempts/1)
  succeeded: Ubuntu 554 passed / 0 failed / 21 predefined skips; macOS 558 / 0 / 19.
  Trusted and untrusted UP-018 passed on both; `admission` was 8 / 0 / 2 on each.
  The audit retains exact skip reasons in `docs/audit/gateway-0.9.11-delta.md`. These results qualify
  that source; root's whole-record review and fresh exact-head hosted CI for this subsequent
  documentation commit remain pending. No Anvil release/tag, platform signing, OAuth,
  physical-device native acceptance, provider-account or broader performance acceptance is
  claimed. Published unsigned `anvil-v0.1.1` remains unchanged; other owners' pending proposals
  are not adopted. This record changes no source, historical catalog, PIN, lock, golden,
  test or workflow bytes.
- Release checks inspect ordinary Type 2 AppImages as data: trusted isolated
  Python reads and validates ELF metadata, then trusted `unsquashfs` extracts
  the filesystem. Missing tools, unsupported formats, malformed metadata,
  extraction errors or a missing `AppRun` fail closed. The intentional
  `--runtime-probe` remains a separate explicit opt-in that launches the
  extracted `AppRun`.

- Desktop security: PEM selection uses purpose-bound native choosers.
  Certificate reads return validated certificate PEM and refuse key material;
  private-key grants are consumed once into the workspace vault, returning
  only a secret reference to the renderer. A PEM file that combines a
  certificate and a private key is refused by the certificate picker; split it
  into a certificate file and a key file first (see
  [docs/identity.md §9](docs/identity.md#9-client-certificates-mtls-pem-files)).
- Portable bundles: validate archive declarations and mandatory manifest,
  checksum, format, schema and vault metadata before expanding payloads.
  Charge the remaining aggregate budget before allocating each entry,
  verify actual ZIP sizes against declarations, and hash attachments during
  reading without retaining a second copy. This fix kept the 1 GiB total and
  512 MiB per-entry limits; the bundle resource policy under Security has
  since lowered them to 256 MiB and 128 MiB. It addressed the
  validation-order and accounting part of GHSA-jqq4-v58m-6fcw.
- Load preflight: iteration variables, dataset columns, values extracted by
  earlier chain steps and dynamic helpers in the path, query, method, headers
  or body of a fixed origin no longer stop a plan (#288). The preflight judges
  each URL origin, with every per-run value layered above
  workspace, environment and folder variables as the worker layers it, and a
  repeated chain step sees what its earlier positions extracted. For HTTP and
  every session protocol (WebSocket, SSE, gRPC, MCP, TCP, UDP and a MASQUE
  proxy URL), a per-run value that reaches the URL's scheme or host is
  refused, naming its source but never its value. A per-run port is allowed
  only after a fixed loopback host. Locality now uses the execution parser
  and connector's fixed literals/overrides with IP-family filtering.
  `localhost` and `*.localhost` count as loopback with the system resolver
  unless an override is configured, in which case its addresses are checked;
  custom DNS and other unpinned names still require remote-traffic consent
  without a preflight lookup, preventing DNS rebinding and resolver waits.
  Proxy-resolved target names remain unproven despite client overrides, and
  proxy addresses use the connector's host spelling. HTTP forward-proxy
  authority checks cover HTTP/1.1 and h2c with fixed, templated and auth-written
  Host headers; per-run Host values/names require the warning. Session protocols
  use their actual CONNECT target. MASQUE requires the canonical routing
  template for local classification; custom or per-run templates require the
  warning even with loopback target and proxy origins. OAuth token endpoints use
  the same origin, fixed-address and NO_PROXY checks; external-browser
  authorization names remain unproven. Nested conflicting OAuth profiles
  are refused consistently before acquiring any token, while valid
  single-OAuth multi-auth remains supported (#295, #296). Empty optional
  OAuth authorization URLs are skipped; present values are still checked.
- Desktop imports: refresh the selected workspace's environments, profiles,
  history and request tree after a spec import or bundle import. Open tabs for
  replaced requests now reload when clean; unsaved drafts and running sends or
  sessions are preserved safely.
- Diagnostics: `tcp.reply_after_half_close` now uses the retained stream transcript to verify that received bytes followed Anvil's half-close, and reports only those bytes. Missing transcript evidence no longer produces a chronology claim (#285).
- Diagnostics: cancellation findings now use the local-client scope only when
  dispatch recorded no request bytes; canceled requests that may have reached
  the peer use the client-to-peer scope.
- DTLS over MASQUE: when the tunnel ends while a handshake flight is being
  written, the failure is now always `DtlsHandshakeFailed` in the
  `DtlsHandshake` phase, with the write error as its message. It used to be
  `RequestWriteFailed` or `DtlsHandshakeFailed` depending on which side
  noticed first (#270).
- Desktop: the update dialog shows release notes as readable text instead of
  raw Markdown. GitHub callouts read "Warning: …", emphasis, quote, heading
  and code markers are dropped, bullets read "•" and links read
  "text (url)". The notes are still text: nothing is rendered as markup and
  links are not clickable.
- The ignored Python `websockets` permessage-deflate interoperability test
  now runs on `websockets` 14 and 15 as well as 13.x: its fixture
  feature-detects the negotiated extensions (`.extensions` on 13.x, the new
  asyncio `ServerConnection.protocol.extensions` on 14/15), and the supported
  version range is documented where the run instructions live (#275).
- Desktop: switching a request to MCP now saves the default `tools/list`
  operation, so the editor shows exactly what will be sent and Send no longer
  refuses a new MCP request for missing settings (#286).
- Desktop: choosing `.proto files…` as the gRPC schema source now records it as
  `proto_files`, not a descriptor set, even though the controlled select
  re-renders while the native dialog is open; the choice is merged into the
  latest draft rather than one captured before the dialog opened (#287).
- Desktop: the vault-authority confirmation dialog tells two identically named
  proxy or TLS profiles apart with a short id suffix, and when the difference
  is past the third DNS override it says how many more differ instead of
  falling back to the generic "connection settings differ" line (#319, N4).

### Added

- Adopt published `contracts-edge-0.9.11` (`390edbd5b2485af0988e02f7827fde778d76ae0a`)
  byte-exact, with the accepted unchanged EXISTING shared v1 freeze and strict original
  diagnostic negative expectations, reader vocabularies and producer description parity.
  Read-only preview stays unverified/unknown; the real historical Alloy golden is unchanged.
- Add the separately source-audited Edge v0.9.11 catalog and actual release-asset locks
  at `c764084b3b51c3f7ffde268c039688d35e49c553`, selected as the lab/new-profile
  default qualified at source `28876cc` by the hosted runs above. Preserve 0.9.5/7/8/9/10
  catalogs, locks and nightly coverage. Record lifetime/cancellation, timeout, H1 headers/pooling
  and plugin deltas in `docs/audit/gateway-0.9.11-delta.md`, including the source qualification
  and its limits.
- Desktop diagnostics: a read-only JSON import preview for shared diagnostic-report,
  finding and reference v1 contracts, plus Alloy CLI JSON. Bounded browser file/paste
  input and a stateless IPC parser preserve redacted producer facts as unverified
  claims with unknown Anvil confidence, including forged authentication claims.
  Pins the additive `contracts-edge-0.9.9-r2` contracts and a real immutable Alloy
  hosted exporter golden. No requests, persistence, vault access or Edge lookups
  follow an import (ferrum-edge/ferrum-alloy#27; cross-repo qualification pending).
- Diagnostics: a `ferrum-edge-0.9.10` compatibility catalog for Ferrum Edge
  v0.9.10 (553 source-audited outcomes, `docs/audit/gateway-0.9.10-delta.md`).
  It knows the release's new `ai_prompt_shield` MCP refusals: `400`
  `{"error":"MCP request body could not be inspected"}` with message
  `unsupported_charset` for a non-UTF-8 request charset (GHSA-4f9m-cfqg-fhx9)
  or `jsonrpc_request_unparseable` for a body it could not parse that may
  still carry a tool call (GHSA-f2jp-59r9-fp64), and records that
  `mcp_gateway` answers a non-UTF-8 charset with its JSON-RPC `-32600`.
  It also records `unsupported_content_encoding`, a refusal Edge has sent
  since v0.9.9. Issue #282 backfills it into the 0.9.9 catalog as well; the
  0.9.8 catalog still does not match it. Profiles declaring v0.9.9 match this
  existing refusal but do not match the two new v0.9.10 refusals.
- Diagnostics: a `ferrum-edge-0.9.9` compatibility catalog for Ferrum Edge
  v0.9.9 (553 source-audited outcomes, `docs/audit/gateway-0.9.9-delta.md`).
  It knows the release's new public signals: the `400` refusals of an empty
  path segment and of a `;` path parameter on a route without
  `allow_path_parameters` (GHSA-fcqw-793q-wg5x), the `421 Misdirected
  Request` of a retired Gateway listener, the MCP JSON-RPC refusals
  `-32014` (request changed after admission) and `-32015`/`-32016`/`-32017`
  (`rate_limiting` tool-call limits), the `ai_prompt_shield` MCP argument
  refusals, the WebSocket `permessage-deflate` negotiation `502` and `1007`
  close, and OpenAPI-bridge tool results whose text names a gateway error.
  Profiles declaring an older release do not match them.
- Diagnostics: Ferrum Edge v0.9.9's gateway diagnostic references (G01,
  #224). A Ferrum gateway profile can configure a diagnostic reference lookup
  (the admin listener URL, a token held as a vault secret or template, and
  optionally the gateway's namespace; desktop profile dialog). For a trusted
  gateway's response that carries `X-Ferrum-Diagnostic-Ref`, Anvil calls
  `GET /diagnostics/v1/refs/<ref>` as the response arrives and uses the
  `ferrum.diagnostic_ref.v1` record only when it binds to that response
  (reference, status, token, protocol, namespace, creation time). The new
  `ferrum.detail.*` findings cite it as `gateway_detail` evidence and are the
  only Ferrum findings that can be `confirmed`, and only when the request and
  the lookup both used verified TLS or a direct loopback connection.
  Refused (`401`/`403`), unknown or expired (`404`, with any owner-replica
  hint), rate-limited, malformed and mismatched lookups are reported and keep
  the public evidence's confidence. The header alone is never trusted, and
  the token is sent only to the admin listener, redacted, and never logged
  or recorded. The admin URL must be `https` (always verified, whatever the
  request's TLS profile bypasses or overrides) or plain `http` to a loopback
  address literal, or the lookup is refused before sending; it is bounded
  at 2 s to connect and 5 s in all, retries once when the record has no
  detail yet, and never follows a redirect. A record must carry every key
  the schema requires, and one with an error class outside the pinned
  vocabulary is capped at likely. Bundle imports drop gateway profiles'
  lookups with a warning, and a full backup restore keeps them paused
  ("diagnostic lookup paused" on the record) until the restored workspace is
  allowed on this device, the same seal as the device's workload identity;
  an imported profile that
  covers an existing profile's hosts is reported, and a record names the
  profile used when several match its destination.
- Failure matrix: TRUST-009 (cross-tenant lookup), TRUST-010 (expired
  reference) and TRUST-011 (spoofed reference) are no longer blocked: engine
  tests cover them, and on Ferrum Edge v0.9.9 and later the lab's `core`
  profile turns references on (`FERRUM_DIAGNOSTIC_REFS=all`), signs
  `diagnostics:read` tokens with an `ns` claim, and runs them with G01-001
  and G01-002 against the real gateway (skipped on earlier releases).

### Changed

- Desktop: macOS 11 is now the minimum supported version.
- Documentation: link Anvil's contract pin to the immutable Ferrum contract
  release and describe the central store, consumed files and re-vendoring rule.
- Documentation: reconcile the completion report's current-state statements
  with `main`: 14 lab profiles including `mcp`, the four supported Edge
  releases (0.9.5/0.9.7/0.9.8/0.9.9), eight `X-Gateway-Error` tokens from
  0.9.8, and the published `anvil-v0.1.1` preview assets, checksums and
  updater signatures against still-missing platform signing (#276).
- CLI help: `spec-drift --import` now points to the import id printed by
  `import-spec` (there is no `--json` flag), and `doctor` lists the checks it
  performs (data dir, system trust store, profiles, engine/catalog) instead of
  claiming a keychain self-check (#277).
- Keychain unlock now explains when macOS refuses access to a stored profile key
  after an app update, and how to allow Ferrum Anvil in Keychain Access and retry.
- REL-003 records the verified signed in-app update from 0.1.0 to 0.1.1 on
  macOS arm64, with the release runs and updater key evidence; Windows and Linux
  remain untested.

- New Ferrum gateway profiles default to `ferrum-edge-0.9.10` (desktop dialog
  and CLI), and the failure lab's default pin is Ferrum Edge v0.9.10
  (`lab/gateway/RELEASE.lock`, the release's published sha256 for every
  asset). v0.9.9, v0.9.8, v0.9.7 and v0.9.5 stay supported with `--release`;
  the nightly lab runs all five. No lab scenario changes: the lab sends no
  non-UTF-8 charset and configures no `ai_prompt_shield`. The vendored
  contracts stay at `contracts-edge-0.9.9`, which `ferrum-contracts` maps to
  Edge v0.9.10 too; the contract drift test now checks the 0.9.9 and 0.9.10
  catalogs against it. `anvil-lab` lists supported releases in version order
  (`v0.9.10` after `v0.9.9`).
- New Ferrum gateway profiles default to `ferrum-edge-0.9.9` (desktop dialog
  and CLI), and the failure lab's default pin is Ferrum Edge v0.9.9
  (`lab/gateway/RELEASE.lock`, the release's published sha256 for every
  asset). v0.9.8, v0.9.7 and v0.9.5 stay supported with `--release`; the
  nightly lab runs all four. On v0.9.9 the lab's AUTH-021 signs a path
  without `;` and checks that the `;` path is refused with `400`, and
  MESH-026/027 check that the gateway resets a UDP tunnel that ended on a
  socket error with `RST_STREAM(CONNECT_ERROR)`.
- The vendored Ferrum contracts move to `ferrum-contracts`
  `contracts-edge-0.9.9`, including the `ferrum.diagnostic_ref.v1` schema and
  fixtures. `X-Ferrum-Diagnostic-Ref` is released in Ferrum Edge v0.9.9: the
  0.9.9 catalog records it, and the contract drift test counts it among the
  headers Anvil reads and checks Anvil's lookup reader against the pinned
  schema.

## [0.1.1] - 2026-10-01

### Changed

- No functional changes. Released to exercise the in-app upgrade from 0.1.0
  (signed update, verified and installed by the app).

## [0.1.0] - 2026-10-01

### Changed

- The desktop API standards view and mutations return ruleset metadata and
  load status without source text. The selected ruleset's text is fetched on
  demand when its details are opened.

- Workspace bundles now omit profile-wide API standards unless explicitly
  included (`--include-standards` in the CLI or **Include API standards** in
  the desktop). Bundle imports keep those rulesets disabled, recompute their
  hashes, and enforce profile-wide limits together with local records.
- Bundle imports append new API standards records after existing ones. Replace
  keeps a matching local ruleset's enabled flag and position; only new
  rulesets arrive disabled. Full backups continue to restore their order and
  enabled flags.

### Added

- MCP (Model Context Protocol, JSON-RPC over Streamable HTTP) as a request
  kind (`protocol: mcp`, `RequestSpec.mcp`). One request is one operation
  (`tools/list`, `tools/call`, `resources/*`, `prompts/*` or any raw
  JSON-RPC request or notification) in a session of its own: the engine
  sends `initialize` and `notifications/initialized`, carries the
  `Mcp-Session-Id` and the negotiated `MCP-Protocol-Version`, reads JSON or
  event-stream answers to each POST, and ends the session with `DELETE`.
  Every exchange is an ordinary HTTP execution (auth per send, TLS and proxy
  profiles, limits, deadlines, cancellation, redaction). The session id is a
  credential: it is sent as a sensitive header and redacted in records,
  previews, history and exports. The record's notes say how the session
  went (server text in them redacted like the record); a failed handshake is
  the result, with the operation not sent and a session it opened still
  ended. One deadline, the request's total timeout, covers the whole
  session. See docs/protocols.md §3.14.
- Assertions `json_rpc_error {code}`, `json_rpc_result`, `mcp_is_error`,
  `tool_present` / `tool_absent` (in a `tools/list` result) and
  `tool_input_schema` (the listed schema, or its SHA-256 over sorted-key
  JSON). `json_path` reads the JSON-RPC response of an event-stream answer,
  so `$.result.structuredContent…` works for both kinds of answer.
- Diagnostics: a JSON-RPC error in a 2xx body is an application failure
  (`app.jsonrpc_error`, with the code's JSON-RPC 2.0 meaning), and so is an
  MCP tool result with `isError: true` (`app.mcp_tool_error`). With a trusted
  Ferrum profile, JSON-RPC errors are matched against the release catalog's
  `mcp_gateway` and `a2a_gateway` outcomes by status, code, message and the
  `data.gateway` marker (their bodies echo the request id, which no fixed
  pattern matched), so a `-32001` gets the `plugin.mcp_gateway.tool_denied`
  explanation; a matching code with another message is reported only as
  consistent with those outcomes (`ferrum.jsonrpc_code`).
- MCP "discover tools": `App::mcp_discover_tools`, `anvil mcp-discover
  <request>` and the desktop MCP tab's **Discover tools** run `tools/list`
  with a saved MCP request and save one request per tool beside it, with
  arguments from each tool's `inputSchema` (examples, defaults, constants,
  then blank required values) and checks that the call is a result the tool
  did not mark as an error. A tool name or argument text holding `{{` is
  never read as a variable reference. See docs/import.md.
- CLI: `anvil send --url … --mcp-list-tools | --mcp-call TOOL [--mcp-args
  JSON]` (and the same on `anvil add`) make an ad-hoc MCP request.
- Desktop: MCP in the protocol list, an MCP tab (operation, arguments,
  protocol version, client info and capabilities, session options) and the
  new assertions in the Tests tab.
- Lab: an `mcp` profile runs the pinned Ferrum Edge with `mcp_gateway` in
  aggregate-router mode in front of a fixture MCP server
  (`anvil_fixtures::mcp`): allowed, denied, hidden and unconfigured tools,
  schema validation of arguments, unknown tools, a request without a session
  and a tool's own error, each cross-checked with the catalog outcome and the
  calls that reached the server (docs/lab/mcp.md).
- Load: a plan with an MCP request is refused before traffic
  (`mcp_unsupported`); an MCP load unit is a follow-up.

- Desktop: update check and upgrade. **Settings → Updates → Check for updates
  when Anvil opens** (the existing `check_for_updates` setting, still off by
  default) asks the GitHub Releases API for the latest published
  `anvil-vX.Y.Z` release once per launch, after unlock; **Check now** asks on
  demand. A newer release shows a prompt (**Upgrade…** / **Later**) and an
  **Update** chip in the status bar. **Upgrade…** shows the release notes and,
  in a build that carries the owner's updater public key, downloads the update,
  verifies its minisign signature (`tauri-plugin-updater`), installs it and
  offers **Restart now**. A build without the key (every build until the owner
  configures it), and `.deb`/`.rpm` installs, open the release page instead.
  The app requires the signed version (`requireSignedVersion`), so an unsigned
  `latest.json` cannot pass an older signed build off as newer. The release
  workflow creates signed updater artifacts and `latest.json` only for a tagged
  release with that key, which lives in the protected `release` environment.
  The release workflow now signs only tagged releases (dry runs are unsigned)
  and, as defense in depth, keeps signing material out of the compile step:
  the updater key and the Apple credentials go to the `tauri bundle` step,
  and the Windows certificate is imported just before it and removed after.
  A manual release must run from its tag, and every job builds the tag's
  exact commit (docs/release.md, In-app updates). The launch check fails
  silently; the request carries only Anvil's version.
- Contract drift: compare observed traffic with an OpenAPI description
  (`anvil_contract::analyze`). Exchanges are routed to operations through
  the declared server base paths and checked for undeclared paths, methods,
  statuses, media types, request body types and query parameters; JSON
  bodies that do not match their schema; missing required parameters and
  response headers; deprecated operations; unknown servers; and calls slower
  or larger than an `x-anvil-expectations` budget. Findings are grouped with
  a count and a coverage table lists every operation. Suggested revisions
  are dialect-aware patches (additions recommended, relaxations not) with
  schemas inferred from the shape of observed bodies, never their values;
  undeclared paths keep only short lower-case words (other segments become
  parameters) and map keys become `*`. `revise` returns the revised
  description, an RFC 6902 JSON Patch and a digest; reimporting applies only
  the previewed digest.
- CLI: `anvil spec-drift <spec> --har FILE` (no profile) or
  `anvil spec-drift --import ID` (an imported spec's history) prints the
  report, writes `--revised`/`--patch`, and exits 2 at `--fail-on`.
- Desktop: an imported spec in the Contract view has a **Live traffic** tab
  (differences, suggestions to select, coverage, undeclared endpoints) that
  saves the revision or its JSON Patch (file purpose
  `spec_revision_export`) or reimports it as the import's new version after
  a preview. The response panel shows a **Contract** tab for a send of a
  request that belongs to an OpenAPI import.
- Diagnostics: vendor Ferrum contracts at `contracts-edge-0.9.8` and verify
  their SHA-256 pins in the offline CI suite. See
  [ferrum-contracts.md](docs/ferrum-contracts.md) for the pin and update steps.
- API standards: check OpenAPI descriptions against a team's own rules.
  A ruleset (YAML or JSON, `anvil_ruleset: 1`) targets version-neutral
  objects (operations, parameters, responses, media types, schemas,
  properties, servers, tags, security schemes, or any node by JSONPath) with
  checks such as `pattern`, `casing`, `enumeration`, `includes`, `length`
  and `schema`, so one standard applies to Swagger 2.0 and OpenAPI 3.0, 3.1
  and 3.2 alike. Rulesets layer in order, may extend the built-in
  `anvil:recommended` rules and change or turn off inherited ones, and are
  checked when loaded. Each finding names the rule, the JSON Pointer and the
  line and column to edit, and how to fix it; body examples are validated
  against their schemas. New crate `anvil-contract`; see
  `docs/contract.md` and `samples/api-standards/`.
- CLI: `anvil lint-spec <spec> [--ruleset FILE]...` prints text, JSON or
  SARIF 2.1.0 (for code scanning) and exits with 2 when a finding reaches
  `--fail-on` (default `error`), and with 3 on a local error, including a
  description too large to lint completely unless `--allow-incomplete` is
  passed. It needs no profile.
- Desktop: a **Contract** view checks the workspace's imported OpenAPI
  descriptions, or a chosen file, against the profile's API standards,
  filters findings by severity and exports JSON or SARIF. Rulesets are kept
  as separate encrypted records, added from a file (file purpose `ruleset`),
  replaced, enabled and removed there; each can be up to 1 MiB, with bounded
  count and aggregate size. Existing settings rulesets migrate on profile open.
  A change that would not load with the others is refused. The settings dialog
  never changes them. Rulesets travel in bundles and full backups.

- Desktop: a linked local file that a saved request names (for example one
  imported from another machine) can be repointed to where the file is on
  this device. When the file is not chosen yet, or is missing or changed,
  **Choose new location…** opens the native dialog for that request and
  reference (`file_choose` with the new purpose `linked_file_relocate`,
  the referrer and `old_path`). The backend rewrites every reference to the
  old path in that request only (filing a new revision) to the canonical
  path of the regular file picked there, moves the request's binding to it
  in the same transaction, and never looks at the old path. Other requests
  naming the old path stay unbound. The editor then reloads the saved
  request. The new path is saved in the request, so a later export carries
  it; the export preview warns that linked local files are named. A load
  plan's linked-file dataset offers the same **Choose new location…**: the
  backend rewrites that dataset only, and the load view then reloads its
  datasets.
- Desktop: an imported collection's root folder has a **Workspace scope** tab
  in its folder settings. It shows whether the collection is isolated from
  its workspace (the default) or opened to it on this device, and which
  variables, environments, auth, run values and identities its requests
  resolve either way. **Open to workspace…** asks for confirmation first;
  **Isolate again** does not. Ordinary folders have no such tab, and an
  import still never opens a collection.
- CLI: `anvil storage-cleanup` prints the profile's last storage cleanup:
  when it ran, how many orphaned revisions it removed and stored files it
  released, and the kind and id of each stored object that did not decode
  (which keeps every stored file until it is repaired or deleted).
  `--json` prints it as JSON; `--now` runs a pass first. The desktop exposes
  the same record through the `storage_cleanup_last` command
  (`api.storageCleanupLast()`); it has no screen for it yet.
- Desktop: a linked local file that a saved request or dataset names (for
  example one from an imported bundle) can now be chosen on this device. The
  request's binary body or multipart part, its gRPC schema, and a load
  plan's dataset show the file with its binding state: chosen on this
  device, not chosen, or chosen but missing or changed since. **Choose
  file…** or **Rebind…** opens the native dialog for that request or
  dataset. The backend still binds only the exact file the reference names
  (canonical path, regular file, and that request or dataset), and the new
  read-only `linked_file_status` command reads no file and never looks at a
  path that was not chosen. The import preview points to where linked files
  are chosen, and the refusal of an unchosen linked file names Choose file…
  instead of saying the chooser is not available.
- Diagnostics: a `ferrum-edge-0.9.8` compatibility catalog for Ferrum Edge
  v0.9.8 (540 source-audited outcomes, `docs/audit/gateway-0.9.8-delta.md`).
  It knows the new `X-Gateway-Error: request_timeout` token: a route's total
  request timeout that expired before any backend held the request. Anvil
  reports it as a gateway-side timeout, not a slow backend, and on v0.9.8 a
  route-timeout 504 with `backend_timeout` means a backend held the request.
  Profiles declaring an older release report the new token as unknown.
- Load testing covers every gRPC call mode: client-streaming and
  bidirectional calls are load units of their own (`grpc_client_stream`,
  `grpc_bidi_stream`). Each unit is one call: the request's scripted
  messages, a half-close, and reading until the terminal status, on the same
  pooled channels as unary calls. Reports add the messages sent to the gRPC
  and stream counts; no round trip is claimed.
- Load testing covers UDP and DTLS through a MASQUE (CONNECT-UDP) proxy or a
  mesh HBONE datagram tunnel. Every exchange opens its own tunnel, and the
  report counts them (attempted, established, refused by the proxy, failed,
  timed out, canceled when the run stopped) with the tunnel setup time. An
  exchange whose tunnel did not open is incomplete, never "no response
  observed". The preflight names the proxy the traffic goes to (with
  variables resolved), and warns that traffic leaves this machine when
  either the target or the proxy is not local. Runs over different datagram
  paths are not compared. A plan that mixes direct and tunneled exchanges,
  or two kinds of tunnel, is refused (`mixed_tunnels`), and so is UDP
  through a MASQUE proxy while a proxy profile routes the request
  (`masque_through_proxy`), which the engine would refuse on every send.
  A target the HBONE profile's `NO_PROXY` list bypasses is sent directly,
  as the engine does: it counts as a direct exchange, and HTTP or gRPC to it
  is not refused in persistent mode (`hbone_persistent`).
- Load plan checks refuse a gRPC call the engine would refuse on every send,
  such as gRPC-Web with client or bidirectional streaming
  (`grpc_unsupported_combination`, quoting the engine's reason).

### Changed

- Docs: refresh the completion report, architecture and load docs for the
  Ferrum Edge v0.9.8 default pin and its 540-outcome catalog, mark G01
  implemented on Edge main (not in a release), correct the load limitations
  (native client-streaming and bidirectional gRPC are supported; only their
  gRPC-Web forms are refused), and record the plan to adopt the gateway
  diagnostic reference. See
  [diagnostics.md](docs/diagnostics.md#adopting-the-gateway-diagnostic-reference-g01).
- Load testing: JSON dataset cells keep their source text, including number
  spelling such as `1.50` or `1e2`, nested `\u` escapes, and nested duplicate
  keys.
- CI: Dependabot now covers GitHub composite actions, keeps patched vendored
  crates pinned, and leaves coordinated Tauri updates for a manual bump.
  Dependabot dependency PRs may require manual license and generated-contract
  updates before the required CI checks pass.
- New Ferrum gateway profiles default to `ferrum-edge-0.9.8` (desktop dialog
  and CLI), and the failure lab's default pin is Ferrum Edge v0.9.8
  (`lab/gateway/RELEASE.lock`, the release's published sha256 for every
  asset). v0.9.7 and v0.9.5 stay supported with `--release`; the nightly lab
  runs all three. Lab scenarios whose public signal changed in v0.9.8 (HBONE
  relay-synthesis refusals are now 403, an injected
  `X-Gateway-Upstream-Status` is stripped) expect the running release's
  signal.
- Encrypted-transfer bundles now use bundle format 2: the encrypted vault is
  bound to every other entry of the bundle, so a bundle changed after export
  is refused before any secret is restored. Encrypted bundles exported by
  earlier builds (format 1), including whole-profile zip backups from early
  development builds, are refused on import; export them again with this
  version. Share-safe bundles of either format still import, but only
  without a passphrase: one given for a bundle that is not encrypted is
  refused, since it would verify nothing.
- Desktop: opening another profile now locks the previous one and stops its
  runs, sends, sessions and load runs. Each records only into the profile it
  started under, and a load report that finished while its profile was
  locked is saved when that profile is next unlocked, never into another.
  Progress of a closed profile's work no longer reaches the new profile's
  window, and its sessions cannot be driven from there. A JWT-SVID token
  file is read through links (such as a Kubernetes projected token), but
  the file opened must be a regular file of at most 16 KiB.
- A bundle import or full-backup restore now seals, on this device only,
  every workspace it writes into, including Duplicate copies and new
  workspaces: its requests are refused this device's workload identity
  (JWT-SVID or X.509-SVID), that is a JWT-SVID from the Workload API or a
  token file, and a TLS profile, the request's own or its proxy's, whose
  client identity is an X.509-SVID from the Workload API, until you allow it
  with **Allow on this device** in the workspace settings' Auth tab or
  `anvil workspace allow-device-identity <workspace>` (a workspace id, or an
  exact name no other workspace has). A JWT-SVID from a vault or variable
  value is unaffected. Seals are never exported or backed up, so after
  restoring your own backup on a new device, allow each workspace you trust.
  The desktop now binds a token file by the path you chose rather than the
  file it resolved to, so a Kubernetes projected token keeps working after
  it rotates; a projected token file bound by an earlier build names the
  file of one rotation, so choose it again. A run or load run of a closed
  profile ends with a generic message in the new profile's window.
- Bundle imports now store the load plans and history records a bundle
  carries (exports include load plans, and list a plan left out because it
  names a deleted object among the excluded items), and a Duplicate import
  gives them new ids. A history record that is not a valid execution record
  is left out with a warning instead of refusing the bundle, one dated after
  the import is stored with the import time, and a record overwritten under
  Replace no longer leaves its old response body behind. Approving an import or restore into an existing workspace now names
  the previewed file's `bundle_sha256`, and a file that changed since the
  preview is refused (CLI: `--bundle-sha256`, which a `--dry-run` checks
  too). Imported OAuth 2 profiles no
  longer keep a token-cache id, a Duplicate preview no longer lists foreign
  secrets, and profile headers with key-derivation costs outside the bundle
  bounds are refused before unlocking. The CLI treats an empty
  `ANVIL_EXPORT_PASSPHRASE` as unset and says to unset it when importing a
  bundle that is not encrypted.
- A vault secret is now sealed together with the workspace that owns it, so
  a secret whose owner is changed in the database file no longer decrypts.
  Database schema 2 re-seals existing secrets once, in one transaction, when
  a profile is opened or unlocked, trusting the owner each row names at that
  time. A secret that already failed to decrypt is left as it is (it still
  fails and can be deleted) and counted in the log; a secret already sealed
  for its owner in a database still marked schema 1 fails the unlock and
  nothing is written. Earlier builds refuse a
  schema 2 database, and a full backup made from one, as newer. Restoring a
  checkpoint refuses a newer or foreign one before touching the profile. The
  desktop reads an imported bundle or backup and derives its key on a worker
  thread, one import at a time. The key a preview derives is not kept for the
  import that follows.
- Full-backup restore: the preview now says when Replace restores the
  backup's app settings, which then apply to every workspace in the profile.
  A load report of a workspace that is not in the backup is left out with a
  warning, as a history record already was, instead of refusing the
  restore, and a restored history record dated after the restore is stored
  with the restore time.
- Profile headers now carry a MAC, under a key derived from the data key,
  over their protection mode, checked at every unlock and before a
  passphrase change or conversion rewrites the header, so a header edited to
  claim keychain mode (or stripped of the MAC) no longer opens a profile
  converted to a passphrase from its old keychain entry. A conversion tags
  the keychain entry before it writes the passphrase header, and stops with
  nothing changed if the credential store refuses; an old entry the store
  refuses to delete is overwritten with a marker that opens nothing. Headers
  and keychain entries from earlier builds still open, are trusted as found
  at their first unlock on this build, and are upgraded then; a keychain
  header without a MAC that carries passphrase or recovery wraps is refused.
  An old entry left by a conversion done in an earlier build stays usable
  by a header edited back to keychain mode (MAC and wraps removed) only if
  the store refuses both to delete and to overwrite it, and a copy of the
  header saved before a conversion opens from that entry until it is removed
  or overwritten. Keychain entries
  written by this build are not readable by earlier development builds.
  Header writes use a temporary file per writer under an advisory lock
  (`profile.lock`), and a writer holding the lock removes temporary files
  older than ten minutes. Settings lists a keychain entry whose removal is
  still pending, offers neither converting nor changing the passphrase until
  the profile's mode is known, and stays open until a new recovery key is
  confirmed stored. A conversion reports the old entry as removed whenever
  the delete succeeded.
- A spec reimport now also compares the settings of the folders inside the
  import: a folder's name, description, settings, variables and auth (a
  Postman folder's auth or variables, an OpenAPI tag's description), by the
  same rules as the import's own scope (keys `folders/<id>/…`). A folder
  only the source or only your workspace has is not compared: a new one
  still arrives with the requests added in it, and one gone from the source
  is left in place. An apply is refused, with nothing written, when one of
  these folders changed after the diff was made.
- A reimport no longer overwrites a request you renamed. A request's name,
  description and tags are each compared on their own, like its spec: a
  request you renamed keeps your name when only its spec changed upstream
  (the spec is still updated), and one the source renamed too is a conflict
  kept until you approve overwriting it. A declined conflict keeps only the
  parts you edited: the rest of what changed upstream is still applied, so a
  request whose name conflicts gets the source's new spec and keeps your
  name (`ReimportChange::conflicting_fields` lists the parts that conflict).
  A rename by the source alone is now applied; before, it was ignored unless
  the spec changed as well. For an import made by an earlier build, this
  works from its stored original file unless it was reimported since; then
  a name that differs from the source's awaits approval.
- A reimport now refreshes the import's source record in the same
  transaction: it then holds the file just applied as the stored original,
  with its name, hash, size and import time, instead of the first import's.
  The file it replaces is released from the attachment store in that
  transaction unless something else still references it (another import of
  the same file, or a saved request body or dataset) or you attached the
  same file yourself, even to a request or dataset not saved yet.
- **Breaking (API):** `App::spec_reimport_apply` takes the name of the file
  it applies: `spec_reimport_apply(import_id, bytes, file_name, approval)`.
- **API:** `App::register_load_run` registers a load run with its profile
  before its job is prepared; the returned guard's tokens are canceled when
  the profile locks or the run's workspace is deleted (the desktop stops the
  worker then). It fails, registering nothing, when whether the workspace
  exists cannot be read. `App::save_load_report` now fails with
  `AppError::NotFound` once the report's workspace is deleted.
  `App::clean_up_storage` runs a storage cleanup pass now and returns what it
  removed and which stored objects did not decode;
  `App::clean_up_storage_if_due` runs one only when opening a profile would
  (`cleanup::CLEANUP_INTERVAL`), and `App::last_storage_cleanup` returns the
  last pass. `anvil_app::logging` installs the log the desktop and the CLI
  write to (`log_to_file`, `log_to_stderr`).
- **Breaking (API):** `App::release_attachment` keeps a file a user attached
  (`App::put_attachment`) and returns `false` for it, even when nothing
  references it. `App::save_request`, `App::create_request` and
  `App::save_dataset` can now fail with `AppError::Invalid` ("an attached
  file ... is no longer stored; attach it again, then save") when they name a
  stored file the item did not hold before and that is not stored.
- **Breaking (API):** `anvil_load::RefusalCode` no longer has
  `grpc_client_streaming`, `grpc_bidirectional`, `udp_masque` and
  `udp_hbone` (those plans are now load tested), and adds `mixed_tunnels`,
  `grpc_unsupported_combination` and `masque_through_proxy`.
- The export preview now lists each linked local file path the bundle will
  carry, with the request or dataset that names it (`linked_files`, as
  `request 'Upload': /path/to/file`), beside the existing warning that
  linked local files are named. A path repointed with **Choose new
  location…** is a path on this device, so the preview shows which ones
  leave with the export. The bundle's manifest does not repeat them. The
  desktop export dialog lists them under its rebinding warning (Windows
  paths without the `\\?\` verbatim prefix), and `anvil export --preview`
  prints them.

### Fixed

- Windows: the DNS and replay-guard fixtures now bind UDP (including QUIC)
  on port 0 before binding TCP to the assigned port. If TCP refuses the port,
  they retry up to 64 times while holding rejected UDP candidates, and the
  final error lists the ports tried.
- The failure lab's EARLY-001 and EARLY-002 test the gateway's pending
  0-RTT window deterministically. The client's "offered and accepted"
  evidence does not prove the gateway saw the request early: Ferrum Edge
  classifies each HTTP/3 stream when it accepts it and handles a 0-RTT
  stream accepted after its handshake as 1-RTT (RFC 8470 section 6.4), and
  lab run 36557709775 got one 200 for EARLY-002's PUT and failed (#221).
  The scenarios now reach the gateway's HTTP/3 listener through a UDP relay
  fixture (`127.0.0.1:17302`). The relay holds the client's
  Handshake-space packets (its TLS Finished), its 1-RTT packets and any
  packet it cannot read, while its 0-RTT packets pass. It releases the
  Finished on an event: the backend receiving a request of the round's
  method, or the gateway logging its refusal. When neither happens, it
  releases after at most 2 s. The gateway's handshake is therefore still
  pending when it handles the 0-RTT stream.
  - A request of the method that reached the backend before the release
    was processed while the handshake was pending. For EARLY-002's PUT that
    is a hard failure.
  - EARLY-001 requires its admitted GET to arrive before the release,
    unless the hold ran to its cap.
  - EARLY-002 also accepts a 425 with the refusal log after the cap.
  - A round whose hold ran to the cap and that then served the permitted
    shape (one 200, no retry, one backend request without `Early-Data`, no
    refusal logged) is retried. Running out of rounds fails; there is no
    run-time skip.
  - The client's queued 1-RTT data, such as EARLY-002's retry, waits for
    the first gateway datagram relayed after the release, and 20 ms more on
    releases before v0.9.8. Their accept loop can take a 1-RTT stream that
    arrives with the Finished for early data (ferrum-edge#5761).
  - 1-RTT data coalesced into a Handshake datagram goes out without that
    wait. The check detail counts such datagrams (#223).
- UDP load-scenario silence coverage keeps its non-responding target socket
  bound for the whole sub-case, then checks ICMP-unreachable counts on a
  released port with up to five fresh-port retries for parallel UDP replies.
  PROTO-020 uses the same bounded retry for its ICMP-unreachable assertion;
  both tests fail clearly if every attempt receives foreign traffic.
- The effective-request preview reports a multi-auth as varying per send
  when any of its profiles is HMAC, DPoP, JWT, WS-Security or JWT-SVID
  (nested sets included), and an SSE preview with such a multi-auth says
  each send is signed again. It used to report, say, an API key with HMAC
  as not varying, with no note, although the HMAC signature changes on
  every send. A multi-auth of static credentials (bearer, Basic, API key,
  a cached OAuth2 token) is still shown as sent.
- Creating or duplicating a request (`create_request`, `duplicate_request`)
  checks that its workspace and folder exist and belong together in the
  write transaction that stores it, not before. A workspace or folder
  delete that committed in between used to leave the new request, with its
  first revision, under the deleted workspace or folder; the create is now
  refused and nothing is stored.
- HTTP/1.1 and HTTP/2: a request on a reused pooled connection that the
  server closed just as the request went out no longer fails with "closed
  before response" when resending it is safe. When none of it was written,
  the transport sends it once more on a new connection. When it may have
  been written and its method is idempotent, the engine signs it again (a
  new HMAC nonce, DPoP proof and JWT time claims, since the server may
  already have seen the first ones) and sends it once more on a new
  connection. The resend happens at most once per execution, never on a
  pooled connection or the one kept after `425 Too Early`, and is not a
  retry: it happens with retries set to 0 and does not count toward them.
  Both attempts are recorded, the second with the new attempt reason
  `reused_connection_closed` and the failure kind that preceded it. A
  written non-idempotent request, such as a `POST`, is never resent, even as
  the retry after `425 Too Early`; its message now says why. This also
  fixes an intermittent failure of the retry after `425 Too Early` when the
  server had just closed the kept connection.
- HTTP/3 with fallback to TCP: the fallback no longer sends a request over
  TCP that may already have been received over HTTP/3 unless its method is
  idempotent. It falls back when nothing of the request was sent over
  HTTP/3 (the QUIC connection or handshake failed before the request stream
  was written, or the server refused its 0-RTT early data unread and the
  resend after the handshake never started), whatever
  the method, or when the method is idempotent. A written non-idempotent
  request, such as a `POST` whose HTTP/3 stream was reset before a response,
  used to be sent a second time over TCP; it is now not sent again, and its
  HTTP/3 attempt's message says why. The fallback is now a new attempt of
  the engine, signed again (a new HMAC nonce, DPoP proof and JWT time
  claims): it used to repeat the HTTP/3 attempt's signature, which a server
  that checks for replays rejects. Both attempts are still recorded, the
  second with reason `protocol_fallback{from: h3}`.
- Server-sent events: each send of a stream is now signed afresh (a new
  HMAC nonce, DPoP proof and JWT time claims): the initial send, the TCP
  fallback after HTTP/3 and each reconnection. A stream used to be signed
  once, when it was prepared, and the fallback and every reconnection
  repeated that signature, which a server that checks for replays rejects,
  so such a server refused every reconnection. A reconnection is signed once
  its `retry:` delay is over and still sends `Last-Event-ID`; when the
  fallback is made is unchanged. A JWT's only per-send claim is `iat`, in
  whole seconds, so two sends within the same second can carry the same JWT
  (as can legacy Ferrum HMAC v1). The record's prepared request and auth
  facts are the last send's. A fallback or reconnection that auth cannot
  sign again is not made, and the session notes why; it is never sent with
  an earlier send's signature.
- Server-sent events: a send is now signed just before it is made, after
  the HTTP/3 checks, so an HTTP/3 attempt refused before any traffic (the
  automatic policy with an `http://` URL or through a proxy, which then
  falls back to TCP) is no longer signed. A send whose auth would add other query
  parameters than it did when the stream was prepared is not made
  (`unsupported_combination`): only headers are signed again for each send,
  and the URL is fixed. No current auth does this; an API key in the query
  is the same on every send. The effective-request preview of a stream with
  auth now notes that each send (the initial one, the TCP fallback and each
  reconnection) is signed again when it is sent, not with the signature
  shown.
- HTTP/3: a request on a reused pooled QUIC connection that the server
  closed (or let time out) just as the request went out is now sent once
  more on a new connection when that is safe, as over HTTP/1.1 and HTTP/2:
  at once by the transport when none of it left, else by the engine, signed
  again, for an idempotent method. A request the server rejected with
  `H3_REQUEST_REJECTED`, or whose HEADERS the closing connection cut short,
  was not processed: it is now reported `not_dispatched` and, on a reused
  connection, signed again and sent once more whatever its method (on a new
  connection the TCP fallback may now take it, whatever its method). A
  written `POST` whose connection closed under it is still not sent again,
  and its message says why. A pooled connection whose server sent `GOAWAY`
  is no longer handed out: its next request used to fail on it. The resend
  has reason `reused_connection_closed`, happens with retries set to 0 and
  does not count toward them.
- HTTP/2: a request on a reused pooled connection that the server refused
  unprocessed, with `REFUSED_STREAM` or by a graceful `GOAWAY` whose
  last-stream-id is below its stream (RFC 9113 §8.7), is now signed again
  and sent once more on a new connection whatever its method, a `POST`
  included; it used to fail. A stream above such a `GOAWAY` is now reported
  `not_dispatched`; a `GOAWAY` carrying an error code proves nothing and
  keeps the previous rules. Only an `RST_STREAM` with `REFUSED_STREAM` is
  now classified `h2_refused_stream`; a `GOAWAY` whose error code happens to
  be `REFUSED_STREAM` is `h2_go_away`.
- Saving a request (`save_request`) keeps the workspace, folder and position
  it has in storage, read in the save's write transaction, whatever the
  saved copy names; the name, description, tags and spec are saved as
  before. An editor's copy loaded before the request was moved used to write
  back its old folder and position, so the save silently undid the move.
  Only a new request is placed by a save; moving one takes `move_request`.
- Saving a request that is no longer stored (`save_request`, the desktop
  **Save**) is refused with "request (it was deleted) not found". An editor
  tab left open after its request, folder or workspace was deleted used to
  recreate the request on save, possibly under a deleted folder or another
  workspace's folder. New requests are made only by creating or duplicating
  one.
- Desktop Load: Discard is disabled while a new plan's save or Run… is on its
  way and disappears as soon as the save is acknowledged, before the list
  reload finishes. A save that lands after another plan or report was
  selected keeps that selection instead of reopening the saved plan. The
  discarded-plan guard is cleared on workspace switch.
- Desktop linked files: Choose new location… now names the hosts the file is
  used for (the request's saved URL, or a dataset's plan requests; host and
  port only, never the path or query; template variables are omitted), and
  asks before discarding a request tab's unsaved edits, which the relocation
  replaces with the saved request.
  Windows paths are shown without the `\\?\` verbatim prefix (`\\?\UNC\`
  as `\\`); the stored path is unchanged.
- Moving a request (`move_request`) reads and writes it in one write
  transaction and changes only its folder and position. It used to read the
  request first and save that copy afterwards, so a save or a linked-file
  relocation that landed in between could be undone, leaving the request
  naming its old, unbound path. A move never files a revision.
- Desktop Load: switching workspaces now clears the selected plan or report
  and closes a pending run confirmation, so the Load view never shows, saves,
  runs or deletes the previous workspace's plan; the plan editor also refuses
  to save or start a plan that belongs to another workspace. A live run's
  Stop control is kept. Unsaved plan edits and unsaved new plans are kept per
  workspace for the session (not written to disk): they are hidden while
  another workspace is shown, marked **unsaved** on return, and an edit is
  dropped once its plan is no longer in its workspace. A new plan is kept
  only once it has been edited: an untouched one is dropped when something
  else is selected or the workspace switches. An unsaved new plan has
  **Discard** instead of Delete, which removes it without asking the backend
  to delete a plan that was never saved. The sidebar row shows an edited
  plan's unsaved name. The previous workspace's plans and reports leave the
  sidebar at once instead of staying until the new workspace's lists arrive,
  and a report delete that completes after a switch no longer clears the new
  workspace's selection.
- The load preflight's "Traffic leaves this machine" warning now compares
  each destination's whole host: a host that only contains `localhost` or
  `127.0.0.1` (such as `localhost.example.com`) no longer counts as this
  machine, and a tunnel's proxy is judged apart from its target.
- The load preflight now judges the proxy profile a request is actually sent
  through, whatever its kind: a loopback target behind a remote HTTP, HTTPS
  or SOCKS5 proxy (as well as MASQUE or HBONE) warns that traffic leaves
  this machine, and each destination names that proxy. The profile's
  `NO_PROXY` list is applied as the engine applies it, so a bypassed target
  (including a UDP target under an HBONE profile, which was labelled "via
  HBONE proxy") is shown as direct and the proxy's host is not judged.
- The effective-request preview now shows what a WebSocket, SSE or gRPC
  request sends. A `ws://`, `wss://`, `grpc://` or `grpcs://` URL is
  previewed (before, it was refused, and a URL without a scheme was
  previewed as `https://`). A WebSocket over HTTP/2 or HTTP/3 shows its
  `CONNECT`, a gRPC or gRPC-Web call shows `POST` to the method's path with
  its request message as redacted JSON (and the size of the framed message
  sent), and each shows the headers the session transport adds or leaves
  out. The preview and the session build the request with the same code. An HMAC or DPoP signature in the preview
  covers the same method, path, authority and body as the one sent, with a
  `ws`/`grpc` URL signed as its `http` counterpart. An auth profile the
  session refuses (one that rewrites the body, or adds query parameters to
  a gRPC call) is shown as a request that would not be sent. Raw TCP and UDP
  say the preview is not supported for them.
- CLI: `anvil load create --rate N` and `--vus N` now hold `N` for
  `--duration` from the start, as their help says. Before, they built a
  single stage that ramped linearly from 0 to `N`, so `--rate 100
  --duration 20` planned 1,000 arrivals instead of 2,000. The plan is now a
  zero-duration step to `N` followed by a hold of `N` for `--duration`.
- The failure lab's `h3x`, `proxyproto` and `mesh` profiles declared the
  Ferrum Edge 0.9.5 catalog whatever release ran, so on the default pin their
  diagnoses used another release's catalog. Every lab profile now declares
  the running release's own catalog, and `anvil-lab run` and `up` refuse a
  release Anvil has no catalog for, or only one audited at another commit
  (#137).
  The `early` profile's ground-truth checks on 1-RTT HTTP/3 requests now
  accept `Early-Data: 1` (and EARLY-005 a 425 and its retry) on gateway
  releases before 0.9.8, which can mark such a request as early data
  (ferrum-edge#5775), and name that in the check detail; 0.9.8 and later
  stay strict.
- WebSocket over HTTP/2 and HTTP/3, SSE over HTTP/2 and gRPC (native and
  gRPC-Web, every HTTP version) now send an explicit `Host` header as the
  request's authority (`:authority`, or `Host` over HTTP/1.1), as HTTP
  requests do. Before, they sent the URL's authority while an HMAC or DPoP
  signature covered the explicit `Host`, so the server's signature check
  failed. A WebSocket over extended CONNECT is now signed, and recorded,
  with the method it is sent with (`CONNECT`) instead of `GET`. A DPoP
  proof for a WebSocket or native gRPC session is now bound (`htu`) to the
  `http` or `https` counterpart of its `ws`, `wss`, `grpc` or `grpcs` URL,
  the HTTP URL the request is sent to. Before, DPoP refused those sessions
  before sending anything.
- gRPC calls now use the workspace cookie jar as HTTP requests and SSE and
  WebSocket handshakes do: with the Cookies setting on, they send the
  stored cookies that match their URL (a `grpc://` or `grpcs://` URL counts
  as its `http://` or `https://` counterpart, so `Secure` cookies stay on
  TLS), within the workspace only, and the `Set-Cookie` of their response
  headers is stored when the call ends, unless the profile was locked or
  the workspace deleted since the call started. The server reflection
  requests of a call send the jar's cookies too, but their `Set-Cookie` is
  not stored. Before, gRPC ignored the jar as if Cookies were off.
- An SSE stream set to reconnect is no longer reconnected without
  `Last-Event-ID` when the id the server sent is not a valid header value
  (it holds a control character other than a tab), which would have asked
  the server to start the stream over. The session ends with a note that
  says why and never holds the id. Before, the reconnection silently left
  the header out.
- The effective-request preview now resolves the `Host` / `:authority` the
  way Send does: an explicit `Host` header wins over the URL's authority, and
  an HMAC or DPoP signature shown in the preview covers that value. Before,
  the preview signed for the URL's authority, so for a request with an
  explicit `Host` it did not match what was sent. The preview also shows the
  `Host` / `:authority` that will be sent (including a `Host` an auth
  profile sets) and the non-secret facts of the generated credential (for
  example the DPoP proof's `htu`), and when the auth profile cannot be
  applied (for example an HMAC request with a manual `Content-Digest`
  header, also beside a JWT-SVID the preview does not fetch) it says the
  request would not be sent, instead of showing it without its credentials.
- The effective-request preview now shows the body an auth profile rewrites
  as it is sent: a WS-Security request's body includes its `wsse:Security`
  header block (with the password redacted), and the body size is that of
  the body sent. Before, the preview showed the body without the header
  block and its size.
- A file you attach (a request body or multipart file, a gRPC schema file, a
  dataset) can no longer be deleted before the request or dataset that uses
  it is saved. Before, a release in between, such as a reimport releasing
  the source file it replaces while that same file was attached as a body,
  left the saved request naming content that was gone. An attached file is
  now marked in the attachment index and is released only when a request or
  dataset that held it is deleted or replaced (a request's revisions are
  deleted with it), never automatically. A save of a request or dataset that
  names a stored file it did not hold before, and that is not stored, is
  refused with a message to attach the file again. `App::delete_request` and
  `App::delete_dataset` now also release, in the same transaction, the files
  their item held that nothing else references; attachment index entries
  written by earlier builds read as not marked. A marked entry records when
  the file was attached. A duplicate of a request whose file is no longer
  stored still saves.
- A header an auth profile produces that is not valid on the wire (for
  example a token pasted with a trailing line break, or an API-key or JWT
  header name with a space) now fails the request before anything is sent,
  with an invalid-header error that names the header and never its value.
  Before, the header was left out and the request was sent without the
  credential. This applies to HTTP requests and to WebSocket, SSE, gRPC and
  MASQUE handshakes alike.
- SSE and WebSocket handshakes now use the workspace cookie jar as HTTP
  requests do: with the Cookies setting on, they send the stored cookies
  that match their URL (a `ws://` or `wss://` URL counts as its `http://` or
  `https://` counterpart, so `Secure` and `HttpOnly` cookies apply), within
  the workspace only, and the `Set-Cookie` of their handshake responses is
  stored when the session ends, unless the profile was locked or the
  workspace deleted since the session started. With Cookies off they
  neither send nor store cookies.
- A request or session still in flight when its workspace is deleted no
  longer recreates that workspace's cookie jar with the cookies it
  receives, so a workspace restored from a backup with the same id does not
  send them.
- An SSE `Last-Event-ID` that resolves to a value that is not a valid header
  value now fails the request before anything is sent, with an
  invalid-header error naming `sse.last_event_id`. Before, the header was
  left out and the stream was opened without it.
- The effective-request preview now says a request would not be sent when
  its auth profile produces a header that is not valid on the wire, instead
  of showing it. A redirect or retry whose freshly applied auth is refused
  is noted in the prepared request.
- A stored cookie with the same name as a cookie the request sends itself
  (a `Cookie` header or a cookie API key) is no longer sent as well: the
  request's own cookie wins, and the jar's other cookies follow it.
- Work still in flight when a profile locks no longer refills what the lock
  cleared. The desktop lock cancels a SPIFFE Workload API call in flight,
  and an answer that arrives after the lock anyway (an X.509-SVID, a
  JWT-SVID or JWT bundles) is never cached; before, a JWT-SVID fetched
  across a lock could stay in memory after it. Likewise, for an execution
  that began before the lock, even one that is not canceled: the cookies of
  its responses are not stored, the TLS configuration it prepares (which
  holds a client identity's private key) is not cached, its connections
  (HTTP/1.1, HTTP/2 and HTTP/3) are closed instead of pooled, and its TLS or
  QUIC connections keep none of the session tickets they receive.
- Work still in flight when its workspace is deleted no longer refills that
  workspace's caches: a request, session or gRPC call of the deleted
  workspace closes its connections instead of pooling them, caches none of
  the TLS configurations it prepares and keeps none of the session tickets
  it receives, even on a later redirect or retry. Other workspaces' work in
  flight at the same time is not affected. An execution that starts while
  its workspace is being deleted is now fenced on one side of the delete
  for all of its caches: before, it could keep its connections and session
  tickets while its cookies were refused. A send, interactive session or
  collection run step whose context the app prepared from storage before
  the delete is fenced too, even when it starts executing after the delete:
  it takes the workspace's generations when the context is built, not when
  it executes. Before, it could keep cookies, a prepared TLS
  configuration (with a client identity's private key), pooled connections
  and session tickets under the deleted workspace, where a workspace
  restored with the same id would find them. Requests of the restored
  workspace, built after the delete, are not affected.
- `Engine::execute` now runs each protocol's execution boxed, so the future
  a caller awaits is small. Before, a caller that awaited several gRPC
  calls inline could overflow its thread's stack in a debug build.
- Prepared TLS configurations are now kept per workspace (every workspace
  without a TLS profile shared one configuration), and a workspace delete
  drops them. Connections without the early-data opt-in still never resume
  a session, and they no longer keep the TLS 1.3 session tickets and TLS 1.2
  sessions servers send: only the key-exchange group each server chose is
  kept, so the next handshake still needs no HelloRetryRequest. Under the
  opt-in, a connection resumes only its own workspace's tickets.
- Pooled gRPC channels, which only a load run's virtual users keep, are no
  longer shared between workspaces, and a call that began before its
  engine's channels were cleared no longer returns its connection to them.
  Deleting a workspace now stops that workspace's running load runs, and
  `App::lock` stops every load run, so a run's engines no longer keep a
  deleted workspace's pooled connections, session tickets, cookies, prepared
  TLS configurations and gRPC channels until the run ends. The desktop ends
  the worker of a run stopped by its workspace's delete at once, and keeps
  no report of it; only the window of the run's profile is told why.
- Deleting a workspace now also releases the stored files (request bodies,
  multipart and gRPC schema files, datasets, imported spec sources) its
  items held, unless an item of another workspace still references them or
  you attached the file within the last 30 days (a draft not saved yet may
  hold it; the 30-day cleanup below decides it). Before, their encrypted
  content and pins stayed in the profile for good.
- A file you attached to a request or dataset that was never saved is now
  released by the storage cleanup, 30 days after it was last attached,
  unless a saved item references it. Saving an item that names such a file
  is refused with "attach it again", as for any released file.
- The storage cleanup also removes request revisions whose request no
  longer exists (earlier builds left them behind when a request was
  deleted) and releases the stored files only they referenced, except one
  you attached again within the last 30 days.
- Opening a profile runs the storage cleanup at most once a day. It reads
  without taking the database write lock and writes in a short transaction
  only if nothing changed meanwhile. While a stored object that does not
  decode blocks it, the cleanup at open is skipped until something it reads
  changes.
- A stored object that does not decode, which keeps every stored file from
  being released, is now logged as a warning naming its kind and id (never
  its content), and the cleanup keeps it in its last pass, which
  `anvil storage-cleanup` prints, so the damaged row can be found and
  repaired or deleted. Warnings now reach a log: before, none was installed,
  so they were dropped. The desktop writes `anvil.log` in its log directory
  (on macOS `~/Library/Logs/com.ferrumedge.anvil/`) at level `info`,
  rotated to `anvil.log.1` at 5 MiB; the CLI writes warnings and errors to
  stderr. `ANVIL_LOG` (`off`, `error`, `warn`, `info`, `debug`, `trace`)
  sets another level for Anvil's own crates.
- Deleting a request, a folder with its requests or a dataset, or replacing
  a dataset's file, no longer releases a file you attached within the last
  30 days, as a workspace delete already did not: a draft of another request
  or dataset may have attached the same file moments before, and its save
  was then refused with "attach it again". The 30-day cleanup decides it
  instead.
- A file attached by a build that did not record when (a mark with no
  `attached_at`) now ages from the first storage cleanup that sees it, which
  records the time. Before, it counted as recently attached for good, so an
  unsaved one was never released.
- A spec reimport now compares the import's scoped configuration too, not
  only its requests: the source's own variables, auth, settings and
  description (on the new workspace, or on the import root in an existing
  workspace) and its environments. An OpenAPI server change, which leaves
  every `{{baseUrl}}/…` request as it was, is now listed as a change to its
  environment's `baseUrl` and applied, so requests are sent to the new
  server. The same rules as for requests apply: a value you edited is a
  conflict kept until you approve overwriting it (`overwrite_scope`), a
  variable or environment gone from the source is kept until you approve
  deleting it (`delete_scope`), your own variables stay, and a new server
  arrives as a new environment. An environment you deleted is a conflict
  when the source changed any of it, and one gone from the source is marked
  as edited when you changed any of its variables. An approved deletion of
  the active environment leaves none active, as deleting it yourself does.
  Imports made by earlier builds work this out from their stored original
  file, unless they were reimported since or that file cannot be read; then
  every difference awaits approval, and a removal you decline is kept as
  your own from then on. A reimport of an import root that was deleted is
  refused, and so is an apply when the import's requests, scope or
  environments changed after the diff was made; nothing is written then.
- A reimport that changes a saved request now records a new revision for
  it, in the same transaction, and points the request at it, so a send, run
  or history record names the spec that was actually sent. The revision of
  its old spec stays as it was; a request the reimport leaves unchanged
  keeps its revision and gains none.
- Desktop Runner: **Run folder** and **Run** start one run at a time. A
  second click while the start is still pending no longer starts another
  run, and a run that finishes before the start answers (an empty folder,
  for example) is no longer shown as running with a Stop control that does
  nothing. **Stop run** pressed while a run is starting stops it as soon as
  it starts, and a run the backend no longer has is cleared when stopped.
  Switching workspaces now clears the Runner's selected scenario, report,
  folder choice and pending confirmation, so the Runner never offers to run
  the previous workspace's scenario; a live run's Stop control is kept.
  Unsaved edits to a scenario's run options are kept per workspace for the
  session (not written to disk): they are hidden while another workspace is
  shown, marked **unsaved** again on return, and dropped once the scenario is
  no longer in its workspace.
- Deleting an environment clears its active workspace selection in the same
  transaction. Older profiles with a missing workspace-default environment
  now prepare requests without an environment, and collection run reports say
  when that fallback was used; an explicitly selected missing environment
  still fails clearly.
- Server-sent events: an event whose data (its `data:` lines joined with
  newlines) passes the parser's event bound, four times the line bound
  (`min(max_response_bytes, 1 MiB)`, at least 1 KiB), now stops the attempt
  with `response_too_large_local` instead of being dispatched with the
  extra data lines silently dropped. Events completed earlier in the same
  read are still recorded.
- Server-sent events: a leading UTF-8 byte order mark is now stripped even
  when its three bytes arrive in separate reads; the stream's first event
  was lost when the transport split it. A BOM later in the stream is still
  not stripped.
- A load run now hands its worker every vault secret the plan's requests
  resolve: the datagram PROXY-protocol authentication secret of a UDP
  request, and the client identity of the selected proxy's own TLS profile
  (which also travels to the worker now), were missing, so those requests
  failed preparation in the worker ("the datagram secret is not available",
  or the proxy's TLS profile "no longer exists"). A request of another
  protocol with a leftover UDP section ships no datagram secret.
- Desktop: long store work no longer holds the async runtime. Spec imports
  and re-imports, folder and workspace deletes, profile creation, unlock and
  passphrase changes (their key derivation), history lists, views and
  clears, export previews, and reading an attachment, a PEM/PKCS#12 file or
  a dataset now run on a worker thread. A send, session open, collection
  run, load run and OAuth sign-in prepare the request, look up the vault
  secrets its spec, effective auth and selected profiles name, and record
  their history or report on a worker thread, so they no longer hold the
  runtime while an import holds the database. A send, session open or
  collection run canceled while it waits for that returns at once, with
  nothing sent or recorded. A synchronous store command issued during a
  long import still waits for the database connection until the import
  ends.
- Desktop: a lock now wins over an unlock or profile creation whose key
  derivation it overlaps: the profile stays locked, and is never usable in
  between (a new profile is still created, and its recovery key still
  shown). A command that runs on a worker thread and returns what it read
  from the store (a history list or entry, an export or spec preview, a
  re-import plan, a request preview) returns `LOCKED` instead when a lock or
  a profile switch overlaps it; one that only writes (a folder or workspace
  delete, a history clear, a spec import or re-import, an attachment)
  reports its own outcome. A history list that meets the lock midway fails
  as locked instead of returning the records read so far, and a load run
  whose preparation overlaps a lock is not handed to a worker.
- History records are indexed by their response body, so releasing a
  replaced body and history retention no longer scan whole tables. The index
  is created, as a best effort, when a profile is opened or unlocked (one
  that cannot be created is logged and only slows those lookups, and never
  keeps the profile from opening); it changes no stored data,
  so the database schema version stays 2, and earlier builds still read the
  database and its full backups. Restoring a checkpoint whose recorded
  version was set back below schema 2 after its secrets were re-sealed is
  now refused before the profile is touched, instead of leaving it locked.
  Deleting an attachment's last use checks for other references and deletes
  it in one transaction, and the pins re-applied when a profile opens are
  written in one transaction. Deletes, blob pins and releases, and history
  and load-report clean-up check the lock only once they hold the database,
  so one that raced a failed checkpoint restore fails as locked.
- Desktop: canceling an import or a full-backup restore now works from the
  import dialog (Cancel while it runs; closing the dialog cancels it too),
  and a restore can be canceled until its key is derived and its contents
  checked instead of only before it starts; a canceled one writes nothing,
  not even its checkpoint. A lock or a profile switch during an import's key
  derivation ends it without writing even when it was started without an
  `attempt` id and the profile is unlocked again before the derivation ends,
  and a preview that a lock overlaps returns `LOCKED`. A preview or import
  refused because an earlier one is still finishing returns `IMPORT_BUSY`,
  which the dialog explains, instead of a sentence.
- Desktop: OAuth sign-in attempts are canceled from their own registry, so
  `oauth_cancel` never cancels a request execution with the same id, nor
  `cancel_execution` a sign-in; a lock still cancels both.
- An unlock refused by its gate (a lock that landed during the key
  derivation) no longer locks the store itself: the lock that caused the
  refusal clears the key itself, and locking again could undo a newer unlock
  that completed meanwhile.
- A request under an import root that is not opened to its workspace is now
  also refused when the selected proxy's own TLS profile has a client
  identity bound to no host, whatever the proxy's kind or `no_proxy`, as it
  already was for the request's own TLS profile. This applies to a send, a
  session, a collection run and a load run.
- Multi auth now applies each profile to the request as it will be sent
  after the earlier profiles' changes. Cookie API keys from several profiles
  all reach the one `Cookie` header, after the request's own cookies (from
  every `Cookie` header it has); earlier builds sent only the last profile's
  cookie. A profile's cookie replaces a cookie of the same name already in
  the request, as a header API key replaces a header of the same name. An
  HMAC profile signs the query, body and `Host` the earlier profiles
  produced (a query API key, a WS-Security header), where it signed the
  request before them and the gateway refused the signature. Before anything
  is sent, a multi-auth set is now refused when two profiles would set the
  same header, cookie or query parameter (including inside a nested set),
  or when a profile would change what an earlier signature covers: after
  HMAC, the query, the body or the `Host`, `Date`, `Digest` or
  `Content-Digest` header; after DPoP, the `Host` header. Put such a profile
  before the signing one. A multi-auth set can hold one HMAC profile and one
  DPoP profile.
- A cookie API key whose name is not an RFC 6265 cookie name (a token) or
  whose value is not made of cookie octets (optionally in double quotes) is
  refused before anything is sent, so its value cannot add or change another
  cookie (for example a value `a; x=y`). The message names the cookie, never
  its value.
- HMAC evidence no longer records `hmac.signing_string_sha256`. With multi
  auth the signing string can include an earlier profile's query API key,
  and its hash could be checked against guesses of that key offline. The
  nonce is still recorded.
- An explicit `Host` header must now be a host with an optional port
  (`uri-host[:port]`: a host name, an IPv4 address or an IPv6 address in
  brackets). A value with userinfo, a path, a query, a fragment or
  whitespace, or an IPv6 address without brackets, is refused before
  anything is sent, for HTTP/1.1, HTTP/2 and HTTP/3 requests, WebSocket,
  SSE and gRPC, and so is such a `Host` set by an auth profile. An empty
  `Host` is refused too; before, it was sent empty (leave the header out to
  send the URL's host and port). The message names the reason, never the
  value. Before, a `Host` such as
  `a.test/admin` changed the path an HTTP/2 or HTTP/3 request was sent
  with, while the signature covered the original path.
- A gRPC URL with a query, or a gRPC request with query parameters, is now
  refused before anything is sent (`unsupported_combination`, field `url`),
  by a send, an interactive session and the preview. The call is sent to the
  method's path without a query, so the query was signed but never sent and
  an HMAC signature always failed verification.
- A gRPC call whose schema comes from server reflection is now signed over
  the framed request message it sends, once reflection has resolved the
  schema and the message is encoded, as a call with a `.proto` file or a
  descriptor set is. Before, the message was encoded after signing, so an
  HMAC `Content-Digest` and signature covered an empty body and a gateway
  that checks the digest refused the call. The record's prepared request is
  the one signed and sent. The effective-request preview shows the request
  message as redacted JSON and says that a digest or signature it shows
  covers an empty body, since the call is signed when it is sent.
- gRPC: a unary or server-streaming call with a local schema and no request
  message is now signed over the empty message it sends (a 5-byte frame,
  base64-encoded for gRPC-Web text). Before, an HMAC `Content-Digest` and
  signature covered an empty body, so a gateway that verifies the digest
  refused the call. The prepared request and the effective-request preview
  show the empty message `{}` and the size of that frame.
- gRPC: each server reflection request is now signed for its own path and
  message when auth is set: an HMAC signature and `Content-Digest` of its
  own (and a fresh nonce with Ferrum HMAC v2), or a fresh DPoP proof bound
  to the reflection URL. Before, reflection requests reused the headers
  signed for the call's method path, so a gateway that verifies HMAC or
  DPoP refused them and reflection failed. docs/protocols.md explains why
  reflection is signed rather than sent without those headers. A token
  minted for a reflection request (a JWT) is redacted in the record and
  history, including where the server echoes it in its refusal. A
  reflection request that auth cannot sign is not sent, and
  `grpc.reflection_unavailable` says that auth preparation failed for it
  instead of reporting a transport failure and advising the operator to
  allow reflection.
- Windows: the DNS fixture binds a UDP socket and a TCP listener to one
  ephemeral port, and the replay-guard fixture does the same for its QUIC
  endpoint and TCP listener. Both now retry the whole pair on a fresh
  OS-assigned port when either bind lands in an excluded or reserved port
  range (WSAEACCES, os error 10013) or on a port another socket holds,
  instead of failing the test with a bind error.

### Security

- XML parsing (GHSA-mvjp-hhjj-mh63): the pre-parse scan WSDL imports use
  now runs before every XML parse, from the new internal crate
  `anvil-xml-limits`, with limits chosen per site. It bounds `xmlns`
  declarations, the declarations in scope of any element and the work of
  resolving namespace scopes, attributes per element, attribute pairs over
  the document, and the length of attribute names, namespace prefixes and
  namespace URIs. Every site parses with DTDs refused and a node limit.
  WSDL imports now also refuse, before parsing, an element with more than
  256 declarations in scope. Request body lint returns the new status
  `refused` ("too complex to lint safely"), which a send treats like a lint
  error. XPath assertions and extractions fail with "XML too complex to
  evaluate safely" (a response body is now also limited to 4,000,000 XML
  nodes; see [runner.md](docs/runner.md#xpath-subset)). A SOAP envelope in a
  response that is over the limits, or has more than 50,000 nodes, is not
  inspected for a fault: its application outcome is `not_evaluated`, with a
  `partial_visibility` warning. XML whose root is not an `Envelope` is no
  longer parsed for a SOAP fault. WS-Security refuses the envelope (now also
  limited to 1,000,000 XML nodes).
- Imports (GHSA-c9jq-p5rq-wj3h): more of the work a small spec can repeat
  during preview is now charged or done once. OpenAPI samples charge the
  schema lists they read on every visit to the import's byte budget: each
  member looked at (optional members are skipped before their schema is
  resolved), the `required` names (now a set, not a list scanned per
  member), the `enum` values scanned and each `const`/`enum` comparison. A
  `null` inserted for a required name counts as a generated value, so once a
  budget is spent the remaining members are left out
  (`sample_size_limit`). The structural lookups made while writing XML and
  multipart payloads borrow the resolved schema instead of copying it, so
  they no longer spend the byte budget and cut samples short. WSDL imports
  read each binding, binding operation and portType operation once however
  many ports use it, and charge the message parts and `soap:header`s each
  operation writes. An XML document with more than 1024 `xmlns`
  declarations, or an element with more than 256 attributes, is refused
  before it is parsed (`LimitExceeded`): the parser copies the namespaces in
  scope for every element that declares one and compares every attribute
  with each earlier one. A quote-, comment- and CDATA-aware scan counts both
  in one pass, which also bounds the attribute pairs of the whole document
  (2^24), attribute names (1 KiB), namespace prefixes (256 bytes) and
  namespace URIs (2 KiB), since the parser compares names and full URIs per
  pair. Also charged or done once now: the pointer of every generated
  value and every `$ref` resolution (a `$ref` over 2048 bytes is not
  followed, `ref_too_long`), `type` arrays, `$ref` sibling keys,
  `oneOf`/`anyOf` alternatives and discriminator mappings, and the lookups
  and comparisons of `allOf` merges (non-string `required` entries are
  ignored with `invalid_required`). Text copied into imported objects
  (names, keys, request URLs and pointers, folder names, descriptions, SOAP
  actions, server URLs and variables, OpenAPI 3.2 additional-operation
  pointers, and each operation and security scheme every time it is
  imported) has a budget of four times `max_bytes`; once it is spent, later
  operations are skipped (`text_size_limit`). A Path Item `$ref` is read in
  place instead of copied for every path, server variables are rendered
  once per server (one environment variable per name), a WSDL port's folder
  is created only once one of its operations is admitted, and a repeated
  operation key takes its `#n` suffix from a counter. The report keeps at
  most 1000 findings per code (`report_truncated`), clips stored pointers
  (keeping a hash of the whole pointer) and messages, and indexes its
  external references and required variables. HAR and cURL imports decide
  whether a JSON body was scrubbed from a redaction count that the report's
  list limit does not cap, so bodies stay scrubbed past 10,000 redactions.
- Cookie domains that are a single, unknown label (`internal`, `lan`, `corp`)
  are no longer shared across matching hosts; a cookie may still be stored
  host-only when its single-label domain is the responding host. URL-encoded
  and multipart text fields named as credentials are now treated as
  secret-bearing for cross-origin redirects, even when their literal values
  were not marked sensitive. This also applies to 301/302 redirects that keep
  the body, such as for PUT, PATCH and DELETE.
- Redaction of credential headers (`Authorization`, `Proxy-Authorization`,
  `Cookie`, `Set-Cookie` and other sensitive names) now scrubs every known
  secret value from the parts it keeps: the authorization scheme word,
  cookie names and `Set-Cookie` attributes. Before, a response that echoed
  a credential the request sent into one of those parts kept it in the
  execution record, run history and history-inclusive exports. The whole
  value is scrubbed before it is split, so a secret that spans a `;`, `=`
  or space is replaced whole; a header value marked sensitive as a whole
  (scheme included) is now shown as `‹redacted›` without its scheme.
  Mixed and double percent-encoded secret echoes in `Set-Cookie` names,
  Path and Domain attributes are redacted too. A `Set-Cookie` whose name
  contains a secret used by that execution is not kept in the workspace cookie
  jar, so it cannot appear in a later request's `Cookie` header or notes. History
  recorded before this change is not rewritten.
  (GHSA-vvjj-4xxf-966f)
- gRPC metadata marked sensitive is now redacted by name and by value, like
  a request header marked sensitive, in the effective-request preview, the
  live session events, the execution record and run history, for gRPC and
  both gRPC-Web modes. Before, a literal value under a name that is not a
  known credential name was shown as is. (GHSA-653v-gxx9-r5pv)
- The WS-Security SAML assertion (as stored and as embedded, trimmed) and
  the XML-escaped form of a PasswordText password are now known secrets of
  the request, so the effective-request preview of a WS-Security body and
  the execution record redact them. Before, an assertion taken directly
  from the vault was shown in the preview. (GHSA-6j83-rrqr-953h)
- A redirect that would resend a request body to another origin is no
  longer followed when the body has a form field marked sensitive, even
  when its value is a literal rather than a secret variable. Before, only
  secret variables marked the body structurally, and a literal whose form
  encoding changed its bytes (such as one holding `@` or a space) was
  resent by a 307 or 308 redirect. Allowing credentials to be forwarded
  cross-origin in the redirect policy still lifts the refusal.
  (GHSA-c8jq-hq57-v523)
- The workspace cookie jar no longer stores a cookie whose `Domain` is a
  public suffix, such as `com`, `co.uk` or a private-section suffix like
  `github.io`, so one site can no longer set a cookie that Anvil then sends
  to unrelated sites under that suffix. When the suffix is the responding
  host itself, the cookie is kept for that host only. Cookies scoped to a
  registrable parent domain and host-only cookies are unchanged. The Public
  Suffix List is compiled in (the `psl` crate). (GHSA-vv3h-gm7f-3hm7)
- Fixed GHSA-6g2g-2mvw-7h7v and GHSA-x6q9-gx98-c5wc: gRPC reflection now
  has a 30-second absolute deadline, shortened by the call's total deadline,
  including interactive sessions. Its cumulative budget counts wire and
  decoded response bytes across every reflection request, and it accepts only
  one response message per request. gRPC-Web percent decoding reads escape
  digits as bytes, preserving malformed escapes without panicking on
  multibyte UTF-8.
- Full backup restores now reject spec provenance whose root is missing,
  belongs to another workspace, or is not an import root. Import roots may be
  nested in their workspace and remain valid for restore and reimport; a
  deleted root retains the guidance to import the source again. Restore rejects
  an imported spec namespace already used in another workspace, and reimport
  refuses generated IDs owned by another workspace before writing. This keeps
  restored provenance from changing unrelated objects. Fixes
  GHSA-2c97-mfx4-3g7r.
- Datasets are now bounded at 4,194,304 cells (rows × columns), with at most
  1 MiB of raw JSON text per cell. CSV checks the cell budget before storing
  each row; JSON parses one object at a time and checks row, column and cell
  limits before expanding the stored matrix. A 64 MiB dataset can retain up
  to about 350 MiB of dataset data at the configured maxima, before allocator
  and parser overhead. This prevents mostly empty JSON rows from first being
  built into a multi-gigabyte `Value` tree. The collection runner's
  100,000-row limit is enforced while parsing, and parsed rows are moved
  instead of copied.
- A load run's gRPC status counts now keep one entry per valid code (0–16)
  and count every other `grpc-status` together under `-1` ("invalid: any
  code outside 0–16"). Before, each distinct value a target returned added
  an entry, growing the worker's memory and the work of every progress
  snapshot for the length of the run. The raw value is still kept in the
  execution record and the bounded failure examples.
- The HTML export of a load report now escapes the unit nouns from the
  report's protocol semantics everywhere it writes them. A report imported
  from a file or a full backup could otherwise place markup and inline
  styles in the exported page (the page's CSP already blocked scripts).

- Imports: parsing a JSON or YAML document now also bounds the string bytes
  it keeps (string values and map keys, every YAML alias expansion
  included) at twice `max_bytes`, charged before each string is copied. A
  long scalar that many aliases repeat was charged one node per copy, so a
  small file could make the preview allocate far more than its size; it is
  now refused with `LimitExceeded` ("document string bytes").
- WSDL imports: envelope generation is bounded by the envelope's
  `max_sample_nodes` budget and by the bytes it may generate (8 MiB per
  envelope, four times `max_bytes` per import, both charged before the text
  is built). Every schema node looked at counts: group and attributeGroup
  references, extension bases, particles, attributes, message parts and the
  children of each construct. `group` and `attributeGroup` references back to
  a group being expanded stop at the first repetition (`recursive_schema`).
  An attribute is written once per element. Once the import's envelope budget
  is spent, the remaining envelopes are left empty (`sample_size_limit`).
  A document in which an element has more than 256 namespaces in scope is
  refused (`LimitExceeded`), and once `max_operations` is reached the
  remaining operations are counted without being walked again for each
  port. Branching or self-referencing groups and types could make generation
  grow exponentially, and many message parts could exceed the envelope limit.
- OpenAPI imports: `allOf` merging charges each branch against the payload's
  `max_sample_nodes` budget, and a `$ref` it follows counts toward
  `max_ref_depth` like a direct `$ref` (`ref_depth_limit`). Generated
  values (including `minLength` padding), examples, defaults, merged schemas
  and per-operation parameter copies now share a byte budget for the whole
  import (four times `max_bytes`), charged before each value is made. When
  it is spent, the remaining samples are left out (`sample_size_limit`).
  The structural lookups made while writing one payload (XML names,
  multipart parts) share a node budget of their own and no longer use up the
  payload's. Long or branching composition chains, large examples reused
  many times and long generated strings in many operations could previously
  do unbounded work.
- Insomnia v4 imports: an export in which a workspace, request group or
  environment shares its `_id` with another resource is refused (`Invalid`,
  naming both). A repeated id of any other resource skips the later copy
  (`duplicate_resource_id`). A resource without an `_id` is never treated as
  a parent, the walk lists each parent's children once, and each request or
  group is imported at most once. Repeated, empty or self-referencing ids
  could make the import repeat subtrees exponentially.
- HTTP/3 response headers and trailers are now held to
  `max_response_header_bytes` (256 KiB by default) on every HTTP/3
  connection: requests, SSE, WebSocket, gRPC and the connection to a MASQUE
  proxy. For HTTP/3 the limit is at least 8 KiB (as for HTTP/1) and at most
  2^62-1 bytes, the largest a SETTINGS value can carry. Anvil advertises it
  as `SETTINGS_MAX_FIELD_SECTION_SIZE` (before, it advertised no limit), and
  a pooled connection (or gRPC channel) is reused only by requests with the
  same limit. It refuses a HEADERS frame that declares more before
  buffering any more of it, and refuses a decoded field section over it
  before keeping any of it. The request fails with
  `response_headers_too_large` (for gRPC trailers too) and the response
  stream is stopped. A pooled HTTP/3 request connection stays usable; a
  gRPC call that ends this way closes its HTTP/3 connection, as any call
  that does not end cleanly does. Other frames with a payload are bounded
  as well (at most 64 KiB on the control stream), and an unknown frame over
  the bound is skipped without being buffered. The vendored `h3` carries
  the change as a second patch (`vendor/README.md`).
- An HTTP/3 response can no longer outlive its deadlines or a cancel. The
  total deadline now also ends the response body (a body that keeps
  arriving just inside the idle deadline stopped only at
  `max_response_bytes`), and the wait for the end of the stream after the
  trailers is bounded by the body idle deadline, the total deadline and
  cancellation (before, it waited for the server however long it took).
  When any of them ends the response, Anvil stops the stream with
  `H3_REQUEST_CANCELLED` instead of leaving it open, and the response body
  phase is recorded as timed out or canceled rather than failed.
- Session transcript previews (text and hex), SSE event ids and types, and
  the effective-request body preview are now redacted before they are cut
  to their display size, not after. A known secret that crosses the cut is
  replaced whole, and the preview ends with the redaction marker where the
  secret starts, instead of keeping all but the part past the cut in live
  events and stored records (GHSA-jjvp-frqf-xw3p). An OAuth issuer's
  `error_description` now has the token request's own credentials replaced
  before it is cut to 200 characters.
- An SSE stream can no longer make a session retain metadata out of
  proportion to its limits (GHSA-gwfc-m32p-636g). An `id:` or `event:`
  value over 4 KiB stops the stream as a local limit as soon as the partial
  line is one, not once the line reaches the 1 MiB line bound; events share
  the last event id instead of copying it, and the transcript redacts that
  shared id once instead of once per event; a chunk is parsed only until
  `max_events` events are in hand; and a transcript entry keeps at most
  256 bytes of an event id or type (a longer one ends with `…`).
- A session peer that stops reading, or withholds HTTP/2 or QUIC
  flow-control credit, can no longer keep a session running after it is
  canceled (or the profile locks) or past its deadline
  (GHSA-24m4-27gj-gvmx). WebSocket scripted messages, interactive commands
  and automatic Pong and Close frames, raw TCP scripted and interactive
  sends and half-closes (scripted sends now honour the total deadline too,
  not only the write deadline), DTLS handshake flights and datagrams (over
  UDP, HBONE or MASQUE), HBONE interactive datagrams and MASQUE capsules are
  raced against cancellation and the applicable deadline. An interrupted
  write is never followed by a clean end: raw TCP skips its shutdown,
  WebSocket over HTTP/3 resets its stream, and HBONE and MASQUE tunnels
  (DTLS ones included) are reset. A raw TCP payload that was partly written
  is reported as possibly dispatched. Graceful Close frames and
  `close_notify` have their own short bound.
- Follow-ups to the three entries above (GHSA-jjvp-frqf-xw3p,
  GHSA-gwfc-m32p-636g, GHSA-24m4-27gj-gvmx):
  - The excerpts a diagnostic finding quotes from a response (a JSON
    `error`, a GraphQL or SOAP fault message, an HBONE tunnel refusal body,
    a Ferrum Edge body signature) are now redacted with the record's
    redactor before they are cut to 160–300 characters. Before, a secret
    the response echoed across the cut kept its prefix in the finding,
    because the record's redaction could no longer match it.
    `DiagnosticInput` has a new `redact` field for this. An HBONE refusal
    body is now captured up to 64 KiB past its 8 KiB bound and redacted
    before the record cuts it to the bound, and a malformed gRPC-Web trailer
    line quoted in a failure is redacted before it is cut to 64 characters.
  - An OAuth issuer's `error_description` also has the percent-encoded and
    form-encoded forms of the token request's credentials replaced before
    it is cut.
  - An interactive session no longer outlives its `SessionHandle`: dropping
    the handle cancels the session and aborts its task. A session task that
    ignores its cancel is aborted 5 s after `cancel()`, so `finish()` and
    `is_finished()` are bounded once a session is canceled (the record then
    says the session was aborted).
  - A raw TCP session, or a WebSocket session over HTTP/1.1 or HTTP/2, whose
    write was interrupted now resets its connection (`SO_LINGER` 0: RST
    instead of FIN), so the peer cannot read a partly written payload as a
    complete one. A WebSocket Close frame sent after a
    peer's protocol violation that is not written within 500 ms now counts
    as an interrupted write (over HTTP/3 the stream is reset, not finished).
  - DTLS inside an HBONE or MASQUE tunnel resets the tunnel only when a
    record was being sent when the cancel or deadline stopped it. Before,
    every cancel, total timeout and handshake timeout reset the tunnel, even
    while the session was only waiting for the peer.
  - The SSE transcript redacts the shared last event id again on each
    connection attempt, so the credentials a reconnection is signed with
    are redacted in it too.
- A WS-Security PasswordDigest UsernameToken's digest and nonce are now
  known secrets of the request, redacted in the effective-request preview
  and the execution record like the password. Together with the creation
  time they can be replayed against a service that keeps no nonce cache or
  Timestamp limit. (Part of #244.)
- Desktop development dependencies now override Mocha's vulnerable
  `serialize-javascript` dependency with patched version 7.0.5.
- A secret variable used only in what a session sends once it is open (a
  WebSocket message or subprotocol, a gRPC message, method or metadata
  value, an SSE `Last-Event-ID`, a raw TCP or UDP payload) is now redacted
  in the live transcript events and in the stored history, like a secret
  used in the URL or a header. The session's redactor was built before
  those values were resolved; it now takes them in once they are, before
  anything is redacted with it, and the stored transcript is redacted again
  with the record's redactor. Hex previews (binary messages, pings and
  payloads that are not printable text) are now redacted too, live and
  stored: a secret's lowercase hex is recognised. An SSE event type is now
  redacted in live events, as it was in the stored record. A secret in a
  hex- or base64-encoded field (a WebSocket binary message or ping, a TCP
  payload, a UDP datagram, a PROXY header TLV) is also redacted as the bytes
  it decodes to, as text and as hex, when they are at least 4 bytes long.
  The secrets a gRPC call signs with once server reflection resolves its
  schema (such as a freshly minted token) are now redacted in live events
  too, not only in the stored record.
- Follow-up to the session redaction above: a secret in a hex- or
  base64-encoded field that decodes to only 2 or 3 bytes is now redacted in
  hex previews, since the 4-character minimum applies to each redacted form
  rather than to the decoded byte count. A secret split across the
  encoding's alignment no longer makes the whole decoded field (up to
  8 MiB) a redaction pattern: only the bytes it covers, widened to whole
  bytes or base64 groups, are, so it is also recognised in the truncated
  preview of a field longer than the preview limit. The run history's
  scrub of a stored transcript now redacts event ids and event types as
  well as previews.
- Deleting a workspace now also forgets the OAuth tokens (access and
  refresh tokens, including interactive sign-ins) cached for it. Before, they
  stayed in memory until the lock, and a workspace restored with the same id
  sent them without a new sign-in. A token request or refresh of that
  workspace in flight across the delete, and a sign-in completed after it,
  no longer caches its token, and a send or sign-in whose context was built
  before the delete caches nothing for the workspace: a client-credentials
  token is acquired for that send only, and an interactive grant needs a new
  sign-in. Workload API SVIDs are not kept per workspace and are still
  cleared on lock.
