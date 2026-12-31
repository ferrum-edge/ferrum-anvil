# Upgrade guide

## 1.7.0

`1.7.0` reads every `1.6.0` profile, bundle and backup as it is. These
behaviors change:

- **Gateway compatibility:** New Ferrum gateway profiles use
  `ferrum-edge-1.7.0`. So does the profile that `anvil send --trust-ferrum`
  uses for one send, or saves with `--save-trust`, when no saved profile covers
  the host; otherwise the saved one is used. Existing
  profiles keep the compatibility id they name, and the earlier catalogs stay
  embedded. Switch a profile to `ferrum-edge-1.7.0` once its gateway runs Edge
  `v1.7.0`. Whoever upgrades the gateway should read Ferrum Edge's own upgrade
  guide first: the AI plugins of `v1.7.0` check more text, and refuse some
  requests and answers that earlier releases let through. `v1.7.0` also fixes a
  denial of service in `ai_semantic_firewall` and `ai_semantic_cache`
  ([GHSA-7qw3-mh9h-85g8](https://github.com/ferrum-edge/ferrum-edge/security/advisories/GHSA-7qw3-mh9h-85g8)).
- **Redirects that drop the body:** When a redirect changes the method to `GET`
  or drops a body that was not empty, `Expect` and the configured headers about
  the body, such as `Content-Encoding`, `Content-Language` and `Content-Digest`,
  are no longer sent with the next request. If the redirect target needs one of
  them, send a request to it directly.
- **Assertions on large whole numbers:** `less_than` and `greater_than` can have
  another result for whole numbers above 2^53, such as long ids, because
  two different numbers no longer count as equal.
- **Token times with a fraction:** A JWT whose `exp` or `nbf` has a fraction now
  gets the warnings for an expired or not yet valid token. A JWT-SVID with such
  a time becomes valid, and expires, up to a second later than before.
- **Canceled runs:** For a step canceled during its think time, the report has
  the time that it waited in `delay_ms`, not the planned time.

## 1.6.0

`1.6.0` reads every `1.5.0` profile, bundle and backup as it is. These
behaviors change:

- **Gateway compatibility:** New Ferrum gateway profiles use
  `ferrum-edge-1.6.0`. So does the profile that `anvil send --trust-ferrum`
  uses for one send, or saves with `--save-trust`, when no saved profile covers
  the host; otherwise the saved one is used. Existing
  profiles keep the compatibility id they name, and the earlier catalogs stay
  embedded. Switch a profile to `ferrum-edge-1.6.0` once its gateway runs Edge
  `v1.6.0`. Whoever upgrades the gateway should read Ferrum Edge's own upgrade
  guide first: `v1.6.0` refuses some settings, Kubernetes resources and AI
  requests that earlier releases accepted.
- **`$randomInt` arguments:** `{{$randomInt …}}` with arguments that are not two
  whole numbers fails the send, and a JMeter export refuses it. Before, a
  mistyped bound became 0 or 1000. Correct the arguments, or leave them out.
- **OAuth audience in browser sign-ins:** The audience of an authorization-code
  profile is now sent to the authorization endpoint. If the audience holds a
  secret variable, the sign-in is refused, because the browser would show the
  value: use a variable that is not secret. If the provider refuses the
  audience, remove it from the profile.
- **WSDL imports:** Reimporting a WSDL can show samples as changed once, because
  they now follow more of the schema. An overloaded operation that the binding's
  names do not select, and a solicit-response operation, are reported and no
  longer imported.
- **History limits:** Settings asks before it saves a limit of 0, which deletes
  the recorded history of every workspace. A limit of 0 days now also deletes
  records dated in the future.
- **`anvil workload probe --audience`** refuses a blank value. A script that
  passes an empty variable now fails instead of skipping the JWT-SVID check.

## 1.5.0

`1.5.0` reads every `1.4.0` profile, bundle and backup as it is. These
behaviors change:

- **Gateway compatibility:** New Ferrum gateway profiles use
  `ferrum-edge-1.5.0`. So does the profile that `anvil send --trust-ferrum`
  uses for one send, or saves with `--save-trust`, when no saved profile covers
  the host; otherwise the saved one is used. Existing
  profiles keep the compatibility id they name, and the earlier catalogs stay
  embedded. Switch a profile to `ferrum-edge-1.5.0` once its gateway runs Edge
  `v1.5.0`. Whoever upgrades the gateway should read Ferrum Edge's own upgrade
  guide first: `v1.5.0` migrates the configuration database, and Edge `v1.4.0`
  refuses to start on it afterwards.
- **Raw form bodies with credentials:** A raw body with a URL-encoded form type
  is judged by its decoded field names. When a field is named as a credential,
  a 307 or 308 redirect to another origin does not resend the body, unless the
  redirect setting `forward_credentials_cross_origin` is on. A JMeter export
  refuses the body (`body_credential`). For the export, use form fields or a
  secret variable instead.
- **HAR, Postman and Insomnia imports:** URL-encoded form text that form fields
  would encode differently, or that holds a variable, is imported as text.
  Reimporting an earlier import can show this as a change. Text with a
  credential name still becomes fields, and the report says when that can change
  what is sent (`form_text_reencoded`). Text with a part that has no `=` is not
  checked for credentials: it stays text, and the report says so
  (`body_not_scanned`), unless you import with credentials. Read such a body
  before you share the import.
- **cURL form passwords with escaped closing braces:** A value with a `%7D%7D`
  that belongs to no reference gets a new placeholder in a new import. Fill it in
  once more.

## 1.4.0

`1.4.0` reads every `1.2.0` profile, bundle and backup as it is. There is no
Anvil `1.3.0`. These behaviors change:

- **Encrypted bundles and older versions:** An export now replaces credentials
  inside URL-encoded form text with placeholders. Anvil `1.2.0` and older refuse
  an encrypted bundle that holds such a form body. Upgrade Anvil on the
  receiving side before you share one.
- **Gateway compatibility:** New Ferrum gateway profiles, and the profile
  `anvil send --trust-ferrum` creates, use `ferrum-edge-1.4.0`. Existing
  profiles keep the compatibility id they name, and the earlier catalogs stay
  embedded. Switch a profile to `ferrum-edge-1.4.0` once its gateway runs Edge
  `v1.4.0` or `v1.3.0`. A gateway on `v1.2.1` keeps `ferrum-edge-1.2.0`.
- **cURL imports:** Literal `-d`, `--data-*`, `--json` and `-F` data is sent byte
  for byte as the command has it. Form data that editable fields would change,
  such as `word=caf%E9`, is imported as text. Reimporting an earlier cURL import
  can show this as a change.
- **`anvil spec-drift` in CI:** It exits with `3` before it writes anything when
  `--revised` and `--patch` lead to the same file, or when an output is the
  description or the `--har` capture being read. Write an updated description to
  a new file.
- **DTLS:** The ClientHello no longer offers DTLS-SRTP, and it also lists the
  hybrid group X25519MLKEM768. A DTLS 1.3 server that prefers this group costs
  one more round trip.

## 1.2.0

`1.2.0` reads every `1.1.0` profile, bundle and backup as it is. After
upgrading, review the admin URL and the hosts of every Ferrum gateway profile
that has a diagnostic lookup: profiles saved before this release are not asked
about again. These behaviors change:

- **Gateway compatibility:** New Ferrum gateway profiles, and the profile
  `anvil send --trust-ferrum` creates, use `ferrum-edge-1.2.0`. Existing
  profiles keep the compatibility id they name, and `ferrum-edge-1.1.0` and
  `ferrum-edge-1.0.1` stay embedded. Switch a profile to `ferrum-edge-1.2.0`
  once its gateway runs Edge `v1.2.0`. That release has two new error classes
  and new refusals, and a policy refusal before connecting carries
  `X-Gateway-Error: connection_failure` instead of `backend_error`; each
  catalog explains its own release only. A gateway on Edge `v1.1.1` uses
  `ferrum-edge-1.1.0`.
- **`anvil spec-drift` in CI:** It exits with `3` when it could not check a
  response body against its declared schema; pass `--allow-incomplete` to
  accept that. A body that is not valid JSON under a JSON media type, and an
  empty body where JSON with a schema is declared, are now
  `response_schema_mismatch` errors. A body without a `Content-Type`, where content is declared, is a
  warning. A path is matched
  after the server's declared base path is removed.
- **A request that never reached the API is not a success:** A redirect chain
  that stops at the limit, or at a `Location` Anvil cannot follow, fails an
  `anvil run` step. In a load run, a redirect that was not followed and a stop
  at an interactive login count as application failures, so `anvil load run`
  exits with `1` where it exited with `0`.
- **cURL imports follow redirects only with `-L`:** A command without
  `-L`/`--location`/`--location-trusted` is imported with `redirects.follow = false`. Reimporting an
  earlier cURL import shows this as a settings change.
- **Postman imports apply collection and folder settings:**
  `followRedirects`, `maxRedirects` and `disableCookies` set on a collection or
  folder now reach the requests below it.
- **Imported `Authorization` headers keep a known scheme:** The placeholder is
  `Bearer {{secret_…}}` instead of `{{secret_…}}`. Fill in the token without
  the scheme word. A header with a scheme that Anvil does not know still becomes
  one `{{secret_…}}`: fill in its whole value (see [import.md](import.md)).
  Reimporting an earlier import shows the new placeholder as a
  change.
- **WebSocket requests obey the HTTP version policy:** A bootstrap the
  effective policy forbids (the HTTP/1.1 Upgrade under forced HTTP/3 or
  HTTP/2-only) is refused before traffic. Change `settings.http_version` or
  the bootstrap of such a request.
- **Report paths are checked first:** `anvil load run` with an unwritable
  `--json`, `--html` or `--csv` path exits with `3` before it sends anything.
  A pipe, a device or a symlink to a missing file is only opened after the run.
- **Limits:** JSONPath queries, linter messages and findings, and decoded gRPC
  messages and schemas have work and size limits; what goes past one fails with
  an error that names it, or is shortened (see
  [runner.md](runner.md#jsonpath-limits)). A ruleset whose `description`,
  `message`, `how_to_fix` or `docs_url` is longer than 8,000 characters is
  refused. JSONPath filters follow RFC 9535: `<` and `>` compare only two
  numbers or two texts, `<=` and `>=` also hold for equal values, and a
  negative index counts from the end.
- **GraphQL variables are sent as they are written**, with their whitespace,
  key order and number spelling.

### More native confirmations in the desktop app

The desktop app asks in its own native dialog before more actions that would
send a saved request's credentials or vault secrets somewhere else, or with
other connection settings, than today:

- saving a new environment whose variables would change where, or with what,
  such a request connects, compared with what it uses today with the active
  environment and with no environment;
- saving a workspace or folder variable that only the active environment
  hides today, when such a request uses it;
- saving or creating a single request: the question now lists the
  destination it would reach under every environment it can be sent with,
  not only the active environment's;
- importing a spec or collection into an existing workspace when one of its
  environments would change where such a request connects (an import into a
  new workspace is not asked about);
- starting a collection run or a load run whose dataset columns, or values
  its steps extract from responses, are named like a variable that decides
  where such a request connects (its scheme, host, port, Host header, proxy
  or TLS settings). A run whose values only fill paths, queries, ordinary
  headers or bodies is not asked about, and the command-line runner does not
  ask.

Each question lists every new or changed destination it covers once, with
the number of requests going there; saved requests that keep their
destinations (for example under a timeout, an app default, or a shared TLS or
proxy profile change) are counted in one line, not listed. The question also
names each distinct change to how any of those requests connects (proxy, DNS
overrides, DNS resolver, TLS profile including a server name override, and
forwarding credentials on a redirect to another origin). A change or import
that would send such authority to more than 12 new or changed destinations,
or change how requests connect in more than 24 different ways, is refused;
make it where it reaches fewer requests, for example on a folder rather than
the whole workspace. A change, or an unsaved request, that would use such
authority with a proxy address, DNS override, custom resolver or server name
override past the limit the confirmation shows (a host name past 253
characters, an address past 64, a proxy address past 261, or more than 16
addresses) is refused too, also when the change only reaches a request that
inherits that value; shorten or remove the setting. A saved value past
those limits is named as too long to show, so it can still be shortened or
removed. A run whose values could redirect requests to more than 12
destinations is refused too; run fewer requests at once, or rename the
dataset column or extracted value.
Declining a question, or the profile locking while it is open, changes
nothing and sends nothing.

### Tauri 2.13 (building from source)

The desktop app moves to Tauri 2.13, whose Linux stack (gtk-rs 0.19, glib
0.22, webkit2gtk 3) no longer carries the glib 0.18 advisory
RUSTSEC-2024-0429. Installed apps and their data need nothing, and the Linux
packages need the same system libraries as before. To build the desktop app
yourself you now need Rust 1.94 or later; the CLI crates still build with
1.90. The native E2E tooling (`npm run e2e`) now uses `@wdio/tauri-service`
2 with `tauri-plugin-wdio-webdriver` 2, which need Node.js 22.23.4 or
later in 22.x, 24.22.1 or later in 24.x, or 26.12.1 or later; run `npm ci` in
`apps/desktop` after updating.

## 1.1.0

`1.1.0` reads every `1.0.0` profile, bundle and backup as it is. A few
behaviors change:

- **Gateway compatibility:** New Ferrum gateway profiles, and the profile
  `anvil send --trust-ferrum` creates, use `ferrum-edge-1.1.0`. Existing
  profiles keep the compatibility id they name, and `ferrum-edge-1.0.1` stays
  embedded. Switch a profile to `ferrum-edge-1.1.0` once its gateway runs Edge
  `v1.1.0`, so that a repeated query credential, a repeated OIDC callback
  parameter and the `ai_rate_limiter` oversized-request 400 are explained.
- **Package names for `cargo -p`:** Workspace packages other than
  `anvil-desktop`, `anvil-lab` and `anvil-fixtures` are now named
  `ferrum-anvil-*` (for example `cargo test -p ferrum-anvil-engine`). Library
  and binary names are unchanged, and the CLI is still `anvil`
  (`cargo install ferrum-anvil-cli`).
- **Ambiguous workspace and profile names are refused:** A command given a
  workspace or `--profile` name that more than one workspace or profile has
  (case ignored) now fails and lists their ids instead of using the first.
  Use the id, or rename one of them.
- **A redirect Anvil does not follow fails a runner step:** The outcome carries
  a `redirect_not_followed` warning and an application outcome of
  `not_evaluated`, and an `anvil run` step records a failed application
  dimension, which fails it under the default `FailOn`.
- **Retry-After and Allow wording:** The 429, 503 and 405 explanations no
  longer quote the header value; it is in the finding's evidence (rule
  `http.status` version 3). Update anything that parses the explanation text.
- **Stricter load-plan, extraction, and JSON Schema bounds:** `anvil load`
  now refuses ambiguous duplicate load-plan names (listing their ids) and
  rejects `--abort-failure-pct` values outside `0..=100`; sensitive response
  extractions larger than 64 KiB now fail closed instead of proceeding
  unredacted; and `jsonschema` assertions enforce draft-2020-12 schema-size,
  linear-regex, and work-budget limits, refusing oversized or unsupported
  schemas cleanly.

## 1.0.0

Pre-1.0 backwards-compatibility shims and retired `0.9.x` gateway catalogs have
been removed in `1.0.0`. Before upgrading an existing `0.1.x` profile:

### Legacy HMAC v1 and `Digest` header removed

Saved workspace, folder, request, and request-revision records that use
`profile: "ferrum_v1_legacy"` or `digest_header: "legacy_digest"` (and bundles
or full backups carrying them) no longer decode in this build. Because
workspace listing decodes every stored workspace, a single workspace carrying
either removed value prevents the workspace list from loading.

- Open your profile in a compatible `0.1.x` build (such as `0.1.9`) **before**
  upgrading, and update every HMAC configuration on workspaces, folders, and
  requests to `profile: "ferrum_v2"` with `digest_header: "content_digest"`
  (RFC 9530 `Content-Digest`), or switch authentication away from HMAC (for
  example, to `none`).
- **Historical request revisions:** Saving an edited request in `0.1.9` appends
  a new revision and keeps all earlier immutable revisions. A full `ANVILBAK`
  backup carries every stored revision, so a backup exported from a profile
  that still retains older revisions with `ferrum_v1_legacy` or
  `legacy_digest` will be rejected on restore in this build (and viewing those
  older revisions directly fails to decode).
- To migrate a profile whose requests previously had saved legacy-HMAC
  revisions and obtain a restorable `ANVILBAK` backup, first keep a copy of the
  original `0.1.9` profile (or an `ANVILBAK` backup readable by `0.1.9`) if you
  need to retain historical revisions or profile state, then choose one of:
  - **Fresh profile via encrypted workspace bundle:** In `0.1.9`, export the
    updated workspaces with `ANVIL_EXPORT_PASSPHRASE` set (`anvil export --mode
    encrypted --include-standards --out <bundle.zip>` — workspace bundles carry
    only each request's active revision, not historical revisions), import that
    bundle into a fresh profile, re-enable any imported API standards rulesets
    (carried rulesets arrive disabled), and re-configure any gateway
    diagnostic-reference lookups (bundle import drops configured lookup admin
    URLs and token references) and normalized trust settings (see
    [import trust normalisation](storage-and-recovery.md#import-trust-normalisation))
    before exporting a fresh `ANVILBAK` backup. Note that a bundle-seeded
    profile also omits execution history (excluded by CLI bundle export), app
    settings, spec-source records, load reports, and device-bound state
    (keychain entries, provider sessions, linked-file bindings, and
    workload-identity approvals).
  - **In-place cleanup in `0.1.9`:** For each affected workspace, export that
    workspace individually with `ANVIL_EXPORT_PASSPHRASE` set (`anvil export
    --workspace <workspace> --mode encrypted --out <bundle.zip>`) so unaffected
    workspaces are not re-sealed. **Before deleting anything**, inspect what
    the export excludes—either via `manifest.excluded` from `anvil export
    --workspace <workspace> --mode encrypted --out <bundle.zip> --preview` or
    via `excluded` in the bundle's `manifest.json` (the non-preview `export`
    command prints only the exclusion count)—and run `anvil import <bundle.zip>
    --dry-run` to verify the bundle passes import validation, confirm the
    workspace ID under `plan.existing_workspaces`, and inspect `linked_files`
    and `warnings` (for example, if an affected request shares bytes with a
    sensitive dataset in another workspace, `0.1.9` omits those attachment
    bytes from a scoped export and recreates the request with a linked-file
    placeholder reported under `linked_files`—make sure the source file is
    available to rebind or reattach before deleting). Only after the dry run
    succeeds and any omitted files are accounted for, delete the affected
    requests in `0.1.9` to drop their legacy revisions and merge the bundle
    back (`anvil import <bundle.zip> --policy merge --into-existing
    <workspace-id>`). Deleting the requests removes their local linked-file
    bindings, newly imported requests undergo
    [import trust normalisation](storage-and-recovery.md#import-trust-normalisation),
    and merging re-seals the target workspace from this device's workload
    identity (and pauses its gateway diagnostic lookups until allowed again),
    so recreate any needed linked-file bindings or omitted attachments, trust
    settings, and workload-identity approvals on each migrated workspace before
    exporting a fresh `ANVILBAK` backup.

### Pre-1.0 profile, ruleset, catalog, and ZIP backup shims removed

- **Embedded `app_settings.api_standards.rulesets`:** Profiles and backups that
  still store API standards rulesets inside `app_settings` (instead of separate
  `api_ruleset` records) now fail closed rather than migrating automatically.
  Open the profile once in `0.1.9` to migrate rulesets to `api_ruleset` records
  (and export a fresh `ANVILBAK` backup) before upgrading.
- **Unlinked legacy policy enrollment (`anvil profile enroll-policy`):**
  Pre-catalogue profiles with no surviving authenticated identity policy still
  fail closed (`POLICY_ENROLLMENT_REQUIRED`) and can no longer be enrolled in
  place. Restore from a full `ANVILBAK` backup into a current profile, or
  enroll/migrate the profile in a compatible `0.1.x` build first.
- **Retired Ferrum Edge `0.9.x` outcome catalogs:** Only
  `ferrum-edge-1.0.1` is embedded in Anvil `1.0.0`. Gateway profiles pinned to
  a retired `0.9.x` release fall back to release-independent baseline tokens
  until updated to `ferrum-edge-1.0.1`.
- **Legacy ZIP full backups:** ZIP archives with `kind: "backup"`,
  `mode: "full_backup"`, `app_settings`, or `settings/portable.json` are
  rejected; restore full backups from `ANVILBAK` files.

## 0.1.9

0.1.9 opens 0.1.8 profiles unchanged: the profile database stays at schema 6
and the app settings format is the same, so no migration or enrollment runs.

### Workspace bundles and sensitive datasets (#602, GHSA-7p29-5g2w-wwq4)

The stored data of a dataset with `sensitive_columns` is no longer written as a
plaintext `attachments/` entry, nor is the same file when a request uses it.

- An encrypted transfer that includes the dataset carries that data inside
  its encrypted vault (a file missing on the exporting device is listed among
  the excluded items, as before). The import stores it only while a dataset with
  sensitive columns in the receiving profile uses it, so a Merge that keeps an
  existing dataset in place (a linked one, for example) can leave it unstored;
  the preview says so. Anvil 0.1.8 and
  earlier cannot read that data: they ignore it, so the dataset arrives
  without its stored file, and the import is refused (nothing is imported)
  when the receiving profile already stores content with the same hash.
  Upgrade the receiving Anvil to 0.1.9 first. The vault must hold the sealed data (under
  96 MiB of dataset files); a larger encrypted transfer is refused, and a full
  backup carries it.
- A share-safe bundle leaves that data out and lists the dataset, and any
  request using the same file, among its excluded items. The imported dataset
  (and any such request) names a linked file; choose it on the receiving machine with **Choose new
  location…**.
- A bundle of only another workspace, whose request uses the same file, leaves
  the file out in both modes and lists the request among its excluded items.
- Bundles made by 0.1.8 or earlier still carry such data as a plaintext entry.
  Treat them as containing those secrets, and export again with 0.1.9 where
  that matters.

### Native confirmation for vault-backed saves (#607, GHSA-qxwm-425v-8xgf)

The desktop app now asks for native OS confirmation before a save that
establishes or changes a vault-backed authority binding: creating or saving a
request, or saving a workspace, folder, environment, TLS profile, proxy profile
or the default connection settings, when the change affects where or how
vault-backed credentials or secrets are sent (for example a new destination,
routing or proxy, or TLS policy such as turning off certificate verification),
even if the destination URL and the credential stay the same. The check
compares a vault-backed request's effective settings, so changing one of them
(a timeout, for example) can prompt as well. Ordinary edits, such
as renaming a request or editing a header other than `Host`, are saved without
a prompt when Anvil can verify that the binding is unchanged; when it cannot
resolve the request's destination, it asks. Declining the prompt, or the profile locking while it is open, leaves
the change unsaved.

### Other changes

- `anvil import-spec` given both a workspace and `--new-workspace` now fails as
  a usage error (exit 3) instead of ignoring the workspace (#603). Scripts
  should pass one or the other.
- An OpenAPI import whose document-level server variables sanitize to the same
  name (for example `{release-name}` and `{release_name}`) now gives each its
  own environment variable (`release_name_2`, `release_name`) instead of
  writing both as `release_name` (#580).

---

Historical upgrade notes for earlier `0.1.x` pre-releases (`0.1.2`–`0.1.8`) have
been pruned for `1.0.0`; see git history if you need them.
