# Imports (`anvil-import`)

`crates/anvil-import` turns API descriptions and other clients' exports into
Anvil workspace objects (`Workspace`, `Folder`, `RequestDefinition`,
`Environment`) plus an `ImportReport`.

```rust
let detected = anvil_import::detect(&bytes);             // kind + dialect, no import
let result = anvil_import::import(&bytes, &ImportOptions::default())?;
// generated_hashes: ImportedScope::unit_hashes() plus request_unit_hashes() of what was imported last
let scope = ScopeDiff { current: &stored_scope, generated: Some(&generated_hashes), fresh: &fresh_scope };
let plan = anvil_import::reimport_diff(&existing_requests, &fresh_result, scope);
let merged = plan.apply(&existing_requests, &ReimportApproval::default());
let merged_scope = plan.apply_scope(&stored_scope, &fresh_scope, &ReimportApproval::default());
```

Nothing is persisted or sent by the crate. The caller shows a preview (objects
plus report), lets the user choose, stores the original bytes as a
content-addressed attachment keyed by `ImportedSource::sha256`, and saves.

## Trust and safety policy

| Rule | How it is enforced |
|---|---|
| No network or file I/O during import | The crate has no I/O code paths. External `$ref`s, `wsdl:import`, `xsd:import`/`include`/`redefine` with `schemaLocation`, `externalValue` examples, OpenID Connect discovery URLs, `oauth2MetadataUrl`, Postman/Insomnia/cURL file references are listed in `report.external_refs` with every location that uses them and `requires_approval: true`. Resolving one is a separate, explicit, per-reference user action outside this crate. |
| Safe XML | WSDL is parsed with `roxmltree` with DTDs refused (`allow_dtd: false`): internal/external entity declarations fail the import with `ImportError::UnsafeXml`; undeclared entities are syntax errors. Node count is bounded. |
| Nothing becomes active by import | Pre-request/test/after-response scripts and Insomnia unit tests are not imported: `report.scripts` lists each one by its location, owner kind (`collection`, `folder`, `request`, `test_suite`), event, language and size, with `enabled: false, trusted: false`, never its body or its owner's name. TLS-verification bypass (`curl -k`, Postman `strictSSL: false`), credential forwarding across redirects (`--location-trusted`, `followAuthorizationHeader`) and OpenAPI callbacks are listed in `report.inactive_settings` and never applied. Imported requests are never sent. |
| No invented credentials | Auth is imported as configs whose secrets are `{{variable}}` references, listed in `report.required_variables` and deliberately *not* defined, so a request fails validation (unresolved variable) until the user supplies a value. Credential-like body fields and parameters are never generated in samples. |
| Credential redaction (migrations) | Literal credentials in migrated input become `{{placeholder}}` variables; see [Credential redaction](#credential-redaction). |
| Bounded work | Inputs and generated output are bounded; see [Limits](#limits). Malformed input yields an `ImportError`, never a panic (property-tested). |

### Credential redaction

- Literal credentials in HAR, cURL, Postman and Insomnia input
  (Authorization/Cookie/API-key-like headers, credential-like query
  parameters, form fields and JSON members, auth helper secrets, secret
  variables) are replaced by `{{placeholder}}` variables
  and listed in `report.redactions`, unless `ImportOptions::include_credentials`
  (`anvil import-spec --include-credentials`) is set (kept values are then
  marked sensitive, except inside a body text or a URL, which have no such
  mark). Cached OAuth tokens are always dropped. In the URL of an OAuth
  endpoint only userinfo is recognized, and removed without a placeholder (see
  below); its query is kept as written and not checked.
- XML, SOAP and other text bodies are not scanned: they are imported as they
  are. Without `include_credentials` one that is not blank is reported
  (`body_not_scanned`). The stored original bytes are never redacted.
- An `Authorization` or `Proxy-Authorization` header whose value starts with
  an auth scheme word (`Bearer`, `Basic`, `Token`, `Digest`, `ApiKey`, `DPoP`,
  `HMAC`, `Negotiate`, `JWT`) and a space keeps the word as written: only the
  credential after it is redacted, so `Bearer abc123` becomes
  `Bearer {{secret_…}}` and the placeholder stands for the token alone (one
  placeholder per scheme and credential). Any other value, and a query or
  form field named `Authorization`, is redacted whole.
- A value that is only plain variable references plus an auth scheme word
  (`Bearer {{token}}`) is not a literal secret and is kept. What counts as a
  reference follows the source (`anvil_domain::secret::classify_template_value`):
  Postman, cURL and HAR never evaluate `{{…}}`, so any text without braces
  there is a variable name, and only a dynamic helper with arguments
  (`{{$randomFrom a|b}}`, which Anvil would evaluate) is literal. Insomnia
  evaluates Nunjucks, so there a reference is only an identifier
  (`[A-Za-z_][A-Za-z0-9_]*`) or a dotted path of them, optionally after
  `_.`; a quoted string (`{{ 'key' }}`), a number, `-` or another operator,
  a filter or a helper is literal and is redacted under a credential name.
  The export sanitizer, which cannot tell the source, uses the Insomnia rule.
- A query kept in the URL verbatim (one with a bare `flag` segment, one whose
  decoding would make a `{{reference}}`, or one written into an Insomnia URL)
  keeps its exact syntax, but its credential-named `name=value` segments
  become sensitive parameters: a credential is never left in URL text, where
  its placeholder would resolve without percent-encoding and a kept literal
  would not be extracted on export. A moved name whose decoding would make a
  `{{reference}}` keeps its encoded spelling (the engine resolves parameter
  names), and its placeholder is bound to its literal like every other
  (below), never named after the name (so `%7B%7Bapi_key%7D%7D` cannot read
  a variable `api_key`).
  A value that decodes to whitespace only stays in the query, and a `+` or
  an escape that is not UTF-8 in a moved pair is reported.
- URL userinfo (`https://user:password@host/`) is taken off the URL in every
  migration importer (the engine never sends credentials in the URL).
  Templates are never parsed to find it:
  - When no `{{` comes before the end of the authority (the first `/`, `?`
    or `#` after `://`, RFC 3986), the userinfo is everything before the
    authority's last `@`, so a password holding `@` is removed whole.
  - When a `{{` (in Insomnia also a `{%` tag) does and the URL holds an `@`
    anywhere, the URL is ambiguous:
    it is not cut at all but quarantined (`url_quarantined`: "this URL
    mixes a template with a possible credential in its authority; re-enter
    it"). By default the URL is not imported: the request's URL becomes a
    fresh reference no variable defines, bound to the URL's text
    (`{{url_<16 hex digits>}}`, see below), and no imported object holds
    the original text (the stored source file does). With
    `include_credentials` it is kept exactly as
    written and the same warning says it may hold a credential; a sanitized
    export extracts it whole. Either way the request's name, folder and
    operation key never come from its text (`<url redacted>`), and an
    Insomnia URL is judged before its expressions are converted, so no
    template diagnostic sees it. The request's host can never change. Two
    shapes are not ambiguous: an authority that is exactly one plain
    reference followed by `/`, `?`, `#` or the end (`{{baseUrl}}/x?email=a@b`,
    `https://{{host}}?q=a@b`), which holds no literal userinfo and is kept
    as written; and, with a scheme, a userinfo of exactly variable
    references before a literal host
    (`https://{{user}}:{{password}}@api.example.com/`).
  - A userinfo that is exactly variable references (`{{user}}`,
    `{{user}}:`, `{{user}}:{{password}}`) keeps them. Anything else (a
    literal user name or password, a token) is credential material, and no
    part of it is kept as a user name or in the URL: the user name and the
    password become placeholders bound to their literals like auth secrets
    (`{{auth_<16 hex digits>_username}}`, `{{auth_<16 hex digits>_password}}`,
    see below; `url_userinfo_replaced`), and an empty password stays empty.
    With `include_credentials`, the password keeps the literal (the part
    after the first `:`, or the whole userinfo when it has no password), a
    secret field.
  - A name of the shape placeholders take (below) that the source uses
    itself is refused wherever it ends up in the import, however it was
    spelled: as written, in a JSON or YAML escape
    (`\u007b\u007bname\u007d\u007d`), shell-quoted, percent-encoded in
    the name (`{{url%5F…}}`), as a path parameter in its raw or its
    sanitized spelling, or assembled from several source fragments.
  - A request with auth of its own (a cURL `-u` or `--oauth2-bearer`, a
    Postman or Insomnia auth helper) or with auth explicitly off keeps
    that, and the userinfo is dropped (`url_credentials_dropped`).
  - Postman and Insomnia OAuth 2 token and authorization URLs follow the
    same rule: a userinfo that is not exactly references is taken off and
    reported (`url_credentials_removed`; with `include_credentials` it is
    kept and a sanitized export extracts the whole URL), and an ambiguous
    one is quarantined.
  - Every credential placeholder the import makes (a header, query, form,
    body, path or environment value, an auth secret, URL userinfo, a
    quarantined URL) is bound to the literal it replaces (#584):
    `<kind>_<16 hex digits>`, where the kind is `secret` (a field's value),
    `auth` (an auth secret or URL userinfo, followed by `_<field>`:
    `auth_3f9a0c12d4e5b6a7_password`) or `url` (a quarantined URL), and
    the digits are the start of HMAC-SHA256(key, kind | field | literal),
    each part length-prefixed (so no field and literal run together), the
    field being the auth field or the source field's name, lowercased.
    So the same literal in the same field gets the same name in every
    request of the import and in every reimport, and another literal gets
    another name. No owner (no collection, folder or request name or key),
    no position and no source field name is part of a name, so a name never
    carries source text, and a variable you fill resolves only where the
    source holds exactly the secret it replaced. The import records each
    name with its kind and field (`ImportResult::credential_names`). Two
    literals whose digits agree (64 bits) get a `_2` suffix.
  - The key (`ImportOptions::credential_key`, a `CredentialKey`) is never
    serialized and never stored with the import. The app derives one per
    profile from the profile's data key (HKDF-SHA256 under its own label),
    so it lives where the profile's other secrets do (the OS keychain or a
    passphrase-wrapped key), never in workspace files or exports, and a
    preview, the import it previews and every reimport agree. Keyed, a name
    cannot be tested against guessed passwords. Without the key (`None`,
    as for a library caller; another profile; a new data key) a random one
    is used: every name is new, nothing you filled resolves, and every
    credential is asked for again (fail-safe).
  - An empty secret stays empty: there is no literal to bind a name to.
    Fill it in on the request.
  - The names have a reserved shape: `auth_`, `secret_` or `url_`, then 16
    hex digits, then `_` or the end. A source that uses a name of that
    shape itself, in a reference or as a variable, is refused
    (`ImportError::Invalid`: rename it; see above for the spellings
    covered), so a source can never point a request at a value filled for
    a placeholder. The check is closed by construction. While importing,
    every placeholder is written as a sentinel, `anvil<nonce>n<index>e`:
    a plain identifier with 128 random bits drawn per import, which the
    source cannot write. Copies and clones of a sentinel are fine, and one
    left in a discarded alternative never reaches the output. Then one
    pass over every imported object (workspace, folders, requests,
    environments, report) does three things:
    1. It refuses any string or object key that is a reserved-shape name,
       or holds one as a `{{…}}` reference, also percent-decoded. However
       the import derived it (decoded from an embedded body, concatenated
       from fragments, copied from an XML namespace), such a name can only
       be the source's.
    2. It refuses sentinel-shaped text with another nonce or an unknown
       index.
    3. It replaces each sentinel with its name and recomputes the
       requests' generated hashes.

    Text that only mentions the shape is not refused when it reaches the
    output as something other than a name: a description holding
    `secret-<16 hex>`, or a reference kept percent-encoded in a URL. No
    importer reads Anvil's own export format (bundles are restored by
    `anvil-portability`, without this check), so no legitimate source
    carries such names.
- Credential-named Postman path variables and Insomnia path parameters
  (`:webhook_token`, `:api_key`) follow the same policy. So does every value
  (string, number or boolean) under a credential-named member of an Insomnia
  environment value that is an array (`{"accounts": [{"api_key": "…"}]}`,
  `"tokens": ["…"]`), each with its own placeholder bound to its literal
  (bounded); as everywhere, only a plain reference is kept.
- JSON bodies and GraphQL variables are scanned recursively: string members
  with credential-like names, and numbers under such names (`pin`, `otp`, …;
  not names recognized only by `token`, such as `max_tokens`), whose
  placeholder is written unquoted (`"pin": {{secret_<16 hex digits>}}`) so the value supplied
  later is sent as a number.
- A JSON body that repeats a member name is rewritten keeping the last value of
  each member (`json_duplicate_member`), so an earlier value that was never
  scanned does not survive.
- An Insomnia GraphQL body that is JSON without a `query` string is imported as
  a raw JSON body with the same policy applied (`graphql_envelope_without_query`).
- Detection is name-based and best effort. Without `include_credentials`, bodies
  that are not blank and cannot be scanned (XML, SOAP, arbitrary text,
  unparsable JSON, JSON beyond the embedded-document budget) produce a
  `body_not_scanned` warning.

### Query values

The engine percent-encodes a stored query parameter once when it sends it
(every byte outside `A-Za-z0-9-._~`).

- A Postman `query` list entry or Insomnia parameter holds text the source
  sends with its `%XX` escapes as written. A value with escapes is stored
  decoded when, and only when, encoding the decoded text gives back exactly
  the source and decoding makes or changes no `{{reference}}`: then
  `%3A%2F%2F` is sent as `%3A%2F%2F`, not `%253A%252F%252F`. Any other value
  with escapes is stored as written and reported (`query_value_not_decoded`),
  as its `%` is sent as `%25`.
- A URL query (cURL, HAR, a Postman raw URL) is decoded into parameters. A
  `+` stays a plus, sent as `%2B` where the source sends `+`
  (`query_plus_sent_encoded`, also for a Postman list name or value), and an escape
  that is not UTF-8 becomes U+FFFD (`query_not_utf8`). A query whose decoding
  would make or change a `{{reference}}` stays in the URL as written.
- URL-encoded form *text* (HAR `postData.text`, a Postman raw body with a form
  `Content-Type`, Insomnia `body.text` without `params`) is kept as text and
  sent as written when form fields would send other bytes (`a=b%20c`,
  `x=%c3%a9`, `word=caf%E9`) or when it holds a `{{variable}}`, whose value the
  source inserts as it is. All other text becomes fields. So does text in which
  a name is, or as a template may be, one that an export extracts (a credential
  name, an OAuth `code`, one of your extra redaction names):
  `form_text_reencoded` reports it when that can change what is sent. Text with
  a part without `=` is kept and reported (`body_not_scanned`). cURL data
  follows [its own](#curl) version of this rule.

### Limits

`max_*` limits are `ImportOptions` fields; the rest are fixed.

| Limit | Default / value | On exceed |
|---|---|---|
| `max_bytes` (input size) | 32 MiB | `ImportError::TooLarge` |
| `max_nodes`: parsed JSON/YAML nodes (charged during deserialization, alias expansions included, so YAML alias bombs are refused) and XML nodes | 2,000,000 | `ImportError::LimitExceeded` |
| String bytes a parsed JSON/YAML document keeps (values and map keys, alias expansions included) | 2 × `max_bytes` | `LimitExceeded` |
| JSON/YAML nesting depth (Anvil's guard; the JSON and YAML parsers' own recursion limits can refuse deeper input first) | 200 | `LimitExceeded`; a parser's own limit gives `ImportError::Syntax` |
| `max_operations` | 5,000 | later operations skipped, `operation_limit` warning |
| `max_ref_depth` (direct `$ref`s and those followed while merging `allOf`) | 32 | not expanded, `ref_depth_limit` warning |
| `max_ref_expansions` (whole import) | 250,000 | not expanded, `ref_budget_exhausted` warning |
| `$ref` length | 2,048 bytes | not followed, `ref_too_long` warning |
| WSDL portType operations of one name that a binding operation is compared with | 64 | not imported, `overload_limit` warning |
| `max_sample_nodes` (per payload or envelope; also charged per `allOf` branch, and for WSDL per schema node looked at) | 20,000 | rest omitted, `sample_size_limit` warning |
| Bytes generated or copied into OpenAPI samples | 4 × `max_bytes` per import | rest omitted, `sample_size_limit` warning |
| Length a generated string is padded to for `minLength` (WSDL `length` too) | 4,096 (characters, or octets of a binary value) | 4,096 generated, `sample_size_limit` warning |
| Generated WSDL envelope bytes | 8 MiB per envelope, 4 × `max_bytes` per import | rest omitted, `sample_size_limit` warning |
| Text copied from the source into the imported objects (names, keys, URLs, descriptions, SOAP actions, server variables, operation and security-scheme JSON) | 4 × `max_bytes` per import | later operations skipped, `text_size_limit` warning |
| XML text, counted before parsing (relies on DTDs being refused) | 1,024 `xmlns` declarations per document; 256 attributes per element; 2^24 attribute pairs per document (n·(n−1)/2 per element); 1 KiB per attribute name; 256 bytes per namespace prefix; 2 KiB per namespace URI; 256 namespace declarations in scope of any element (a prefix declared again counts again); 2^26 for the squares of the declarations in scope, summed over the elements that declare one | `LimitExceeded` |
| XML namespaces in scope of any element after parsing | 256 | `LimitExceeded` |
| JSON documents embedded in string fields (HAR, cURL, Postman and Insomnia JSON bodies, Insomnia GraphQL payloads) | the per-document bounds above; together at most `max_nodes` nodes per import | kept as text, `body_not_scanned` warning |
| cURL arguments, as shell words and after short-option clusters are expanded | 10,000 | shell `ImportError::Syntax` |

Byte budgets are charged before the copy is made. The 1,024 `xmlns` cap can
refuse a large WSDL that declares its prefixes again on every element, as WCF
`singleWsdl` output and some other generators do; such a document fails with
`LimitExceeded` ("XML namespace declarations (xmlns)").

## Report

Every entry has a location: an RFC 6901 JSON Pointer into the parsed JSON/YAML
(`/paths/~1pets/post/requestBody`), an element path for WSDL
(`/definitions[@name='X']/binding[@name='Y']/operation[@name='Z']`) or an
argument index for cURL (`/args/7`).

* `warnings` — imported with a caveat (recursion cut, composition branch
  chosen, pattern not enforced, alternatives not generated, contradictory
  constraints, redirected pointers).
* `unsupported` — present in the source but not imported or not represented.
* `external_refs`, `scripts`, `inactive_settings`, `redactions`,
  `required_variables` — see above.
* `counts` — operations found/imported/skipped, `$ref` resolutions and the
  sizes of every list.

The report is bounded: at most 1000 findings of one code are kept (one
`report_truncated` warning notes the rest), a stored pointer longer than 512
characters is clipped and suffixed with a hash of the whole pointer (so
distinct locations stay distinct), redaction field names are clipped to 2048, an external reference or
required variable keeps at most 1000 locations, and at most 10,000 inactive
settings, redactions and scripts are kept.

Report text never carries a credential, in either mode (#584):

- Messages, required-variable reasons and inactive-setting values are the
  importer's own words and the numbers it computed (counts, configured
  limits). They never quote a source value: not an option, a header or
  setting name, a media type, an auth type, a version, a `$ref`, a pattern,
  a constraint or a URL. The entry's pointer locates what it is about. In
  the code this is a type (`Message`), which cannot be built from a
  `String`.
- Scripts are listed by metadata only (see above).
- Credential placeholders and required variables are named by the import,
  bound to the literal they replace (`{{secret_<16 hex digits>}}`,
  `{{auth_<16 hex digits>_<field>}}`, `{{url_<16 hex digits>}}`, see
  above), never derived from a collection, folder, request or field name.
- What must quote the source goes through one redaction as a last line of
  defence: pointer tokens (source keys; a changed token keeps a digest so
  locations stay distinct), external references (shown for approval),
  redaction field names, and imported request, folder, environment and
  workspace names and operation keys. That redaction:
  - replaces a URL userinfo that is not exactly references with
    `<redacted>` (by the rule above), and an ambiguous URL with
    `<url redacted>`;
  - replaces a `{{…}}` that is not a plain name (an identifier, a dotted
    path or an argument-free `$helper`) with `{{…}}`;
  - fails closed on credentials (GHSA-84pr-239v-mv8x): from the first
    credential indicator, everything to the end of the text becomes
    `<redacted>`. An indicator is a credential name (possibly quoted)
    followed by a separator, with any whitespace between them (Unicode
    spaces and vertical tabs included), or an auth scheme word (`Bearer`,
    `Basic`, `Token`, `Digest`, any case) at a word boundary followed by
    whitespace or a separator. An operator is one unit (`:`, `:=`, `=`,
    `==`, `===`). The value starts after it and any whitespace, or at the
    word after a scheme word. The text before the value is kept, so
    `Authorization: Bearer x` becomes `Authorization: <redacted>` and
    `see Bearer x, y` becomes `see Bearer <redacted>`. The rest is kept only
    when the whole of it is exactly plain `{{…}}` references holding no
    JWT, or exactly a redaction marker. Nothing in a value (a quote, an
    escape, padding, a marker, another field) can end the redaction
    early. Nor is a plain word kept: `auth: none` becomes
    `auth: <redacted>`;
  - redacts a JWT before the first indicator on its own, including a bare
    JWT pointer token.

  Over-redaction is the price: an imported name such as `Basic auth`
  becomes `Basic <redacted>`. An operation key or an external reference
  that redaction changed carries a digest of the original, keyed by the
  import's credential key (`#<16 hex digits>`), so two operations or two
  references never merge into one. The redaction is linear in the
  text.

Codes are stable strings (for example `recursive_schema`,
`composition_first_branch`, `contradictory_schema`, `openapi32_construct`,
`file_part_requires_attachment`, `dynamic_variable`, `template_tag`).

## Determinism and identity

* Ids are UUIDv5 values derived from a namespace and a stable key
  (`request|<operation key>`, `folder|tag:<name>`, …). The namespace is derived
  from the input's SHA-256 and the content-affecting options unless the caller
  passes `ImportOptions::id_namespace` (do this with the previous import's
  `ImportedSource::id_namespace` when reimporting, so unchanged folders and
  requests keep their ids).
* Samples use a SplitMix64 stream seeded from `seed` and the operation key:
  the same input and seed give identical output, and adding or removing an
  operation does not change the samples of the others.
* Timestamps come from `ImportOptions::imported_at` (current time when unset);
  everything else is a pure function of the input and options.
* `ImportSource::operation_key` is the operationId (else `METHOD path`) for
  OpenAPI, `service/port/operation` for WSDL, the item id for Postman and
  Insomnia, `har:<index>:<METHOD url>` (query dropped) for HAR and
  `curl:<METHOD url>` for cURL. Duplicates get a `#n` suffix and a warning.
* `ImportSource::generated_hash` is SHA-256 of the canonical JSON (sorted
  keys, no whitespace) of the generated `RequestSpec` with `source` removed
  (`anvil_import::spec_hash`).

## Persisting an import (`anvil-app`)

`App::spec_import` gives every import its own fresh `id_namespace` (any
namespace in the caller's options is ignored) and keeps it in the stored
source record. Only a reimport of that import (`spec_reimport_plan` /
`spec_reimport_apply`) reuses it. Importing the same source again, into the
same or another workspace, therefore creates an independent copy and never
moves or overwrites an earlier import's requests. An import that would still
overwrite a stored object is refused.

### Native review/apply contract

The desktop requires review binding for both pasted and file sources:

| Command | Required input | Result |
| --- | --- | --- |
| `spec_preview` | `input`, `options`, `target` | Preview fields plus `binding` and `approval` |
| `spec_import` | Same `input`, `options`, `target`, and returned `approval` | `SpecImported` |
| `spec_reimport_plan` | `importId`, `input` | `{ plan, approval }` |
| `spec_reimport_apply` | Same `importId`, `input`, `decisions`, returned `approval` | Applied count |

`approval` is `{ binding: { source_sha256, plan_sha256 }, scope }`.
`decisions` keeps the reimport overwrite/delete request ids and scope keys.
A missing binding fails IPC decoding. The renderer passes the native approval
unchanged; it never establishes the digest from a renderer assertion alone.
The source digest covers every input byte, including whitespace. The plan
hash covers the canonical parsed graph and all import options; reimport also
covers the current source record, requests, scoped configuration, generated
baseline and complete proposed plan. Only generated object timestamps are
normalized; stored metadata and similarly named fields in request bodies
remain bound. New import ids use a fresh independent namespace when persisted;
review uses the deterministic namespace for a comparable graph.

The scope digest binds the native desktop process instance, profile id,
lock epoch, grant token (or pasted source name), operation and destination
workspace/import id. Lock, lock/unlock, profile switch, desktop restart,
choosing another grant or changing the destination invalidates old approval.
Grant expiry and revocation apply as for any file grant. The UI invalidates its
preview after source/options/destination changes and ignores a late preview
for an earlier edit; apply refusal requires another preview.

Apply reads the grant once into an owned bounded byte buffer, recomputes and
checks native source/plan digests, and prepares the parsed graph from that
buffer. New import parses the same buffer into its fresh id namespace;
reimport persists the same parsed result it verified. There is no further
file read between digest verification and mutation. Source I/O and parsing
run outside the desktop delivery gate. The final scope/fence check and commit
run synchronously on the blocking worker under that gate, so a lock/profile
switch either wins before writes or follows the committed transaction.
Reimport's transaction rechecks the entire stored baseline, including
full provenance, before writing.

The review of a reimport happens in the app window, so the desktop does not
rely on it alone: it also compares what the reimport would write (request
URLs and specs, folders, the import's variables, auth and settings, its
environments and which one is active) with what is stored, under the
persistence lock. When that changes where, or with what, a saved request that
carries vault-backed authority connects (a new server URL for requests whose
auth the user kept, for example), `spec_reimport_apply` and
`drift_reimport_apply` apply it only once the user confirmed it in the
backend's own dialog; the apply after the answer is fenced by the lock epoch
it was asked in and refused when the comparison came out different meanwhile.
A reimport that changes nothing such a request resolves, or only adds
operations that go where the collection's requests already go, is applied
without a question.

There is no retained preview cache, opaque token pool or approval-byte store
to expire or evict. Approvals are stateless: an unchanged new import can be
repeated within the same valid scope, creating another independent copy.
Reimport approval becomes stale when its bound stored baseline is
changed by an apply or a user edit. Trusted byte-owning CLI/internal services
use `App::spec_import`/`App::spec_reimport_apply`; native IPC uses
only the reviewed preparation/apply APIs.

The import is atomic. A restore checkpoint is taken first; then the new
workspace or root folder, the original bytes (a stored attachment), folders,
requests, environments and the source record are written in one
transaction. If anything fails, including taking the checkpoint, nothing is
written.

### The import root

Imported into an existing workspace, the objects go under a new top-level
folder, the *import root* (`Folder::import_root`). It carries the source's
workspace-level scope: description, settings, variables and auth (an
explicit `none` when the source has no auth). Imported environments are added
to the destination workspace and listed on the import root
(`import_environment_ids`).

The destination's own requests can be sent with any environment of their
workspace, the imported ones included. So in the desktop, `spec_import` into
an existing workspace compares, under the persistence lock, what each saved
request that carries vault-backed authority resolves with each imported
environment against what it resolves today with the active environment and
with none. When an imported environment would change where, or with what,
such a request connects (a `baseUrl` the request also uses, for example), the
import is applied only once the user confirmed it in the backend's own
dialog, fenced by the lock epoch it was asked in and refused when the
comparison came out different meanwhile. An import into a new workspace, or
one whose environments define nothing such a request uses, is applied
without a question.

The import root is a boundary. A request under it resolves only the imported
collection's own scope (`App::build_context`):

- variables of the import root and the folders under it, and of an
  environment the import brought, when that one is selected;
- auth of the import root, the folders under it and the request;
- in a collection run or load chain, values extracted in the same iteration
  by requests under the same import root.

Everything else is left out, secret or not:

- the destination workspace's variables and auth, and folders above the
  import root;
- every other environment, including the destination's active one, even when
  chosen for a send;
- values extracted by requests outside the import root, and the dataset row
  of the run or load plan. When a run or load test with a dataset includes a
  request under an unopened import root, the rows are not applied to it and
  the report says so in a note;
- this device's identity: a JWT-SVID from the SPIFFE Workload API or a token
  file is refused, and so is a TLS profile whose client identity (a
  certificate or this device's X.509-SVID) is bound to no host. Both the
  request's own TLS profile and the selected proxy's count, whatever the
  proxy's kind (HBONE included) or `no_proxy`, so the check does not depend
  on the destination.

It works the other way too: a value extracted under the import root is not
visible to the workspace's own requests. Each prepared request carries the
import root it was sealed under (`ExecutionContext::scope`, `None` outside
one), and the runner and load executor hand a step only the extracted values
of its own scope. Requests that are not under an import root are unaffected.

So an imported `Bearer {{token}}` can never pick up the destination's
`token`, whether it is a destination variable or a value the destination's
own login request extracted earlier in the same run. It stays unresolved and
the request is not sent.

**Opening an import root.** The user can open an import root to its
workspace on this device (`use_workspace_scope`, set only by
`App::set_import_root_workspace_scope` and the desktop command
`folder_set_workspace_scope`). The workspace's variables, active environment
and auth, this device's workload identity and TLS client identities, and the
run's extracted values and dataset rows then apply under it as under any
folder. An import never sets it: a spec import creates the root with it off,
saving a folder keeps the stored value, and a bundle import turns it off with
a warning (the import root itself is kept).

In the desktop, the import root's folder settings have a **Workspace scope**
tab; ordinary folders have none. It shows whether the collection is isolated
(the default) or opened, what its requests always resolve and what they
resolve only once opened, and why an imported `{{token}}` defined only by the
workspace stays unresolved. **Open to workspace…** asks for confirmation
first; **Isolate again** takes effect at once, unless it would change where,
or with what, a request that carries vault-backed authority connects (a
variable of the import root that the active environment shadowed, say): the
backend then asks in its own dialog first. The change is saved
immediately, apart from the dialog's **Save**, and a refused change (for
example, a locked profile) is shown in the tab and leaves the scope as it was.

**Variable precedence.** In a workspace of its own, the source's collection
variables are workspace variables, below the environment. Under an import
root they rank the same way: workspace variables (only when opened), then
folders above the import root (only when opened), then the import root's
variables, then the environment, then the folders under the import root and
the run's iteration values. An existing-workspace import therefore prepares
exactly like a new-workspace import of the same source.

**Settings that still apply.** TLS trust (verification, roots, minimum
version), proxy profiles, DNS overrides and gateway profiles selected by the
destination workspace or an outer folder still apply under an import root. A
TLS profile with a client identity applies only when it is bound to hosts,
and then presents the identity only to those hosts. A proxy's own TLS profile
is used only for the connection to the proxy, under the same host-binding
rule.

**Cookies and OAuth tokens** are kept per workspace, not per import root.
Every request in the workspace shares its cookie jar, and cookies follow the
usual domain, path and `Secure` rules, so a cookie never reaches a host it
was not set for. An OAuth token is cached under the workspace, every setting
that decides what it authorizes (issuer, client, grant, audience, scope) and
the workspace, folder or request that defines the profile (`token_cache_id`).
An imported profile is therefore cached apart from the workspace's own, and
opening or closing the import root does not drop a token already acquired.

### Filling in required variables from the CLI

`anvil import-spec` takes exactly one target: a workspace (its id or name) or
`--new-workspace`, a flag that creates a workspace named after the source and
takes no value. Passing both is refused as a usage error (exit 3).

After an import, `anvil import-spec` lists the environments it brought and,
when there is one, prints a ready-to-run `anvil env set` command under each
`required_variables` entry (a secret's command reads the value from stdin; a
plain one ends in `<value>` for you to replace). The command targets the
active environment of a new workspace, or, under an import root (whose
environments are not active in the destination), the environment the
import's `--server` picks (the first by default) in the source's order, with
`--env`. Each argument reads the same in a POSIX shell, PowerShell and
`cmd.exe`: a name of ASCII letters, digits, `_ . - : /` and spaces is printed
as is (double-quoted when it has spaces).
A workspace or environment whose name is anything else, starts with `-`,
reads as an id or is shared is named by its id, and a variable whose name is
anything else gets no command. These lines only read what the import wrote:
if a read fails, the command still exits 0 (the import is committed) and
prints a note.

```bash
anvil import-spec Shop --file openapi.yaml
#   environments: 'local', 'staging' (not active here: pick one with --env, or `anvil env use`)
#   fill in {{bearer}} (secret) — bearer token for security scheme 'bearer'
#     anvil env set Shop bearer --env local --secret --value-stdin
anvil env set Shop bearer --env local --secret --value-env API_TOKEN
anvil send "Orders API/orders/listOrders" --workspace Shop --env local
```

`anvil env set` sets a variable in the environment `--env` names, or in the
active one. The variable is enabled, and other variables of the same name in
that environment are removed, so the value set is the one that resolves. A
secret (`--secret`, or a variable of that name that is already secret or
held in the vault) is read from stdin (`--value-stdin`, after the passphrase
line when `--passphrase-stdin` unlocks a passphrase profile) or from a process
environment variable (`--value-env VAR`), never from an argument; an empty
value from either is refused. It is kept in the profile's vault, owned by the
workspace, and the environment holds only the reference, as with **Store in
vault** in the desktop. A secret is never made plain by `set`.

The vault entry a replaced or removed (`anvil env unset`) variable held stays
in the vault, as when the desktop moves a value into it, so it is still in
an encrypted bundle or backup of the workspace. Deleting it at once is not
safe: a desktop draft, or an export reading the workspace, may still name
it. Rotating a compromised credential therefore means revoking it where it
was issued.

`anvil env list` marks the active environment with `*` and, for an import
into an existing workspace, names the collection that brought each one; `anvil env show` prints a
variable's value unless it is secret; `anvil env use` (or `--none`) picks the
active environment; `anvil env create` adds an environment (`--use` also
makes it active), refused when the workspace has one of that name. The `env`
commands, like every CLI command that takes a workspace (`add`, `send`,
`run`, `scenario`, `export`, `history`, `workspace tree`, `import-spec`,
`reimport-spec`, `load`, `gateway`, `mcp-discover --workspace`), name the workspace by its id or by a
name, case ignored, that no other workspace has; a name two workspaces share
is refused with their ids, and nothing is written, sent or exported.
`anvil workspace delete` and `anvil workspace allow-device-identity` follow
the same rule and also require the name's exact spelling.
`anvil workspace create` accepts a name another workspace already has, and
says so with the new workspace's id; it says so too for a name that is
another workspace's exact id, which selects that workspace (an id wins), and
`anvil profile create` does the same for a name that is another profile's
id, which `--profile` selects. `--env` on `send`, `run`, `mcp-discover`, `env set` and
`env unset`, and the environment argument of `env show` and `env use`, take an
environment's id or its name, case ignored; a name two environments of the
workspace share is refused with their ids, and a name that matches none lists
the names there are. Case is ignored by Unicode's lowercase rules, the same
for workspaces, environments and `anvil gateway` profiles (`Café` names
`CAFÉ`), and an id wins: an argument that is one environment's id and
another's name names the id's owner.

Under an import root, only the environments the import brought apply (see
[The import root](#the-import-root)): a variable set in another environment
of the destination stays unresolved there. When the import brought no
environment, `import-spec` says so and points to the folder's variables in
the desktop app, or to `--new-workspace`.

## Reimport

`reimport_diff(previous, fresh, scope)` links requests by operation key and
classifies each previously imported request:

| Upstream changed | User edited (spec hash ≠ `generated_hash`) | Result |
|---|---|---|
| no | no | `unchanged` |
| no | yes | `preserved_edits` (kept) |
| yes | no | `updated` (safe; applied by `apply`) |
| yes | yes | `conflicts` (kept unless the id is in `ReimportApproval::overwrite`) |
| gone | — | `removed` (kept unless the id is in `ReimportApproval::delete`) |

New operations are `added` (with the fresh folders they need in
`added_folders`); requests without an import link are `unlinked` and untouched.
`apply` keeps ids, folders, ordering and favorites of existing requests and
moves added requests into the existing workspace. A request whose spec is
updated loses its `revision_id`, since that revision holds the old spec.
Changing the sample mode or seed between imports changes generated hashes;
every operation then shows up as changed upstream.

A share-safely bundle leaves out `generated_hash` (writes zeros) for a
request edited since its import or with a value replaced by a placeholder
(see [storage-and-recovery.md](storage-and-recovery.md#what-a-bundle-carries)).
Whether its spec changed upstream is then unknown: a reimport after that
bundle's import lists it under `conflicts` when its spec differs from the
fresh one, and keeps it unless you approve it.

A credential placeholder is bound to the literal it replaced (#584, see
[Credential redaction](#credential-redaction)), so reimport needs no special
case for it: a request, folder or scope unit takes the fresh import's
references with the rest of its update.

- A literal the source still holds keeps its name, wherever its request
  moved and whatever was inserted, reordered or repeated. A request known
  only by its position (an item without an id, with an empty or repeated
  id, any HAR entry) takes the URL and the names of whichever request is
  now at that position, together.
- A changed literal gets a new name, which you are asked to fill in. So a
  value you filled resolves only where the source sends exactly the secret
  it replaced.
- The same literal sent to a new host (a request that moved, a new request
  holding it) keeps its name: the source itself sends that secret there.
- A request imported by an earlier build under another naming moves to the
  literal-bound name and is asked for again. So is everything after a
  reimport without the first import's key (in another profile).
- A reference the source wrote, or a name it designates (an OpenAPI security
  scheme's variable), follows the source like any other change.

### Renames

A request's name, description and tags are not part of its spec hash, so
each is compared on its own by the same rule as the spec: as stored, as
generated last time and as generated now. The table above applies to each of
these parts, and a request is classified by all of them together:

- a part that differs only because the user changed it (a rename, say) is a
  preserved edit, and is kept;
- a request with a part changed upstream is `updated` when the user changed
  none of the parts that changed upstream, and a conflict when the user
  changed one of them;
- applying a change (a safe update, or an approved conflict) writes only the
  parts that changed upstream (`ReimportChange::upstream_fields`: `spec`,
  `name`, `description`, `tags`) and keeps the rest as the user left it;
- a declined conflict keeps only the parts that conflict
  (`ReimportChange::conflicting_fields`: those changed both upstream and by
  the user). The other parts that changed upstream are still written, as a
  safe update would write them.

So a request the user renamed keeps the user's name when only its spec
changed upstream (the spec is still updated), and a rename upstream of a
request the user also renamed is a conflict kept until its id is in
`ReimportApproval::overwrite`. If its spec changed upstream too and the user
did not edit the spec, declining the conflict still updates the spec and
keeps only the user's name; the name conflict is offered again next time. A
rename upstream of a request the user did not rename is a safe update. `changed_fields` lists the differing spec fields,
then `name`, `description` and `tags` when they differ.

What was generated is recorded with the scope's hashes:
`request_unit_hashes(requests)` gives a hash per part, keyed
`requests/<operation key>/name` (`…/description`, `…/tags`), kept in the same
map and passed in `ScopeDiff::generated`. A part whose hash is missing there is
unknown: when it differs, it counts as changed both upstream and by the user,
so it awaits approval. A removed request is `user_edited` when its spec or one
of these parts was edited.

### Scoped configuration

An import also writes configuration outside its requests (`ImportedScope`):
the source's own description, settings, variables and auth, its environments
and its folders. An OpenAPI server is an environment whose `baseUrl` the
requests reference as `{{baseUrl}}`, so a changed server changes no request
and is found here instead. `reimport_diff` compares it in units, each with a
stable key: `description`, `settings`, `auth`, `variables/<name>`,
`environments/<id>` (the environment's name),
`environments/<id>/variables/<name>`, `folders/<id>` (the folder's name),
`folders/<id>/description`, `folders/<id>/settings`, `folders/<id>/auth` and
`folders/<id>/variables/<name>`. A repeated variable name gets a `#n`
suffix.

Folder units cover what a source configures on a folder: a Postman folder's
description, variables and auth, and an OpenAPI tag's description (the tag's
folder). They are compared only for a folder both sides have. A folder only
the fresh import has arrives with the requests added in it
(`added_folders`); one only the store has (gone from the source, or deleted by
the user) is left alone and not listed. `apply_scope` changes only the
compared units of a folder; its place, order and the rest stay. An environment only one side has (added or removed, upstream or by
the user) is one unit, with its variables (`ScopeChange::whole_environment`):
whether it changed upstream, and whether the user edited it, is judged on its
name and all its variables together. An environment the user deleted is so a
conflict when the source changed any of it (its `baseUrl`, say), and one
removed upstream is `user_edited` when the user changed any of its variables.

Nothing on those objects records what was generated, so the caller keeps
`ImportedScope::unit_hashes()` of what the import generated and passes it back
as `ScopeDiff::generated`. Each unit is then classified as a request is, into
`scope_updated`, `scope_conflicts` (applied only when the key is in
`ReimportApproval::overwrite_scope`), `scope_preserved_edits` and
`scope_removed` (deleted only when the key is in
`ReimportApproval::delete_scope`). A variable or environment the user added
is a preserved edit. Without a record of what was generated, every difference
is a conflict or a removal awaiting approval. `apply_scope` returns the merged
scope: variables are replaced in place, and a new environment arrives whole.
`next_generated_scope(fresh_scope, fresh_requests, generated, approval)` gives
the hashes to keep after applying: the fresh import's (its scope's and its
requests' names, descriptions and tags), except that a declined conflict or
removal keeps its earlier hash (for a whole environment, those of it and its
variables), so it is offered again next time, as a declined request conflict
is. A removed request that is kept keeps the earlier hashes of its name,
description and tags; a declined request conflict keeps those of the parts in
its `conflicting_fields`, and gets the fresh hashes of the parts it applied.
A declined conflict with
no earlier hash is offered again too. A declined removal with no earlier hash
(a unit that, as far as is known, only the user had) is left out, so the next
reimport keeps it as the user's own instead of offering to delete it again.

### Reimport in the app

`App::spec_reimport_plan` and `App::spec_reimport_apply` run the importer in
the import's own id namespace, so unchanged operations and environments keep
their ids. The scope compared is the new workspace's, or the import root's in
an existing workspace (an explicit "no auth" there stands for a source without
auth, as at import), plus the environments the import brought and its folders
that are still stored. The generated hashes, of the scope and of the
requests' names, descriptions and tags, are kept in the source record
(`SpecSourceRecord::generated_scope`); a record written by an earlier build
without them gets them by importing its stored original again, unless it was
reimported since or that original cannot be read; then they are unknown, and
every difference awaits approval. A record written by a build that kept only
the scope's hashes (no `folders/…` or `requests/…` units) gets those units the
same way. A reimport of an import root that was deleted is refused.

The apply is one transaction after a restore checkpoint. It first reads the
linked requests, the workspace's or import root's scope, the environments and
the source record again, with the folders it compared; if any of them changed
since the diff was made (a folder renamed or its variables edited, say), the
apply is refused with nothing written ("changed since the diff; re-run the
reimport diff"). It then writes updated and added requests, the merged scope
onto the workspace or import root, changed folders, and changed or added
environments, which are added to the import root's `import_environment_ids`. An environment
deleted with approval is removed from there too; when it was the workspace's
active environment, none is active afterwards, as when the user deletes an
environment. Every request whose spec changes gets a new
immutable revision, and the request points at it, so a send, run or history
record names the spec actually sent; the old revision is left as it was, and
a request the reimport leaves unchanged keeps its revision.

The same transaction refreshes the source record
(`App::spec_reimport_apply(import_id, bytes, file_name, approval)`): the
bytes just applied are stored as the original attachment, and the record's
`original_sha256`, `file_name` and `source` (hash, size, title, declared
version and import time of that file, and the new import id) describe them.
The earlier import id is appended to `previous_import_ids`, and the id
namespace stays the same. Anything that reads the stored original afterwards
reads the version last applied. The original it replaces is released in the
same transaction, after a reference check over every stored object: it is
deleted unless another object still references it (another import of
the same bytes, a request body, a revision, a dataset, a scenario or a load
plan) or a user attached the same file, which a request or dataset not saved
yet may hold (see `docs/storage-and-recovery.md`). A refused apply leaves the
record, and the earlier original, as they were.

### Reimporting a changed file

When the spec or collection you imported changes (a new API version, an
edited Postman export), reimport its new version instead of importing it
again as a copy. Requests keep their ids, folders, history and favorites.
Every import kind works: OpenAPI, Swagger, WSDL, Postman, Insomnia, HAR and
cURL. Nothing is sent or run.

What the reimport does, by the rules above:

| In the new version | Your copy | Result |
|---|---|---|
| New operation | — | Added |
| Changed | Not edited | Updated |
| Changed | Edited (the same part) | Kept as you left it, unless you choose to overwrite it |
| Gone | — | Kept, unless you choose to delete it |
| Unchanged | Edited | Kept |

The same applies to the configuration the import brought (variables, auth,
settings, description, environments and folder settings). A request you
created yourself is never touched.

**Desktop.** In the workspace picker, choose **Reimport a changed spec…**.
Pick the import to update (each one the workspace holds is listed with its
file name and when it was imported), then **Choose the new version…** in the
file dialog, or paste the new version. **Review changes** shows the plan: the
new requests, the updated ones, the requests and configuration you edited
that changed in the source too, and what the source no longer has. Tick a
conflict to take the source's version, or a removed item to delete it;
everything left unticked is kept. **Apply** writes exactly the plan you
reviewed. When something is ticked, Apply asks once more and names how many
edits will be replaced and how many items deleted. If the file or the
workspace changed after the review, the apply is refused and nothing is
written: review the changes again. Open request tabs are refreshed
afterwards; a tab with unsaved changes keeps them.

**CLI.** `anvil reimport-spec` runs the same review and apply:

```bash
anvil reimport-spec Shop --file openapi-v2.yaml --dry-run
# reimport of 'Shop' (import 0192…, last from openapi.yaml) in workspace 'Shop' from openapi-v2.yaml:
#   new requests: 1
#     + POST Create order
#   updated (not edited here): 1
#     ~ List orders  (name)
#   edited here and in the source: 1 (kept as you left them unless --overwrite)
#     [ ] 0192…  My order  both changed: name
#   no longer in the source: 1 (kept unless --delete)
#     [ ] 0192…  Delete order
#   unchanged: 0 · your edits kept: 0 · not from the import: 0
# plan_sha256: 5f0c…
anvil reimport-spec Shop --file openapi-v2.yaml --plan-sha256 5f0c… --delete 0192…
```

- The workspace is named by its id or name. `--import <id>` names the import
  to update when the workspace holds more than one (the command lists them);
  `import-spec` prints the id, and an earlier id of the same import works too.
  `--file -` reads the new version from stdin.
- `--dry-run` prints the plan and its `plan_sha256` and writes nothing.
  `--json` prints it as JSON: what changes, by request id, operation key and
  name, without the generated request contents or configuration values.
- Applying needs `--plan-sha256` with the digest of a dry run (the reimport is
  refused, writing nothing, unless it still plans exactly that: same file,
  same stored import), or `--yes` to apply the plan this run computes. A dry
  run with `--plan-sha256` checks the plan the same way, and fails, naming
  the new digest, when it changed.
- `--overwrite <request id>` and `--overwrite-scope <key>` take the source's
  version of a conflict; `--delete <request id>` and `--delete-scope <key>`
  delete what the source no longer has. Each is repeatable, and an id or key
  the plan does not list for that choice is refused. `--overwrite-all` and
  `--delete-all` choose every conflict or every removal.
- Exit codes: 0 when planned or applied, 3 when refused or on a local error
  (nothing is written then).

## OpenAPI and Swagger

Dialects are detected from the `openapi`/`swagger` field and handled
explicitly: `swagger-2.0`, `openapi-3.0`, `openapi-3.1`, `openapi-3.2`. Any
other version (for example 3.3 or 4.0) is refused with
`ImportError::UnsupportedDialect`; 3.2 is never treated as 3.1.

**External references.** The whole document is scanned for external `$ref`s
and Example `externalValue`s, so `report.external_refs` lists every one with
every location, including those that no generated request reaches (a
response schema, a webhook, an unused component). A `$ref` key inside
literal data (`example`, `default`, `enum`, `const`, an Example's `value`,
Swagger 2.0 `examples`, a Link's `requestBody` and `parameters`, `x-`
extensions) is data and is not listed. A `$ref`
longer than 2,048 bytes is not listed but warned about (`ref_too_long`).

**Structure.** `info.title`/`version`/`summary`/`description` → workspace.
Each server becomes an environment with `baseUrl` and the server variables
(defaults as values, enums and descriptions in the variable description).
A variable's environment name is its name sanitized: each run of characters
other than ASCII letters and digits becomes one `_`, leading and trailing ones
are dropped (`{_release--name_}` is `release_name`), a name starting with a
digit gets a leading `_` (`{123}` is `_123`), and a name with no letter or
digit is `value`. When two variables of a
server sanitize alike, the one already spelled that way (else the first used)
keeps the name and the other gets the next free `_2`, `_3`, … suffix that no
variable of the server has as its own name and no other variable of the
document can use (a path template or declared parameter, a security scheme's
credential, a path- or operation-level server's variable, a document-level
server's variable for an operation-level server, or a `{{name}}` the source
writes) (`{release-name}/{release_name}` becomes
`{{release_name_2}}/{{release_name}}`); `baseUrl`, and `origin` when
the URL is relative, are never given. A path- or operation-level server
inlines defaults, so only its variables without one take names. The same
document always gets the same names. 3.2 server `name` is the environment name; `server_index` picks the active
one. Relative server URLs become `{{origin}}/…` with `origin` required.
Swagger 2.0 `schemes` × `host` + `basePath` become environments (https is
assumed and reported when `schemes` is missing). Path- and operation-level
`servers` override the URL with defaults inlined (reported).
Grouping by first tag (declared tag order, descriptions; 3.2 `parent` tags
nest, cycles reported) or by first path segment; untagged operations stay at
the top level. Path Item `$ref` (3.1 `components/pathItems`), path-level
parameters merged with operation parameters (operation wins), methods
`get…trace`, 3.2 `query` and `additionalOperations`. Operation `summary` →
name, `description` → description, tags kept, `deprecated` marked. The first
2xx/`default` response media type (Swagger: `produces`) becomes `Accept`.

**Parameters.** Path (`simple`, `label`, `matrix`), query (`form`,
`spaceDelimited`, `pipeDelimited`, `deepObject`), header (`simple`), cookie
(`form`, 3.2 `cookie`) with `explode`; `content`-typed parameters are
serialized as JSON; 3.2 `in: querystring` with a form-encoded object;
Swagger 2.0 `collectionFormat` (`csv`, `ssv`, `tsv`, `pipes`, `multi`). Query
values are stored decoded and percent-encoded by the engine at send time, so
non-exploded delimiters are sent encoded (`%2C`, `%7C`, `%20`); form-decoding
servers see the same values. Optional parameters are imported disabled
(enabled with `include_optional`). `Accept`, `Content-Type` and
`Authorization` header parameters are ignored as the specification requires
(reported). Credential-like parameters become `{{name}}` placeholders.

**Bodies.** One media type is generated (JSON family > form > multipart >
XML > text > `*/*` > other; the rest are reported). JSON (vendor `+json`
types keep an explicit `Content-Type`), XML (schema `xml` hints: `name`,
`namespace`, `prefix`, `attribute`, `wrapped`, 3.2 `nodeType`
element/attribute/text/cdata/none), `application/x-www-form-urlencoded` (with
`encoding` style/explode), `multipart/form-data` (files become disabled
placeholder parts; `encoding.contentType` kept), text. Binary media types
(`application/octet-stream`, images) are reported: they need an attachment.
A media range (`*/*`, `text/*`) is never sent as the `Content-Type`: the
generated body's own type applies (`application/json`, `text/plain`).
Swagger 2.0 `in: body` and `formData` (file parameters → multipart) are
mapped to the same model.

**Samples** (`SampleMode::Sample`): explicit example (media type
`example`/`examples` incl. `$ref`, 3.2 `dataValue`/`serializedValue`,
parameter examples, schema `example`/3.1 `examples`/`x-example`) → `default`
→ `const` → first `enum` value → seeded generator. The generator honors
`required`; omits `readOnly` members; keeps `writeOnly`; handles `nullable`,
`x-nullable` and type arrays; `minLength`/`maxLength`,
`minimum`/`maximum`/exclusive bounds (both 3.0 boolean and 3.1 numeric
forms), `multipleOf`, `int32`/`int64`, `minItems`/`maxItems`/`uniqueItems`,
`prefixItems`, `minProperties`, `additionalProperties`; formats `date-time`,
`date`, `time`, `duration`, `uuid`, `email`, `hostname`, `ipv4` (TEST-NET),
`ipv6` (documentation prefix), `uri`/`url`/`iri` (example.com),
`uri-reference`, `byte`/base64; `allOf` is merged (conflicting types and
disjoint enums reported), `oneOf`/`anyOf` use the first viable branch (warned;
a discriminator property gets the mapping key), `$ref` with 3.1 siblings is
treated as `allOf` (3.0 siblings are ignored and reported). Recursion stops
at the first repeated `$ref` (`recursive_schema`); an `allOf` branch whose
`$ref` would exceed `max_ref_depth` is left out (`ref_depth_limit`), and
merging stops when the payload budget is spent. Required members that
cannot be produced, and required names with no schema, become `null` with a
warning; each such `null` counts as a generated value, and once a budget is
spent the remaining members are left out. Optional members that are not
generated are skipped before their schema is resolved. `format: password`,
`binary` and credential-like member names are never generated: a string is
left empty, a number `0` and a boolean `false`. A number named only as a token
(`max_tokens`) is a count and is generated. What the schema itself states is
used under such a name too: an example, `default`, `const` or `enum` value, and
the tag of a discriminator property. A string with a generated `format` is not
padded or cut: one outside the length limits is reported
(`contradictory_schema`).
Contradictions (min > max, lengths, empty ranges, `const` outside `enum`,
example type mismatches) are reported; the sample is never claimed valid.

**Blank mode** (`SampleMode::Blank`): `""`, `0`, `false`, `[]` or up to
`minItems` blank items (at most 32; none without an item schema, and equal ones
once under `uniqueItems`; too few are reported as `min_items_unsatisfied`),
objects with
required members (all members with `include_optional`), path parameters as
`{{name}}` placeholders, empty query/header/cookie values; examples, defaults
and enums are not used.

**Auth.** Global `security` → workspace auth (operations inherit; `security:
[]` → none). apiKey (header/query/cookie), HTTP basic and bearer, OAuth 2
client-credentials and authorization-code (imported as PKCE) with token and
authorization URLs and the requirement's scopes, Swagger 2.0 `basic`/`apiKey`/
`oauth2` (`application`, `accessCode`). Alternatives: the first fully
supported alternative is used (reported when there are several); conjunctions
become `Multi`. OpenID Connect and unsupported OAuth flows (implicit,
password, 3.2 device authorization) become bearer-token placeholders and are
reported; `mutualTLS` is reported (select a TLS profile instead); other HTTP
schemes are reported.

**Reported, not imported:** webhooks (requests the API sends), callbacks
(inactive settings), `not`, `if`/`then`/`else`,
`dependent*`, `patternProperties`, `unevaluated*`, `propertyNames`,
`contains` (not enforced), `$dynamicRef`/`$recursiveRef`, `$anchor`/`$id`
plain-name references, custom `jsonSchemaDialect`/`$schema`, `allowReserved`
(values are encoded), 3.2 `itemSchema` streams (one item is emitted),
`prefixEncoding`/`itemEncoding`, `$self`, `oauth2MetadataUrl` discovery,
per-part multipart `headers`. 3.2-only constructs found in 3.0/3.1 documents
(`query`, `additionalOperations`, `querystring`, the `cookie` style, tag
`parent`/`summary`/`kind`, server `name`, `$self`) are reported as
`openapi32_construct` and not honored.

**Not imported and not reported:** response definitions and links. A response's
media type can become the request's `Accept`, and an external `$ref` or
`externalValue` in either is still listed in `report.external_refs`. An external
`operationRef` of a link is not.

## WSDL 1.1

Services → folders, ports → sub-folders labeled with the SOAP version, binding
operations → requests with `Body::Soap { version, envelope, action }`
(`soapAction`; empty SOAP 1.2 actions are omitted). SOAP 1.1 and 1.2 bindings
(`wsdl/soap/`, `wsdl/soap12/`), document/literal and rpc/literal styles
(rpc wrapper in `soap:body/@namespace`, unqualified part accessors), `parts`
filters, `soap:header` blocks. Port addresses become `<Port>_url` variables
in a "WSDL endpoints" environment; bindings no service exposes are imported
with a required `<Binding>_url` variable.

Envelope generation from inline XSD: global/local `element` (`ref`, `type`,
anonymous types, `minOccurs`/`maxOccurs`, `fixed`, `default`,
`elementFormDefault`/`form`), `complexType` with `sequence`, `all`, `choice`
(first branch, warned), `group` references, `attribute`/`attributeGroup`
(`use`, `fixed`, `default`, `attributeFormDefault`), `complexContent`
extension (base content first) and restriction, `simpleContent`,
`simpleType` restriction with `enumeration`, numeric and length facets,
`list`, `union` (first member, warned), built-in types. Inclusive and
exclusive bounds, `totalDigits` and `fractionDigits` apply to numbers, and
`length`, `minLength` and `maxLength` to strings, `hexBinary` and
`base64Binary` (in octets) and `anyURI`; of a type and the types it derives
from, the narrower facet applies. Of an `enumeration`, the first value that
satisfies them is used. Values of up to 256 bytes (numbers: 64) are checked, of
integer and decimal types, `anyURI` and string types; those of `string` and
`normalizedString` only without a `whiteSpace` facet. When none is found to
satisfy them, the first value is used and reported. Facets that the sample may
not satisfy are reported (`schema_keyword_not_enforced`), such as a bound on a
date, a `float` bound that the rounded sample misses or a bound with too many
digits. So is a range no value lies in (`contradictory_schema`). Optional elements
appear with `<!--Optional:-->` when `include_optional` is set; repeated
elements are annotated and written at most three times. Recursive types, and
`group`/`attributeGroup` references back to a group being expanded, stop at
the first repetition (`recursive_schema`). An attribute is written once per
element. An envelope that reaches its node or byte budget keeps what was
generated so far, still well-formed (`sample_size_limit`); once the import's
envelope budget is spent, later envelopes are left empty. Credential-like
elements and attributes (`password`, …) are left empty, also when their type
lists its values; only a `fixed` or `default` value is used. Each
binding (its protocol, portType, style and transport), binding operation and
portType operation is indexed once; a port only looks its binding up, findings
about a binding are reported by the first port that imports it, and a port's
folder is created when its first operation is admitted. The message parts and `soap:header`s an
operation writes are charged to its envelope's budget.

Reported: HTTP GET/POST bindings and other non-SOAP bindings, non-HTTP SOAP
transports, `use="encoded"` (generated as literal), SOAP-encoding types and
arrays, `xsd:any` (a comment marks the spot), abstract elements/substitution
groups, `mixed` content, patterns, unresolved types/elements/groups, schemas
imported without an inline copy, notification/solicit-response operations. Of
several portType operations with one name, a binding operation means the one its
input and output select by their names; without exactly one it is reported
(`unresolved_operation`) and skipped. More than 64 with one name are not
compared; their binding operations are reported (`overload_limit`) and skipped.
WSDL 2.0 is recognized and refused.

## Postman (collection v2.0/v2.1, environment, globals)

Nested folders (description, variables, auth), requests (method, raw URL with
`{{variables}}`, query array including disabled entries, path variables
`:id` substituted or turned into `{{id}}`, headers including disabled ones),
bodies (raw by language or `Content-Type` → JSON/XML/text, urlencoded,
formdata with file parts as disabled placeholders, file bodies reported,
GraphQL), auth (noauth, inherit, basic, bearer, apikey header/query, OAuth 2
client credentials and authorization code (as PKCE); both v2.0 object and
v2.1 array parameter forms), collection/folder variables, environment and
globals exports. `protocolProfileBehavior.followRedirects`/`maxRedirects`/
`disableCookies` map to settings; set on the collection or a folder, they
apply to every request under it, key by key, the nearest level winning (each
request carries the result). Native dynamic variables (`$guid`,
`$randomUUID`, `$timestamp`, `$isoTimestamp`, `$randomInt`) are kept (see
[Dynamic variables](requests.md#dynamic-variables));
the faker family (`$randomAlphaNumeric`, …) is reported per location.

Reported: pre-request/test scripts (listed by metadata, never imported), auth types digest,
hawk, awsv4, ntlm, edgegrid, oauth1, akamai, jwt, asap (request imported with
auth `none`), OAuth 2 password/implicit grants (bearer placeholder), cached
OAuth tokens (dropped), saved example responses, per-request proxy and
certificate settings, `strictSSL: false` (inactive), disabled bodies,
collection v1 (refused).

## Insomnia (v4 JSON export, v5 YAML)

Request groups → folders (environment → folder variables, folder auth,
scripts listed by metadata), requests (URL, parameters, headers, path parameters, body
by MIME type: JSON, XML, form-urlencoded, multipart with file placeholders,
GraphQL, other text), auth (basic, bearer with prefix, API key
header/query/cookie, OAuth 2 client credentials/authorization code/refresh
token, `none`, `{}`/`inherit` → inherit), base environment → workspace
variables (nested data flattened to dotted names), sub-environments →
environments, redirect and cookie settings. Nunjucks `{{ _.name }}` becomes
`{{name}}`; `{% uuid %}` and `{% now %}` map to `{{$uuid}}`,
`{{$isoTimestamp}}`, `{{$timestamp}}`, `{{$timestampMs}}`. Path parameters
replace whole `:name` path segments by exact name (query and fragment are
untouched); literal values are percent-encoded like `encodeURIComponent`,
`{{variable}}` references are kept, and an empty value becomes a required
variable. A body MIME type the body kind cannot express (a vendor `+json`
type, `text/xml`, parameters such as `charset`) is kept as an explicit
`Content-Type` header unless the request already sets one. In a v4 export,
workspaces, request groups and environments need unique `_id`s: an export
that repeats one of those is refused, and a repeated id of any other resource
skips the later copy (`duplicate_resource_id`). A resource without an `_id`
has no children, and each workspace, group, request and environment is
imported at most once.

Reported: other template tags (`{% response %}`, `{% base64 %}`, …) and
Nunjucks filters (left in place), digest/NTLM/Hawk/IAM/netrc/ASAP auth,
cookie jars, embedded API specs, gRPC and WebSocket requests, folder-level
headers, `settingEncodeUrl: false`, disabled body rendering, private
environments (imported with a warning), unit tests (listed by metadata like scripts).

## cURL

POSIX shell tokenizing (single/double quotes, `$'…'` ANSI-C strings,
backslash escapes and line continuations, comments, a leading `$ ` prompt);
only the first command of a pipeline/list is imported. `$VAR`/`${VAR}` become
`{{VAR}}` required variables. Options: `-X`, `-H` (empty values and
`@file` reported), `-d`/`--data`/`--data-ascii`/`--data-binary`/
`--data-raw`/`--data-urlencode`/`--json`, `-F`/`--form`/`--form-string`
(file parts as placeholders), `-G`, `-I`, `-u`, `--oauth2-bearer`, `-A`, `-e`,
`-b`, `-L`, `--max-redirs`, `--compressed`, `--http1.1`/`--http2`,
`--http2-prior-knowledge`, `--http3`, `--http3-only`, `--connect-timeout`,
`-m`, `--url`, short-option clusters (`-sSL`, `-XPOST`). Method inference
follows curl (data → POST, `-G` → GET with data in the query, `-I` → HEAD),
also when the data is read from a file that is not imported (`-d @f`,
`--json @f`, `--data-urlencode name@f`).
A missing scheme defaults to `http://` (reported). Redirects are followed
only with `-L`/`--location`/`--location-trusted`, as curl does; without them
the imported request has `redirects.follow = false`, so it answers with the
3xx. With `-L` it follows up to `--max-redirs` (curl's default, 50).
`--max-redirs -1` (unlimited) follows up to 255 redirects (reported). Literal data keeps its
bytes, line breaks included (curl strips CR/LF only from `@file` data), and
several data options are joined as curl joins them (with `&`, except before
`--json` data). `--data-urlencode` content is encoded as curl encodes it.
URL-encoded form data becomes editable fields only when sending them gives the
same bytes back; other data (`word=caf%E9`, `mail=a@b.example`) is kept as text
and sent as written. With `-G`, data that parameters would send differently
stays in the URL as written, along with the URL's own query. (curl itself
lowercases the hex digits of escapes in `-G` data, `%E9` to `%e9`; Anvil keeps
them as written, which names the same byte.) The value of a variable in
`--data-urlencode` data is encoded when the request is sent; with `-G` a space
in it is sent as `%20`, where curl sends `+`.
`--form-string` values are literal (no `;type=` metadata, no file reads); a
`-F` value is read as curl reads it (outer spaces dropped, a value in double
quotes, `;type=` with its parameters).
SOAP requests (`SOAPAction` + XML, or `application/soap+xml`) become SOAP
bodies; a SOAP 1.2 `action` media-type parameter becomes the SOAP action.
For SOAP 1.1, the `Content-Type` is dropped only when it contains exactly
`charset=utf-8`; otherwise its explicit media type and parameters are kept.
The SOAP 1.2 `Content-Type` is dropped only when it contains exactly
`charset=utf-8` and optionally one plain `action` parameter. Otherwise the
header is kept as explicit, matching what curl sends. A bare
`application/soap+xml` header is kept as explicit.
JSON-looking data sent without a `Content-Type` stays form-typed, as curl
sends it (reported).

Not sent as written, and reported: form or `-G` data that holds a field an
export would extract (a credential name, an OAuth `code`, one of your extra
redaction names), or a variable in `--data-urlencode`, beside text Anvil encodes
differently from curl, and such `-G` data for a URL whose own query holds a
credential (`curl_data_reencoded`: the data becomes fields or parameters, so
that the credential policy and the export find it, a supplied value is encoded
and repeated names keep their order); `-G` data
with quotes, braces, `|` or non-ASCII characters, which Anvil percent-encodes
(`curl_query_reencoded`); and a `$'…'` string whose escapes write bytes that are
not UTF-8, which become U+FFFD (`curl_not_utf8`).

Reported: `--http1.0`/`-0` (`curl_http10_sent_as_http11`: Anvil cannot send
HTTP/1.0, so the request is sent with HTTP/1.1), `-k`/`--insecure` (inactive,
never applied), `--location-trusted` (inactive), `--digest`/`--ntlm`/`--negotiate`/`--aws-sigv4`, proxies, client
certificates and CA files, `--resolve`/`--connect-to`, `-T` uploads, `@file`
data, `-F` attributes other than `type=` and nested `-F` forms, cookie-jar files, `-K`/`--config` files, unknown options, extra URLs.
Output-only flags (`-s`, `-v`, `-o`, …) are ignored. The value of an option
that is not imported is never read as the URL: about 80 more of curl's
value-taking options (`--unix-socket`, `--retry-max-time`, `--proxy-header`,
`--tls-max`, `--noproxy`, the SOCKS, mail and FTP options, …) are skipped
with their value and reported, and a bare word right after an option the
importer does not know is taken as that option's value when a URL with a
scheme follows it.

## HAR 1.1/1.2

Each `http(s)` entry becomes a request grouped by host; `data:`, `blob:` and
other schemes are reported and skipped. HTTP/2 pseudo-headers and
connection headers (`Host`, `Content-Length`, …) are dropped (reported
once); cookies come from the `Cookie` header or the `cookies` array; URL
userinfo becomes Basic auth. Bodies: JSON (credential members scrubbed
recursively), form-urlencoded (from `text` or `params`), multipart `params`
(file parts as placeholders), other text verbatim (with a `body_not_scanned`
warning unless it is blank or `include_credentials` is set), base64 bodies
reported. A `postData.mimeType` the body kind cannot
express (a vendor `+json` type, `text/xml`, parameters) is kept as an
explicit `Content-Type` header unless one was recorded. Recorded responses,
timings and pages are not imported.

## MCP tool discovery

"Discover tools" (`App::mcp_discover_tools`, `anvil mcp-discover <request>`,
the desktop MCP tab) is not a file import: it sends `tools/list` with a saved
MCP request, once per page the server lists, following `nextCursor` in one
MCP session (a cursor belongs to the session that issued it; each page is
recorded in history like any send), and saves one request per listed tool in
the same folder
(`anvil_import::mcp::mcp_tool_requests` builds them; nothing it saves is run).

From the CLI, `anvil add` with an MCP option saves the MCP request to start
from (see [MCP requests](cli.md#mcp-requests)):

```bash
anvil add Demo Tools --url "$MCP_URL" --mcp-list-tools
anvil mcp-discover Tools --workspace Demo
```

* Each request is a copy of the MCP request (URL, headers, auth, settings,
  session options) whose operation calls the tool (`tools/call`), named after
  the tool's `title`, else its name, with two checks: `json_rpc_result` and
  `mcp_is_error` false.
* Arguments come from the tool's `inputSchema`: its first `examples` entry
  for the whole object; otherwise, per property, an `examples` entry,
  `example`, `default`, `const` or the first `enum` value, and a blank value
  of the property's type for a required property without one (objects filled
  the same way, at most 8 levels deep).
* The list comes from a server over the network and is untrusted: a tool
  whose name holds `{{`, `}}` or a control character is skipped, and `{{` in
  argument text is written as a JSON escape (`{\u007b`), so a listed text is
  sent as listed and never resolved as a variable reference.
* Every page is read, within bounds: at most 50 pages, and no further page
  once 500 tools have been listed. A `nextCursor` is sent back only when it is
  plain text (1 to 4096 bytes, no control characters, no `{{` or `}}`, which
  the variable resolver would read as a reference), and reading stops at a
  cursor the server sent before. A later page that fails or is canceled ends
  the discovery with what the earlier pages listed. The result says how many
  pages were read and, when pages were left unread, why (`pages`, `stopped`).
  If a later page's execution cannot be recorded in history after the session
  finishes, the tools already listed are still saved and the recording error is
  reported separately (`history_warning`).
* At most 500 tools are saved. Skipped tools are listed with the reason (the
  first 20; all are counted).
* A tool's arguments text is at most 64 KiB: when its schema's examples and
  defaults make it larger, blank required values are used instead (or `{}`),
  with a note.

## Shared diagnostic preview

Desktop Import → Diagnostic preview accepts pasted/file JSON for the published
`contracts-edge-1.6.0` finding, reference and accepted unchanged shared report v1,
plus the exact historical Alloy CLI envelope. Preview stays read-only, bounded and
in memory; imported facts remain unverified with unknown Anvil confidence. It does
not apply changes, fetch URLs/Edge records, trust supplied claims or attribute timings.
The real Alloy golden remains historical Edge 0.9.10 evidence. See
[shared diagnostic import](architecture/shared-diagnostics-import.md) for exact pins,
wire parity, bounds and hosted qualification limits.

## JMeter result files (JTL)

JMeter result files are not workspace imports: `anvil load import-jtl` (desktop:
**Import** under Reports) turns a CSV or XML JTL into a load report, with its
own bounds and validation (no DTD or entity expansion, size, sample and record
limits, CSV samples that must carry their HTTP URL, XML that must be complete).
See [load.md § JMeter adapter](load.md#jmeter-adapter-load-012).

## Known limitations

* Sample payloads are produced by a constraint-aware generator, not
  validated afterwards by a full JSON Schema validator. The report names
  constraints that the generator does not enforce, but a sample without a
  finding can still be invalid: a value that an OpenAPI schema states (an
  example, `default`, `const` or `enum` value) is not compared with the schema's
  limits or pattern, and a WSDL `fixed` or `default` value is not checked.
* `pattern` is never satisfied deliberately; `not`, conditionals and other
  applicators listed above are not evaluated.
* Insomnia `{{var}}` references in path-parameter values are copied verbatim,
  so the rendered value is not percent-encoded.
* Only the first `oneOf`/`anyOf` branch, the first `xsd:choice` branch and one
  media type per request body are generated.
* External references are never resolved by the importer; resolving approved
  references (and importing multi-file specs) is future work that must go
  through the explicit trust flow.
* `allowReserved` and Insomnia's "don't encode URL" cannot be represented: the
  engine always percent-encodes query values.
* Folder-level headers (Insomnia) and per-part multipart headers have no
  place in the current domain model.
* Credential redaction is name-based and best effort; arbitrary text and XML
  bodies are not scanned.
* WSDL 2.0, Postman collection v1, Insomnia design documents' embedded specs,
  gRPC/WebSocket requests from Insomnia and scripting are not supported.
* Report locations inside synthesized Swagger 2.0 `formData` schemas point at
  the originating parameter.
