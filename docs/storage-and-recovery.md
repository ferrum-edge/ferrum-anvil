# Storage, locking, recovery and migration

## Where data lives

| Platform | Default data directory |
|---|---|
| macOS | `~/Library/Application Support/Ferrum Anvil/` |
| Windows | `%APPDATA%\Ferrum Anvil\` |
| Linux | `$XDG_DATA_HOME/Ferrum Anvil/` (default `~/.local/share/Ferrum Anvil/`) |

`ANVIL_DATA_DIR` overrides the location for both the desktop and the CLI (the
CLI also takes `--data-dir`). Each local profile has its own directory with a
SQLite database (`anvil.db`) whose payloads are encrypted. Its unlock header
(KDF parameters, wrapped keys and protection mode; never an unwrapped key) is
stored as plaintext JSON in the database's `meta.local_key_state_v1` record,
which is authoritative for new and enrolled profiles. `profile.json` is a
sidecar copy of that header; it is read only for a profile that has no
`local_key_state_v1` record (older profiles not yet enrolled or rotated).

Warnings, such as a stored object that does not decode, go to a log. The
desktop writes `anvil.log` in its log directory at level `info`:

| Platform | Desktop log directory |
|---|---|
| macOS | `~/Library/Logs/com.ferrumedge.anvil/` |
| Windows | `%LOCALAPPDATA%\com.ferrumedge.anvil\logs\` |
| Linux | `$XDG_DATA_HOME/com.ferrumedge.anvil/logs/` (default `~/.local/share/com.ferrumedge.anvil/logs/`) |

Once it would pass 5 MiB (`anvil_app::logging::LOG_FILE_LIMIT`), it is
renamed `anvil.log.1`, replacing the one before, and a new one is started.
The CLI writes warnings and errors to stderr. `ANVIL_LOG` (`off`, `error`,
`warn`, `info`, `debug` or `trace`) sets another level for Anvil's own
crates in both; other crates log warnings and errors at most. A log line
names what its call site names (a kind and id, an error), never request
content or secrets.

## What is encrypted

Everything the user creates or observes: workspaces, folders, requests and
their immutable revisions, environments, secrets, TLS/proxy/gateway profiles,
datasets and attachments, scenarios, load plans and reports, history records
and (when enabled) response bodies, and app settings.

Each payload is sealed with XChaCha20-Poly1305 using a record-bound AAD
(table, kind, id). A vault secret's AAD also names the workspace that owns it
(or none), so a secret whose owner is changed in the database file no longer
decrypts. Only structural columns needed for listing (ids, kinds, parent ids,
sort keys, owners, timestamps) are stored in the clear. See
[Plaintext at rest](#plaintext-at-rest) for the leak test.

Those plaintext owner columns are only an index. Every object, request
revision, history record and load report also carries its owner inside its
sealed payload, and a read refuses a row whose owner column (or, for a
revision or history record, its request column) differs from the sealed one.
A request revision seals the workspace and request that owned it when it was
written, and is read only while that request still belongs to that
workspace. A history record is sealed together with the id of the response
body its row references, so it is read only with that body. A write that
would replace a stored row under another owner is refused. See
[workspace-owner-binding.md](security/workspace-owner-binding.md).

**Secrets belong to one workspace.** A request resolves a secret reference
only when its own workspace owns that secret, whether the reference is in its
auth, a variable, an environment or a profile. A reference to any other
secret (another workspace's, or one no workspace owns) fails as if the secret
were not stored, and nothing is sent. A saved request is prepared only in its
own workspace and with folders of that workspace; a scenario or load plan
runs only requests and a dataset of its own workspace. Creating a secret
requires the workspace that will own it.

A secret with no owning workspace (possible only from older builds) no longer
resolves for any request. Store its value again from the workspace that uses
it: open the field, choose **Replace**, and save the value to the vault again.

## Unlocking

| Protection | How the data key is obtained |
|---|---|
| Passphrase | Argon2id(passphrase, salt, parameters in the header) unwraps the data key. |
| Recovery key | A random recovery key unwraps a second copy of the data key in a passphrase profile. A new one is shown, once, at passphrase profile creation and whenever a rotation leaves the profile passphrase-protected: passphrase change or key rotation, keychain-to-passphrase conversion, and identity link/unlink or fresh-login-policy changes. A rotation that stays in the OS keychain writes a new keychain entry and issues no recovery key. |
| OS keychain | The data key is stored in the platform credential store: the macOS Keychain, the Windows Credential Manager (per user, "local machine" persistence, so it does not roam with domain profiles), or the freedesktop Secret Service on Linux and the BSDs (GNOME Keyring, KWallet). |

**OS keychain details.** This is the first-run default ("Start now — no
password"). At launch a single keychain profile opens without any input, but
never after a manual, idle or sleep lock. There is no in-memory fallback:
where no credential store exists (for example Linux without a Secret
Service) the app falls back to a passphrase, and it never stores data
unencrypted. A keychain profile has no recovery key, so if the keychain item
is lost only a portable backup restores the data.
`crates/anvil-storage/tests/os_keychain.rs` round-trips a real entry on all
three platforms in CI.

The backend accepts only the unlock methods of the profile's protection mode
(recorded in the [plaintext unlock header](#where-data-lives), authenticated as
described below): the passphrase and recovery key for a
passphrase profile, the OS keychain for a keychain profile.

**The protection mode is authenticated.** The header carries an HMAC-SHA256
over the profile id, the protection mode and the key check, under a MAC key
derived from the data key (HKDF-SHA256, info `anvil-profile-protection-v1`).
Every unlock verifies it once the data key is obtained:

- A header edited to claim another mode is refused. Changing the passphrase
  or converting rewrites only a header that still verifies.
- Keychain entries written for a header with this MAC are tagged, and a
  tagged entry never opens a header without a MAC, so removing the MAC does
  not help.
- A keychain header never carries a passphrase or recovery wrap, so one
  without a MAC that does is refused too.

Headers and keychain entries from earlier builds may lack the MAC or tag.
Pre-catalogue profiles fail closed on ordinary unlock
(`POLICY_ENROLLMENT_REQUIRED`); see
[deliberate local key rotation](#deliberate-local-key-rotation). Enrolled
profiles refuse missing canonical state or an unauthenticated policy. A retired
keychain entry can still recover an old raw profile copy, but cannot decrypt
ciphertext under the replacement key.

The header is plaintext, so its Argon2id costs and salts are checked before
any derivation runs, against the same bounds as a bundle's or backup's
([below](#export-and-import)). A header outside them is refused as
unreadable, for the passphrase and the recovery key alike, and no key is ever
wrapped with costs outside them.

### Adding a passphrase to a keychain profile

Settings → *Require an unlock passphrase* converts an unlocked keychain
profile to passphrase protection (*Change unlock passphrase* is for
passphrase profiles only). It generates an independent data key and re-encrypts
all active encrypted payloads. Save and acknowledge the replacement recovery
key in the native dialog before commit. The ciphertext, canonical wrapped
header, policy and canary commit together in a FULL-synchronous SQLite
transaction; success locks the profile so it must reopen with the new credential.

The matching retired OS credential is removed after commit. Cleanup denial
leaves a retryable entry and does not undo the committed rotation. Retry is
serialized across supported Anvil processes and preserves an unrelated entry
whose key differs when checked. Settings identifies leftovers by service
`com.ferrumedge.anvil` and account `profile-<id>` for manual removal. An old
header and retained OS entry may recover historical data; their old key cannot
decrypt the replacement ciphertext. External OS-tool credential changes are
outside Anvil's profile fence.

See [deliberate local key rotation](#deliberate-local-key-rotation) for atomicity,
crash recovery, supported process coordination and historical restore limits.
`crates/anvil-app/tests/key_rotation.rs` covers conversion and cleanup retry;
`crates/anvil-storage/tests/os_keychain.rs` exercises the real credential store
in hosted platform CI.

A linked provider identity is **not** an unlock method; see
[identity.md](identity.md).

### Locking

Locking (button, ⌘/Ctrl+L, idle timeout, system sleep) drops the data key,
cached OAuth tokens and pooled connections, aborts executions and
interactive sessions, and stops load workers (their partial reports are
kept). Deleting a workspace stops that workspace's load workers; their
reports are not kept. Backend commands return `LOCKED` until unlock.
Locking does not clear the system clipboard: a response body or support
bundle copied before the lock stays there.

By default the profile locks after 15 minutes without activity and after the
computer slept; both are in Settings, where 0 minutes means never. Sleep is
noticed within about five seconds of waking up, and only when it lasted more
than 30 seconds. The idle timeout counts the app's activity reports, but only within four
hours (or the idle timeout, if longer) of the last native sign of the user:
an unlock, an answer in one of the backend's confirmation dialogs, or the
window gaining focus. A long session in one window that never loses focus
is therefore locked after four hours of it.

### Changes that are confirmed natively

On the desktop, these changes take effect only once you confirm them in a
system dialog the backend shows itself (declining changes nothing):

- changing the unlock passphrase, except right after unlocking with the
  recovery key;
- converting a keychain profile to passphrase protection;
- *Allow on this device* for a workspace sealed by an import or restore;
- opening an imported collection to its workspace, or moving a request or
  folder out of an imported collection that is not open to its workspace
  (outside it, those requests use the workspace's variables, environment
  and auth just the same);
- a weaker lock policy: a longer or no idle timeout, or turning off locking
  on sleep. A full-backup restore keeps
  this profile's lock policy when the backup's is weaker, says so in its
  report, and then offers the backup's in the same dialog.

Changes that make the profile safer are not asked about.

## Recovery

- **Forgot the passphrase:** use the recovery key on the lock screen, then
  set a new passphrase (within ten minutes, in the same session, it is not
  confirmed again). A keychain profile converted to a passphrase got its
  recovery key at the conversion. Without the recovery key the data cannot
  be decrypted.
- **Lost machine / reinstall:** restore a **full backup** (encrypted with an
  export passphrase) into a new profile. It does not need the original OS
  keychain or data key.
- **Bad import:** every import takes a checkpoint (`VACUUM INTO`) before its
  transaction, and a failure rolls back that transaction only. What the
  transaction covers depends on the import:
  - A bundle import writes its objects, secrets, load plans and history
    records in the transaction. Its attachments are stored after the commit
    and stay if storing one fails.
  - A spec import writes everything in the transaction: the new workspace or
    root folder, the stored original file, its folders, requests,
    environments and source record. A failure, including one taking the
    checkpoint, leaves the profile as it was.
  - A full-backup restore writes everything, attachments included, in the
    transaction.

  Changes saved meanwhile by other commands are kept, so the checkpoint is
  not restored automatically; it stays on disk for a manual restore. An
  import, restore or spec reimport refused by the checks its transaction
  makes before writing (an unapproved existing workspace, an object of
  another workspace, a stored file the bundle does not carry, API standards
  over the profile limits, a spec source changed since its diff) writes
  nothing, and its checkpoint is deleted.

## Export and import

| Mode | Contents | Secrets |
|---|---|---|
| Share safely | One workspace, or every workspace when none is chosen | None: literal secrets become `{{placeholders}}` listed in the manifest, and each vault secret left out is listed among its excluded items by label |
| Encrypted transfer | One workspace, or every workspace when none is chosen | Vault secrets and the literal secrets, encrypted with a passphrase you share separately |
| Full backup | Everything, including history and settings | Encrypted; an ANVILBAK file, not a bundle ([below](#full-backups)) |

An export without a workspace (`anvil export` without `--workspace`) is a
bundle of every workspace, not a backup. It carries no app settings,
profiles, spec-import records or load reports, and its bundle kind is
`workspace`.

### What a bundle carries

- Profile-wide API standards rulesets are excluded by default. In the desktop,
  select **Include API standards** to carry them; the CLI accepts
  `--include-standards` for the same opt-in. The manifest and both export and
  import previews show the number carried. Imported bundle rulesets start
  disabled, so they cannot change linting until enabled in API standards.
  Replace keeps a matching local ruleset's enabled flag and position; only
  new bundle rulesets arrive disabled. Full backups always carry rulesets.
  When Replace restores the backup's app settings, it restores ruleset order
  and enabled state too; when local settings are kept, matching rulesets keep
  their local positions and new rulesets follow them.
- Each workspace's load plans, except one that names a request, dataset or
  environment deleted since (an import would refuse it; the export lists it
  among its excluded items).
- No history: a bundle from the app or the CLI never carries it, and neither
  has an option for it. Only a [full backup](#full-backups) does. A program
  that calls `anvil-app` itself can include it: then the bundle has the
  workspace's newest 1,000 history records
  without their response bodies; when it has more, the export lists the older
  ones among its excluded items. In either mode, every URL in a record that
  the rule below would extract from a URL field is replaced by
  `‹redacted›`, and the export lists how many it withheld among its
  excluded items (each URL field, header URL, `Link` target or anchor, URL
  evidence value and URL found in other text that it withholds counts once;
  a copy of withheld URL evidence in a finding's text is withheld without
  being counted again, unless the scan of that text for absolute URLs
  finds it on its own, and a `Link` candidate read from inside a quoted
  parameter, or a later URL joined to an earlier one without a space, may
  add to the count):
  history is not in the vault, so an encrypted-transfer import does not
  restore it. A structured URL field of a record (`url`, such as the
  prepared request's, `proxy`, `endpoint`, `location` or any `*_url`) is
  judged whole, read both as written and as a template (a request that
  failed before it was sent keeps its URL as written, which need not be
  absolute, so one without a scheme is also read as beginning with a host,
  as is a diagnostic finding's URL evidence); one that still holds a template (`{{`) is withheld whatever it
  reads as, since what its templates resolved to when it was recorded is not
  known and today's variables need not be those (the excluded items count
  such URLs with those that carried a credential). So is a recorded header that is or holds a URL reference,
  relative ones included (a scheme-relative `//…` one read from its
  authority, and each read too as the redirect handler's URL parser joins
  it to an http or an https URL, which skips extra `/` and `\` before the
  authority (`https:///user:pw@host`, `\\user:pw@host`, `https:user:pw@host`),
  or from the authority after three or more of them, as a browser reads it;
  any other relative one has none, so `people@example.test/settings`
  is a path) (the value of `Location`, `Content-Location` and
  `Referer`, each `<…>` target and `anchor` parameter of `Link` (a target
  read from each `<` to the next `>` or `<`, and an anchor from each
  `;anchor=`, so a `<` or `;anchor=` inside a quoted parameter only adds a
  candidate and never hides a target or anchor after it), a quoted
  anchor read with its escapes undone, the URL of
  `Refresh`, which runs to the end or, when quoted, to its closing quote;
  the whole header value is then withheld, each URL in it that carries a
  credential counted). So is a diagnostic finding's URL evidence (an
  authorization endpoint, a problem report's `type` or `instance`, which may
  be relative), and each copy of a withheld one in that finding's text (its
  explanation or a remediation step that quotes it) is withheld with it,
  whole, wherever copies overlap (one that begins with another, or begins
  inside another and runs past it). When a finding's withheld URL evidence
  is longer than 1 MiB in all, each string of the finding's text that could
  hold a copy (one at least as long as the shortest withheld evidence) is
  withheld whole instead, and so is any string that holds more overlapping
  copies than a few per character; a shorter string, and the finding's
  typed fields (its code, rule, scope, confidence, severity, owners and
  evidence sources and keys), stay. Such copies
  and the URLs below are found in the text as recorded and withheld
  together (one `‹redacted›` where they overlap), so a copy inside a longer
  URL never changes how that URL is read. In
  other text, each `scheme://…` URL up to whitespace, `"`,
  `<` or `>` is judged, from its start and from each later `scheme://` in
  it (so `…?q=1,https://…?token=…` withholds the later URL; past 16 such
  starts in one run the run is withheld whole), a template in it read as one whose value may
  supply any URL syntax (its value when recorded is not known). A URL in a record that already holds `‹redacted›`
  (the engine withheld a value when it stored the record) is judged without
  it; in any other object a value that reads as `‹redacted›` is a literal
  like any other. A record travels without the digest of the body its
  request sent (`prepared.body_sha256`), since the bundle does not carry
  that body. On import, a history record is kept only
  when it belongs to a workspace in the bundle. It keeps its request, revision and
  environment links only when the bundle carries that object in the record's
  workspace (a revision only as one of the linked request). A record that is
  not a valid execution record is left out with a warning, and one dated
  after the import is stored with the import time as its start, so history
  retention still ages it out.
- The bytes of every stored attachment its requests and datasets use (a
  binary or multipart body file, a gRPC schema file, a dataset's data), when
  the content can be read on the exporting device. One whose content is
  missing (a blob lost to retention, or a request created without its file)
  travels without it, and the export lists that request or dataset among its
  excluded items.
- The data of a dataset with `sensitive_columns`, which hold secrets, is
  never a plaintext entry. An encrypted transfer carries it inside the
  encrypted vault and restores it on import, while a dataset with sensitive
  columns here uses it (a Merge that keeps an existing, linked dataset in
  place does not store it, and its preview says so). A share-safe bundle leaves it
  out: the dataset arrives naming a linked file (its file name), chosen on
  the target machine with **Choose new location…**, and the export lists the dataset, and any request that
  uses the same file, among its excluded items. The same holds for a request
  or dataset that uses the file of such a dataset elsewhere in the profile: a
  bundle never carries that file as a plaintext entry. The vault is one
  entry, so the sealed data of an encrypted transfer must fit in it (under
  96 MiB of dataset files); a larger export is refused, and a full backup
  carries it.
- The path of every linked local file its requests and datasets name, in
  every mode: a path on the exporting device, which can show its user name
  and folder layout. Only the binding stays on the device. The export
  preview warns that linked local files are named and lists each one with
  the request or dataset that names it (`linked_files` in the preview, as
  `request 'Upload': /path/to/file`); the manifest does not repeat them.
  Attach a copy instead to keep a local path out of a bundle.
- The path of every JWT-SVID token file its workspaces, folders and requests
  name (a `file` source, inside multi-auth sets too), in every mode. The
  device's choice of a token file is never exported. The preview lists each
  one after the linked files (as `request 'Orders' token file:
  /run/spire/jwt.token`), and the manifest notes that the paths are this
  machine's, to check on the target machine, where the desktop reads a token
  file only once it is chosen there.
- The paths that only a saved request revision names (linked files and token
  files its request no longer uses). The preview lists them last, as
  `saved revision of request 'Upload': /path/to/file`; a revision is never
  sent, so nothing needs choosing for them.

For example, `anvil export --workspace Team --mode share --include-standards
--out team.anvil` includes profile standards in a share-safe bundle. Omit
`--include-standards` to leave them out (the default in both export modes).

In either bundle mode **only the vault is encrypted**. The objects (names,
URLs, header and body text), attachments and history are ordinary zip
entries that anyone holding the file can read. Secrets and literal secrets
never appear in them, but a credential typed into a body, or into free text
outside the URL fields described next, is exported as written. The one body
read pair by pair is raw text with the content type
`application/x-www-form-urlencoded` (its own, or a `Content-Type` header's):
the literal value of each pair under a credential name, by the rule below and
the redaction names at the time of the export, becomes a placeholder and the
rest of the text stays byte for byte. That value is taken as written, so a
share-safely recipient supplies it URL-encoded. An Anvil version without this
rule refuses an encrypted-transfer bundle that holds such a body. The preview
checks selected fields for one (body text, a GraphQL query and its
variables, a SOAP envelope, extra JSON, a URL, a name-value entry such as a
header, and a variable's value) and warns when it finds a JWT, a bearer
token, an AWS access key id, a private key, a credential-named JSON member,
a variable whose JSON text holds a literal under a credential-named member,
or a URL with credentials in its userinfo; other text, such as a request's
description, is not checked. A URL *field* (`url`, or any `*_url` such as an OAuth `token_url`
or `authorization_url`, a MASQUE `proxy_url` or a gateway profile's
`console_url`) is extracted whole when its userinfo (`user:password@`) is
not exactly variable references, or its authority mixes a template with an
`@` (an import kept it as written): the exported field reads
`{{secret_url}}` (`{{secret_token_url}}`, …), an encrypted-transfer import
restores it, and a share-safely recipient re-enters it (except a gateway
profile's diagnostic reference lookup `base_url`: opening any bundle removes
the lookup, that URL with it, and the warning says so). So is a URL field
whose query or fragment gives a literal value (see below) to a parameter
whose name, decoded (a `+` read as a space or as itself), is a credential
name by the rule below, or, in a field the template resolver resolves, is a
template (`anvil add --url 'https://api.example.com/items?api_key=…'` keeps
the query in the URL). The query runs from the first `?` to the `#`, the
fragment from there, and each splits on `&` only, so a value is judged
whole. A value is literal unless it is blank (with `+` read either way) or,
in a field the resolver resolves (`url`, `token_url`, `authorization_url`,
`proxy_url`), exactly one reference, with only whitespace around it, that
is a plain name in the strictest template syntax or names a variable the
bundle defines (the resolver looks a name up as written, before the URL
is decoded or parsed, so `{{api-key}}`, `{{a+b}}`, `{{part%20name}}` or a
name holding a tab counts when that name is defined, in the URL as stored
and as a URL parser reads it), so escaped
braces (`%7B%7Bname%7D%7D`) and a dynamic helper (`{{$randomFrom …}}`)
are literal text; in a field used as written
(`console_url`) a reference-shaped value is literal too. The URL is read
both as stored and as a URL parser (and so a browser) reads it, with tabs
and line breaks removed (in a field the resolver resolves, after it: a
reference is the one it read in the stored text, so `{<tab>{name}}` is the
literal text `{{name}}`, never a reference). The preview's warning names each parameter whose
name is exactly a known credential name (`api_key`, `client_secret`, …), and
counts any other as "another credential-named parameter, name not shown",
since such a name may hold credential material itself; when the URL also has
credentials in its userinfo, it says so; it never shows a value. A saved
revision whose spec loses a value this way travels without its spec's
digest. To keep a request URL or OAuth endpoint readable in a bundle, put
the credential in a secret variable (`?api_key={{api_key}}`) or, for a
request URL, in a query parameter of its own, whose value alone becomes a
placeholder. In a field the resolver resolves that holds a template, the
query, the fragment and each parameter are read from the URL's own literal
text: a template's value never begins one there unless it holds a `?`, `#`,
`&` or `=`, so `{{host}}/oauth/token?grant_type=…` and
`https://api.example.com/x?page={{p}}` are read as written, and a parameter
whose name holds a template counts as a credential name that is not shown
(`?{{name}}=…`). A template whose value may hold one of those characters can
begin a query, a fragment, a parameter or a value anywhere after it
(`{{base}}&api_key=…` with a base that ends in a query, or `{{prefix}}…`
with `https://…?access_token=`), so when literal text other than whitespace
follows such a template, the URL is extracted whole and the warning counts
"another credential-named parameter, name not shown". The export does not
work out which definition the sender would pick: a variable may hold such a
character when any definition of its name in the bundle does (in any
workspace, environment or folder, enabled or not, its name as stored or
trimmed), through any of its `{{alias}}` references to any depth, and when
one of its definitions is a vault secret (whose value the export does not
read), a response extraction's variable or a dataset's sensitive column (set
by a run). A `{{$randomFrom …}}` helper whose choices hold one of those
characters withholds the URL wherever it is, since its choice is sent as
written and may be a whole assignment; after a template that may supply
URL syntax, any helper given text of its own (a `$randomFrom` choice) counts
as literal text, since that choice may be a value. A reference is looked up
by its name as written (`{{a=b}}` names `a=b`, never `a-b`). When the request is sent on its own,
a template with no definition in the bundle fails to resolve, so it
supplies nothing. A scenario or load run also sets a variable from each
column of its dataset, and the export reads only the column names a
dataset marks sensitive, not the dataset's other columns or their values:
literal text after a template that only such a column defines is read as
if the template supplied no URL syntax. A URL may therefore be extracted
that would never carry a credential (a `base` holding `?v=1` withholds
`{{base}}/items`); keep such a value in a query parameter of its own to keep
the URL readable. A gateway's console link is used as written,
so it has no such option: keep credentials out of it. A share-safely import
leaves an extracted console link unset, with a note, so the profile's other
fields still save; set the link again in the profile. Only the profile at
the place the manifest lists (`/integrations/<n>/console_url`) whose link
is exactly the placeholder listed for it loses its link; another profile's
link is imported as the bundle has it, even one that reads as that
placeholder. An encrypted-transfer
import restores a revision's spec and computes its digest again, unless
the export also put a linked file in place of a stored file it left out,
which no import restores, or the revision already had a zero digest (an
earlier transfer's): the vault lists those revisions, and each keeps the
zero digest through any number of transfers (a bundle written before the
vault listed them keeps it for any restored revision that names a linked
file). A Duplicate import computes a digest again once the copy's
ids are in the spec only when it matched the spec it read; a zero digest (a
share-safely revision whose URL was extracted, for one) is kept.

An imported request's link to its source holds such a digest too:
`source.generated_hash`, of the request as it was imported (see
[Reimport](import.md#reimport)). A request or revision keeps it in the
readable objects only while it is the digest of the spec the bundle carries:
not when the export takes a value out of that spec, nor when the request was
edited after its import, since the digest is then of values the bundle does
not have. It is a zero digest there instead, and so is the digest of a
revision whose link has one. An encrypted transfer carries the link's digest
in the vault and an import restores it, with the revision's own. A
share-safely import keeps the zero digest, so a later reimport treats the
request as edited and keeps it unless you approve the update.

A literal secret is a value that is not exactly one plain `{{variable}}`
reference spanning the whole value (`{{ name }}`, `{{ _.name }}`, a dotted
path of identifiers; a quoted string, a number, `-` or another operator, a
filter or a dynamic helper such as `{{$guid}}` inside `{{…}}` is literal) (in
a field used as written, a TLS or proxy profile's secrets, an HBONE proxy
profile's extra headers or a header or trailer assertion, reference-shaped text
is the literal itself), of
an auth field (a password, token or key, and a Basic user name whose
password is empty, which carries a URL's `<token>@`), of a secret variable, or of a
header, query parameter, form field or gRPC metadata entry that is marked
sensitive, whose name is itself a template (it may resolve to a credential
name), or whose name Anvil treats as a credential anywhere
(`anvil_domain::credential_names`):

- the names the engine redacts and keeps off a cross-origin redirect,
  among them `Ocp-Apim-Subscription-Key`, `X-Functions-Key`, `DPoP` and any
  name containing `token`, `secret`, `auth`, `sig`, `session` or
  `access_key`, or ending in `-key` or `_key` (`X-Master-Key`,
  `DD-Application-Key`, `tenant_key`);
- the names the importer marks sensitive, among them the short names
  `key`, `sig`, `pwd`, `pass`, `auth`, `otp`, `pin`, `jwt` and `sid`;
- the OAuth token-request fields Anvil keeps out of issuer error text
  (`code`, `assertion`, `client_assertion` among them);
- the extra redaction names in Settings.

The rule errs towards extraction: a value under a name matched by mistake
only becomes a placeholder (share safely) or travels in the vault
(encrypted transfer), so pagination tokens such as `page_token` are
extracted too.

Each different value gets its own placeholder: two `X-Master-Key` literals
that differ become `{{secret_x_master_key}}` and `{{secret_x_master_key_2}}`,
while the same value everywhere stays one placeholder. A placeholder never
takes a name the workspace already uses for a variable, a `{{reference}}`, a
response extraction or a sensitive dataset column (a dataset's other column
names are only in its file and are not checked). A header or trailer
assertion's expected value under such a name is extracted too, and so is an
HBONE proxy profile's extra header. Both are used as written, without
variables, so a share-safely recipient types the value back into the
assertion or the profile rather than defining a variable.

### Encrypted bundles are tamper-evident

An encrypted-transfer bundle (format 2) seals its vault with the SHA-256 of
every other entry as associated data: the manifest (kind, mode, placeholders
and vault parameters included), `workspace/objects.json`, each attachment and
the history, plus the format version. The vault therefore opens only inside
the exact bundle it was exported with:

- A change to any other entry, or an entry added or removed, is refused as a
  wrong passphrase or a modified bundle, before any secret or literal is
  restored and before anything is written. Recomputing `checksums.json` does
  not change that.
- Each literal is restored only to the field the export recorded, and only
  while that field still holds its placeholder.
- A bundle whose manifest mode and vault disagree is refused. Removing the
  vault, with the manifest relabelled to match, does not fail
  authentication: it turns the bundle into a share-safe one, from which no
  secret or literal is restored.
- A passphrase given for a share-safe bundle is refused rather than accepted
  as though it verified anything. In the CLI, unset `ANVIL_EXPORT_PASSPHRASE`
  (an empty value counts as unset) to import one.
- Encrypted bundles from earlier builds (format 1) sealed the vault without
  binding anything else in the archive. They are refused, with or without the
  passphrase, and must be exported again. Share-safe bundles of either format
  still import.

### Conflict policies

Import is preview-then-apply with a conflict policy. The preview lists every
object, secret and history record that shares an id with one already stored.

- **Duplicate** gives every imported object, request revision and secret a
  new id, and makes each copied secret belong to the copied workspace, so the
  copy never overwrites or depends on its source: deleting either leaves the
  other working. Load plans and history records get new ids too and follow
  the copied requests, dataset, environment and workspace. A copy whose
  bundle left a secret out does not use the source's secret either.
- **Merge** keeps objects, revisions and secrets that already exist. A
  bundle workspace whose id another kind of stored object has (a folder or
  a request) cannot be added that way: the preview says the import will be
  refused, and the import is refused and changes nothing (import as copies
  instead).
- **Replace** overwrites them, but never a secret that a workspace outside
  the bundle (or no workspace) owns, an object stored in a different
  workspace from the one the bundle gives it, or a history record stored
  under another workspace (or none). The preview lists them, and a Replace
  import that would overwrite one is refused and changes nothing.

An imported workspace whose name another workspace already has (case
ignored, as names are looked up) is stored as `Name (imported)`, or
`Name (imported 2)`, `Name (imported 3)` and so on when that is taken too, so
every import stays reachable by name. A name equal to another workspace's id
is taken too, since a lookup tries ids first; a name that spells the
workspace's own id (kept by Merge or Replace) is kept unless another
workspace keeps that name (it stays, or Replace overwrites it under that
name), since it selects that workspace either way. Names are given in this order,
among the bundle's workspaces, after the names of the workspaces the import
leaves as they are: a stored workspace that Merge keeps keeps its stored
name, and one that Replace overwrites under the name it already has here
keeps that name, even when a new workspace in the bundle has it too, if it is
still free after the ids, the names of the workspaces that stay and the
names kept by earlier such rows (a name equal to the id of another workspace
in the bundle is renamed); then every other workspace whose own name is free
keeps it; the rest are renamed. Duplicate gives the bundle's workspaces new
ids, so only the ids already stored here are taken then. An import thus never gives a
workspace's name to another workspace, unless the bundle renames that
workspace (Replace then takes the incoming name, renamed the same way if
another workspace has it). A full-backup restore keeps the names as they
are. `anvil import --dry-run` lists the names the import
will use (`workspaces` in its JSON). An import the preview can tell will be
refused (a Merge that cannot add a workspace, a Replace that would
overwrite an object or secret of another workspace, or API standards past the
profile's limits) says why, and announces no selector change and no
workspace sealed from this device's workload identity (its other notes, the
names and the counts are still listed). A Merge or Replace import that adds a
workspace (one it writes, not one Merge skips) whose id another workspace
here has as its name (case ignored)
warns in the dry run and the import, quoting that id: from then on the id,
spelled exactly, selects the imported workspace (ids are matched first; while
the other workspace keeps that name and no other workspace has it, the name
in another spelling still selects it), so select the other one by its id or
rename it, or import with Duplicate. When the same Replace overwrites and
renames that other workspace, the warning gives the name it had and the one
it gets. The desktop shows
the warning after the import too when it first appears there. `anvil import-spec --new-workspace` names
its new workspace by the same rule; its dry run shows the spec's title, not
the name the workspace will get.

### Writing into a stored workspace

Workspace ids travel in every bundle, so a bundle can claim a workspace that
is already stored here, such as a re-imported backup. Under Merge or Replace
the import then writes into that workspace, and whatever it adds there (a
request to any URL, a variable, an auth setting) can use that workspace's
vault secrets. Duplicate never writes into a stored workspace.

The preview lists every such workspace as an error, and applying is refused
unless the user confirms each one after the preview (the desktop's checkbox;
`anvil import --into-existing <WORKSPACE_ID>`). Confirm only for a bundle you
trust. For an encrypted bundle whose vault opened, the passphrase shows the
bundle was not altered after it was exported, not who wrote it. A share-safe
bundle has no passphrase, and nothing shows it was not altered.

The confirmation holds only for the file that was previewed. The preview
reports the file's SHA-256 (`bundle_sha256`); an approval that names a stored
workspace must name that digest too, and a file with any other digest (one
replaced or changed since the preview) is refused before anything is read
from it. The desktop passes the digest back itself. In the CLI,
`--into-existing` approves the file as that command reads it, and
`--bundle-sha256 <SHA256>` from a reviewed `--dry-run` pins the approval to
that file (a `--dry-run` given it is refused for any other file). The same
applies to full backups.

### Consistency checks

A bundle is refused when:

- any workspace-scoped object (folder, request, environment, TLS, proxy or
  integration profile, dataset, scenario, load plan) or secret belongs to a
  workspace it does not contain;
- a folder's parent, a request's folder, or a request, dataset or
  environment that a scenario or load plan names is missing from it or in
  another of its workspaces;
- it gives two objects one id.

These checks are about the bundle's own consistency: "a workspace it
contains" can be one already stored here, as above. A request keeps its
current-revision link only when the bundle carries that revision of it.

Stored attachments are found by their content hash alone. On import or
restore, a request or dataset that names a stored attachment without its
bytes would resolve to content already stored on this device, which may
belong to another workspace. So the whole file is refused, and nothing is
written, when content with that hash is stored here. Otherwise the reference
is accepted, and the preview and report name the item: it will fail until
the file is attached again.

### Key-derivation bounds

An encrypted bundle's vault key is derived with the Argon2id costs its
manifest names, before the vault can be authenticated. Those costs are
refused, before any passphrase is asked for or any derivation runs, unless
they are within:

| Cost | Allowed |
|---|---|
| Memory | 8 KiB per lane up to 256 MiB |
| Passes | 1 to 10 |
| Lanes | 1 to 4 |
| Memory × passes | at most 1 GiB (e.g. 256 MiB for 4 passes) |
| Salt | 8 to 64 bytes |

Exports use 64 MiB, 3 passes and 1 lane. The same bounds apply to a
profile's own header ([Unlocking](#unlocking)) and to full backups.

### Canceling an import (desktop)

The desktop reads the file and derives the key on a worker thread. It
reads the start of the file first (`anvil_app::backup::import_read_limit`):
a full backup whose header cannot be opened (signature, format, cipher,
key-derivation costs or salt), one larger than a backup may be (2 GiB), or one
chosen without a passphrase is refused before the rest is read or anything is
decrypted. Anything else is read as a bundle, and only up to the largest a
bundle may be (`anvil_portability::bundle::MAX_BUNDLE_FILE_BYTES`: the
256 MiB inflated budget plus 64 MiB for zip framing); `bundle::open` refuses a
larger one too. A full backup's single envelope authenticates the whole
payload at once, so a backup that passes these checks is read whole before
it is decrypted. `anvil import` reads its file the same way, with or without
`--dry-run`, and refuses anything but a regular file.

- A preview or import started with an `attempt` id can be canceled with
  `import_cancel` (a lock cancels it too). The command returns `CANCELED` at
  once; the worker, which cannot interrupt the derivation, drops what it
  derived and writes nothing, not even the restore checkpoint.
- A bundle import or full-backup restore can be canceled until its key is
  derived and its contents checked. One that has begun writing finishes and
  reports its result.
- A lock or profile switch that lands before then also ends an import
  without writing, with or without an `attempt` id, even if the profile is
  unlocked again meanwhile.
- One import or preview worker runs at a time. While one is still running,
  including one canceled and still finishing its derivation, a new preview
  or import is refused with `IMPORT_BUSY`.
- `import_cancel` cancels only imports, restores and previews, never an
  execution or a sign-in.

The import dialog passes an `attempt` id, shows Cancel while a preview or
import runs (closing the dialog cancels it too), and explains a busy
refusal. The key a preview derives is not kept for the import that follows,
so the import derives it again: a preview can stay open indefinitely, and
keeping the key would keep material that opens the bundle in memory for that
long.

### Import trust normalisation

Imports never send requests or run scripts or load plans. They never
activate TLS bypasses, plain-HTTP marker trust, cross-origin credential
forwarding or 0-RTT early data, and never open an imported collection's root
folder to its workspace. The preview lists what was normalised.

Device-bound items (keychain entries, provider sessions, linked local files)
are reported as needing rebinding, and the preview lists each linked local
file with the request or dataset that names it. JWT-SVID token-file paths are
listed with the workspace, folder or request that names them, as paths to
check on this device: the desktop reads one only once it is chosen here (a
path already chosen in this profile counts), and the CLI resolves the
configured path (its variables too) at send time without a native-dialog
choice; either way the imported workspace must first be allowed to use this
device's identity. Paths only saved request revisions name are listed too;
nothing needs choosing for them. A bundle import drops this
device's linked-file bindings for every request and dataset it overwrites,
and deleting a request, folder, dataset or workspace drops the bindings of
the requests and datasets it deletes.
In the desktop, choose each linked file again with **Choose file…** beside
the request's body or gRPC schema, or beside the dataset in a load plan. A
request's file that is somewhere else on this device is repointed with
**Choose new location…**: the saved request then names the path picked in
the dialog, and only that request is bound to it. A later export carries the
new path, like any linked path.
An OAuth 2 profile imported from a bundle never keeps the token-cache id the
bundle gives it, so it caches its token under the workspace, folder or
request that defines it, never alongside a profile stored here that names
the same id.

## Full backups

A full backup (*Whole app backup* in the desktop, `anvil export --mode backup`
in the CLI) has its own file format, separate from zip bundles, so that
nothing in it can be read or changed without the export passphrase.

**Format.** The file is a short header (format version, Argon2id costs and
salt) followed by one XChaCha20-Poly1305 envelope that seals the whole
payload: the manifest and every object, secret, attachment, history record
and load report. The header bytes are the envelope's associated data.

- The header (JSON, at most 4 KiB) is the only part parsed before
  authentication, and only to check its format and costs. Its Argon2id costs
  are held to the same [bounds](#key-derivation-bounds) as a bundle vault's
  before any derivation runs. Exports use 64 MiB, 3 passes and 1 lane.
- A change to any byte (header, costs, salt or payload) makes the restore
  fail before the payload is parsed or anything is written.

**Legacy zip backups.** Full backups are only ever ANVILBAK files. Early
development builds wrote them as zip bundles whose vault bound nothing else
in the archive. On import:

- one whose manifest has kind `backup` or mode `full_backup`, or whose
  objects carry `app_settings`, is refused with "a full backup is written as
  an ANVILBAK backup file, not as a bundle" (and an unexpected
  `settings/portable.json` entry is refused as unsafe);
- one relabelled as an encrypted workspace bundle is refused because its
  vault is format 1;
- one whose manifest claims the current format fails the vault's
  authentication.

No secret or literal from such a vault is ever restored, and bundle exports
never write that kind or mode. Their other entries were never encrypted, so
treat a copy of one as plaintext.

**What it carries.** Every row of every stored object kind (workspaces,
folders, requests and all their revisions, environments, TLS, proxy and
gateway profiles, datasets, scenarios, load plans, app settings, user
profiles, spec-import provenance and run reports), every vault secret
(workspace-owned and profile-level), every stored attachment, the complete
history with its stored response bodies, and every load report.
`crates/anvil-app/tests/backup.rs` fails when the store gains a table or an
object kind that a full backup neither carries nor lists as left out, and
compares the whole inventory of a restored profile with its source.

**What it leaves out.** OS keychain entries, local data keys, provider
sessions, and token-file and linked-file bindings (they name files on this
device); the preview lists them. Attachment index entries and blob pins are
specific to one database and are rebuilt on restore. Device-identity seals
(this device's own choice) are not carried either, and the preview does not
list the seals held where the backup was taken: a restore seals every
workspace in the backup, in the same transaction, as a bundle import does
(see [identity.md](identity.md#8-target-api-workload-identity-the-spiffe-workload-api)).
The preview and report say so.

### Restoring

Restore is preview-then-apply, and everything is written in one transaction
after a checkpoint.

- Every item is checked against its schema version, its type and the rest of
  the backup (ids, owning workspaces and attachment hashes). Stored
  attachments named without their bytes are handled as for bundles.
- The import trust normalisation applies. An imported collection opened to
  its workspace is closed again, and the backup's app settings are
  normalised like workspace, folder and request settings.
- A request revision is restored under its request, in that request's
  workspace. Revisions whose request is not in the backup (it was deleted)
  are left out with a warning; one stored under another request or
  workspace is refused.
- History records and load reports of a workspace that is not in the backup
  are left out with a warning (deleting a workspace deletes both, so only an
  edited backup holds one). A restored history record is never dated after
  the restore, so age-based retention always reaches it.
- The restore preview lists each linked local file with the request or
  dataset that names it, and a restore drops this device's linked-file
  bindings for every request and dataset it overwrites.
- User profiles are restored as carried; nothing reads them yet, so they
  affect no request.
- Replace overwrites items that have the same id. Merge keeps them,
  including this profile's settings. Duplicate is refused, because a backup
  restores items under their own ids. Nothing else in the profile is
  deleted.

**App settings.** App settings are the lowest settings layer of every
workspace's requests. Replace therefore restores the backup's app settings
only when every workspace stored here is one the backup claims: into an
empty profile, or over the backup's own workspaces once they are approved
(below). While the profile holds any other workspace, Replace keeps this
profile's app settings, and the preview, the report and the plan say so.
When Replace does restore them, the preview and report say that too: they
then apply to every workspace here, including ones created later. App
settings also carry the lock, history retention and redaction policies. In
their default request settings a restore turns off only cross-origin
credential forwarding on redirect and 0-RTT early data; everything else,
including DNS overrides, resolver, proxy and TLS defaults and these
policies, is restored as the backup has them.

**Trust.** Restore only a full backup that is your own or that you otherwise
trust. Like a bundle, a backup can claim a workspace already stored here, and
what it writes there can use that workspace's vault secrets. The preview
lists every such workspace, and the restore is refused, changing nothing,
unless the user confirms each one after the preview (the desktop's checkbox;
`anvil import --into-existing <WORKSPACE_ID>`). A restore into an empty
profile needs no confirmation. Replace is also refused when it would
overwrite an object, history record or load report stored in a different
workspace from the one the backup gives it, or a secret stored here under a
different owner; Merge keeps those.

## Deliberate local key rotation

Changing the unlock passphrase in Settings, after recovery unlock, or converting
from the OS keychain rotates the data key and re-encrypts every active encrypted
payload. Save and check the replacement recovery key displayed by the native
dialog **before** confirming the rotation. Cancellation leaves storage unchanged.
Anvil locks afterwards; reopen with the new passphrase or saved recovery key.
Choose a fresh passphrase that you have never used for this profile. Rotation
rejects the current passphrase; choosing a previously compromised historical
passphrase would authorize that secret again against the new header.
The old password and recovery credential cannot decrypt later ciphertext.
A portable Anvil backup retains its independent export password.

To revoke an old local unlock credential for active and future ciphertext,
close every desktop window, CLI worker and older Anvil build first. Keep a
trusted encrypted portable backup for historical recovery, and enough free
disk space for SQLite's transaction/WAL. Then run:

```sh
anvil --profile PROFILE --passphrase-stdin profile rotate-key \
  --confirm-rotation --new-passphrase-stdin
```

Enter the current password on the first stdin line and a new password of at
least eight characters, different from the current one, on the second. Neither
is supplied on the command line. For an OS-keychain profile, omit `--passphrase-stdin`; the matching
accessible OS credential unlocks it, and stdin supplies only the new password,
which converts the profile to passphrase protection. To keep an OS-keychain
profile in the keychain, also omit `--new-passphrase-stdin`
(`anvil --profile PROFILE profile rotate-key --confirm-rotation`): the new key
is stored in a new OS credential entry before the commit, the old entry is
retired after it, and there is no recovery key to save, as for any keychain
profile.
For a linked profile that requires fresh provider login, use its offline
recovery key instead: omit `--passphrase-stdin` and add
`--recovery-key-stdin` to `profile rotate-key`. Enter the current recovery key
on the first line and the new password on the second. Rotation retains the
linked policy, so normal unlock afterward still requires fresh login. If the
binding is corrupt, repair it using recovery unlock before rotating.

Do not pipe the command's output into a log: before changing any credentials,
it shows the **new recovery key**. Store it safely offline, then copy it from
that saved record onto the next stdin line to acknowledge it. Output failure,
EOF or a mismatched acknowledgment aborts before rotation. After confirmation,
reopen the profile. The old password,
old recovery key and old keychain entry cannot decrypt the rotated active
ciphertext. A keychain profile given a new passphrase becomes a passphrase
profile; one rotated without it stays in the keychain under a new entry. Either
way, cleanup of the old entry is retried on unlock if the OS refuses it. Cleanup is serialized across
Anvil processes and leaves a replacement entry whose key does not match when
checked. Credential changes made concurrently by external OS tools are outside
Anvil's file fence.

Rotation authenticates and re-encrypts every active encrypted SQLite payload:
all object kinds (including local device/file bindings), revisions, secrets,
attachments, history and response bodies, load reports, and the key canary.
It also re-encrypts a linked-login binding. Existing blob IDs stay stable, so
saved attachments and response-body references stay intact; newly attached
identical content can receive a different ID after rotation. The attachment
index then moves to the new ID and releases the earlier blob in the same
transaction, unless a history record uses it as a response body. A damaged row
that cannot authenticate aborts rotation without changing the committed
profile. Repair or explicitly remove that row with the existing recovery tools
before retrying; rotation never silently drops it.

The new wrapped header, authenticated identity presence/absence, and rotated
ciphertext commit together in one SQLite transaction with `synchronous=FULL`.
After rotation, the database's `local_key_state_v1` metadata is authoritative;
legacy `profile.json` and `identity.json` sidecars are historical copies and
are ignored for current policy. Interrupted work before commit leaves the old
credentials usable; after commit, the new password discovers the new header
from the database even if the process exited before reporting success. No
new key is stored wrapped under the old data key. The replacement recovery
key is delivered and acknowledged before commit; if the process exits after
commit but before reporting success, that saved key remains the supported
offline unlock path, including profiles requiring fresh provider login.

Supported processes hold a mandatory shared file fence for data operations;
rotation holds its exclusive counterpart. Stale handles check the current
canary and cannot write using the old key. **Older already-open builds do not
understand this fence and must be closed before rotation.** Schema 4 refuses
their later opens. Rotation does not revoke plaintext or keys already copied
into another process's memory. A profile on a file system without the
required file locks is refused when it is opened, with an error naming the
missing lock support, rather than running an unfenced rotation.

Waiting for the fence is bounded (15 seconds). An operation that meets a
longer rotation in another process fails with a retryable "profile is busy"
error (`StoreError::Busy`) instead of hanging. Before every operation an
unlocked store re-checks its key against the database's canary and catalogue.
Only evidence against the key locks the profile: a canary or catalogue that
does not authenticate under it, a missing canary or catalogue, or a rotated
key. SQLite contention (after the 5-second busy timeout and a few short
retries), I/O errors, a full disk and the fence's bounded wait keep the key
and are returned to the caller, which may retry
(`StoreError::is_retryable`); nothing runs unless the check passed.

Normal encrypted exports, backups and imports keep their existing formats
and independent password; they do not transfer this device's keys or identity
policy.

Once the rotation has committed, still under the exclusive fence, Anvil removes
the old key material it keeps outside the canonical state, so the old password
or recovery key plus disk access cannot decrypt a pre-rotation copy left in the
profile directory:

- `profile.json` is atomically replaced (synced temporary file, rename,
  directory sync) with the committed header, so it no longer holds passphrase
  or recovery wraps of the old key. It is never read for unlock once the
  canonical state exists.
- Checkpoints in `checkpoints/` sealed with another key are deleted, as are
  interrupted checkpoint-restore staging copies. A checkpoint whose key cannot
  be told (unreadable, or without a canary) and other files are kept.
  Checkpoints taken after the rotation are kept.
- The WAL is checkpointed with `TRUNCATE`, so the database file's pages from
  before the rotation are overwritten with the committed ones and the WAL holds
  no earlier frames (`secure_delete` already zeroes freed pages).
- A legacy `identity.json`, sealed under the old key, is deleted once the
  policy is canonical.

The scrub runs only after the commit and never touches the canonical state,
so an interruption cannot cost the new key: unlock reads the new header from
the database whatever `profile.json` holds. If the process stops between the
commit and the scrub, the old material stays until the next unlock with the
current key, which repeats the scrub (`profile.json` is rewritten last, so a
sidecar still holding other wraps marks an unfinished scrub). Deleted files
are unlinked, not securely erased: SSDs and copy-on-write file systems such as
APFS can keep freed blocks, so treat the old credential as compromised for any
copy of the profile made before the rotation (backups, snapshots, Time Machine)
and rely on full-disk encryption for freed blocks.

Pre-rotation checkpoints are deleted rather than re-encrypted: under the new
key they would only let a restore bring back data the owner rotated away from,
and the current profile already refused them. Keep a portable backup, or a copy
outside the profile directory, before rotating if the history matters.
A same-key checkpoint created after rotation can restore historical data,
while the checkpoint API preserves the current unlock header and identity
policy.

New profiles enroll an explicit authenticated unlinked policy during creation.
Pre-1.0 profiles without authenticated current records fail closed on ordinary
unlock (`POLICY_ENROLLMENT_REQUIRED`): a pre-catalogue profile with a surviving
authenticated identity policy can be rotated offline with its recovery key
(`anvil profile rotate-key --recovery-key-stdin --confirm-rotation --new-passphrase-stdin`),
whereas a legacy profile with no surviving authenticated policy cannot be
rotated by this build—restore from a full `ANVILBAK` backup into a current
profile, or migrate it with a compatible earlier 0.1.x build. Missing canonical
state on an enrolled profile is refused; it cannot silently reenroll.

Linking, unlinking, and changes to the fresh-login requirement also rotate the
data key atomically with the new policy. App-service callers choose the new
protection with `PolicyRotation`: `Passphrase` takes a new passphrase and a
pre-delivered, acknowledged recovery credential (an OS-keychain profile then
becomes a passphrase profile); `Keychain` keeps an OS-keychain profile in the
keychain under a new entry. An authentic older weaker policy has an older key and fails
against the current ciphertext canary. Stale application handles cannot write.

### Authenticated current records

Schema 5 records the expected presence, owner/parent indexes, ordering metadata
and ciphertext digest of every object and vault secret; schema 6 keeps one
`catalogue` row per entry. Entries fall into 1024 buckets by a hash of their
table, kind and id; each bucket has a SHA-256 digest over its entries in order,
and the catalogue root is a digest over all bucket digests. The root is
MAC-authenticated in the canonical wrapped header and coupled to the key canary,
so a changed, removed, added or swapped entry no longer reproduces it.
A protected write or delete publishes its catalogue changes in the same SQLite
transaction: it writes only its own entries and rehashes the buckets they fall
in and the root. Reads refuse older authentic ciphertext, resurrected deleted rows,
missing expected rows (including deny records), and altered ownership or order
while the current local authority is retained. Ordinary edits require no new
passphrase, recovery key or network access and do not reseal blobs or history.

Pre-catalogue canonical and legacy profiles cannot be opened for active use
(`POLICY_ENROLLMENT_REQUIRED`), even after a recovery unlock; opening a
historical schema-4 authority cannot silently certify selectively mixed rows.
An already enrolled open handle permanently requires catalogue authority,
including after lock/unlock. A pre-catalogue profile with a surviving
authenticated linked identity can still be rotated offline with its recovery
key (`anvil profile rotate-key --recovery-key-stdin --confirm-rotation --new-passphrase-stdin`);
repairing a missing or unreadable bound policy requires an explicitly
authorized recovery unlink through the profile service. A legacy profile with no surviving authenticated
identity policy cannot be rotated automatically; restore from a full `ANVILBAK`
backup into a current profile (or migrate it with an earlier 0.1.x build). An
enrolled profile never silently recreates a missing catalogue. Corrupt
authority refuses access; recover through an explicitly chosen authentic
checkpoint or portable backup rather than certifying the damaged current
database. Damaged revision payloads can still be enumerated for deliberate
removal without returning their contents.

Cached request contexts verify all actual protected rows before preparation,
cached-secret or linked-file access, and native session sends. After another
connection commits (another Anvil process, or any raw SQLite writer), a
checkpoint restore, rotation or a migration, the catalogue is checked against
its root and every protected row against it again before the next context
relies on them. A context's ephemeral dependency proof captures configuration
and permission inputs in one consistent read transaction, including absent
selections and ordered gateway candidates.
A relevant object, credential or permission change stales an older context:
rebuild the request or reopen the session. Saving another request or workspace,
unused environment/TLS/proxy/secret rows, or a collection-run report does not
interrupt unrelated contexts. Gateway candidate membership/order is relevant;
whole-row comparison also treats an unchanged relevant row saved again as a
change. No field-level semantic comparison is claimed. A context check
decrypts the objects of a queried kind again only when one of their catalogue
entries (payload digest, owner or order) changed since the context was built,
and then once for every query over them. Relevant load-plan and
dataset inputs remain checked through worker admission, and scenario inputs
remain checked by frozen run contexts. A legitimate edit does not relock the
profile. Integrity failure at an authority preflight locks it; the idle-lock loop
also locks on unreadable settings instead of applying defaults. Material already
handed to an admitted external worker, copied plaintext and completed network
effects cannot be withdrawn retroactively.

Portable exports omit this local catalogue. Explicit import/restore rebuilds
entries inside its existing transaction. Restoring a raw checkpoint into an
enrolled profile requires the checkpoint to carry its own catalogue authority
under the current key, and its rows are checked against that catalogue before
staging; a checkpoint without one is refused rather than having whatever rows it
holds certified. Deliberate restoration rebuilds the staged catalogue under the
current credentials and linked policy before the atomic live replacement. Its
historical data is an intentional owner choice.

**Limits:**

- Rotation does not erase historical raw files, checkpoints, WAL/free page
  remnants or independently encrypted portable backups.
- Historical credentials still open historical data: an owner can recover it
  with its matching historical credentials and export/import it. Old keys
  cannot decrypt newer-key ciphertext.
- An authentic historical database contains the wrapped header, policy,
  catalogue and coupled canary. Replaying all trusted freshness-authority
  state, with matching historical protected records, and discarding newer
  protected state can select historical-key state and policy without
  replacing every database byte. Historical deleted secrets and permissive
  settings may return; a same-epoch snapshot also remains restorable.
- No independent monotonic authority exists in this offline design: this is
  not complete-profile or complete-machine anti-rollback protection.
- Recovery intentionally bypasses online provider login; explicit
  unlink/repair rotates the key rather than changing policy under an
  unchanged key. No mandatory online service is introduced.

## Schema versions and migration

- Every object and record carries `schema_version`; the database carries
  `DB_SCHEMA_VERSION` (currently 6). Migrations run forward at open and at
  unlock, each step in one write transaction with the version bump that
  records it, so a step runs once and one that fails changes nothing.
- **Database schema 2** re-seals every vault secret so its AAD names its
  owner (id and owner each length-prefixed).
  - The key is checked against the database's canary first, so a wrong key
    fails the unlock and changes nothing.
  - A secret that does not decrypt under its schema 1 AAD was already
    corrupt or altered (that AAD never changed). It is left sealed under the
    schema 1 AAD, which no schema 2 AAD equals, so reading it keeps failing
    and it can be deleted. The step still commits; the number left is logged
    and recorded in the database's `meta` table (`secrets_left_at_v2`,
    removed when none is left).
  - Earlier builds refuse a schema 2 database, and a full backup made from
    one, as newer.
- **Database schema 3** seals every request revision together with the
  workspace and request that own it, under a new AAD (revision id,
  length-prefixed, with a `v3` prefix), so a revision whose owner or request
  column is changed, or that is put back after its request id was reused in
  another workspace, is refused. It also seals every history record together
  with the id of the response body its row references (record id and body
  id, each length-prefixed, with a `v3` prefix), so a record whose body
  column is changed is refused.
  - The owner comes from the revision's request, never from the revision's
    own columns: a revision is sealed again only when it decrypts, the
    request it seals is its parent column, and that request itself
    authenticates and belongs to the workspace the revision is filed under.
    These are the checks a schema 2 read already made, so every revision
    that schema 2 could read stays readable, under the same workspace.
  - Any other revision (one whose request was deleted, does not decrypt, has
    an edited owner or belongs to another workspace) is left exactly as it
    was, under its schema 1 AAD, which no schema 3 read accepts. It is never
    adopted by a workspace, not even if its request or columns are repaired
    later. The step still commits; the number left is logged and recorded in
    `meta` (`revisions_left_at_v3`, removed when none is left). One whose
    request was deleted is still removed by the
    [cleanup](#cleanup-when-a-profile-opens), which keeps track of its
    stored files until then, and a full backup leaves it out, as before.
    Any other one still fails a full backup and holds back the cleanup's
    releases, as it did before, until it is deleted.
  - A history record is sealed again with the body column its row has when
    the step runs, if it decrypts and the workspace and request it seals are
    its columns (the binding every earlier build wrote). Any other record is
    left exactly as it was, is refused from then on and can be deleted; the number left is
    logged and recorded in `meta` (`history_left_at_v3`, removed when none
    is left).
  - A revision or history record that already opens under its schema 3 AAD
    in a database whose recorded version is below 3 means the version was
    set back: the step fails, nothing is written, and the profile stays
    locked.
  - The step reads revisions and history records a batch at a time, and
    authenticates each request once however many revisions it has.
  - Earlier builds refuse a schema 3 database, and a full backup made from
    one, as newer. See [Going back to an earlier build](#going-back-to-an-earlier-build).
- **Database schema 4** declares support for local key rotation and makes
  earlier builds refuse the database. The migration changes no ciphertext;
  rotation is a separate explicit operation, never automatic.
- **Database schema 5** adds the authenticated live object/secret catalogue
  for enrolled profiles and makes earlier builds refuse the database.
- **Database schema 6** moves the catalogue of an enrolled profile from one
  JSON text in `meta` into the `catalogue` table under a bucketed root, so a
  write no longer rewrites and rehashes the whole catalogue. The text must
  still reproduce its authenticated root, or the profile does not open. A
  `before-schema-6` checkpoint is taken first. Profiles without a catalogue
  are unchanged.
- Before a schema migration that seals rows or converts the catalogue (schemas 2, 3 and 6), the database is copied as it is into the profile's
  `checkpoints` folder as `<time>-before-schema-<version>.db`, the same kind of
  checkpoint an import takes. If that copy cannot be written (for example,
  the disk is full), the migration does not run and the profile does not
  open or unlock; free space and try again. A new profile has nothing to copy
  and takes none, and restoring a checkpoint takes none, since the
  checkpoint is itself the earlier copy.
- Key rotation on an authenticated profile rotates the data key and advances the
  database to the current schema (6) in the same atomic transaction. It does not
  automatically save an old-key checkpoint; the owner should retain a deliberate
  backup for historical recovery.
- The history table is indexed by the response body each record references,
  so releasing a replaced body and retention find a blob's uses without a
  scan. The index has no schema version of its own: it is created, where
  missing, each time a profile is opened or unlocked, after the versioned
  steps. This is best effort: if it cannot be created, a warning is logged
  and the profile still opens. It changes no stored data, so it needs no
  schema step of its own.
- Restoring a checkpoint opens it read-only and, before the live database is
  touched, refuses one that was written by a newer schema, sealed with
  another data key, or whose recorded version was set back below a step it
  already ran: below schema 2 while a vault secret in it opens under its
  schema 2 AAD, or below schema 3 while a request revision in it opens under
  its schema 3 AAD (the migration would fail on it). A checkpoint from an
  older schema is migrated under the same hold of the connection as the
  copy; if the copy or the migration fails, the profile is left locked. Every write, sealing or not, checks the
  lock only once it holds the connection, so one that raced a failed restore
  fails as locked instead of writing to the copied database.
- A profile-wide read of history records or load reports (such as a full
  backup, or the conflict check of an import or restore) that meets one
  failing its owner or body check fails with an error that names that
  record's or report's id, so it can be found and deleted.
- A database or bundle written by a **newer** schema is refused with a clear
  message instead of being modified.
- Bundles carry `format_version`. Unknown future formats are rejected, and
  so are encrypted bundles of format 1 (see
  [Export and import](#export-and-import)).
- A bundle's manifest `schema_version`, and the `schema_version` of every
  object, settings record and history record in it, is checked before
  anything is decrypted, interpreted or written. A newer schema is refused,
  and so is an older one that has no migration step, so fields from another
  schema are never silently dropped.
- Contracts (`contracts/schemas`) are generated from the Rust types. Additive
  fields use serde defaults so older records keep loading.
- On profile open, the app-level settings migration moves legacy API
  standards rulesets into `api_ruleset` object records in one transaction.
  Each legacy id is written only when no ruleset record with that id already
  exists. All rulesets that fit the per-record limit are moved, even when
  this takes the profile over the count or combined-size limits. A legacy
  ruleset above the per-record limit is dropped with a warning. The legacy
  field is then cleared and the migration is not retried.
- Legacy migration can leave a profile over the ruleset count or combined-size
  limit when it adds rulesets to existing records. Such a profile remains
  usable for disabling and removing rulesets, but it must be trimmed below
  the limits before a full backup of it can be made (and therefore restored
  elsewhere).

### Going back to an earlier build

- **Close every earlier build before upgrading.** One that already has the
  profile open and unlocked keeps writing revisions and history records the
  way it did. Once the newer build has moved the database to schema 3, the
  rows it wrote are refused until they are deleted.
- **Portable bundles** (`anvil export`, or Export in the desktop) keep their
  format and object schema, so a bundle exported by this build imports into
  an earlier one. A full backup does not: it records the database schema,
  and earlier builds refuse it as newer.
- **The `before-schema-<version>` checkpoint** is the database as the earlier
  build left it. To go back to that build, close every copy of Anvil, keep a
  copy of the profile directory, then copy the checkpoint over the profile's
  database file (`anvil.db`) and delete `anvil.db-wal` and `anvil.db-shm` if
  they are there. Everything changed since the upgrade is lost; export what
  you need first. The next upgrade migrates the database again.

## History retention

Configurable in Settings: enable or disable history, keep or drop response
bodies, maximum age (30 days by default) and total size (512 MiB by default).
The limits apply to all workspaces together. Neither has an "unlimited" value:
with 0 for either, the next recorded send deletes all recorded history,
its own record included, so Settings asks before it saves a 0. Pruning (after every recorded
send) keeps the newest records within the budget and releases the response
bodies of the records it removes; when no record is too old and all fit, it
reads only their oldest time and total size, and removes and releases
nothing. Opening a profile releases any history body no record uses, once
attachment pins are re-applied. "Clear all history" (or a workspace's history) deletes
those history records and the response bodies no remaining record uses, in
one write transaction; deleting a workspace does the same for its records.
Neither touches stored attachments. A
history record that is overwritten (an import under Replace) releases its old
response body unless another record, or the new version of the same record,
still uses it. Retention and that release look up a blob's uses by index and
its pin by primary key.

Stored attachments (binary and multipart bodies, datasets, imported spec
sources) are separate from history: their encrypted blobs are pinned, so
retention never removes them. Deleting a request (with its revisions, also
when its folder is deleted) or a dataset, or replacing a dataset's file,
deletes the content it held (unless a user attached it within the grace
period, below) once no request, revision, dataset, spec source,
scenario or load plan still refers to the same (content-addressed)
attachment. The check and the delete run in one write transaction, so
nothing can refer to it in between.

A file the user attaches (`App::put_attachment`: a body or multipart file, a
gRPC schema file, a dataset) is stored before the request or dataset that
uses it is saved, in a separate call. Its index entry is marked as added by
a user (`"user": true`, with `"attached_at"`, the time in unix
milliseconds it was last attached; entries written earlier have neither),
and no automatic release, such as a reimport releasing the source file it
replaces, deletes a marked attachment: only
deleting or replacing an item that held it does. A bundle import or a
restore stores the files its items reference without marking them (an entry
already marked stays marked). A save checks, in its own write transaction,
that every stored attachment the request or dataset names and did not hold
when last saved is still stored, and is refused otherwise (attach the file
again), so a saved item never names content deleted in between. A duplicate
of a request may name the files that request holds even when one is no
longer stored.

The mark does not record which draft holds a file. Deleting a request (also
when its folder is deleted) or a dataset, or replacing a dataset's file,
therefore keeps a file a user attached within the grace period (below; a
mark without a time counts as recent until the cleanup at open records
one), even when nothing saved references it any more: a request or dataset
not saved yet may hold it, and the cleanup of files attached and never
saved decides it once the period is over. A file attached longer ago is
released once nothing saved references it; a draft that still has it
attached is then refused on save with "attach it again", and attaching the
file again stores it again.

Deleting a request decrypts only its own revisions, found by the request
they are filed under, and the reference check reads every object of those
kinds once for all the files the request held. An object there that does not
decrypt could reference any of them, so the delete then keeps every file it
held instead of failing. That object is logged as a warning naming its kind
and id (never its content), so the damaged row can be found and repaired or
deleted. Pins are re-applied to existing attachments, in one write
transaction, whenever a profile opens.

A workspace is deleted in the desktop app from the workspace picker
(**Delete this workspace…**, confirmed by typing its name; open sessions and
requests in flight in it are stopped first), or with
`anvil workspace delete <workspace> --confirm-delete` (its id, or its exact
name when no other workspace has that name, case ignored). Deleting a workspace deletes its items and, in the same write transaction,
releases every stored file they referenced that no item of another
workspace still references, except a file a user attached within the grace
period (below; a mark without a time counts as recent until the cleanup at
open records one): a request or dataset of another workspace not saved yet
may hold it, so the cleanup of files attached and never saved decides it
once the period is over. A file referenced by any saved item in any
workspace is never released.

### Cleanup when a profile opens

After the pins are re-applied, opening a profile runs a cleanup
(`App::clean_up_storage_if_due`) once a day at most
(`anvil_app::cleanup::CLEANUP_INTERVAL`, measured from the last pass;
`App::clean_up_storage` runs one at once):

- Revisions filed under a request that no longer exists are removed
  (builds before deletes removed a request's revisions left them behind;
  after the first pass, and unless a backup restores such a profile, there
  are none). A revision filed under no request is kept. The stored files
  only those revisions referenced are released, except one a user attached
  within the grace period: attaching it again restarts its wait.
- A file a user attached (`"user": true`) whose `"attached_at"` is older
  than the grace period, **30 days** (`anvil_app::cleanup::ATTACHMENT_GRACE`),
  is released if no saved item references it: it was attached to a request
  or dataset that was never saved. Attaching the same content again restarts
  the period, and a later save naming a released file is refused ("attach it
  again"). One that a saved item references loses its mark: from then on it
  is held like any other file, and later passes do not check it again.
- A mark with no `"attached_at"` (written before the time was recorded)
  counts as recent, so on its own it would never age. The first pass that
  sees one records its own time there (even a pass blocked by an object that
  does not decode), and the grace period runs from then.

Both use the same reference check as a delete. The pass reads what
references each file in a read transaction, which never takes the database
write lock, then removes and releases in a short write transaction only if
nothing was written to the database in between (by this connection, another
process or a checkpoint restore; `anvil_storage::store::ChangeMarker`).
Otherwise it reads again, up to three times, and then gives up until the
next pass. When an object does not decode, it could name any file, so the
pass removes and releases nothing (the orphaned revisions stay, and so keep
track of their files, until it is repaired or deleted); each such object is
logged as a warning by kind and id, and the pass reports them. A
cleanup that fails does not stop the profile opening; it is logged and runs
again at a later open.

The last pass is kept in the database's `meta` table (a plaintext note of
this device, never carried by a backup or export): when it ran, how many
revisions it removed and files it released, the kind and id of each object
that did not decode, and digests of the rows it read. `anvil storage-cleanup`
prints it (`--json` as JSON, `--now` runs a pass first). In the desktop,
Settings → Storage shows it on request (`storage_cleanup_last`), runs a pass
now (`storage_cleanup_now`) and lists the revisions that do not decode.

### Revisions that do not decode

A revision whose own sealed payload does not decode could name any stored
file. Deleting its request or workspace keeps it, so the record of those
files is not lost, and while it is left no cleanup releases anything.
`App::undecodable_revisions` lists such revisions by id, time written and
cause (the desktop's `storage_undecodable_revisions`, Settings → Storage →
Check storage):

- **Damaged** (`damaged`): the payload does not authenticate under the
  profile's key, neither under the schema 3 revision seal nor under the
  schema 1 seal that a revision the
  [schema 3 migration](#schema-versions-and-migration) left keeps, so no
  version of Anvil can read it, and it is never repaired in place.
  `App::remove_undecodable_revisions` removes damaged revisions
  (`storage_revisions_remove`, Remove or Remove all in Settings → Storage,
  confirmed in the backend's native dialog).
- **Unknown format** (`unknown_format`): the payload authenticates under
  either seal, so this profile wrote it, but this version cannot parse it,
  as with a revision a newer Anvil wrote, whatever its schema 3 envelope
  holds. It is kept: open the profile with that version. A removal that
  names one is refused.

A revision the schema 3 migration left that still authenticates and decodes
under the schema 1 seal is neither: it is not listed, and a removal that
names it is refused.

A removal first takes one checkpoint of the profile for the whole batch
(`checkpoints/…-before-removing-revisions.db`), which keeps the rows for a
manual restore, and is refused, before anything is asked or written, for a
revision that decodes, including one whose request does not (that request
is the object to repair or delete). Each revision is checked again in the
write transaction; one repaired meanwhile (by a checkpoint restore) is
kept. Checkpoints are not pruned automatically. The stored files only the
removed revisions may have named are released by a later cleanup.

## Plaintext at rest

`crates/anvil-app/tests/at_rest.rs` plants a distinct marker in a workspace
name, a request name, URL, header and body, a vault secret, a secret
variable, an attachment and a dataset, and sends the request (so the echoed
exchange lands in history). It then scans every file under the profile root
(database, `-wal`, `-shm` and journal side files, headers) and new files in
the system temp directory, as UTF-8 and UTF-16. No marker may appear, both
while the store is open and after it is closed. Anvil writes no crash
reports.
