# Threat model

Scope: the Anvil desktop app, the `anvil` CLI, the load worker and their local
data. Out of scope: the security of the APIs being tested, and malware already
running as the user inside an unlocked Anvil process (we do not claim protection
against it).

## Assets

1. Credentials: vault secrets, auth material (API keys, passwords, tokens, HMAC
   secrets, private keys, PKCS#12 bundles), OAuth tokens in memory.
2. Workspace data: URLs, headers, bodies, history, datasets — often sensitive.
3. The data-encryption key and its wrappings (passphrase, recovery key, keychain).
4. Integrity of diagnostics: users act on them; false *confirmed* attribution is
   a defect class of its own.
5. Other people's systems: Anvil can generate load; it must not do so by
   accident.

## Trust boundaries

| Boundary | Untrusted side | Controls |
|---|---|---|
| Network responses → app | Response bytes, headers, TLS peers, stream messages | Rendered as inert text/hex only; strict CSP (no remote script/frame/fetch); bounded buffering and decompression; typed parsing, with XML bounded before it is parsed; gRPC reflection enforces cumulative wire-plus-decoded byte and per-request message limits under its own absolute deadline; no response can call IPC or change settings |
| Imported files → app | Bundles, OpenAPI/WSDL/Postman/Insomnia/cURL/HAR, API-standards rulesets | Size, node, string-byte, reference and sample-generation limits; no external `$ref`/DTD fetching (XXE disabled); zip traversal/symlink/bomb checks; checksums; preview before apply; trust normalisation; nothing executes on import (scripts kept as inert notes). Spec imports into an existing workspace are sealed under an import root, and one whose environments would change where, or with what, a saved request that carries vault-backed authority connects is confirmed in the backend's own native dialog; bundle imports and restores seal this device's workload identity; writing into a stored workspace needs approval for the exact previewed file. See the import threats below. |
| Webview → Rust backend | A compromised renderer | Narrow typed commands; lock enforced in the backend; secrets returned only as references. Changes that weaken the profile's protection, removing damaged stored revisions, drafts that would use vault-backed authority elsewhere than their saved request (a draft whose response can start a gateway profile's vault-backed diagnostic lookup counts as carrying it: any protocol with an HTTP response head, that is every one but raw TCP and UDP without a MASQUE proxy, to a host of that profile, or through a MASQUE proxy there; the engine starts a lookup only when the request's own destination and the origin of the final response match the same profile, so a redirect from another origin cannot start one; a run step whose run values send it elsewhere than its saved request, or give it other connection settings, runs with no lookup; a lookup that trusts roots the request's TLS profile adds resolves the admin host with the system resolver and uses no proxy; an interactive session or an OAuth sign-in runs with no lookup at all), and persistence mutations (`request_create`, `request_save`, `request_move`, `folder_move`, `workspace_save`, `folder_save`, `environment_save`, `environment_delete` of the active environment, `folder_set_workspace_scope` isolating an import root again, `spec_import` into an existing workspace, `spec_reimport_apply`, `drift_reimport_apply`, `tls_profile_save`, `proxy_profile_save`, `integration_save`, and app default connection settings) that establish or alter a vault-authority binding (each compared under every environment a request can be sent with and with no environment, which an environment that defines none of its variables also resolves; a new environment compared with what each request resolves with the active environment and with none; for a move: the variables, auth, DNS overrides, TLS and proxy profiles and gateway lookups of each request it moves; for a delete of the active environment, an isolation or a reimport: what each saved request resolves once it is applied, a reimport's added requests included unless a saved request already has the same binding; for an import into an existing workspace: what each saved request resolves with each environment it adds; such a dialog lists every new or changed destination (one a request newly carries such authority to, or whose origin, Host authority, MASQUE route or OAuth endpoints differ or are not known before sending) once with the number of requests going there, requests to one origin with another Host authority, MASQUE route or OAuth endpoints counting as another destination, counts the requests that keep their destinations in one line, names each distinct change to how any affected request connects (proxy, DNS overrides, DNS resolver, TLS profile including a server name override, credential forwarding on a cross-origin redirect), a `request_create` or `request_save` dialog naming with each destination the environments that send the request there, and a change reaching more than 12 new or changed destinations, or more than 24 different connection changes, is refused; for `integration_save`: a Ferrum gateway diagnostic lookup that would send a vault secret, or a credential template, to a new or changed admin URL, for other frontend hosts or for another namespace; the dialog names the admin URL as its full parsed `scheme://host:port` and path, the secret by its stored label, each host whole and the namespace, and such a lookup whose admin URL does not parse or has a query is refused) — including creating a request outside an isolated import root where it would gain workspace-scope vault authority — need a confirmation in the backend's own native dialog (see Local data and the app). A desktop collection or load run (`run_start`, `load_run_start`) asks in that dialog before it sends anything when a name its dataset columns or response extractions supply can change the binding of a request that carries vault authority (checked on the frozen contexts the run sends, by giving every such name a stand-in value; a request whose destination is not known before sending, or that sees more than 64 run values, or that the run's check reaches after working out 4,096 bindings, counts whenever it sees one), naming those requests by today's destination and the names that can change it; a run reaching more than 12 destinations that way is refused, and the CLI runner has no such dialog. File access only through the backend's own native dialogs: file commands take an opaque, purpose-bound grant instead of a path (grants expire and are revoked on lock, a choice in progress when the app locks grants nothing, and a read is refused if the file or a folder on its path was replaced; grant reads and exports and linked-file reads walk the chosen path one folder at a time without following a link at any of them, on macOS with a single open that refuses a link at any folder (macOS 11 and later), and an export is refused if its folder was replaced; on Windows and on Unix other than Linux and macOS every folder on the path must be one Anvil can list). A request spec from the webview may not name a linked local file (a linked path is written into a saved request or dataset only by a relocation, from the backend's own dialog), and a JWT-SVID token file is read only if it was bound in the vault through the dialog. Capability allowlist (`capabilities/default.json`): no dialog permission at all (no open, save, message or ask dialog) and no filesystem plugin, so every native dialog is the backend's own; the webview asks its own confirmations inside the window. |
| Anvil → destinations | User mistakes, redirects | TLS verification on by default; bypass scoped to a profile with persistent warnings; client certs bound to hosts; credentials stripped on cross-origin redirects; load runs need explicit acknowledgement; imported plans untrusted |
| Disk | Other local users, backups, forensic reads | Everything sealed with AEAD; key wrapping with Argon2id or OS keychain; leak audit covers WAL/journal/blobs |
| Worker process | — | Job over stdin (not argv/env); only referenced secrets; killed when the controller drops it and cancels itself when its parent goes away (stdin EOF); no inherited UI state |
| Remote diagnostics text | Server-authored explanations | Never used as instructions; findings come from local rules and catalog wording only |

## Threats and mitigations (STRIDE-style highlights)

### Diagnostics

- **Spoofed gateway markers** (a backend injects `X-Gateway-Error`): markers
  only count for declared gateways and are capped at *likely*; the lab tests
  lookalikes. After redirects, attribution comes from the origin that
  produced the final response (its own profile and TLS requirement), never
  the original request's. See [diagnostics.md](diagnostics.md).
- **Spoofed or replayed diagnostic references** (G01): `X-Ferrum-Diagnostic-Ref`
  alone is never evidence. Anvil looks a reference up only for a declared
  gateway with a configured lookup, never for a malformed one, and uses the
  record only when it is complete (every key the schema requires) and binds
  to the response: reference and replica, status, token, a known protocol,
  namespace, and a creation time inside the recorded attempt's window (five
  minutes of clock difference allowed; a later re-lookup does not widen it).
  `confirmed` additionally needs both the request and the lookup over
  verified TLS or a direct loopback connection, and an error class from the
  pinned vocabulary.
- **Loopback.** A connection is "direct loopback" when its connected peer is
  in 127.0.0.0/8 or is ::1, and it ran through no proxy and no tunnel.
  Anything listening on this computer counts as local, including a port
  forward (`ssh -L`, `kubectl port-forward`): the forward's own transport
  carries the rest of the path, and anyone able to listen on this computer's
  loopback is outside this threat model.
- **Where a lookup may go.** The lookup is refused before anything is sent
  unless its admin URL is `https` (always verified: the request's TLS
  profile contributes only trust roots, never a verification bypass, SNI
  override, SPIFFE expectation or client identity), or plain `http` to a
  loopback address literal (127.0.0.0/8 or ::1, not a host name), which never
  goes through a proxy. Only an `https` lookup may cross the request's
  forward proxy, its TLS verified end to end. Redirects from the admin
  listener are never followed. Each lookup is bounded on its own (connect
  2 s, total 5 s including one retry, or the request's shorter timeouts).
- **Lookup credential exposure** (G01): the lookup token is a vault secret or
  template, sent only to the configured admin listener, added to the
  execution's redactor, never logged or recorded, and never given to load
  workers. A bundle import drops every gateway profile's lookup (with a
  warning), so a shared bundle cannot point this device's token, resolved
  from its own variables, at a listener of the bundle's choosing. A full
  backup restore keeps the stored lookup but, since a passphrase proves
  nothing about who made the backup, every workspace it writes into is
  sealed (the same device-local seal as this device's workload identity):
  its requests get no lookup, and their records say "diagnostic lookup
  paused", until the user allows the workspace on this device (Allow on this
  device in its settings, or `anvil workspace allow-device-identity`). A
  bundle import seals its workspaces the same way. An imported profile that covers the hosts
  of an existing one is reported at import, and every record names the
  profile used when several match. Users are told to mint a dedicated
  `viewer`-role token with only `diagnostics:read` and an `ns` claim.

### gRPC responses

- Server reflection retains at most one response message per request and
  applies the configured cumulative budget to wire and decoded bytes across
  all reflection requests. Its own 30-second absolute deadline is shortened
  by the call's total deadline, including for interactive sessions, so a peer
  cannot extend the attempt by continuing to send data.
- The decoded form of a protobuf message can be hundreds of times its wire
  form, so it has a limit of its own next to the byte limits. Anvil estimates
  it from the wire form before it decodes: at most 256 MiB and 100 levels of
  nesting for one received message, `google.protobuf.Any` payloads included
  (a larger one is shown as hex with a note), and at most 256 MiB and 5,000
  files for the descriptors of one schema, whether server reflection or a
  `FileDescriptorSet` supplies them (a larger one is refused).
- gRPC-Web trailer values are untrusted UTF-8. Percent escapes are decoded
  from bytes, and malformed escapes are preserved without slicing UTF-8 at
  arbitrary offsets.

### JSON responses

- **A body or a path that multiplies JSONPath work:** a path with several `..`
  (from an imported request) can select far more values than a small, deeply
  nested body has, and nested values selected by one `..` can each hold the
  same large text. JSONPath assertions, extractions and the `given` of a
  linter rule use one evaluator (`anvil_contract::json_path`) that keeps no
  list between segments and charges each value it looks at, inside filters
  too, and the text it compares to a budget. The number of selected values,
  the size of several values as JSON, the length and nesting of a path and
  the compiled size of a regular expression are limited as well
  ([runner.md](runner.md#jsonpath-limits)). Over a limit the assertion or
  extraction fails with an error that names it, and a linter rule reports a
  finding and leaves the report `incomplete`.

### XML responses and bodies

- **XML that multiplies parser work** (GHSA-mvjp-hhjj-mh63): the XML parser
  compares each attribute with every earlier one on its element (names and
  full namespace URIs). For each element that declares a namespace it copies
  the n namespaces in scope and checks each against those already copied
  (about n²/2 prefix comparisons, so a nested chain of n declarations costs
  about n³/6). It looks every element and prefixed attribute name up among
  the namespaces in scope. Its node limit counts none of this. Wherever Anvil
  parses XML (WSDL imports, request body lint, XPath assertions and
  extractions, SOAP fault detection in diagnostics, WS-Security header
  insertion), one shared, quote-, comment- and CDATA-aware scan
  (`anvil-xml-limits`) runs first, with limits chosen for that site's input.
  It counts the `xmlns` declarations, the attributes of each element and the
  attribute pairs of the document. It follows the open elements to bound the
  declarations in scope of any element and the sum of their squares over the
  declaring elements. It also bounds the length of attribute names, namespace
  prefixes and namespace URIs. Siblings that declare the same prefix again
  each cost only their own small scope. Every site parses with DTDs refused,
  which the scan relies on, and with a node limit. Over a limit, nothing is
  parsed:
  - lint returns `refused` ("too complex to lint safely"), which a send
    treats like a lint error;
  - an XPath assertion or extraction fails ("XML too complex to evaluate
    safely");
  - a SOAP envelope in a response is not inspected for a fault, its
    application outcome is `not_evaluated` and a `partial_visibility`
    warning says why (XML whose root is not an `Envelope` cannot carry a
    fault and is not parsed for one). The same holds for an envelope over
    256 KiB, which is not parsed at all, and for the 2xx response of a SOAP,
    GraphQL or MCP request whose complete body is over 256 KiB, so a fault
    after a large payload is never read as a success;
  - WS-Security refuses the envelope.

  The remaining work is bounded in proportion to those limits, not proven
  linear.

### Requests and redirects

- **Credential leakage via redirects or logs:** cross-origin credential
  stripping; redaction by name and by exact secret value across records,
  history, reports, exports and support bundles; a warning for keys in query
  strings; an export extracts a URL field whose query or fragment holds a
  literal value under a credential name whole (see the export bundle entry
  below).
  - Headers, query parameters, form fields and gRPC metadata the user marks
    sensitive are redacted by name and by value, in the effective-request
    preview as in records and history.
  - A credential header (`Authorization`, `Cookie`, `Set-Cookie`, ...) keeps
    only the parts that describe its credential: the scheme word, cookie
    names and `Set-Cookie` attributes. Those are scrubbed of every known
    secret value as well, so a server that echoes a credential it received
    into a cookie name, a cookie attribute or an authorization scheme does
    not get it into records, history or exports.
  - Header and trailer names, and the `Content-Type`, `Content-Encoding` and
    decoding detail the record keeps beside the body, are scrubbed of every
    known secret value too: a server can reflect a credential into any
    response metadata, not only header values. Header names and content
    codings are compared ignoring ASCII case (protocols lowercase them), and
    so are the warnings, assertion messages, findings and summary that can
    quote them (including assertion labels and observed values). Overlapping
    secrets are covered in full, including ones spanning media-type parameters.
    Known media types and codings have no exemption. The engine and runner
    share the same metadata scrubber, so sensitive extractions also cover
    response metadata, protocol statuses and tunnel headers before history.
    Operational consumers use response metadata held only in memory before
    redaction: MCP still parses event streams and the runner still distinguishes
    an identity body from encoded bytes. This copy is never serialized and its
    debug view omits the media type. Historical drift treats a redacted media
    essence as unknown and reports checks limited by redacted metadata; it
    never suggests documenting the redaction marker as a media type. Redacted
    header or query names also cannot prove that a required name was absent.
    A redacted method, server or path likewise makes routing evidence unavailable.
    A coding redacted from history cannot be recovered for later decompression (the raw
    capture remains viewable). The request's header names and `Content-Type`
    are scrubbed in records and previews. Reason phrases are scrubbed in every
    persisted copy, as are session ids learned during MCP initialization.
    Request methods and host copies in TLS identity/certificate observations,
    tunnel endpoints and previews use the same ASCII-insensitive policy.
    Proxy labels and PROXY-protocol text and hex observations are scrubbed
    again when a run learns new secrets, including opaque TLV payloads.
    Structured URL and cookie checks also compare percent-decoded values
    ignoring ASCII case, including noncanonical and repeated encoding.
    A raw secret crossing URL delimiters withholds the path and query (or
    the whole structured header) so masking one part cannot expose another.
  - Every credential an auth profile sends is a known secret, including a
    WS-Security SAML assertion (as stored and as embedded, trimmed), a
    PasswordText password in the XML-escaped form it is sent in, and a
    PasswordDigest UsernameToken's digest and nonce (together they can be
    replayed against a service that keeps no nonce cache or Timestamp
    limit), so neither the effective-request preview of the body it
    rewrites nor the record shows them. A WS-Security X.509 signing key (PEM,
    or a PKCS#12 bundle and its password) is registered the same way (a PEM
    key before it is parsed); it is resolved from the vault per send, parsed by AWS-LC
    into a key that is never formatted (its `Debug` shows only the
    algorithm and certificate hash), and refusals are fixed sentences that
    never quote PEM or DER bytes. Only the certificate, the signature value
    and the digests reach the wire or the record.
  - URL path segments, query names and values, and fragments are compared
    after percent-decoding, and a component that hides a secret is replaced
    whole, so no reversible encoding of it is kept. A URL that still reveals
    one once decoded keeps only its scheme and authority. Userinfo is always
    replaced, in scheme-relative URLs (`//user:pw@host`) too.
  - In a JSON body, message or variables object shown by the
    effective-request preview, a secret is replaced in the text as it is
    written, before it is decoded: a value that is part of a number, an
    escape sequence or the structure is replaced with the whole tokens it
    touches, and a body that is then no longer JSON is withheld. The host and
    port a URL was parsed to are known secrets too when a secret variable is
    part of them and parsing rewrote it (an integer IPv4 host, for example).
    A parser's error message that still quotes four or more consecutive
    characters of a secret is replaced by a fixed sentence.
  - URLs inside headers (`Location`, `Content-Location`, `Referer`, `Link`
    targets and `anchor` parameters, the `Refresh` target) and URL-valued
    diagnostic evidence (the authorization endpoint of a login redirect, also
    where the explanation quotes it) get the same URL redaction.
  - A collection run drops a content-encoded response body it cannot check
    for sensitive run values.
  - Session transcript previews (text and hex), SSE event ids and types, and
    the effective-request body preview are redacted before they are cut to
    their display size, over the text up to 64 KiB past the cut. A secret
    that crosses the cut is replaced whole, and the preview ends with the
    redaction marker where it starts, so a peer that echoes a credential
    cannot align it to leave most of it in the record. A secret form longer
    than 64 KiB that crosses a cut is not covered. The stored record redacts
    the transcript again with the record's redactor, but it sees only the
    previews already cut: a secret the live redactor did not yet know when
    the entry was recorded is caught when it lies wholly inside the preview,
    and keeps its prefix when it crosses the cut. The SSE last event id,
    which every event of a stream shares, is redacted once per connection
    attempt with what the live redactor knows then, so a reconnection's
    fresh credentials are caught in it too. An OAuth issuer's
    `error_description` has the token request's own credentials (client
    secret, refresh token, authorization code and PKCE verifier), raw or
    percent-encoded as a URL component or a form value, replaced before it
    is cut to 200 characters. The excerpts a diagnostic finding quotes from
    a response (a JSON `error`, a GraphQL or SOAP fault message, a tunnel
    refusal body, a Ferrum Edge body signature) are redacted with the
    record's redactor before they are cut to 160–300 characters, the same
    way. An HBONE refusal body is captured up to 64 KiB past its 8 KiB
    bound, and the record redacts it before cutting it to the bound. A
    malformed gRPC-Web trailer line quoted in a failure is redacted with the
    live redactor before it is cut to 64 characters.
- **Redirect hops:** every hop is evaluated for its own target. Unless
  `redirects.forward_credentials_cross_origin` is on, once a redirect leaves
  the request's origin (scheme, host or port):
  - configured headers that carry credentials are dropped for the rest of the
    chain: known credential names (`Authorization`, a manual `Cookie` header,
    `X-API-Key`, names containing `token`, `secret`, `auth`, … or ending in
    `-key` / `_key`), headers marked sensitive, and headers whose value holds
    a secret variable. The prepared request notes the names (never the
    values) of the headers withheld;
  - auth (headers, API-key query parameters and API-key cookies) is no longer
    applied;
  - a redirect that would resend a body to another origin is not followed
    when preparing the body substituted a secret variable or included a
    URL-encoded or multipart text form field marked sensitive or named as a
    credential, literal value or not. A raw body whose media type is
    `application/x-www-form-urlencoded` is judged by its decoded names in the
    same way, under the current redaction names. JSON, GraphQL, XML, SOAP and
    other raw bodies have no field notion and are covered only when they
    contain an explicitly sensitive value (or a resolved secret value detected
    byte for byte). This applies to 301/302 redirects that keep the body, such
    as for PUT, PATCH and DELETE.

  A redirect that is not followed for this reason, because its hop's
  proxy route, TLS settings or request cannot be prepared, because the
  request's redirect limit is reached (a loop, or a longer chain), or
  because its `Location` is not an http(s) URL, stays the final response,
  and the outcome says so: a `redirect_not_followed` warning gives the reason
  in fixed words (a body holding a secret, the proxy route, the TLS
  settings, the hop's request, the redirect limit or the `Location`) and
  the redirect's status, never its target or a preparation
  error, which can hold a value no redaction knows; those stay in the
  prepared request's notes (`anvil send` prints the warning, the desktop
  shows it with the response), the application outcome is `not_evaluated` rather than a
  success, and a collection-runner step records a failed application
  dimension with that reason as its message (so it fails the step under the
  default `FailOn`, which counts application failures).

  The workspace cookie jar is separate: on each hop it sends the stored
  cookies that match that hop's target under cookie rules, which do not
  separate ports (nor schemes, for cookies without `Secure`). A `Set-Cookie`
  whose name contains a known request secret is refused by the jar, including
  names that contain a percent-encoded form of the secret. A `Set-Cookie`
  whose `Domain` is a public suffix (`com`, `co.uk`, a private-section
  suffix such as `github.io`; from the Public Suffix List compiled into
  Anvil) is not stored, so one site cannot set a cookie that the jar sends
  to unrelated sites under that suffix. Unknown single-label domains such as
  `internal`, `lan` and `corp` are also refused unless one is the responding
  host itself; in either case the cookie is kept for that host only. The TLS
  client identity is never presented to another origin unless a TLS profile is bound
  to it, whatever the redirect policy. TLS settings are prepared for each
  hop's target, and a hop whose route or TLS settings cannot be prepared is
  not followed.

  SSE and WebSocket handshakes and gRPC calls use the same jar, with the
  same rules and workspace isolation (a `ws://` or `grpc://` URL counts as
  `http://`, `wss://` or `grpcs://` as `https://`). A handshake's (or a gRPC
  call's) `Set-Cookie` is stored when the session ends, and not at all when
  the profile was locked or the session's workspace deleted since the
  session started (the same fences as for HTTP responses, below).
- **Redirects and NO_PROXY:** the proxy route is decided for each hop's host
  and port. A redirect from a NO_PROXY host to any other host goes through
  the proxy, and a redirect to a NO_PROXY host goes direct, so a server can
  only move a request onto or off the proxy within the NO_PROXY list the user
  configured. Each attempt records its own route; the record's proxy and TLS
  summary describe the hop that produced the final response.
- **Replay by the client itself:** HMAC nonce, DPoP proof and JWT regenerated
  per send; no automatic retry of possibly-processed non-idempotent requests.
- **Replay of 0-RTT early data by the network:** data sent before a TLS 1.3 /
  QUIC handshake completes can be captured and replayed to the server by
  anyone on the path (RFC 8446 §8). Early data is off by default and opt-in
  per settings layer. Only GET, HEAD, OPTIONS and explicitly listed
  idempotent methods (PUT, DELETE, TRACE) are sent as early data; a policy
  listing any other method is refused before traffic. Imports turn the opt-in
  off and load runs refuse it. An accepted early request carries a finding
  that says it could be replayed. The retry after `425 Too Early` happens
  once, after the handshake, only for eligible requests.
- **Session tickets:** the tickets early data needs are secrets that let the
  holder resume a session. They are kept in memory only, per workspace,
  transport, host and port, TLS profile and client identity, never persisted
  or exported, and dropped with pooled connections and OAuth tokens when the
  vault locks. A connection of an execution that began before the lock keeps
  none of the tickets it receives afterwards. Outside the early-data opt-in
  no ticket and no TLS 1.2 session is kept at all (such a connection could
  never resume one): only the key-exchange group each server chose.
- **Hostile HTTP/3 responses:** the server (or MASQUE proxy) chooses frame
  sizes and when the stream ends. Every HTTP/3 connection advertises
  `max_response_header_bytes` as `SETTINGS_MAX_FIELD_SECTION_SIZE`; a HEADERS
  frame (headers or trailers) that declares more is refused before it is
  buffered, and a decoded field section over it before any of it is kept
  (`response_headers_too_large`; only that stream is stopped). Other frames
  with a payload are bounded too (64 KiB on the control stream), and an
  unknown frame over the bound is skipped unbuffered. The total deadline,
  the body idle deadline and cancellation end a response in every phase,
  including a body sent slowly past `total_ms` and trailers after which the
  stream never ends; Anvil then stops the stream rather than wait for the
  peer.
- **Hostile or stalled session peers:** a WebSocket, SSE, raw TCP/TLS,
  UDP/DTLS, HBONE or MASQUE peer cannot make a session hold unbounded
  memory or outlive its cancellation and deadlines.
  - Every transcript entry is bounded (a 2 KiB preview, 256 bytes of SSE
    event id and type), so the retained history is bounded however large the
    messages are. The SSE parser refuses an `id:` or `event:` value over
    4 KiB as a local limit, shares one last-event-id buffer across events
    instead of copying it into each, and parses a chunk only until
    `max_events` events are in hand.
  - What a MASQUE tunnel drops (capsules of unknown types, unregistered
    context IDs, other streams' datagrams) is noted once per kind with the
    first number seen, and the rest is only counted. Capsules are decoded one
    at a time as the session takes them. A DTLS session keeps at most 16
    different notes about datagrams its path did not send as asked.
  - Once a session is open, these writes are raced against cancellation
    and the deadline that applies to them (the total deadline for
    automation, the DTLS handshake deadline, the raw TCP write deadline):
    WebSocket scripted messages, interactive commands and the Pong flush;
    raw TCP scripted and interactive payloads and half-closes; DTLS
    handshake flights and datagrams over UDP, HBONE and MASQUE; HBONE and
    MASQUE datagrams waiting for flow-control credit. The Close frames and
    `close_notify` a session sends have their own bound: the WebSocket close
    wait for a graceful close, 250 ms at cancel and at the total deadline
    (500 ms after a protocol error), 250 ms for the raw TCP shutdown. Writes
    before the session opens (the handshake request) are bounded by the
    connection and handshake timeouts; gRPC streams are outside this list.
  - An interrupted write may have left a partial frame, so nothing is
    written after it: raw TCP writes no TLS `close_notify` and resets the
    connection (`SO_LINGER` 0: the OS sends RST, not FIN, so the peer cannot
    read a cut payload as complete), WebSocket over HTTP/3 resets its stream
    (`H3_REQUEST_CANCELLED`), including when the Close frame after a peer's
    protocol violation is not written in time, WebSocket over HTTP/1.1 or
    HTTP/2 resets its dedicated TCP connection the same way as raw TCP, and
    DTLS inside an HBONE or MASQUE tunnel resets the tunnel. A DTLS tunnel is
    reset only when a record was being sent at that moment; a session
    canceled or timed out while waiting for the peer finishes it cleanly.
    Plain UDP over MASQUE still resets its tunnel on every cancel (and on
    an interrupted capsule send), and plain UDP over HBONE on every cancel
    and total timeout, whether or not a send was pending. A raw TCP payload
    that was partly written is reported as possibly dispatched. Through a
    forward proxy a TCP reset reaches the proxy, not the destination.
  - Interactive sessions have no total deadline: cancel (or a profile lock)
    is what ends them. The session handle bounds that too: a session task
    still running 5 s after its cancel is aborted (this is what ends a gRPC
    stream whose send stalled, as gRPC writes are not raced against the
    cancel), and dropping the handle cancels the session and aborts its
    task. An aborted task is dropped at its next await point, together with
    its connection.
  - The desktop window shows a session's messages in batches, and gets the
    next batch only after it has drawn the last. Meanwhile the newest 5,000
    messages wait, at most 4 MiB of text, and older ones are counted and left
    out, so a peer that sends faster than the window draws does not fill the
    window's event queue. The console keeps the newest 5,000 messages, draws
    500 rows at a time and shows how many were left out. Abort and the end of
    a session do not wait for the messages before them.
- **Accidental load against third parties:** explicit preflight
  acknowledgement, destination list, imported plans untrusted, bounded
  arrivals and abort rules.
- **A load target inflating the run's metrics:** every aggregate a load
  worker keeps from responses is bounded, whatever the target answers:
  failure categories and their examples, destinations, protocols, timeline
  buckets, and gRPC status counts, where every `grpc-status` outside 0–16
  shares one bucket. Dataset parsing is bounded too: JSON rows are read one
  at a time, with at most 100,000 rows in a collection run, 256 columns,
  4,194,304 matrix cells and 1 MiB of raw JSON text per cell. The source is
  capped at 16 MiB for a collection dataset and 64 MiB for a load dataset;
  limits are checked before the stored matrix grows beyond its budget.

### Imports, bundles and backups

The mechanics are in [import.md](import.md#persisting-an-import-anvil-app)
and [storage-and-recovery.md](storage-and-recovery.md#export-and-import).

- **Hostile ruleset or spec given to the linter:** a ruleset is data, never
  code: rules name built-in functions only, regular expressions (in rules
  and in schema patterns) use the linear-time `regex` crate with a size
  limit, `extends` names built-in rulesets only and nothing is fetched or
  read; specs are parsed under the import bounds plus a member-name budget,
  `$ref` resolution is internal and depth-capped, and every walk is linear,
  except that of a rule's JSONPath, which has a budget for the whole lint
  ([contract.md](contract.md#guarantees)). Text output escapes control
  characters and breaks workflow-command introducers (`::` as `:\:`, `##[`
  as `#\#[`), so a spec cannot inject CI workflow commands or terminal
  escape sequences.
  Custom JSON Schema functions share the reference, size and scan limits
  used for OpenAPI example and drift checks. Non-structural applicators in a
  recursive region (composition, conditions, negation, dependencies,
  overlapping property patterns, `contains`), `unevaluatedProperties` and
  `unevaluatedItems` are refused before validation because the validator's
  eager error collection and annotation tracking can amplify work. A
  nullable reference is the one union accepted there; detailed errors under
  it are limited by instance depth, since each failed level copies its
  nested errors. Per-instance text, name and `uniqueItems` work is charged
  where each keyword applies when whole-instance estimates are too coarse.
  Recursion together with `uniqueItems` always triggers per-application
  accounting, charging descendant subtrees at every array level against
  the 4-million-unit uniqueness budget.
  Reference-expanded costs include text bytes and scalar members because
  errors may clone large subschemas for every reference. Structural cycles
  apply one subschema per nested value and are charged for a complete lap,
  and depth limits use longest reference paths.
  Inline `not` nesting charges overlapping retained child-schema copies,
  including their literal/annotation payloads.
  Compiler preflight also caps retained schema locations, property-pattern
  and union-analysis Cartesian products (including long required-name bytes
  hashed against property maps), distinct compiled regexes and their aggregate
  translation work, and
  invalid nested legacy-dependency payload copies. It rejects malformed
  string arrays before metaschema uniqueness checks. Instance preflight caps
  schema traversal, quadratic regex-format parsing of values and object keys,
  and unique-item comparisons. Invalid values use a bounded
  generic mismatch when eager error contexts might copy too much schema or
  instance data, including cached reference-path prefixes; values over the
  validation-work cap are explicitly unchecked.
  Scope changes that would make references differ from measurement are refused;
  literal data and unknown annotations do not expand references. Refused
  schemas are reported as unchecked, or as a ruleset load error.
  A finding holds excerpts: what a rule's `message` inserts, the reason of a
  function and the whole message are cut at a fixed length, the texts of a
  rule have a maximum length, and the findings collected for a report have a
  limit in number and in bytes.
- **Contract drift leaking response data:** drift reads response bodies
  from encrypted history (only when the history policy keeps them) to check
  them against the description. Findings name places, types and
  constraints, never body values; suggested schemas keep only the shape of
  what was seen, and an observed value enters a suggestion only as a short
  enum token (`[A-Za-z0-9_.-]`, up to 64 characters, 20 per enum). URLs
  carry data too: an undeclared path keeps only short lower-case words
  (ids, emails and tokens become parameters), observed paths are not kept,
  keys of map-like objects are `*`, and property or query names that look
  like values are left out. These are heuristics: a value that looks like a
  word (a lower-case username or tenant slug in a path, a short token with
  few digits as a key) can still appear, and the origin of a request to an
  undeclared server is shown. Parsed bodies are capped at 32 MiB and
  1,000,000 JSON values per analysis. A revision is written only to a file the user picks in the save
  dialog, or reimported after a preview whose digest must still match.
- **Malicious bundle trying to enable insecure settings:** import
  normalisation (TLS bypass, plain-HTTP marker trust, credential forwarding,
  0-RTT early data, scenario/plan trust) with warnings in the
  preview.
- **Imported collection using the destination's credentials:** a spec import
  into an existing workspace lands under an import root that carries the
  source's own auth, variables and settings (explicitly "no auth" when it has
  none). Until the user opens the root to the workspace on this device, its
  requests never resolve the destination's variables, auth or environments;
  never see run values extracted outside the root or the dataset row (and
  values they extract stay inside it); never present this device's JWT-SVID
  (Workload API or token file); and are refused a TLS profile whose client
  identity (certificate or X.509-SVID) is bound to no host, including the
  proxy's. Opening a root (`App::set_import_root_workspace_scope`, the
  desktop's **Workspace scope** tab after a confirmation) is never imported.
  TLS trust
  settings and proxies selected by the destination still apply, and a client
  identity bound to hosts is presented only to those hosts. Cookies and
  cached OAuth tokens are per workspace, not per import root; cookies follow
  host rules, and imported OAuth profiles are cached apart from the
  workspace's own.
- **Imported bundle using this device's workload identity:** a bundle import
  or full-backup restore seals every workspace it writes into, on this device
  only and whatever the conflict policy. Its requests are refused a JWT-SVID
  from the Workload API or a token file, and a TLS profile (the request's own
  or its proxy's) presenting an X.509-SVID from the Workload API, until the
  user lifts the seal on this device. Seals are never exported or backed up.
  See [identity.md](identity.md#8-target-api-workload-identity-the-spiffe-workload-api).
- **Imported reference to a local file:** a linked local file
  (`AttachmentRef::LinkedFile`) names a path on the machine that made it. On
  any other device, and on this one until that exact file is bound in the
  native dialog (`file_choose`, purpose `linked_file`) for the request or
  dataset that names it, that request, gRPC schema or dataset is refused
  before anything is read or sent. The desktop offers **Choose file…** (or
  **Rebind…**) beside each linked file and shows whether it is bound; the
  backend binds only the exact file the request or dataset names, and its
  status query (`linked_file_status`) reads no file and never looks at a
  path that was not chosen.
  - A binding (`anvil_app::linked_files`) covers one request or dataset and
    one path, so a later import naming the same path cannot use it, and a
    bundle import drops the bindings of every request and dataset it
    overwrites.
  - Bindings live in the vault, are never exported and cannot be created by
    an import. The bundle import preview lists every linked file the bundle
    names.
  - The CLI cannot bind a linked file, but it reads one bound in the desktop
    when it runs that saved request or dataset from the same profile. A load
    run reads each bound file once, in the app, and hands the worker the
    bytes: the worker never opens a local path.
  - A reference whose file is now elsewhere on this device is repointed only
    with the user's pick in the native dialog (`file_choose`, purpose
    `linked_file_relocate`, for one request or dataset and the path it
    names). The webview names only which reference to repoint, never the new
    path, and that old path is never looked at on disk. The picked file must
    be a regular file, and its canonical path replaces the old one in that
    request or dataset only, in one transaction that also moves its binding.
    Other requests or datasets naming the old path stay unbound. A dialog
    open when the app locks, or another profile opens, relocates nothing.
  - **Privacy:** a relocated path is a path on this device, and it is saved
    in the request or dataset, so a later export carries it (as it carries
    any linked path, in every export mode). The export preview warns that
    requests or datasets name linked local files and lists each one with
    its path and the request or dataset that names it, as the receiving
    device's import preview does. Attach a copy instead to keep a local
    path out of a bundle.
- **Small spec or collection that expands during preview:** the expansions
  known to multiply work after parsing are charged before they run, against
  the import limits in [import.md](import.md#trust-and-safety-policy).
  JSON/YAML parsing charges nodes and the string bytes it keeps (YAML aliases
  included). OpenAPI `allOf` merging charges the payload budget and the
  `$ref` depth, and copied examples, defaults and merged schemas share a byte
  budget for the whole import, as do the pointers, members, `required`
  names, types, alternatives and `enum`/`const` values a sample reads on each
  visit, the comparisons an `allOf` merge makes and the `null`s a sample
  inserts for required names. Text copied into the imported objects (names,
  keys, descriptions, actions, server variables, and every operation or
  security scheme each time it is imported) has a budget of its own, and the
  report keeps a bounded number of findings with clipped pointers. WSDL
  envelopes charge the schema nodes they look at and the bytes they generate
  (per envelope and per import) and cut recursive groups; bindings are
  indexed once and each port only looks its binding up, and before the XML
  parser runs, `xmlns` declarations, the attributes of every element and
  the attribute pairs of the document are counted, and attribute names,
  namespace prefixes and namespace URIs are bounded in length. An Insomnia v4 export with a repeated workspace, group or
  environment id is refused, and each resource is walked once. These are
  budgets, not a proof that every code path is linear: a preview can still
  take time and memory proportional to those limits.
- **Altering an encrypted bundle:** the vault is sealed with associated data
  covering the format version and the SHA-256 of every other entry
  (manifest, `workspace/objects.json`, each attachment, the history). Any
  change, addition or removal fails the vault's authentication before
  anything is restored or written; recomputing `checksums.json` does not help
  (checksums only detect corruption). Each literal is restored only to the
  field the export recorded, and only while it still holds its placeholder.
  Encrypted bundles of format 1 (earlier builds), which bound nothing else,
  are refused. A bundle whose mode and vault disagree is refused. Stripping
  the vault and relabelling the manifest yields a share-safe bundle from
  which nothing secret is restored, and a passphrase given for a share-safe
  bundle is refused.
- **Reading an encrypted bundle:** only the vault is encrypted. The objects
  (names, URLs, header and body text), attachments and history are ordinary
  zip entries that anyone holding the file can read, in either mode. Secrets
  and sensitive literals never appear in them, but credentials typed into
  free text (a body) are only warned about on export, except in URL-encoded
  form text, where values under a credential name are extracted. Nor does a plain
  digest of text the bundle leaves out: a revision's digest and an import
  link's are zero when they are not of the spec the bundle carries, and a
  history record has no digest of the body it sent. A URL field whose
  userinfo holds a credential, or whose query or fragment holds a literal
  value under a credential name (`?api_key=…`, or literal text after a
  template whose value may supply a `?`, `#`, `&` or `=`), is extracted whole, and when
  a caller of `anvil-app` includes history (the app and the CLI never do), such a URL in a history record (a structured URL
  field, a URL-valued header such as a relative `Location`, a `Link`
  target or `anchor`, or a `Refresh` URL, or a diagnostic finding's URL
  evidence, judged whole, or a URL in its text) is withheld (`‹redacted›`) in either mode. A sensitive
  literal is a field marked sensitive or one under any name the engine, the
  importer, the OAuth token request or the user's extra redaction names
  treat as a credential
  (`anvil_domain::credential_names::is_export_secret_name`; see
  storage-and-recovery.md). Full backups are
  encrypted as a whole.
- **Bundle key-derivation costs:** the Argon2id costs in a bundle manifest or
  backup header are read before anything authenticates, so costs outside the
  [documented bounds](storage-and-recovery.md#key-derivation-bounds) are
  refused before any derivation.
- **Bundle identities:** bundle secrets and every workspace-scoped object must
  belong to a workspace in the bundle, references between objects must stay
  within their workspace, and object ids must be unique. A Duplicate import
  gives every object, revision and secret a new id. A Replace import never
  overwrites or re-owns a secret that a workspace outside the bundle owns,
  nor overwrites an object stored in another workspace; it is refused
  instead.
- **Attachments named without their bytes:** stored attachments are found by
  content hash alone, so a reference whose bytes a bundle or backup does not
  carry would resolve to content already stored here, possibly another
  workspace's. Such a file is refused when content with that hash is stored
  here. Otherwise it is accepted, and the preview and report name each
  request or dataset that will fail until its file is attached again (the
  reference is legitimate after a stored blob was lost, or for a request
  created without its file). If content with that hash is stored later, the
  reference resolves to it.
- **Bundle or backup writing into an existing workspace:** workspace ids are
  not secret, so any bundle or backup can claim a workspace already stored
  here, and what Merge or Replace writes there can use that workspace's vault
  secrets. The preview lists each such workspace, and the import is refused
  unless the user confirms each one after the preview, for the exact file
  previewed (its SHA-256). A passphrase only shows that the file was not
  altered after export, not who wrote it; a share-safe bundle has no
  passphrase at all. Duplicate never writes into a stored workspace and is
  the safe choice for untrusted bundles. Replace also refuses a backup that
  would overwrite an object, history record or load report stored in another
  workspace, or a secret stored under another owner.
- **Reading or altering a full backup:** the whole payload (objects, bodies,
  settings, history, attachments and secrets) is one AEAD envelope under the
  export passphrase, with the header as associated data, so a copy reveals
  nothing and any change is refused before anything is restored. Only the
  header (at most 4 KiB of JSON) is parsed before authentication. Authentic
  contents are still type-checked and must belong to the backup's own
  workspaces, and the import trust normalisation applies to the backup's app
  settings too.
- **Restored spec provenance:** a spec source's optional root folder must be
  present in the backup, belong to that source's workspace, and be a
  top-level import root. Reimport checks the same relationship before reading
  the baseline or scope and again in the write transaction, so provenance
  cannot direct a reimport at another workspace's folder.
- **App settings from a backup:** app settings are the lowest settings layer
  of every workspace's requests, and normalisation cannot judge their DNS
  overrides, resolver and other defaults. Replace therefore restores them
  only when every workspace stored here is one the backup claims (each of
  which the user must approve). Otherwise Replace keeps this profile's app
  settings and says so; Merge always keeps them.
- **Legacy full backups:** zip-format full backups from early builds, whose
  vault authenticated nothing else in the archive, are refused, and no
  secret from such a vault is ever restored. Their other entries were never
  encrypted: a copy exposes its objects, attachments, settings and history.
- **Datasets that expand when parsed:** a dataset (chosen by the user, or
  carried by a bundle or backup) is bounded in bytes, rows, columns and
  cells (rows × columns) while it is parsed, before its rows are built, so a
  small file of mostly empty JSON objects cannot expand into a matrix of
  gigabytes in the app. The collection runner's tighter row limit applies
  the same way.
- **Imported load reports exported as HTML:** a restored report's text,
  including the unit nouns of its protocol semantics, is escaped wherever
  the HTML export writes it, and the export's CSP blocks scripts, forms and
  external resources.
- **An OAuth profile imported from a bundle** never keeps the bundle's
  token-cache id, so it cannot share a token with a profile stored here.

### Local data and the app

- **PEM selection and renderer compromise (GHSA-865g-q77v-4x3g):** the
  certificate and private-key native choosers have fixed purposes and titles.
  The generic chooser cannot issue either kind of PEM grant. Certificate
  reads return only complete, validated X.509 certificate blocks; private-key
  blocks, mixed certificate/key files and keys relabelled as certificates are
  refused, and surrounding comments are never returned. A private-key grant
  can only be consumed by vault ingestion, atomically and once, including on
  a failed attempt. The renderer receives a secret reference and has no
  argument that changes this disposition. PKCS#12 ingestion also returns
  only a vault reference. Expiry, lock/profile revocation, selection-generation
  checks and existing file-identity checks still apply. These controls cover
  a compromised renderer during native selection; they do not establish a
  stronger filesystem-race boundary or network credential policy.
- **Renderer authority over protection:** an unlocked webview cannot by
  itself weaken how the profile is protected. Replacing the passphrase,
  converting a keychain profile to a passphrase, lifting a workspace's
  device-identity seal, opening an import root to its workspace, moving a
  request or folder out of an import root that is not open (which opens it
  as much; saving a folder keeps its parent, and the move is re-checked
  against the root the user was asked about) and weakening the lock policy
  are asked about in a native dialog the backend shows (`crate::presence` in
  the desktop crate). A full-backup restore never weakens the lock policy
  itself: it keeps the stored one and the desktop offers the backup's in
  the same dialog. Names the webview chose appear in these dialogs on one
  line, without control or format characters (Unicode Cf, such as bidi
  controls and interlinear annotations), with at most two Unicode Mn/Me combining marks
  in a row, and cut to 64 characters, so they cannot add lines, reorder the
  backend's text or draw over it. The webview holds no dialog permission,
  so it cannot open a native message or ask dialog that looks like one of
  these; its own confirmations (closing a tab, discarding edits, deleting)
  are drawn inside the window. No IPC
  argument stands in for the answer, each answer authorizes one change under
  the lock epoch it was asked in, and a lock-policy change is saved only
  over the policy it was asked against. The passphrase change right after
  an unlock with the recovery key uses that unlock as its proof, once. The
  idle lock counts the webview's activity reports only within four hours
  (or the idle timeout, if longer) of the last native sign of the user (an
  unlock, a native confirmation, the window gaining focus).
- **Removing stored revisions that do not decode:** a stored revision whose
  own sealed payload does not decode keeps every stored file from the
  storage cleanup, so Settings → Storage can remove one
  (`storage_revisions_remove`, `App::remove_undecodable_revisions`). Only a
  damaged revision, whose payload does not authenticate under the profile's
  key (under neither the schema 3 revision seal nor the schema 1 seal a
  revision the schema 3 migration left keeps), is removed: no version of
  Anvil can read it. One that authenticates under either seal but does not
  parse, as a revision a newer Anvil wrote and an older one
  then opened would not, is refused and kept for that version (a newer
  database schema is refused when the profile opens). A revision that
  decodes is refused, and the backend checks each again under the write
  lock. The removal is asked about in the backend's own native dialog
  (`crate::presence`), only after the backend checked that it would go
  ahead, and the answer authorizes that one removal under the lock epoch it
  was asked in, so a compromised renderer cannot remove anything without
  the user. One checkpoint of the profile (`checkpoints/…-before-removing-revisions.db`,
  a `VACUUM INTO` copy that includes the stored files) is taken before the
  whole batch and keeps the removed rows for a manual restore. Checkpoints
  are not pruned automatically; each removal the user confirms adds one.
- **Renderer drafts, persistence mutations and vault authority:** a draft from
  the webview is built in the backend like a saved request, and its secrets
  never cross to the webview. When it carries vault-backed authority (auth in
  effect, vault references, secret variables, a TLS client identity), it is
  used only where its saved request would use it: the same destination origin
  and request authority (an explicit Host or `:authority`, or one an API key
  writes), the same MASQUE route and protocol TLS choices, the same effective
  auth and resolved OAuth endpoints, the same effective connection settings,
  the same behavioral TLS and proxy profile settings, and no additional secret
  variables in scope, worked out from the context that is then executed, as
  the engine resolves and parses it. Any of these that a per-send dynamic
  value (`{{$…}}`, directly or through a variable) reaches is unknown before
  sending, since each resolution draws it again, and never matches. Otherwise
  the user confirms natively, for that one send, session or sign-in of that
  context: the dialog names the destination first, then the workspace and what
  differs from the saved request (a saved request with no URL, or only the
  `https://` a new one starts with, has none; a Host header line names a
  difference only when the Host headers, or API keys that write one, are
  known to differ (set
  by these changes, removed by them, or different, even when only in letter
  case or when one names the URL's own authority, and also when the authority
  they give is unchanged; raw TCP and UDP send no Host, so none is named and
  their authority is the URL's even when a configured Host changes per send), and
  a Host value is never shown (an API key, or a JWT-SVID supplied as a
  value the wording can resolve, that writes a known Host settles a configured one not known before
  sending, as the send does, though the
  confirmation still treats that authority as unknown); when the draft's URL is known, an authority not known before sending,
  such as one a header whose name changes per send may set, is named as the
  request authority, not as a Host header, and a saved request whose
  authority is not known is described only as that, unless it has no URL at
  all, which the destination line already says; a configured header whose
  name changes per send counts as one that may be Host only when its fixed
  text allows it (only `{{…}}` is a template, as the resolver reads it, and
  a template whose value is known before sending is read as that text), so
  `X-Trace-{{$uuid}}`, or `{{tracePrefix}}{{$uuid}}` with `tracePrefix`
  set to `X-Trace-`, leaves a fixed Host known wherever it is, and one
  that may be Host obscures the authority only when it comes before the
  first fixed Host header, which names the authority (the transport takes
  it); the Host line compares only that first Host. Whether
  a configured Host field after it is sent at all is up to the transport
  (HTTP/2 and HTTP/3 send the authority alone, some HTTP/1.1 transports,
  gRPC-Web among them, write one Host from it, and unless the request forces
  a version, which one it negotiates is not known before sending), so when the configured later fields
  differ in any way, or either side has one not known before sending (which
  may differ from send to send however the two are written), the dialog
  says only that a configured Host field after the first may differ, which
  claims no difference, never with a value. The fields compared are only
  those each side can send: a request that cannot send a later Host counts
  as having none (a gRPC request, whose every wire writes one Host or
  `:authority` from the first Host field and drops the configured ones; an
  HTTP, MCP or event-stream request forced to HTTP/2 or HTTP/3, or a
  WebSocket whose bootstrap is extended CONNECT, which send the authority
  alone; raw TCP or UDP, which send no headers), while a WebSocket
  bootstrapped with an HTTP/1.1 Upgrade sends every configured Host, so
  nothing is said when neither side can send one, and a side that can is
  compared with none, even when either side's first Host value is not known
  before sending (the later fields keep their places, and an API key that
  writes Host, whatever its value, or a JWT or JWT-SVID sent as Host,
  leaves that one field and no later one: a JWT is signed when sent, and a
  JWT-SVID fetched from the Workload API or read from a file is not known
  before sending, while one supplied as a value the wording can resolve
  without reading the vault (a literal token, for one) is compared as the
  Host it writes, never shown; one held in the vault is not read for this,
  so its Host counts as not known;
  only a header name that may be Host, before every Host field, leaves
  which field is first, and so the later ones, unknown); an API key header whose name changes per send and
  may be Host leaves the authority unknown whatever the header order, since
  a key that writes Host replaces every configured Host, and one whose fixed
  text rules Host out changes nothing; when the
  comparison asks although no difference can be shown, or it can only say
  what cannot be worked out before sending (a destination, MASQUE proxy,
  request authority, a later Host field, or an OAuth endpoint on either
  side; each token and authorization endpoint is compared in its place
  where both sides know it, so an unknown one never hides a known change to
  another, and an OAuth profile added or taken out is named as such, not as
  an endpoint that resolves differently), the dialog's opening sentence says it cannot confirm the
  credentials are used as before, and claims no difference; so do the
  request and scope save dialogs), then the secret variables in scope, by name (the first
  five, with a count of the rest), since one in scope is enough to ask even
  when the request uses none. The desktop's send, preview and session
  commands take no per-send settings override (the CLI's `run_override` has no
  IPC counterpart).
  The same native confirmation applies before persisting changes that
  establish or alter a vault-authority binding across `request_create`,
  `request_save`, `workspace_save`, `folder_save`, `environment_save`,
  `tls_profile_save`, `proxy_profile_save`, and app default connection
  settings (`crate::persistence_authority`). Each mutation is checked across
  every environment reachable by each affected request, including inactive
  environments that a send could select explicitly, and `request_create`
  outside an isolated import root requires confirmation before gaining
  workspace-scope vault authority. The check and commit are serialized against
  concurrent persistence mutations and re-checked against the confirmed
  binding delta and lock epoch before writing. Ordinary saves that neither
  establish nor alter a vault-backed authority binding (such as creating a
  blank placeholder request, renaming, editing path/query/method/body or
  non-Host headers, or editing unrelated plain variables or unused profiles)
  proceed without prompting.
- **Edited ownership columns in the database file:** the plaintext workspace,
  parent and request columns only index rows. Every object, request
  revision, history record and load report seals its owner, and a read
  refuses a row whose columns disagree with it; a save never adopts an edited
  column as the owner. A request revision seals the workspace and request
  that owned it when it was written and is read only while that request
  still belongs to that workspace, so an older revision put back after its
  request id was reused in another workspace is refused. A history record is
  sealed together with the id of the response body its row names, so a body
  column pointed at another stored body is refused. Revisions and history
  records written before that format are sealed again once, a revision under
  the workspace of its authenticated request; one that cannot be
  authenticated is left as it was and stays refused. See
  [workspace-owner-binding.md](security/workspace-owner-binding.md).
- **Secret scope:** a request resolves only secrets its own workspace owns; a
  reference to any other stored secret fails before anything is sent. A saved
  request is prepared only in its own workspace and with folders of that
  workspace, and a scenario or load plan runs only requests and a dataset of
  its own workspace. A Merge import keeps a stored object whose id a bundle
  reuses in another workspace, and imported items never use it; imported
  requests and datasets use only attachment bytes their bundle carried. This
  scope is the workspace boundary: it does not separate items inside one
  workspace, so anything imported into a workspace can use its secrets.
- **Lock bypass:** the backend refuses privileged commands while locked; the
  key is dropped; sessions, executions and load runs are stopped. Work still
  in flight at the lock cannot refill what it cleared, even if it is not
  canceled: each cache the lock clears is fenced by the generation the work
  started in, checked under the cache's own lock. A Workload API answer or
  an OAuth token that arrives after the lock to a call made before it is
  never cached. For an execution that began before the lock, nothing of the
  following is kept after it: its responses' cookies, the TLS
  configurations it prepares (which hold a client identity's private key),
  its connections (HTTP/1.1, HTTP/2 or HTTP/3) and the session tickets they
  receive. Session tickets are kept only by the 0-RTT ticket caches, which
  the lock check counts: a connection outside the early-data opt-in never
  resumes (rustls resumes a ticket only with the verifier instance that
  obtained it, and each such connection has its own), so its prepared TLS
  configuration's session store keeps neither TLS 1.3 tickets nor TLS 1.2
  sessions, only each server's key-exchange group. Prepared TLS
  configurations are kept per workspace, and a connection under the opt-in
  resumes only its own workspace's tickets. A workspace delete
  (`Engine::clear_isolation`) fences that workspace's caches the same way,
  with a generation of its own, so other workspaces' work is not affected:
  it drops the workspace's cookies, OAuth tokens, prepared TLS
  configurations, connections and session tickets, and for a request,
  session, gRPC call or token request of that workspace that started
  before the delete, none of those it prepares or receives afterwards is
  kept, even on a later redirect or retry, so they cannot reappear in a
  workspace restored with the same id.
  An execution takes the lock epoch and all of these generations between
  the same two points, with no lock or delete of its workspace started in
  between, so a snapshot never takes a transport or channel generation
  newer than its jar generation; a snapshot taken during a delete is
  post-delete for cookies and TLS material and keeps no connection, ticket
  or channel. For a context the app builds from storage
  (`App::build_context`), the snapshot is taken when the build starts,
  before anything is read for the workspace, and carried by the context
  (`ExecutionContext::epoch`, bound to the engine that took it and to the
  context's workspace): an execution whose context was built before a
  delete is fenced even when it starts executing after it (`App::send`, for
  example, builds the context off the runtime first), and a delete that
  lands before the snapshot leaves the build nothing to read. A workspace
  restored with the same id is not refused: its contexts are built after
  the delete. An execution of a context without a snapshot (a standalone
  request) or on another engine than the one that took it (a load run's
  engines) takes its snapshot when it starts.
  Pooled gRPC channels exist only on a load run's own engines
  (one per virtual-user slot); a call that began before a clear of its
  engine's channels does not return its connection to them. Neither the
  lock nor a workspace delete reaches into those engines; each stops the
  run instead, and the run's engines, with everything they hold, end with
  its worker process. Every load run is registered with its profile, by
  workspace, before its job is prepared (`App::register_load_run`):
  `App::lock` stops every registered run and a workspace delete stops that
  workspace's, and a lock or delete that landed before the registration is
  seen by it, so the job is never handed to a worker. A run stopped by its
  workspace's delete keeps no report, and a report of a deleted workspace is
  refused.
- **Test backdoors shipped:** E2E WebDriver and env unlock exist only under
  the `e2e` feature; the release check fails if they are present
  ([ADR 0009](adr/0009-test-hooks-excluded-from-release.md)).
- **Supply chain:** pinned dependencies with lockfiles, `cargo deny`
  (licenses, advisories, sources), SBOMs, secret scanning in CI.

## Residual risks

- An encrypted bundle's objects, attachments and history are readable by
  anyone holding the file; only its vault is encrypted. Share one only with
  people who may read its contents; a full backup encrypts everything.
- For portable exports where import selection matters, use a distinct
  passphrase for each export.
- A bundle the user confirms writing into an existing workspace is trusted
  with that workspace's secrets.
- Keychain-protected profiles are as strong as the OS session. An unlocked
  webview can also reopen a keychain profile after a lock without a
  credential.
- Establishing or altering a vault-authority binding on saved requests,
  workspaces, folders, environments, TLS profiles, proxy profiles, or app
  default connection settings — and creating a request outside an isolated
  import root that gains workspace-scope vault authority — requires native OS
  confirmation, so a compromised, unlocked webview cannot silently redirect
  vault credentials by editing persisted state. A compromised, unlocked
  webview can still read non-secret workspace data (names, URLs, non-secret
  headers and bodies, redacted history), rename or delete items, edit
  requests that carry no vault-backed authority, and modify parts of a
  vault-backed request that keep its confirmed vault-authority binding
  unchanged (such as method, path, query, body, or non-Host headers sent to
  the already-bound destination).
- The passphrase and keychain-conversion confirmations cannot show the new
  passphrase the webview supplies: the dialog confirms that the change happens,
  not which passphrase it sets. The conversion's replacement recovery key is
  shown and acknowledged in the native dialog before commit and is not
  returned to the webview (`profile_convert_to_passphrase` returns only
  whether the old keychain entry was removed).
- Memory of the running unlocked process can contain secrets; zeroization is
  best-effort.
- Nothing outside the database records which schema it reached. Someone who
  can write the database file can roll it back, in whole or in part, to an
  older copy sealed with the same data key; request revisions and history
  records in a copy from before schema 3 are then sealed again at the next
  unlock, as on a first upgrade. Rows still never move between workspaces by
  editing their columns.
- Some text from a peer is still cut before the record's redaction sees
  it: a SPIFFE Workload API `grpc-message` is cut to 300 characters where
  it is received, with no redactor available there, and every
  redact-before-cut bound looks only 64 KiB past the cut, so a longer
  secret form that crosses a cut keeps its prefix.
- Unsigned builds cannot prove provenance to the operating system.
  Development builds are never signed, and released installers stay
  unsigned until the owner configures the platform signing credentials the
  release workflow already supports; until then integrity rests on
  `SHA256SUMS`, `release-evidence.json` and, for releases after 1.4.0, build
  provenance attestations, which the operating system does not check (see
  [release.md](release.md#signing-and-what-unsigned-means) and
  [Build provenance](release.md#build-provenance)).
