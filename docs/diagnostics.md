# Diagnostics

Anvil explains what happened to a request from evidence it actually
observed. It does not paraphrase status codes. This page covers the evidence
model, the confidence rules, the Ferrum Edge compatibility catalogs, and what
Anvil deliberately does **not** claim.

## Outcome model

Every execution record keeps separate dimensions:

| Dimension | Values | Meaning |
|---|---|---|
| Transport | `completed`, `failed`, `incomplete`, `canceled`, `unknown` | Did the exchange finish on the wire? |
| Application | `success`, `failure`, `not_evaluated` | Did the protocol report success (HTTP status, gRPC status, SOAP fault, GraphQL errors)? |
| Assertions | `pass`, `fail`, `not_run` | The user's checks. |
| Dispatch | `not_dispatched`, `sent`, `may_have_been_sent`, `unknown` | Could the peer have acted on the request? Derived from bytes written and protocol signals, never from error text. |

Examples: an HTTP 200 whose body ends early is an application `success`
with transport `incomplete`. A gRPC call with HTTP 200 and `grpc-status: 14`
is an application failure. A graceful WebSocket close is not a failure.

Response bodies are parsed for these facts up to 256 KiB. A SOAP fault,
GraphQL `errors` or a JSON-RPC error arrives with a 2xx, so a complete body
over that size could hide one: a SOAP envelope (in any response), the
response to a request with a SOAP or GraphQL body, and an MCP operation's
JSON-RPC response then have the application outcome `not_evaluated` with a
`partial_visibility` warning, never `success`. Other large bodies (plain
JSON, files) are judged by their status as usual.

## Findings

A finding comes from a deterministic rule (`crates/anvil-diagnostics/src/rules/`)
and is worded from `catalog/diagnostics/findings.en.json`. Each finding has:

- **confidence**: `confirmed` (directly observed), `likely` (strong but
  indirect or spoofable evidence), `unknown` (the evidence cannot separate
  the listed causes) or `conflicting_evidence`;
- **scope**: which leg the claim is about (`local_client`, `forward_proxy`,
  `client_to_peer`, `gateway_admission`, `gateway_to_upstream`,
  `upstream_application`, `response_delivery`, `unknown`);
- **owner**: who can act (caller, network, proxy operator, gateway operator,
  backend owner, …);
- **evidence**: the observed facts with their source (transport, TLS,
  headers, body, timing, local config);
- **does not prove**, **alternatives**, **remediation** and **confirm with**.

Wording shared by several findings lives in the catalog's `fragments` map.
A rule adds a fragment to a finding's alternatives only when the evidence
calls for it, and a fragment never changes a finding's confidence. For
example, a TCP close with no PROXY header sent gains "the listener may
require a PROXY protocol header"; a 400, TLS alert or close right after
Anvil sent one gains "the listener may not expect a PROXY protocol header"
(see [protocols.md §3.10](protocols.md)).

The catalog has 191 finding codes. The status bar shows the catalog version,
and every record names the findings catalog and Ferrum catalog it used.

| Family | Codes | Examples |
|---|---|---|
| `local.*` | 21 | unresolved variable, lint blocked, vault locked, invalid client identity, an address or a redirect target that the destination policy refuses, SPIFFE Workload API unreachable / no identity issued / failed; the attempt was not sent (except `local.response_limit_reached`) |
| `client.*` | 39 | DNS, connect, TLS (untrusted issuer, name mismatch, expired, client cert required/rejected, ALPN, SPIFFE ID mismatch, untrusted trust domain, invalid SVID, SNI override), QUIC/H3, DTLS |
| `proxy.*` | 4 | forward-proxy CONNECT failures and authentication |
| `hbone.*` | 12 | mesh HBONE tunnel leg: endpoint unreachable, mTLS split by leg, CONNECT refused/unavailable, HTTP/2 tunnel errors; UDP datagram tunnels: ended by the endpoint, truncated record, datagram over the record limit |
| `exchange.*` | 13 | write failures, header timeout, HTTP/2 GOAWAY/RST/REFUSED_STREAM, closed or reset before the server could process the request, closed or reset before response |
| `response.*` | 4 | incomplete body, idle/total body timeouts, stream reset mid-body |
| `request.*` | 5 | canceled; processing uncertain; an earlier attempt may have processed; `425 Too Early` with the retry outcome |
| `early_data.*` | 4 | TLS 1.3 / QUIC 0-RTT: accepted (with the replay note), rejected and re-sent by the transport, no session ticket, tickets without early data |
| `http.*` | 14 | generic status explanations (fallbacks, listed after hop-specific findings), quoting an RFC 9457 problem report when the body is one |
| `ferrum.*` | 32 | trusted marker tokens, outcome matches, ambiguity, gRPC statuses a gateway outcome also sends, unverified/absent/conflicting/unknown markers, missing release catalog; the gateway's own diagnostic records and their lookup outcomes (`ferrum.detail.*`, G01) |
| `app.*`, `auth.*` | 13 | gRPC status, SOAP fault, GraphQL errors; locally observed token expiry; JWT-SVID local checks (expired, wrong audience, invalid) and a 401 after sending one |
| `grpc.*`, `grpc_web.*` | 3 | invalid length-prefixed framing; a gRPC-Web response with no trailer frame; reflection failure |
| `masque.*` | 5 | CONNECT-UDP tunnel: proxy refused, no extended CONNECT or HTTP/3 datagrams, SETTINGS never arrived, abnormal end |
| `ws.*`, `sse.*`, `tcp.*`, `udp.*`, `dtls.*` | 22 | close codes, idle/cancel, abnormal close, WebSocket permessage-deflate (offered but not negotiated, a refused extension answer, compressed frames never negotiated, undecodable data, the local limit reached after decompression), a WebSocket frame past the local limit, no UDP response observed, ICMP port-unreachable, repeated datagram payloads, PROXY header possibly rejected |

### RFC 9457 problem reports

When an error response is `application/problem+json` (the RFC 9457 media
type, with any parameters; plain `application/json` is not read as one), its
generic `http.*` finding records the standard members it carries as body
evidence: `body.problem.type`, `.title`, `.detail`, `.status` and
`.instance`. No member is ever cut or rewritten. A member longer than its
limit (256 characters for `title`, 1024 for `detail`, 2048 for `type` and
`instance`), or one that carries a control character, a Unicode line or
paragraph separator, or an invisible formatting character (bidirectional
marks, overrides and isolates, zero-width, interlinear annotation, tag and
variation-selector characters, blank fillers), is withheld whole: it is
named in `body.problem.withheld` and the explanation says the response body
has its text. A cut or a changed character would leave text the record's
redaction could no longer match against a secret (including one a runner
extraction learns after diagnosis), and quoting hidden characters could
break or disguise the wording. `title` and `detail` are scrubbed of known
secrets. `type` and `instance` are not scrubbed before the record redacts
them as URLs, so that pass sees their original structure (a known secret
replaced inside a query name would hide what it has to withhold). A member
of the wrong JSON type is ignored, as RFC 9457 §3.1 requires; `status` is
read in any JSON number form of an integer from 100 to 599 (`503`, `503.0`),
and extension members are not read.

The explanation states the type (unless it is `about:blank`), title and
detail, each quoted as a JSON string: a quote or backslash in the body is
escaped, so the body's text cannot close its quotation and read as Anvil's
own words. A status member that differs from the response status is stated
too, with an intermediary change and an inconsistent report as alternatives.
When the report names a type or an instance, a remediation step tells the
caller to quote them to the API owner. `type` and `instance` are redacted as
URLs (a sensitive query value such as `access_token` is withheld) in the
evidence, the explanation and the remediation, and a value that is not a URI
reference (anything but printable ASCII, or spaces, quotes, angle brackets
and the other characters RFC 3986 excludes) stays in the evidence only.

The report is what the responding server says, so it adds evidence and
wording only (introduced in rule `http.status` version 2): its code,
confidence, scope, owner and severity are the same as for any body with that
status, and "does not prove" says that any server
on the path can send one. It is often what separates causes the status
cannot. A Ferrum Alloy service answers a handler that missed its deadline
(`…/alloy/problem/request-timeout`, "The service did not produce a response
in time.") and a full admission limit (`…/alloy/problem/overloaded`) with the
same 503, and Ferrum Edge's `openapi_validator` answers a malformed body, a
schema violation and an unknown operation with 400 reports that differ only
in title and detail.

The same finding names a `Retry-After` header (429, 503) or an `Allow`
header (405) in fixed words and never restates its value (rule
`http.status` version 3): "The response carries a Retry-After header (how
long to wait before retrying); the evidence has its value." and "The
response carries an Allow header (the methods the resource allows); the
evidence has its value." An `Allow` header whose every field is empty
(nothing but HTTP's optional whitespace, spaces and tabs) instead gets "The response carries an empty Allow header: the resource
allows no method." (an empty value is no text of the server's). The value
is the server's text, so none of it, valid or not, ever reads as part of
Anvil's explanation; it is in the `header.retry-after` or `header.allow`
evidence, one item per field, as received. `anvil send` prints each such
field beneath the finding. A field with any text other than spaces and tabs
is labelled as the server's text and quoted as a
JSON string, so an embedded quote or backslash is escaped and cannot end
the quotation, and what a terminal or CI log must not receive (a control
character, a line or paragraph separator, a bidirectional override, or a
workflow-command `::` or `##[`) is written as a JSON escape (`\n`, `\uXXXX`), so the
printed string still decodes as JSON to the value as the record keeps it,
redacted (`evidence: Retry-After header as received: "31"`). A field that
is empty or holds only spaces and tabs, of either header, is printed as
`evidence: Retry-After header (empty)` or `evidence: Allow header (empty)`
instead, with no quoted value. `--json` and the desktop's
Evidence panel show all of a finding's evidence.

Header evidence (`header.<name>`) is redacted as the record's captured
headers are: a known secret is masked, and a header name added to the
redaction names or a hidden authentication parameter, however short, masks
the value. Evidence whose captured value hides a secret once
percent-decoded is withheld whole, judged on that value before any literal
match (the captured header is judged after literal scrubbing, so for
overlapping secrets the two can differ). Since the explanation holds no
header text, masking the evidence leaves nothing of the header behind, in
the engine's pass or a run's later one.

## TLS identity: host names, SPIFFE IDs and SNI

Every TLS observation (HTTPS, raw TLS, WebSocket, gRPC, SSE, QUIC, DTLS and
the HBONE endpoint's mTLS) records which identity the verifier checked and
what the peer presented:

| Evidence | Meaning |
|---|---|
| `tls.identity_check` | `host_name` (RFC 6125, the default), `spiffe_id` (exact X.509-SVID ID) or `spiffe_trust_domain` |
| `peer.spiffe_id` | the leaf's single `spiffe://` URI SAN, recorded for any server that presents one, verified or not |
| `tls.sni` | the SNI actually sent (none for an IP address) |
| `tls.server_name_override` | the SNI / verification name came from the TLS profile, not the URL |

SPIFFE verification replaces host-name matching **only** when a TLS profile
sets an expected server SPIFFE ID or trust domain; otherwise host-name
verification stays on. SPIFFE failures are local, confirmed decisions Anvil
makes before sending any request byte (dispatch `not_dispatched`, scope
`client_to_peer`):

| Code | When |
|---|---|
| `client.tls.spiffe_id_mismatch` | valid SVID of the trusted trust domain, but not the expected ID |
| `client.tls.untrusted_trust_domain` | the SVID is in another trust domain, whether or not its chain anchors in the profile's bundle |
| `client.tls.invalid_svid` | no URI SAN, several URI SANs, a malformed SPIFFE ID, a CA leaf or an invalid key usage |
| `client.tls.untrusted_issuer` | the chain does not anchor in the bundle (and names no other trust domain) |

`client.tls.sni_override` (info) notes which SNI came from the profile and
which identity was checked. `client.tls.name_mismatch` lists the override as
an alternative when one was used. The bypass warning
(`client.tls.verification_bypassed`) also records what the SPIFFE check would
have concluded.

## Mesh HBONE tunnels

With an HBONE proxy profile the path has two legs: Anvil ↔ HBONE endpoint
(the tunnel, scope `forward_proxy`) and endpoint ↔ destination. Tunnel-leg
failures have their own failure kinds and `hbone.*` findings, and dispatch is
`not_dispatched`. Because the destination was never contacted, **no rule
describes it as failed**: there is no `http.*`, `client.connect.*`,
`client.dns.*`, `ferrum.*` or `request.processing_uncertain` finding.

| Code | Leg / decision | Confidence |
|---|---|---|
| `hbone.endpoint_unreachable` | Anvil could not resolve or connect to the endpoint | confirmed |
| `hbone.endpoint_identity_rejected` | **Anvil** rejected the endpoint's certificate (SPIFFE mismatch, untrusted trust domain, invalid SVID, untrusted issuer) | confirmed |
| `hbone.client_svid_required` | the **endpoint** sent `certificate_required` and Anvil presented no SVID | confirmed |
| `hbone.client_svid_rejected` | the **endpoint** answered a presented SVID with a client-certificate alert (or TLS 1.3 `handshake_failure` after Anvil's Finished) | likely |
| `hbone.closed_after_certificate_request` | TLS 1.3: certificate requested, Anvil finished, the connection closed before any `CONNECT` answer and no alert was readable | likely (no SVID) / unknown (SVID presented) |
| `hbone.endpoint_tls_failed` | any other mTLS failure | unknown (timeout: confirmed; version mismatch: likely) |
| `hbone.tunnel_refused` | the endpoint answered `CONNECT` with a non-2xx, non-5xx status | confirmed that the endpoint refused (likely when its identity was not verified) |
| `hbone.tunnel_unavailable` | the endpoint answered `CONNECT` with a 5xx; no leg claim | confirmed that it answered (likely when its identity was not verified); cause unknown |
| `hbone.tunnel_protocol_error` | HTTP/2 failure before a `CONNECT` answer (no `h2`, reset, GOAWAY, deadline) | unknown (deadline: confirmed) |
| `hbone.udp_tunnel_ended` | UDP tunnel: the endpoint ended the datagram tunnel before Anvil did. Severity: `END_STREAM` warning; `RST_STREAM`/`GOAWAY` or a lost connection error; any end during a DTLS handshake inside the tunnel error (it failed the handshake) | confirmed that the endpoint sent the frame over a verified endpoint (likely otherwise); unknown for a lost connection; never why |
| `hbone.udp_record_truncated` | UDP tunnel: the stream ended inside a `[u16 length][payload]` record; the partial record was discarded | confirmed (likely over an unverified endpoint) |
| `hbone.udp_datagram_too_large` | UDP tunnel: Anvil refused a datagram over the 65,535 bytes one record carries (scope `local_client`) | confirmed |

**CONNECT refusals.** Anvil quotes the endpoint's public body (its JSON
`error` string, bounded) and never claims a precise mesh-policy cause.
Several admission reasons share one public response: Ferrum Edge uses one
body for an unauthenticated peer, a withdrawn trust and a revoked SVID.
0.9.5 and 0.9.7 answer a destination the endpoint does not terminate with the
same `404 {"error":"Not Found"}` as a route miss; 0.9.8 and later answer it with the
documented `403 {"error":"HBONE relay destination not allowed"}`, and a
terminator without its mesh configuration with
`503 {"error":"HBONE relay not ready"}`. The refusal is attributed to the
endpoint as `confirmed` only when the endpoint's identity was verified,
because it arrives on that authenticated HTTP/2 connection before any tunnel
exists. A verification bypass on the endpoint's TLS profile produces
`client.tls.verification_bypassed` with scope `forward_proxy`.

**UDP (datagram) tunnels** add catalog fragments, never a claimed cause:

- A refusal lists why an endpoint may not relay a UDP tunnel (not an inbound
  mesh listener, a destination it does not terminate, no authenticated peer,
  no datagram-tunnel support: 404/405) or could not open it (DNS, socket,
  session limit). UDP has no handshake, so a 5xx says nothing about a
  listener at the destination.
- Silence (`udp.no_response`) adds that the relay sends no acknowledgement
  and that ICMP errors reach the endpoint's socket, not Anvil.
- The endpoint sends no reason when it ends a tunnel. Ferrum Edge ends its
  relay with `END_STREAM` when a tunnel peer closes it or at its idle limit,
  and with `RST_STREAM(CONNECT_ERROR)` after a socket error (an ICMP error
  included), a tunnel error, a write stall or a revoked admission (up to
  v0.9.8 with `END_STREAM` in these cases too). So `hbone.udp_tunnel_ended`
  keeps the possible causes as alternatives and says it does not prove the
  destination is down. An end mid-session never produces an `exchange.*`
  finding: the stream belongs to the endpoint.
- With DTLS inside the tunnel, the channel counts DTLS records (the finding
  says so). An end during the DTLS handshake is what failed it, so there is
  no `client.dtls.*` or `exchange.*` finding about the DTLS peer, and a DTLS
  handshake timeout lists the relay's missing acknowledgement as an
  alternative. DTLS verification failures and peer alerts stay findings about
  the DTLS peer (`client.tls.*`, `client.dtls.handshake_failed`), never about
  the endpoint.

The untrusted-destination rule applies here too: Ferrum markers are only
interpreted for a destination declared as a Ferrum gateway, and `hbone.*`
findings make no Ferrum-specific attribution.

## SPIFFE Workload API and JWT-SVIDs

Identities from the Workload API ([protocols.md §3.11](protocols.md)) are
obtained before anything is sent, so their failures are local observations:
scope `local_client`, dispatch `not_dispatched`, no destination blamed. The
Workload API call is recorded as typed evidence: the RPC, the endpoint and
where the setting came from, the typed result (I/O error kind, deadline, gRPC
status and the server's bounded message) and, when no identity was issued,
the uid this process presents in the socket's peer credentials (what the
server attests).

| Code | When | Confidence |
|---|---|---|
| `local.workload_api_unavailable` | no socket, permission denied, nothing listening, not HTTP/2 gRPC, deadline | confirmed |
| `local.workload_api_denied` | `PERMISSION_DENIED`, or an OK answer without the SVID asked for | confirmed that none was issued; why is only an alternative |
| `local.workload_api_failed` | any other status (for example `UNIMPLEMENTED` from an X.509-only Workload API) or an undecodable answer | confirmed that the call failed |
| `auth.jwt_svid_expired` | `exp` (or `nbf`) fails by this machine's clock | confirmed local comparison; error when refused, warning when sent anyway |
| `auth.jwt_svid_audience_mismatch` | a configured audience is missing from `aud` | confirmed; error / warning |
| `auth.jwt_svid_invalid` | format, algorithm (`none`, HMAC), subject or bundle-signature check failed | confirmed; error / warning |
| `auth.jwt_svid_rejected` | the final status is 401 and a JWT-SVID was sent | **unknown**, scope unknown |

`auth.jwt_svid_rejected` quotes the public body, lists every local check as
evidence, and names a failed check only as one alternative. It never claims
the verifier's reason: Ferrum Edge's `jwks_auth` answers an expired token, a
wrong audience and an unknown key with the same `401 {"error":"Invalid or
unrecognized JWT"}`, and a backend can send that body too (lab scenario
`WL-009` in [lab/workload.md](lab/workload.md)).

## 0-RTT early data and `425 Too Early`

With the early-data opt-in ([protocols.md §3.12](protocols.md)) every attempt
carries `early_data` evidence: whether a session ticket was offered and the
server resumed, whether early data was offered and accepted, the bytes
written before the handshake completed, whether the transport re-sent
rejected early data, which tickets arrived, and why early data was not used.
The `protocol.early_data` rule reads only that evidence and the observed
status:

| Code | When | Confidence, scope |
|---|---|---|
| `early_data.accepted` | the request was written as early data and the server accepted it | confirmed, `client_to_peer`, info. "Does not prove" says that early data can be replayed and that the server's anti-replay is invisible to the client. |
| `early_data.rejected` | early data was offered and rejected; the request was re-sent after the handshake | confirmed, info. The re-send is the protocol delivering discarded data, not an application retry; why it was rejected stays an alternative. |
| `early_data.no_ticket` | a completed full handshake under the opt-in delivered no session ticket | confirmed that none arrived during the exchange, info; not that the server never issues them |
| `early_data.ticket_without_early_data` | a resumed session whose ticket did not allow early data | confirmed, info |
| `request.too_early` | an attempt was answered `425 Too Early` | confirmed that the server declined to process it, **scope unknown**: a gateway's early-data method policy and a backend that saw `Early-Data: 1` give the same public answer. Names the retry outcome (one retry after the handshake, only for requests eligible under the opt-in). For a request that did not travel as early data it says so and lists the alternatives (a server that counts requests racing the handshake as early data, an `Early-Data: 1` request header, another component). |

A request that missed the 0-RTT window (the handshake completed before it
was written) is recorded as `handshake_completed_first` and never gets
`early_data.accepted`. For a declared Ferrum gateway, a final
`425 {"error":"Method not allowed in 0-RTT early data"}` also matches the
release catalog's `gateway.admission.early_data_rejected` (HTTPS header path
and HTTP/3 0-RTT path), capped at likely because a backend can send the same
body.

## Ferrum Edge catalogs (`catalog/ferrum/<compatibility-id>/outcomes.json`)

Anvil embeds one source-audited catalog per supported gateway release. v1.7.0 (the
default), v1.6.0, v1.5.0, v1.4.0, v1.2.0, v1.1.0 and v1.0.1 are supported; pre-1.0 (`0.9.x`) catalogs have been retired.
Ferrum Edge v1.1.1 has no catalog of its own: it changed no outcome of the v1.1.0
inventory, so a gateway on v1.1.1 uses `ferrum-edge-1.1.0`. v1.2.1 has none either: for a
gateway on it, use `ferrum-edge-1.2.0`
([lab run](audit/gateway-1.2.0-delta.md#qualification-status)). For a gateway on v1.3.0,
use `ferrum-edge-1.4.0`: its notes say which release each change came with. No lab run
covers that pair ([audit](audit/gateway-1.4.0-delta.md#ferrum-edge-v121-and-v130)).

| Compatibility id | Release | Outcomes | Audit |
|---|---|---|---|
| `ferrum-edge-1.7.0` (default) | v1.7.0, `4b51062` | **645** (verified across `v1.6.0` → `v1.7.0` delta) | [audit/gateway-1.7.0-delta.md](audit/gateway-1.7.0-delta.md) (source delta; [qualification status](audit/gateway-1.7.0-delta.md#qualification-status)) |
| `ferrum-edge-1.6.0` | v1.6.0, `2c97e58` | **645** (verified across `v1.5.0` → `v1.6.0` delta) | [audit/gateway-1.6.0-delta.md](audit/gateway-1.6.0-delta.md) (source delta; [qualification status](audit/gateway-1.6.0-delta.md#qualification-status)) |
| `ferrum-edge-1.5.0` | v1.5.0, `bb0ac8d` | **643** (verified across `v1.4.0` → `v1.5.0` delta) | [audit/gateway-1.5.0-delta.md](audit/gateway-1.5.0-delta.md) (source delta; [qualification status](audit/gateway-1.5.0-delta.md#qualification-status)) |
| `ferrum-edge-1.4.0` | v1.4.0, `51db83b` | **643** (verified across `v1.2.0` → `v1.4.0` delta) | [audit/gateway-1.4.0-delta.md](audit/gateway-1.4.0-delta.md) (source delta; [qualification status](audit/gateway-1.4.0-delta.md#qualification-status)) |
| `ferrum-edge-1.2.0` | v1.2.0, `409d89d` | **643** (verified across `v1.1.0` → `v1.2.0` delta) | [audit/gateway-1.2.0-delta.md](audit/gateway-1.2.0-delta.md) (source delta; [qualification status](audit/gateway-1.2.0-delta.md#qualification-status)) |
| `ferrum-edge-1.1.0` | v1.1.0, `2835498` | **632** (verified across `v1.0.1` → `v1.1.0` delta) | [audit/gateway-1.1.0-delta.md](audit/gateway-1.1.0-delta.md) (source delta; [qualification status](audit/gateway-1.1.0-delta.md#qualification-status)) |
| `ferrum-edge-1.0.1` | v1.0.1, `a2974b9` | **630** (verified across `v0.9.21` → `v1.0.1` delta) | [audit/gateway-1.0.1-delta.md](audit/gateway-1.0.1-delta.md) (source delta; [qualification status](audit/gateway-1.0.1-delta.md#qualification-status)) |

Each catalog inventories the release's client-observable outcomes, the **9** public
`X-Gateway-Error` tokens, the internal error classes (**21** from v1.2.0,
**19** before), the gateway-written headers, and each outcome's
`shared_signal_with` siblings. Its `drift` section records the reconciliation
with the previous release, and `marker_semantics` holds the release-specific
sentences Anvil adds to token findings.

Anvil matches a response against a catalog only when the destination matches
a user-declared **Ferrum gateway integration profile**, and only against the
catalog whose id equals the profile's `compatibility_id`:

- After redirects, the destination is the origin that produced the final
  response. Its own profile (or none) and its own `require_verified_tls`
  apply, never those of the original request URL.
- Without a profile, a Ferrum-looking header yields `ferrum.marker.unverified`,
  because any server can send it.
- A profile whose `compatibility_id` has no embedded catalog never borrows
  another release's. Anvil reports `ferrum.catalog.unavailable` (confidence
  unknown), does no outcome matching, and reads a token only with the coarse
  meaning every audited release shares.
- `anvil send --trust-ferrum HOST` declares a profile for that one send
  (default catalog, plain HTTP allowed, no lookup) and saves nothing: the
  next send to `HOST` is untrusted unless it passes the flag again. Add
  `--save-trust` to save the profile in the workspace, which later sends,
  `anvil run` and exports then use like any other profile. When a saved
  profile covers `HOST` on every port (the same name or a `*.suffix` over
  it, case ignored, as the engine matches hosts), the flag declares nothing:
  the saved profiles apply exactly as they would without it (the first that
  matches the target's host and port, a port-bound one included), and
  `--save-trust` saves nothing and says so. One bound to a port does not
  cover `HOST`. `HOST` is a host name or address, read as the engine reads a
  URL's host (trimmed, case ignored, punycode, an IPv6 address in any
  notation, with or without brackets); a URL, a path, `host:port` or a
  `*` pattern is refused. Without `--save-trust` the flag's profile is named "Ferrum
  gateway HOST (this send only)". `--save-trust` saves "Ferrum gateway HOST"
  after the send, and only if an attempt of the send wrote the request to
  `HOST` itself (its dispatch is not `not_dispatched`): a send that reached
  `HOST` and was then redirected elsewhere saves it, one that only reached
  another host first (a redirect's other end) does not. The evidence is the
  record's attempts, whose URLs are redacted: when a secret is the URL's
  host, Anvil cannot show the request reached `HOST` and saves nothing. The check for a covering profile is repeated in the
  same write transaction as the save, so concurrent saves leave one
  profile. A send that fails before anything is sent, never reached
  `HOST`, or was cancelled (Ctrl-C) saves nothing; when it produced a
  record, Anvil says why.
- `anvil gateway list WORKSPACE` lists a workspace's profiles (id, name,
  catalog, hosts, whether trust needs verified TLS, and the console link when
  one is set), and `anvil gateway
  remove WORKSPACE PROFILE` (id, or a name no other profile of the workspace
  has, case ignored by Unicode's lowercase rules as for workspaces) removes
  one. An id wins: an argument that is one profile's id and another
  profile's name removes the id's owner. A profile of another workspace is
  never found. The desktop app's Connection profiles dialog has **Remove
  gateway** on a saved profile (after an in-window prompt). Sends to its
  hosts are then untrusted unless another profile matches them: trust and
  the G01 lookup follow the hosts of the profiles that remain. Settings that
  name the profile (`integration_profile_id`, on the workspace, a folder or a
  request) keep the id, which then matches no profile; the desktop settings
  show it as "removed profile", with **Clear** to inherit again. A vault
  secret its lookup credential names is kept.
- A profile's **console link** (`console_url`, optional) points at the
  gateway's page in Ferrum Foundry or Nexus, for read-only context. Anvil
  never fetches it and never edits anything there: the desktop's **Open
  console** (on a saved profile) asks the backend to open the stored link in
  the system browser. Only an absolute `https` or `http` URL with a host and
  no user name or password is saved or opened; anything else is refused
  (an imported profile's link is checked again when it is opened, and
  `anvil gateway list` names it as refused instead of printing it).

### Outcomes that share a status and body

Several catalog outcomes answer with the same status and body and differ
only in their `WWW-Authenticate` challenge (`basic_auth` and `hmac_auth`
both answer 401 `{"error":"Invalid credentials"}`, with `Basic realm=…` and
`hmac realm=…`). When the response offers a challenge, an outcome whose
catalog challenge scheme it does not offer is ruled out, and the
`header.www-authenticate.schemes` evidence names the offered schemes the
release knows, which decided it (scheme names only, never text cut out of
the field). Outcomes whose challenges differ have records of their own
(jwks_auth's `Bearer` and hmac_auth's `hmac` for a malformed `Authorization`
field), so the outcome ID, the explanation and the alternatives all follow
the challenge. A challenge only points to a catalog outcome: a gateway response-header
policy (`security_headers`) can set or replace `WWW-Authenticate` on the
gateway's own response, so an outcome the challenge singled out says that
its attribution holds only if the challenge Edge generated for the response
(a rejecting plugin's, or the route's when the authentication phase answers
a request without a credential) reached Anvil unchanged, and the finding
lists that as something it does not prove; a bound diagnostic record (its
rejection source and phase) or the correlated gateway log can help identify
the outcome. An outcome whose catalog describes its
challenge rather than giving one (a route's merged challenge list) is never
ruled out this way. The schemes the release names are those of its catalog
challenges and of the complete quoted challenges in its descriptions. Nothing
is ruled out when the response has no challenge (a hop may remove it), when
the field does not follow the challenge grammar of RFC 9110 (whitespace other
than spaces and tabs, no space between a scheme and its auth-params, an
auth-param named twice in one challenge, a control octet other than HTAB in
a quoted string,
or any other malformed challenge), when it
offers only schemes no outcome of the audited release names (such as
`Negotiate`), or when the challenge would rule out every candidate. A route with several authentication plugins, whose
challenges are merged, can stay ambiguous. The catalog's look-alikes of a
match (`shared_signal_with`) are ruled out the same way, and when one outcome
is left it is reported as `ferrum.outcome`.

When several outcomes remain, `ferrum.outcome_ambiguous` lists them as
alternatives and states only what holds for all of them: their diagnosis
when they all state the same one, and otherwise that one of the listed
outcomes produced the response, never one of them by name, even for
look-alikes the catalog groups (`shared_signal_with`). When the challenge
narrowed the list, that conclusion is itself conditional on the response
carrying the challenge Edge generated for it: under a response-header policy
that replaced it, an outcome the challenge ruled out may have produced the
response.

### JSON-RPC outcomes (MCP and A2A gateways)

The `mcp_gateway` and `a2a_gateway` outcomes answer with a JSON-RPC error
whose body echoes the request's id (`{"jsonrpc":"2.0","id":{id},"error":…}`),
so no fixed body pattern matches them. For a JSON-RPC error response (MCP
POSTs, and any JSON-RPC API; an MCP execution reads it out of an event-stream
answer), when no body pattern matched, Anvil compares the status, the error
`code`, the `message` and the `data.gateway` marker with each such outcome's
catalog body:

- **All match** (a marker the catalog body shows must be present; one it does
  not show is allowed): `ferrum.outcome` with the outcome's text, capped at
  `likely` (a server behind the gateway could send the same bytes). Several
  outcomes: `ferrum.outcome_ambiguous`.
- **Only the code** (the body's code, or one the outcome's catalog notes list
  for the same condition, e.g. `-32601` for `plugin.mcp_gateway.unknown_item`):
  `ferrum.jsonrpc_code` (warning, confidence `unknown`), listing the outcomes
  that use the code and saying the gateway may not have produced it: upstream
  MCP servers use the same standard codes.

Independently of any gateway, a JSON-RPC error in a 2xx body is an
application failure (`app.jsonrpc_error`, with the code's JSON-RPC 2.0
meaning), and an MCP tool result with `isError: true` is an application
failure (`app.mcp_tool_error`). The error result is confirmed; its origin is
not (scope and owner unknown). The tool may have reported its own failure, or a
gateway that makes the call for the tool (a Ferrum mcp_gateway OpenAPI bridge,
`plugin.mcp_gateway.openapi_bridge_error_result`) may have failed or refused
it. A "(gateway error: …)" class in the result text is content, not proof.

### Confidence ceilings (why most gateway findings say "likely")

- Ferrum Edge strips backend-supplied copies of `X-Gateway-Error` and
  `X-Gateway-Upstream-Status` at backend response boundaries, but a plugin
  rejection can still carry any value and any non-Ferrum endpoint can send the
  headers. Marker-derived claims are therefore capped at **likely**, even for
  trusted gateways over verified TLS. The same cap applies to a release without
  a catalog.
- A trusted profile used over plain HTTP (lab use) is also capped at likely.
- The only path above *likely* is the gateway's own diagnostic record (G01):
  a lookup the profile configures, whose record binds to this exact response,
  with the request and the lookup both over verified TLS or a direct loopback
  connection. Its `ferrum.detail.*` finding can then be `confirmed`; the marker
  and catalog findings keep their own ceiling beside it. See
  [Gateway diagnostic references](#gateway-diagnostic-references-g01).

### The tokens are coarse, and stay coarse

| Token | What Anvil says | What Anvil never claims from the token alone |
|---|---|---|
| `connection_failure` | The gateway could not set up a connection to the configured backend (DNS, TCP, TLS, pool, …). From v1.2.0 also a gateway policy that refused the attempt before connecting (egress policy, a connection or in-flight limit). | That TLS failed; that DNS failed; that your client certificate is wrong (the gateway uses its own identity). |
| `backend_timeout` | The gateway's backend deadline elapsed (any 504 gets this token, except a route timeout that no backend held — `request_timeout` — and a backend connect timeout — `connection_failure`). | That the backend received the request (a route total that expires after dispatch began counts even during connection setup); that the backend is slow rather than unreachable. |
| `request_timeout` (0.9.8 and later) | The route's total request timeout expired before any backend held the attempt (upload, gateway processing or admission, retry backoff). | That the backend is slow; which phase used the time; that no earlier attempt reached a backend. |
| `backend_error` | The backend path failed or the gateway refused locally (buffer capacity, in-flight limit, egress policy, …; from v1.2.0 a policy refusal before any attempt reached a backend is `connection_failure`). | That the backend returned this error. |
| `circuit_breaker_open` | The gateway's breaker for this backend is open. | That the backend is down right now. |
| `overload` | The gateway shed load, was draining, or hit the response-transform ceiling (502). | CPU pressure. |
| `config_stale` | The data plane's configuration fence is stale. | Which configuration change is missing. |
| `concurrency_limit` | An adaptive or static concurrency limit rejected the request. | The limit value or the load cause. |
| `loop_detected` (0.9.20 and later) | The request reached the gateway's proxy hop limit (508 `{"error":"Proxy hop limit exceeded"}`, `FERRUM_MAX_PROXY_HOPS`, default 10) and was refused before routing: the `X-Ferrum-Hops` count it received had reached the limit. A routing loop between Ferrum gateways, a long but intended chain, or a count the caller or an intermediary supplied all produce this. | That any backend was contacted; how many gateways the request passed through; that a routing loop exists, or which gateway or route closes one. |

A missing marker does not prove the response came from the backend
(`ferrum.marker.absent` explains this). A 403 alone never proves a WAF:
WAF and bot-detection default bodies are byte-identical, and backend 403s
look the same.

### gRPC and gRPC-Web

Ferrum Edge refuses many gRPC calls itself with HTTP 200, a non-zero
`grpc-status` and no message: a trailers-only response, trailers after no
message, or a gRPC-Web trailer frame alone (routing, size, deadline,
`grpc_method_router`, `body_validator`, WAF and `grpc_web` refusals), usually
without `X-Gateway-Error`. A service behind it can answer in exactly the same
shape, so:

- `app.grpc_status` names no owner (`unknown`) when no message arrived before
  the status (the transcript's whole-session received count, not only its
  retained entries, decides); the RPC failure itself is still confirmed. After
  a message the service answered, and the status stays the API owner's.
- On a trusted profile, an outcome whose catalog entry has a `grpc_message`
  matches exactly, as a body does (`ferrum.outcome` if it is the only
  candidate), when the HTTP status, the token if any, the `grpc-status`, that
  message and the response shape (whether response messages came before the
  status, and for some outcomes a gRPC-Web trailer frame) all fit.
- Without an exact match, a status that no response message came before is
  compared with the catalog outcomes that answer that way (HTTP 200, the token
  if any, and the `grpc-status`): `ferrum.grpc_status_outcomes` (warning,
  confidence and owner `unknown`) lists them and says the gateway may not have
  produced the status. It is never a `ferrum.outcome` match and lists only matched
  outcomes, not the catalog's look-alike siblings (one may answer HTTP 400
  JSON instead). `plugin.grpc_web.invalid_request` answers `grpc-status 3`
  (the plugin's HTTP 400 mapped to INVALID_ARGUMENT); the generic gRPC-Web
  rendering of other plugin rejections has no fixed status and is not listed.
- The marker is judged by the response's shape, not the request's protocol:
  `X-Gateway-Error` is a gateway error class only on a 5xx or on HTTP 200 with
  a non-zero `grpc-status` (and there `overload` and `config_stale` only over
  HTTP/3: the HTTP/1.1 and HTTP/2 gRPC overload and stale-configuration
  refusals carry no marker). On a gRPC request's 401 JSON refusal, or beside
  `grpc-status: 0`, it is `ferrum.marker.inconsistent`; an HTTP 5xx with neither
  a marker nor a `grpc-status` gets `ferrum.marker.absent`.
- `X-Gateway-Error` and `X-Ferrum-Diagnostic-Ref` are read from the trailers as
  well as the headers, by the marker rules and by the G01 lookup's binding.

<a id="adopting-the-gateway-diagnostic-reference-g01"></a>

## Gateway diagnostic references (G01)

Ferrum Edge v0.9.9 is the first release with G01 (`ferrum-edge/ferrum-edge#5767`;
#5845, #5857/#5862 and #5868). With `FERRUM_DIAGNOSTIC_REFS=errors` or `all`
(the default is `off`) the gateway stamps the error responses it authors with
`X-Ferrum-Diagnostic-Ref` (`fd1_<32 hex>`, or `fd2_<8 hex replica>_<32 hex>`
with replica tagging), and resolves a reference only through the
authenticated admin lookup `GET /diagnostics/v1/refs/<ref>`, which answers a
`ferrum.diagnostic_ref.v1` record: the public token and status, the client
protocol, the granular `error_class`, the body-streaming class, the
rejecting policy or route-timeout phase, how far the request reached a
backend, the matched `proxy_id` and backend origin, each attempt's outcome
and a coarse duration bucket. The record never holds bodies, headers, paths,
credentials or client addresses. The contract, and how it differs from the
original proposal, is in
[g01-gateway-diagnostic-contract.md](g01-gateway-diagnostic-contract.md).

### Configuring the lookup

A Ferrum gateway profile's **Diagnostic reference lookup** (`detail` in the
profile: `base_url`, `credential`, optional `namespace`) names the gateway's
admin listener and the token Anvil sends to it:

- The token is a dedicated, short-lived admin JWT signed with the gateway's
  primary admin key, with role `viewer`, a `scope` that includes
  `diagnostics:read` and an `ns` claim naming the gateway's namespace. The
  admin role implies neither the scope nor the claim, and a token signed with
  the read-only viewer key never holds a scope. Never use a general admin
  token.
- The token is a sensitive value, stored like any profile credential: a
  vault secret, or a template such as `{{FERRUM_DIAGNOSTICS_TOKEN}}` from an
  environment. Anvil resolves it for the lookup only, sends it only to the
  configured admin listener (never to the gateway's proxy listener), adds it
  to the execution's redactor, and never logs it or writes it to a record. A
  safe-share export replaces a literal with a placeholder; load workers never
  receive the lookup at all.
- With `namespace` set, a record of another namespace is not used.
- The admin URL must be `https` (always verified: the request's TLS profile
  contributes only its trust roots, never a verification bypass, SNI override,
  SPIFFE expectation or client identity), or plain `http` to a loopback
  address literal (`127.0.0.0/8` or `::1`, not `localhost`). Anything else is
  refused before a byte is sent. Only an `https` lookup may cross the
  request's forward proxy, and redirects from the admin listener are never
  followed.
- A bundle import drops every gateway profile's lookup and says so: configure
  it again with your own admin URL and token. A full backup restore keeps
  it, but paused (records say "diagnostic lookup paused") until you allow
  the restored workspace on this device: Allow on this device in the
  workspace settings' Auth tab, or `anvil workspace allow-device-identity`,
  the same seal as this device's workload identity. When
  several profiles match one destination, the first one is used and the
  record names the others (an import that adds such a profile is reported
  too).

### When Anvil looks a reference up, and what it believes

For the final response of a request to a destination matching the profile,
Anvil looks up a well-formed reference as soon as the response arrives,
through the engine transport and the request's DNS settings (unless the
request's TLS profile adds trust roots of its own: the lookup then trusts
those roots, but resolves the admin host with the system resolver and uses
no proxy). That covers HTTP
requests and the HTTP head of an automation (non-interactive) session: a gRPC
or gRPC-Web call (Ferrum Edge v0.9.21 references gRPC-Web rejections, which
resolve with status 200) and a refused WebSocket handshake. An interactive
session (client-streaming or bidirectional gRPC, an opened WebSocket) looks
nothing up. After redirects, the request must have been sent to a host of
the same profile as the origin of the final response: a request redirected
into a gateway from another origin, or from another gateway profile's host,
looks nothing up, and its record says why. The match is per host binding, so
an `http://` to `https://` redirect on a profile whose binding pins one port
starts no lookup. A scenario or load step that values of the run (extracted,
dataset or load-plan variables) send to another origin than its saved
request, or give other connection settings, looks nothing up either, and its
record says why. A lookup is
bounded on its own: connect within 2 s and everything within 5 s (or the
request's shorter timeouts), including one retry 250 ms later when the
record has no detail yet. The header alone is never evidence: a backend, a plugin or a server
that is not Ferrum Edge can send it. A destination without a profile is never
looked up, and a malformed reference (or several different ones) is reported
without a lookup.

A record is gateway evidence only when it is a valid
`ferrum.diagnostic_ref.v1` body (every key the schema requires, closed
vocabularies only, checked against the pinned schema) that **binds to this
response**: the same reference (and replica), status, `X-Gateway-Error` value
or none, a known client protocol and, when the profile names one, namespace,
created while the recorded attempt was in flight (five minutes of clock
difference allowed). A record whose error class is not in Anvil's known
vocabulary (the pinned Edge release plus any accepted upcoming Edge classes) is
shown but capped at *likely*. Its finding cites the record as
`gateway_detail` evidence and is `confirmed` only when both the request and
the lookup used verified TLS or a direct loopback connection (nothing else
could have answered on either path); otherwise it is `likely`. The marker and
catalog findings stay beside it with their own ceiling, for comparison.

| Code | When | Confidence |
|---|---|---|
| `ferrum.detail.failure` | The record classifies the failure: an `error_class` (scope and owner from the class: gateway to upstream for connection, TLS, DNS and timeout classes; caller-owned for `client_disconnect`, `request_body_too_large` and `request_header_too_large`), a body-streaming class or a route-timeout phase. Names the TLS failure when an attempt has one, explains `request_header_too_large` (oversized HTTP/3 request headers or trailers against the backend's `SETTINGS_MAX_FIELD_SECTION_SIZE`, HTTP `431` / native gRPC `RESOURCE_EXHAUSTED`) and `backend_protocol_mismatch` (the backend does not serve the HTTP version the request needs), both from v1.2.0, and lists the dispatch and every attempt. | confirmed (likely off verified TLS or loopback) |
| `ferrum.detail.rejected` | A plugin (with its phase), a gateway policy, admission control or routing refused the request. | as above |
| `ferrum.detail.backend_response` | A backend answered and the gateway relayed its outcome. | as above |
| `ferrum.detail.authored` | The record names no failure, refusal or backend answer (for example, detail not recorded yet). | as above |
| `ferrum.detail.mismatch` | A valid record that describes another response (field by field). Not used. | conflicting_evidence |
| `ferrum.detail.refused` | `401`/`403`: the token is invalid, or lacks the scope or the `ns` claim. | confirmed that it was refused |
| `ferrum.detail.unavailable` | `404`: expired, evicted, outside the token's namespaces, minted by another replica (the owner hint is listed), unknown or forged, or references off. Ferrum Edge answers all of these alike. | unknown |
| `ferrum.detail.lookup_failed` | `429`, a transport failure, another status, or a body Anvil does not accept. | unknown |
| `ferrum.detail.no_reference` | A gateway-marked error without a reference (references off, a replayed cached response, or an unsupported release). | unknown |
| `ferrum.detail.invalid_reference` | The header is not a reference Ferrum Edge mints. | unknown |

None of the outcomes after the first four adds `gateway_detail` evidence or
raises any other finding. A record whose final attempt failed before dispatch
but whose earlier attempt reached a backend says so (TRUST-008), and Anvil
never uses `backend_dispatch` to relax the never-auto-replay rule.

### How it is verified

- Unit tests for reference parsing, the closed vocabularies, binding and the
  confidence ceiling (`crates/anvil-diagnostics/src/gateway_detail.rs`,
  `src/rules/ferrum_detail.rs`); the contract drift test checks Anvil's
  vocabularies against the pinned schema and runs its fixtures through
  Anvil's reader.
- Engine tests with a fake admin listener
  (`crates/anvil-engine/tests/diagnostic_ref.rs`): a bound record,
  cross-tenant and under-scoped lookups (TRUST-009), expired references
  (TRUST-010), spoofed and replayed references (TRUST-011), references off,
  rate limits and owner-replica hints, and that the token never leaves the
  lookup.
- The lab's `core` profile on v0.9.9 and later turns references on and signs
  lookup tokens itself (G01-001, G01-002, TRUST-009, TRUST-010, TRUST-011;
  see [lab/README.md](lab/README.md#g01-diagnostic-references-core-profile)).

## Ordering

Findings are ordered by severity, then specificity (hop- or phase-specific
findings before the generic `http.*` fallback), then confidence. Ordering is
only presentation; every card shows its own confidence.

## Safety rules built into remediation

- Never suggest disabling TLS verification or the WAF as a default fix.
  Verification bypass is a scoped, warned, explicit profile setting.
- Never recommend retrying a request whose dispatch state is
  `may_have_been_sent` when its method is not idempotent. The engine does
  not replay it automatically either.
- The only automatic retry after a status is the one RFC 8470 allows: a
  request eligible for early data that got `425 Too Early` is sent once more
  after the handshake, never as early data and never twice.
- Remediation names an owner. Gateway-to-backend problems go to the gateway
  operator or backend owner, not to the caller's credentials.

## How this is verified

- Unit tests for each rule family and for catalog drift: every rule code has
  wording, every catalog on disk is embedded and internally consistent, and
  the desktop profile dialog offers exactly the embedded releases.
- Catalog matching and release-isolation tests: the embedded 1.0.1 catalog
  matches its public signals (including the token plugins' ambiguous query alias
  401, the transformers' duplicate-member 400/502, the relabelled gRPC-Web 415
  on assertion routes, the repeated `Content-Type` 400, `ai_prompt_shield`'s
  duplicate-member 400, the MCP OpenAPI bridge's out-of-route `-32603`, proxy
  hop limit 508, and pooled connection limit 503 / connect timeout 504), while
  `hmac_auth`'s removed v1 nonce refusal matches nothing. The gateway's gRPC
  renderings (HTTP 200, a `grpc-status` and its `grpc-message`: the untranslated
  gRPC-Web refusal on assertion routes, route protocol admission and an open
  circuit breaker) match the 1.0.1 catalog exactly by `grpc-status` and
  `grpc-message`; another message with the same `grpc-status` is only a
  candidate. A tokenless WebSocket handshake refusal on 1.0.1, which relays the
  backend's own refusal, keeps the relayed-backend alternative at unknown
  confidence unless a bound reference names the gateway's rejection.
  Release notes follow the profile's release, and an unknown or retired release
  gets no catalog and only the 7 release-independent baseline tokens. The
  repeated `oidc_relying_party` callback parameter 400 matches in every
  catalog from 1.1.0 on, not in 1.0.1. The outcomes v1.2.0 added match only in
  the catalogs from 1.2.0 on, and a refusal before connecting names `connection_failure`
  there and `backend_error` in the earlier catalogs. The refusal of a host whose
  Istio VirtualService was refused, and the v1.6.0 text for open provider circuits,
  match only in the catalogs from 1.6.0 on.
- Engine scenario tests over real sockets (`crates/anvil-engine/tests`).
- The real-gateway lab ([lab/](lab/)), run against every supported release
  (`anvil-lab --release <tag> …`; the default is the `RELEASE.lock` pin,
  v1.7.0, source-audited; [qualification status](audit/gateway-1.7.0-delta.md#qualification-status)). Every lab profile's trusted profile declares the running release's
  compatibility id, and the lab refuses to run a release without its own
  catalog. Every scenario runs trusted and untrusted: no `ferrum.*`
  gateway attribution may appear when the destination is untrusted, and
  lookalikes (backend 403/5xx/404) must not be attributed to the gateway.
  Operator log `error_class` values are used only as ground truth, never as
  engine input.
