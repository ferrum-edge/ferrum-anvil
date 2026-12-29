# Native load engine (`anvil-load`)

The load engine runs open, closed and iteration workloads in a separate worker
process, through the same engine as a manual Send. It counts one **load unit**
per send, keeps balanced ledgers, merges HDR histograms, and writes JSON, CSV
and HTML reports. Test coverage per failure-matrix case (LOAD-001…LOAD-014) is
listed at the [end of this page](#matrix-coverage). The optional Apache JMeter
adapter is described in [JMeter adapter](#jmeter-adapter-load-012).

## Parity with manual Send

Every send in a load run is one call to
`Engine::execute(&ctx, EventCtx::none(), cancel)`: the same preparation,
variable resolution, body serialization, auth application, TLS policy,
transport, diagnostics and outcome classifier as the request editor. HMAC
nonces, DPoP proofs and JWT time claims are regenerated for every send, and
trust settings cannot drift.

The load engine adds one settings layer, `run:load`, on top of the request's
own layers:

| Field | Value | Why |
|---|---|---|
| `keepalive` | `true` for `persistent`, `false` for `fresh` | the plan's connection mode (HTTP pools and gRPC channels) |
| `limits.capture_bytes` | `min(request setting, 1 MiB)` | bounded memory per in-flight send. The full body is still read and counted, but when it exceeds the capture, body assertions and extractions are not evaluated, and neither is the application outcome of a SOAP or GraphQL request (see below). The app and CLI cannot raise the 1 MiB limit. |

It also appends iteration-scoped variable layers (lowest to highest
precedence): `load` (`{{anvil.iteration}}`, `{{anvil.vu}}`), the dataset row,
and values extracted by earlier chain steps. A request under an unopened
import root (see [import.md](import.md#persisting-an-import-anvil-app)) gets no
dataset row and only values extracted by chain steps under the same root;
values it extracts reach only those steps (`ExecutionContext::scope`, carried
to the worker). Each send gets a seed derived from the plan seed, the
iteration and the step, so `{{$randomInt}}` / `{{$randomFrom}}` are
reproducible per iteration (see
[Dynamic variables](requests.md#dynamic-variables)).

### Slots, connections and tokens

A *slot* is a virtual user (closed), a concurrency lane (iterations) or an
in-flight slot (open). Each slot lazily gets its own `Engine`, so connection
pools, gRPC channels and cookie jars are per slot (like per-VU state in other
tools), while all slots share **one** OAuth `TokenCache`, so token refresh
is single-flight across the whole run. That cache is private to the run,
created when the run starts and dropped when it ends, so a workspace restored
with the same id never reads a token from it; deleting the workspace stops the
run. Open-workload slots are reused LIFO,
so only as many engines exist as the peak concurrency needed. A slot's pools
keep as many idle connections as the plan has distinct requests (at least 4,
at most 64), so a persistent chain reuses each step's connection across
iterations (see [architecture.md](architecture.md#connection-pools)).

All slots also share the run's compiled assertion and extraction rules
(patterns, JSONPaths, JSON Schemas): each is compiled when a response first
needs it and evaluated against every later one. No response data is kept with
them. Together they have a budget of 64 MiB: a rule is charged a high estimate
before it is compiled, and one there is no room for, or with a very large
pattern, is compiled at each use instead, with the same result. So are the
patterns in a JSONPath filter (`match()`, `search()`). The estimate is for the
default of one worker thread per core. With more threads (for example through
`TOKIO_WORKER_THREADS`), schemas with patterns can take more than the budget.

## Load units per protocol (LOAD-013)

Every step of a plan is one `Engine::execute` call through the same session
adapter as a manual Send, and produces one **unit**. What a unit is depends
on the request's protocol (`anvil_load::protocol`):

| Unit (`LoadUnitKind`) | Requests | One unit is | Completed means | Success means | Latency (`latency_success`/`_failure`) | Protocol denominators |
|---|---|---|---|---|---|---|
| `http_request` | HTTP/1.1, HTTP/2, HTTP/3 (forced or automatic) | one request/response; redirects, retries and an HTTP/3 → TCP fallback are attempts inside it | complete response (any status) | status < 400, assertions pass, and the request reached the API (a redirect Anvil did not follow, or a chain that stopped at an interactive login, is an application failure); for a SOAP or GraphQL request also no fault / errors in the complete response body (an outcome not determined from the body is an application failure) | sum of attempt durations, fallback attempt included | fallback attempts, requests with a fallback, requests over HTTP/3 |
| `grpc_call` | unary gRPC (native over HTTP/2 or HTTP/3, gRPC-Web) | one call = one send | a terminal `grpc-status` with complete framing (any code) | status 0 and assertions pass; HTTP 200 alone never | sum of attempt durations (channel checkout … status) | status codes (code → count), OK, non-OK, **missing status**, fallback attempts |
| `grpc_stream` | server-streaming gRPC / gRPC-Web | one stream | the server ended it with a terminal status and complete framing | status 0 and assertions pass | stream duration (call start … status) | streams opened, messages received, streams with messages, **time to first message**, plus the gRPC block |
| `grpc_client_stream` | client-streaming gRPC (native, HTTP/2 or HTTP/3) | one call: the request's scripted messages, a half-close, the reply | a terminal status with complete framing after the half-close | status 0 and assertions pass | call duration (call start … status, sending included) | as `grpc_stream`, plus **messages sent** |
| `grpc_bidi_stream` | bidirectional gRPC (native, HTTP/2 or HTTP/3) | one stream: the scripted messages and a half-close while the server's messages are read | the server ended it with a terminal status and complete framing | status 0 and assertions pass | stream duration (call start … status) | as `grpc_stream`, plus **messages sent**; no round trip is claimed (a server message is not paired with a sent one) |
| `sse_stream` | SSE | one stream | the stream ended without a failure: the server ended it, or the request's `max_events` / idle timeout stopped it; an error status completes as an application failure | a 2xx event stream and assertions pass | stream duration | streams opened, events received, streams with events, **time to first event**, how streams ended (peer / client / timeout / abnormal) |
| `websocket_session` | WebSocket (HTTP/1.1 Upgrade, HTTP/2 or HTTP/3 extended CONNECT) | one session: handshake, scripted messages, close | handshake answered and the session ended without a failure (close by either side, `expect_messages`, idle close); a rejected handshake completes as an application failure | accepted handshake, close 1000/1001/none, assertions pass | session duration (connect … close) | opened, handshake rejected, not opened, closed cleanly, messages sent/received, close codes by who closed, **round-trip time only when `expect_messages` is set** |
| `tcp_exchange` | raw TCP / TLS | one connection carrying the request's frames | connected, frames sent, reading stopped on a stop condition (expected frames, max bytes, read-idle, peer close) without a failure | completed, the expected frames arrived (when `expect_frames` is set with a framing preset), assertions pass; fewer frames = application failure | exchange duration (connect … end of reading; includes the read-idle wait when the exchange ends on idle) | connections, frames sent/received, payload bytes, partial trailing frames, peer closes, expectation met/short |
| `udp_exchange` / `dtls_exchange` | UDP / DTLS, direct or through a MASQUE (CONNECT-UDP) or HBONE datagram tunnel | the request's datagrams, then its response window (DTLS: after a handshake; tunneled: after the exchange's own tunnel opened) | the window elapsed (or `max_datagrams` arrived) without a local failure — says nothing about delivery | at least one datagram received and assertions pass; **a completed exchange with nothing received is "no response observed": neither success nor failure, and it has no latency** | time to first response (first datagram sent → first received in the same exchange; not attributed to a specific datagram) | datagrams sent, datagrams received (separate counts), exchanges with a response / with no response observed, repeated payloads, echoed / other payloads, ICMP-unreachable exchanges, DTLS handshakes (attempted, completed, failed, timed out, duration), **tunnels** (attempted, established, refused by the proxy, failed, timed out, canceled, setup time) |
| `mcp_session` | MCP over Streamable HTTP | one session: `initialize`, `notifications/initialized`, the operation, the `DELETE` that ends it | the session's exchanges completed at the transport level through its last exchange (the closing `DELETE` when session closing is on, else the operation, or `initialize` when the handshake failed), each receiving a complete response (any status); an event stream Anvil stopped reading once the JSON-RPC response arrived is complete | the operation was sent and its JSON-RPC response read with no JSON-RPC error and no tool result marked `isError` (a notification: accepted with a 2xx), and assertions pass; an operation not sent, ending on a redirect, or an answer that could not be judged (no JSON-RPC response, missing or ambiguous batch replies, or one over 256 KiB), is an application failure | session duration (start of `initialize` … end of the last exchange), as the step measured it | none of its own: sessions, statuses and latency are the plan's counts; bytes and connections count every exchange of the session; the persistent mode pools each virtual user's connections across its sessions, the fresh mode opens one per exchange |

**SOAP and GraphQL outcomes need the whole body.** A SOAP fault or a GraphQL
`errors` array arrives with an HTTP 2xx, so the application outcome of a
request with a SOAP or GraphQL body is judged from the response body. When
only a prefix of that body is available (it exceeded the capture, which a load
run lowers to at most 1 MiB, or it did not decode completely), or the complete
body is over the 256 KiB the diagnosis inspects, a fault in it would go
unseen: the engine records the application status
`not_evaluated` with a `partial_visibility` warning, never `success`. A load
run counts such a completed request as an **application failure** in the
category `application_failure: application.not_determined_from_body`, so it
is in `application_failures` and the failure latency distribution, not in
the successes. The same holds for any other `not_evaluated` outcome of a
SOAP or GraphQL request (a login redirect, say). An `http_request` unit of any body
kind that never reached the API it names is an application failure too, in its own
category: `application_failure: redirect_not_followed` for a redirect Anvil
did not follow (the `redirect_not_followed` warning), and
`application_failure: auth.browser_session_required` for a chain that
stopped at an interactive login. Other HTTP requests are judged by their
status, which a prefix does not hide: a 2xx with a
display-truncated body still counts as a success unless an assertion fails.
A SOAP or GraphQL endpoint whose responses exceed the load capture or 256 KiB
therefore cannot show successes in a load run; its units read as "not
determined".

A plan has **exactly one unit kind**, so every count, rate and percentile in
its report has one denominator. The editor (`load_plan_check`), the preflight
and `anvil load check` name the unit and its definitions before a run.

**Refused before any traffic** (`LoadError::Refused`, a typed `Refusal`
with a `RefusalCode`; the editor shows it and cannot start the run):

| Code | Why |
|---|---|
| `mixed_unit_kinds` | A chain or mix whose requests produce different units (e.g. an HTTP login followed by a WebSocket session). Their counts and latencies have different denominators; split the plan per protocol. |
| `mixed_tunnels` | Datagram exchanges that mix direct sends with a tunnel, or a MASQUE tunnel with an HBONE one: the tunnel counts would cover only part of the units, and a tunnel's setup changes what an exchange costs. Split the plan per path. |
| `grpc_reflection` | With server reflection every call would first run a reflection RPC, so a unit would not be one call. Import the `.proto` files or a descriptor set. |
| `grpc_unsupported_combination` | A gRPC call the engine refuses before every send, found by the engine's own check with the request's wire, call mode, HTTP version, URL scheme and proxy route: gRPC-Web with client or bidirectional streaming (gRPC-Web has no client stream), native gRPC over HTTP/1.1-only, HTTP/3 without TLS or through a proxy, and so on. The refusal quotes the engine's reason. |
| `masque_through_proxy` | UDP or DTLS through a MASQUE proxy while a proxy profile routes the request (its `NO_PROXY` list does not bypass the target): the MASQUE proxy is reached over QUIC, which HTTP CONNECT, SOCKS5 and HBONE tunnels do not carry, so every exchange would be refused. |
| `sse_reconnect` | Automatic reconnection turns one stream into several connections with server-chosen delays. |
| `hbone_persistent` | HTTP, gRPC or MCP through a mesh HBONE proxy in persistent mode: tunnels carry one execution's identity and are never pooled, so persistent mode could not be honoured. Fresh mode is allowed (it is what would happen). A target the profile's `NO_PROXY` list bypasses is sent directly and is not refused. |
| `early_data` | The request enables 0-RTT early data: handshakes that share session tickets are serialized (their evidence is per connection) and the report has no early-data denominators. |
| `incomplete_request` | A gRPC request without a service, method or schema, or an MCP request without its MCP settings. |

Interactive sessions (`Engine::open_session`) are never used by a load run:
each unit runs the automation path, so the request's script, stop conditions,
idle close and total deadline apply, and interactive commands (send, ping,
half-close typed into a live session) have no load equivalent. No request
setting is interactive-only. Client-streaming and bidirectional gRPC calls
run exactly as in automation: the request's scripted messages are sent, the
client stream is half-closed, and the call is read until its terminal
status, so each call has one completion. A load-run counts the messages it
sent (the half-close is not a message); it never claims the server
processed them, and it pairs no reply with a sent message.

**Datagram tunnels.** UDP and DTLS exchanges through a MASQUE (CONNECT-UDP)
proxy or a mesh HBONE proxy open **one tunnel per exchange** (a QUIC
connection or an mTLS connection, and its CONNECT); tunnels are never
pooled, in either connection mode. A target the HBONE profile's `NO_PROXY`
list bypasses is sent directly, as the engine does: it opens no tunnel and
counts as a direct exchange. The datagram block's `tunnels`
denominators count them: attempted (the exchange got past preparation),
established, refused (the proxy answered the CONNECT with a non-2xx
status), failed, timed out, canceled (the run stopped during setup), and
the setup time of established tunnels (exchange start → tunnel open). Setup is not part of the time to first
response. An exchange whose tunnel did not open never ran: it is a
transport failure, never a completed exchange with no response observed —
also for a MASQUE refusal, which a manual Send records as the proxy's
complete answer. Its status is tunnel evidence and stays out of the status
distribution. Datagram counts are what Anvil wrote into and read from the
tunnel; what the proxy relayed to the target is never inferred. The
preflight names the proxy next to the target, because every exchange's
traffic reaches the proxy first, and warns that traffic leaves this machine
when either the target or the proxy cannot be proven to use only loopback
addresses (each host is judged on its own).

Combinations outside the refusal table that the engine itself refuses keep
failing per send with `unsupported_combination` before any bytes are written; they are local failures in the ledger, never
successes. An abort rule stops such a run early.

**Connection modes per unit.** For HTTP requests and gRPC calls/streams,
*persistent* keeps pooled connections per virtual user: HTTP keep-alive and
one multiplexed HTTP/2 or HTTP/3 connection per origin, and for gRPC one
pooled **channel** per workspace and destination
(`anvil_transport::grpc::Channels`, set on each slot's engine): a multiplexed
HTTP/2 or HTTP/3 connection, or an HTTP/1.1 connection used by one gRPC-Web
call at a time. A channel is returned only while it is open (HTTP/2) or after
a clean call (HTTP/3, HTTP/1.1); a canceled HTTP/3 stream closes its
connection instead. The channels are dropped with the run's engines when the
run ends. Neither the lock nor a workspace delete clears them while it runs;
each stops the run instead: every run is registered with its profile by
workspace (`App::register_load_run`), the lock stops every run and a
workspace delete stops that workspace's (its report is not kept). *Fresh* opens a connection per unit. Manual Send
never uses channels (each call opens its own connection so its evidence
covers the whole setup). SSE streams, WebSocket sessions, TCP
exchanges and UDP/DTLS exchanges always open their own connection or socket;
the connection mode does not apply to them, and the preflight, report and
comparison say so.

**What is never claimed.** Sent datagrams are never counted as delivered,
received datagrams are never attributed to sent ones, silence is never a
failure or a loss, a WebSocket round trip is never reported without a defined
pairing, a gRPC deadline that elapsed locally is never reported as
`DEADLINE_EXCEEDED`, and HTTP 200 is never a gRPC success.

## Workloads

Stages ramp linearly from the previous stage's target (0 before the first
stage). A zero-duration stage is an instantaneous step, so a constant load is
`[{0 s → R}, {D s → R}]` and a spike is a step up, a hold and a step down.

* **Closed (`closed_virtual_users`)** — each VU runs iterations back to back
  plus `think_time_ms`. A VU waits for its response before its next
  iteration, so **slowing responses reduce the offered rate**. Every report
  carries that label, has no offered rate, and never claims a sustained
  arrival rate. Inactive VUs sleep until the ramp reaches them (activation
  time is computed, not polled).
* **Open (`open_arrival_rate`)** — arrival *k* is scheduled when the
  integral of the rate reaches *k*, independently of response time. At its
  scheduled time an arrival is started if fewer than `max_in_flight`
  iterations are running; otherwise it is **dropped and counted** — never
  queued. Late timers catch up (they are not skipped), and the start lag
  (scheduled → actually running) is measured per arrival.
* **Iterations** — a fixed count over `min(concurrency, iterations)` lanes.
  Slowing responses lengthen the run instead of dropping work.

Per iteration: a **weighted mix** picks one request with a deterministic,
seeded function of `(seed, iteration)` (reproducible regardless of
scheduling); otherwise the **chain** runs in order, feeding
`ExecutionOutput.extracted` into later steps. A chain continues after an
application or assertion failure (a complete response exists) and stops at a
transport failure, timeout or cancellation. **Datasets** (CSV with header row,
or a JSON array of flat objects; ≤ 64 MiB, ≤ 1 M rows, ≤ 256 columns,
≤ 4 Mi cells (rows × columns), and ≤ 1 MiB per JSON cell) supply row
`iteration mod rows`; the SHA-256
of the exact bytes goes into the report. Every row keeps a slot for every
column, including JSON keys it lacks, so the cell budget is checked while
parsing. JSON is read one row at a time, without first building a tree for the
whole document. At the maximum bounds, stored dataset data is about 350 MiB
or less before allocator and parser overhead: up to 64 MiB each for the source
bytes and compact cell text, 4 Mi slots (about 192 MiB at the worst vector
capacity), and up to 24 MiB for one million row-vector headers.
In the desktop, **Delete dataset…** beside the plan's dataset deletes it, its
linked-file binding and its stored copy unless something else uses that file.
A load plan or scenario that still names a deleted dataset is refused when it
runs, as one that names a deleted request is.

**Warmup**: iterations that start (closed/iterations) or are scheduled (open)
in the first `warmup_secs` are excluded from every summary metric. They stay
in the timeline, flagged, and are counted in `warmup_*_excluded`. A run whose
warmup swallowed every iteration says "Nothing was measured".

**Abort rule**: once per progress tick the failure ratio of sends finished in
the trailing `window_secs` is compared with `max_failure_permille` (evaluated
only with ≥ 10 sends in the window; warmup sends count, because the rule
protects the target). Aborting stops scheduling and chains, drains, and marks
the report `aborted_by_rule` and partial.

Every run requires `RunOptions.acknowledged = true`: the UI's explicit start
after showing the destination, the planned rate, concurrency and duration,
and the ownership reminder (`--i-am-authorized` in the CLI). Imported plans
are never auto-started: an imported plan runs only after it is reviewed and
marked as yours, by saving it in the desktop app or with `anvil load trust`.
`anvil load trust <workspace> <plan>` shows the plan's destinations, workload,
duration, how many requests each iteration sends and its load unit, and
prints a review code; `anvil load trust <workspace> <plan> --reviewed <code>`
then marks exactly that version trusted. A plan, or a request it sends,
changed after the code was printed gets a new code, and the old one is
refused.

The preflight names, next to each target, the proxy its traffic reaches
first: a MASQUE proxy, or the selected proxy profile of any kind (HTTP,
HTTPS, SOCKS5 or HBONE), e.g. `GET http://127.0.0.1:8080 via HTTP proxy
proxy.example.test:3128`. The profile is picked exactly as the engine picks
it: a target its `NO_PROXY` list bypasses is sent directly, so it is shown
without the proxy. Locality is proven only by an IP literal or a fixed DNS
override whose addresses, after the transport's IP-family filtering, are all
loopback. Literal addresses take precedence over overrides, exactly as at send.
Invalid or empty fixed answers require the remote-traffic warning. Hostnames
using the system or a custom resolver also require that warning, including
`localhost`: preflight performs no DNS lookup. A loopback answer obtained once
could change before send, and a blocking OS lookup could freeze confirmation
even after its DNS deadline. Use a loopback literal or a fixed override for a
direct local destination. Remote or unproven destinations still require explicit
load confirmation and authorization to test the system.

For a proxied target, only a loopback literal proves locality. The proxy resolves
the target name and ignores client DNS overrides, whether it is an HTTP forward
proxy, CONNECT tunnel, SOCKS5, HBONE or MASQUE. The proxy endpoint itself uses
the client's fixed-address rules. Proxy profile addresses retain the connector's
host spelling: `127.1:3128` is a resolver-backed name unless explicitly overridden,
rather than being normalized to `127.0.0.1`.

The preflight judges each URL origin (a request's URL and a MASQUE proxy URL,
for every protocol), resolved and parsed as every iteration resolves and parses
it. The per-run values are `{{anvil.iteration}}` and `{{anvil.vu}}`, dataset
columns, values extracted by chain steps, and dynamic helpers (`{{$…}}`,
also when a variable's value contains one). They are layered above
workspace, environment and folder variables exactly as the worker layers
them, so a dataset column or an extracted value named like an environment
variable wins (the desktop app asks natively before a run whose dataset
columns or extracted values can change where a request that carries vault
authority connects; see [runner.md](runner.md#variables-and-precedence)). A request sees the values extracted at every earlier chain
position, including an earlier position of the same request (a chain
`[A, A]` lets A's first send steer its second). Per-run values may fill the
path, query, method, ordinary headers and body of a fixed origin: those fields
are prepared and checked when each iteration is sent, so a body such as
`{"id": {{rowId}}}` does not stop the plan, and a per-run method is shown as
written (`{{verb}} http://127.0.0.1:8080`).

A cleartext HTTP request through an HTTP forward proxy can also route by the
effective `Host` authority, using an absolute URI over HTTP/1.1 or `:authority`
over h2c. Both paths skip CONNECT.
Preflight checks the first configured Host after header-template resolution,
then any auth-written Host that replaces it, using the execution path's authority
semantics. A fixed loopback literal Host remains local. A hostname Host,
a per-run Host value or header name, or a Host generated from auth credentials
requires the remote-traffic warning;
client DNS overrides cannot constrain what the proxy resolves. The destination
notes that the forward-proxy Host authority is remote or unproven and never
shows Host values that may hold credentials. `NO_PROXY` continues to match the
URL target, so bypassing the proxy restores direct URL-based routing.

SSE, WebSocket, native gRPC and gRPC-Web use CONNECT tunnels to the URL target,
including their cleartext paths; their Host headers do not select the proxy's
tunnel destination.

MASQUE routes UDP and DTLS by the expanded CONNECT-UDP request path. Locality
requires the URI template to resolve to the canonical
`/.well-known/masque/udp/{target_host}/{target_port}/`, as well as a proven local
target and proxy. A custom template or a template containing per-run values
requires the remote-traffic warning, even when the UDP URL and proxy are
loopback: its routing host cannot be proven from those origins. The destination
notes that the MASQUE routing template is unproven without displaying template
values. Custom templates remain usable after the usual load confirmation.

A per-run value in a URL's scheme or host makes the preflight refuse the plan,
because it cannot prove that every iteration stays on loopback. The refusal
names the URL part and where the value comes from (a dataset column, an
extracted value, an iteration variable or a dynamic helper), never the value.
A request's effective OAuth profile is checked too: its token URL on every
grant, and its authorization URL for authorization-code/PKCE and refresh-token
grants, use the same per-run stand-ins. Token requests use the same fixed-address
and proxy checks, including their own `NO_PROXY` decision. Authorization URLs
open in the external browser, whose DNS cannot be pinned by Anvil's overrides,
so only literal loopback authorization hosts are proven local. These auth-flow
destinations appear alongside the request in the preflight, so a dataset-driven
issuer cannot send credentials off-machine without being surfaced. Nested
multi-auth sets are traversed completely: several OAuth profiles conflict on
`Authorization` and are refused by both preflight and execution before any token
acquisition or interactive sign-in. A single OAuth profile combined with other
nonconflicting auth profiles remains supported.

A per-run port is allowed only after a fixed loopback host, for example
`http://127.0.0.1:{{port}}/`, with nothing but fixed digits beside the value
(`:80{{n}}` is allowed, `:{{port}}@example.net` is refused). The URL is split
as the engine splits it, and the value starts after the host's `:`; the engine
refuses any `@` in the authority and any port that is not 0-65535 in ASCII
digits, so the value can change the port or make the URL invalid but never
the host. Such a destination is shown as
`http://127.0.0.1:<per-iteration port>`. A selected proxy profile is assumed
to carry it unless a `NO_PROXY` entry without a port (such as `127.0.0.1`,
`localhost`, `127.0.0.0/8` or `*`) matches the host: an entry naming one port
cannot cover a port that changes. A per-run port after any other host is
refused. Dataset cells and extracted values are never shown in the preflight
destination or refusal message.

## Accounting

Two ledgers, both balanced at every progress snapshot and in every report
(checked by `report::check_balance` / `check_request_balance` in every
scenario test):

* **Iterations** (`counts`): `scheduled = started + dropped` and
  `started = completed + transport_failures + timeouts + canceled + in_flight_at_end`.
* **Units** (`requests`, one per `Engine::execute`, i.e. one request, call,
  stream, session or exchange):
  `started = completed + transport_failures + timeouts + canceled + in_flight_at_end`.

The terminal classes are disjoint. `completed` follows the unit's definition
(table above). `application_failures` and `assertion_failures` are subsets of
`completed` and may overlap. `in_flight_at_end` is work whose outcome is
unknown: units in flight when a crashed worker's last snapshot was taken, or
tasks that ignored cancellation past the drain window. For a single-request
iteration the two ledgers are identical. In a chain they can differ: an
iteration whose step 1 failed an assertion and whose step 2 then timed out is
one timeout in `counts` (its assertion failure is not in `counts`, which only
splits completed iterations), and one assertion failure plus one timeout in
`requests`.

**Protocol denominators** (`protocol_metrics`) balance against the unit
ledger; `report::check_protocol_balance` checks them in every scenario test,
and the HTML report says "WARNING: counts do not balance" otherwise. With
`settled = started − in_flight_at_end`:

* gRPC: `Σ status_codes = ok + non_ok = completed`, `non_ok = application_failures`,
  `missing_status ≤ transport_failures + timeouts` (a missing status is
  incomplete, never completed). `status_codes` has an entry per valid code
  (0–16) and one for every other value together, under `-1` ("invalid: any
  code outside 0–16"), so a peer cannot grow it with a new code per reply;
  the raw value stays in the execution record and the failure examples.
* Streams: `opened ≤ settled`, `with_messages ≤ opened`; SSE `Σ ended_by = opened`.
* WebSocket: `opened + handshake_rejected + not_opened = settled`,
  `closed_cleanly ≤ opened`, `Σ close_codes = opened`, and no RTT pairs
  unless a pairing is defined. `close_codes` has a row per closing side and
  code for at most 16 distinct codes in 1000–4999, the first ones seen; every
  other code (outside that range, or past the 16th) is counted under code `0`
  ("other"), so a peer cannot grow it with a new code per session.
* TCP: `connected ≤ settled`; `expectation_met + expectation_short = completed`
  when the request expects frames; short exchanges are application failures.
* UDP/DTLS: `exchanges_with_response + exchanges_silent = completed`;
  echoed and repeated payloads ≤ datagrams received; DTLS
  `completed + failed + timed_out ≤ attempted ≤ settled`; tunnels
  `established + refused + failed + timed_out + canceled = attempted ≤ settled`,
  setup samples = established, and `completed ≤ established`.

Progress snapshots are **one consistent cut**: a finished unit updates its
shard (metrics) and the ledger under the shard lock, and a snapshot locks
every shard before reading the ledger, so the identities above also hold in
live progress and in a crash report rebuilt from the last snapshot.

## Metrics

* **Latency** is the sum of attempt durations recorded by the engine
  (connect … last body byte, including redirects/retries; for streams and
  sessions, until the stream or session ended). For UDP/DTLS exchanges it is
  the time to first response instead, because an exchange's duration includes
  its fixed response window. Local work around it — preparation, token
  acquisition, retry backoff, record assembly — is the separate **setup**
  distribution, so a token refresh stall is visible without polluting unit
  latency.
* **Success** (the unit's success definition) and **failure** (transport,
  application or assertion failure, to the failure point) are separate HDR
  histograms. Percentiles exist only over units in them: with no successful
  unit, reports show "—", never 0 µs. A UDP exchange with no response
  observed is in neither.
* **Protocol distributions** — time to first message/event (streams),
  WebSocket round trips, UDP time to first response and DTLS handshake
  duration — are HDR histograms too (2 significant figures), merged across
  shards before percentiles, reported as summaries.
* **Timeouts are censored.** A send that hits a deadline is counted in
  `timeouts`, excluded from both distributions, and summarised in
  `timeouts_censored` (count, deadlines that elapsed, elapsed-at-abandonment)
  with the label *"a lower bound on the latency the target would have
  produced"*. Canceled sends have no latency.
* **Histograms are merged, never averaged.** Each shard (≤ 8, slots mapped
  round-robin) owns HDR histograms (1 µs – 1 h; 3 significant figures for
  success/failure, 2 for setup/lag/censored). Aggregation adds histograms and
  only then computes percentiles; the success and failure histograms are
  exported as base64 V2+DEFLATE so saved reports can be merged again. A test
  checks merged percentiles against a brute-force sorted array (within
  0.1 %) and shows that averaging per-worker p99s would be off by > 100×.
  Min/max/mean are exact; percentiles are clamped to the exact min/max.
* **Timeline**: one bucket per second (wider if the plan exceeds 3,600 s),
  capped at 3,600 buckets. Sends are bucketed by start (`started`) and by
  completion (`completed`, `failures`, success p50/p99 at 2 significant
  figures); `dropped` counts arrivals; `in_flight` is the peak; `warmup` and
  p99 start lag per bucket. Buckets are finalized one bucket late so their
  percentiles are complete.
* **Bytes** are logical header + body sizes per attempt (HTTP/2 header sizes
  are estimates), not wire bytes. Connections opened vs. reused come from
  engine evidence and match fixture ground truth in the tests.
* **Failure samples**: category = class + top diagnostic finding code (or
  failure kind / status / assertion label), ≤ 32 categories (overflow is
  counted under "other"), ≤ 5 examples of ≤ 400 characters each, built only
  from the engine's redacted record (method, redacted URL, outcome summary,
  failure message, failed-assertion message). Response bodies are never
  retained.

## Generator health and "target not achieved"

The worker samples its own process: peak CPU (user+system time over wall
time; 100 % = one core), peak RSS (`getrusage(RUSAGE_SELF)`), peak open
descriptors (`/dev/fd`, `/proc/self/fd` on Linux), and start-lag p99/max
(open workloads). On Windows the same three come from `GetProcessTimes`
(user+kernel time), `K32GetProcessMemoryInfo` (peak working set) and
`GetProcessHandleCount`. On any other platform they are `None` and the report
says the measurement is unavailable.

For open workloads `target_not_achieved` is set, with the reasons, when any
of these hold:

1. achieved/offered < 0.9 (e.g. arrivals dropped at `max_in_flight`);
2. start lag grows: mean per-bucket p99 lag of the last quarter > 50 ms and
   > 2× the first quarter;
3. p99 start lag over the measured window > 50 ms — every arrival may have
   started, but late, so the offered arrival process was not honoured.

The note states that the run does not establish the target's capacity.
Local port/address exhaustion (`client.connect.address_unavailable`)
gets its own generator note because it is a generator-side limit. Closed and
iteration workloads have no target rate, and say so.

## Worker process and IPC

The desktop app and the CLI run the worker by re-launching their own
executable with the fixed flag `--anvil-load-worker`. The standalone
`anvil-load-worker` binary speaks the same protocol and takes **no
arguments** (it exits with 64 if given any).

* **stdin, line 1**: one JSON `WorkerJob` (≤ 256 MiB): plan, run options,
  per-request specs and settings/auth/variable layers, the selected TLS and
  proxy profiles (and the proxy's own TLS profile), Ferrum trust profiles
  with their diagnostic-detail credentials removed, a map of **scoped secret
  values**, stored attachment bytes (base64, digest-verified: request bodies
  and the `.proto` files or descriptor set a gRPC request's schema needs) and
  the dataset bytes.
* **stdin, afterwards**: a `{"cancel":true}` line **or EOF** cancels the run
  (completion `canceled_by_user`). EOF means the parent went away, so a worker
  never keeps generating traffic for a dead app. `{"cancel":true,"reason":"lock"}`
  stops the run because the profile locked (completion `stopped_by_lock`).
* **stdout**: NDJSON `WorkerMessage`s — `started` (run metadata), `progress`
  (≤ 4/s; lossy under backpressure; carries a balanced snapshot plus only the
  timeline buckets finalized since the last delivered progress) and exactly one
  `report`. A refused job yields `error` and exit code 2, and the error text
  never quotes job content (serde messages can echo values). The `error`
  carries the refusal's kind (`invalid`, `not_acknowledged`, `unsupported`,
  `refused` with the typed LOAD-013 refusal, `io`, `protocol`, `report`) and
  its own message, and the controller returns the same `LoadError` the worker
  raised, so the host names the cause once and keeps a typed refusal typed.

**Secret handling.** `WorkerJob::from_load_job` resolves only the secrets the
plan's requests actually reference — the effective auth profile, the client
identities of the selected TLS profile and of the selected proxy's TLS
profile, the selected proxy password and a UDP request's datagram
PROXY-protocol authentication secret — through each context's own resolver.
A request of another protocol never ships a datagram secret, even with a
leftover UDP section. A unit test fails when the published schemas gain a
sensitive field that this scoping does not know about. Values travel only
over the stdin pipe (never argv or the environment, which other local users
can read), are held in zeroizing buffers, redact in `Debug`, and are rebuilt
in the worker as `MemorySecrets` / `MemoryAttachments`. A test checks that the
process table shows no job content, and that a scoped secret was used by
every send but never appears in the report.

**Cancel, drain and crash.** Cancel stops scheduling and further chain steps,
gives in-flight sends `cancel_drain_ms` (default 2 s), then cancels them and
waits 2 s more; anything still running is abandoned and reported as
`in_flight_at_end`. At the normal end of a schedule, in-flight iterations get
`graceful_stop_ms` (default 5 s) before the same sequence, and the report
notes how many were canceled. A cancel or vault lock during that graceful
drain still stops further chain steps at once, shortens the remaining wait to
`cancel_drain_ms`, and is the report's completion (`canceled_by_user` or
`stopped_by_lock`), not `completed`. `LoadController` forwards cancel, kills the
worker if it has not finished within its drain window plus 5 s, and — if the
worker dies without a report — rebuilds a **partial `worker_crashed` report**
from the last progress snapshot and the accumulated timeline, stating that
later sends and the outcome of the in-flight ones are unknown. A crash report
carries the plan's unit kind, taken from the job's first request when the
worker never announced its run. Dropping the controller closes stdin
(graceful cancel) and kills the worker after the same bound. The worker path
always comes from the host app, never from an imported plan. A worker exits
the process right after writing its report, so the runtime's blocking stdin
reader cannot keep a finished worker alive.

## Reports

* **JSON** (`report::to_json` / `open_json`): the domain `LoadReport`, sealed
  with `integrity_sha256` (SHA-256 of the canonical JSON with that field
  unset). Reopening verifies the hash, so metrics, configuration, engine
  version and dataset hash are proven unchanged. The typed
  `protocol_metrics` block (`ProtocolLoadMetrics`: `version` =
  `PROTOCOL_METRICS_VERSION` 1, `unit`, `semantics`, and one family block —
  `http`, `grpc` (+ `stream` for server streaming), `stream` (SSE),
  `websocket`, `tcp` or `datagram`) is part of the sealed content: changing a
  denominator breaks the seal. A report without `protocol_metrics` counts HTTP
  requests.
* **CSV**: `summary_csv` (`section,metric,value`) and `timeline_csv`. Cells
  starting with `= + - @` or control characters are prefixed with `'` to
  neutralise spreadsheet formula injection. The summary adds `unit,*` rows
  (kind, version, definitions) and one section per family (`grpc`,
  `grpc_status`, `stream` (with `messages_sent` for client and bidirectional
  gRPC), `websocket`, `websocket_close`, `tcp`, `datagram`, `dtls_handshake`,
  `tunnel`); `datagram,observed_received_per_sent` is labelled an
  observation, and empty distributions have empty values, not zeros: the
  summary `latency_success_us`, `latency_failure_us` and `setup_us` rows keep
  only `count` (0), and `timeouts_censored,elapsed_max_us` is empty without
  censored timeouts. In `timeline_csv`, a second with no successful unit has
  empty `success_p50_us` and `success_p99_us`. Start lag exists only for an
  open workload: for closed and iteration runs `generator,p99_schedule_lag_us`,
  `generator,max_schedule_lag_us` and the timeline's `p99_schedule_lag_us`
  are empty, and the HTML report and the desktop say "not measured".
* **HTML** (`html::to_html`): one self-contained file — inline CSS and inline
  SVG only, no JavaScript, no external fonts/images/stylesheets, and an
  embedded CSP (`default-src 'none'`). Every dynamic string is escaped,
  including the unit nouns of an imported report's protocol semantics;
  response-derived text (e.g. a header value quoted by a failed assertion) is
  rendered inert. Charts: sends completed/failed and arrivals
  dropped per second, success p50/p99 per second, status distribution; native
  SVG `<title>` hover and a timeline table as the accessible data view; light
  and dark themes. Partial runs and unmet targets carry banners. A
  **Protocol** section shows the unit's definitions and its denominators
  (gRPC codes with their names, stream and session counts, close codes by who
  closed, round trips or "not defined", frames, datagrams with the observed
  ratio labelled "not a delivery rate", DTLS handshakes, tunnels and their
  setup time; messages sent by client and bidirectional gRPC); labels use the
  unit's own nouns ("Successful sessions", "Failed exchanges").

The desktop report view and live panel show the same unit counts and a
protocol panel; the CLI prints one line per family after a run.

## Comparison

`compare(a, b)` first compares the **load unit**: runs of different units
(e.g. HTTP requests vs WebSocket sessions vs UDP exchanges) are **refused**
outright: `compatible = false`, one blocking difference (`load unit`), no
deltas, summary "Refused: …". Otherwise it lists semantic
differences. **Blocking** (latency deltas are withheld and the reasons
returned instead): engine, engine version, workload model, warmup handling,
observed protocol set, datagram path (direct, MASQUE tunnel or HBONE tunnel),
connection mode (only a *caution* for units that open their own connection
in either mode), dataset hash, request set. **Caution**
(deltas shown): request revisions, load level, completeness/partial,
generator saturation, report schema. Comparable runs get
success-latency deltas only when both have successful units, the achieved
rate, the **failed-unit ratio**, censored timeouts and dropped arrivals, plus
per-protocol ratios (non-OK and missing-status ratios, messages sent and
received per opened stream or session, tunnels established per attempted and
tunnel setup percentiles, time-to-first-message and round-trip percentiles, frames
per exchange, the observed received/sent datagram ratio and the
no-response ratio).

The failed-unit ratio is failed units over finished units (completed,
transport failures and timeouts; canceled and in-flight units are excluded).
A unit counts once however many ways it failed: a completed unit with an
application failure, a failed assertion or both is one failed unit, exactly
as `SendObservation::is_failure` decides per unit. Because
`application_failures` and `assertion_failures` may overlap, neither their
maximum nor their sum is that count; the ratio uses the failure-latency
distribution (one entry per failed non-timeout unit) plus the ledger's
timeouts, kept within the bounds the two counters imply.

## CLI

```
anvil load create <workspace> <name> --request <request>... (--vus N | --rate R | --iterations N)
          [--duration SECS] [--concurrency N] [--max-in-flight N] [--warmup SECS]
          [--abort-failure-pct PCT] [--fresh]
anvil load check <workspace> <plan>       # the plan's load unit, or why it is refused
anvil load preflight <workspace> <plan>   # destinations and planned load; nothing is sent
anvil load trust <workspace> <plan> [--reviewed <code>]   # review an (imported) plan, then mark it as yours so it can run; nothing is sent
anvil load run <workspace> <plan> --i-am-authorized [--json FILE] [--html FILE] [--csv FILE]
anvil load list <workspace>
anvil load reports <workspace>
anvil load export-jmx <workspace> <plan> --out plan.jmx [--secrets-file FILE] [--report FILE] [--force]
anvil load import-jtl <workspace> --file results.jtl [--plan <plan>] [--jmeter-version V] [--warmup SECS] [--json FILE] [--html FILE]
```

`export-jmx` and `import-jtl` are the [JMeter adapter](#jmeter-adapter-load-012):
`export-jmx` exits 3 when the plan is refused, and nothing is written then. It
also writes nothing when two destinations name the same file, or when
`<name>.dataset.csv` already exists beside `--out` (`--force` replaces it).
A request that follows redirects is refused (`redirect_destination_policy`,
see the export refusals below), and `anvil add` saves requests that follow them by default: save a request
for an exported plan with `anvil add … --no-follow-redirects` (the 3xx is then
the answer). `--max-redirects N` keeps following, at most N hops.

`--vus` and `--rate` hold the target for `--duration` (default 30 s) from the
start, with no ramp: the plan is a zero-duration step to the target followed by
a hold stage (`[{0 s → N}, {D s → N}]`). `--iterations` runs a fixed count over
`--concurrency` lanes (default 10). `--abort-failure-pct` sets the abort rule
over a 10 s window. `--fresh` selects the fresh connection mode; the default is
persistent. `--csv` writes the summary CSV.

`anvil load run` prints the iteration ledger (`counts`) on its summary line
and the unit ledger (`requests`) on the `sends:` line below it. Exit codes
follow the CLI convention (as `anvil send` and `anvil run`) and are decided
from the unit ledger, so a chain step's failed assertion counts whatever a
later step did:

| Code | When |
|---|---|
| 0 | the run completed and every unit passed |
| 2 | a unit failed an assertion, whatever else failed |
| 1 | otherwise, a unit failed (transport failure, timeout, application failure), the run was partial or did not complete (canceled, aborted by its rule, worker crash, profile locked), or a `--json`/`--html`/`--csv` file could not be written after the run (the summary is printed first, the report is saved in the workspace, and the error names the file) |
| 3 | the run could not start: refused plan, missing `--i-am-authorized`, a `--json`/`--html`/`--csv` path that cannot be written (checked before anything is sent), locked profile, usage error |

## Measured on this hardware (not product claims)

Apple M4, 10 cores, 16 GB, macOS 26.6.1, release build. The fixture HTTP
server ran in the benchmark process on the same machine; the load engine ran
in a separate `anvil-load-worker` process, whose own CPU/RSS is reported.
The host was shared with other builds (1-minute load average 9–26 during
runs), so these are observations of a contended laptop, not baselines.
Reproduce with `cargo build --release -p ferrum-anvil-load --bins --examples` and
`target/release/examples/loopback_bench` (1 s warmup on timed runs). Release
profiles are compared separately, on hosted runners: see
[performance.md](performance.md#load-throughput-by-release-profile).

| Scenario (5–6 s) | Observed | Worker CPU (mean / peak, % of one core) | Worker peak RSS |
|---|---|---|---|
| Closed, 32 VUs, persistent, `GET /` | 91,169 / 100,569 / 107,343 iterations/s (three runs); success p50 232–261 µs, p99 0.6–1.0 ms; 0 new connections after warmup | 513–667 % / 591–729 % | 28–29 MiB |
| Open 2,000/s, `max_in_flight` 256, `GET /` | 2,000/s achieved in every run; p99 start lag 1.8 ms and 5.4 ms, but 55 ms (max 88 ms) in a run where host load spiked to 26 | ~28 % / 27–40 % | 26–37 MiB |
| Open 500/s, 20 ms backend | 500/s achieved; success p50 21.2–21.6 ms; p99 start lag 1.5–2.1 ms, but 221 ms (max 269 ms) in the contended run | 8–12 % / 13 % | 27–35 MiB |
| 3,000 iterations × 8, fresh connections | 23,141–29,767 iterations/s; 3,000 connections opened, 0 reused | 227–287 % peak | 24 MiB |

Observations that shaped the implementation:

* The contended runs kept the achieved/offered ratio at 100 % while arrivals
  started up to ~270 ms late. That is why a p99 start lag above 50 ms marks
  the target as not achieved.
* An unbounded fresh-connection run (8 VUs for several seconds) exhausted the
  machine's ephemeral ports: 16,359 sockets in `TIME_WAIT` against a range of
  16,384 (49152–65535). Every later connection failed with
  `address_unavailable` until they drained. With `net.inet.tcp.msl` = 15 s
  (TIME_WAIT 30 s), one source address sustains at most ~16,384 / 30 s ≈ 546
  new connections/s on this OS. Reports call this out as a generator-side
  limit.
* One worker process used ~5–7 cores at 91–107k iterations/s for a trivial
  response. Each send runs the full engine path (preparation, diagnostics,
  record assembly) that buys parity with manual Send; the per-send cost has
  not been profiled yet.

## Bounds

| Bound | Value |
|---|---|
| Virtual users / concurrency / `max_in_flight` | ≤ 5,000 / ≤ 5,000 / ≤ 10,000 |
| Arrival rate / duration / iterations | ≤ 100,000/s / ≤ 24 h / ≤ 100 M |
| Chain length | ≤ 64 steps |
| Response bytes captured per send | ≤ 1 MiB by default (the executor's `response_capture_bytes`; never above the request's `limits.capture_bytes`, which is 8 MiB by default) |
| Metric shards | ≤ 8 |
| Timeline | ≤ 3,600 buckets |
| Failure categories / examples / example length | 32 / 5 / 400 chars |
| Destinations / protocols listed | 16 / 8 |
| Progress events | ≤ 4/s, worker stdout queue of 8 (lossy for progress only) |
| Job size / controller message size | 256 MiB / 64 MiB |
| Drain windows | graceful stop 5 s, cancel drain 2 s, hard-cancel grace 2 s, controller kill margin 5 s |

## JMeter adapter (LOAD-012)

`anvil-jmeter` exports a plan to Apache JMeter and imports JMeter's results.
The native engine stays the default. The adapter exports a declared subset
for teams that run JMeter, and every setting outside that subset is refused
or listed.

### Export (`anvil load export-jmx`; desktop: **Export to JMeter…** in the plan editor)

The export writes a JMeter 5.x test plan (`.jmx`, targeted and tested with
Apache JMeter 5.6.3) for `jmeter -n`. Each step is prepared the way a load run
prepares it: `anvil_engine::prepare::prepare_http` with the step's frozen
context. So the method, the URL with its query encoding, the headers
(including the inferred `Content-Type`, `User-Agent: Ferrum-Anvil/…`,
`Accept` and `Accept-Encoding`) and the body bytes come from Anvil. One
change: the inferred `Accept-Encoding` drops `zstd`, which JMeter 5.6.3 cannot
decode (it offers `gzip, deflate, br`), and the report says so. Some values
change on every iteration: dataset cells, values extracted by an earlier chain
step, `{{anvil.iteration}}`, `{{anvil.vu}}` and dynamic helpers. Those values,
and secrets, are replaced by alphanumeric markers before preparation (no
encoder changes them). In the prepared request each marker becomes a JMeter
expression. Inside a query parameter or a form body the expression is wrapped
in `${__urlencode(…)}`, because Anvil encodes values there. All other text
from the plan and its requests stays literal in the test plan: the host, path,
headers, body, credentials' user names, assertion values, extraction
expressions and the dataset file name are escaped for JMeter's function parser
where they contain `${`, and an element name (a plan, request or assertion
name) shows `${` as `$ {`. JMeter never evaluates such text.

| Anvil | JMeter element |
|---|---|
| HTTP request (HTTP/1.1) | HTTP Request sampler (HttpClient4): method, protocol, host, port, path with query, raw body |
| headers (configured and inferred) | HTTP Header Manager under the sampler |
| Basic auth | HTTP Authorization Manager under the sampler (scoped to its origin; JMeter sends Basic preemptively) |
| Bearer auth, header or cookie API key | the header in the sampler's Header Manager |
| query API key | a query parameter in the sampler's path (`${__urlencode()}`) |
| closed workload (virtual users, stages) | one Thread Group per increase of virtual users: its threads, ramp-up, start delay and duration to the end of the schedule |
| think time | Flow Control Action (pause) at the end of each iteration |
| open workload (arrival rate, stages), fresh connections, an in-flight cap that never binds | Open Model Thread Group: `rate(0/s)`, then `even_arrivals(D s) rate(R/s)` per stage, then `pause(5 s)` (Anvil's graceful stop) |
| iteration workload | Thread Group with min(concurrency, iterations) threads and loops; a shared Counter gate stops the iterations beyond the count |
| sequential chain | samplers in order. Each later sampler sits in an If Controller that runs only when the previous sample got an HTTP status (Anvil stops a chain at a transport failure or timeout) |
| weighted mix | Random Variable (1 to the total weight, per iteration, seeded with the plan seed) and one If Controller per request |
| dataset | CSV Data Set Config (`<name>.dataset.csv` next to the plan, every cell quoted, shared by all threads, recycled) |
| `{{anvil.iteration}}` / `{{anvil.vu}}` | a Counter shared by all threads, from 0 / `${__intSum(${__threadNum},offset)}` |
| `{{$uuid}}`, `{{$timestamp}}`, `{{$timestampMs}}`, `{{$randomInt a b}}` | `${__UUID()}`, `${__time(/1000,)}`, `${__time(,)}`, `${__Random(a,b,)}` (exceptions: `dynamic_helper` below) |
| status assertions (equals, not equals, in) | Response Assertion on the response code |
| header assertions (exists, not exists, equals, contains) | Response Assertion on the response headers (a pattern; header names case-insensitive) |
| body assertions (contains, not contains, equals, not equals; ASCII) | Response Assertion on the response text (substring or equality) |
| JSONPath assertions (exists, equals) on a simple path (`$` with `.name`, `['name']`, `[index]`) | JSON Assertion |
| latency assertion | Duration Assertion |
| JSONPath (simple path), header and status extractions | JSON Extractor; Regular Expression Extractor on the headers or the response code |
| cookie jar per virtual user | HTTP Cookie Manager per thread, kept across iterations |
| timeouts | the sampler's connect timeout, and its response timeout set to the larger of Anvil's response-headers and body-idle timeouts |
| secrets | `${__P(anvil.secret.<name>,)}` properties; a setUp thread group stops the test before any traffic when one is not set (`__isPropDefined`, so a value is never read into an expression) |

**Refused**: the export lists every reason, writes nothing and exits 3.

| Code | Why |
|---|---|
| `strict_tls` | An `https` request that Anvil sends with certificate and host-name verification (the default, or a TLS profile that verifies). JMeter's HTTP samplers accept any certificate, trusted or not. A JMeter run would silently accept an untrusted certificate that Anvil refuses. Only a TLS profile that already turns verification off (the same behaviour) is exported, and the export report says so. The hosted round trip demonstrates both halves. |
| `tls_setting` | A client certificate (JMeter has a JVM-wide keystore only), TLS 1.3 minimum, a server-name override or a SPIFFE identity. |
| `http_version` | HTTP/2, h2c or HTTP/3, and the automatic policy over `https` (it negotiates HTTP/2). JMeter's HttpClient 4 speaks HTTP/1.1 only. |
| `unsupported_protocol` | WebSocket, gRPC, SSE, TCP, UDP/DTLS and MCP units. JMeter's core samplers have no equivalent. |
| `load_refusal` | Any plan a native run refuses (LOAD-013 refusals such as early data). |
| `invalid_plan` | Only from the `anvil-jmeter` library: a plan that fails the load plan's own validation (such as no requests, every weight zero, or an empty or overlong schedule), or a request of the plan that is missing. The CLI and the desktop app check both before the export and report an ordinary error instead of a refusal. |
| `does_not_prepare` | A request that the export cannot prepare: a variable that does not resolve, an invalid URL or header, a method that comes from a per-iteration value or a secret, or a body above the request-body limit that holds no per-iteration values or secrets. |
| `proxy`, `dns`, `retries`, `proxy_protocol` | A proxy profile, DNS overrides or a custom resolver (which only a bundle or a backup can bring) or an IP preference, automatic retries, a PROXY protocol header. |
| `method` | A method that JMeter's HTTP sampler does not send. It sends GET, POST, HEAD, PUT, OPTIONS, TRACE, DELETE, PATCH, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK, REPORT, MKCALENDAR and SEARCH. |
| `url` | A URL whose host contains a per-iteration value or a secret. |
| `body` | GraphQL and SOAP bodies: Anvil judges their outcome from the response body, JMeter judges by status. Multipart and binary bodies: the export writes no attachments. A body with a method other than POST, PUT, PATCH or DELETE. A body that per-iteration values or secrets can take above the request-body limit. |
| `auth` | JWT, OAuth 2, HMAC, DPoP, WS-Security, JWT-SVID and multi-auth (Anvil generates them per send, which JMeter core cannot do); invalid Basic auth user names (containing `:`, non-ASCII characters, or unverifiable runtime substitutions); invalid Cookie API key names/values; or Bearer / header API key values that are not valid ASCII HTTP header values or substitute runtime values whose ASCII validity cannot be established at export. |
| `header` | A header whose name comes from a per-iteration value or secret, or whose value holds a line break, control character, non-ASCII character (JMeter's HttpClient 4 alters non-ASCII header bytes on the wire), or a runtime substitution (such as a response extraction) whose ASCII validity cannot be verified at export. (A configured header with a literal CR/LF value may fail native request preparation first as `does_not_prepare`.) |
| `assertion`, `extraction` | Kinds without an equivalent that judges the same way: patterns (Rust vs Perl 5 regular expressions), XPath, JSON Schema, gRPC, message counts, diagnostics, MCP and JSON-RPC. Comparisons outside the table above. Body assertions with an empty expected value (JMeter's Response Assertion short-circuits empty responses before comparing patterns). A non-simple JSONPath. |
| `dynamic_helper` | `{{$isoTimestamp}}` (JMeter formats in local time), `{{$counter}}`, `{{$randomFrom}}`, and a `{{$randomInt}}` whose arguments are not two whole numbers, whose range is empty or whose upper bound is 9223372036854775807 (JMeter's `__Random` overflows), where a request uses them. |
| `workload` | A closed workload whose virtual users decrease (JMeter's core thread groups stop all their threads together) or whose schedule produces zero active virtual users, or an open workload whose stages round down to 0 arrivals in JMeter. |
| `mix_weight_range` | A weighted mix whose weights add up to more than 2147483647, the largest value of JMeter's Random Variable. A native run accepts such a plan; scale the weights down to export it. |
| `abort_rule` | An abort rule: JMeter has no equivalent, and dropping it would remove the target's protection. |
| `destination_policy` | An unspecified, multicast, or reserved IP literal that Anvil's destination network-zone policy refuses. |
| `redirect_destination_policy` | A request that follows redirects. Anvil enforces its per-hop destination network-zone policy on every redirect hop (blocking redirects into private, loopback, or other unapproved network zones), whereas JMeter follows redirects to any host without network-zone enforcement. Turn off following redirects for the request. |
| `redirect_tls` | Additional diagnostic on a cleartext redirect-following request (every redirect-following request is already refused by `redirect_destination_policy`), emitted unless the request uses the HTTP/1.1-only version and a TLS profile with verification off and no client identity, TLS 1.3 minimum, server-name override, or SPIFFE identity: a redirect can lead to an `https` URL where Anvil enforces those TLS/HTTP settings, whereas JMeter accepts any certificate over HTTP/1.1. Turn off following redirects for the request. The hosted round trip shows the redirect refused, and both engines recording the 302 alike with following off. |
| `redirect_method` | A request with a method other than GET or HEAD that follows redirects. JMeter re-sends a redirected request as GET without its body; Anvil keeps a 307's or 308's method and body. |
| `redirect_basic_auth`, `redirect_query_auth`, `redirect_host_header`, `redirect_mcp_session`, `redirect_content_type`, `redirects` | Additional diagnostics on a request that follows redirects (already refused by `redirect_destination_policy`). The first five name what JMeter handles differently from Anvil on a redirect hop: Basic auth, a query API key, or an explicit `Host`, an `Mcp-Session-Id` or a `Content-Type` header (explicit or inferred from the body). `redirects`: the plan's requests follow different numbers of redirects, and JMeter's limit is one global property. Turn off following redirects for the request. |
| `content_length_header`, `transfer_encoding_header` | An explicit `Content-Length` or `Transfer-Encoding` header that JMeter's HttpClient 4 sampler discards, rejects, or rewrites. |
| `host_header` | An explicit `Host` header whose wire form JMeter's HttpClient 4 sampler would rewrite (appending a non-default sampler port to a portless `Host`, stripping an explicit default port, normalizing non-canonical port text, or resolving a dynamic template). |
| `url_credential` | A credential-named query value written into the URL itself with literal text (`?access_token=…`), or a dynamic raw URL query name paired with a literal value (`?{{param}}=…`). The test plan would hold it; move it to the request's query parameters or an API key auth, where it becomes a property. A secret variable there becomes a property. |
| `body_credential` | A credential-named field with literal text in a body kept as URL-encoded form text (`x-tenant=…`), or a dynamic name there paired with a literal value. The names are read decoded, under the current redaction names. The test plan would hold the value; make the body form fields, where it becomes a property, or use a secret variable. |
| `url_path` | A URL path with an empty (`//`) segment (which Anvil sends verbatim whereas JMeter's HttpClient 4 sampler collapses), or a dataset/secret/unverified dynamic path substitution that could introduce `?` or `#` delimiters (which Anvil parses as query/fragment delimiters before sending) or `//` segments. |
| `url_port` | A request URL targeting explicit port `0`, which JMeter interprets as the scheme's default port (`80` or `443`). |
| `timeout` | A mapped connect, response-headers, or body-idle timeout outside JMeter's positive 32-bit millisecond range (`1..=2147483647` ms; JMeter treats `0` as no timeout). |
| `open_cap`, `open_connections` | An open workload whose in-flight cap could bind: JMeter's open model has no cap and its socket read timeout does not bound a slow-streaming response, so JMeter would start arrivals Anvil drops. The cap must be at least the schedule's total possible arrivals. In the persistent connection mode Anvil reuses connections across arrivals, which JMeter's per-arrival threads cannot; choose the fresh mode. |
| `accept_encoding` | An explicit `Accept-Encoding` offering a coding JMeter 5.6.3 cannot decode (anything but gzip, deflate, br and identity), or automatic decompression turned off (Anvil keeps compressed responses encoded, whereas JMeter's HttpClient 4 sampler automatically decompresses them regardless of the request's `Accept-Encoding` header). |
| `redirect_credentials` | A request that follows redirects while it carries credentials in headers or its body. JMeter's Header Manager sends them to every redirect target, and Anvil never forwards them to another origin. Turn off following redirects for the request. |
| `cookies` | Requests that differ in cookie handling, a manual `Cookie` header while cookies are on, or an open workload with cookies enabled (Anvil reuses each slot's cookie jar across arrivals even in fresh mode, whereas JMeter starts a new cookie jar per arrival). |
| `dataset`, `dataset_secret`, `scope` | A dataset row without a value for a column, a cell with a line break, sensitive columns without the secret path, or steps of an unopened import root. |
| `secret_mixed` | A credential field that mixes literal text with a per-iteration value, or a secret variable whose template depends on a per-iteration value or dynamic helper. |
| `secret_unavailable` | A secret value that `--secrets-file` has to write cannot be resolved (check the vault and the active variables). Without it: text at Anvil's 8 MiB variable-expansion limit that uses a vault variable, whose length the export cannot check without reading the secret. |
| `lint` | A JSON or XML body that takes per-iteration values or secrets under a blocking lint policy: Anvil lints every iteration's body and does not send an invalid one, JMeter cannot. Set the lint policy to warn or off. Also a body that fails lint under a blocking policy (Anvil never sends it). |
| `reserved_text` | A request, its auth or its variables contain the text `ANVILJMX` in any letter case, or expand to it before secrets, dataset cells and extracted values are filled in. The export reserves it for its own markers. |
| `xml_character` | A character that an XML 1.0 test plan cannot carry, such as most control characters. |

**Listed** in the export report (`--report FILE`, and printed): dataset row
order, ramp timing (JMeter starts a ramp's first thread at its start), the
open model's per-stage rounding, weighted-mix
randomness, DNS resolution without Anvil's destination network-zone checks,
redirect responses without `Location` (301, 302, 303, 308, and
307 on GET/HEAD: Anvil keeps the completed response, whereas JMeter records a
transport failure and skips later chain steps even with Follow Redirects off),
`Connection: close` in fresh mode, timeouts and response limits
JMeter does not enforce, header assertions (any line vs Anvil's first value; see
[How assertions compare](runner.md#how-assertions-compare)),
body evaluation beyond Anvil's 1 MiB load capture and response charset decoding
(Anvil evaluates body assertions on UTF-8 bytes whereas JMeter decodes using
the response's declared charset), the encoding of
per-iteration values in queries (JMeter's `__urlencode` uses form encoding:
spaces become `+`, `*` stays literal, and `~` becomes `%7E`, whereas Anvil's
RFC 3986 percent-encoding encodes spaces as `%20`, `*` as `%2A`, and leaves
`~` literal), Basic credential
encoding, empty values for extractions that match nothing, the inferred
`Accept-Encoding` without `zstd`, and warmup (JMeter records it, and the import
excludes it again).

**Secrets.** No secret value is written to the `.jmx`. Vault values, secret
variables, credential-named variables and fields, and auth credentials become
`anvil.secret.*` properties, which the report lists by name and purpose,
never by value. Only `--secrets-file FILE` (desktop: the export dialog's
secrets option, then a second save dialog) writes their values: a new
owner-only (0600) properties file for `jmeter -q FILE` (the CLI never writes
over an existing file). Credentials then never appear in JMeter's command line.
Without it, JMeter stops in the setUp thread group before any traffic. A
dataset with sensitive columns needs the same explicit path, and its CSV is
then written owner-only. Secret output is refused on Windows, where a new file
inherits its folder's access list and could be readable by others; export
without it there and set the properties another way. Replacing an existing
dataset file (`--force` / replace dataset) pins the existing file via a live
descriptor across the atomic move on Linux, Android, macOS, and Windows NTFS;
on macOS this requires read or write permission on the existing file (mode-`000`
files return a permission error until made readable/writable or removed). On
other Unix targets or filesystems without reliable file identity and atomic
exclusive rename (such as FAT/exFAT, ReFS, or Linux NFS), existing-file
replacement is refused while fresh exports to an unoccupied destination still
succeed. The printed run command
quotes its paths. It names the secrets file by a placeholder; the desktop never
learns where files were saved, so it shows the command for the plan's folder.

### Import (`anvil load import-jtl`; desktop: **Import** under Reports)

A JMeter result file, CSV (with field names, JMeter's default) or XML JTL,
becomes a saved `LoadReport`. Its engine is `apache-jmeter`, and its engine
version is `jmeter/<version>+jtl-<format>`. Each top-level sample is one HTTP
request unit, classified by the unit ledger's rules: a 3-digit status is a
complete response; 400 or above is an application failure; a failed assertion
is an assertion failure when JTL includes assertion detail (`failureMessage` in
CSV, or `<assertionResult>` in XML when `jmeter.save.saveservice.assertions=true`).
Because the default exported run command sets
`-Jjmeter.save.saveservice.assertions=false` to keep response data out of XML
JTL files, a failed assertion on a 2xx/3xx status under that default command is
recorded without assertion detail and imported as an application failure. `Non HTTP response code: …` is a transport failure,
or a censored timeout for socket and connect timeouts. Redirect and embedded
sub-results are not counted. The report has the usual HDR histograms,
statuses, bounded failure categories and a timeline. Failure examples carry
only the label, the status or exception class and the assertion name, never a
failure message (those can quote response bodies). JMeter latencies are whole
milliseconds; there is no setup time, generator health or connection
evidence, and the report says so. A result file holds samples, not
iterations, so the iteration ledger repeats the request ledger. With `--plan`
the report carries that plan (and excludes its warmup). Comparing it with an
Anvil run of the plan lists the engine as a blocking difference and withholds
latency deltas: the two engines' metrics are not automatically comparable as
identical.

The file is untrusted input. It is streamed twice, never loaded whole, and
memory stays bounded: histograms, at most 3,600 timeline buckets with a small
millisecond histogram each, about 30 MiB at most. The limits are 4 GiB,
50 million samples, 1 MiB per CSV record or XML event (enforced while reading)
and an XML depth of 32. XML is read with a pull parser that processes no DTD.
A `DOCTYPE` is refused, only the predefined entities and character references
are decoded, and any other entity reference is an error. Entity expansion and
external entities are therefore impossible. Timestamps must be sample-start
millisecond epochs (`sampleresult.timestamp.start=true` and
`jmeter.save.saveservice.timestamp_format=ms`, which Anvil's exported run
commands pin automatically; external JTL files recorded with end timestamps
shift warmup cutoffs and duration), and non-HTTP samples are refused. A CSV file names no sampler type
(a JDBC sample also writes status 200), so every CSV sample needs its HTTP URL
(the `URL` column, `jmeter.save.saveservice.url=true`); otherwise import the
XML file, which names each sample's type. An XML file must end with its closing
`</testResults>`: a truncated file (an interrupted run) is refused rather than
imported as a completed run. The record limit is exact: the reader's
read-ahead allowance only bounds memory, and each record's or event's own byte
span is checked against the limit.

### Hosted round trip

`.github/workflows/jmeter.yml` downloads Apache JMeter 5.6.3 from
`archive.apache.org`, verifies its SHA-512 against the pin, and runs
`crates/anvil-jmeter/tests/jmeter_roundtrip.rs` against the loopback fixture
server:

* `load_012_jmeter_runs_the_exported_chain_and_the_import_matches_anvil`: a
  two-step chain (dataset, secret bearer token from `-q`, assertions, an
  extraction feeding step 2, a 404 every other iteration). JMeter's CSV and
  XML results import as 20 requests (15 × 200, 5 × 404). The fixture received
  exactly what Anvil prepares (headers, query, the secret, the extracted
  value), and the native engine counts the same units.
* `load_012_jmeter_without_the_secret_properties_stops_before_any_traffic`.
* `load_012_jmeter_accepts_an_untrusted_certificate_so_strict_tls_is_refused`:
  the native engine refuses the lab CA's certificate, the export refuses the
  strict plan, and with verification turned off JMeter completes every request
  against the same untrusted certificate.
* `load_012_jmeter_runs_closed_open_and_mixed_workloads`.
* `load_012_jmeter_redirect_to_an_untrusted_https_target_is_refused_or_matches`:
  a cleartext request redirected to the untrusted https fixture fails in the
  native engine and is refused by the export; with following off, JMeter and
  the native engine both record the 302 and nothing reaches the https target.

## Limitations

* The JMeter adapter exports HTTP request plans only and refuses the settings listed in [JMeter adapter](#jmeter-adapter-load-012).
* **Refused protocol combinations**: see the table above. Native
  client-streaming and bidirectional gRPC are supported load units
  (`grpc_client_stream`, `grpc_bidi_stream`). There is no "long-lived
  stream" load action yet (sessions held open while messages are sent at a
  rate); a WebSocket session unit is connect →
  scripted messages → close.
* WebSocket round trips pair the i-th scripted data message with the i-th
  data message received (the adapter sends the whole script, then reads), so
  they fit echo-style exchanges; a session whose reply arrives before its
  message, or whose transcript exceeded the 2,000-entry bound, is counted as
  unpaired and contributes no round trip.
* UDP payload observations compare bytes within one exchange only: "echoed"
  means byte-identical to a datagram sent in that exchange, "repeated" means
  identical to an earlier received one. Neither is a delivery or duplication
  claim.
* A pooled gRPC channel that the peer closes between the pool's liveness
  check and the next call fails that call like any call (it is not retried);
  the channel is then replaced.
* Per-unit distributions of message counts (messages per stream or session)
  are reported as totals and means, not percentiles.
* HTTP/3 with the automatic policy re-attempts QUIC for every request (there
  is no "QUIC broken" memory); each failed attempt is counted and its time is
  part of the request's latency.
* One worker process per run; there is no multi-process or multi-host
  distribution yet, although `Metrics` and the exported histograms merge.
* Cookie jars are per slot and persist across that slot's iterations.
* `{{$counter}}` restarts for every send (the engine creates a resolver per
  send); use `{{anvil.iteration}}`, dataset rows or `{{$uuid}}` for unique
  values.
* Timeline percentiles are success-only, at 2 significant figures; a record
  that lands after its bucket was finalized updates counts but not
  percentiles.
* Peak CPU is sampled at the progress cadence (≥ 250 ms), so short bursts are
  averaged. On Windows the descriptor count is the process handle count
  (handles of every kind), not only sockets and files.

## Matrix coverage

| Case | Test(s) |
|---|---|
| LOAD-001 | `load_001_open_arrivals_balance_with_drops_and_lag` |
| LOAD-002 | `load_002_closed_vus_rate_falls_with_slow_backend` |
| LOAD-003 | `metrics::tests::load_003_merge_histograms_before_percentiles` |
| LOAD-004 | `load_004_timeouts_are_censored_and_counted_separately`, `metrics::tests::load_004_…` |
| LOAD-005 | `load_005_fresh_hmac_nonce_and_valid_signature_per_send` |
| LOAD-006 | `load_006_oauth_refresh_is_single_flight_under_load` |
| LOAD-007 | `load_007_generator_saturation_is_reported_not_blamed_on_target`, `report::tests::load_007_late_starts_…` |
| LOAD-008 | `load_008_load_sends_the_same_request_as_manual_send` (headers, auth, strict TLS failure, TLS profile) |
| LOAD-009 | `load_009_worker_crash_…`, `load_009_cancel_through_controller_…`, `load_009_stdin_eof_cancels_worker_…` |
| LOAD-010 | `load_010_bounded_samples_under_sustained_failures_and_large_bodies`, `metrics::tests::load_010_…` |
| LOAD-011 | `load_011_report_roundtrip_and_html_escape_response_content`, `report::tests::load_011_…`, `html::tests::load_011_…` |
| LOAD-012 | `crates/anvil-jmeter/tests/export.rs` (`load_012_*`: strict TLS refused, unverified TLS listed, unsupported protocols and settings refused with every reason, element mapping, secrets as properties, workloads), `tests/jtl.rs` (`load_012_jtl_*`: CSV/XML import, warmup, DOCTYPE and entities refused, limits), `crates/anvil-cli/tests/cli_jmeter.rs`; hosted round trip with Apache JMeter 5.6.3 (`tests/jmeter_roundtrip.rs`, `.github/workflows/jmeter.yml`) |
| LOAD-013 | `load_013_udp_sends_more_than_it_receives_and_never_claims_delivery` (lossy, silent, duplicating and closed-port UDP: sent and received separate, silence neither success nor failure, no latency without a response); `load_protocols.rs` (HTTP/3 forced and fallback, unary gRPC codes/missing status/channel reuse over HTTP/2, HTTP/3 and gRPC-Web HTTP/1.1, server streams and deadlines, client-streaming and bidirectional calls (messages sent, codes, channel reuse, deadlines), SSE stop conditions, WebSocket sessions/RTT/rejections/abnormal ends, TCP expectations/partial frames/peer closes, DTLS handshakes, UDP and DTLS through HBONE and UDP through MASQUE (one counted tunnel per exchange, proxy refusals incomplete and nothing reaching the target), typed refusals (incl. mixed tunnels, gRPC calls the engine refuses on every send, MASQUE through a proxy profile), acknowledgement and lock-stops-run through the worker for every protocol, cross-protocol comparison refused, integrity over protocol metrics); `cli_load.rs` (CLI parity); `specs_load.rs::load_plan_check_…` (app preflight), `specs_load.rs::load_preflight_warns_…`, `specs_load.rs::load_preflight_uses_transport_dns_overrides_for_loopback_judgments`, `specs_load.rs::load_preflight_checks_oauth_urls_with_per_run_values` and `specs_load.rs::load_preflight_judges_every_proxy_profile_after_no_proxy` and `load_preflight_security.rs` (fixed-address locality, changing and silent DNS, escaped raw hosts, connector proxy spelling, recording HTTP/SOCKS5/HBONE target and OAuth routes, NO_PROXY, proxy-received HTTP/1.1/h2c authority, cleartext session CONNECT targets, canonical/custom/dataset MASQUE routing with recorded UDP/DTLS CONNECT-UDP paths, and zero token requests for nested OAuth conflicts); `LoadView.test.tsx` (renderer); lab `LOAD-013-grpc`, `LOAD-013-ws`, `LOAD-013-udp` (streams profile, real gateway) |
| LOAD-014 | `compare::tests::load_014_incompatible_runs_withhold_latency_deltas` |

### Live lab check (real gateway)

The `streams` lab profile runs three short, low-rate load plans through the
real Ferrum Edge gateway (loopback only) and compares Anvil's counts with
independent ground truth:

* `LOAD-013-grpc` — 30 unary calls over h2c (3 virtual users, persistent),
  dataset rows choosing OK or PERMISSION_DENIED: Anvil reports
  `status_codes = [(0, 20), (7, 10)]`, 20 success samples, ≤ 3 connections;
  the backend received exactly 30 calls and the gateway's transaction log
  holds 30 `/anvil.lab.v1.Echo/Unary` lines with `grpc_status` 0 × 20 and
  7 × 10.
* `LOAD-013-ws` — 10 WebSocket sessions (2 messages each, `expect_messages`
  2): 10 opened and closed cleanly by Anvil with 1000, 20 messages each way,
  20 round trips; the backend received exactly 20 messages and the gateway
  logged 10 upgrades and 10 session ends.
* `LOAD-013-udp` — 5 exchanges of 4 datagrams to the lossy backend: Anvil
  reports 20 sent and 10 received as separate counts with no delivery claim,
  while the backend's own log shows all 20 arrived.

Each runs in the trusted and untrusted passes against the default lab pin
(`lab/gateway/RELEASE.lock`, v1.5.0, the default supported release), on pull requests and twice a week (Tuesday, Friday).
