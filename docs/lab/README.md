# Failure lab

The failure lab (`crates/anvil-lab`) runs failure-matrix scenarios through Anvil's engine against a
**real, pinned Ferrum Edge release binary** and controllable local fixtures, all on loopback. No
gateway response is mocked. Each scenario checks Anvil's conclusion against independent ground
truth (fixture logs, the gateway's operator log, admin endpoints) that the engine never sees.

The selected default is the source-audited **v1.7.0 release**
(`lab/gateway/RELEASE.lock`, also `lab/gateway/releases/v1.7.0.lock`); its hosted Anvil
qualification status is in the
[source delta audit](../audit/gateway-1.7.0-delta.md#qualification-status).
v1.6.0 (`lab/gateway/releases/v1.6.0.lock`, [audit](../audit/gateway-1.6.0-delta.md)),
v1.5.0 (`lab/gateway/releases/v1.5.0.lock`, [audit](../audit/gateway-1.5.0-delta.md)),
v1.4.0 (`lab/gateway/releases/v1.4.0.lock`, [audit](../audit/gateway-1.4.0-delta.md)),
v1.2.0 (`lab/gateway/releases/v1.2.0.lock`, [audit](../audit/gateway-1.2.0-delta.md)),
v1.1.0 (`lab/gateway/releases/v1.1.0.lock`, [audit](../audit/gateway-1.1.0-delta.md)) and
v1.0.1 (`lab/gateway/releases/v1.0.1.lock`, [audit](../audit/gateway-1.0.1-delta.md)) stay
supported and run with `--release <tag>`.
Pre-1.0 releases (`0.9.x`) and their locks were retired for Anvil `1.0.0`. Scenario code
expects the signals of every supported release. v1.1.0 changed no signal a scenario depends
on. v1.2.0 changed two, and those scenarios check the release under test: the body text of
`EXT-E21-REQ-DUP`, and the outcome the second lookalike of `UP-018` matches. The source audits of v1.4.0, v1.5.0,
v1.6.0 and v1.7.0 found no change to a signal a scenario depends on.

## Running

```sh
lab/scripts/fetch-gateway.sh              # download + verify the default pin into lab/bin/<release>/
lab/scripts/fetch-gateway.sh v1.0.1       # a release by tag (lab/gateway/releases/<tag>.lock)
ulimit -n 4096

cargo run -p anvil-lab -- verify                          # print the verified binary's identity
cargo run -p anvil-lab -- list                            # profiles and scenario counts
cargo run -p anvil-lab -- list <profile>                  # scenario ids of one profile
cargo run -p anvil-lab -- run <profile> --untrusted-pass  # or `run all`
cargo run -p anvil-lab -- run <profile> --scenario <ID>   # repeatable; an unknown ID is refused
cargo run -p anvil-lab -- up <profile>                    # keep fixtures + gateway up until Ctrl-C
cargo run -p anvil-lab -- --release v1.0.1 run <profile> --untrusted-pass
```

`fetch-gateway.sh` needs an authenticated `gh`. CI usage is described in
[ci.md § Lab gateway on CI](../ci.md#lab-gateway-on-ci).

- **Release.** `--release <tag>` (or `$ANVIL_LAB_RELEASE`) selects
  `lab/gateway/releases/<tag>.lock`; otherwise the lab uses `lab/gateway/RELEASE.lock`. The trusted
  Ferrum profile of every profile declares that release's compatibility id (`ferrum-edge-1.7.0`
  by default), so diagnoses use its catalog. `run` and `up` refuse to
  start a release Anvil has no catalog for (or only one audited at another commit).
- **Binary lookup.** `$ANVIL_LAB_FERRUM_BIN`, then `lab/bin/<release>/<asset>`, then
  `../lab-bin/<release>/<asset>`, then the legacy unversioned `lab/bin/<asset>` and
  `../lab-bin/<asset>` (`crates/anvil-lab/src/gateway.rs` `candidates`). A binary whose sha256
  differs from the lock is refused; one in a legacy location is skipped instead, since it may belong
  to another release. A git worktree without its own `lab/bin/` should set `ANVIL_LAB_FERRUM_BIN`.
- **Ports.** Every profile uses fixed loopback ports, so two runs of the same profile collide. Stop
  any other lab run first.
- **Results.** Each run writes `results/lab/<stamp>-<profile>/`: `summary.json`, `<ID>.json` (checks,
  observed and recovery summaries, operator-log evidence), `<ID>.record.json` (the full execution
  record) and `gateway-operator*.log`. Per-run state (rendered configs, PKI, sockets, logs) lives in
  `lab/.run/`.
- **Two passes.** `--untrusted-pass` repeats every scenario (as `<ID>-untrusted`) with the destination
  *not* declared as a trusted Ferrum profile. In that pass no `ferrum.token*` or `ferrum.outcome*`
  finding may appear (`crates/anvil-lab/src/harness.rs`). A skip is never counted as a pass.
- **Skips.** A scenario is skipped only when it cannot run in this environment, and the result names
  the reason. A scenario whose condition was not reached within its bounded attempts fails; the
  `early` profile's EARLY-001 and EARLY-002 hold the gateway's 0-RTT window open with a relay instead
  of skipping ([early.md](early.md)).

## Profiles

| Profile | What it covers | Gateway listeners | Fixtures | Doc |
|---|---|---|---|---|
| `core` | Upstream failures, gateway admission, response ownership; G01 diagnostic references (v0.9.9 and later) | HTTP 18080, admin 18090 | 19000–19099 | [below](#core-scenarios) |
| `policy` | WAF/bot, OPA, IP, validators, rate/AI limits, concurrency, breaker, header ownership | HTTP 18280, admin 18290 | 19200–19299 | [policy-admission.md](policy-admission.md) |
| `admission` | Overload, retained-buffer capacity, connection ceiling | HTTP 18580, admin 18590; mesh egress 18589 | 19500–19599 | [policy-admission.md](policy-admission.md) |
| `drain` | Graceful shutdown: drain refusal and in-flight completion | HTTP 18680, admin 18690 | 19600–19699 | [policy-admission.md](policy-admission.md) |
| `tls` | Frontend TLS/mTLS, TCP+TLS, DTLS, gateway-to-backend TLS | HTTPS 18343/18344, TCP+TLS 18302, DTLS 18301, HTTP 18380 | 19300–19399 | [auth-tls.md](auth-tls.md) |
| `auth` | Authentication families, IdP/LDAP dependencies, multi-auth, ACL | HTTP 18180, admin 18190 | 19100–19199 | [auth-tls.md](auth-tls.md) |
| `streams` | H1/H2/h2c/H3, WebSocket, gRPC, SSE, TCP/TLS, UDP/DTLS | HTTP 18480, HTTPS+QUIC 18443 | 19400–19499 | [streams-cpdp.md](streams-cpdp.md) |
| `cpdp` | Control plane + data planes: stale-configuration fences | DP 18780, orphan DP 18770, CP admin 18790 | 19700–19799 | [streams-cpdp.md](streams-cpdp.md) |
| `h3x` | SSE over HTTP/3, CONNECT-UDP, DTLS in the tunnel | HTTPS+QUIC 18843/18844/18845 | 19800–19899 | [h3x.md](h3x.md) |
| `mesh` | Mesh client: sidecar mTLS, HBONE ambient, UDP/DTLS | sidecar 17606 (STRICT) / 17626 (PERMISSIVE), HBONE ambient 17618 | 17801–17899 | [mesh.md](mesh.md) |
| `proxyproto` | PROXY protocol v1/v2 and the datagram envelope | streams 18901–18923 | 19901–19930 | [proxyproto.md](proxyproto.md) |
| `workload` | SPIFFE Workload API: X.509-SVID and JWT-SVID | mesh inbound 17406, HTTP 17480 | 17501–17503 | [workload.md](workload.md) |
| `early` | TLS 1.3 / QUIC 0-RTT early data | HTTPS+QUIC 17243/17244 | 17300–17399 | [early.md](early.md) |
| `mcp` | MCP over Streamable HTTP through `mcp_gateway` (aggregate router): allow, deny, hide, schema validation, per-consumer grants, the OpenAPI bridge | HTTP 17180, admin 17190 | 17101–17103 | [mcp.md](mcp.md) |

`cargo run -p anvil-lab -- list` prints the same list from the profile registry
(`crates/anvil-lab/src/profiles.rs`). Gateway settings and routes are in `lab/gateway/<profile>*`;
the port plan and config citations are in [../audit/gateway-lab-config.md](../audit/gateway-lab-config.md).

## `core` scenarios

Pull requests that touch the lab's paths run this profile on macOS and every profile on
Ubuntu (see the `lab.yml` row in [ci.md](../ci.md)). The UP-* scenarios and GW-001 also check that a request to a
healthy route succeeds afterwards. Expectations are for the trusted pass; in the untrusted pass a
`ferrum.token.*` finding is replaced by `ferrum.marker.unverified` when the response carries a
marker, and no `ferrum.token.*` finding appears. Scenario code: `crates/anvil-lab/src/core.rs`.

| Scenario | Stimulus | Expected |
|---|---|---|
| CTRL-001 | `GET /ok/echo` through a healthy route | Success; the backend received the request; no `ferrum.token.*` finding |
| UP-001 | Backend name does not resolve (`/up/dns/`) | 502/503; operator log `dns_lookup_error`; `ferrum.token.connection_failure`, scope gateway to upstream, at most likely; no `client.dns.*` finding or confirmed TLS claim |
| UP-002 | Backend connect refused (`/up/refused/`) | 502/503; operator log `connection_refused`; `ferrum.token.connection_failure`, at most likely; no `client.connect.*` finding or confirmed TLS or DNS claim |
| UP-003 | Backend connect deadline (`/up/connect-stall/`) | 502/503/504; a connect-class operator log entry; `ferrum.token.connection_failure` or `ferrum.token.backend_timeout`; no `client.*` finding or confirmed read-timeout claim |
| UP-009 | 4 MiB upload to a backend that stops reading (`/up/upload-stall/`) | Not a success; a 502/504 with `ferrum.token.backend_timeout` or `backend_error`, or, when the gateway's reset discards that answer, a reset/write/closed finding with `request.processing_uncertain` and no `ferrum.*` finding |
| UP-010 | Backend stalls before its response headers (`/up/header-stall/`) | 504; operator log `read_write_timeout`; `ferrum.token.backend_timeout`, scope gateway to upstream; the backend received the request |
| UP-011 | Backend body goes idle (`/up/body-stall/`) | Not a success; `response.body_incomplete`, `response.body_idle_timeout`, or a `backend_timeout`/`backend_error` token finding |
| UP-012 | Backend resets mid-body after reading a JSON `POST` (`/up/reset/`) | Not a success; the backend received the request; no confirmed "not dispatched" claim |
| UP-013 | Backend body shorter than its `Content-Length` (`/up/short-body/`) | Not a success; `response.body_incomplete` or a `backend_error`/`connection_failure` token finding (untrusted: `response.body_incomplete` or `http.bad_gateway`) |
| UP-014 | Oversized buffered response (`/up/oversize-buffered/…`) | Not a success; no confirmed crash claim; no `ferrum.backend_passthrough` finding |
| UP-020 | Backend fails after reading the request (`/up/post-dispatch/`) | 502/503; the backend read the request; a `backend_error` or `connection_failure` token finding; no confirmed "not dispatched" claim |
| GW-001 | Backend 500s until the circuit breaker opens (`/gw/breaker/`) | 503; `ferrum.token.circuit_breaker_open`, scope gateway admission |
| GW-006 | No matched route (`/gw/no-such-route`), and the application's own 404 | 404 with `http.not_found` and `ferrum.outcome` at most likely; the application's 404 is not attributed to a route miss |
| GW-007 | `DELETE` on a route that allows only `GET` and `POST` (`/gw/methods/`) | 405 with `http.method_not_allowed`, no `http.unauthorized`; a `GET` then succeeds |
| GW-008 | 4 KiB body over the route's request-size limit | 413 with `http.payload_too_large`; the backend never received it; a 100-byte body then succeeds |
| GW-016 | The application's own 403 with a WAF-identical body | 403 with `http.forbidden`; not called a WAF block (no likely or confirmed WAF claim); the backend produced it |
| GW-017 | The application's complete 500 | 500; `ferrum.token.backend_error`; no confirmed application claim; the backend produced it |
| GW-018 | Success while the active health check marks the only target unhealthy (`/gw/degraded/`) | Success; when the gateway sends `X-Gateway-Upstream-Status`, a `degraded_routing` warning (untrusted: `unverified_ferrum_marker`) |

The G01 and TRUST scenarios of this profile are described below.

## G01 diagnostic references (`core` profile)

On Ferrum Edge v0.9.9 and later the `core` instance runs with `FERRUM_DIAGNOSTIC_REFS=all` and
`FERRUM_DIAGNOSTIC_REF_TTL_SECONDS=5`, set as environment variables by the runner
(`crates/anvil-lab/src/g01.rs`), because `ferrum.conf` rejects keys earlier releases do not know.
The runner generates the instance's `FERRUM_ADMIN_JWT_SECRET` and signs lookup tokens with it: role
`viewer`, `scope: diagnostics:read` and `ns: ferrum`, or a variant without the scope, without the
`ns` claim, or for another namespace. The trusted profile's lookup (`http://127.0.0.1:18090`) holds
the token as a vault secret. Both legs are direct loopback connections, so a bound record may be
`confirmed`.

| Scenario | Stimulus | Expected |
|---|---|---|
| G01-001 | Backend connect refused (`/up/refused/`) | The response carries a reference; `ferrum.detail.failure` is confirmed, scope gateway to upstream, with the operator log's `error_class`; the token finding stays likely; the token is in no record |
| G01-002 | Route miss, and the application's own 404 | The route miss resolves to `ferrum.detail.rejected` (`routing route_not_found`), confirmed; the application's 404 carries no reference and gets no detail finding |
| TRUST-009 | Lookups with a token for another namespace, without the scope, without `ns` | `ferrum.detail.unavailable` (the indistinguishable 404, no record field quoted) and `ferrum.detail.refused` twice; nothing above likely; the scoped token resolves |
| TRUST-010 | The same lookup after the reference's retention | Resolved at first; afterwards the gateway answers 404, and re-diagnosing the recorded response reports `ferrum.detail.unavailable` with the public evidence kept |
| TRUST-011 | The backend sets its own `X-Ferrum-Diagnostic-Ref` on a 500 | The client never sees the forged value and no finding cites it |

In the untrusted pass no lookup happens and no `ferrum.detail.*` finding appears. Every
supported release has the references, so none of the five is skipped.
