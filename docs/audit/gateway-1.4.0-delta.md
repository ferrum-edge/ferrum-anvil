# Ferrum Edge v1.4.0 source delta audit

Audited target:
- **Ferrum Edge `v1.4.0`**: immutable commit `51db83be5d135b3d0351914a5555d52622a98865` (GitHub release `497835922`, published `2026-12-25`)
- **Ferrum Contracts `contracts-edge-1.4.0`**: tag `contracts-edge-1.4.0`, commit `8f10c57c3293cae0a578bc73a908a60deaeea2f6`

Baseline: Ferrum Edge `v1.2.0` (`409d89d65fa3df52f014e669d43735337dbd9865`) and `contracts-edge-1.2.0` (`119cafd9bb306fb0bad461cd97b5189134538935`).

## Summary

`ferrum-edge-1.4.0` is the default gateway compatibility catalog in Ferrum
Anvil `1.4.0`; since Anvil `1.5.0` the default is a later catalog, and this one
stays supported. `ferrum-edge-1.2.0`, `ferrum-edge-1.1.0` and `ferrum-edge-1.0.1`
stay embedded and supported; profiles that name one keep it. Relative to
`v1.2.0`, Ferrum Edge `v1.4.0` (342 commits, `v1.2.1` and `v1.3.0` included)
adds no token, error class or response body of its own. It changes when some
known signals appear:

- An HTTP/2 backend that cuts its response short with `RST_STREAM(NO_ERROR)`
  makes the response fail. It passed as complete before (`v1.3.0`).
- An HTTP/3 backend body that does not match its `Content-Length` is reset for
  HTTP/3 clients (`v1.4.0`).
- A sidecar request that the peer refused without processing it carries
  `connection_failure` instead of `backend_error` (`v1.4.0`).
- A fresh HTTP/1.1 backend connection that closes before the request is sent
  carries `connection_failure` on every lane (`v1.3.0`).
- A DTLS client gets a `close_notify` when the gateway ends its session
  (`v1.4.0`).

### Ferrum Edge v1.2.1 and v1.3.0

Neither has a catalog or a lab lock, as `v1.1.1` had none. `v1.2.1` changed no
outcome of this inventory: a gateway on it uses `ferrum-edge-1.2.0`, which a
[lab run](gateway-1.2.0-delta.md#qualification-status) covers. A gateway on
`v1.3.0` uses `ferrum-edge-1.4.0`. The two releases have the same tokens, error
classes and response bodies, and each note of the catalog names the release a
change came with. No lab run covers `v1.3.0`.

## Contracts

- `contracts/ferrum-contracts` is synced byte-exact to `contracts-edge-1.4.0`
  across all 49 pinned files; `PIN` records the sha256 of each.
- `vocabularies/gateway-errors.json`: the 21 `ErrorClass` values, the 9 public
  `X-Gateway-Error` tokens and the rejection-phase mappings are unchanged. Some
  meanings and the provenance changed.
- `vocabularies/gateway-headers.json`: no gateway diagnostic header was added,
  removed, or renamed.
- The `diagnostic-ref`, `diagnostic-finding` and `diagnostic-report` v1 schemas
  and their fixtures are unchanged.

## Catalog delta (`catalog/ferrum/ferrum-edge-1.4.0/outcomes.json`)

**Outcome count:** 643 outcomes: all 643 `ferrum-edge-1.2.0` outcomes carried
forward, 28 of them updated. None was added, merged or removed.

### Changed conditions and signals

| What changed | Outcomes | Edge release and PR |
|---|---|---|
| A response cut short by `RST_STREAM(NO_ERROR)` fails: stream reset or closed connection, `502` when the gateway buffers it, gRPC 14 for a buffered native gRPC response | `streaming.backend_body_failure_after_headers`, `protocol.grpc.backend_stream_error_after_headers`, `upstream.body_read_failed.eager_buffer`, `upstream.body_read_failed.buffered_collector`, `protocol.grpc.backend_unavailable` | `v1.3.0`, #8244 |
| A sidecar request refused with `REFUSED_STREAM`, or excluded from a graceful `GOAWAY`, is `connection_pool_error` with `connection_failure`; it was `protocol_error` with `backend_error` | `upstream.pool.dispatch_canceled`, `upstream.protocol_error_before_headers` | `v1.4.0`, #8258 |
| An HTTP/3 backend body longer or shorter than its `Content-Length` is reset for HTTP/3 clients | `protocol.http3.mid_body_failure`, `streaming.backend_body_failure_after_headers` | `v1.4.0`, #8252 |
| hyper 1.13.1: a fresh connection that closes before the request is sent is `connection_pool_error` on the reqwest lane; a bare LF in HTTP/1.1 trailers is refused; an oversized request head is more often a `431` without a body | `upstream.pool.dispatch_canceled`, `upstream.closed_before_headers`, `upstream.reset_before_headers`, `gateway.client_upload_malformed`, `frontend_parse.hyper_default_rejects`, `size.request_headers_total_too_large` | `v1.3.0`, #8244 |
| An empty DATA frame or a trailer section is not the end of an HTTP/3 request, so `grpc_method_router` routes refuse a preflight with a hidden body | `gateway.routing.protocol_not_permitted`, `plugin.cors.preflight_approved`, `gateway.client_upload_malformed` | `v1.3.0`, #8236; `v1.4.0`, #8252 |
| An HTTP/2 upload without a `Content-Length` is not sent to the next target after the first target's name did not resolve | `upstream.dns.resolution_failed.reqwest_preflight`, `upstream.dns.resolution_failed.pooled` | `v1.4.0`, #8259 |
| The gateway sends `close_notify` when it ends a DTLS client's session, except after its authorization expired or its trust was withdrawn; malformed handshake messages and a key exchange group that was not offered are refused | `l4.udp.datagram_dropped`, `proxy.auth_lifetime.stream_closed`, `l4.dtls.handshake_refused` | `v1.3.0`, #8243, #8246; `v1.4.0`, #8251, #8252 |
| Plugins decide some requests and streams differently, with the same signals | `plugin.openapi_validator.request_schema_violation`, `plugin.waf.request_rule_block`, `plugin.ai_response_guard.content_blocked`, `plugin.ai_response_guard.completion_too_long`, `plugin.ai_semantic_firewall.response_blocked`, `plugin.ai_semantic_firewall.stream_cut`, `plugin.ai_semantic_cache.hit`, `plugin.ai_semantic_cache.miss_bypass` | `v1.3.0`, #8210, #8218, #8232; `v1.4.0`, #8251, #8252 |

The catalog's `drift` records each group with its source lines.

### Not recorded as outcomes

- An HTTP/1.1 backend response head above 408 KiB is refused (`v1.3.0`, #8244).
  Which of the shared `502` signals the client gets was not traced.
- `Content-Length` next to `Transfer-Encoding` is dropped from an HTTP/1.1
  backend's response (`v1.3.0`, #8244).
- DTLS 1.3 sessions to a backend no longer end 40 seconds after they started
  (`v1.3.0`, #8243).
- A buffered native gRPC response that the backend cuts off has the class
  `protocol_error` instead of `connection_reset`, in logs, metrics and
  diagnostic references only (`v1.4.0`, #8252).

Changes to the admin API, configuration storage, Kubernetes translation and
mesh telemetry have no signal of their own; they are in Ferrum Edge's
`CHANGELOG.md` and upgrade guide.

### Source citations

All 1,896 carried structured citations were remapped through the
`v1.2.0..v1.4.0` tree diff and checked to cite identical line text: 1,107
unchanged and 775 shifted. The other 14 were on changed lines or in replaced
vendored files and were repointed by hand. Prose source references in headers,
`marker_semantics` and outcome notes were remapped through the same diff; five
abbreviated ones that earlier catalogs had never remapped were removed. The
functions the citations name were compared between the two trees, and so were
the literal response bodies of `src/proxy`, `src/http3` and `src/plugins`. The
changes in behavior were read in the source or taken from Ferrum Edge's
changelog.

## Diagnostic rules

No rule changed; what depends on the release comes from the profile's own
catalog. Two points were checked:

- The text beside `connection_failure` for `v1.4.0` also covers a request that
  the backend refused without processing it.
- Anvil records a received `close_notify`. A DTLS session that the gateway ends
  before any datagram came back is reported as `dtls.closed_without_response`
  instead of `udp.no_response`.

## Lab profiles and pins

- `lab/gateway/releases/v1.4.0.lock` pins Edge `v1.4.0` (`51db83b`).
  `lab/gateway/RELEASE.lock` had the same pins while `v1.4.0` was the default
  release. The five release asset checksums, the release id and
  the dates are filled from the published GitHub release before the Lab runs.
- `lab/gateway/releases/v1.2.0.lock`, `v1.1.0.lock` and `v1.0.1.lock` are kept
  as the supported pins.
- Lab profiles changed only in comments. A search of the scenarios for the
  changed signals and conditions found no expectation that needs a change, and
  the [Lab runs](#qualification-status) passed with them unchanged.
- Anvil `1.4.0` offers the hybrid group X25519MLKEM768 in its DTLS
  ClientHello. Edge's DTLS library skips a group it does not know, by its source.
  `PROTO-022` in the `streams` and `tls` profiles shows it with a real gateway: a
  verified handshake and an echoed datagram.

## Qualification status

- **Catalog state:** `reviewed_candidate_qualified`
  (`live_1_4_0_evidence: true`). Source-audited against immutable Edge
  `v1.4.0` (`51db83be5d135b3d0351914a5555d52622a98865`) and
  `contracts-edge-1.4.0` (`8f10c57c3293cae0a578bc73a908a60deaeea2f6`), and
  qualified by the hosted runs below. The catalog embedded in `anvil-v1.4.0`
  still says `source_audited_pending_hosted_lab`: these runs were recorded
  after that release. Nothing else in it differs.
- **Hosted Lab:** Since `anvil-v1.5.0` the default pin is a later release, so pull
  requests and the scheduled Lab no longer exercise `v1.4.0`; it stays a
  supported pin (`lab/gateway/releases/v1.4.0.lock`) and runs only when the Lab
  workflow is dispatched with `release: v1.4.0` or locally with
  `anvil-lab --release v1.4.0 run all --untrusted-pass` (see
  [Running](../lab/README.md#running)). Both runs below fetched the published `v1.4.0` binaries, checked
  them against `RELEASE.lock` and ran the profiles below with
  `--untrusted-pass`: each scenario that could run there ran with and without a
  trusted Ferrum profile. The others are recorded as skipped and did not run.

  | Run | Commit | macOS 15 | Ubuntu 26.04 |
  |---|---|---|---|
  | [51877133252](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/51877133252), dispatched, 2026-12-26 | `305a9ac6`, the release commit | all 14 profiles: 594 passed, 0 failed, 19 skipped | all 14 profiles: 592 passed, 0 failed, 20 skipped |
  | [51870532953](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/51870532953), release pull request, 2026-12-26 | head `1a147471` | `core` only: 46 passed, 0 failed, 0 skipped | all 14 profiles: 592 passed, 0 failed, 20 skipped |

  The counts of the release commit are those of the `v1.2.0` runs. The skipped
  scenarios (none in `core`) give their reason in the results. Ubuntu's extra skip is AUTH-031,
  whose lab SAML identity provider needs `xmllint`, which that runner lacks.
- **What the runs do not show:** No scenario was added for the
  [conditions that changed](#changed-conditions-and-signals) since `v1.2.0`,
  so those rest on the source audit. No run covers `v1.3.0`.
