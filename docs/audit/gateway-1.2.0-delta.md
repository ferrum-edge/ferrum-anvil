# Ferrum Edge v1.2.0 source delta audit

Audited target:
- **Ferrum Edge `v1.2.0`**: immutable commit `409d89d65fa3df52f014e669d43735337dbd9865` (GitHub release `492974993`, published `2026-12-22`)
- **Ferrum Contracts `contracts-edge-1.2.0`**: tag `contracts-edge-1.2.0`, commit `119cafd9bb306fb0bad461cd97b5189134538935`

Baseline: Ferrum Edge `v1.1.0` (`2835498fa6b0f270ea3e1110553fed55e2fc3c0c`) and `contracts-edge-1.1.0` (`d773575ae688a5c66f5a0b36949c52700d8a871c`).

## Summary

`ferrum-edge-1.2.0` is the default gateway compatibility catalog in Ferrum
Anvil `1.2.0`; since Anvil `1.4.0` the default is a later catalog, and this one
stays supported. `ferrum-edge-1.1.0` and `ferrum-edge-1.0.1` stay embedded and
supported; profiles that name one keep it. Relative to `v1.1.0`, Ferrum Edge
`v1.2.0` (550 commits, `v1.1.1` included) changes these
client-visible signals:

- A gateway policy that refuses a request before any backend dial carries
  `X-Gateway-Error: connection_failure` instead of `backend_error`.
- A failed backend name lookup answers with the general body
  `{"error":"Backend unavailable"}`. The body
  `{"error":"Backend DNS resolution failed"}` is gone.
- Two error classes are new: `backend_protocol_mismatch` (the backend does not
  serve the HTTP version the request needs) and `request_header_too_large`
  (HTTP `431`, gRPC status 8).
- A route whose upstream has no selectable target answers `503` with its own
  body, instead of sending the request to the proxy's `backend_host`.
- An upload the client stalls is a `408`, not a `504` charged to the backend.
- `request_transformer` and the AI plugins have new refusal texts.

`v1.1.1` (8 commits) changed no outcome of this inventory, so it has no
catalog; a gateway on `v1.1.1` uses `ferrum-edge-1.1.0`.

## Contracts

- `contracts/ferrum-contracts` is synced byte-exact to `contracts-edge-1.2.0`
  across all 49 pinned files; `PIN` records the sha256 of each.
- `vocabularies/gateway-errors.json`: 21 `ErrorClass` values instead of 19
  (`request_header_too_large` with token `backend_error`, which a `431` does
  not carry, and `backend_protocol_mismatch` with token `connection_failure`,
  which HTTP and WebSocket answers override with `backend_error`), and
  `dispatch_policy_rejected` maps to `connection_failure` instead of
  `backend_error`. The 9 public `X-Gateway-Error` tokens are unchanged.
- `vocabularies/gateway-headers.json`: provenance only. No gateway diagnostic
  header was added, removed, or renamed.
- `diagnostic-ref` v1: the schema is unchanged. Two fixtures are new, for the
  `no_upstream_target` rejection. Its timestamps now have 0, 3, 6 or 9
  fraction digits; Anvil's reader accepts any number.
- `diagnostic-finding` v1 changes its provenance record only.
  `diagnostic-report` v1 is unchanged; no Alloy fixture repin is part of this
  release.

`crates/anvil-diagnostics/tests/contracts_adoption.rs` compares the
`ferrum-edge-1.2.0` catalog with the pinned vocabulary exactly, and the two
earlier catalogs with the differences above taken back.

## Catalog delta (`catalog/ferrum/ferrum-edge-1.2.0/outcomes.json`)

**Outcome count:** 643 outcomes: 631 of the 632 `ferrum-edge-1.1.0` outcomes
carried forward (75 of them updated), 1 merged into another, and 12 added.

### Added

| Outcome | Signal | Edge PR |
|---|---|---|
| `upstream.protocol_mismatch.http1` | 502 `backend_error` `{"error":"Backend unavailable"}` | #8170, #8167 |
| `protocol.grpc.backend_protocol_mismatch` | gRPC 12 with its own message | #8170, #8167 |
| `protocol.grpc.backend_protocol_unproven` | gRPC 14 with its own message | #8170, #8167 |
| `upstream.request_header_too_large` | 431 `{"error":"Request header fields too large"}`, no token | #8082 |
| `upstream.request_header_too_large.grpc` | gRPC 8 | #8082 |
| `gateway.routing.no_upstream_target` | 503 `{"error":"Service unavailable (no upstream target available)"}`, no token | #7971 |
| `gateway.routing.no_upstream_target.grpc` | gRPC 14 with the same message | #7971 |
| `protocol.grpc.request_framing_invalid` | gRPC 3 | #8073 |
| `protocol.http3.malformed_request_reset` | HTTP/3 stream reset, no response | #7918 |
| `plugin.grpc_web.backend_trailer_frame_refused` | gRPC-Web trailer frame with status 13 | #8026 |
| `plugin.ai_transcript_audit.grpc_answered_without_grpc` | gRPC 14 | #8132 |
| `plugin.ai_rate_limiter.batch_mixed_models` | 400 `{"error":"AI batch spans several model budgets",…}` | #8165 |

### Merged

`upstream.connection_limit.reqwest` is merged into
`upstream.connection_limit.pooled` (#7732). Both lanes now answer 503
`{"error":"Backend connection limit exceeded"}` with `connection_failure`, so
nothing in the response tells them apart. The two earlier catalogs keep both
outcomes.

### Changed public signals

| Outcome | `v1.1.0` | `v1.2.0` | Edge PR |
|---|---|---|---|
| `upstream.dns.resolution_failed.reqwest_preflight` | body `Backend DNS resolution failed` | body `Backend unavailable` | #7907 |
| `upstream.dns.egress_policy_denied_hostname` | `backend_error`, body `Backend DNS resolution failed` | `connection_failure`, or `backend_error` after an earlier attempt had reached a backend; body `Backend unavailable` | #7732, #7907 |
| `upstream.tls_sni_requires_direct_h2` | `backend_error` | `connection_failure` | #7732 |
| `upstream.egress_denied_literal_ip`, `upstream.dns_override_literal_conflict`, `upstream.h1_pending_limit.reqwest`, `upstream.mesh_dispatch_unavailable` | `backend_error` | `connection_failure`; `backend_error` only after an earlier attempt had reached a backend | #7732 |
| `upstream.connection_limit.pooled` | `connection_failure` | the same, and `backend_error` after an earlier attempt had reached a backend | #7732 |
| `protocol.ws.backend_connect_failed` | `backend_error` for a denied literal address | `connection_failure` | #7732 |
| `plugin.request_transformer.ambiguous_json_body` | body names duplicate members or a document that could not be evaluated | a longer body that also names letter case and encoding | #8128 |
| `plugin.ai_request_guard.body_uninspectable` | 6 detail texts | adds a charset, gRPC framing and gRPC compression among them | #8073, #8159 |
| `plugin.ai_request_guard.batch_entry_invalid` | one text for `params` | one text for `params`, one for `request` | #8165 |
| `plugin.ai_prompt_shield.uninspectable` | texts for encoding and duplicate members | adds a text for member names in another letter case, among others | #8191, #8193 |
| `protocol.hbone.relay_backend_connect_failed` | 3 bodies | adds `HBONE UDP destination connect failed` and `… timed out` | #8121 |
| `streaming.client_write_stall_cut` | HTTP/1.1 and HTTP/2 | HTTP/3 too: the stream is reset with `H3_REQUEST_CANCELLED` | #8163 |
| `gateway.client_upload_malformed` | on HTTP/3 only in the log | a body that contradicts `Content-Length` gets the 400 on HTTP/3 (gRPC 3) | #7918 |

### Changed conditions, same signal

| What changed | Outcomes | Edge PR |
|---|---|---|
| A stalled, malformed or abandoned upload is the client's on every dispatcher, and waiting for HTTP/3 stream credit is bounded | `size.request_body_read_timeout`, `protocol.grpc.client_deadline_exceeded`, `upstream.timeout.response_header_wait`, `gateway.client_disconnect_during_buffering` | #8036, #8118, #8147, #8117, #7965, #8155 |
| The shared 502 group names a protocol mismatch or a failed name lookup as a further cause | `protocol.grpc.backend_unavailable`, `upstream.tls.mtls_rejected_reqwest_post_connect_alert`, `upstream.reset_before_headers`, `upstream.closed_before_headers`, `upstream.protocol_error_before_headers`, `upstream.request_error_catchall`, `upstream.dns.resolution_failed.pooled`, `upstream.connect.refused`, `upstream.tls.handshake_failed_setup_phase`, `upstream.tls.https_to_plaintext`, `upstream.tls.mtls_rejected_reqwest_pool_canceled`, `upstream.pool.dispatch_canceled`, `upstream.port_exhaustion`, `upstream.trust_withdrawn`, `upstream.pool.client_build_failed` | #8170, #7907, #8048, #7952 |
| Streamed gRPC keeps the backend read bound; gRPC-Web text decoding counts against the budgets | `streaming.idle_read_timeout_after_headers`, `protocol.http3.mid_body_failure`, `gateway.capacity.request_decode`, `gateway.capacity.response_buffer` | #8043, #8050 |
| More routes refuse a protocol their plugins cannot govern; the HTTP/3 gRPC route miss is gRPC 12 | `gateway.routing.protocol_not_permitted`, `gateway.routing.protocol_not_permitted.grpc`, `gateway.routing.no_route` | #8149, #8132, #7964 |
| HBONE peer admission is decided first, an unowned port is a 403, tunnels have a maximum lifetime; CONNECT-UDP follows the route's subset and port; stream proxies refuse targets that need a mesh transport | `protocol.hbone.connect_peer_not_admitted`, `protocol.hbone.relay_destination_denied`, `protocol.hbone.tunnel_admission_revoked`, `protocol.http3.connect_udp_rejections`, `l4.tcp.setup_failed`, `plugin.mesh_authz.stream_denied` | #7939, #7948, #8042, #8049, #8035, #8157, #8199, #8200, #8201 |
| Listeners that require client certificates do a full handshake for each connection; `Early-Data` is read in every spelling | `frontend_tls.client_cert_required_missing_or_invalid`, `gateway.admission.early_data_rejected` | #8133, #8122 |
| `jwks_auth` refuses OpenID Connect ID tokens by default | `plugin.jwks_auth.invalid_or_unrecognized_jwt` | #8033 |
| Plugins that govern a body refuse one they cannot read as a backend would | `plugin.response_transformer.ambiguous_json_body`, `plugin.graphql.uninspectable_transport`, `plugin.openapi_validator.request_decode_or_conversion_failure`, `plugin.body_validator.request_parse_or_structure_failure`, `plugin.body_validator.response_validation_failed`, `plugin.waf.request_rule_block`, `plugin.serverless_function.governed_input_rejected`, `plugin.mcp_gateway.resource_read_denied` | #8127, #8136, #8139, #8144, #8145 |
| The AI plugins read more provider request and response shapes and native gRPC | `plugin.ai_request_guard.max_tokens_exceeded`, `plugin.ai_prompt_shield.body_uninspectable`, `plugin.ai_prompt_shield.mcp_body_uninspectable`, `plugin.ai_semantic_firewall.uninspectable`, `plugin.rate_limiting.mcp_uninspectable_body`, `plugin.ai_response_guard.uninspectable`, `plugin.ai_tool_governor.uninspectable`, `plugin.ai_tool_governor.disallowed_definitions`, `plugin.ai_rate_limiter.usage_missing`, `plugin.ai_rate_limiter.model_unattributable`, `plugin.ai_federation.invalid_request`, `plugin.ai_federation.stream_final_body_policy_violation`, `plugin.ai_stream_router.final_body_policy_violation`, `plugin.ai_semantic_cache.miss_bypass`, `plugin.a2a_gateway.grpc_method_denied`, `plugin.a2a_gateway.operation_class_changed` | #8030, #8073, #8131, #8132, #8148, #8159, #8160, #8165, #8169, #8176, #8178, #8191, #8193, #8196 |

The catalog's `drift` records each group with its source lines.

### Not recorded as outcomes

These `v1.2.0` changes are visible to a client but are not failure signals of
this inventory:

- A `HEAD` response has no `Content-Length` on routes where a
  `response_transformer` instance has body rules (#7883).
- `Alt-Svc` can name a public HTTP/3 port that differs from the bind port
  (Edge issue #7611).
- The `500` for a Kubernetes backend Service whose endpoints attribution
  refuses has its own body (Edge issue #7806). The catalog has never covered the
  Kubernetes route faults.
- A diagnostic reference names the plugin of a missing-credential `401` when
  exactly one authentication plugin applies, and has two new raw rejection
  phases (`no_upstream_target`, `request_body_refused_during_dispatch`) (#7605,
  #7629, #7900, #7971).
  Anvil's reader takes the phase as an open label.

Changes to configuration validation, Kubernetes translation and mesh capture
have no signal of their own; they are in Ferrum Edge's `CHANGELOG.md` and
upgrade guide.

### Source citations

All 1,843 carried structured citations were remapped through the
`v1.1.0..v1.2.0` tree diff and checked to cite identical line text: 497
unchanged, 1,336 shifted, 2 matched to their identical line elsewhere, and 8
inside rewritten hunks repointed by hand. Prose source references in headers,
`marker_semantics` and outcome notes were remapped through the same diff. Every
function or constant a citation names was compared between the two trees, and
so were the literal response bodies of `src/proxy`, `src/http3` and
`src/plugins`.

## Diagnostic rules

Rules stay release-neutral; what depends on the release comes from the
profile's own catalog:

- The text beside `connection_failure` and `backend_error` lists each
  release's local causes (`marker_semantics` and `{release_detail}`). A policy
  refusal before connecting is named under `backend_error` for `v1.0.1` and
  `v1.1.0`, and under `connection_failure` for `v1.2.0`. The `v1.0.1` and
  `v1.1.0` catalogs only gained that wording; their outcomes are unchanged.
- The diagnostic-reference reader knows all 21 classes. It explains
  `backend_protocol_mismatch` and `request_header_too_large`, which only
  `v1.2.0` records.

## Lab profiles and pins

- `lab/gateway/releases/v1.2.0.lock` pins Edge `v1.2.0` (`409d89d`).
  `lab/gateway/RELEASE.lock` had the same pins while `v1.2.0` was the default
  release. The five release asset checksums, the release id and
  the date are filled from the published GitHub release before the Lab runs.
- `lab/gateway/releases/v1.1.0.lock` and `lab/gateway/releases/v1.0.1.lock`
  are kept as the supported pins.
- Lab profiles changed only in comments. Three scenarios depend on the release
  under test:
  - `EXT-E21-REQ-DUP` expects the new `request_transformer` text from `v1.2.0`.
  - The second lookalike of `UP-018` matches
    `upstream.connection_limit.pooled` from `v1.2.0`, and
    `upstream.connection_limit.reqwest` before.
  - `UP-008.http-to-tls` (plain HTTP to a TLS backend) also accepts the class
    `backend_protocol_mismatch`: a TLS alert is not an HTTP/1.x answer.
- The other scenarios were compared with the `v1.2.0` source and expect the
  same signals.

## Qualification status

- **Catalog state:** `source_audited_pending_hosted_lab`. Source-audited against
  immutable Edge `v1.2.0` (`409d89d65fa3df52f014e669d43735337dbd9865`) and
  `contracts-edge-1.2.0` (`119cafd9bb306fb0bad461cd97b5189134538935`). The
  catalog's `qualification` block (`live_1_2_0_evidence: false`) has not yet
  been moved to record the hosted runs below.
- **Hosted Lab:** Since `anvil-v1.4.0` the default pin is a later release, so pull
  requests and the scheduled Lab no longer exercise `v1.2.0`; it stays a
  supported pin (`lab/gateway/releases/v1.2.0.lock`) and runs only when the Lab
  workflow is dispatched with `release: v1.2.0` or locally with
  `anvil-lab --release v1.2.0 run all --untrusted-pass` (see
  [Running](../lab/README.md#running)). Hosted runs against this pin passed
  on the `anvil-v1.2.0` release PR (Lab run 51160979148, head `8e609ab0`) and
  on the release commit (dispatched Lab run 51171320581, `b311d797`: macOS 594
  passed, 0 failed, 19 skipped; Linux 592 passed, 0 failed, 20 skipped).
- **Edge `v1.2.1`:** It has no catalog and no lab lock of its own; a gateway
  profile for it uses `ferrum-edge-1.2.0`. Lab run 51220068203 (2026-12-23) ran
  every profile of `main` at `b311d797` with the published `v1.2.1` binaries in
  place of the `v1.2.0` ones and this catalog: macOS 594 passed, 0 failed, 19
  skipped; Linux 592 passed, 0 failed, 20 skipped. The counts and the skipped
  scenarios are those of run 51171320581. The run used a temporary branch, since
  deleted, that changed only which gateway binary the lab downloads and its
  checksums. This is lab evidence, not a source audit of `v1.2.1`.
