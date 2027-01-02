# Ferrum Edge v1.6.0 source delta audit

Audited target:
- **Ferrum Edge `v1.6.0`**: immutable commit `2c97e5870c91b6bef1e553496b6722a6fdb5f832` (GitHub release `503656438`, published `2026-12-30`)
- **Ferrum Contracts `contracts-edge-1.6.0`**: tag `contracts-edge-1.6.0`, commit `844e283df52724a5ca98255224d44b702e5bc9ac`

Baseline: Ferrum Edge `v1.5.0` (`bb0ac8d7ef7b4730503da236ac2ec4ede0a83366`) and `contracts-edge-1.5.0` (`80d0953bc4bc35a27a6a1c84fd8b2db7ae4cdce1`).

## Summary

`ferrum-edge-1.6.0` is the default gateway compatibility catalog in Ferrum
Anvil `1.6.0`; since Anvil `1.7.0` the default is
[`ferrum-edge-1.7.0`](gateway-1.7.0-delta.md), and this one stays supported.
`ferrum-edge-1.5.0`, `ferrum-edge-1.4.0`, `ferrum-edge-1.2.0`,
`ferrum-edge-1.1.0` and `ferrum-edge-1.0.1` stay embedded and supported; profiles
that name one keep it. Relative to `v1.5.0`, Ferrum Edge `v1.6.0` adds and changes
no token, error class or gateway diagnostic header. One answer is new, for the
hosts of a refused Istio VirtualService, and one text changed, for open
`ai_federation` provider circuits. Several plugins and the mesh now refuse,
inspect or allow requests that they treated differently before, with the answers
they already had (see the changed conditions below).

`v1.6.0` has no database migration and no new setting, but it refuses
configurations that earlier releases accepted. Whoever runs the gateway should
read Ferrum Edge's upgrade guide first. Anvil reads neither that database nor the
Kubernetes resources.

## Contracts

- `contracts/ferrum-contracts` is synced byte-exact to `contracts-edge-1.6.0`
  across all 49 pinned files; `PIN` records the sha256 of each.
- `vocabularies/gateway-errors.json`: the 21 `ErrorClass` values, the 9 public
  `X-Gateway-Error` tokens, their meanings and the rejection-phase mappings are
  unchanged. The provenance names `v1.6.0`, and one note says that the phase
  `no_upstream_target` also covers a mesh HBONE CONNECT.
- `vocabularies/gateway-headers.json`: no gateway diagnostic header was added,
  removed, or renamed. The provenance names `v1.6.0`, and one note says that
  request trailers lose the whole `x-forwarded-*` namespace.
- The `diagnostic-ref`, `diagnostic-finding` and `diagnostic-report` v1 schemas
  and their fixtures are unchanged.

## Catalog delta (`catalog/ferrum/ferrum-edge-1.6.0/outcomes.json`)

**Outcome count:** 645 outcomes: all 643 `ferrum-edge-1.5.0` outcomes carried
forward, 41 of them updated, and 2 added. None was merged or removed.

### Added outcomes

| Outcome | Signal | Condition | Edge release and PR |
|---|---|---|---|
| `plugin.request_termination.mesh_virtual_service_refused` | `500`, `{"message":"the Istio VirtualService of this host was refused","status_code":500}` | A VirtualService with `directResponse` or `delegate` was refused as a whole, and no more specific route serves the request to its host | `v1.6.0`, #8476 |
| `plugin.request_termination.mesh_virtual_service_refused.grpc` | HTTP `200`, `grpc-status` `13`, the same message | The same, for a gRPC call | `v1.6.0`, #8476 |

### Changed conditions and signals

| What changed | Outcomes | Edge release and PR |
|---|---|---|
| The `503` for a route without a target also answers a mesh HBONE CONNECT, and requests to an upstream that a refused DestinationRule closes. A stream connection to such an upstream is refused | `gateway.routing.no_upstream_target`, `gateway.routing.no_upstream_target.grpc`, `l4.tcp.setup_failed` | `v1.6.0`, #8476 |
| The `503` for open provider circuits reads "All matching AI providers that accept this request have an open circuit". It also answers when the other providers refused the request before dispatch. An answer that cannot be normalized or is over a size limit no longer counts as a circuit failure | `plugin.ai_federation.provider_circuit_open`, `…stream_provider_ineligible`, `…provider_response_too_large`, `…stream_midstream_error_frame` | `v1.6.0`, #8475, #8476 |
| Each provider is checked by its own rules. A legacy `function_call` in `messages` is refused for Anthropic, Gemini, Vertex AI, Bedrock and Cohere; OpenAI-compatible providers take more message shapes. More provider answers are read | `plugin.ai_federation.invalid_request`, `…provider_translation_failed`, `…malformed_provider_success`, `…success_normalized` | `v1.6.0`, #8475, #8476 |
| `ai_stream_router` refuses more parameters that Anthropic or Gemini cannot honor. They were dropped before | `plugin.ai_stream_router.parameter_unrepresentable` | `v1.6.0`, #8475 |
| `ai_tool_governor` governs the tools that Anthropic runs, and an A2A pattern matches a method under every name | `plugin.ai_tool_governor.tool_call_blocked`, `…stream_cut`, `…uninspectable`, `plugin.a2a_gateway.jsonrpc_method_denied` | `v1.6.0`, #8476 |
| `ai_semantic_firewall` cuts fewer ordinary streams: the default of `streaming.max_window_bytes` is 65536 instead of 4096. It reads results of provider-run tools and custom tool calls | `plugin.ai_semantic_firewall.stream_cut`, `…response_blocked`, `…request_rejected` | `v1.6.0`, #8475, #8476 |
| `ai_response_guard`, `ai_prompt_shield` and `ai_request_guard` read results of provider-run tools, custom tool calls and plain strings in content arrays | `plugin.ai_response_guard.content_blocked`, `…redacted_transform`, `…completion_too_long`, `…uninspectable`, `plugin.ai_prompt_shield.pii_detected`, `…redacted_transform`, `plugin.ai_request_guard.parameter_limits` | `v1.6.0`, #8475, #8476 |
| `ai_rate_limiter` reserves `media_token_estimate` for more images and files instead of counting them as text. For HTTP/3 clients, more streams from native HTTP/3 backends are metered or get the `retry:` field. A changed tool message prevents a similarity hit of `ai_semantic_cache` | `plugin.ai_rate_limiter.request_exceeds_token_limit`, `…token_limit_exceeded`, `…usage_missing`, `plugin.ai_token_metrics.buffered_streaming`, `plugin.sse.response_decoration`, `plugin.ai_semantic_cache.hit`, `…miss_bypass` | `v1.6.0`, #8475 |
| Method wildcards, single values of the `scope` and `permission` claims, and ports match as in Istio. More RequestAuthentications are refused | `plugin.mesh_authz.denied`, `plugin.mesh_authz.stream_denied`, `plugin.request_termination.mesh_request_authentication_refused` | `v1.6.0`, #8476 |
| A gRPC-Web request trailer with any `x-forwarded-*` name is refused | `plugin.grpc_web.invalid_request` | `v1.6.0`, #8476 |
| A rejected Bearer token gets a `DPoP` challenge when only providers that require DPoP could accept it | `plugin.jwks_auth.invalid_or_unrecognized_jwt` | `v1.6.0`, #8475 |
| `FE-ENCODING-001` reads encodings left in query parameters, and a number in `body_json_path` also selects a member of that name | `plugin.waf.request_rule_block` | `v1.6.0`, #8476 |
| Over HTTP/3 a stream ends at its route deadline or authorization lifetime also while a plugin holds bytes back | `streaming.route_deadline_cut_after_headers`, `protocol.grpc.auth_expired_streaming_before_data` | `v1.6.0`, #8477 |

The catalog's `drift` records each group with its source lines.

### Not recorded as outcomes

These changes are in the admin API, in configuration loading or translation, or
change nothing that a client of the proxy sees:

- When another writer holds a namespace's config admission lease, more admin
  writes answer `503` with `Retry-After: 1` and "Namespace mutation is
  temporarily unavailable; retry later" (#8339). The text is not new. Before,
  these writes answered as if the database was unavailable.
- Refusals at load or translation: HTTPRoute matches that Ferrum cannot apply,
  mesh authorization matchers, ServiceEntry `subjectAltNames`, a VirtualService
  without `spec.hosts`, and cleartext opt-ins under FIPS enforcement. A route
  that is not served answers with the outcomes for a missing route.
- The HTTP/3 listener follows `FERRUM_TLS_PREFER_SERVER_CIPHER_ORDER` (#8331).
- New metrics and counters, log fields, chart defaults and the node-agent.

### Source citations

Of the 1,899 carried structured citations, 1,892 were remapped through the
`v1.5.0..v1.6.0` tree diff and checked to cite identical line text: 1,119
unchanged and 773 shifted. The lines of the other 7 were rewritten, so they were
pointed at the new code by hand; 10 citations are new. Prose source references to
changed files in headers and outcome notes were remapped through the same diff,
and line numbers without a file name that no longer matched were removed.
`src/retry.rs`, `src/dtls`, `proto` and the vendored libraries are byte-identical
in the two trees. The changes in the other files were read in the source.

## Diagnostic rules

No rule changed; what depends on the release comes from the profile's own
catalog.

## Lab profiles and pins

- `lab/gateway/releases/v1.6.0.lock` pins Edge `v1.6.0` (`2c97e58`).
  `lab/gateway/RELEASE.lock` had the same pins while `v1.6.0` was the default
  release. The five release asset checksums are those of the
  published GitHub release.
- `lab/gateway/releases/v1.5.0.lock`, `v1.4.0.lock`, `v1.2.0.lock`,
  `v1.1.0.lock` and `v1.0.1.lock` are kept as the supported pins.
- Lab profiles changed only in comments. `ferrum-edge validate` accepts all 25
  profile files with `v1.5.0` and with a build of the `v1.6.0` source. No scenario
  depends on a [signal that changed](#changed-conditions-and-signals), so no
  scenario expectation needs a change, and the
  [Lab runs](#qualification-status) passed with them unchanged.

## Qualification status

- **Catalog state:** `reviewed_candidate_qualified`
  (`live_1_6_0_evidence: true`). Source-audited against immutable Edge
  `v1.6.0` (`2c97e5870c91b6bef1e553496b6722a6fdb5f832`) and
  `contracts-edge-1.6.0` (`844e283df52724a5ca98255224d44b702e5bc9ac`), and
  qualified by the hosted runs below. These runs were recorded after the
  release, so the catalog embedded in `anvil-v1.6.0` still has
  `source_audited_pending_hosted_lab`, `live_1_6_0_evidence: false` and a
  `scope` that says no Lab run is recorded. Its outcomes are the same.
- **Hosted Lab:** Since `anvil-v1.7.0` the default pin is `v1.7.0`, so pull
  requests and the scheduled Lab no longer exercise `v1.6.0`; it stays a
  supported pin (`lab/gateway/releases/v1.6.0.lock`) and runs only when the Lab
  workflow is dispatched with `release: v1.6.0` or locally with
  `anvil-lab --release v1.6.0 run all --untrusted-pass` (see
  [Running](../lab/README.md#running)). The runs below fetched the published `v1.6.0` binaries, checked
  them against `RELEASE.lock` and ran the profiles below with
  `--untrusted-pass`: each scenario that could run there ran with and without a
  trusted Ferrum profile. The others are recorded as skipped and did not run.

  | Run | Commit | macOS 15 | Ubuntu 26.04 |
  |---|---|---|---|
  | [52732868032](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/52732868032), dispatched, 2026-12-30 | `d3ee7411`, the release commit | all 14 profiles: 594 passed, 0 failed, 19 skipped | all 14 profiles: 592 passed, 0 failed, 20 skipped |
  | [52722119165](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/52722119165), release pull request, 2026-12-30 | head `419a0cbc` | `core` only: 46 passed, 0 failed, 0 skipped | all 14 profiles: 592 passed, 0 failed, 20 skipped |

  The counts of the release commit are those of the `v1.5.0` runs. The skipped
  scenarios (none in `core`) give their reason in the results. Ubuntu's extra skip is AUTH-031,
  whose lab SAML identity provider needs `xmllint`, which that runner lacks.
- **What the runs do not show:** No scenario was added for the
  [conditions that changed](#changed-conditions-and-signals) since `v1.5.0`,
  so those rest on the source audit.
