# Ferrum Edge v1.7.0 source delta audit

Audited target:
- **Ferrum Edge `v1.7.0`**: immutable commit `4b510626b22ca87b3625f7d3db5a550a617899a8` (GitHub release `505352563`, published `2026-12-31`)
- **Ferrum Contracts `contracts-edge-1.7.0`**: tag `contracts-edge-1.7.0`, commit `bdc4689f733ce70b4fcd4c60344712774216f67e`

Baseline: Ferrum Edge `v1.6.0` (`2c97e5870c91b6bef1e553496b6722a6fdb5f832`) and `contracts-edge-1.6.0` (`844e283df52724a5ca98255224d44b702e5bc9ac`).

## Summary

`ferrum-edge-1.7.0` is the default gateway compatibility catalog in Ferrum
Anvil `1.7.0`. `ferrum-edge-1.6.0`, `ferrum-edge-1.5.0`, `ferrum-edge-1.4.0`,
`ferrum-edge-1.2.0`, `ferrum-edge-1.1.0` and `ferrum-edge-1.0.1` stay embedded
and supported; profiles that name one keep it. Relative to `v1.6.0`, Ferrum Edge
`v1.7.0` adds and changes no token, error class, gateway diagnostic header,
status or response body. It changes only AI plugins (#8479, #8480): they inspect
more text and more tool calls, so they refuse, cut or redact some requests and
answers that `v1.6.0` let through, with the answers they already had (see the
[changed conditions](#changed-conditions) below).

`v1.7.0` has no database migration and no new setting. Whoever runs the gateway
should read Ferrum Edge's upgrade guide first.

## Contracts

- `contracts/ferrum-contracts` is synced byte-exact to `contracts-edge-1.7.0`
  across all 49 pinned files; `PIN` records the sha256 of each.
- `vocabularies/gateway-errors.json` and `vocabularies/gateway-headers.json`:
  only the provenance changed, which names `v1.7.0`. The 21 `ErrorClass` values,
  the 9 public `X-Gateway-Error` tokens, their meanings, the rejection-phase
  mappings, the gateway headers and every note are unchanged.
- The `diagnostic-ref`, `diagnostic-finding` and `diagnostic-report` v1 schemas
  and their fixtures are unchanged.

## Catalog delta (`catalog/ferrum/ferrum-edge-1.7.0/outcomes.json`)

**Outcome count:** 645 outcomes: all `ferrum-edge-1.6.0` outcomes carried
forward, 23 of them updated. None was added, merged or removed, and no public
signal changed.

### Changed conditions

| What changed | Outcomes | Edge release and PR |
|---|---|---|
| `ai_tool_governor` applies its policy to `custom_tool_call` items of the OpenAI Responses API, under the name of the tool. With `default_action: deny`, a call of a custom tool without a key is refused | `plugin.ai_tool_governor.tool_call_blocked`, `…stream_cut`, `…redact_args_transform` | `v1.7.0`, #8479 |
| `ai_tool_governor` refuses a streamed call that gets more input after its end, one output item with events of function calls and custom calls, and a Responses call in an event that carries none. An allowed call in a stream of JSON records with one Responses event is no longer refused | `plugin.ai_tool_governor.uninspectable`, `…stream_cut` | `v1.7.0`, #8479, #8480 |
| `ai_response_guard` and `ai_semantic_firewall` read the sources that Anthropic, Bedrock and Gemini answers cite, the cited parts of a Bedrock Converse answer, and the input and results of Gemini tools | `plugin.ai_response_guard.content_blocked`, `…redacted_transform`, `plugin.ai_semantic_firewall.response_blocked`, `…stream_cut` | `v1.7.0`, #8479, #8480 |
| The cited parts of a Bedrock Converse answer count toward `max_completion_length` of `ai_response_guard` | `plugin.ai_response_guard.completion_too_long` | `v1.7.0`, #8480 |
| An Anthropic stream whose text block starts with citations is uninspectable, and each different cited source counts toward the limit of 1024 texts of `ai_semantic_firewall`. A Bedrock Converse answer of cited parts alone is no longer refused | `plugin.ai_response_guard.uninspectable`, `plugin.ai_semantic_firewall.uninspectable` | `v1.7.0`, #8479, #8480 |
| In an earlier answer that a client sends back, `ai_prompt_shield`, `ai_semantic_firewall` and `ai_request_guard` read the citations of Bedrock and the data of tools that Google ran. The first two also read the citations of Anthropic | `plugin.ai_prompt_shield.pii_detected`, `…redacted_transform`, `plugin.ai_semantic_firewall.request_rejected`, `plugin.ai_request_guard.parameter_limits` | `v1.7.0`, #8480 |
| Eleven more member names are refused in another letter case, among them `toolCall`, `citations` and `cited_text` | `plugin.ai_request_guard.body_uninspectable`, `plugin.ai_prompt_shield.uninspectable`, `plugin.ai_semantic_firewall.uninspectable`, `plugin.ai_tool_governor.uninspectable`, `plugin.ai_rate_limiter.model_unattributable`, `plugin.ai_federation.invalid_request`, `…stream_final_body_policy_violation`, `plugin.ai_stream_router.final_body_policy_violation` | `v1.7.0`, #8480 |
| `ai_semantic_cache` compares a Gemini part with `toolCall` or `toolResponse` exactly, so a changed one prevents a similarity hit | `plugin.ai_semantic_cache.hit`, `…miss_bypass` | `v1.7.0`, #8480 |

The catalog's `drift` records each group with its source lines. Two outcomes have
an extended `condition`, `plugin.ai_tool_governor.tool_call_blocked` and
`…uninspectable`. The others keep a condition that is general enough, and their
notes say what `v1.7.0` changed.

### Not recorded as outcomes

These changes have no answer of their own that a client of the proxy could tell
apart:

- `v1.7.0` fixes a denial of service of `v1.6.0` and earlier
  ([GHSA-7qw3-mh9h-85g8](https://github.com/ferrum-edge/ferrum-edge/security/advisories/GHSA-7qw3-mh9h-85g8)):
  one AI request could use up the memory of the gateway, with
  `ai_semantic_firewall` with request inspection or with `ai_semantic_cache`.
- `ai_semantic_firewall` sends the text that it now reads to its embedding
  provider. Its default `extraction.response_json_paths` has one path more,
  `$.candidates[*].groundingMetadata`. It writes a log line for events that
  `streaming_response: buffer` forwards without a verdict, and shortens role and
  member names in its metadata.

### Source citations

All 1,909 carried structured citations were remapped through the
`v1.6.0..v1.7.0` tree diff and checked to cite identical line text: 1,712
unchanged and 197 shifted. None is new. Prose source references to changed files
were remapped through the same diff; one whose line was rewritten was pointed at
the new code by hand. Four references that already pointed at a wrong line in
the `ferrum-edge-1.6.0` catalog were corrected. Under `src`, only 14 files of AI
plugins, their shared helpers and one WAF helper differ, so `src/retry.rs`,
`src/proxy`, `src/dtls`, `proto` and the vendored libraries are byte-identical
in the two trees. The changes were read in the source.

## Diagnostic rules

No rule changed; what depends on the release comes from the profile's own
catalog.

## Lab profiles and pins

- `lab/gateway/releases/v1.7.0.lock` pins Edge `v1.7.0` (`4b51062`).
  `lab/gateway/RELEASE.lock` has the same pins while `v1.7.0` is the default
  release. The five release asset checksums are those of the
  published GitHub release.
- `lab/gateway/releases/v1.6.0.lock`, `v1.5.0.lock`, `v1.4.0.lock`,
  `v1.2.0.lock`, `v1.1.0.lock` and `v1.0.1.lock` are kept as the supported pins.
- Lab profiles changed only in comments. `ferrum-edge validate` accepts all 25
  profile files with the published `v1.6.0` and `v1.7.0` binaries. No scenario
  depends on a [condition that changed](#changed-conditions), so no scenario
  expectation needs a change, and the [Lab runs](#qualification-status) passed
  with them unchanged.

## Qualification status

- **Catalog state:** `reviewed_candidate_qualified`
  (`live_1_7_0_evidence: true`). Source-audited against immutable Edge
  `v1.7.0` (`4b510626b22ca87b3625f7d3db5a550a617899a8`) and
  `contracts-edge-1.7.0` (`bdc4689f733ce70b4fcd4c60344712774216f67e`), and
  qualified by the hosted runs below. These runs were recorded after the
  release, so the catalog embedded in `anvil-v1.7.0` still has
  `source_audited_pending_hosted_lab`, `live_1_7_0_evidence: false` and a
  `scope` that says no Lab run is recorded. Its outcomes are the same.
- **Hosted Lab:** The runs fetched the published `v1.7.0` binaries, checked
  them against `RELEASE.lock` and ran the profiles below with
  `--untrusted-pass`: each scenario that could run there ran with and without a
  trusted Ferrum profile. The others are recorded as skipped and did not run.

  | Run | Commit | macOS 15 | Ubuntu 26.04 |
  |---|---|---|---|
  | [53057768590](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/53057768590), dispatched, 2026-12-31 | `d8137cf0`, the release commit | all 14 profiles: 594 passed, 0 failed, 19 skipped | all 14 profiles: 592 passed, 0 failed, 20 skipped |
  | [53048525158](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/53048525158), release pull request, 2026-12-31 | head `93ba9214` | `core` only: 46 passed, 0 failed, 0 skipped | all 14 profiles: 592 passed, 0 failed, 20 skipped |

- **What the runs do not show:** No scenario was added for the
  [conditions that changed](#changed-conditions) since `v1.6.0`, so those rest on
  the source audit.
