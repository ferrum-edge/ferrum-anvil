# Ferrum Edge v1.1.0 source delta audit

Audited target:
- **Ferrum Edge `v1.1.0`**: immutable commit `2835498fa6b0f270ea3e1110553fed55e2fc3c0c` (GitHub release `471999475`, published `2026-12-07`)
- **Ferrum Contracts `contracts-edge-1.1.0`**: tag `contracts-edge-1.1.0`, commit `d773575ae688a5c66f5a0b36949c52700d8a871c` (content identical to `635e30ecf0dac25b8b9c6fffedbe9d7a3a1d0909`)

Baseline: Ferrum Edge `v1.0.1` (`a2974b9f1594de32fec3722612f899946486a8ab`) and `contracts-edge-1.0.1` (`fe3d0661d5262fb920fe44c481b73f1bd1c5df7d`).

## Summary

`ferrum-edge-1.1.0` is the default gateway compatibility catalog in Ferrum
Anvil `1.1.0`. `ferrum-edge-1.0.1` stays embedded and supported; profiles that
name it keep it. Relative to `v1.0.1`, Ferrum Edge `v1.1.0` (146 commits)
changes three client-visible refusals that this catalog records:

- `key_auth`, `jwt_auth`, `jwks_auth` and `oauth2_introspection` refuse a
  configured query credential name that occurs in more than one `&` pair with
  their existing ambiguous-query 401, request-wide, before any mechanism runs.
- `oidc_relying_party` refuses a callback that repeats `state`, `code` or
  `error` with 400 `{"error":"Repeated callback parameter"}`.
- `ai_rate_limiter` refuses a request whose own reservation exceeds the
  effective limit with a non-retryable 400 and no `Retry-After`, instead of the
  budget 429; a reservation-caused budget 429 names the estimate.

Other Edge `v1.1.0` changes (the `backend_path` single-slash join, the HTTP/3
bridged `Host`, data-plane failover to a current fallback control plane, the
reload PID lookup) have no failure-signal outcome and are not recorded.

## Contracts

- `contracts/ferrum-contracts` is synced byte-exact to `contracts-edge-1.1.0`
  (content of `635e30ecf0dac25b8b9c6fffedbe9d7a3a1d0909`) across all 47 pinned
  files; `PIN` records the recomputed sha256 of each.
- Only `vocabularies/gateway-errors.json` and
  `vocabularies/gateway-headers.json` change bytes: the source references are
  repinned to `v1.1.0` (`2835498`), and the error vocabulary adds a v1.1.0
  re-read note. The 9 public `X-Gateway-Error` tokens, 19 `ErrorClass` values,
  class-to-token mappings, rejection-phase mappings and transcribed
  dispatch-failure statuses are unchanged. No gateway diagnostic header was
  added, removed, or renamed.
- The schemas and the diagnostic report schema are unchanged; no Alloy fixture
  repin is part of this release.

## Catalog delta (`catalog/ferrum/ferrum-edge-1.1.0/outcomes.json`)

- **Outcome count:** 632 outcomes: the 630 `ferrum-edge-1.0.1` outcomes carried
  forward, 0 removed, and 2 added:
  - `plugin.oidc_relying_party.callback_repeated_parameter`
    (`src/plugins/oidc_relying_party.rs:1587`, body at `:1593`)
  - `plugin.ai_rate_limiter.request_exceeds_token_limit`
    (`src/plugins/ai_rate_limiter.rs:1125`, `:1147`, `:1224`, `:1692`)
- **Updated outcomes:** the four ambiguous-query outcomes
  (`plugin.key_auth.ambiguous_query_key`,
  `plugin.jwt_auth.ambiguous_query_token`,
  `plugin.jwks_auth.ambiguous_query_token`,
  `plugin.oauth2_introspection.ambiguous_query_token`) gain the repeated-pair
  condition and cite `src/proxy/mod.rs:37236`
  (`repeated_query_credential_reject`) and each plugin's own check;
  `plugin.ai_rate_limiter.token_limit_exceeded` accepts the estimate-naming
  429 body and documents `x-ai-ratelimit-remaining`;
  `plugin.ai_rate_limiter.exposed_headers` notes the 400 header set. The
  `X-Gateway-Upstream-Status` header semantics follow Edge's corrected
  `degraded` wording (a documentation fix with no source change).
- **Source citations:** All 1,827 carried structured citations were remapped
  through the immutable `v1.0.1..v1.1.0` tree diff and checked to cite
  identical line text: 1,352 unchanged, 472 shifted, 1 inside a changed hunk
  matched to its identical line (`src/proxy/mod.rs:37074`), and 2 inside
  rewritten hunks repointed by hand:
  - `src/plugins/ai_rate_limiter.rs:1062` (`AiRateLimiter::reject`, which now
    takes the reservation and the store's remaining budget)
  - `src/plugins/ai_rate_limiter.rs:1265` (`AiRateLimiter::admit`, the call
    into `reject`)

  Prose source references in headers, `marker_semantics` and outcome notes
  were remapped through the same diff (388 shifted, 891 unchanged, 0
  unresolved). Comma-continued references were remapped the same way, and the
  two `ai_rate_limiter` defaults that were cited by a bare line number now cite
  `src/plugins/ai_rate_limiter.rs:554` (`expose_headers`) and `:585`
  (`on_unmetered_response`).
- The catalog's `drift` records each change above, and `qualification` records
  the state below.

## Lab profiles and pins

- `lab/gateway/releases/v1.1.0.lock` pins Edge `v1.1.0` (`2835498`).
  `lab/gateway/RELEASE.lock` had the same pins while `v1.1.0` was the default
  release. The five release asset checksums
  (`ferrum-edge-linux-x86_64`, `ferrum-edge-linux-aarch64`,
  `ferrum-edge-macos-x86_64`, `ferrum-edge-macos-aarch64`,
  `ferrum-edge-windows-x86_64.exe`) and the release id and date are filled from
  the published GitHub release before the Lab runs.
- `lab/gateway/releases/v1.0.1.lock` is kept as the supported `v1.0.1` pin.
- Lab profiles changed only in their header comments. No profile uses a repeated
  query credential, a repeated OIDC callback parameter, an `ai_rate_limiter`
  estimate above its limit, or a trailing-slash `backend_path`, so the Edge
  `v1.1.0` changes do not alter any lab expectation.

## Qualification status

- **Catalog state:** `source_audited_pending_hosted_lab`. Source-audited against
  immutable Edge `v1.1.0` (`2835498fa6b0f270ea3e1110553fed55e2fc3c0c`) and
  `contracts-edge-1.1.0` (`d773575ae688a5c66f5a0b36949c52700d8a871c`). The
  catalog's `qualification` block (`live_1_1_0_evidence: false`) has not yet
  been moved to record the hosted runs below.
- **Hosted Lab:** Hosted runs against the published Edge `v1.1.0` binary pin
  passed on the `anvil-v1.1.0` release PR (Lab run 47794967519, head
  `6c128dc4`) and on the release commit (scheduled Lab run 47858602894,
  `d1b05166`). Since `anvil-v1.2.0` the default pin is a later release, so pull
  requests and the scheduled Lab no longer exercise `v1.1.0`; it stays a
  supported pin (`lab/gateway/releases/v1.1.0.lock`) and runs only when the Lab
  workflow is dispatched with `release: v1.1.0` or locally with
  `anvil-lab --release v1.1.0 run all --untrusted-pass` (see
  [Running](../lab/README.md#running)).
