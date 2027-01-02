# Ferrum Edge v1.0.1 source delta audit

Audited target:
- **Ferrum Edge `v1.0.1`** — immutable commit `a2974b9f1594de32fec3722612f899946486a8ab` (GitHub release `469798939`, published `2026-12-04`)
- **Ferrum Contracts `contracts-edge-1.0.1`** — signed tag `contracts-edge-1.0.1` (tag object `a834ad82cc4c5e987eba122f542e9d3aee90d1b8`), commit `fe3d0661d5262fb920fe44c481b73f1bd1c5df7d`
- **Ferrum Alloy `v1.0.0`** — tag `v1.0.0` (tag object `ec288fef6f286e9dee220a18e53446ac98511805`), commit `d95e7aecd526c8973be7b1369519c342b086b3bf`

Baseline: Ferrum Edge `v0.9.21` (`f9915358c8032214f4034a17c28cdf72d14006c3`) and `contracts-edge-0.9.21` (`92d8da5be93ea1ece9f47729b1f7aa10ae8a7c3f`).

## Summary

`ferrum-edge-1.0.1` is the single supported 1.0 gateway compatibility catalog
embedded in Ferrum Anvil `1.0.0`, replacing retired pre-1.0 catalogs (`0.9.x`).
Relative to `v1.0.0`, Ferrum Edge `v1.0.1` carries no configuration, Admin API,
database schema, or data-plane behavior changes; it publishes the first 1.0
release binaries and multi-arch container images.

## Contracts and G01

- `contracts/ferrum-contracts` is synced byte-exact to `contracts-edge-1.0.1`
  (`fe3d0661d5262fb920fe44c481b73f1bd1c5df7d`) across all 47 pinned files.
- **Error vocabulary (`vocabularies/gateway-errors.json`):** The 9 public
  `X-Gateway-Error` tokens (`connection_failure`, `backend_timeout`,
  `request_timeout`, `backend_error`, `circuit_breaker_open`, `overload`,
  `config_stale`, `concurrency_limit`, `loop_detected`), 19 `ErrorClass`
  values, class-to-token mappings, rejection-phase mappings, and transcribed
  dispatch-failure statuses are unchanged from `v0.9.21`.
- **Header vocabulary (`vocabularies/gateway-headers.json`):** Repinned to
  `v1.0.1` (`a2974b9f1594de32fec3722612f899946486a8ab`). No gateway diagnostic
  header (`X-Gateway-Error`, `X-Gateway-Upstream-Status`,
  `X-Ferrum-Diagnostic-Ref`) was added, removed, or renamed.
- **Diagnostic report schema & Alloy fixtures:** `schemas/diagnostic-report/v1.schema.json`
  records the released owner metadata while keeping the wire schema unchanged.
  `crates/anvil-diagnostics/tests/fixtures/alloy/` is pinned to Ferrum Alloy
  `v1.0.0` (`d95e7aecd526c8973be7b1369519c342b086b3bf`) and hosted E2E artifact
  `edge-e2e-evidence-v1.0.1` (run `47459851806`, artifact `15906108545`).

## Catalog delta (`catalog/ferrum/ferrum-edge-1.0.1/outcomes.json`)

- **Outcome count:** 630 outcomes (0 removed relative to `v0.9.21`). The
  audit found 629; the merged jwks_auth/hmac_auth record for a malformed
  `Authorization` field was later split into
  `plugin.jwks_auth.invalid_authorization_header` (`Bearer`) and
  `plugin.hmac_auth.invalid_authorization_header` (`hmac`), since their
  challenges differ (#651). Each keeps its share of the merged record's
  failure-matrix seed associations (`fixture_ids`), which tie it to a lab
  family, not to a case that sends a malformed header; `AUTH-021`, the
  path-parameter refusal, is dropped from the HMAC record. The evidence for
  the malformed-header outcomes is not these fixtures: for the HMAC record,
  the live capture against Edge v1.0.1 summarized in #657 (a malformed
  `Authorization` on HMAC routes, one with its challenge replaced by
  `Bearer`); for the JWKS record, its reject handler in Edge v1.0.1
  (`src/plugins/jwks_auth.rs`), which answers `Bearer
  error="invalid_request"`.
- **Source citations:** All 1,827 structured citations were verified against
  the immutable `v0.9.21..v1.0.1` tree diff (142 commits):
  759 structured lines unchanged, 1,057 remapped mechanically with identical
  line text, 3 WAF budget citations moved from the `#[cfg(test)]` wrapper to
  production `src/plugins/waf/mod.rs:1061` (`run_body_scan_with_budget_for_len`),
  and 8 citations across 7 locations inside changed hunks repointed by hand
  (prose source references in headers, `marker_semantics`, and outcome notes
  were mechanically remapped through the diff, with checked spot-fixes applied):
  - `src/plugins/soap_ws_security.rs:2699` (`validate_timestamp` timestamp type migration; also removed the obsolete `Expires timestamp is outside the supported range` message variant from `plugin.soap_ws_security.timestamp_rejected` notes, since `now - expires > skew` at `:2736-2745` no longer shifts `expires`)
  - `src/plugins/waf/websocket.rs:595` (`run_body_scan_with_budget_for_len`)
  - `src/proxy/body.rs:6071` (`deadline.is_some() || authorization_terminal.is_some()`)
  - `src/proxy/mod.rs:39500` (`check_routed_path_parameters`)
  - `src/proxy/mod.rs:50121` (`strip_gateway_owned_diagnostic_response_headers`)
  - `src/proxy/mod.rs:50138` (`X-Gateway-Upstream-Status: degraded`)
  - `vendor/hyper-1.10.0-ferrum-patched/src/proto/h2/mod.rs:295` (`body_tx.reset_if_queued_stalled`)

## Lab profiles and pins

- `lab/gateway/releases/v1.0.1.lock` pins the five published Edge `v1.0.1`
  binary assets (`ferrum-edge-linux-x86_64`, `ferrum-edge-linux-aarch64`,
  `ferrum-edge-macos-x86_64`, `ferrum-edge-macos-aarch64`,
  `ferrum-edge-windows-x86_64.exe`).
  `lab/gateway/RELEASE.lock` had the same pins while `v1.0.1` was the default
  release.
- `lab/gateway/releases/v0.9.21.lock` is retired and removed.
- All 15 YAML lab profiles pass `ruby lab/gateway/lint-profiles.rb` (which
  already excluded the passive health-check no-op keys removed in Edge 1.0).

## Qualification status

- **Catalog state:** Source-audited against immutable Edge `v1.0.1`
  (`a2974b9f1594de32fec3722612f899946486a8ab`) and `contracts-edge-1.0.1`
  (`fe3d0661d5262fb920fe44c481b73f1bd1c5df7d`).
- **Hosted Lab:** Ran against the published Edge `v1.0.1` binary pin in
  `.github/workflows/lab.yml` on the `anvil-v1.0.0` release PR (all profiles on
  Linux, `core` on macOS). Since `anvil-v1.1.0` the default pin is a later
  release (`v1.7.0` since `anvil-v1.7.0`), so the scheduled Lab (Tuesday and
  Friday) no longer exercises `v1.0.1`; it stays a supported pin
  (`lab/gateway/releases/v1.0.1.lock`) and runs only when the
  Lab workflow is dispatched with `release: v1.0.1` or locally with
  `anvil-lab --release v1.0.1 run all --untrusted-pass` (see
  [Running](../lab/README.md#running)).
