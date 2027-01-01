# Ferrum Edge v1.5.0 source delta audit

Audited target:
- **Ferrum Edge `v1.5.0`**: immutable commit `bb0ac8d7ef7b4730503da236ac2ec4ede0a83366` (GitHub release `501828937`, published `2026-12-29`)
- **Ferrum Contracts `contracts-edge-1.5.0`**: tag `contracts-edge-1.5.0`, commit `80d0953bc4bc35a27a6a1c84fd8b2db7ae4cdce1`

Baseline: Ferrum Edge `v1.4.0` (`51db83be5d135b3d0351914a5555d52622a98865`) and `contracts-edge-1.4.0` (`8f10c57c3293cae0a578bc73a908a60deaeea2f6`).

## Summary

`ferrum-edge-1.5.0` is the default gateway compatibility catalog in Ferrum
Anvil `1.5.0`; since Anvil `1.6.0` the default is a later catalog, and this one
stays supported.
`ferrum-edge-1.4.0`, `ferrum-edge-1.2.0`, `ferrum-edge-1.1.0` and
`ferrum-edge-1.0.1` stay embedded and supported; profiles that name one keep it.
Relative to `v1.4.0`, Ferrum Edge `v1.5.0` adds and changes no token, error
class, header or response body format that a client of the proxy sees. One plugin
answers some repeated requests differently: `request_deduplication` keeps stored
responses that a cleanup or an eviction could drop before, so such a request can
get the stored response instead of a `409` (see the changed conditions below).

`v1.5.0` has the first database migration of the 1.x line, an index on
`config_changes`. Anvil does not read that database. Whoever runs the gateway
should read Ferrum Edge's upgrade guide first: `v1.4.0` refuses to start on the
migrated database.

## Contracts

- `contracts/ferrum-contracts` is synced byte-exact to `contracts-edge-1.5.0`
  across all 49 pinned files; `PIN` records the sha256 of each.
- `vocabularies/gateway-errors.json`: the 21 `ErrorClass` values, the 9 public
  `X-Gateway-Error` tokens, their meanings and the rejection-phase mappings are
  unchanged. Only the provenance names `v1.5.0`.
- `vocabularies/gateway-headers.json`: no gateway diagnostic header was added,
  removed, or renamed. Only the provenance names `v1.5.0`.
- The `diagnostic-ref`, `diagnostic-finding` and `diagnostic-report` v1 schemas
  and their fixtures are unchanged.

## Catalog delta (`catalog/ferrum/ferrum-edge-1.5.0/outcomes.json`)

**Outcome count:** 643 outcomes: all 643 `ferrum-edge-1.4.0` outcomes carried
forward, 2 of them updated. None was added, merged or removed.

### Changed conditions and signals

| What changed | Outcomes | Edge release and PR |
|---|---|---|
| When the only stored response left belongs to a completed external operation and only active requests hold the cache over `max_entries`, a periodic cleanup keeps it, so a retry gets the replay instead of the `409` for an operation in progress. An in-flight marker that is being released no longer counts during an eviction, which could drop a stored response that still fit. The lease of a request that takes over an expired entry starts after the wait for a running cleanup | `plugin.request_deduplication.replay`, `plugin.request_deduplication.in_progress` | `v1.5.0`, #8266 |

The catalog's `drift` records the group with its source lines.

### Not recorded as outcomes

These changes are in the admin API and the configuration store, or change
nothing that a client of the proxy sees:

- The `500` answer of an unconditional `POST /restore` for a stored resource that
  cannot be decoded has the new field `restore_error_details`. On SQL stores, a
  stored gateway trust bundle that cannot be decoded gives this `500` instead of
  a `503`.
- The admin list endpoints find the revision of a collection with the new index
  (#8270).
- The ordinary build composes its `ring` TLS provider from supported parts, with
  the same cipher suites, key exchange groups and signature algorithms (#8097).

### Source citations

All 1,899 carried structured citations were remapped through the
`v1.4.0..v1.5.0` tree diff and checked to cite identical line text: 1,866
unchanged and 33 shifted, in `src/plugins/request_deduplication.rs`,
`src/tls/mod.rs` and `Cargo.toml`. Prose source references to changed files in
headers and outcome notes were remapped through the same diff. `src/retry.rs`,
`src/proxy`, `src/http3`, `src/dtls`, `src/modes` and every plugin except
`request_deduplication` are byte-identical in the two trees, and so are the
vendored libraries apart from the lockfile of the `h2` copy. The changes in the
other files were read in the source.

## Diagnostic rules

No rule changed; what depends on the release comes from the profile's own
catalog.

## Lab profiles and pins

- `lab/gateway/releases/v1.5.0.lock` pins Edge `v1.5.0` (`bb0ac8d`).
  `lab/gateway/RELEASE.lock` had the same pins while `v1.5.0` was the default
  release. The five release asset checksums are those of the
  published GitHub release.
- `lab/gateway/releases/v1.4.0.lock`, `v1.2.0.lock`, `v1.1.0.lock` and
  `v1.0.1.lock` are kept as the supported pins.
- Lab profiles changed only in comments. The one lab route with
  `request_deduplication` checks refusals that come before a stored response is
  looked up, so no scenario expectation needs a change, and the
  [Lab runs](#qualification-status) passed with them unchanged.

## Qualification status

- **Catalog state:** `reviewed_candidate_qualified`
  (`live_1_5_0_evidence: true`). Source-audited against immutable Edge
  `v1.5.0` (`bb0ac8d7ef7b4730503da236ac2ec4ede0a83366`) and
  `contracts-edge-1.5.0` (`80d0953bc4bc35a27a6a1c84fd8b2db7ae4cdce1`), and
  qualified by the hosted runs below. The catalog embedded in `anvil-v1.5.0`
  still says `source_audited_pending_hosted_lab`: these runs were recorded
  after that release. Nothing else in it differs.
- **Hosted Lab:** Since `anvil-v1.6.0` the default pin is a later release, so pull
  requests and the scheduled Lab no longer exercise `v1.5.0`; it stays a
  supported pin (`lab/gateway/releases/v1.5.0.lock`) and runs only when the Lab
  workflow is dispatched with `release: v1.5.0` or locally with
  `anvil-lab --release v1.5.0 run all --untrusted-pass` (see
  [Running](../lab/README.md#running)). The runs below fetched the published `v1.5.0` binaries, checked
  them against `RELEASE.lock` and ran the profiles below with
  `--untrusted-pass`: each scenario that could run there ran with and without a
  trusted Ferrum profile. The others are recorded as skipped and did not run.

  | Run | Commit | macOS 15 | Ubuntu 26.04 |
  |---|---|---|---|
  | [52518608850](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/52518608850), dispatched, 2026-12-29 | `e68dc79f`, the release commit | all 14 profiles: 594 passed, 0 failed, 19 skipped | all 14 profiles: 592 passed, 0 failed, 20 skipped |
  | [52523221119](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/52523221119), scheduled, 2026-12-29 | `e68dc79f`, the release commit | all 14 profiles: 594 passed, 0 failed, 19 skipped | all 14 profiles: 592 passed, 0 failed, 20 skipped |
  | [52513021142](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/52513021142), release pull request, 2026-12-29 | head `69bf0c21` | `core` only: 46 passed, 0 failed, 0 skipped | all 14 profiles: 592 passed, 0 failed, 20 skipped |

  The counts of the release commit are those of the `v1.4.0` runs. The skipped
  scenarios (none in `core`) give their reason in the results. Ubuntu's extra skip is AUTH-031,
  whose lab SAML identity provider needs `xmllint`, which that runner lacks.
- **What the runs do not show:** No scenario was added for the
  [conditions that changed](#changed-conditions-and-signals) since `v1.4.0`,
  so those rest on the source audit.
