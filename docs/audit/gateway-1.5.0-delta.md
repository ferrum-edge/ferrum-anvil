# Ferrum Edge v1.5.0 source delta audit

Audited target:
- **Ferrum Edge `v1.5.0`**: immutable commit `bb0ac8d7ef7b4730503da236ac2ec4ede0a83366` (GitHub release `501828937`, published `2026-12-29`)
- **Ferrum Contracts `contracts-edge-1.5.0`**: tag `contracts-edge-1.5.0`, commit `80d0953bc4bc35a27a6a1c84fd8b2db7ae4cdce1`

Baseline: Ferrum Edge `v1.4.0` (`51db83be5d135b3d0351914a5555d52622a98865`) and `contracts-edge-1.4.0` (`8f10c57c3293cae0a578bc73a908a60deaeea2f6`).

## Summary

`ferrum-edge-1.5.0` is the default gateway compatibility catalog in Ferrum
Anvil `1.5.0`. `ferrum-edge-1.4.0`, `ferrum-edge-1.2.0`, `ferrum-edge-1.1.0` and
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

- `lab/gateway/RELEASE.lock` and `lab/gateway/releases/v1.5.0.lock` pin Edge
  `v1.5.0` (`bb0ac8d`). The five release asset checksums are those of the
  published GitHub release.
- `lab/gateway/releases/v1.4.0.lock`, `v1.2.0.lock`, `v1.1.0.lock` and
  `v1.0.1.lock` are kept as the supported pins.
- Lab profiles changed only in comments. The one lab route with
  `request_deduplication` checks refusals that come before a stored response is
  looked up, so no scenario expectation needs a change.

## Qualification status

- **Catalog state:** `source_audited_pending_hosted_lab`
  (`live_1_5_0_evidence: false`). Source-audited against immutable Edge
  `v1.5.0` (`bb0ac8d7ef7b4730503da236ac2ec4ede0a83366`) and
  `contracts-edge-1.5.0` (`80d0953bc4bc35a27a6a1c84fd8b2db7ae4cdce1`).
- **Hosted Lab:** No run against a `v1.5.0` binary is recorded yet. The Lab
  runs against this pin on PRs that touch the engine, diagnostics or lab (all
  profiles on Linux, `core` on macOS) and on the schedule (Tuesday and Friday,
  all profiles on both systems). The release commit needs a successful
  dispatched run before the tag (see [Releasing](../release.md#cutting-a-release)).
