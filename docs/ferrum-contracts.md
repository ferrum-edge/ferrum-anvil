# Ferrum contracts

Anvil vendors the Ferrum Edge contracts it consumes under
[`contracts/ferrum-contracts`](../contracts/ferrum-contracts). The current pin
is recorded in `contracts/ferrum-contracts/PIN`: signed tag
`contracts-edge-1.6.0`, commit `844e283df52724a5ca98255224d44b702e5bc9ac` (the merge commit of
ferrum-contracts#145), targeting published immutable Ferrum Edge `v1.6.0`
(`2c97e5870c91b6bef1e553496b6722a6fdb5f832`). Its release record is
`docs/releases/contracts-edge-1.6.0.md` at that tag, and the
[tag release](https://github.com/ferrum-edge/ferrum-contracts/releases/tag/contracts-edge-1.6.0)
records the signed-tag verification.

The lab and new-profile default select `v1.6.0` (`ferrum-edge-1.6.0`),
source-audited ([delta audit](audit/gateway-1.6.0-delta.md)); `v1.5.0`
(`ferrum-edge-1.5.0`, [delta audit](audit/gateway-1.5.0-delta.md)), `v1.4.0`
(`ferrum-edge-1.4.0`, [delta audit](audit/gateway-1.4.0-delta.md)), `v1.2.0`
(`ferrum-edge-1.2.0`, [delta audit](audit/gateway-1.2.0-delta.md)), `v1.1.0`
(`ferrum-edge-1.1.0`, [delta audit](audit/gateway-1.1.0-delta.md)) and `v1.0.1`
(`ferrum-edge-1.0.1`, [delta audit](audit/gateway-1.0.1-delta.md)) stay
supported. Pre-1.0 gateway catalogs (`0.9.x`) and their lab locks are retired
in Anvil `1.0.0` (see [lab/README.md](lab/README.md)).

| Edge release | Contracts tag |
| --- | --- |
| `v1.6.0` | `contracts-edge-1.6.0` |
| `v1.5.0` | `contracts-edge-1.5.0` |
| `v1.4.0` | `contracts-edge-1.4.0` |
| `v1.2.0` | `contracts-edge-1.2.0` |
| `v1.1.0` | `contracts-edge-1.1.0` |
| `v1.0.1` | `contracts-edge-1.0.1` |

Vendored files are kept byte-exact with `contracts-edge-1.6.0`. Relative to
`contracts-edge-1.5.0`, two files change: the gateway error and header
vocabularies name the new Edge release and commit as their source, and one note
in each says what `v1.6.0` changed. The `503` for a route without an upstream
target also answers a mesh HBONE CONNECT, and request trailers lose the whole
`x-forwarded-*` namespace. The 21 `ErrorClass` values, the nine closed
`X-Gateway-Error` tokens, every meaning, the rejection-phase mappings and the
gateway diagnostic headers are the same, and the other pinned files, all schemas
and fixtures among them, are unchanged.

The `ferrum-edge-1.1.0` and `ferrum-edge-1.0.1` catalogs keep the values of
their own release: they have 19 error classes, and `dispatch_policy_rejected`
has the token `backend_error`.

Alloy producer fixtures in
`crates/anvil-diagnostics/tests/fixtures/alloy/` are pinned to Ferrum Alloy
`v1.0.0` (`d95e7aecd526c8973be7b1369519c342b086b3bf`); import semantics are in
[shared-diagnostics-import.md](architecture/shared-diagnostics-import.md).

## What CI checks

Hosted `anvil-diagnostics` gates parse `PIN` strictly (positional headers;
sorted, unique, canonical rows; no `PIN` self-row), refuse a symbolic link or
any other non-regular entry under the vendored tree, and check every vendored
byte against `PIN` and exact adopted file presence; token/class/header parity
with the `ferrum-edge-1.6.0`, `ferrum-edge-1.5.0`, `ferrum-edge-1.4.0` and `ferrum-edge-1.2.0` catalogs, and with the
`ferrum-edge-1.1.0` and `ferrum-edge-1.0.1` catalogs apart from what v1.2.0 changed in the error
vocabulary (listed in the test); the current owner source identity; local
`DiagnosticFinding` schema parity; and strict diagnostic-ref reader
vocabularies. All original fixtures and precise negative expectations are
exercised by the independent schema gate and the real parser. Alloy report
parity removes only `$id`/`x-contract` from both schemas, including description
parity. The lab default must be covered by the pin, and its catalog source must
match its release lock. These pinned checks use no network and do not establish
live gateway compatibility; the weekly Edge main check below is the one that
reads the network.

## Checking against Edge main

The pin binds these checks to a released Edge, so they cannot see a change
that has landed only on Edge `main`. The weekly `edge-main-drift.yml` workflow
is the early warning for that (ferrum-edge/ferrum-contracts#76). It runs three
ignored tests in `crates/anvil-diagnostics/tests/contracts_adoption.rs`:

- `edge_main_vocabulary_matches_anvils_reader` reads Edge `main`'s
  `src/retry.rs` at the resolved commit (`ANVIL_EDGE_MAIN_RETRY_RS`). It
  compares the `X-Gateway-Error` tokens in `HTTP_OBSERVABILITY_ERROR_CLASSES`
  and the `ErrorClass::as_str` labels with Anvil's lookup reader
  (`gateway_detail::TOKENS`, `gateway_detail::ERROR_CLASSES` plus any
  unreleased Edge `main` classes Anvil already accepts in
  `gateway_detail::UPCOMING_ERROR_CLASSES`) and the
  `ferrum.token.*` wording. `ferrum-contracts` records main's changes only in
  prose (`main_branch_delta.summary`), so only Edge's source shows a value main
  adds.
- `contracts_main_vocabularies_match_anvil` and
  `contracts_main_diagnostic_ref_matches_anvils_reader` run the pinned parity
  assertions against `ferrum-contracts` `main` (`ANVIL_CONTRACTS_MAIN_DIR`):
  every path `PIN` lists, plus every diagnostic-ref and `DiagnosticFinding`
  fixture main has, at one resolved contracts commit.

```bash
ANVIL_CONTRACTS_MAIN_DIR=/path/to/contracts-files ANVIL_EDGE_MAIN_RETRY_RS=/path/to/retry.rs \
  cargo test -p ferrum-anvil-diagnostics --test contracts_adoption -- --ignored --exact \
  contracts_main_vocabularies_match_anvil contracts_main_diagnostic_ref_matches_anvils_reader \
  edge_main_vocabulary_matches_anvils_reader
```

The workflow first lists the ignored tests and stops if any of the three is
missing, so a rename cannot turn the check into a run of nothing. A failure, or
a vendored path missing on `main`, is a finding. A check that could not run (a
fetch, setup or listing failure) is an error. Either one opens or updates the
one issue labelled `edge-main-drift` whose body starts with the workflow's
marker, and only a clean run closes it. On a pull request or a dispatch from
another branch, which never reach the issue job, the check job itself fails.
The issue names both commits, the `main_branch_delta` commit and how far Edge
`main` has moved past it, and quotes the delta summaries for review. Only the
issue job holds `issues: write`, with the repository's own `GITHUB_TOKEN`. It
is never a required check. The real-gateway lab is not run against Edge `main`:
a lab run diagnoses with the audited catalog of its gateway's release, and
`main` has none.

## Bumping the pin

1. Choose an immutable `contracts-edge-*` release tag and resolve its commit
   SHA (dereference annotated tags).
2. Download the scoped vocabulary, schema, and fixture files from that tag
   into `contracts/ferrum-contracts`, preserving their paths and bytes.
3. Update `PIN` in the canonical consumer format of `ferrum-contracts`
   [`docs/consumer-pins.md`](https://github.com/ferrum-edge/ferrum-contracts/blob/main/docs/consumer-pins.md):
   `tag <tag>`, `commit <sha>`, then one `<sha256>  <path>` row (two spaces)
   per vendored file, sorted by path byte by byte, with LF endings and a final
   newline. From `contracts/ferrum-contracts`,
   `grep -E '^[0-9a-f]{64}  ' PIN | sha256sum -c` (`shasum -a 256 -c` on macOS)
   checks the hashes.
4. Reconcile local catalogs, token mappings, and schemas with the new contract.
5. Run the normal CI suite. Its pinned-contract checks must pass before
   merging the update.

The pinned contract checks perform no network access; the downloaded files and
hashes are committed with the change. Only the weekly Edge main check reads the
two public repositories at their current `main` (see
[Checking against Edge main](#checking-against-edge-main)).
