# Resource and performance budgets

These are measurements of release builds on one machine, and the initial
budgets derived from them. They are not product claims or benchmarks. Load
engine throughput and worker cost are measured separately in
[load.md](load.md#measured-on-this-hardware-not-product-claims).

Budgets are ceilings with headroom over what was measured. A result above a
budget is a regression to investigate. The release workflow enforces the two
size ceilings (the macOS `.dmg` and the `anvil-desktop` binary, see
[Size check at release](#size-check-at-release)); the other budgets are not
enforced: RSS and startup time differ enough between operating systems that
each platform needs its own measured baseline first.

## Measured

Apple M4, 10 cores, 16 GB, macOS 26 (Darwin 25.6), arm64, commit `92a4f61`.
The host was also running builds. Each figure is from the release profile.

| What | How | Observed |
|---|---|---|
| Desktop app bundle | `npx tauri build --ci --bundles app,dmg`; `du -sk` | `.app` 34.1 MiB; `.dmg` 13.8 MiB; raw `anvil-desktop` 34.1 MiB (at `92a4f61`; superseded, see [desktop binary size](#desktop-binary-size)) |
| CLI binary | `cargo build --release -p ferrum-anvil-cli` | `anvil` 28.3 MiB (at `92a4f61`; 45.9 MiB aarch64 and 51.3 MiB x64 at `8a6291a4` with `codegen-units = 1`) |
| Desktop idle memory, lock screen | production binary, fresh `ANVIL_DATA_DIR`, `ps -o rss` at 2, 5 and 10 s, three launches | 87–97 MiB RSS in the app process; 18–24 threads |
| Desktop memory through the full native E2E suite | release build with the test-only `e2e` feature (`npx tauri build --no-bundle --features e2e`), `ps` sampled every 200 ms during the nine spec files the suite had at that commit (requests, diagnosis, TLS failure, a 300-request load run, history, reports, lock) | app peak 236 MiB RSS; load worker peak 21 MiB RSS |
| CLI start | `anvil --version`, 20 runs | median 10 ms, p90 12 ms |
| Profile creation | `anvil profile create --passphrase-stdin` | 191 ms (dominated by the passphrase KDF) |
| One CLI request, end to end | `anvil send --url http://127.0.0.1:<port>/ --passphrase-stdin --no-history` to a local server, 10 runs: unlock, send, diagnose, print | median 115 ms, max 150 ms; peak RSS 87 MiB |

RSS of the desktop app in the table above covers the Rust process only. Automated
cross-platform cold-start (`ui_ready`) and webview helper memory measurements run
in [`.github/workflows/perf.yml`](../.github/workflows/perf.yml) (`perf-summary`
artifact and workflow step summary) via `scripts/perf/measure_desktop.py` on
macOS 15, Ubuntu 26.04 (Xvfb), and Windows 2025.

### Automated desktop performance workflow (`perf.yml`)

Each OS runs two independent runners, launching the release-profile app (default
features, no `e2e` hook) six times with a fresh `ANVIL_DATA_DIR`:

- **Startup readiness (`ui_ready`):** `LockScreen` emits `ui_ready` once profiles
  are read and an interactive form is on screen (or when automatic keychain
  unlock fails and falls back to the unlock form); `Workbench` emits `ui_ready`
  once the initial workspace read (or default workspace creation) finishes. The
  backend logs only the first milestone per process with its `pid` and
  `startup_ms`.
- **First launch vs. later launches:** Launch 1 runs right after extracting the
  build artifact on a shared VM, so its file-cache state is uncontrolled; it is
  reported separately from the median of later launches.
- **Webview helper attribution and isolation:**
  - **Linux (WebKitGTK):** `WebKitWebProcess`, `WebKitNetworkProcess`, and
    `WebKitGPUProcess` descendants of the app PID (verified per-launch process
    tree). WebKitGTK stores both its cache and data under Tauri's
    `app_local_data_dir()` (`XDG_DATA_HOME`), so it retains the runner's normal
    XDG data directory across launches unless `XDG_DATA_HOME` is redirected;
    `ANVIL_DATA_DIR` isolates Anvil's own storage only.
  - **Windows (WebView2):** `msedgewebview2.exe` descendants of the app PID
    (working set and private bytes). Each launch sets a fresh temporary
    `WEBVIEW2_USER_DATA_FOLDER`, which the desktop shell wires into Tauri's
    `WebviewWindowBuilder::data_directory`, so every launch owns an isolated
    WebView2 browser session (later launches do not reuse a warm WebView2 disk
    cache).
  - **macOS (WebKit XPC):** `com.apple.WebKit.*` XPC services are spawned by
    `launchd`. Attribution first checks `launchctl procinfo` for
    `responsible pid == app_pid` (verified). When a binary is launched directly
    rather than via LaunchServices, macOS assigns both the app and its XPC
    helpers the spawning shell/runner as their responsible PID; the harness then
    falls back to provisional attribution (new WebKit services sharing the app's
    responsible PID, or PID-delta if `procinfo` returns no owners). Provisional
    attribution is never used to authorize `SIGKILL`.
- **Artifacts:** Each run publishes the per-lane JSON files and `summary.md`
  under the `perf-summary` artifact (including explicit missing-lane rows if any
  of the six lanes fails to upload a result) and appends `summary.md` to the
  workflow step summary.

## Published installer sizes

Sizes of the macOS release assets as GitHub reports them (`gh release view <tag> --json assets`):

| Release | `aarch64.dmg` | `x64.dmg` | `aarch64.app.tar.gz` (updater) |
|---|---|---|---|
| `anvil-v0.1.9` | 27.2 MiB | 28.6 MiB | 26.8 MiB |
| `anvil-v1.0.0` | 26.2 MiB | 27.8 MiB | 24.9 MiB |
| `anvil-v1.1.0` (`d1b05166`) | 27.1 MiB | 28.7 MiB | 25.8 MiB |
| `anvil-v1.2.0` (`b311d797`) | 25.9 MiB | 27.7 MiB | 24.6 MiB |
| `anvil-v1.4.0` (`305a9ac6`) | 26.3 MiB | 28.0 MiB | 25.0 MiB |
| `anvil-v1.5.0` (`e68dc79f`) | 26.6 MiB | 28.4 MiB | 25.3 MiB |
| `anvil-v1.6.0` (`d3ee7411`) | 27.0 MiB | 28.7 MiB | 25.6 MiB |
| `anvil-v1.7.0` (`d8137cf0`) | 27.2 MiB | 28.9 MiB | 25.9 MiB |

The `.dmg` and the updater archive are compressed; the installed `.app` is
not, and is almost entirely the `anvil-desktop` binary. Where its size comes
from is below.

## Desktop binary size

Measured on GitHub's `macos-15` runners, built as the release workflow builds
(`npx tauri build --ci --target aarch64-apple-darwin`, release profile), and on
the published `anvil-v*` assets ([#744](https://github.com/ferrum-edge/ferrum-anvil/issues/744)).
Sizes in MiB; `code` is the Mach-O `__text` section, `data` the `__const`
section (embedded catalogs, tables and the compressed web UI).

| Build | `anvil-desktop` | code | data | `.dmg` |
|---|---|---|---|---|
| `92a4f61`, rebuilt in CI with rustc 1.98.1 | 33.9 | 24.5 | 3.2 | 13.8 |
| `anvil-v0.1.0` (published) | 50.9 | 35.7 | 6.3 | 22.3 |
| `anvil-v0.1.5` (published) | 61.4 | 38.6 | 13.3 | 24.6 |
| `anvil-v0.1.9` (published) | 68.8 | 43.1 | 15.5 | 27.2 |
| `anvil-v1.0.0` (published) | 58.9 | 43.8 | 4.8 | 26.2 |
| `anvil-v1.1.0` (published) | 62.2 | 45.0 | 6.6 | 27.1 |
| `main` at `8a6291a4`, `codegen-units = 4` | 62.8 | 45.5 | 6.6 | 27.3 |
| the same, `codegen-units = 1` (the release profile since #744) | 54.7 | 40.0 | 6.5 | 25.5 |
| the same, fat LTO and `codegen-units = 1` (not adopted) | 50.5 | 37.3 | 6.1 | 24.8 |
| the same, fat LTO, `codegen-units = 1` and `opt-level = "s"` (not adopted) | 34.7 | 23.3 | 5.7 | 17.7 |

What that shows:

- **The September figure was right.** Rebuilt in CI, `92a4f61` gives the
  34.1 MiB `.app` and 13.8 MiB `.dmg` measured locally then. The toolchain
  barely matters: the same commit with rustc 1.100.1 is 1% larger.
- **It is not debug info or symbols.** The release binaries carry no DWARF and
  their symbol tables are stripped; machine code is about 72% of the file.
  The release profile (thin LTO, `strip = "symbols"`, `panic = "unwind"`) did
  not change between `92a4f61` and `anvil-v1.1.0`.
- **Code grew with the product.** Between `92a4f61` and `anvil-v1.1.0` the
  non-test Rust in the workspace grew from 2.4 MB to 8.5 MB of source, plus
  0.9 MB of vendored protocol forks (`vendor/`), and machine code grew from
  24.5 to 45.0 MiB. Most of it landed before the first release: `anvil-v0.1.0`,
  five days after `92a4f61`, was already 50.9 MiB.
- **Data follows the embedded Ferrum Edge catalogs.** Each embedded
  `outcomes.json` is about 1.9 MB: three in 0.1.0, eight in 0.1.5, nine in
  0.1.9, one in 1.0.0 and two in 1.1.0, which is why data rose to 15.5 MiB
  and fell back to 4.8 MiB. The web UI adds under 1 MiB (`dist/` is 860 KiB
  before compression). Since 1.7.0 the catalogs are embedded compressed
  (`crates/anvil-diagnostics/build.rs`): the seven of 1.7.0 are 13.0 MiB as
  text and 1.9 MiB compressed. As text, the seventh would have taken
  `anvil-desktop` over its ceiling (`anvil-v1.6.0`: 62.8 MiB aarch64, 68.7 MiB
  x64). They are decompressed once, when a catalog is first used.

`cargo bloat --crates` at `8a6291a4` (symbols kept, 45.5 MiB of code)
attributes about 24 MiB to Anvil's own crates (the desktop command layer
6.8 MiB, `anvil-app` 2.8, `anvil-import` 2.4, `anvil-storage` 1.9,
`anvil-portability` 1.8, `anvil-transport` 1.7, `anvil-engine` 1.7,
`anvil-load` 1.6, `anvil-contract` 1.3), the Rust standard library 3.1 MiB,
`jsonschema` 2.7 MiB, the compiled-in public suffix list (`psl`, the cookie
jar's public-suffix check) 1.6 MiB, C code (SQLite, AWS-LC, zstd) about
2.8 MiB, and everything else under 0.7 MiB per crate. No duplicated crate
version in the macOS graph is large: the duplicates (`base64`, `getrandom`,
`indexmap`, `nom`, `miniz_oxide`, `untrusted`) come from different third-party
dependents and are small. Both `ring` (rustls, QUIC, certificate generation)
and AWS-LC (`jsonwebtoken`, DTLS) are used and both are needed.

The one clear waste was the release profile's `codegen-units = 4`. With one
codegen unit per crate the optimizer sees whole crates: the aarch64 binary is
12.8% smaller (`.dmg` 6.6% smaller) for about 10% more build time (17 to 19
minutes for the app). Fat LTO saved another 7.8% of the binary (0.7 MiB of `.dmg`) but took
the app build from 17 to 40 minutes, on every release-profile build in the
release, updater E2E, Store and performance workflows, so it was not adopted.
Optimizing for size (`opt-level = "s"`) would cut the binary to about 35 MiB
and the `.dmg` to about 18 MiB, but it slows the code that sends requests,
including the load worker, which is CPU-bound at tens of thousands of
iterations per second ([load.md](load.md#measured-on-this-hardware-not-product-claims)):
its own overhead limits what a load run can measure. The benchmark described
next measured how much, and it was not adopted.

## Load throughput by release profile

[`load-profile.yml`](../.github/workflows/load-profile.yml), started by hand
(`gh workflow run load-profile.yml`), compares three builds of
`anvil-load-worker` on one macOS 15 and one Ubuntu 26.04 runner:

| Build | Optimization level |
|---|---|
| `opt-3` | the committed release profile (`opt-level = 3`) |
| `size` | `opt-level = "s"` for every crate |
| `hybrid` | `opt-level = "s"`, but 3 for the crates on the send path (listed in the workflow) |

The overrides are `cargo --config` arguments; `[profile.release]` in
`Cargo.toml` is not changed. `crates/anvil-load/examples/profile_bench.rs`
serves the HTTP target from one build and starts each worker against it with
32 closed virtual users, over cleartext HTTP/1.1 and HTTP/2, in rotating order
for five rounds. The run summary has the median and range of requests per
second, the median p99 latency and mean worker CPU, and each worker's size;
every sample is in the `load-profile-*` artifact. The target shares the
runner's cores with the worker, so read the differences between builds of one
job, not the absolute rates, and treat a difference inside the range as noise.

**Decision (2026-12-26): the release profile stays at `opt-level = 3`**
([#753](https://github.com/ferrum-edge/ferrum-anvil/issues/753)). It rests on run
[51962421724](https://github.com/ferrum-edge/ferrum-anvil/actions/runs/51962421724)
of that day, on `main` at `305a9ac6` (the `anvil-v1.4.0` commit), 10 s per
measurement. The figures are medians over the five rounds; the range is the
lowest and highest round.

GitHub-hosted `ubuntu-26.04` (x86_64, 4 CPUs):

| Protocol | Worker | Worker size (MiB) | Requests/s | Range | Against the first worker | p99 (µs) | Mean CPU (% of one core) |
|---|---|---|---|---|---|---|---|
| http/1.1 | opt-3 | 35.3 | 22842 | 21362 to 23110 | +0.0 % | 2457 | 323 |
| http/1.1 | size | 27.0 | 19592 | 19124 to 19982 | -14.2 % | 2849 | 331 |
| http/1.1 | hybrid | 38.4 | 22614 | 21847 to 22871 | -1.0 % | 2495 | 323 |
| h2 | opt-3 | 35.3 | 19434 | 18773 to 19519 | +0.0 % | 3003 | 294 |
| h2 | size | 27.0 | 16782 | 16598 to 16942 | -13.6 % | 3459 | 306 |
| h2 | hybrid | 38.4 | 19192 | 18485 to 19281 | -1.2 % | 3049 | 296 |

GitHub-hosted `macos-15` (arm64, 3 CPUs):

| Protocol | Worker | Worker size (MiB) | Requests/s | Range | Against the first worker | p99 (µs) | Mean CPU (% of one core) |
|---|---|---|---|---|---|---|---|
| http/1.1 | opt-3 | 30.9 | 23794 | 22246 to 27296 | +0.0 % | 3885 | 180 |
| http/1.1 | size | 27.2 | 22892 | 21560 to 23998 | -3.8 % | 3949 | 198 |
| http/1.1 | hybrid | 35.7 | 24979 | 17671 to 33182 | +5.0 % | 3719 | 187 |
| h2 | opt-3 | 30.9 | 21171 | 19731 to 26115 | +0.0 % | 4935 | 178 |
| h2 | size | 27.2 | 19895 | 18018 to 21072 | -6.0 % | 4947 | 184 |
| h2 | hybrid | 35.7 | 21468 | 19031 to 23265 | +1.4 % | 4363 | 180 |

- **`size` is too slow.** On Linux it sends about 14% fewer requests per second
  with a p99 about 15 to 16% higher, over both protocols, and its fastest round
  is slower than the slowest `opt-3` round. That costs more than a smaller
  download is worth.
- **`hybrid` gains nothing.** Its median speed is within the range of `opt-3` on
  both systems, but its worker is larger: 38.4 against 35.3 MiB on Linux, 35.7
  against 30.9 MiB on macOS. The cause was not investigated.
- **macOS decides nothing on its own.** Its rounds scatter widely (`hybrid` over
  HTTP/1.1 from 17671 to 33182 requests per second).

Only the worker was built, not the desktop app. Run the comparison again if a
new Rust toolchain or a large dependency change makes size-optimized code
faster or smaller, or if download size becomes a problem. A smaller profile
needs a Linux throughput and p99 within the range of `opt-3`, and a `hybrid`
has to be smaller than `opt-3` as well.

## Size check at release

Each macOS build job of the release workflow runs
`scripts/release/check-size.py` on its `.dmg` and raw `anvil-desktop`
binary after the release check. A file over its ceiling fails the job, and
so does a missing `.dmg` or a macOS target without a budget, so no release is
published from it. The ceilings live in `scripts/release/size-budget.json`
and in the budget table below; `scripts/tests/test_release_size.py` (CI and
release preflight) fails when the two disagree. Raising a ceiling for
intended growth is a reviewed change to both, with the reason in the pull
request.

## Budgets (macOS arm64)

The two size rows cover both macOS targets (aarch64 and x64) and are
enforced at release.

| Budget | Ceiling | Measured |
|---|---|---|
| `.dmg` download size | 32 MiB (20 MiB until 2026-12-14) | 25.5 MiB aarch64, 27.3 MiB x64 (`8a6291a4` with `codegen-units = 1`); `anvil-v1.1.0`: 27.1 MiB aarch64, 28.7 MiB x64 |
| `anvil-desktop` binary | 64 MiB aarch64, 70 MiB x64 (from #744) | 54.7 MiB aarch64, 60.8 MiB x64 (`8a6291a4` with `codegen-units = 1`); `anvil-v1.1.0`: 62.2 MiB aarch64, 66.7 MiB x64; `anvil-v1.6.0`: 62.8 MiB aarch64, 68.7 MiB x64; `anvil-v1.7.0`: 53.5 MiB aarch64, 59.5 MiB x64 |
| Desktop idle RSS at the lock screen | 150 MiB | 87–97 MiB |
| Desktop peak RSS through the E2E suite | 350 MiB | 236 MiB |
| Load worker peak RSS (small run) | 64 MiB | 21 MiB (up to 37 MiB in the heavier runs in load.md) |
| CLI start | 50 ms | 10 ms |
| CLI unlock + one local request | 400 ms | 115 ms |

## Response size limits

Three limits (`limits.*`) bound how much of a response body is read and held.
Neither the app nor the CLI has a control for them, so they stay at their
defaults unless an imported bundle or a restored backup carries other values
(see [requests.md](requests.md#values-without-a-control)):

| Limit | Default | What it bounds |
|---|---|---|
| `limits.capture_bytes` | 8 MiB | The prefix of the body kept for display, history, assertions and extractions. A longer body is still read and counted, but marked display-truncated. |
| `limits.max_response_bytes` | 256 MiB | How much of the body is read from the network before reading stops with a local `response_too_large_local` failure. |
| `limits.max_decoded_bytes` | 64 MiB | The decoded size of a gzip, deflate, br or zstd body, held in memory beside the captured bytes. |

A load run lowers the capture to at most 1 MiB per send; see
[load.md](load.md#parity-with-manual-send). When only a prefix of the body is
captured, body assertions and extractions are not evaluated, and neither is the
application outcome of a SOAP or GraphQL request.

## Not measured yet

- Sustained memory and responsiveness under very large responses and long
  sessions (hours) in the desktop app.
- Platform-specific CI enforcement thresholds (Linux, Windows, and macOS
  baselines are collected in `perf.yml`, not release-gating yet).
