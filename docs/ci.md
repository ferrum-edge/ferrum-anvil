# Continuous integration

Ferrum Anvil runs the GitHub Actions workflows below. Every third-party action
is pinned to a full commit SHA (the version is in a trailing comment) and every
tool to an exact version. Workflows default to `permissions: contents: read`.
The release `publish` job gets `actions: read` (to list the test runs for the
release commit). Only the `release` job, which runs for a tag and not for a dry
run, gets `contents: write` (to publish the GitHub release). Two release jobs get
`id-token: write`: `bundle-windows` (Azure Artifact Signing) and, for a tag
only, `attest`, which also gets `attestations: write` (to sign
[build provenance](release.md#build-provenance)); neither executes build
output. The
`edge-main-drift.yml` `issue` job gets `issues: write` (to open, update or close
its one tracking issue); it checks out and runs no code.
`website-evidence.yml` requests no token permissions. `ferrum-edge/ferrumedge`
is private and this repository is public, so `GITHUB_TOKEN` cannot read it: the
job needs the repository secret `FERRUMEDGE_READ_TOKEN`, a fine-grained token
with read-only Contents access to `ferrum-edge/ferrumedge` only. Without the
secret the job fails (it never skips), so a missing secret is never read as a
pass.

| Workflow | Trigger | Runs on | What it proves |
| --- | --- | --- | --- |
| `ci.yml` | every PR, push to `main`, manual | Ubuntu 26.04, macOS 15, Windows 2025 (Rust); Ubuntu (the rest) | Formatting, clippy `-D warnings`, workspace tests, both desktop feature sets compile, the OS credential store round trip, renderer tests and build, contracts and the diagnostic catalog in sync, supply-chain policy, no secrets |
| `lab.yml` | PRs touching `crates/`, `lab/`, `catalog/`, Cargo files, `vendor/`, the workflow or the setup action (all profiles; core profile on macOS); Tuesday and Friday schedule, and manual (all profiles by default) | Ubuntu 26.04, macOS 15 | Failure-matrix scenarios against the real, checksum-pinned Ferrum Edge release binary, with and without a trusted Ferrum profile |
| `e2e.yml` | PRs touching the desktop app, crates, catalog, `lab/` or the release check; push to `main`; manual | macOS 15, Windows 2025, Ubuntu 26.04 (under Xvfb) | The native app, built with the test-only `e2e` feature, works end to end through the real Rust engine (and, on macOS and Linux, through the core lab gateway), and the release check rejects that build |
| `release.yml` | tag `anvil-v*`; manual (dry run by default; set `dry_run: false` from a tag to publish a release) | macOS 15 (arm64 + x86_64 cross), Ubuntu 26.04, Windows 2025 | Installers and CLI binaries without test hooks, checksums, SBOMs, license report, release evidence, and (for tagged non-dry-run runs) build provenance attestations and a **published** GitHub release, then the `ferrum-anvil-*` crates on crates.io (preflight dry-runs that publish on every run). See [release.md](release.md) |
| `release-smoke.yml` | manual (`gh workflow run release-smoke.yml -f tag=anvil-vX.Y.Z`, required after automated `GITHUB_TOKEN` publishing); manual UI release publication (`release: published`); PRs touching the workflow, `scripts/release-smoke/` or the license text scripts and texts (`scripts/licenses.mjs`, `scripts/third-party-texts/`, `scripts/release/appimage-licenses.py`, `scripts/release/appimage-sources.py`, for their unit tests) | macOS 15 (arm64), macOS 15 Intel, Windows 2025 (NSIS, MSI), Ubuntu 26.04 (`.deb`, AppImage), Fedora 44 container (`.rpm`) | The published, unsigned packages install natively on fresh runners, the installed app launches with its window and webview, and the release CLI imports the example and makes a loopback call (REL-001). See [release.md](release.md#clean-install-smoke-rel-001) |
| `bundle-resources.yml` | PRs touching `crates/anvil-portability/**`, `crates/anvil-app/src/port.rs`, `crates/anvil-app/tests/bundle_import.rs` or the workflow itself; manual | Ubuntu 26.04, macOS 15 | Peak-memory regression ceilings for bundle preview/import against the policy and two baselines. See [bundle-resource-policy.md](security/bundle-resource-policy.md#hosted-qualification) |
| `website-evidence.yml` | every release run (called from `release.yml`, tagged or dry run, beside the build; gates tagged release publishing); manual; PRs and pushes to `main` that change the workflow (e.g. the pin) | Ubuntu 26.04 | The website's JavaScript tests, including its Anvil navigation, download and capability tests (`node --test "tests/**/*.test.js"`, as its own `test.yml` runs them, no live network checks) pass at the pinned `ferrum-edge/ferrumedge` commit; uploads `website-evidence.json` (website SHA, command, counts, Anvil release tag). Failure-matrix REL-006, REL-007, REL-008 |
| `edge-main-drift.yml` | weekly; manual; PRs touching the workflow or `contracts_adoption.rs` | Ubuntu 26.04 | Early warning, not a required check: Edge `main`'s tokens and error classes (its `src/retry.rs`) and the contract parity tests against the vocabularies, schemas and every fixture on ferrum-contracts `main`, against Anvil. A finding or a check that could not run opens or updates one `edge-main-drift` issue. See [ferrum-contracts.md](ferrum-contracts.md#checking-against-edge-main) |
| `updater-e2e.yml` | PRs touching the update command (`cmd_update.rs`, `cmd_update/`), the plugin and command registration (`src-tauri/src/lib.rs`), `tauri.conf.json`, the NSIS template and its hooks (`src-tauri/windows/installer.nsi`, `installer-hooks.nsh`), the desktop `Cargo.toml`, `apps/desktop/e2e/updater/`, the E2E helpers and driver config (`e2e/helpers.ts`, `wdio.conf.ts`), `scripts/updater-manifest.mjs` or its tests, `scripts/tests/nsis-locked-executable.nsi`, or the workflow; push to `main` (same paths); weekly (Wednesday); manual | Ubuntu 26.04 (AppImage, under Xvfb), macOS 15 (.app), Windows 2025 (NSIS install, MSI install) | REL-003 on built bundles: the E2E-instrumented bundle, built with a test updater key and a loopback HTTPS endpoint (test CA in the system trust store), refuses an endpoint whose certificate is not trusted and an update signed by another key, with a corrupted signature or altered after signing through its real `update_install` command, with the bundle, its reported version and the persistent profile files (SQLite's `-shm` aside) unchanged during each refusal, and installs a validly signed one, from manifests shaped like the newest published `latest.json`, whose shape and owner-key signatures it checks. Also runs `scripts/tests/updater-manifest.test.mjs`. The NSIS lanes also compile a small installer that contains only the step that writes the main executable (`ANVIL_COPY_MAIN_BINARY`) and the cleanup after it (`NSIS_HOOK_POSTINSTALL`). They check that in update mode it waits while another process holds the file open, and that it removes the old commercial license. They do not run the whole update with the executable held open. See [release.md](release.md#signed-update-refusal-e2e-rel-003) |
| `microsoft-store-build.yml` | tag `anvil-v*`; manual; PRs touching `packaging/windows/msix/`, the channel code (`build.rs`, `distribution.rs`, `cmd_update.rs`), the Tauri configs, `scripts/tests/msix.test.mjs` or the workflow | Ubuntu 26.04 (identity), Windows 2025 (build, validate) | The Microsoft Store MSIX: the Store-channel build (no in-app updater) without test hooks, packed unsigned with the resolved identity (production only for a tag with the `MSSTORE_*` variables set), validated statically (identity, version, contents, imports), then installed with an ephemeral development signature, launched from its package identity, upgraded in place with its data kept, uninstalled and reinstalled; uploads `msstore-package` and `msstore-evidence`. Holds no credential. See [microsoft-store.md](microsoft-store.md) |
| `microsoft-store-publish.yml` | manual only, from a release tag (`action`: `status` or `submit`) | Ubuntu 26.04 (verify), Windows 2025 (submit) | Submits a package from a successful `microsoft-store-build.yml` run of the tag's commit to Partner Center after checking its digest, identity, version and submission history; the submit job runs in the protected `microsoft-store` environment and executes nothing the build produced. See [microsoft-store.md](microsoft-store.md#automated-updates-phase-b) |
| `jmeter.yml` | PRs and pushes to `main` touching `crates/anvil-jmeter/`, `crates/anvil-load/`, the native engine it compares with (`anvil-engine`, `anvil-transport`, `anvil-auth`, `anvil-domain`), the fixtures, `Cargo.lock` or the workflow; weekly; manual | Ubuntu 26.04 | LOAD-012 with a real Apache JMeter: downloads the pinned JMeter release, verifies its SHA-512, and runs `crates/anvil-jmeter/tests/jmeter_roundtrip.rs` (`--ignored`): exported plans run with `jmeter -n` against the loopback fixture server, and their CSV and XML result files import with the counts the fixture received and the native engine measures. Also shows that JMeter accepts an untrusted certificate (why strict TLS plans are refused) and that a plan without its secret properties stops before any traffic. See [load.md](load.md#jmeter-adapter-load-012) |
| `perf.yml` | PRs touching `.github/workflows/perf.yml` or `scripts/perf/**`; weekly (Monday); manual | macOS 15, Ubuntu 26.04 (under Xvfb), Windows 2025 (two independent runners each) | Release-profile desktop cold-start (`ui_ready`) and webview helper resident memory (plus Windows private bytes) across six launches per runner, summarized with runner-to-runner spread and missing-lane rows in the `perf-summary` artifact and step summary (non-gating). See [performance.md](performance.md) |
| `load-profile.yml` | manual only | macOS 15, Ubuntu 26.04 | Builds `anvil-load-worker` with the committed release profile, with `opt-level = "s"`, and with `"s"` except for the crates on the send path, then compares their requests per second, p99 latency and CPU over loopback HTTP/1.1 and HTTP/2 (step summary and `load-profile-*` artifacts, non-gating). See [performance.md](performance.md#load-throughput-by-release-profile) |
| `xmldsig-interop.yml` | PRs and pushes to `main` touching `crates/anvil-auth/`, `crates/anvil-domain/src/auth.rs`, Cargo files, the workflow or the setup action; manual | Ubuntu 26.04 | WS-Security XML signatures against independent implementations: Anvil's exclusive canonicalization equals libxml2's (`xmllint --exc-c14n`, and lxml's exclusive C14N per element subtree, with and without comments and InclusiveNamespaces prefix lists), and envelopes Anvil signs with OpenSSL-made RSA-2048/3072 and P-256 keys verify with `xmlsec1`, which refuses them once the Body or Timestamp changes (`crates/anvil-auth/tests/xmldsig_interop.rs`, ignored in the workspace run). Path-filtered, so not a required check; when it runs on a PR it must pass. See [wsse-signing.md](wsse-signing.md) |

The `ci.yml` jobs are the required checks enforced on `main` by the "Main
required checks" ruleset. `e2e.yml` only runs for PRs that touch its paths, so
the ruleset cannot require it; when it runs, it must pass before merging. The
scheduled lab run does not replace either.

`lab.yml` is path-filtered too, so the ruleset cannot require it either; when
it runs on a PR, it must pass before merging. A pull request's Ubuntu lab job
runs every profile against the default pin (about 11 to 12 minutes, inside the
time the Rust jobs already take), and its macOS job runs the core profile. The
scheduled run (Tuesday and Friday) runs every profile on both systems against
the default pin in `lab/gateway/RELEASE.lock` only. Other supported pins
(`lab/gateway/releases/*.lock`, listed [below](#lab-gateway-on-ci)) are exercised only when
the workflow is dispatched with that `release`. Before this,
pull requests ran only the core profile, so a dependency bump that broke the
`tls` profile's DTLS mTLS scenario (PROTO-022) merged green and failed every
scheduled job afterwards. A failing scenario is read from the job's uploaded
`lab-results-*` artifact before anything is re-run; re-run a job only for a
failure shown to be unrelated to the change, and open an issue for a scenario
that fails that way more than once. The DTLS 1.3 mutual-TLS handshake
behind that failure is also a required Rust test
(`crates/anvil-transport/tests/dtls_edge_interop.rs`), against a listener that sends the
CertificateRequest the default pin sends (no `certificate_authorities` extension, as on every
release from v0.9.20).

The existing macOS Rust job also compiles the standalone Swift branding helper
with `swift build --package-path apps/desktop/scripts`. Its small SwiftPM
manifest lets CodeQL discover the helper. This step never runs the asset
generator, and adds no runner or merge requirement.

## Dependabot version updates

Dependabot PRs may need manual follow-up before CI passes. On the Dependabot
branch, regenerate the third-party license report with
`node scripts/licenses.mjs`, commit the updated
`THIRD_PARTY_LICENSES.md`, and push that commit to the same branch. If the script
reports a missing license text, add a reviewed one first
([release.md](release.md#sboms-and-licensing), "Reviewed texts"). Do not add a
workflow that writes repository contents with a token. Contract & catalog
drift can also fail when `json-schema-to-typescript` or `schemars` changes
generated output. Regenerate the contracts with the commands below, and update
any affected catalog entries if the catalog drift check reports a failure;
commit the resulting files and push them to that branch.

Once a person pushes to a Dependabot branch, Dependabot stops rebasing it, and
`@dependabot recreate` discards the pushed commits. After pushing a follow-up,
keep the branch current with a normal merge of `main` instead.

Dependabot ignores major and minor updates for Tauri packages because the Rust
crates and JavaScript packages must move together. Bump `tauri` and the related
`@tauri-apps/*`, `tauri-plugin-wdio-webdriver`, and `@wdio/tauri-service`
packages together by hand, then update both lockfiles in the same change.

## `ci.yml` jobs

| Job | Steps |
| --- | --- |
| **Rust** (3 OSes) | `npm run build` (anvil-desktop embeds `apps/desktop/dist` at compile time) → `cargo fmt --check` (Linux) → `cargo clippy --locked --workspace --all-targets -- -D warnings` → `cargo check -p anvil-desktop` → `cargo check -p anvil-desktop --features e2e` → `cargo check --target x86_64-apple-darwin -p ferrum-anvil-auth -p ferrum-anvil-transport` (macOS only, the AWS-LC crates for the cross-built release target) → `cargo check -p ferrum-anvil-auth` (Windows only, the crate on its own) → `cargo test --locked --workspace --exclude anvil-desktop --no-fail-fast` → `cargo test --manifest-path vendor/h3-0.0.8-rfc9220/Cargo.toml --lib frame::tests -- --skip proto::` (Linux only, the vendored h3's own tests for Anvil's frame-stream patch; `vendor/` is outside the workspace) → `cargo test --locked -p anvil-desktop --lib` (not on Windows), then the same tests built for the Microsoft Store channel (`ANVIL_DISTRIBUTION=microsoft-store`) and for the Homebrew channel (`ANVIL_INSTALL_CHANNEL=homebrew`) → `cargo test -p ferrum-anvil-storage --test os_keychain -- --ignored` (the real OS credential store; on Linux inside a D-Bus session with an unlocked gnome-keyring) |
| **Frontend** | `npm ci` → `npm run typecheck` → `npm run e2e:typecheck` → `npm test` (vitest, jsdom) → `npm run build` → `npm audit --omit=dev --audit-level=high` |
| **Contract & catalog drift** | `cargo run -p ferrum-anvil-cli -- schema --out contracts/schemas` and `npm run contracts`, then fail if `contracts/` or `apps/desktop/src/generated/` changed; `cargo test -p ferrum-anvil-diagnostics --test catalog_drift` |
| **Supply chain & licensing** | `cargo deny --locked check` (cargo-deny 0.20.2); `node scripts/licenses.mjs --check` (third-party inventory and license texts, and the published crates' `LICENSE` copies); `node --test scripts/tests/licenses.test.mjs` (a dependency, a standard library crate or a part of an installer without its license text fails the check); `python3 -I scripts/tests/test_appimage_licenses.py` (an AppImage with a missing license text or a file from no known package fails the release's check); `python3 -I scripts/tests/test_appimage_sources.py` (an AppImage library whose source code is not found fails the release); `node --test scripts/tests/release-notes.test.mjs` (release notes generator, including the current version's CHANGELOG section, per-platform signing and version 1 evidence; the release signing-route selection; the vendored NSIS template against its Tauri CLI version; the release jobs' `github.sha` checkouts and preflight's moved-ref guard, run in a git fixture; the `crates-io` job's guards: last, upstream tag releases only, `release` environment, the token in its publish step alone); `node --test scripts/tests/updater-manifest.test.mjs` (the signature checks behind `latest.json` refuse another key, a bad signature, an altered artifact and a wrong signed version); `node --test scripts/tests/msix.test.mjs` (the Microsoft Store packaging rules: MSIX version, identity, manifest and evidence); `python3 -I scripts/tests/test_release_smoke_record.py` (the release smoke's failure classes: step, finalize and summary, including a job that stopped before recording); `python3 -I scripts/tests/test_matrix_coverage.py` (the failure-matrix classifier's `pinned` cap and `requires` gate; on pull requests, `ci.yml` runs as it is on `main`, because the "trusted required workflows" ruleset pins it there, so `release-smoke.yml`'s `unit-tests` job also runs both Python test files and the license text tests against the PR's own scripts); `python3 -I scripts/tests/test_release_size.py` (the release size check, and that its budget file agrees with [performance.md](performance.md)); the agent-skill resolver and launcher tests under `.agents/skills/` (fake agent executables only); `scripts/release-check.sh` (dependency-graph check only) |
| **Release checker** (Ubuntu 26.04) | the pinned trusted AppImage extractor (`.github/actions/trusted-appimage-extractor`) → `python3 -I scripts/tests/test_release_check.py` |
| **Secret scan** | gitleaks 8.30.1 (downloaded and SHA-256 verified) over the full history of the checked-out commit and over the working tree, with `.gitleaks.toml`. For a PR the commit is its merge commit, so the PR's commits and all of `main` are scanned; other branches are not |

The catalog drift test (`crates/anvil-diagnostics/tests/catalog_drift.rs`)
collects every finding code the rules and engine adapters can emit. It fails
when:

- a code has no wording in `catalog/diagnostics/findings.en.json`;
- a catalog entry is no longer emitted;
- a new call site words its own finding outside the catalog;
- an entry has a malformed placeholder or an owner value outside the contract.

The shared setup action (`.github/actions/setup`) installs the Linux Tauri
libraries (`libwebkit2gtk-4.1-dev`, `libsoup-3.0-dev`,
`libayatana-appindicator3-dev`, `librsvg2-dev`, `libxdo-dev`, …), the Rust
toolchain from `rust-toolchain.toml`, a Rust build cache, Node.js 22.23.5,
the pinned npm and the desktop npm dependencies.

### Node.js versions

Use 22.23.5, the version CI uses: it runs every task below. Other versions
work where the locked tools accept them:

| Task in `apps/desktop` | Node.js | Set by |
| --- | --- | --- |
| Build only (`npm run build`, `npx tauri dev`) | 22.12 or later | Vite |
| Frontend tests (`npm test`) | `^22.22.2 \|\| ^24.15.0 \|\| >=26.0.0` | jsdom |
| Native E2E (`npm run e2e`) | `>=22.23.4 <23 \|\| >=24.22.1 <25 \|\| >=26.12.1` | `@wdio/cli` |

`engines.node` in `apps/desktop/package.json` declares the last range, which
covers every task. `npm ci` installs the tools of all three, so on a version
outside that range it warns (and fails with `engine-strict`), also when you only
build. When an update of jsdom or WebdriverIO moves its range, update this table
and `engines.node`.

### npm version

Every job that runs npm uses the one version that `packageManager` pins in
`apps/desktop/package.json` (`npm@11.21.3`), because npm majors write
`package-lock.json` differently and `npm ci` rejects a lockfile another version
left incomplete. `.github/actions/pinned-npm` reads the pin, installs that npm
over the one bundled with Node.js (22.23.5 bundles 10.9.9) and fails the job if
`npm -v` differs. The shared setup action runs it, and so does every job that
calls `actions/setup-node` directly before npm (`ci.yml` Frontend and
`release.yml` `bundle-windows` and `sign-updater`). `engines.npm` repeats the
pin, so a different local npm warns on `npm ci` and `npm install` (and fails
with `engine-strict`). Dependabot reads `packageManager` too: it runs the pinned
npm when its image has it cached and otherwise the newest npm 11 it has, never
another major.

npm 11.21.3 runs no dependency install script that `allowScripts` in
`apps/desktop/package.json` does not allow. It denies the four packages that
have one (`edgedriver`, `esbuild`, `fsevents`, `geckodriver`): the driver
packages only download a browser driver when `EDGEDRIVER_AUTO_INSTALL` or
`GECKODRIVER_AUTO_INSTALL` is set, esbuild finds its platform binary without
its postinstall, and fsevents ships a prebuilt binary. A new dependency with an
install script prints a warning on `npm ci`; record a decision with
`npm install-scripts approve` or `deny`.

To move to another npm, change `packageManager` and `engines.npm` together, run
`npm install --package-lock-only` with that npm in `apps/desktop`, and check
that only lockfile metadata changed.

Build settings that keep the Rust lanes fast:

- The Rust build cache is saved even when a job fails (`cache-on-failure`), so
  a lane that keeps failing still starts warm.
- Release jobs (`release.yml`) and the Microsoft Store package build
  (`microsoft-store-build.yml` `build`) use no Rust build cache at all
  (`rust-cache: "false"`): they neither restore nor save one. A cache entry is
  not verified against the source being built, so a binary that ships compiles
  from the tagged source only. The npm cache stays: `npm ci` checks every
  tarball against the lockfile's integrity hashes.
- `ci.yml` builds the dev and test profiles with
  `debug = "line-tables-only"` (`CARGO_PROFILE_{DEV,TEST}_DEBUG`). Backtraces
  keep file and line, while link time and cache size drop.
- `cargo test --no-fail-fast` reports every failing test binary in one run,
  not just the first.

## Reproducing locally

Prerequisites: rustup, Node.js (see [Node.js versions](#nodejs-versions)), npm 11.21.3 (see [npm version](#npm-version)), and on Linux the libraries listed above.

One engine test, `matrix_local_tls::local_010_connect_deadline_does_not_claim_firewall_or_backend`,
needs a loopback listener whose full backlog drops new connections, so that a dial can only time out.
Some hosts reset them at once instead (seen on macOS 27.2 with default settings). There the test prints a `skipped:` note and passes, unless `CI`
is set (as on the hosted runners), where it fails so that a runner image with that behavior is noticed.
The test harness reports the skip as `ok` and hides the note by default; `--show-output` (or
`--no-capture`) shows it, for example
`cargo test -p ferrum-anvil-engine --test matrix_local_tls local_010 -- --show-output`.

From the repository root:

```sh
# Rust (as the Rust job)
(cd apps/desktop && npm ci && npm run build)
cargo fmt --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo check --locked -p anvil-desktop
cargo check --locked -p anvil-desktop --features e2e
rustup target add x86_64-apple-darwin && cargo check --locked --target x86_64-apple-darwin -p ferrum-anvil-auth -p ferrum-anvil-transport   # macOS only
cargo check --locked -p ferrum-anvil-auth       # Windows only
ulimit -n 4096; cargo test --locked --workspace --exclude anvil-desktop --no-fail-fast
cargo test --manifest-path vendor/h3-0.0.8-rfc9220/Cargo.toml --lib frame::tests -- --skip proto::   # CI: Linux only
cargo test --locked -p anvil-desktop --lib   # not on Windows, nor the next two
ANVIL_DISTRIBUTION=microsoft-store cargo test --locked -p anvil-desktop --lib
ANVIL_INSTALL_CHANNEL=homebrew cargo test --locked -p anvil-desktop --lib
cargo test --locked -p ferrum-anvil-storage --test os_keychain -- --ignored   # uses your real OS credential store

# Frontend
(cd apps/desktop && npm run typecheck && npm run e2e:typecheck && npm test && npm run build)

# Contract and catalog drift
cargo run --locked -p ferrum-anvil-cli -- schema --out contracts/schemas
(cd apps/desktop && npm run contracts)
git status --porcelain contracts apps/desktop/src/generated   # must print nothing
cargo test --locked -p ferrum-anvil-diagnostics --test catalog_drift

# Supply chain
cargo install --locked cargo-deny@0.20.2
cargo deny --locked check
node scripts/licenses.mjs --check        # regenerate with: node scripts/licenses.mjs
node --test scripts/tests/licenses.test.mjs
python3 -I scripts/tests/test_appimage_licenses.py
python3 -I scripts/tests/test_appimage_sources.py
node --test scripts/tests/release-notes.test.mjs
node --test scripts/tests/updater-manifest.test.mjs
node --test scripts/tests/msix.test.mjs
python3 -I scripts/tests/test_release_smoke_record.py
python3 -I scripts/tests/test_matrix_coverage.py
python3 -I scripts/tests/test_release_size.py
python3 -I .agents/skills/_lib/test_resolve_agent_bin.py
python3 -I .agents/skills/_lib/test_worktree_isolation.py
python3 -I .agents/skills/sol-agents/scripts/test_dispatch.py
python3 -I .agents/skills/antigravity-neon-agents/scripts/test_dispatch.py
scripts/release-check.sh                 # graph check only
gitleaks git --config .gitleaks.toml --log-opts="--full-history --diff-filter=tuxdb HEAD" --redact .   # gitleaks 8.30.1

# Failure matrix (docs/verification/matrix-coverage.{json,md})
# Regenerate after changing matrix-status.json or a test that names a case,
# with the lab results of the cited Lab run under results/lab/ (download
# its artifacts, or link them there; results/ is git-ignored):
python3 -I scripts/matrix-coverage.py
# CI does not check that the committed outputs are current: hosted CI has no
# lab results to regenerate them from, so a diff gate would always differ.

# Lab (fixed loopback ports: stop any other lab first)
ruby lab/gateway/lint-profiles.rb
lab/scripts/fetch-gateway.sh             # needs an authenticated `gh`; verifies RELEASE.lock
ulimit -n 4096; cargo run -p anvil-lab -- run core --untrusted-pass
lab/scripts/fetch-gateway.sh v1.0.1      # a release by tag (lab/gateway/releases/v1.0.1.lock)
cargo run -p anvil-lab -- --release v1.0.1 run core --untrusted-pass

# Native E2E
(cd apps/desktop && npm run e2e:build && npm run e2e)
```

The E2E suite is described in
[release.md § Native desktop E2E](release.md#native-desktop-e2e).

## Lab gateway on CI

`lab/scripts/fetch-gateway.sh [release]` downloads a pinned Ferrum Edge
release asset for the runner's OS and architecture with `gh release download`
(authenticated by the workflow's `github.token`) into `lab/bin/<release>/`.
It refuses to keep a binary whose SHA-256 differs from its lock:

- `lab/gateway/RELEASE.lock`: the default pin (its release and hosted Anvil
  qualification are recorded in the matching `docs/audit/gateway-<release>-delta.md`);
- `lab/gateway/releases/<release>.lock`: every supported release (v1.7.0, v1.6.0,
  v1.5.0, v1.4.0, v1.2.0, v1.1.0 and v1.0.1; pre-1.0 releases were retired, see [lab/README.md](lab/README.md)).

Each lock pins macOS (arm64, x86_64), Linux (x86_64, arm64) and Windows
(x86_64) assets. The workflow passes the release in `ANVIL_LAB_RELEASE`: pull
requests and the scheduled run use the default pin, and a manual run
takes a `release` input. `anvil-lab verify` prints the gateway's identity and
`anvil-lab` re-verifies the checksum before every run. Results in
`results/lab/**` (and the gateway logs under `lab/.run/`) are uploaded as one
artifact per OS and release.

A release can become the default pin only after Anvil supports it: it has an
embedded diagnostics catalog, audited at the source commit that the lock pins,
and the contracts pin covers it. Several lists name the supported releases, for
example in the desktop profile dialog and in the list above. The workspace tests
fail until the lists in the code are complete.

For the pin itself, add `lab/gateway/releases/<release>.lock` and copy its pins
to `RELEASE.lock`. In the new delta audit, name the release's own lock file as
its pin, and say that `RELEASE.lock` has the same pins while that release is the
default. In the audit of the previous default, change that sentence to the past
tense.

## Pinned versions

| Item | Version |
| --- | --- |
| actions/checkout | v7.0.1 `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| actions/setup-node | v7.2.0 `8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce` |
| actions/upload-artifact | v7.0.2 `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| actions/download-artifact | v8.0.2 `9000827ccba6bdab643e8b6fd33ac0654aef8333` |
| Swatinem/rust-cache | v2.9.3 `d1527c8f67ef9af357290475d4af4b0fab8f12e0` |
| taiki-e/install-action | v2.91.8 `f3a5dec8ce3745cc672898b7480dc5425573cb87` |
| azure/login | v3.1.1 `dd104cccd42cbd608de2c6d3d0c5822097a29b4e` (release workflow, Artifact Signing OIDC route only) |
| actions/attest-build-provenance | v4.2.2 `4d101475d8b20a2381f78447822ac1eab6504dd8` (release workflow, tagged releases only) |
| Microsoft.ArtifactSigning.Client | 1.0.151, nuget.org SHA-512 pinned in `release.yml` (Artifact Signing routes only) |
| actions/setup-java | v6.3.0 `d1374f8ac74474200d16ef8ecee22c7ae7a51880` (JMeter round trip only) |
| Java (Azul Zulu) | 21.0.13+1.2 (JMeter round trip only) |
| Apache JMeter | 5.6.3 (`jmeter.yml`; `apache-jmeter-5.6.3.tgz` from archive.apache.org, SHA-512 `5978a1a3…e689083` as Apache publishes it) |
| Microsoft Store Developer CLI | v0.4.4 (`MSStoreCLI-win-x64.zip`, SHA-256 `d288a324…6017f1447`, Microsoft Authenticode signature checked; `microsoft-store-publish.yml` only) |
| Node.js | 22.23.5 |
| npm | 11.21.3 (`packageManager` in `apps/desktop/package.json`, installed by `.github/actions/pinned-npm`) |
| cargo-deny / cargo-cyclonedx | 0.20.2 / 0.5.9 |
| gitleaks | 8.30.1 (linux x64 SHA-256 `551f6fc8…f2470eb`) |
| @cyclonedx/cyclonedx-npm | 6.0.1 (release workflow, via `npx`) |
| WebdriverIO / @wdio/tauri-service | 9.33.1 / 2.0.0 (direct `devDependencies` in `apps/desktop/package.json`, locked in `package-lock.json`; `@wdio/cli` and `@wdio/mocha-framework` 10.2.0 bring a nested WebdriverIO 10.2.0, see [release.md](release.md)) |
| tauri-plugin-wdio-webdriver | 2.0.0 (test-only `e2e` feature of `anvil-desktop`, pinned exactly; moves with `@wdio/tauri-service`) |
| Rust | `stable` from `rust-toolchain.toml` (not pinned; the exact `rustc` of each release build is recorded in its `build-info.json` and `release-evidence.json`) |

## Not yet exercised

The platform code-signing routes of `release.yml` (macOS Developer ID and
notarization by App Store Connect API key or Apple ID; Windows Azure Artifact
Signing or `.pfx`, in the `bundle-windows` job) had not run as of
`anvil-v0.1.9`, because no platform signing credentials were configured; every
0.1.x release is unsigned and its evidence says so. A later release's notes
and `release-evidence.json` say per platform whether it is signed (see
[release.md](release.md#signing-and-what-unsigned-means)). The updater-signing
branch has run: every published release from `anvil-v0.1.0` to `anvil-v0.1.9`
was built with the owner's updater key and ships a signed `latest.json`.
