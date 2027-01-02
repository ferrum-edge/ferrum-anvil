# Releasing Ferrum Anvil

Releases are built by `.github/workflows/release.yml` and, for tagged runs, are
published automatically as a GitHub release whose body is the final
[release notes](#release-notes), generated from `CHANGELOG.md`, once preflight,
all four platform builds, `bundle-windows`, `check-windows`, `sign-updater`,
`website-evidence`, all `publish` integrity/signature/checksum verifications
and `attest` ([build provenance](#build-provenance)) pass. Complete the [release checklist](#release-checklist) before tagging;
announcing the release, updating the website and the
[after-publishing checks](#after-publishing) follow publication. After the
GitHub release, the `crates-io` job publishes the library crates and the CLI
to [crates.io](#cratesio).

## Cutting a release

1. Make sure `main` is green in CI, Desktop E2E and the Lab. The Lab runs on a
   schedule only on Tuesday and Friday, so dispatch it on `main`
   (`gh workflow run lab.yml --ref main`) if `main` has moved since its last run.
   If the website's Anvil pages changed since the `FERRUMEDGE_SHA` pin in
   `.github/workflows/website-evidence.yml` (for this release or an earlier
   one), move the pin and record it in
   [verification/website-evidence.md](verification/website-evidence.md) first:
   the release's `website` job re-runs the website tests at the pin only, so a
   stale pin gates the release on pages describing another version.
2. Bump the version in all three places — `Cargo.toml` (`[workspace.package] version`),
   `apps/desktop/src-tauri/tauri.conf.json` and `apps/desktop/package.json` — move
   the `[Unreleased]` entries of `CHANGELOG.md` under `## [X.Y.Z] - YYYY-MM-DD`
   with a summary paragraph before the first `###` heading (it becomes the
   release summary; start it with `<Kind> release:` to bold the kind), and
   commit. Use only the headings Added, Changed, Deprecated, Removed, Fixed,
   Security and Breaking (matched on the first word, in any case, so
   `### Breaking changes` is Breaking). Preflight refuses a version without
   such a section, with another `###` heading, or with an empty Breaking
   section. Set the `version` of the `ferrum-anvil-*` entries in the root
   `[workspace.dependencies]` to the new version too. It is a caret
   requirement, so a crates.io user's lockfile could otherwise keep an older
   sibling that lacks an API this release uses; all `ferrum-anvil-*` crates
   are released together (cargo refuses a path dependency whose version does
   not match).
3. Before tagging, dispatch the Lab on the version-bump commit of step 2 (once
   it is the head of `main`: `gh workflow run lab.yml --ref main`), and wait
   until CI, Desktop E2E and that Lab run have all succeeded on that exact
   commit. The Lab of step 1 ran on an earlier commit and does not count: a
   tagged release's `publish` job fails, after the full build, unless the
   release commit itself has a successful CI, Desktop E2E and Lab run (see
   [release evidence](#release-evidence)).
   Tag and push: `git tag anvil-v0.1.0 && git push origin anvil-v0.1.0`.
   Or run the workflow manually **from the tag** (Run workflow → *Use workflow
   from* → Tags → `anvil-v0.1.0`). Set `dry_run` to `false` and optionally pass
   the same tag as input for a full release. Manual dispatch defaults to
   `dry_run: true`, including when started from a tag.
   Preflight refuses an input that is not the tag the run started from, a tag
   that does not exist, a checkout whose commit is not the tag's, or a ref that
   has moved away from `github.sha`, the commit the run was started for. Every
   later job (build, bundle-windows, check-windows, publish) checks out
   `github.sha` itself, never a branch or tag name (which a same-named branch
   could shadow), and fails unless it equals preflight's `commit` output. A dry run builds and checks everything,
   then uploads evidence to the workflow run for inspection. It does not sign
   artifacts, create a GitHub release, or publish release assets. Setting
   `dry_run: false` requires running from a valid release tag.
4. Wait for the release workflow to publish the release automatically, then
   complete the [after-publishing checks](#after-publishing) and website update.

## What the workflow does

**Preflight** (Ubuntu): the tag must equal `anvil-v<version>` with a stable numeric `X.Y.Z` version within Windows MSI bounds (`major <= 255`, `minor <= 255`, `patch <= 65535`, matching `release-smoke.yml`) and the three
version fields must agree; `cargo deny check`; `node scripts/licenses.mjs --check`;
`scripts/release-check.sh` (dependency graph); the diagnostic catalog drift test;
`node scripts/release-notes.mjs --version <version> --check` (the version has a
`CHANGELOG.md` section with a summary); and a [crates.io](#cratesio) dry run of
every crate the `crates-io` job would publish.
The hosted AppImage checker regression suite also runs with distribution-provided
`gcc`, `python3` and `mksquashfs`, and the checksum-pinned upstream `unsquashfs`
described below, before any release build.

**Build** (one job per target), **bundle-windows** and **check-windows**:

| Target | Runner | Bundles |
| --- | --- | --- |
| `aarch64-apple-darwin` | macOS 15 | `.app` → `.dmg` |
| `x86_64-apple-darwin` | macOS 15 (cross-compiled) | `.app` → `.dmg` |
| `x86_64-unknown-linux-gnu` | Ubuntu 26.04 (modern Linux baseline) | `.deb`, `.rpm`, `.AppImage` |
| `x86_64-pc-windows-msvc` | Windows 2025: compiled by the build job, bundled and signed by `bundle-windows`, checked by `check-windows` | `.msi`, NSIS `-setup.exe` |

Windows takes three jobs, so that the job able to sign never runs anything the
build produced:

- The Windows **build** job compiles the app and the CLI and makes the SBOMs.
  It records the two binaries' SHA-256 digests and its `rustc -V` / `cargo -V`
  as job outputs, and uploads the binaries and SBOMs as the
  `compiled-x86_64-pc-windows-msvc` artifact (kept 35 days, like every build
  artifact of the release workflow: longer than GitHub's 30-day workflow re-run
  window).
- **bundle-windows** (Windows 2025, the `release` environment for a tag) has
  `id-token: write`, which Azure Artifact Signing's OIDC route needs. No other
  job in that environment has it; the only other job that does, **attest**,
  runs in no environment ([build provenance](#build-provenance)). It checks out the same commit and installs only the toolchain
  (for `cargo metadata --no-deps`) and the Tauri CLI (`npm ci
  --ignore-scripts`: no npm lifecycle script; no Rust build cache, no
  compiler, no dependency build script). It requires the downloaded binaries
  to match the build job's recorded digests, places them in `target/`, and
  runs step 1 (bundling and signing: the binaries are only patched, packaged
  and passed to SignTool, never executed) and step 4 (signature
  verification; `build-info.json` records the build job's toolchain). It
  uploads the result as `bundled-x86_64-pc-windows-msvc`. If the compiled
  artifact is gone (expired, or deleted), it
  fails and says to re-run all jobs, not only the failed ones.
- **check-windows** (no environment, no credential, no OIDC permission) runs
  step 3, the release check whose runtime probe launches the app, on the
  bundled installers and the compiled binary, adds the SBOMs and uploads
  `release-x86_64-pc-windows-msvc`, the only Windows artifact publish reads.

All three run for dry runs too, unsigned.

Each build job (bundle-windows and check-windows for Windows):

1. `tauri build --ci --target <t> --no-bundle` — release profile, **default
   features only**, with no signing credentials in its environment. The `e2e`
   feature (embedded WebDriver + environment-driven unlock) is never passed.
   Then `tauri bundle --ci --target <t> --bundles <b>` runs as the only step
   that receives signing credentials, and only those of its platform's
   selected [signing route](#signing-and-what-unsigned-means): each Apple
   secret is mapped into the macOS bundle step only for the route that uses
   it (never into a Linux or Windows step), and the Windows credentials exist
   only in bundle-windows (a `.pfx` imported and removed afterwards, or the
   Artifact Signing sign command written and, for OIDC, the Azure login made
   and ended). This is defense in depth, not isolation: both steps share the
   runner, and bundling itself runs third-party tools (the AppImage bundler
   downloads unpinned `linuxdeploy` plugins and its `AppRun`). The updater key
   is not among those credentials: the bundle step gets only the updater's
   public key and creates no updater artifact; the separate **sign-updater**
   job signs the updater files afterwards (see [In-app updates](#in-app-updates)).

   On Linux, `linuxdeploy` itself is pinned: Tauri CLI 2.12 bundles with the
   `linuxdeploy-07333c6` build, which it picks by release tag only and
   downloads unverified, so the job places that build (SHA-256 checked) in
   Tauri's tool cache as `linuxdeploy-07333c6-x86_64.AppImage` before
   bundling, and sets `LINUXDEPLOY_EXCLUDED_LIBRARIES=libwayland-client.so*`.
   The AppImage then leaves `libwayland-client` to the host, like `libEGL` and
   the rest of the graphics stack. The CLI 2.11 `linuxdeploy` (0.1.5 and
   earlier) copied the build host's `libwayland-client` into the AppImage; on
   a host whose Mesa needs a newer one, Mesa's EGL driver could not load and
   WebKit's web process aborted with `Could not create default EGL display:
   EGL_BAD_PARAMETER` (0.1.5 on Ubuntu 26.04). After bundling, the job lists
   the AppImage with `scripts/release-check.sh --list-appimage` (the checker's
   own offset reader and trusted `unsquashfs` >= 4.5.1; the image is never
   run) and fails if it contains `libwayland-client`. A Tauri CLI that pins
   another `linuxdeploy` needs the cached file name and hash updated with it.
2. `cargo build --release -p ferrum-anvil-cli --target <t>` (build job), packaged as
   `anvil-cli-<version>-<t>.tar.gz` (`.zip` on Windows) with `LICENSE`
   and `THIRD_PARTY_LICENSES.md`. The standalone
   `anvil-load-worker` binary is not packaged: the desktop app and the CLI run
   load workers by re-launching themselves.
3. `scripts/release-check.sh` (check-windows for Windows) over every installer, the macOS updater archive
   (if any), the CLI archive and the raw app binary, with the runtime probe on native targets (Linux under Xvfb). Any
   failure stops the release. On macOS, `scripts/release/check-size.py` then
   compares the `.dmg` and the raw `anvil-desktop` binary with the ceilings in
   `scripts/release/size-budget.json` (the budget table in
   [performance.md](performance.md#size-check-at-release)); a file over its
   ceiling, or a missing `.dmg`, fails the build job.
4. Signature verification (see [Signing](#signing-and-what-unsigned-means)) and
   `build-info.json` (target, OS/arch, runner, `rustc`/`cargo`/Node/Tauri CLI
   versions, signing status).
5. CycloneDX 1.5 SBOMs for `anvil-desktop` and `anvil-cli` for that target
   (`cargo cyclonedx`, build job); the job fails if the desktop SBOM lists the WebDriver plugin.

**sign-updater** (Ubuntu, the `release` environment for a tag) first
requires all four build targets' artifacts (`scripts/release/check-targets.sh`;
publish checks the same). With the owner's updater key it signs every updater
file the build jobs uploaded, requires exactly one of each (both macOS
archives, the AppImage, the NSIS installer and the MSI), and uploads the
signatures as `updater-signatures`; it runs no bundler (see
[In-app updates](#in-app-updates)). Publish writes `latest.json` only with all
seven platform entries, so a release can never leave an install format
without an update. In every dry run it runs the same signing on copies of the
files with a key generated for the run, builds `latest.json` from them
(again requiring all seven entries), and uploads those throwaway signatures
as `updater-signatures-selftest`; publish checks that each lands beside its
file's target folder, then discards them. Nothing of the self-test reaches
`dist/` or a release, and the throwaway key never leaves the job. A tagged
run without the owner's updater key signs nothing (the job logs a warning):
its release has no `latest.json`, and the app's Upgrade button opens the
release page.

**If sign-updater fails or is re-run late.** GitHub lets a run's jobs be re-run
only within 30 days of the run's start; the build artifacts it signs are kept
35 days. A missing input fails it (and publish) with the instruction to re-run
all jobs, never a release without that platform. A failed or cancelled
sign-updater job skips publish and the release job: no GitHub release is created, and
nothing is half-published. Within 30 days of the run's start, re-run all jobs
once the reason is fixed; after that the run cannot be re-run:
start a fresh full release run from the same tag (Run workflow → *Use workflow from* → Tags → the tag, `dry_run` off, `tag` set to it), which builds, signs and checks every target again.

**Publish** (Ubuntu): an npm SBOM of the UI's production dependencies
(`@cyclonedx/cyclonedx-npm`), `license-report.json`, the list of GitHub Actions
runs for the release commit, `latest.json` (only with signed updater
artifacts), `SHA256SUMS`, `release-evidence.json` and an uploaded evidence
bundle, then the [release notes](#release-notes) as a separate artifact (also
shown in the run summary, so a dry run previews them). For a non-dry-run tag
only, `attest` signs [build provenance](#build-provenance) for the bundle, and
then a separate `release` job (the only job with `contents: write`, needing
`preflight`, `publish`, `website` and `attest`) downloads both artifacts, re-verifies
`SHA256SUMS` and `release-evidence.json`, refuses notes that are not a regular
file, are empty or over 100 kB, contain draft-only text, name another commit or
state a signing status other than `release-evidence.json`'s `signed`, confirms
remote `refs/tags/<tag>` resolves to the release commit, stages a fresh draft
release via the GitHub Releases REST API (`POST /releases`), uploads all
assets, verifies every staged asset's `uploaded` state, byte size and SHA-256
digest while still a draft, publishes it with `PATCH /releases/<id>`
(`draft: false` only, never issuing `DELETE` on failure), and then reads the
published release back and fails if it is still a draft, is marked as a
prerelease, has no `publishedAt`, has a different title or body than
`notes/notes.md`, has draft-only text, or differs from any local asset in name,
`uploaded` state, byte size or SHA-256 digest. The notes artifact is named
`notes-<version>`, outside the `release-*` pattern publish downloads the builds
with.

Re-running the `release` job is safe and idempotent:
- If a published release already exists for the tag (and no drafts exist), the
  job never mutates it (avoiding deleting live assets or overwriting a
  post-publish rollback) and runs read-back verification, succeeding if it
  matches and failing loudly without modifying it otherwise.
- If any draft already exists for the tag (for example from an interrupted
  upload), the job fails closed without modifying or publishing it and prints
  the release ID(s); inspect and delete the leftover draft(s) before
  re-running.

### Build provenance

For a tagged release only, the **attest** job signs a
[build provenance attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations)
(SLSA provenance v1, through Sigstore) with `actions/attest-build-provenance`.
It names this repository, the commit, the tag and `release.yml` as the source
of every file that the workflow uploads to the release: installers, the source
code of the AppImage's libraries, CLI archives, updater files and signatures, SBOMs, reports, `latest.json`, `release-evidence.json` and
`SHA256SUMS`. A dry run shows the job as skipped.

The job runs after `publish` and `website`, when every byte is final, and
before `release`: if it fails, nothing is published, and re-running the failed
jobs resumes the release. Its permissions are exactly `id-token: write`,
`attestations: write` and `contents: read`. It downloads the evidence bundle
that `release` uploads, checks it against `SHA256SUMS` and signs the digests.
It checks out no code, installs nothing, executes no downloaded file and reads
no secret. It runs in no environment, so its OIDC subject is the tag's and
Azure Artifact Signing does not accept it.

To verify a downloaded file (GitHub CLI):

```bash
gh attestation verify Ferrum-Anvil_X.Y.Z_aarch64.dmg -R ferrum-edge/ferrum-anvil \
  --signer-workflow ferrum-edge/ferrum-anvil/.github/workflows/release.yml \
  --source-ref refs/tags/anvil-vX.Y.Z
```

It fails for a file that was changed, or that this workflow did not build for
that tag. It also fails for files that have no attestation: those of
`anvil-v1.4.0` and older releases (check them against `SHA256SUMS`), and the
"Source code" archives that GitHub adds to every release, which the workflow
does not upload and `SHA256SUMS` does not list. An attestation says
where a file was built. It is not platform code signing: Gatekeeper and
SmartScreen do not read it.

### Release notes

`scripts/release-notes.mjs` writes the body the release is published with,
from the version's `CHANGELOG.md` section and `release-evidence.json` (read as
JSON data and validated first):

- the **Unsigned installers** warning (naming which platforms are signed when
  only some are), or a **Signing:** line when every macOS and Windows target
  is signed (see [Signing](#signing-and-what-unsigned-means)), with whether
  in-app updates are signed and the minisign key id;
- the section's summary paragraphs (hard-wrapped lines are joined; list items
  stay one per line);
- a **Security** line when the section has a Security heading;
- **Upgrade notes** that repeat the section's Breaking items, so a summary
  that says "read the Breaking section below" points at them, or a line that
  the CHANGELOG lists no breaking changes;
- the source commit and run, and links to the CHANGELOG at the tag and the
  [security advisories](https://github.com/ferrum-edge/ferrum-anvil/security/advisories).

Relative links in the copied CHANGELOG text are rewritten to the repository
at the tag. It refuses to write notes that contain draft-only text (the
`DRAFT_TEXT` pattern, which the release job and the checklist below grep for
too). Tests:
`node --test scripts/tests/release-notes.test.mjs` (CI, Supply chain job). If
the owner adds highlights to the published release body later, keep the
generated parts and re-check for draft-only text.

### Release evidence

`release-evidence.json` (written by `scripts/release-evidence.mjs`) records:

- product, version, tag, publication mode (`automatic` or `dry run — not published`);
- repository, **source commit**, workflow run id/URL/attempt;
- per target: OS, architecture, runner, toolchain versions, `signed`,
  `signing_applicable`, `signing`, `signing_detail`, the release-check result
  and report, and every artifact with its file name, kind, size and SHA-256;
- `signed`, `signing` and `platform_signing`, the per-platform summary (see
  [Signing](#signing-and-what-unsigned-means));
- shared artifacts (npm SBOM, license report, source code of the AppImage's
  libraries, `latest.json`) and the
  `SHA256SUMS` file;
- updater: `signed`, `manifest`, minisign `key_id`, the `latest.json`
  platform keys and a `detail` line; per target, whether the build had the
  updater key and which files it signed;
- licensing: project license and third-party report;
- compatibility: diagnostics catalog version, every Ferrum compatibility
  catalog (`catalog/ferrum/*/outcomes.json`: compatibility id, gateway release
  tag and source SHA, outcome count, public tokens), the lab gateway pin
  (`lab/gateway/RELEASE.lock`) and every release the lab supports
  (`lab/gateway/releases/*.lock`);
- tests: the CI / Desktop E2E / Lab runs for the commit with their
  conclusions, the required workflows (`required`) and those with no
  successful run (`missing`). A missing or skipped run is not a pass.

The script lists every problem in `problems` and exits non-zero if a tagged
release's commit has no successful (`completed`, `success`) CI, Desktop E2E or
Lab run of that commit when the evidence is assembled (a pull request run does
not count: it tested a merge commit). Dispatch the missing one on the tag (for
the Lab `gh workflow run lab.yml --ref anvil-vX.Y.Z`), wait for it, then re-run
the release's failed jobs; a dry run only records `missing`. It also fails if a target
has no passing release check, no installer, no CLI archive or no SBOM, if two
artifacts share a name, or if updater signatures, artifacts and `latest.json`
do not match, do not verify against the public key the builds compiled into
the app, or do not record the release version.

## Release artifact safety check

`scripts/release-check.sh` proves that release artifacts contain no test-only
WebDriver server and no E2E hooks. It is bash and runs on Linux, macOS and
Windows (Git Bash).

```sh
scripts/release-check.sh [--features <list>] [--no-graph] [--runtime-probe] [--report <file>] <artifact>...
```

1. **Graph** — `cargo tree -p anvil-desktop --target all -e normal,build,features`
   for the release feature set must not contain `tauri-plugin-wdio-webdriver`,
   `anvil-desktop feature "e2e"` or `anvil-identity feature "mock-provider"`
   (the CI-only identity provider; only dev-dependencies enable it, and dev
   edges are not in this graph). (`deny.toml` additionally bans the plugin
   from the default graph.)
2. **Content** — installers and archives are unpacked (`.app`, `.dmg`, `.deb`,
   `.rpm`, `.AppImage`, `.msi` via `msiexec /a`, NSIS via `7z`, `.tar.gz`, `.zip`
   via `unzip`, or `7z` where that is missing)
   and every ELF/Mach-O/PE image is searched for strings unique to the plugin
   (`tauri-plugin-wdio-webdriver`, `tauri_plugin_wdio_webdriver`,
   `TAURI_WEBDRIVER_PORT`, `/session/{session_id}/element`, `/wdio/eval`,
   `wdio-webdriver`) and to the E2E unlock (`ANVIL_E2E_PASSPHRASE`,
   `ANVIL_E2E_PROFILE`, `e2e: create profile failed`, `e2e: unlock failed`,
   `e2e_unlock`). Each artifact must also contain an Anvil marker string, so a
   compressed or foreign file can never pass by accident.
   For `.AppImage` inputs, only the [Type 2 ELF + SquashFS format](https://github.com/AppImage/AppImageSpec/blob/master/draft.md#type-2-image-format)
   is supported. Trusted `python3` and `unsquashfs` (`squashfs-tools` 4.5.1 or
   later) must be installed on a trusted `PATH`; hosted provisioning is described
   below. Isolated Python reads the 32/64-bit ELF metadata in either byte order
   and derives the filesystem boundary using the
   [official runtime's layout](https://github.com/AppImage/type2-runtime/blob/main/src/runtime/runtime.c).
   `unsquashfs` reads the filesystem as data into `squashfs-root`, with extraction
   errors treated as fatal. The input is never made executable or invoked to
   extract contents or discover its offset. Missing tools, unsupported types,
   malformed metadata, corrupt filesystems and missing `AppRun` fail closed.
   Every extracted regular file must be readable through EOF. Classification
   and scanning use the same descriptor, with no symlink traversal; read errors
   and changes to the extraction tree are fatal even if another file contains
   a valid Anvil marker. Other artifact scans also reject classification,
   enumeration and `grep` read errors; a normal no-match result remains valid.
3. **Runtime probe** (`--runtime-probe`) — the desktop executable is launched
   with `TAURI_WEBDRIVER_PORT=<free port>`, `ANVIL_E2E_PROFILE` and
   `ANVIL_E2E_PASSPHRASE` set and a throw-away `ANVIL_DATA_DIR`. Nothing may
   answer `GET /status` on that port and no profile may appear in the data
   directory. AppImages launch the extracted `squashfs-root/AppRun` so bundled
   WebKit helpers retain their environment; the input image's runtime is never
   invoked. This option deliberately executes artifact contents: use it only
   after establishing the artifact's provenance and any required signatures.
   After each probe the app and the processes it started are stopped. A
   WebDriver answer or a created profile is still a FAIL, which takes
   precedence; otherwise, if they are not gone within about 30 seconds the
   probe is inconclusive.
   Every wait on them is bounded. A probe launches only once the previous
   probe's processes are gone (trying again for about 30 seconds); otherwise
   it is skipped as inconclusive.
   - On Linux and macOS the app runs in its own process group, which is
     stopped as a whole, so helpers left behind when the app exits are found
     too. The app is also started with a random `RELEASE_CHECK_PROBE_ID`
     that the processes it starts inherit, also after `setsid` and after the
     app exits: on Linux every process whose environment carries it is
     stopped; on macOS such processes are found where `ps -E` shows their
     environment. Helpers that leave the group are also remembered from
     launch on (every 100 ms for the first second, then every second).
     Leftover helpers in the probe's own AppImage extraction directory are
     stopped as well. A process that clears its environment and leaves the
     group before it is seen is not found.
   - On Windows a watcher identifies the app from launch on: the process
     running the probed executable, started no earlier than the probe, whose
     parent chain reaches the checker's own shell within four parents (two on
     hosted runners: the app, then its Git Bash job); another launch of the
     same executable is not taken for it. An app not found this way is not
     stopped, and the probe fails closed: its still-running job or the locked
     WebView2 folder makes it inconclusive. Every 250 ms it records, by process ID
     and creation time, the app and everything descending from it by parent
     process ID, each process created no earlier than its parent, so a child
     whose parent has exited is still found and a process that merely reuses
     an ID is not (the script notes the narrow cases this cannot tell apart,
     such as a process whose parent started and exited between two looks).
     That tree includes the app's WebView2 `msedgewebview2.exe` processes,
     which lock the WebView2 user data folder
     (`%LOCALAPPDATA%\com.ferrumedge.anvil\EBWebView`) that every launch of
     the app shares. A launch while another WebView2 browser process holds
     that lock fails with `0x800700AA` ("The requested resource is in use").
     The tree is ended with `Stop-Process` (TerminateProcess), never Git
     Bash's `kill`, which leaves the browser process exiting for 30 seconds
     or more. The probe waits until the lock is released and the probe's
     background job has ended, and a probe launches only once the folder is
     unlocked (waiting up to about 30 seconds); if it is still locked, for
     example by an Anvil open outside the check, the probe is skipped as
     inconclusive.

Exit status: `0` pass, `1` test hooks found, `2` usage error or an artifact
that could not be inspected (never reported as a pass).

`scripts/release-check.sh --list-appimage <file>` runs none of the checks: it
prints every file and empty directory in a Type 2 AppImage's filesystem
(`unsquashfs -lc`), one per line relative to its root, read the same way as
the content check (the same offset reader and `unsquashfs` 4.5.1 or later; the
image is never run). It takes no other artifact or option, and exits `2` when
the AppImage cannot be read. The Linux release build uses it to check what the
AppImage bundles.

The Ubuntu 26.04 release build targets modern Linux systems. Installers may
require its newer glibc and system libraries; Ubuntu 22.04 and 24.04 compatibility
is no longer a release target. The CI fixture job, release preflight, and the
Linux release build continue to compile a consistent, checksum-pinned
`unsquashfs` from the
[upstream 4.7.5 release archive](https://github.com/plougher/squashfs-tools/releases/tag/4.7.5).
The single composite action `.github/actions/trusted-appimage-extractor/action.yml`
(used by `ci.yml` and both `release.yml` jobs) requires a GitHub-hosted runner,
fetches the exact release asset over HTTPS, and verifies SHA-256 before
unpacking or building:

```text
squashfs-tools-4.7.5.tar.gz
547b7b7f4d2e44bf91b6fc554664850c69563701deab9fd9cd7e21f694c88ea6
```

This digest matches the upstream release asset's GitHub API `digest` field and
the downloaded archive. The pinned archive's
[change log](https://github.com/plougher/squashfs-tools/blob/4.7.5/CHANGES.md#451-17-mar-2022-new-manpages-fix-cve-2021-41072-and-miscellaneous-improvements-and-bug-fixes)
records the 4.5.1 fix for CVE-2021-41072 (writes outside the extraction destination).
Build dependencies come from the runner's authenticated Ubuntu repositories;
the extractor enables gzip, xz, lzo, lz4, zstd and legacy lzma support. Only the
resulting `unsquashfs` is installed into a private runner temporary directory,
its exact version banner is checked, and its directory is prepended to `PATH`
for later steps. Fixture `mksquashfs` and bundling tools remain distribution-provided.
Change the pin only in that action (and the digest shown above). The
checker still rejects tools below 4.5.1 and unknown banners; provisioning does
not add an exception for older distribution packages.

The CI release-checker jobs (Ubuntu 26.04) and release preflight run
`scripts/tests/test_release_check.py` against the actual checker. Hosted fixtures
include a native malicious runtime whose sentinel must never appear, real
compressed SquashFS payloads, both ELF boundary layouts across architectures,
forbidden markers in a library, malformed images and missing extraction tools.
Contained `AppRun` symlinks also pass with a trusted symlinked `TMPDIR`; escaping
links still fail under both ordinary and aliased temporary directories.
Separate explicit-probe tests prove that extracted `AppRun` launches only when
requested, that environment-created profiles fail the probe, and that early
exit is inconclusive; a listener answering the WebDriver status request also
fails. These fixture builds and script tests run on hosted CI.

## Signing and what "unsigned" means

Code signing needs the owner's certificates and accounts, which are **not**
in the repository. The workflow signs only a tagged release, in the protected
`release` environment; a dry run is always unsigned and never reads a signing
credential. The **Signing route** step (`scripts/release/signing-route.sh`, in
every build job and in bundle-windows) picks one route per platform from which
secrets and variables exist. It reads only whether each one is set
(`secrets.NAME != ''`), never its value:

| Platform | Route (first match wins) | Needs |
| --- | --- | --- |
| macOS | Developer ID + notarization with an **App Store Connect API key** (recommended) | secrets `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_API_ISSUER`, `APPLE_API_KEY`, `APPLE_API_KEY_P8` |
| macOS | Developer ID + notarization with an **Apple ID** app-specific password | secrets `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID` |
| macOS | none: unsigned (ad-hoc signature only) | nothing set |
| Windows | **Azure Artifact Signing** (formerly Trusted Signing), OIDC (recommended) | variables `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `ARTIFACT_SIGNING_ENDPOINT`, `ARTIFACT_SIGNING_ACCOUNT`, `ARTIFACT_SIGNING_CERTIFICATE_PROFILE`; optional `AZURE_SUBSCRIPTION_ID` and `ARTIFACT_SIGNING_PROFILE_EKU` |
| Windows | Azure Artifact Signing with a client secret | the same variables plus secret `AZURE_CLIENT_SECRET` |
| Windows | exportable `.pfx` (certificates issued before June 2023 only) | secrets `WINDOWS_CERTIFICATE`, `WINDOWS_CERTIFICATE_PASSWORD` |
| Windows | none: unsigned | nothing set |
| Linux | none: no platform code signing for `.deb`, `.rpm` or AppImage; integrity is via `SHA256SUMS` and [build provenance](#build-provenance) | — |

`APPLE_SIGNING_IDENTITY` is optional with either macOS route (Tauri reads the
identity from the certificate; when it is set, the certificate must match it).
`APPLE_TEAM_ID` is optional with the API key. With both macOS notarization
routes complete, the API key is used and the Apple ID is not mapped into the
step at all (Tauri's bundler would otherwise prefer the Apple ID); with both
Windows routes complete, Artifact Signing is used. Both Windows sets are
checked for completeness first, so a half-set `.pfx` fails even when Artifact
Signing is complete. The Artifact Signing account and certificate profile
names must match Azure's `Microsoft.CodeSigning` resource rules (account 3 to
24 characters, profile 5 to 100: letters, digits and single hyphens, not
starting with a digit).

How each route signs:

- **macOS**: `tauri bundle` imports the `.p12` into a temporary keychain, signs
  the `.app` with the hardened runtime, notarizes it with `notarytool` and
  staples the ticket, then builds the DMG from it and signs the DMG. It does
  not notarize the DMG, so the bundle step then submits each DMG with
  `xcrun notarytool submit --wait` (`scripts/release/macos-notarize-dmg.sh`),
  requires the status `Accepted` and staples the ticket to the DMG. For the
  API-key route the bundle step writes `APPLE_API_KEY_P8` to
  `AuthKey_<APPLE_API_KEY>.p8` in a private runner directory, points Tauri's
  `APPLE_API_KEY_PATH` (and notarytool's `--key`) at it and deletes it when
  the step ends.
- **Windows, Artifact Signing** (bundle-windows): Tauri's
  `bundle.windows.signCommand` runs SignTool (x64, from the newest Windows SDK
  on the runner, 10.0.22621 or later) with Microsoft's Artifact Signing dlib
  (`Microsoft.ArtifactSigning.Client` 1.0.151 from nuget.org, checked against
  its pinned SHA-512 and its Microsoft Authenticode signature) on every file
  Tauri signs: the app binary, the WiX and NSIS helpers, the uninstaller and
  both installers, timestamped by `http://timestamp.acs.microsoft.com`. The
  dlib authenticates with `DefaultAzureCredential` limited to the route's one
  credential: the Azure CLI session `azure/login` creates from the job's OIDC
  token (logged out again after bundling), or `EnvironmentCredential`
  (`AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_CLIENT_SECRET`, given to the
  bundle step only). Artifact Signing certificates are valid for three days
  and renewed daily, so the timestamp is what keeps the signature valid.
  The dlib and its `metadata.json` are prepared before the login. Before
  logging in, the job prints its OIDC token's `sub`, `aud`, `iss` and
  `environment` claims (never the token), so a subject mismatch is visible in
  the log. Right after the login it fetches the Artifact Signing access token
  (`az account get-access-token --scope https://codesigning.azure.net/.default`,
  printing only its expiry), so the Azure CLI has it cached before bundling
  starts and a slow bundling step cannot outlive the short-lived GitHub token
  the login exchanged.
- **Windows, `.pfx`** (bundle-windows): the certificate is imported into the
  runner's user store, Tauri signs with SignTool by thumbprint (SHA-256,
  DigiCert timestamp), and the certificate and its key are removed afterwards.
- **NSIS uninstaller**: Tauri signs the uninstaller through NSIS's
  `!uninstfinalize` hook, whose exit code its stock template ignores. Anvil's
  template, `apps/desktop/src-tauri/windows/installer.nsi` (set as
  `bundle.windows.nsis.template` in `tauri.conf.json`), is Tauri CLI 2.13.1's
  own with two changes. `!uninstfinalize '${UNINSTALLERSIGNCOMMAND}' = 0` makes a
  failed uninstaller signature stop the build instead of shipping inside a
  signed installer, and a macro of the hooks file writes the main executable
  (next point). A test (`scripts/tests/release-notes.test.mjs`) checks
  that it is upstream's file apart from those lines and fails when
  `@tauri-apps/cli` moves, so the template is refreshed with each CLI update.
- **NSIS in-app updates**: `apps/desktop/src-tauri/windows/installer-hooks.nsh`
  (`bundle.windows.nsis.installerHooks`) makes an installer started by the
  in-app updater (`/UPDATE`) wait twice, up to 15 seconds each time. Its steps
  run in this order:
  1. It asks the Windows Restart Manager whether a process has the installed
     executable open, and waits while the answer is yes. Without an answer it
     goes on at once.
  2. The template's own running-app check follows. If a process still has the
     file open and the check cannot end it, for example a service or a scanner,
     the installer stops with "Failed to kill Ferrum Anvil". If it has no
     permission to end it, for example an elevated process, it does not try and
     stops with "Insufficient permissions to close Ferrum Anvil".
  3. It writes the new executable and repeats the write while Windows refuses it.
  4. If Windows still refuses the write after that, the installer stops with
     "Error opening file for writing".

  Each message waits for the user. Interactive and silent installs are
  unchanged. `updater-e2e.yml` tests step 3 with a small installer
  (`scripts/tests/nsis-locked-executable.nsi`) and a file that the test holds
  open. That installer contains only this step and the cleanup of the next
  point. No test runs the whole update with the executable held open.
- **NSIS upgrades from 1.7.0 and earlier**: the same hooks file deletes the
  `licenses/LICENSE-COMMERCIAL.md` that those versions installed, because an
  install over them replaces only the files that the new version ships. The same
  test covers it.

**Failure rules.** A half-configured route (for example `APPLE_API_KEY`
without `APPLE_API_KEY_P8`, a certificate without notarization credentials,
`AZURE_CLIENT_ID` without the Artifact Signing names, or
`WINDOWS_CERTIFICATE` without its password) fails every build job before
anything is built, naming the missing secrets or variables (never their
values). A configured route whose result does not verify fails its job, so no
release is published: a signing, notarization or uninstaller-signing
error in `tauri bundle`, a DMG notarization that is not `Accepted`, an
installer that is not `Valid` from the configured identity, or a macOS app or
DMG that is not both signed and stapled. A release never falls back to
unsigned once credentials are configured for that platform; it ships unsigned
only for a platform with nothing configured.

A target is recorded as signed **only after its signatures are verified on
the runner** (`scripts/release/verify-signing.sh`):

- macOS: the `.app` passes `codesign --verify --deep --strict` with a Team ID
  and no ad-hoc signature, every DMG passes `codesign --verify --strict` with
  the same Team ID, and `xcrun stapler validate` finds a ticket on the `.app`
  and on every DMG. (`spctl`'s reading is recorded as detail only.)
- Windows (`scripts/release/authenticode-status.ps1`): every MSI and NSIS
  installer is `Get-AuthenticodeSignature` `Valid` from the route's identity.
  For Artifact Signing that is the certificate profile, not a leaf
  certificate, which is renewed daily: every signer certificate must carry the
  code-signing EKU, the Artifact Signing Public Trust EKU
  `1.3.6.1.4.1.311.97.1.0` and one and the same profile EKU
  (`1.3.6.1.4.1.311.97.<profile>`), and, with the variable
  `ARTIFACT_SIGNING_PROFILE_EKU`, exactly that one. For a `.pfx` it is the
  imported certificate's thumbprint.

`build-info.json` records the route, method (for example `Developer ID
codesign (app and DMG) + notarized (app and DMG stapled) (App Store Connect
API key)` or `Authenticode (Azure Artifact Signing)`) and detail (the
signer, Team ID or profile EKU). Otherwise the evidence says
`"signed": false` and `"signing": "unsigned — owner credentials not configured"`.

`release-evidence.json` (format version 2) then records, per target,
`signed`, `signing_applicable` (false for Linux) and `signing`, and per
platform `platform_signing` (`signed`, `unsigned`, `partial` or `not
applicable`). The top-level `signed` is `true` only when every macOS and
Windows target is signed; Linux neither counts for nor against it. The
top-level `signing` is the signed text, the unsigned text above, or
`partially signed — see platform_signing and targets[].signing`. The release
notes start with a **Signing:** line when every macOS and Windows target is
signed (saying that Linux packages have no platform code signing), the
existing **Unsigned installers** warning when none is, and, for a mix, an
**Unsigned installers** warning that names which platforms are signed and
which are not. `scripts/release-notes.mjs` still reads format version 1 (the
evidence of releases up to 0.1.9, without `platform_signing`) and renders it
with the wording those releases were published with.

Unsigned means the files are exactly what CI built from the recorded commit
(check `SHA256SUMS` and `release-evidence.json`), but the operating system
cannot attribute them to Ferrum Edge LLC. macOS Gatekeeper blocks an unsigned app
downloaded from the internet unless the user explicitly allows it (on Apple
silicon the bundle carries only an ad-hoc signature); Windows SmartScreen
warns. Do not publish unsigned installers as a production download, and never
describe them as signed. No step in this repository creates, simulates or
claims a signature it did not verify.

Primary sources for these names (checked 2026-11-27): Tauri CLI 2.12.6's
`crates/tauri-bundler/src/bundle/macos/sign.rs`, `.../macos/dmg/mod.rs`
(the DMG is signed, not notarized) and `crates/tauri-cli/ENVIRONMENT_VARIABLES.md`
(`APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`,
`APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`, `APPLE_API_KEY`,
`APPLE_API_ISSUER`, `APPLE_API_KEY_PATH`), `crates/tauri-utils/src/config.rs`
and `crates/tauri-bundler/src/bundle/windows/sign.rs` (`signCommand` as
`{ "cmd", "args" }` with `%1`), `.../windows/nsis/installer.nsi` and NSIS 3.13's
`Source/scriptpp.cpp` (`!uninstfinalize` ignores the exit code without a
comparison); Microsoft's
[Artifact Signing integrations](https://learn.microsoft.com/azure/artifact-signing/how-to-signing-integrations),
[quickstart](https://learn.microsoft.com/azure/artifact-signing/quickstart)
and [certificate management](https://learn.microsoft.com/azure/artifact-signing/concept-certificate-management)
(the `metadata.json` fields, `ExcludeCredentials`, regional endpoints, the
timestamp URL, the roles, daily renewal and the profile EKU); Azure's
`Microsoft.CodeSigning` resource specification (name rules); and GitHub's
[OIDC reference](https://docs.github.com/en/actions/reference/security/oidc)
(immutable subject claims).

### Owner checklist: turning signing on

Signing needs purchases and identity checks only the owner can make; the
workflow needs nothing else. Store every value below in the protected
`release` environment (Settings → Environments → `release`), never as a
repository secret or variable, from your own terminal so it never passes
through chat or logs. `gh secret set NAME --env release -R ferrum-edge/ferrum-anvil`
with no value prompts for it with hidden input; `gh variable set NAME --env release -R ferrum-edge/ferrum-anvil --body VALUE`
sets a variable.

**macOS (Apple Developer ID and notarization)**

- [ ] Enrol in the Apple Developer Program as an organisation (annual fee; a
      D-U-N-S number is required). The Account Holder does the next steps.
- [ ] Create a **Developer ID Application** certificate (Keychain Access →
      Certificate Assistant → Request a Certificate from a Certificate
      Authority; developer.apple.com → Certificates → **+** → Developer ID
      Application; upload the CSR, install the `.cer`) and export
      "Developer ID Application: <Org> (<TEAMID>)" **with its private key** as a
      password-protected `.p12`.
- [ ] Create an **App Store Connect API key** (App Store Connect → Users and
      Access → Integrations → App Store Connect API → Team Keys, role
      Developer). Download the `.p8` (only once) and note its Key ID and the
      Issuer ID.
- [ ] Secrets:

  | Name | Value |
  | --- | --- |
  | `APPLE_CERTIFICATE` | `base64 -i DeveloperID.p12` output |
  | `APPLE_CERTIFICATE_PASSWORD` | the `.p12` password |
  | `APPLE_API_ISSUER` | the Issuer ID (a UUID) |
  | `APPLE_API_KEY` | the Key ID (letters and digits) |
  | `APPLE_API_KEY_P8` | the whole `AuthKey_<Key ID>.p8` file, for example `gh secret set APPLE_API_KEY_P8 --env release -R ferrum-edge/ferrum-anvil < AuthKey_XXXXXXXXXX.p8` |
  | `APPLE_SIGNING_IDENTITY` (optional) | `Developer ID Application: <Org> (<TEAMID>)` |
  | `APPLE_TEAM_ID` (optional with the API key) | the 10-character Team ID |

  Instead of the three `APPLE_API_*` secrets you may use `APPLE_ID`,
  `APPLE_PASSWORD` (an app-specific password from appleid.apple.com) and
  `APPLE_TEAM_ID`.

**Windows (Azure Artifact Signing)**

Publicly trusted code-signing keys must live in hardware since June 2023, so
certificate authorities no longer issue exportable `.pfx` files; the `.pfx`
route is only for an older certificate you already have.

- [ ] An Azure subscription. Register the `Microsoft.CodeSigning` resource
      provider (`az provider register --namespace Microsoft.CodeSigning`).
- [ ] Create an **Artifact Signing account** (Basic SKU is enough) in a
      region, and note its endpoint, for example `https://eus.codesigning.azure.net`
      for East US (the endpoint must be the account's region).
- [ ] Complete **organization identity validation** for Public Trust in the
      Azure portal (it needs the Artifact Signing Identity Verifier role;
      Microsoft lists which countries qualify), then create a **Public Trust
      certificate profile**.
- [ ] Create an Entra ID **app registration**, and assign it the
      **Artifact Signing Certificate Profile Signer** role on the certificate
      profile (or the account).
- [ ] On the app registration add a **federated credential** with the
      **exact** subject of the `bundle-windows` job, the only job in the
      `release` environment that can request an OIDC token (`attest` can too,
      but its subject is the tag, which this credential does not trust). This
      repository was created after GitHub's July 15, 2026 switch to immutable subject claims, so the
      subject carries the owner and repository IDs, not just their names:

  ```text
  Issuer:    https://token.actions.githubusercontent.com
  Subject:   repo:ferrum-edge@273604640/ferrum-anvil@1387008140:environment:release
  Audience:  api://AzureADTokenExchange
  ```

  Choose the **Other issuer** scenario (or edit the subject) if the
  portal's GitHub Actions template fills in the older
  `repo:ferrum-edge/ferrum-anvil:environment:release`, which never
  matches; Entra requires an exact match. To confirm the prefix, run
  `gh api repos/ferrum-edge/ferrum-anvil/actions/oidc/customization/sub`
  (on 2026-11-27 it returned `"use_immutable_subject": true` and
  `"sub_claim_prefix": "repo:ferrum-edge@273604640/ferrum-anvil@1387008140"`);
  the job's own subject is printed by its **OIDC subject this job
  presents** step (claims only, never the token) on the first tagged run,
  before it logs in. If the repository's OIDC subject template is ever
  customized, use the subject that step prints. No secret is stored.
  (Alternatively create a client secret and store it as the secret
  `AZURE_CLIENT_SECRET`; the workflow then uses it instead of OIDC.)
- [ ] Variables in the `release` environment:

  | Name | Value |
  | --- | --- |
  | `AZURE_TENANT_ID` | Directory (tenant) ID |
  | `AZURE_CLIENT_ID` | the app registration's Application (client) ID |
  | `AZURE_SUBSCRIPTION_ID` (optional) | the subscription; without it the login uses `allow-no-subscriptions` |
  | `ARTIFACT_SIGNING_ENDPOINT` | the account's regional endpoint |
  | `ARTIFACT_SIGNING_ACCOUNT` | the Artifact Signing account name |
  | `ARTIFACT_SIGNING_CERTIFICATE_PROFILE` | the certificate profile name |
  | `ARTIFACT_SIGNING_PROFILE_EKU` (optional, recommended after the first signed run) | the profile's durable EKU, `1.3.6.1.4.1.311.97.…`, shown in the Windows target's `signing_detail`; with it set, a signature from any other profile fails the release |

**Verifying**

- [ ] **Dry run** (anyone with write access, any branch; publishes nothing):
      `gh workflow run release.yml -R ferrum-edge/ferrum-anvil --ref <branch> -f dry_run=true`.
      It builds and checks every target unsigned and uploads the
      `release-evidence-<version>` and `notes-<version>` artifacts to the run.
      Confirm every build job, `bundle-windows` and `check-windows` passed, `problems` is empty,
      `release-evidence.json` has `"version": 2` and `platform_signing`
      is `{"macos": "unsigned", "windows": "unsigned", "linux": "not applicable"}`
      and the notes start with the **Unsigned installers** warning. A dry run
      never reads the `release` environment, so it cannot test the
      credentials themselves.
- [ ] **First signed release**: push the `anvil-vX.Y.Z` tag as in
      [Cutting a release](#cutting-a-release). The `build`, `bundle-windows`
      and `sign-updater` jobs run automatically in the `release` environment
      (protected by the `anvil-v*` tag deployment policy, with no manual
      reviewer clicks required). Each **Signing
      route** step logs the route chosen per platform within minutes; a
      missing or half-set value fails it there. `bundle-windows` prints its
      OIDC subject before logging in to Azure; if the login fails, compare it
      with the federated credential. Once `preflight`, every build job,
      `bundle-windows`, `check-windows`, `sign-updater`, `website` and
      `publish` pass, the `release` job publishes the GitHub release
      automatically: check that `release-evidence.json` has `"signed": true`,
      `platform_signing` `signed` for macOS and Windows, the macOS targets'
      `signing` containing `+ notarized (app and DMG stapled)` and the
      Windows target's `Authenticode (...)` with the profile EKU in its
      `signing_detail` (store it as `ARTIFACT_SIGNING_PROFILE_EKU`), and that
      the notes start with **Signing:**. If
      the run fails on signing, fix the values and re-run the failed jobs
      (or run the workflow from the tag with `dry_run: false`); the tag
      itself never needs to change.
- [ ] Then verify the [release checklist](#release-checklist) and
      [after-publishing checks](#after-publishing).

## In-app updates

**Detection** is opt-in in Settings (off by default). When on, the app asks
`api.github.com` for the latest published release (`anvil-vX.Y.Z`) and
contacts nothing else. It works for every published release, signed or not.

**In-app install** (`tauri-plugin-updater`) needs the owner's updater key,
which is **not** in the repository. It is configured: the `release`
environment holds the private key and the repository has
`ANVIL_UPDATER_PUBKEY`, and every published release from `anvil-v0.1.0` to
`anvil-v0.1.9` ships `latest.json` with minisign signatures (0.1.9's
`release-evidence.json`: `updater.signed: true`, key id `BFE08514FEC0E65A`,
all seven platform keys). A build without the key (a dry run, or a source
build) has no public key compiled in, and its Upgrade button opens the GitHub
release page instead.

| Setting | Kind | Value |
| --- | --- | --- |
| `TAURI_SIGNING_PRIVATE_KEY` | secret of the `release` environment | private key file contents from `npx tauri signer generate -w <file>` (generate it offline) |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | secret of the `release` environment | its password (optional; set one) |
| `ANVIL_UPDATER_PUBKEY` | repository variable | the `.pub` file contents (base64) |

**Protecting the key.** The build jobs, `bundle-windows` and `sign-updater` of a tagged
release run in the GitHub environment `release`; a dry run runs in none, and the workflow also withholds
the key (and the Apple and Windows credentials) from any dry run or run without
a tag. This protection is in place:

- the `release` environment enforces a deployment policy of **Ref type: Tag**,
  pattern `anvil-v*` (with manual required reviewers removed so `anvil-v*` tag
  pushes publish without manual clicks), and holds the two updater secrets;
  the platform signing secrets and variables go there too (see the
  [owner checklist](#owner-checklist-turning-signing-on)), never as
  repository secrets;
- a tag ruleset for `refs/tags/anvil-v*` restricts who can create, update or
  delete those tags, and a branch ruleset blocks creating branches named
  `anvil-v*`.

Only a tagged release with both the private key and `ANVIL_UPDATER_PUBKEY`
passes `plugins.updater.pubkey` as an extra `--config` (to the build, which
compiles the key into the app, and to the bundle step); one without the other
logs a warning and builds exactly as without a key. **The private key never
reaches a job that compiles or bundles.** The bundle step creates no updater
artifact; on macOS the collect step archives the `.app` as
`<Product>_<version>_<arch>.app.tar.gz` with
`scripts/release/macos-updater-archive.sh`, the way Tauri's bundler does (the
`.app` as the archive's one top-level folder, symlinks kept, no macOS
metadata), with the updater key and in every dry run. The macOS updater E2E
installs an archive made by the same script and signed by `tauri signer
sign`, so the format releases ship is the one tested. The job that bundles each target checks that the public key is in
the built app binary and `build-info.json` records it (`updater.embedded`).
Then the **sign-updater** job, which installs the desktop package's locked
npm dependencies with `npm ci --ignore-scripts` (no lifecycle script runs;
the Tauri CLI is the one it executes, for `tauri signer generate` in a dry run
and `tauri signer sign`) and runs no bundler, compiler or bundler plugin, signs
each updater file with `tauri signer sign --app-version <version>`
(`scripts/release/sign-updater.sh`; minisign, recording the version in each
signature's trusted comment), checks each signature against the compiled-in
public key and the version, and uploads the `.sig` files, which the publish
job places beside the files they sign:

| Target | Updater file | `latest.json` keys |
| --- | --- | --- |
| macOS | `Ferrum-Anvil_<version>_<aarch64\|x64>.app.tar.gz` (+ `.sig`) | `darwin-<arch>-app`, `darwin-<arch>` |
| Linux | `.AppImage` (+ `.sig`) | `linux-x86_64-appimage` |
| Windows | NSIS `-setup.exe`, `.msi` (+ `.sig` each) | `windows-x86_64-nsis`, `windows-x86_64-msi` |

The publish job (`scripts/updater-manifest.mjs`) verifies every signature
against the public key recorded in `build-info.json` (the same on every
target) and requires its signed version to equal the release version, then
writes `latest.json` (Tauri static format). Any mismatch, or a signature
without a version, fails the run. `latest.json` itself is not signed: the app
sets `requireSignedVersion`, so it rejects an update whose signature records
no version or a version other than the one the manifest announces, and a
crafted manifest cannot pass an older signed build off as newer. The plugin
looks up `{os}-{arch}-{installer}` before `{os}-{arch}`; the bare key is
written only for macOS, so an MSI install never receives the NSIS installer.
`.deb`/`.rpm` installs are not updated in-app: the bundler signs no `.deb` or
`.rpm`, so `latest.json` has no entry for them and those users update from the
release page.

**Package-manager builds** never install an update in the app. A build
compiled with `ANVIL_INSTALL_CHANNEL=homebrew` in its environment (the
`ferrum-anvil-desktop` formula of `ferrum-edge/homebrew-tap` sets it) bakes
the channel into the binary: the update check still reports a newer release,
but the dialog says "Managed by Homebrew — run `brew upgrade
ferrum-edge/tap/ferrum-anvil-desktop`" (Homebrew offers the release once the
tap's formula is updated) and `update_install` refuses before the updater runs,
whatever updater key the build carries. Release workflow builds leave the
variable unset, and an empty or unknown value changes nothing.

The app reads `releases/latest/download/latest.json`. GitHub serves it once
the `release` job publishes the tag (drafts and pre-releases are never
"latest"), so a tag push makes the update live automatically once all checks
pass. Rotating the key strands
installed apps that carry the old public key: they must update from the
release page once.

## SBOMs and licensing

- **Project license**: Apache-2.0 (`LICENSE`), from the first release after
  `1.7.0`.
- **Dependency policy** (`deny.toml`): permissive licenses only (Apache-2.0,
  MIT, BSD-2/3-Clause, ISC, Zlib, Unicode-3.0, Unlicense, BSL-1.0, CC0-1.0,
  MIT-0, 0BSD, Apache-2.0 WITH LLVM-exception). Copyleft fails the check.
  MPL-2.0 (file-level copyleft) is accepted only as reviewed per-crate
  exceptions — `cssparser`, `cssparser-macros`, `dtoa-short`, `selectors`
  (Tauri's HTML/CSS tooling) and `option-ext` (`dirs`) — all used unmodified.
  Sources: crates.io only. Duplicate crate versions are reported as warnings.
- **Advisories**: RustSec, with no ignores. A reviewed ignore would carry a
  reason and an exit condition in `deny.toml` and be listed here as an open
  item for the owner. The last one, `RUSTSEC-2024-0429` (`glib` 0.18
  `VariantStrIter` unsoundness via Tauri's Linux GTK stack), was removed with
  the move to Tauri 2.13, whose Linux stack is gtk-rs 0.19 / glib 0.22 (#233).
- **npm**: `npm audit --omit=dev --audit-level=high` gates the dependencies that
  ship in the UI bundle. The development-only E2E tooling is a mixed WebdriverIO
  graph: `@wdio/cli` and `@wdio/mocha-framework` 10.2.0 (nested WebdriverIO
  10.2.0 and `chokidar` 6.0.0; Mocha 12.0.3 with `chokidar` 5.0.0) alongside the selected 9.33.1 runner
  packages and `@wdio/tauri-service` 2.0.0, which uses the runner's
  WebdriverIO (it accepts ^9.33.0 or ^10.2.0) and brings no copy of its own.
  The service and its embedded driver `tauri-plugin-wdio-webdriver` 2.0.0 are
  pinned exactly because they are the 2.x line built for Tauri 2.13 and move
  together. The runner packages (`webdriverio`, `@wdio/globals`,
  `@wdio/local-runner`) stay on 9: tauri-service 2.x supports 10, but 10
  changes how the runner starts a display and selects elements, so the specs
  move to it in a change of their own. Dependabot ignores their 10.x majors.
  Both lines use `deepmerge-ts` 8.0.2. E2E tooling runs only on developer
  machines and CI against local fixtures and is never shipped. npm `overrides`
  pin `serialize-javascript` to 7.1.3 and move `@puppeteer/browsers` to 3.2.3,
  which no longer depends on `extract-zip`. The browsers override is still
  needed because the 9.33.1 `@wdio/utils` still declares `^2.13.2` (only the
  10.2.0 line declares `^3.2.1`); drop it once no remaining v9 consumer depends
  on 2.x.
  `domutils` is a temporary local package,
  [`apps/desktop/vendor/domutils-compat`](../apps/desktop/vendor/domutils-compat/README.md):
  cheerio 1.2.0, which WebdriverIO uses, needs domutils 3, and only domutils
  4.1.0 and later has the fixes for its denial of service advisories. The shim
  is domutils 4 with the exports that cheerio still uses. Its README says when
  and how to remove it, and `npm test` fails once no installed package needs it.
- **`THIRD_PARTY_LICENSES.md`** is generated by `node scripts/licenses.mjs` from
  `Cargo.lock` (normal and build dependencies of `anvil-desktop` with its
  release feature set and of `anvil-cli`, for every target) and the UI's npm
  production dependencies, and is checked for staleness in CI. `--json` produces
  the release `license-report.json`.
- **License texts**: the installers and CLI archives ship only that file, so it
  also reproduces the `LICENSE*`, `LICENCE*`, `UNLICENSE*`, `COPYING*`,
  `COPYRIGHT*`, `NOTICE*` and `THIRD-PARTY*` files of every listed package and
  of the code bundled inside it (for example AWS-LC in `aws-lc-sys`), and the
  comments in their source files that have a copyright line and license terms,
  as code copied from another project often does. Crate
  files come from the cargo registry and `vendor/`. npm files come from the
  tarballs in `package-lock.json`, which the script downloads and checks against
  their hashes, so it needs network access but no `npm ci`. Identical texts
  appear once, with the packages they cover.
  - **`A OR B` licenses**: every text that the package ships is included. Anvil
    does not pick one, so no copyright notice is lost and the user keeps the
    choice that the package offers. A text for bundled code still applies to
    that code. The one exception is a GPL alternative that Anvil does not use
    (`zstd/COPYING`).
  - **Missing texts**: the run fails, with and without `--check`, unless the
    texts cover the declared license: one side of each `OR`, both sides of each
    `AND`, by licenses that `deny.toml` allows. At least one must be for the
    package's own code and not only for code bundled in it. A file that only
    names a license or is cut off before the end of its disclaimer does not
    count.
  - **Reviewed texts**: `scripts/third-party-texts/index.json` names the texts
    for packages that ship none, for exact versions, with the source and the
    reason. When such a package changes version, find the license file in its
    repository at the published commit (`.cargo_vcs_info.json` in the crate),
    update the entry and the text, and run the script again. Never write a
    copyright line that upstream does not have. If upstream has no license file,
    use the standard text of a license that it declares and say so in `reason`.
    `bundled: true` marks texts for code inside the package. Use it too for a
    source comment that only refers to a license: the script cannot find those.
    `skip` lists files, or directories with a `/` at the end, that do not apply
    to what Anvil ships.
- **Code outside the lockfiles** has its own section in
  `THIRD_PARTY_LICENSES.md`, and a missing text fails the same check:
  - **Rust standard library**: linked into every binary. The script reads the
    sources of the active toolchain: its `rust-src` component if installed,
    otherwise that component's archive, checked against the hash in the
    toolchain's own manifest. It fails if the toolchain's library contains a
    crate that the script did not find. `rust-toolchain.toml` follows `stable`,
    so the inventory lists these crates without versions: a new Rust release
    makes it stale only when a crate, a text or a copyright comment changes.
  - **Installer code**: `scripts/third-party-texts/bundled.json` lists what the
    Tauri CLI, NSIS, WiX and linuxdeploy add to the installers, with versions,
    sources and texts. It was made by unpacking the `1.7.0` installers and is
    valid for one Tauri CLI version. Where an installer does not show a version,
    the entry says how it was inferred (`nsis_tauri_utils`' crates, mimalloc).
    After a CLI update the script fails until someone has compared the bundler's
    pinned tool versions and a release build's installers with the file, and set
    `tauri_cli`. Tauri prefers an NSIS that is already on the machine, so
    `release.yml` and `updater-e2e.yml` check that it used its own, in the
    listed version.
  - **AppImage system libraries**: linuxdeploy copies them from the build
    machine, so they are not in `THIRD_PARTY_LICENSES.md`. `release.yml` bundles
    the AppImage, finds the package of every file in it
    (`scripts/release/appimage-licenses.py collect`) and bundles it again with
    each package's Debian `copyright` file in `usr/share/doc/<package>/` and the
    texts that those refer to in `usr/share/common-licenses/`. `check` then
    fails the build if a text is missing, if a file belongs to no known package,
    or if the AppImage runtime has another version, or names another library,
    than `bundled.json`. Tauri downloads that runtime without a pinned version,
    so a new one can fail a release build: compare its
    `scripts/common/install-dependencies.sh` with the entries of the runtime and
    its libraries, and update their versions, texts and `source_archive`s.
  - **Source code of the AppImage's libraries**: WebKitGTK, GTK, GLib, libfuse
    and others are under the LGPL, and the AppImage has changed copies of them.
    So each release also has `Ferrum-Anvil_<version>_appimage-sources.tar`. The
    Linux build writes the source package and version of each package in the
    AppImage (`appimage-licenses.py check --sources`). The **library-sources**
    job (`scripts/release/appimage-sources.py`) downloads them all, whatever
    their license, from Launchpad, which also keeps versions that Ubuntu has
    replaced, and checks them against the SHA-256 in each `.dsc` file. It does
    not check the signatures of those files. It adds
    the `source_archive`s in `bundled.json` (the runtime and libfuse), the list
    and a README with the changes that the bundler makes and how to use a
    changed library. A missing source fails the release, and so does an AppImage
    without the archive (`release-evidence.mjs`). If Launchpad is down, re-run
    the failed job. Keep the archive on the release page for as long as the
    AppImage is there.
  - **No text needed**: the `.dmg`, the `.msix` and the CLI archives add no
    third-party code. The WebView2 bootstrapper is downloaded by the installer,
    not shipped in it. The Microsoft C runtime that is linked into the Windows
    desktop program comes under the Visual Studio license terms, not under an
    open source license with a text to reproduce (the CLI uses the system's
    copy). The GCC and glibc startup code in Linux programs has exceptions that
    allow linking it into programs under other terms.
- **SBOMs**: CycloneDX 1.5 JSON per target for the desktop app and the CLI
  (`cargo cyclonedx`), plus one for the UI's npm production dependencies.

## Native desktop E2E

`apps/desktop/e2e/` drives the real app with WebdriverIO through the embedded
WebDriver server of `tauri-plugin-wdio-webdriver` (the `embedded` provider of
`@wdio/tauri-service`). Requests go through the native Rust engine; no command
or network result is mocked.

```sh
cd apps/desktop
npm ci
npm run e2e:build   # tauri build --debug --no-bundle --features e2e  → <target>/debug/anvil-desktop
npm run e2e         # wdio run ./wdio.conf.ts
```

- The config generates, per run, a temporary `ANVIL_DATA_DIR`, a profile name
  (`ANVIL_E2E_PROFILE`) and a random `ANVIL_E2E_PASSPHRASE`. The `e2e` build
  creates/unlocks that profile at startup, so no credential is typed into the
  UI. The data directory is deleted afterwards.
- The WebDriver port is a free port, also exported as `TAURI_WEBDRIVER_PORT`
  for the service's direct-eval client (which otherwise defaults to 4445 and
  could reach another Tauri app under test on the same machine).
- The app binary is `$CARGO_TARGET_DIR/debug/anvil-desktop[.exe]` (default
  `target/`), or `ANVIL_E2E_APP`.
- Set `ANVIL_E2E_GATEWAY=http://127.0.0.1:18080` with `cargo run -p anvil-lab -- up core`
  running to send the success spec through the real Ferrum Edge lab gateway
  (`/ok/echo`) instead of the local fixture and to run the gateway spec (`06`),
  which is skipped otherwise. `e2e.yml` does this on macOS and Linux.
- Linux needs a display: `xvfb-run -a npm run e2e`.
- Screenshots of each key screen are written to `apps/desktop/e2e/screenshots/`
  (git-ignored; uploaded as CI artifacts).

| Spec | Covers |
| --- | --- |
| `01-boot` | boots unlocked into the workbench; backend `app_status` is `unlocked` for the E2E profile; the run uses its own data dir |
| `02-http-success` | new request → local JSON fixture started by the test → 200, transport `completed`, application `success`, the fixture saw exactly that request, Body shows the JSON, History lists it |
| `03-failure-diagnosis` | request to a closed loopback port → `No response`, transport `failed`, application `not evaluated`, dispatch `not dispatched`; finding "The connection was refused" (`client.connect.refused`) with the `Confirmed` badge, scope, and a non-empty "This does not prove" list; no Ferrum attribution |
| `04-effective-request` | Effective request lists user headers and headers Anvil adds; `Authorization` is shown redacted and the secret never reaches the page |
| `06-gateway-diagnosis` | (with `ANVIL_E2E_GATEWAY`) route whose backend refuses connections through the real lab gateway declared as a Ferrum profile → 502; first finding "Gateway could not prepare a connection to the backend" at `Likely`, scope gateway → backend, "does not prove … TLS failed"; no confirmed gateway claim |
| `07-tls-untrusted` | HTTPS fixture whose leaf is signed by a throwaway CA → transport `failed`, dispatch `not dispatched`, `client.tls.untrusted_issuer` on the caller's leg; the first remediation never suggests disabling verification (skipped without `openssl`) |
| `08-load-report` | load plan over a saved request (via real IPC) → Run… keeps Start disabled until the authorization acknowledgement → run through the self-launched worker → `completed` report; the fixture saw exactly 300 requests |
| `09-offline-no-account` | REL-005: a local profile with no account or provider sends a request to a loopback fixture, reopens it from History and opens a saved load report; the app process and its load worker hold no socket to a non-loopback address for the whole spec (`lsof` / `Get-NetTCPConnection`; the test-only WebDriver listener is excluded) |
| `10-file-grants` | file commands take only grants from the backend's own native dialog: a file path, a made-up grant and the old `path` arguments are refused by `read_certificate_file`, `import_private_key_file`, `import_pkcs12_file`, `attachment_add`, `import_preview`/`import_apply`, `dataset_add`, `spec_preview` and `export_to_path`; no file content reaches the page and nothing is written; renderer-selected PEM roles on `file_choose`, the legacy `pem_file` purpose and `read_text_file` disposition arguments are refused; a multi-file save or token-file dialog, a linked-file dialog without its request or dataset, a relocation dialog without its request or dataset or the reference it repoints, a reference to repoint on a dialog for another purpose, and a request or dataset on a dialog for another purpose are refused before anything is shown; `linked_file_status` reports nothing for a request that names no linked file; a spec naming a linked local file is refused by `effective_request`, `send_request`, `session_open`, `oauth_token_status`, `request_create` and `request_save`, and one naming an unbound JWT-SVID token file by the four send-side commands |
| `11-diagnostic-import` | read-only diagnostic import through the real `diagnostic_import_preview` IPC command: all 43 pinned ferrum-contracts diagnostic fixtures accepted or refused as labelled (accepted ones with `unverified` trust and `unknown` confidence); Alloy timestamps byte-exact in the DTO and the preview UI; structured credential echoes redacted with no state, network, history or vault writes; malformed, duplicate-key, overlong, oversized and unsupported-capability inputs refused with the fixed contract or limit errors |
| `12-spec-reimport` | an OpenAPI description pasted into Import makes a new workspace; **Reimport a changed spec** then reviews the next version of it (what is added, renamed and no longer in the source), asks once more before it deletes a request, and applies that plan; `tree_get` and `spec_sources` confirm the result, and nothing is sent |
| `99-lock` | Lock button → lock screen; backend refuses `history_list`, `workspaces_list`, `tree_get`, `settings_get`, `file_choose` (no dialog opens), `certificate_file_choose`, `private_key_file_choose`, `read_certificate_file`, `import_private_key_file`, `import_pkcs12_file` and `linked_file_status` with `LOCKED` (runs last because the app stays locked) |

`@wdio/tauri-service` expects its companion plugin (`tauri-plugin-wdio`) for
mocking and window-focus helpers; Anvil does not ship it. The config selects the
single window explicitly, which turns the per-command focus check off; the
remaining "Failed to clear mock store" warning is harmless.

The E2E build is instrumented, so it is not packaging evidence: installer,
first-run and dialog smoke tests on the signed packages are still required for
the release gate. `e2e.yml` also runs `scripts/release-check.sh` against the
E2E build and requires it to fail.

### Signed-update refusal E2E (REL-003)

`.github/workflows/updater-e2e.yml` checks the in-app update on a built
bundle: the AppImage on Ubuntu 26.04 (run by the AppImage runtime with
`APPIMAGE_EXTRACT_AND_RUN=1`, under Xvfb), the `.app` on macOS 15, and on
Windows 2025 the NSIS install and the MSI install, each in its own job. Per
job it generates two throw-away keys with `tauri signer generate` and builds
the app twice with `tauri build --debug --features e2e --bundles
<appimage|app|nsis|msi>`. On Windows the installed bundle's installer is then
run silently (`setup.exe /S`, a per-user install; `msiexec /i … /qn`, a
per-machine install), and the specs run against the installed executable:

- the **installed** bundle, at the shipped version, with an extra `--config`
  that sets only `plugins.updater.pubkey` (the test key) and the endpoint
  `https://127.0.0.1:18797/latest.json`; `requireSignedVersion` stays on. The
  endpoint is HTTPS, verified as the shipped app verifies GitHub: its
  certificate (IP `127.0.0.1`) is issued by a test CA the job adds to the
  system trust store (`update-ca-certificates`, the macOS System keychain,
  the Windows `Root` store), which the plugin's rustls platform verifier reads;
- the **update**, the same config plus `version` set to the next major
  version after the shipped one (0.x → 1.0.0, 1.x → 2.0.0, so it is always
  newer) and `createUpdaterArtifacts`, signed by `tauri build` with the test key.

`scripts/updater-manifest.mjs` checks that the update's signature verifies and
records that version, and `tauri signer sign` signs the same artifact with the other
key. The job also downloads the `latest.json`, `release-evidence.json`, and
published `.sig` sidecars of the newest published release and checks them with
`checkPublishedManifest`: exactly the seven platform keys Anvil publishes,
each URL matching the exact asset and architecture recorded in
`release-evidence.json`, and each inline signature matching the published
`.sig` sidecar and verifying under the owner's key (`ANVIL_UPDATER_PUBKEY`)
for the release's version and file type (`scripts/tests/updater-manifest.test.mjs`
runs the same checks on `anvil-v0.1.9`'s manifest and on tampered or swapped
copies). The specs in `apps/desktop/e2e/updater/` then run against the
installed bundle through `wdio.conf.ts` (one WebdriverIO run each, so the app
is relaunched), serve from the endpoint a `latest.json` that copies the
published one (keeping its top-level fields and selecting only the current
lane's platform entries, with the offered version, loopback URL, and run-local
signature) and the artifact, and call the app's `update_install` command:

| Run | Checks |
| --- | --- |
| `rel003-1-refusal` | the bundle reports its own version; a correctly signed update served with a certificate from a CA the system does not trust is refused before any request reaches the endpoint (`Could not read the update manifest`); an update signed by the other key, one with a corrupted signature and one altered after signing are each refused with the plugin's minisign error after the app requested the manifest and the artifact; during each refusal the bundle (SHA-256, mode, size, inode, mtime of every entry), the version the app reports and the profile files (SHA-256, mode, size, inode, mtime; SQLite's `-shm` read index excluded) are unchanged |
| `rel003-2-install` | relaunched, the bundle is byte for byte as recorded before the refusals and reports its own version, and the same profile unlocks with the same workspaces (`workspaces_list`); the validly signed update installs: the AppImage file, or the `.app` folder, now holds the offered build, and the profile files (`-shm` excluded) are unchanged during the install. On Windows the plugin starts the verified installer (NSIS `/P /UPDATE`, or msiexec `/i … /passive`) and ends the app, so the spec starts `update_install` without waiting for it and checks from outside: the app downloaded the manifest and the artifact, the installed executable's version becomes the offered one, the installer (the updater's staged `<app>-<version>-installer.exe`, or msiexec) finishes and restarts the app (which the spec stops), and the profile files' contents are unchanged; the spec then drops the WebDriver session the update ended, so the run ends cleanly |
| `rel003-3-installed` | relaunched, the bundle reports the offered version and unlocks the same profile |

Three more jobs run the same three specs against **release-profile** bundles
built with default features, as `release.yml` builds them (no `e2e` feature:
no embedded WebDriver, no environment-driven unlock): the AppImage on Ubuntu
26.04 and the NSIS and MSI installs on Windows 2025. They are driven through
`wdio.release.conf.ts`, the `@wdio/tauri-service` "external" provider: the
official `tauri-driver` 2.1.0 (installed with `cargo install --locked`), which
starts the platform's WebDriver (WebKitWebDriver from `webkitgtk-webdriver` on
Linux; msedgedriver matched to the WebView2 runtime on Windows) and enables
webview automation for the process it launches (Tauri's
`TAURI_WEBVIEW_AUTOMATION`); Anvil's code is the release code. The profile is
created beforehand with the release CLI (`anvil profile create`, passphrase
from `ANVIL_PASSPHRASE`), and each spec unlocks it by typing the passphrase
into the lock screen (`unlockThroughLockScreen`). The macOS `.app` has no
platform WebDriver for its webview, so the e2e job is the macOS coverage in
this workflow. The workflow runs when the update path, its tests or the
workflow change, weekly and on demand.

## Clean-install smoke (REL-001)

`.github/workflows/release-smoke.yml` installs the **published** release
packages on fresh GitHub-hosted runners, one job per advertised OS,
architecture and package. Nothing is built: each job takes the exact release
asset, checks it against the release's `SHA256SUMS`, installs it natively,
launches the installed app, imports the example workspace and makes a
loopback call. It runs on demand (`gh workflow run release-smoke.yml -f
tag=anvil-vX.Y.Z`; no tag means the latest published release), from
`release.yml` itself (its `smoke` job calls it on the release it just
published, since `GITHUB_TOKEN` publication triggers no `on: release`
workflow, and `crates-io` waits for it), when an `anvil-v*` release is
published manually in the UI (`release: published`), and on PRs that change
the workflow, `scripts/release-smoke/` or the license text scripts and texts
(for the unit tests that the workflow also runs).

| Target | Runner | Package and install |
| --- | --- | --- |
| `macos-arm64-dmg` | `macos-15` (Apple silicon) | `_aarch64.dmg`: `hdiutil attach`, `ditto` of the `.app` to `/Applications` |
| `macos-x64-dmg` | `macos-15-intel` (native Intel) | `_x64.dmg`, the same way. The release cross-builds this DMG and never launches it; this job does |
| `windows-x64-nsis` | `windows-2025` | `-setup.exe /S` |
| `windows-x64-msi` | `windows-2025` | `msiexec /i … /qn` |
| `linux-x64-deb` | `ubuntu-26.04` | `apt-get install` of the local `.deb` (dependencies from the Ubuntu archive) |
| `linux-x64-appimage` | `ubuntu-26.04` | copied to `~/Applications`, `chmod +x`. Host libraries an AppImage leaves to the system are added only if missing: `fusermount` (`fuse3`), and the host graphics stack (`libegl1 libgles2 libegl-mesa0 libgl1-mesa-dri libwayland-client0`) when `libEGL.so.1`, `libGLESv2.so.2` (which the bundled libepoxy loads), `libwayland-client.so.0` (left to the host since #463) or a Mesa EGL vendor is absent. Each addition is recorded |
| `linux-x64-rpm` | `ubuntu-26.04`, digest-pinned `fedora:44` container | `dnf install` of the local `.rpm` (dependencies from the Fedora repositories) |

Each job then:

1. Launches the installed app (macOS through `open`, as a double-click;
   Windows and Linux by starting the installed executable; Linux under Xvfb
   with a private session bus). The job records the default data directory's
   state before this launch; on a fresh runner it is absent. What must hold
   differs by OS:

   | OS | Up for | Window | Webview |
   | --- | --- | --- | --- |
   | macOS | at least 30 s; the window and the webview may take up to 90 s | an on-screen, normal-layer window owned by the app's process (the title is not compared) | a `com.apple.WebKit.WebContent` process whose responsible process (`sudo launchctl procinfo`, `responsible pid`) is the app is running at the end. If procinfo gives no responsible pid on the runner, the check falls back to WebContent processes that were absent before the launch. That fallback cannot rule out an unrelated WebKit user, and `result.json` records it as a `webview_attribution` bypass |
   | Linux | at least 30 s; the window and the webview may take up to 90 s | a visible X window titled `Ferrum Anvil` | a `WebKitWebProcess` descending from the launched process (process tree from `ps`) is running at the end |
   | Windows | exactly 30 s; there is no longer startup allowance | the app process's main window, titled `Ferrum Anvil`, within those 30 s | a WebView2 (`msedgewebview2.exe`) process descended from the app is running at the end |

   On macOS and Linux, `result.json` records the attribution used (`launches.<step>.webview_attribution`), and cleanup stops only the processes attributed to the launch. On Windows, `result.json` records the number of WebView2 (`msedgewebview2.exe`) processes descended from the app process (`launches.<step>.webview_processes`), and `taskkill /T` stops the app's process tree.

   Screenshots are best-effort and not a required step. macOS
   (`screencapture`), Windows (a .NET screen copy) and Ubuntu (ImageMagick
   `import`) attach them when the capture works. The Fedora container
   installs no capture tool, so the RPM target never has screenshots.
2. Uses the release **CLI archive** for the same target (`anvil-cli-…`; the
   CLI is a separate release asset, not part of the desktop package) on the
   app's default data directory. It creates a passphrase profile and imports
   `samples/workspaces/anvil-samples.anvil` from the release tag. Then it
   sends the sample's `Healthy/OK` request to a listener on `127.0.0.1:18080`
   that logs every request. The send must exit 0 with HTTP 200, and the
   listener must log the request.
3. Launches the installed app again on the store that now holds the import.

A target stops at its first failed step; the steps after it are recorded as
missing, not as passed.

Each target uploads `rel001-result-<target>`. Its `result.json` names the
asset and its sha256, the runner OS and architecture, every step's result,
the surface driven and every OS protection that was not exercised. The
`rel001-summary` artifact merges them.

### Failure classes

Every failed step carries a class. Both `result.json` (`failure_class`) and the summary table show it. Only a `package` failure says something about the shipped asset.

| Stage | `package` (the shipped asset or the published release) | `harness` (says nothing about the asset) |
| --- | --- | --- |
| Fetch (`fetch.sh`) | An advertised asset is missing from the release, the release has no `SHA256SUMS`, `SHA256SUMS` does not list the asset, or the stored asset does not match `SHA256SUMS`. The run continues: the affected targets fail and the other targets run. | Release-API or download failure, or downloaded bytes that still differ from GitHub's stored digest after 3 attempts. The fetch job fails. A failure after the asset check passed (the example bundle from the repository) is also harness. |
| Inputs (`asset_integrity`) | A problem `fetch.json` recorded for this target's asset | An input that did not arrive or changed between jobs, or an input that cannot be read (`release.json`, `example.json`, `fetch.json`, `SHA256SUMS`, the example) |
| Runner (`native_arch`) | — | Wrong architecture or Rosetta. OS/CPU query errors: harness on Windows; on macOS and Linux they are recorded as `unknown` and do not fail the step |
| Install, DMG | `hdiutil attach` fails (image not recognized or corrupt), `find` fails on the mounted image or finds no `.app`, `ditto` fails, `Info.plist` or binary unreadable, wrong version or architecture | The mount point cannot be created, the disk-image subsystem is busy or unavailable, `/Applications` not clean, full disk |
| Install, `.deb`/`.rpm` | `dpkg-deb`/`rpm` cannot read it, the install fails (for example on unmet dependencies), no `/usr/bin` executable, wrong architecture. Version: for the `.deb`, dpkg's record of the installed package is not `install ok installed` at the release version. For the `.rpm`, the version read from the package file (`rpm -qp`) is not the release version, or `rpm -q` finds the package not installed afterwards | `apt-get update`, a package-mirror or network error, a held or interrupted package-manager lock, listing the runner's packages, full disk, `file(1)` errors |
| Install, AppImage | Not an x86-64 ELF | `fuse3` or EGL/GLES/Mesa host install, `/dev/fuse` missing, copy or `chmod` into `~/Applications` |
| Install, NSIS/MSI | Windows cannot start the installer. The installer exits non-zero; MSI exit 3010 (reboot required) counts as success and validation continues. No Apps & features entry, no executable, unreadable PE header or version resource, not x64. `DisplayVersion` or the executable's `ProductVersion` is not exactly the release version (a four-part `X.Y.Z.0` is normalised to `X.Y.Z`; the published 0.1.5 reads `0.1.5` in both). | `msiexec.exe` cannot be started; exit codes 1618 and 1601; full disk: for MSI, a disk-full message in the msiexec log; for NSIS and MSI alike, under 1 GB free on the system drive (NSIS reports no reason on `/S`); a registry or install-directory read error that leaves no entry or executable |
| Harness (`harness_setup`) | — | Installing Xvfb, xdotool, dbus or ImageMagick; a missing `pgrep`/`pkill`/`ps`/`python3`/`osascript`/`xdotool`/`setsid`/`Xvfb`; Xvfb not answering; `dbus-run-session -- true` failing |
| CLI (`cli_ready`) | The archive does not extract. Windows cannot run the CLI. No executable, or `anvil --version` is not exactly `anvil <release version>`. | Full disk, creating the extraction directory |
| Launch (`launch_*`) | `open` fails, no process, the app exits, or no window or webview process of the app's own while the probes and the display worked | The app's output names a session-bus or FUSE-mount fault. Also a probe that errored (osascript, xdotool, pgrep, `ps`, the Windows process query) or an X display not answering. |
| CLI steps (`profile_create`, `example_import`, `local_call`) | The CLI cannot run or exits non-zero, a sample request is missing, `send --json` prints no JSON execution record, no HTTP 200, the request is not logged | Full disk, the listener does not start or exits during the call, the listener's log or the execution record cannot be read by the helper |
| Best-effort, never fails a target | — | Screenshots, `codesign`/`spctl`/Authenticode readings, `anvil doctor`, `anvil history`, `ps`/process lists, app log copies, process cleanup |

`fetch.sh` writes `fetch.json` (artifact `rel001-fetch`). The summary job runs even when fetch fails, and reports the fetch result with its class.

`unclassified` arises in these cases. Treat it like `harness` until a person has read the log:

- **A safety-net catch.** The bash `EXIT` trap or the PowerShell top-level `catch` records an error no row above anticipated, with its step and command or message.
- **A job that stopped without recording a failure.** This covers a job that failed before the script started (artifact download), was cancelled, or was killed or timed out after some steps had passed. `finalize` runs anyway (`if: always()`) and writes `result.json`, even if the script never created its result directory. That file lists the required steps that never ran under `missing_required_steps`, with class `unclassified`.
- **No `result.json` at all.** A target whose checkout failed has no `record.py` to finalize with. The summary lists it under `harness_or_unclassified_failures` as a target without a result, never as a package failure.

Across all stages, a probe or query that worked and found nothing is a finding about the asset (`package`). A probe or query that failed is `harness`. Reads of the shipped files themselves are not probes: `plutil`, `lipo` and PE-header reads that fail are `package`. OS/CPU queries are harness on Windows; on macOS and Linux a failed one is recorded as `unknown`. The scripts (`scripts/release-smoke/`) are the authority; keep this table in step with them.

What it does **not** cover:

- **The GUI is not driven.** The import and the call go through the shipped
  CLI. The installed app is only launched and observed. The release build has
  no WebDriver, by design (see the release check).
- **The first-run experience of a signed app.** The assets are fetched
  through the GitHub API, not a browser, so the job does not expect a
  `com.apple.quarantine` attribute or a Mark-of-the-Web. It records the
  actual state of each (absent on every hosted run so far) and does not
  remove either. Without them, Gatekeeper's first-launch check and
  SmartScreen are never exercised (the macOS result records a diagnostic
  `spctl --assess` of the installed app). The installers run silently, and the DMG license prompt is
  answered by `yes`. Each result records this as a bypass.
  Gatekeeper, SmartScreen and Keychain acceptance of signed packages stays
  with ferrum-edge/ferrum-anvil#2.
- Lock and unlock, uninstall, in-app update, and Linux distributions other
  than Ubuntu 26.04 and Fedora 44. GitHub-hosted images are fresh VMs but
  not minimal installs. The Fedora container is minimal.

## crates.io

The `crates-io` job of `release.yml` publishes Anvil's library crates, the CLI
and the vendored forks they need to crates.io. The `anvil-*` names belong to
someone else there, so every published package is named `ferrum-anvil-*`; the
library names are unchanged (`use anvil_engine::...`), and so are the binary
names. The CLI installs with `cargo install ferrum-anvil-cli` (binary
`anvil`, which also runs its own load workers).
Inside this repository the workspace dependency keys keep the old names
(`anvil-engine.workspace = true`), but `cargo -p` takes the package name:
`cargo test -p ferrum-anvil-engine`.

Published, in the order the job publishes them (the forks first, one at a
time, then the workspace crates in one `cargo publish`, which orders them by
dependency and waits for each to reach the index):

| Package | Directory | Notes |
| --- | --- | --- |
| `ferrum-anvil-tungstenite` | `vendor/tungstenite-0.30.0-deflate` | fork; [vendor/README.md](../vendor/README.md) |
| `ferrum-anvil-tokio-tungstenite` | `vendor/tokio-tungstenite-0.30.0` | fork, built on the tungstenite fork |
| `ferrum-anvil-h3` | `vendor/h3-0.0.8-rfc9220` | fork |
| `ferrum-anvil-h3-quinn` | `vendor/h3-quinn-0.0.10-stop-sending` | fork, built on the h3 fork |
| `ferrum-anvil-domain`, `-xml-limits`, `-transport`, `-diagnostics`, `-auth`, `-storage`, `-portability`, `-engine`, `-import`, `-contract`, `-load`, `-runner`, `-jmeter`, `-identity`, `-app`, `-cli` | `crates/anvil-*` | Anvil's own crates, all at the workspace version |

Not published (`publish = false`, the workspace default): `anvil-desktop` (the
Tauri app ships as installers), `anvil-lab` (the failure lab, which runs Ferrum
Edge binaries and needs the repository's `lab/`) and `anvil-fixtures` (test and
lab fixtures, never linked into a release app; published crates reach it only
as a dev-dependency, which cargo drops from the published manifest).

crates.io ignores `[patch]`, so the workspace no longer patches crates.io: it
depends on the forks by name (`h3 = { package = "ferrum-anvil-h3", version =
"=0.0.8", path = "vendor/..." }`), and the graph contains no upstream `h3`,
`h3-quinn`, `tungstenite` or `tokio-tungstenite`. A package contains only what
its build needs and its license (`include` in each `Cargo.toml`), not its tests
or fixtures. For Anvil's own crates that is `src/` and `LICENSE`, a copy of the
repository's that `node scripts/licenses.mjs` writes and CI checks, plus
`crates/anvil-contract/rulesets/` and `crates/anvil-diagnostics/build.rs`, which
compresses the Ferrum Edge catalogs. The forks keep the license and license
files of their upstream projects. The data
`ferrum-anvil-diagnostics` compiles in sits in
`crates/anvil-diagnostics/data/`, byte-identical copies of `catalog/` and of
the pinned `contracts/ferrum-contracts/` files it needs (a package cannot reach
outside its directory); `tests/embedded_data.rs` fails, printing the `cp`
commands, when a copy is stale or a Ferrum catalog has none.

**The job** runs only for a tagged release of `ferrum-edge/ferrum-anvil`,
after the `release` job published the GitHub release and the `smoke` job ran
the [clean-install smoke](#clean-install-smoke-rel-001) on it (a crates.io
version can never be replaced, only yanked, so it goes last). It runs in the
protected `release` environment, which admits only `anvil-v*` tags, and maps
`CARGO_REGISTRY_TOKEN` into its publish step only. Prefer that secret as a
secret of the `release` environment (`gh secret set CARGO_REGISTRY_TOKEN
--repo ferrum-edge/ferrum-anvil --env release`) over an organization secret:
an organization or repository secret is readable by a workflow on any pushed
branch. Use a crates.io API token of an account with a verified email,
limited to the `ferrum-anvil-*` crates: `publish-new` and `publish-update`
for the first release, which creates the crates, then `publish-update` alone;
after it, add the organization's crates.io team as an owner of each crate.
The job checks that the tag is `anvil-v<workspace version>` and every
workspace crate has that version (`--expect-version`), then runs
`.github/scripts/publish_crates.py`. It uploads with `cargo publish
--no-verify`: preflight already built every package without the token, and
no dependency build script runs while the token is in the environment. A
version crates.io already holds is skipped only when its checksum is this
checkout's package; a yanked version, or one with other contents (another
owner's upload of a name), fails the job instead. It finishes once every
version is in the index.

**Failures and re-runs.** A failure leaves what was already published in
place; the job's error says to fix the cause and re-run it. Re-run only the
failed job (`gh run rerun <run-id> --failed`): it resumes with the first
version not on crates.io. crates.io rate-limits the creation of *new* crate
names (a small burst, then about one new crate every 10 minutes), so the
first release, which creates 20 crates, takes about two and a half hours:
the job waits out HTTP 429 and resumes (`--rate-limit-minutes 240`, job
timeout 280 minutes). Asking crates.io support to raise the account's limit
beforehand shortens it. If it still runs out of time, re-run the failed job.
Later releases only publish new versions of existing crates, which have a far
higher limit. A bad published
version is yanked (`cargo yank --version X.Y.Z ferrum-anvil-...`) and fixed in
a new patch release.

**Dry run.** Preflight runs the helper with `--dry-run` on every release run:
each crate is packaged from exactly what would be uploaded and built from that
package alone. A fork that is not on crates.io yet is overlaid from its
`vendor/` directory (`--config patch.crates-io...`, command line only) for the
crates that depend on it; nothing is uploaded and no token is needed. A version
already on crates.io is skipped if its package matches and fails the run if it
differs, so bump the version before a dry run of changed crates. It cannot check what only crates.io decides:
name ownership, the token, rate limits. Locally:

```bash
python3 -I .github/scripts/publish_crates.py --dry-run --allow-dirty \
  --manifest vendor/tungstenite-0.30.0-deflate/Cargo.toml \
  --manifest vendor/tokio-tungstenite-0.30.0/Cargo.toml \
  --manifest vendor/h3-0.0.8-rfc9220/Cargo.toml \
  --manifest vendor/h3-quinn-0.0.10-stop-sending/Cargo.toml
```

(`--allow-dirty` only for uncommitted work; CI never passes it.) A changed fork
needs a new version before the next release; see
[vendor/README.md](../vendor/README.md).

## Release checklist

Complete the pre-tag items before pushing `anvil-vX.Y.Z` (a tag push publishes
the release automatically once every workflow gate passes), and verify the
published output immediately afterwards:

- [ ] CI, Desktop E2E and Lab runs on the release commit concluded `success` on
      all platforms, and advisory ignores in `deny.toml` were re-reviewed.
- [ ] Preflight, every build job, `bundle-windows`, `check-windows`,
      `sign-updater`, `website`, `publish`, `attest`, `release`, `smoke` and `crates-io`
      succeeded (re-run `crates-io` until it does; see [crates.io](#cratesio));
      `release-evidence.json` has an empty `problems` list and every target's
      `release_check.result` is `pass`.
- [ ] `release-evidence.json` `signed` is `true` (every macOS and Windows
      target signed and verified; `platform_signing` shows `signed` for both
      and `not applicable` for Linux, whose packages have no platform code
      signing) — or the release is explicitly labelled unsigned and its
      unsigned installers are not offered as a production download.
- [ ] In-app updates: with the updater key configured (secrets
      `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` in the
      protected `release` environment, variable `ANVIL_UPDATER_PUBKEY`, and
      the `anvil-v*` tag ruleset), `updater.signed` is `true` and
      `updater.platforms` covers every target; otherwise `updater.manifest` is
      `null` and users update from the release page. Publishing a
      non-prerelease tag makes `latest.json` live for every installed app with
      the key.
- [ ] The published release body is the release notes, not a draft placeholder:
      it starts with the signing warning (or line), has the summary, upgrade
      notes and the CHANGELOG and security advisories links, and has no
      draft-only text.
      `gh release view anvil-vX.Y.Z --json body --jq .body | grep -inE 'draft release of|this draft is not published|review the evidence .* before publishing'`
      must print nothing. If the body is edited by hand, re-run this check
      after the last edit.
- [ ] Clean-install verification of each installer (Gatekeeper/SmartScreen if
      signed, profile creation, request send, lock/unlock, uninstall) and
      website updates linking the exact artifact URLs and checksums.

## After publishing

- [ ] Download one installer and one CLI archive from the published release and
      verify their [build provenance](#build-provenance) with
      `gh attestation verify`.
- [ ] Run the [release smoke](#clean-install-smoke-rel-001) against the
      published release (`gh workflow run release-smoke.yml -f tag=anvil-vX.Y.Z`;
      GitHub Actions does not trigger `on: release` workflows for releases
      created with `GITHUB_TOKEN`, though publishing manually in the UI still
      fires `release: published`) and confirm every target passed in its
      `rel001-summary` artifact.
- [ ] If a target failed, read its `failure_class` in the summary first.
      - `harness` or `unclassified`, including a fetch that failed with
        class `harness`: re-run the failed jobs
        (`gh run rerun <run-id> --failed`), and repair the harness if it
        fails again. A harness failure is never, on its own, grounds to pull
        an asset or change the release.
      - `package`, including a fetch package problem: open the failed step in
        that target's `result.json` (or the asset's entry in `fetch.json`)
        and its logs, and confirm that the step's detail describes the
        shipped package. If it does, that package does not install, launch, import
        or call as advertised for its OS, architecture and format; go to the
        next item. If the evidence points at the runner instead, handle it as
        a harness failure.
- [ ] For a confirmed package failure, within the day, do both of the
      following:
      - Delete that asset from the release, or mark the release a pre-release
        (`gh release edit anvil-vX.Y.Z --prerelease`).
      - Add a "Known issues" note to the release body naming the failing
        target and the `result.json` step. Remove the package from the
        website download table too.

      If the failing package has an updater entry in `latest.json` (AppImage,
      NSIS, MSI, macOS `.app.tar.gz`), also remove that platform from
      `latest.json`, so installed apps are not offered a broken update. Ship
      the fix as a new patch release.

## Microsoft Store

The Microsoft Store channel is separate from this workflow: an MSIX built,
validated and test-installed by `.github/workflows/microsoft-store-build.yml`
(on every `anvil-v*` tag, without credentials) and submitted by hand-started
`.github/workflows/microsoft-store-publish.yml`. The Store signs that package
after certification; its signature does not cover the MSI and NSIS
installers of this workflow, whose signing is unchanged
(`release-evidence.json` `distribution_channels` says so). The Store build has
no in-app updater. See [microsoft-store.md](microsoft-store.md).

## Open items

- **Microsoft Store** (owner): reserve the name, set the package identity
  variables and make the first submission in Partner Center
  ([microsoft-store.md](microsoft-store.md#owner-setup)). This gives Windows
  users a Store-signed install; it does not sign the GitHub installers.
- **Signing credentials** (owner): an Apple Developer ID with notarization
  credentials and an Azure Artifact Signing account. The workflow supports
  every route already; buying or enrolling and storing the values is the only
  remaining step ([owner checklist](#owner-checklist-turning-signing-on),
  ferrum-edge/ferrum-anvil#2). Until then every installer is unsigned.
- **Sign-in providers:** not part of Anvil 1.0 (ferrum-edge/ferrum-anvil#3 was
  closed as not planned on 2026-11-09). Google, GitHub and Facebook are not
  offered: the Settings dialog shows no sign-in provider section unless a
  build has an available provider, and release builds have none
  (see [docs/identity.md](identity.md)).
- **Packaged-app smoke tests:** install, launch, example import and a local
  call through the release CLI are automated for the published unsigned
  packages ([release smoke](#clean-install-smoke-rel-001)). On `anvil-v0.1.9`
  (run 45094846414, which publishing the release started), all seven targets
  pass, as they did on `anvil-v0.1.7` (run 41583409678). On `anvil-v0.1.5` the AppImage failed at its first launch: its WebKit
  web process aborted with `EGL_BAD_PARAMETER` (a package failure). Its fix,
  ferrum-edge/ferrum-anvil#463, shipped in 0.1.7, and the 0.1.7 AppImage
  passes the release smoke. `anvil-v0.1.5`'s assets and `latest.json` were
  left unchanged, because 0.1.7 supersedes them. Not automated:
  - GUI-driven import and send;
  - first run through Gatekeeper/SmartScreen;
  - native dialogs, lock/unlock, uninstall.

  The native E2E suite runs against the instrumented debug build.
- After merging dependency changes, regenerate `THIRD_PARTY_LICENSES.md`
  (`node scripts/licenses.mjs`); CI fails while it is stale.

## Local verification record

Recorded 2026-09-26 on macOS 26 (Darwin 25.6), Apple M4, Rust 1.98.1,
Node 23.11, on draft PR ferrum-edge/ferrum-anvil#1, after the last functional
merge at that time (UDP and DTLS
through HBONE, DTLS through CONNECT-UDP, PROXY headers on HTTP-family
requests, per-protocol load units, the SPIFFE Workload API and JWT-SVIDs,
0-RTT early data, WebSocket permessage-deflate).

| Check | Command | Result |
| --- | --- | --- |
| Format and lints | `cargo fmt --all --check`; `cargo clippy --locked --workspace --all-targets -- -D warnings` | clean |
| Rust tests | `cargo test --locked --workspace --exclude anvil-desktop` | 93 test binaries: 716 passed, 0 failed, 2 ignored (the real OS keychain round trip, which CI runs with `--ignored` on each OS, and the Python `websockets` interop check, run with `ANVIL_INTEROP_PYTHON`) |
| Contract drift | `cargo run -p ferrum-anvil-cli -- schema --out contracts/schemas` + `npm run contracts` | no drift |
| Renderer | `npx tsc --noEmit -p .`; `npm test` | clean; 78 passed |
| Native E2E through the gateway | `npm run e2e:build`, `anvil-lab up core` (Ferrum Edge v0.9.7), `ANVIL_E2E_GATEWAY=http://127.0.0.1:18080 npm run e2e` | 9 spec files, 18 tests passed (boot, success, refusal diagnosis, effective request, gateway diagnosis, untrusted TLS, load report, offline/no-account, lock) |
| Real-gateway lab | `anvil-lab run <profile> --untrusted-pass` for every profile (Ferrum Edge v0.9.7 release binary, the default pin) and the same with `--release v0.9.5` (v0.9.5 release binary) | each release: 530 passed, 0 failed, 19 skipped with stated reasons: core 36/0/0, policy 48/0/1, admission 8/0/2, drain 4/0/0, tls 66/0/7, auth 80/0/5, streams 98/0/0, cpdp 10/0/0, h3x 40/0/0, mesh 60/0/4, proxyproto 46/0/0, workload 18/0/0, early 16/0/0; `AUTH-009.iss-array`, `AUTH-X01.nbf` and `GW-010-BOT.allow-edge` pass with release-dependent expectations |
| Lab profile lint | `ruby lab/gateway/lint-profiles.rb` | every gateway configuration OK; a mistyped nested plugin key is caught |
| Release check, production artifacts | `npx tauri build --ci --bundles app,dmg`; `cargo build --release --locked -p anvil-cli`; `scripts/release-check.sh --runtime-probe` over the `.app`, `.dmg`, raw `anvil-desktop` and `anvil` | **pass**: graph without the WebDriver plugin or `e2e`, 0 of 11 hook strings in each, no WebDriver listener and no env-driven unlock at runtime |
| Release check, negative control | `scripts/release-check.sh --no-graph target/debug/anvil-desktop` (e2e build) | **fail (exit 1)** as required: all 11 strings found |
| cargo-deny | `cargo deny --locked check` | advisories, bans, licenses, sources ok |
| License inventory | `node scripts/licenses.mjs --check` | up to date: 782 crates, 5 npm packages |
| Secret scan | `gitleaks git` (full history) with `.gitleaks.toml` | no leaks; the RFC 6455 sample `Sec-WebSocket-Key` in the vendored tungstenite tests is allowlisted by value. An earlier `gitleaks dir .` found only git-ignored lab output, build output and throwaway lab keys (`results/`, `target/`, `lab/.run/`), nothing in tracked files |
| Plaintext at rest | `cargo test -p anvil-app --test at_rest` | no planted marker in profile files, WAL/SHM side files or new temp files |
| Failure matrix | `python3 scripts/matrix-coverage.py` (lab evidence from the v0.9.7 runs) | 172 of 182 with executed evidence (97 live, 74 automated, 1 release check; LOAD-013 is now live: gRPC, WebSocket and UDP load through the gateway checked against its transaction log); 6 blocked, 2 not applicable, 2 partial (website, gated on release) |

Earlier runs on the same PR:

| Check | Command | Result |
| --- | --- | --- |
| Native E2E, release-profile build | `npx tauri build --no-bundle --features e2e` (release profile), same suite | 9 spec files passed; app peak RSS 236 MiB, load worker 21 MiB (see `docs/performance.md`) |
| cargo-deny ban guard | `cargo deny --locked --features e2e check bans` | fails as intended: `tauri-plugin-wdio-webdriver` is banned |
| Release check, e2e build | `cargo build -p anvil-desktop --release --features e2e`, then `scripts/release-check.sh --features e2e --runtime-probe <binary>` | **fail (exit 1)** as required — graph contains the plugin, 10 of 11 hook strings found (the `e2e_unlock` symbol is stripped), WebDriver answered HTTP 200 on the probe port |
| Release check, inconclusive input | `/bin/ls`, `README.md` | exit 2 (no Anvil marker / unsupported type) — never a pass |
| Release bundle dry run (macOS arm64) | `npx tauri build --ci --bundles app,dmg`, `cargo build --release -p anvil-cli`, then the release workflow's collect, release-check (with probe), signature-verification, SBOM, license-report and evidence steps | release check **pass** on the `.dmg`, the `.app`, the CLI `.tar.gz` and the raw binary; signing recorded as `unsigned — owner credentials not configured (ad-hoc signature only, not a Developer ID)`; `release-evidence.json` with 7 artifacts, empty `problems`; `shasum -c SHA256SUMS` OK |
| Release check, other formats | synthetic `.deb` (ar fallback) and `.zip` around the release/e2e binaries | clean → pass; `.deb` carrying the e2e binary → fail (exit 1) |
| Catalog drift | `cargo test -p anvil-diagnostics --test catalog_drift` | 5 passed: wording for every code and every release's token vocabulary; both Ferrum catalogs (`ferrum-edge-0.9.5`, `ferrum-edge-0.9.7`) embedded and internally consistent; the desktop dialog offers exactly the embedded releases. Renaming one catalog key makes it fail with the emitting file named |
| Lab gateway pin | `lab/scripts/fetch-gateway.sh [release]`; `anvil-lab [--release v0.9.5] verify`; separately downloaded `ferrum-edge-linux-x86_64` (v0.9.5) and compared with its lock | v0.9.7 (`RELEASE.lock` = `releases/v0.9.7.lock`): macOS asset verified (`f3bd0027…0dd03`). v0.9.5 (`releases/v0.9.5.lock`): macOS asset verified (`6a531f2c…ce5f`); Linux x86_64 asset SHA-256 matches the lock (`31573f0a…297c`). A binary of the other release is refused. |

Not run locally: Windows and Linux builds and tests (they run in CI; see the
PR checks), the x86_64 macOS cross build, `.msi`/NSIS/`.rpm`/`.AppImage`
unpacking, and the platform signing branches (no credentials).
