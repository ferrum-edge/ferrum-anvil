# Microsoft Store distribution

This guide prepares Ferrum Anvil for the Microsoft Store as an **MSIX
package**. It is not in the Store yet: the first submission, certification
and publication are still to come (see [Owner setup](#owner-setup)).
The Store signs MSIX packages itself after certification, so this channel
needs no code-signing certificate and costs nothing to run. The Store channel
adds to the existing channels and replaces none of them:

| Channel | Package | Signed by | Updated by |
| --- | --- | --- | --- |
| Microsoft Store | MSIX (x64) | Microsoft, after certification | the Microsoft Store |
| GitHub Releases, Windows | MSI and NSIS | the owner's Authenticode route, if configured ([release.md](release.md#signing-and-what-unsigned-means)) | Anvil's signed in-app updater |
| GitHub Releases, macOS | DMG | Developer ID, if configured | Anvil's signed in-app updater |
| GitHub Releases, Linux | .deb, .rpm, AppImage | none (checksums) | AppImage: in-app updater; .deb/.rpm: download the release |
| Homebrew (`ferrum-edge/tap/ferrum-anvil-desktop`) | formula, built from source | none | Homebrew (`brew upgrade`) |

The Store's signature covers the MSIX only. **It does not sign the MSI or NSIS
installers on GitHub**, and nothing in the release evidence treats it as if it
did (see [Evidence](#evidence)). Unsigned Win32 installers are never submitted
to the Store: that submission path requires the publisher's own Authenticode
signature.

## Status and what is left to configure

The code, packaging and workflows are in the repository and run on every
release tag, but nothing reaches the Store until the owner does the steps
below. Until the identity variables exist, each tag's **Microsoft Store
package** run builds and tests a package with a development identity, which
cannot be submitted. Nothing here costs money, and none of it needs a
code-signing certificate.

| # | Step | Where | Needed for |
| --- | --- | --- | --- |
| 1 | Reserve the app name; copy the package identity | Partner Center ([Owner setup](#1-reserve-the-name-and-read-the-package-identity-partner-center)) | everything |
| 2 | Set repository variables `MSSTORE_PRODUCT_ID`, `MSSTORE_PACKAGE_NAME`, `MSSTORE_PUBLISHER`, `MSSTORE_PUBLISHER_DISPLAY_NAME` (and optionally `MSSTORE_PACKAGE_FAMILY_NAME`, `MSSTORE_DISPLAY_NAME`) | GitHub → Settings → Secrets and variables → Actions → Variables | a submittable (production) package |
| 3 | Build a production package from a release tag | Actions → Microsoft Store package ([step 2](#2-build-the-first-production-package)) | the first submission |
| 4 | Publish a privacy policy and approve the listing, price (free), licensing wording, age rating and `runFullTrust` justification | ferrumedge.com, [listing](microsoft-store-listing.md), [review](#privacy-and-licensing-review) | certification |
| 5 | Check by hand on Windows: standard-user launch, and a profile that reopens after an upgrade | a Windows test machine ([manual checks](#not-automated-manual-before-the-first-submission)) | confidence before submitting |
| 6 | First submission by hand | Partner Center ([Phase A](#first-submission-phase-a)) | publication |
| 7 | After publication, run `verify-store-install.ps1` on a Store install | a clean Windows machine ([verification](#store-install-verification)) | evidence that the Store signed it |
| 8 | Optional, for automated later submissions: an Entra app with the Manager role, and the protected `microsoft-store` environment with `MSSTORE_TENANT_ID`, `MSSTORE_SELLER_ID`, `MSSTORE_CLIENT_ID` and the secret `MSSTORE_CLIENT_SECRET` | Partner Center, GitHub ([Phase B](#automated-updates-phase-b)) | the **Microsoft Store submission** workflow |

Until step 6 is done and certification passes, do not describe Anvil as
available in the Microsoft Store.

Contents:
[Status and what is left to configure](#status-and-what-is-left-to-configure) ·
[How it works](#how-it-works) ·
[Owner setup](#owner-setup) ·
[First submission (Phase A)](#first-submission-phase-a) ·
[Automated updates (Phase B)](#automated-updates-phase-b) ·
[The package](#the-package) ·
[Updates and the distribution channel](#updates-and-the-distribution-channel) ·
[Data, migration and uninstall](#data-migration-and-uninstall) ·
[WebView2](#webview2) ·
[Testing](#testing) ·
[Evidence](#evidence) ·
[Certification notes](#certification-notes) ·
[Privacy and licensing review](#privacy-and-licensing-review) ·
[Website](#website) ·
[Costs](#costs) ·
[Known limitations and risks](#known-limitations-and-risks)

## How it works

```text
release tag anvil-vX.Y.Z
  │
  ├─ release.yml ───────────────► GitHub release (MSI, NSIS, DMG, Linux, CLI)   unchanged
  │
  └─ microsoft-store-build.yml   (no credentials; also runs on PRs as a dry run)
       identity   versions agree, tag rules, MSIX version, Store identity (Linux)
       build      Store-channel compile, release safety check, unsigned MSIX (Windows)
       validate   static checks, then a throw-away dev-signed install, launch,
                  upgrade, uninstall, reinstall, App Certification Kit (Windows)
                        │  artifacts: msstore-package, msstore-evidence
                        ▼
     microsoft-store-publish.yml   (started by hand from the tag)
       verify     package digest you typed, production identity, version,
                  unsigned, no earlier/later submission (Linux, no credentials)
       submit     Store Developer CLI upload (Windows, `microsoft-store`
                  environment; checks out no code, runs nothing it built)
                        ▼
     Partner Center ─► certification ─► Microsoft signs ─► Store publication
```

The Store lane is separate from `release.yml` on purpose: a slow or failed
certification never holds up a GitHub release.

Files:

| Path | What it is |
| --- | --- |
| `apps/desktop/src-tauri/src/distribution.rs`, `build.rs` | The compile-time distribution channel (`ANVIL_DISTRIBUTION`) and who updates the installation |
| `apps/desktop/src-tauri/tauri.microsoft-store.conf.json` | Tauri overlay for the Store build: own identifier, no bundle, no updater key |
| `packaging/windows/msix/AppxManifest.xml.template` | The package manifest |
| `packaging/windows/msix/msix.mjs` | Version mapping, identity rules, family-name check, manifest render and check |
| `packaging/windows/msix/package.ps1` | Stages and packs the unsigned MSIX, writes `package-info.json` and `SHA256SUMS` |
| `packaging/windows/msix/validate.ps1` | Static validation of a built package |
| `packaging/windows/msix/test-install.ps1` | Ephemeral dev-signed install/launch/upgrade/uninstall test (CI runners only) |
| `packaging/windows/msix/verify-store-install.ps1` | Records the Store signature of an installed Store copy |
| `packaging/windows/msix/evidence.mjs` | Assembles `msstore-evidence.json` |
| `packaging/windows/msix/assets/`, `generate-assets.sh` | Store logos, generated from the official app icon |
| `.github/workflows/microsoft-store-build.yml`, `microsoft-store-publish.yml` | The two workflows |
| [microsoft-store-listing.md](microsoft-store-listing.md) | Listing copy, certification notes, reviewer instructions |

## Owner setup

Only values that are **not credentials** are asked for here. Never paste a
password, client secret, token or private key into chat or an issue: client
secrets go into GitHub only through `gh secret set` (which prompts with
hidden input) or the GitHub web UI.

### 1. Reserve the name and read the package identity (Partner Center)

1. Sign in to <https://partner.microsoft.com/dashboard> → **Apps and games**
   → **New product** → **MSIX or PWA app**.
2. Reserve **Ferrum Anvil**. If that name is taken, reserve another and set
   it as `MSSTORE_DISPLAY_NAME` (below): the manifest's display name must be
   a name reserved for the product.
3. Open the new product → **Product management** → **Product identity**.
   Copy these values exactly as shown (do not retype them):

| Partner Center field | GitHub repository variable | Example shape |
| --- | --- | --- |
| Store ID | `MSSTORE_PRODUCT_ID` | `9N…` (12 characters) |
| Package/Identity/Name | `MSSTORE_PACKAGE_NAME` | `FerrumEdgeLLC.FerrumAnvil` |
| Package/Identity/Publisher | `MSSTORE_PUBLISHER` | `CN=XXXXXXXX-XXXX-…` |
| Package/Properties/PublisherDisplayName | `MSSTORE_PUBLISHER_DISPLAY_NAME` | `Ferrum Edge LLC` |
| Package Family Name (PFN) | `MSSTORE_PACKAGE_FAMILY_NAME` (optional, cross-check) | `FerrumEdgeLLC.FerrumAnvil_…` |
| The reserved app name, only if it is not `Ferrum Anvil` | `MSSTORE_DISPLAY_NAME` (optional) | `Ferrum Anvil` |

4. Set them as **repository variables** (Settings → Secrets and variables →
   Actions → Variables), or from your own terminal:

   ```bash
   gh variable set MSSTORE_PRODUCT_ID --repo ferrum-edge/ferrum-anvil
   ```

   (`gh variable set NAME` prompts for the value; repeat for each name.)

`msix.mjs` refuses a production build when any of these is missing, looks like
a placeholder, is malformed, or when the family name does not follow from the
name and publisher (Windows derives it from them, so a mismatch means one of
the three was copied wrong). Until they are set, every build packages with a
clearly marked **development identity** (`FerrumEdge.FerrumAnvil.Development`,
publisher `CN=Ferrum Anvil Development Build`), which the publish workflow
refuses to submit.

### 2. Build the first production package

Push the release tag as usual (or, for an existing tag, run **Microsoft Store
package** from the tag: Actions → Microsoft Store package → Run workflow → Use
workflow from: `anvil-vX.Y.Z`). With the variables set, the run builds the
production package. Download its **msstore-package** artifact (the `.msix`,
`package-info.json`, `SHA256SUMS`) and its **msstore-evidence** artifact.

## First submission (Phase A)

Microsoft requires the first submission to be made in Partner Center by hand.
The Store CLI cannot create the app or its first submission.

Checklist (owner):

- [ ] Name reserved; identity variables set (above).
- [ ] **Pricing and availability**: Free. Markets: your choice. Do not add
      in-app purchases, subscriptions or ads.
- [ ] **Properties**: category **Developer tools**. Privacy policy URL (see
      [Privacy](#privacy-and-licensing-review)); website
      `https://ferrumedge.com`; support contact (email or support URL for
      customers). A company account also fills in the separate **contact
      details** (business phone number and postal address); some markets,
      France for example, require them.
- [ ] **Age ratings**: complete the questionnaire (Anvil has no user-generated
      content sharing, no purchases, no location use; it does make network
      requests the user chooses).
- [ ] **Packages**: upload the `.msix` from the production build run. Partner
      Center validates it and shows its identity and version; they must match
      `package-info.json`.
- [ ] **Store listings** (English): paste from
      [microsoft-store-listing.md](microsoft-store-listing.md). Upload the
      screenshots described there (real screenshots of the Store build on
      Windows). The 1:1 app tile icon is optional; if you add one, it must be
      300×300: `packaging/windows/msix/assets/Square150x150Logo.scale-200.png`.
- [ ] **Submission options → Notes for certification**: paste the
      certification notes and reviewer instructions from the listing file.
- [ ] **Submission options → Restricted capabilities**: a separate box,
      shown because the package declares `runFullTrust`. Paste the
      `runFullTrust` justification from the listing file.
- [ ] Approve the listing, pricing and licensing statements (see
      [Licensing](#licensing)).
- [ ] **Submit to the Store.** Certification usually takes up to three
      business days.
- [ ] After publication: install Anvil from the Store on a clean Windows
      machine and run `verify-store-install.ps1` (see
      [Testing](#store-install-verification)). Attach its
      `store-install.json` to the release evidence.

## Automated updates (Phase B)

After the first submission is published, later versions can be submitted from
GitHub Actions.

### Credentials

The Microsoft Store Developer CLI authenticates with a Microsoft Entra
application and a client secret, a certificate or a client assertion. This
workflow uses a client secret, kept in a protected GitHub environment; the
CLI's client-assertion mode (which GitHub OIDC federation would need) has not
been tried here.
These are Partner Center publishing permissions; they are unrelated to the
Azure Artifact Signing identity `release.yml` uses.

Do these signed in as a Partner Center account owner (or manager) who is
also a **global administrator** of the Microsoft Entra tenant: associating
the tenant and creating an application in it need that directory role.

1. Partner Center → **Account settings** → **Tenants**: associate your
   Microsoft Entra tenant (the one your Partner Center account already uses;
   no paid Azure subscription is needed).
2. **Account settings** → **User management** → **Microsoft Entra
   applications** → **Add Microsoft Entra application** → **Create
   Microsoft Entra application**. Give it a display name (for example
   `Ferrum Anvil Store publishing`) and a **Reply URL**: any unique HTTPS URL
   you control, such as `https://ferrumedge.com/anvil-store-publishing`; the
   client-secret sign-in never uses it. Give it the **Manager** role: the
   Store submission API, which the CLI uses, requires it (Partner Center
   offers no narrower role that can submit). Use this application for
   nothing else. Create a **key** (client secret) and copy it at once,
   because Partner Center shows it only then; note its expiry and set a
   reminder to rotate it before then.
3. Note the **Tenant ID** and **Client ID** shown there, and your **Seller
   ID** (**Account settings** → **Legal info** → **Developer**).
4. In GitHub: Settings → Environments → **New environment**
   `microsoft-store`. Add **Required reviewers** (yourself), and limit
   deployment to tags `anvil-v*`. In that environment add:

| Name | Kind |
| --- | --- |
| `MSSTORE_TENANT_ID` | variable |
| `MSSTORE_SELLER_ID` | variable |
| `MSSTORE_CLIENT_ID` | variable |
| `MSSTORE_CLIENT_SECRET` | **secret** (`gh secret set MSSTORE_CLIENT_SECRET --env microsoft-store --repo ferrum-edge/ferrum-anvil`) |

### Submitting a release

1. Wait for the tag's **Microsoft Store package** run to succeed. Its summary
   shows the package file and SHA-256.
2. Actions → **Microsoft Store submission** → Run workflow → Use workflow
   from: the tag → action `submit`, the package run's id and the SHA-256.
   Leave **commit_submission** on to send it to certification, or off to
   upload a draft to look at in Partner Center. Do not edit or submit that
   draft there: Microsoft warns that a submission the API created and Partner
   Center then changed may no longer be changeable or committable through the
   API. To send it, run **submit** again with **commit_submission** on,
   **replace_pending_submission** set to the draft's id and
   **resubmit_same_version** on; it replaces the draft with the same package
   and commits it.
3. Approve the `microsoft-store` environment when asked.
4. Later, run it with action `status` to read certification progress, or
   watch Partner Center.

The workflow refuses: a non-tag ref, a prerelease tag, a build run that is not
a fully successful package run of the tag's commit, a digest that differs, a
signed package, the development identity, an identity that changed since the
build, and a version already submitted (unless **resubmit_same_version**) or
lower than one already submitted (by this workflow's history, and before
uploading by the package versions Partner Center itself lists, so a manual
submission counts too). It refuses a product whose Partner Center package
identity is not the package's, and it also stops before uploading when Partner
Center holds a pending submission (a draft) that the Store CLI would delete:
review that draft, then run again with **replace_pending_submission** set to
its id. The CLI reads Partner Center again when it publishes, so do not create
or edit submissions in Partner Center while the job runs.

The job's **msstore-submission** artifact holds `submission.json` (product,
package file and SHA-256, version, family, commit, build run, submission
state; certification and publication `unknown`), the CLI's output and its
status report. To record it in the package's evidence:

```bash
node packaging/windows/msix/evidence.mjs submission --evidence msstore-evidence.json --submission submission.json --out msstore-evidence.json
```

It refuses a `submission.json` whose SHA-256, version or product is not the
evidence's package. After publication, run the same command with a file
`{"store_install": <store-install.json>}` from
[Store install verification](#store-install-verification) to record the Store
signature. The job forgets the Store credentials at the end by deleting the
CLI's Windows Credential Manager entries, and fails if one is left.

## The package

- **Format:** MSIX, `x64` only. ARM64 is not built or claimed: the Rust
  networking stack, `aws-lc-rs` and WebView2 on ARM64 have not been
  validated, and the release pipeline has no ARM64 Windows runner yet. It is a
  separate enhancement.
- **Contents:** `FerrumAnvil.exe` (the Store-channel build of
  `anvil-desktop.exe`), `licenses/LICENSE`, `licenses/LICENSE-COMMERCIAL.md`,
  `licenses/THIRD_PARTY_LICENSES.md`, the logos and `resources.pri`.
  `validate.ps1` refuses any other file.
- **Build:** the same release profile and default features as the GitHub
  build (no `e2e` feature; `scripts/release-check.sh` runs on the executable),
  compiled with `ANVIL_DISTRIBUTION=microsoft-store` and the Store overlay.
  The VC++ runtime is linked statically (Tauri's default), and the validation
  checks that every DLL the executable imports ships with Windows.
- **Manifest:** a packaged classic desktop app
  (`uap10:RuntimeBehavior="packagedClassicApp"`,
  `uap10:TrustLevel="mediumIL"`): full trust at medium integrity, run as the
  user (never elevated), not in an AppContainer. The only capability is the
  restricted `runFullTrust`. Minimum Windows: 10.0.19041 (Windows 10 version
  2004), the first build that supports those attributes. `MaxVersionTested`
  is 10.0.26100, the build of the CI runner (Windows Server 2025) that runs
  the install test.
- **Version:** Anvil `X.Y.Z` → MSIX `X.Y.Z.0`. The Store reserves the fourth
  part (it must be 0), every part is at most 65535 and the first cannot be 0.
  Prereleases and build metadata are refused. The release tag, the workspace
  version, `tauri.conf.json`, `package.json`, the manifest and the evidence
  must all agree.
- **Signing:** none. The Store signs the package after certification.
- **Reproducibility:** staging is deterministic (fixed file list, file times
  set to the commit time, manifest rendered from the template) and every
  staged file's SHA-256 is recorded. Bit-for-bit identical `.msix` files
  across runs have not been verified.

## Updates and the distribution channel

The channel is fixed when the app is compiled. `build.rs` reads
`ANVIL_DISTRIBUTION` (`standalone`, the default, or `microsoft-store`;
anything else fails the build) and `ANVIL_INSTALL_CHANNEL`, which the
Homebrew tap's formula sets to `homebrew`; `distribution.rs` exposes the
result. Setting both to different channels fails the build.
A marker string in the executable (`anvil-distribution-channel=…;`) lets
packaging and validation confirm the channel without running it.

| | Standalone (GitHub) | Microsoft Store | Homebrew |
| --- | --- | --- | --- |
| Updater plugin registered | yes | no | no |
| Launch check of GitHub releases | opt-in setting | never | opt-in setting |
| "Check now" | asks GitHub | reports "the Microsoft Store installs updates" without a request | asks GitHub, then says "Managed by Homebrew — run `brew upgrade ferrum-edge/tap/ferrum-anvil-desktop`" |
| `update_install` | signed Tauri updater | refused | refused |
| Settings → Updates | the existing controls | "Open Microsoft Store updates" (`ms-windows-store://downloadsandupdates`) | the existing controls |
| About → Distribution | Standalone (updates in the app) | Microsoft Store (updated by the Microsoft Store) | Homebrew (updated by Homebrew) |

A standalone build that finds itself running with an MSIX package identity
(`GetCurrentPackageFullName`) also turns its updater off, so files inside an
installed package are never replaced, whoever packaged it. The app logs its
channel at startup (`distribution channel=… updates=… packaged=…` in
`anvil.log`), and the package test asserts that line from the installed
package.

A Homebrew build still reads GitHub releases: the tap can trail a GitHub
release, so it says which version exists and how to upgrade with Homebrew. A
Store build never asks GitHub: the Store decides which version it offers.

## Data, migration and uninstall

- **Where the Store app keeps data.** Its profiles live in
  `%APPDATA%\Ferrum Anvil (Microsoft Store)`, not the standalone
  `%APPDATA%\Ferrum Anvil`, and its WebView2 data and logs under the
  identifier `com.ferrumedge.anvil.msstore`. Windows redirects a packaged
  app's new AppData files into the package's private storage
  (`%LOCALAPPDATA%\Packages\<PFN>\LocalCache\…`), while files that a
  standalone install already created stay visible to it. Sharing one folder
  would split a profile's database between the two places, so the Store build
  uses its own. Inside Anvil (About → Data directory) the path reads as
  `%APPDATA%\…`; in File Explorer the files are under the package folder.
- **Overriding the data folder.** The Store app ignores `ANVIL_DATA_DIR`
  (the standalone app's and the CLI's override), so a value set for them
  never points it at the standalone profiles. To move the Store app's data,
  set `ANVIL_MSSTORE_DATA_DIR` instead.
- **Moving from the standalone app to the Store app.** Data is not shared or
  moved automatically. In the standalone app: **Export a workspace or a full
  backup** → *Full backup* (encrypted with an export passphrase). In the Store
  app: create a profile, then import the backup file. Both apps can stay
  installed side by side; each has its own profiles.
- **Credentials.** Profiles protected by the OS keychain keep their key in
  Windows Credential Manager, which is not virtualized: entries made by the
  Store app remain after uninstalling it (remove them in Credential Manager
  if wanted). Passphrase profiles keep nothing there.
- **Uninstalling the Store app** removes the package and its private
  storage: profiles, workspaces, history, settings and logs of the Store app.
  Make a full backup first if you want to keep them. Files you exported or
  saved elsewhere through a file dialog are yours and are not touched. The
  standalone app's data is never touched by installing or removing the Store
  app.
- **Upgrades** from one Store version to the next keep the package storage
  (the CI test upgrades in place and checks the data is still there).

## WebView2

The NSIS and MSI installers bootstrap the Microsoft Edge WebView2 Runtime; an
MSIX cannot run that bootstrapper. Anvil uses the Evergreen runtime already
on the machine:

- Windows 11: WebView2 is part of the OS.
- Windows 10 2004 and later: Microsoft has installed the Evergreen runtime on
  supported Windows 10 devices through Microsoft Edge and Windows Update.
- If it is missing anyway (for example a stripped image), the main window
  cannot be created; Anvil then opens Microsoft's WebView2 download page
  (<https://developer.microsoft.com/microsoft-edge/webview2/>) and exits. No
  WebView2 runtime is bundled, so it is never stale; the Evergreen runtime
  updates itself.

Mention WebView2 as a requirement in the listing's system requirements.

## Testing

### Automated (every package run)

`microsoft-store-build.yml` records each result in `msstore-evidence.json`
(artifact **msstore-evidence**, with screenshots, the app log and, when the
runner has it, the App Certification Kit report):

| Check | What it proves |
| --- | --- |
| Packaging rule tests (`scripts/tests/msix.test.mjs`) | version mapping, identity rules, family-name derivation (checked against Microsoft's own `8wekyb3d8bbwe`), manifest render/check, evidence rules |
| Release safety check | no WebDriver server or E2E hooks in the Store executable |
| `validate.ps1` | digest; MakeAppx unpack; unsigned; manifest identity/version/architecture/runtime/capabilities; exact file list and digests; Store channel marker; logo sizes; imported DLLs are Windows' |
| `test-install.ps1` | dev-signed install; launch from the package identity (window + WebView2); `channel="microsoft-store" updates="microsoft-store" packaged=true` and the Store data folder in the packaged app's log; a planted standalone data folder left unchanged, and no standalone folder in the package storage; in-place upgrade keeps the package's files (log and a data-folder marker; no profile is created, as the app is not driven through its UI); uninstall removes package data; reinstall; App Certification Kit when present |

The desktop code's channel behaviour is tested by the **CI** workflow on every
pull request and push to `main`, not by the package run: `cargo test -p
anvil-desktop` runs three times on Linux and macOS, as the standalone, Microsoft Store
(`ANVIL_DISTRIBUTION=microsoft-store`) and Homebrew
(`ANVIL_INSTALL_CHANNEL=homebrew`) builds (channel resolution, managed
updates that never reach GitHub, the refused install, the Store data folder
and overlay), and `vitest` covers the Store, Homebrew and standalone Settings
and About views. Those results are in that commit's CI run, not in
`msstore-evidence.json`.

### Development signing

`test-install.ps1` creates a self-signed certificate whose subject is the
package's Publisher, trusts it in `LocalMachine\TrustedPeople` for the run,
signs a copy, and removes the certificate, its trust and the copies at the
end. No private key is stored anywhere. Only the unsigned package is
uploaded. Do not run the script on a machine you use, and never distribute a
development-signed package.

To try a package on your own test machine instead: enable **Developer Mode**
(Settings → System → For developers), then sign a copy with a certificate
you create for that machine as the script does, trust it in
`TrustedPeople`, and install with `Add-AppxPackage`. Remove the certificate
afterwards.

### Not automated (manual, before the first submission)

| Area | How to test |
| --- | --- |
| Standard-user launch | CI runners are administrators with UAC off. Install the dev-signed package as a standard user on a test machine and launch it from Start. |
| Offline startup | Disconnect the network, launch, unlock a profile. |
| Networking protocols | With the Store build: run the local fixtures in `samples/` and the lab profiles (`lab/`): HTTP/1.1, HTTP/2, HTTP/3, WebSocket, gRPC/gRPC-Web, SSE, TCP, UDP, DTLS, mTLS with a custom CA, localhost and private-network targets, a small load test, and the Ferrum Edge gateway diagnostics. The engine is the same code as the standalone build; MSIX full trust does not filter sockets, so this is a regression check. |
| Encrypted storage, keychain profiles, backup/restore, import/export, file pickers, user-selected folders | Create a passphrase and a keychain profile, add a workspace, export a full backup to Documents, restore it into a new profile, link a file from a user folder. |
| Multiple Windows accounts | Install for two users; each gets its own package storage. |
| OAuth callback | Run an authorization-code flow against a local or test IdP. |
| Windows App Certification Kit | If CI recorded it as `not_run`, run it on a Windows machine with the Windows SDK: `appcert.exe test -appxpackagepath <dev-signed.msix> -reportoutputpath report.xml`. |

### Store install verification

After the Store publishes the app, on a clean machine install it from the
Store, then:

```powershell
pwsh -File packaging/windows/msix/verify-store-install.ps1 -ExpectedFamilyName <PFN> -ExpectedExecutableSha256 <executable_sha256 from package-info.json>
```

It writes `store-install.json`, and passes only when Windows reports
`SignatureKind` **Store**, the executable is the Store channel build and (when
given) its digest is the packaged one. This, not a successful submission, is
what confirms the Microsoft signature.

## Evidence

`msstore-evidence.json` (format `anvil-msstore-evidence`) tracks the Store
channel separately from the GitHub release:

- `msix_build`, `msix_validation`, `msix_development_signing`,
  `msix_test_install`: each `pass` (every required check passed; the App
  Certification Kit is reported but optional), `fail`, `incomplete` (a
  required check missing or not run) or `not_run`, with every check;
- `package`: file, SHA-256, size, MSIX version, identity, `signed: false`;
- `store`: product ID, `submission`, `certification`, `publication`,
  `store_signature.verified` (true only from a `store-install.json` that
  shows a Store-signed install of this package family and release, running
  this package's executable: its SHA-256 equals `executable_sha256`);
- `standalone_windows_authenticode`: a pointer to the GitHub release's
  `release-evidence.json`, never a copy.

`release-evidence.json` gains a `distribution_channels` section that says the
same: the GitHub installers' Windows signing is `platform_signing.windows`
(their Authenticode signature), and the Microsoft Store channel and its
signature are recorded only in the Store evidence. Building or submitting an
MSIX never changes any `signed` value of the GitHub release.

## Certification notes

See [microsoft-store-listing.md](microsoft-store-listing.md#certification-notes)
for the text to paste. In short: Anvil is a native API development and
testing tool; it needs `runFullTrust` because its Rust engine opens its own
network connections (HTTP/1.1, HTTP/2, HTTP/3/QUIC, TCP, UDP, TLS, DTLS,
mTLS, WebSocket, gRPC) to endpoints the user enters, including localhost and
private networks, and runs load tests in a child process of itself; nothing
is hidden or disabled for review, and reviewers get a self-contained
walkthrough that needs no account and no external service.

## Privacy and licensing review

### Privacy

The Store requires a privacy policy URL for apps that access the network.
What it must say, accurately (this is a checklist, not the policy):

- Anvil has no account, no telemetry, no analytics, no advertising and no
  crash reporting. Ferrum Edge LLC receives nothing from it.
- Profiles, workspaces, requests, history, credentials and certificates stay
  on the device, encrypted (passphrase or OS keychain).
- Anvil sends requests **only to endpoints the user enters or imports**,
  including the credentials, tokens and certificates the user attaches to
  them; those endpoints receive what the user sends. Load tests send traffic
  the user configures.
- OAuth and similar flows open the identity provider the user configured.
- Optional Ferrum Edge gateway integration talks only to the gateway the user
  points it at.
- The Store build makes **no update checks**: the Microsoft Store updates it.
  (The GitHub build's update check is opt-in and contacts `api.github.com`
  and `github.com`.) The Microsoft Store's own data handling is Microsoft's.
- Links the user clicks open in the browser.

The policy itself is the owner's: publish it on ferrumedge.com and give its
URL in Partner Center. Do not describe Anvil as making no network
connections: it is a network tool.

### Licensing

- Anvil's license is unchanged: PolyForm Noncommercial 1.0.0, with commercial
  licenses from Ferrum Edge LLC (`LICENSE`, `LICENSE-COMMERCIAL.md`, both in
  the package).
- Proposed listing: **free** download. A free download is not a commercial
  license, so the listing says so plainly (see the listing file) and links the
  terms. Owner decision needed: confirm the free listing and the wording.
- Partner Center lets you supply your own license terms (Properties → "Terms
  of use"/additional license terms); point it at the license so the Store's
  standard application license terms are not the only terms shown. Owner to
  confirm in the current App Developer Agreement and Store Policies that a
  noncommercial-use license with separately sold commercial licenses is
  acceptable, and that linking to ferrumedge.com for commercial licensing
  (a purchase outside the Store, of a license rather than app content) fits
  the current payment policy; if in doubt, describe how to contact Ferrum Edge
  for commercial terms rather than linking a checkout.
- No Store purchases, subscriptions, ads or payment integrations are added.

## Website

After the Store **publishes** the app (not before), update the Anvil product
and download pages on ferrumedge.com:

- the official Microsoft Store badge (Microsoft's badge generator) linking to
  `https://apps.microsoft.com/detail/<STORE_PRODUCT_ID>`;
- "Install from the Microsoft Store: updates are installed by the Store";
- the standalone MSI/NSIS downloads on GitHub as the alternative, with their
  own signing status (the Store's signature does not apply to them);
- once `winget search --source msstore "Ferrum Anvil"` finds it, the verified
  command with the real Store ID:

  ```powershell
  winget install --id <STORE_PRODUCT_ID> --source msstore
  ```

## Costs

| Item | Cost |
| --- | --- |
| Partner Center developer account | already paid (one-time) |
| MSIX signing | free (the Store signs) |
| Entra application and client secret for Partner Center | free |
| GitHub Actions (hosted Windows runners) | within the repository's Actions plan |
| Azure resources | none created |

Recurring cost of this channel: **$0**.

## Known limitations and risks

- **Not yet run end to end on Windows before merge review**: the packaging,
  validation and install scripts run only on Windows runners; their first
  results are the PR's **Microsoft Store package** run.
- **Profiles across an upgrade**: the CI install test does not create a
  profile (it does not drive the UI), so it checks that the package's files
  survive an upgrade, not that a profile reopens. Check this by hand before
  the first submission: create a profile, install a newer build over it,
  unlock it.
- **Store-only states are not observable yet**: no submission, certification,
  publication or Store-signature evidence exists until the owner completes
  Phase A.
- **Store CLI**: preview tool; updates through it are supported for free
  products only; this workflow uses a client secret (the CLI's client-assertion
  mode, which OIDC federation would need, is untried). Pinned to v0.4.4 by digest and checked for Microsoft's signature.
- **`runFullTrust` review**: restricted capabilities are reviewed by hand;
  certification may ask for more detail. The justification is in the listing
  file.
- **WebView2 absent** on an unusual Windows 10 image: Anvil cannot start
  there; it opens Microsoft's download page and exits.
- **Standard user, multiple accounts, offline start, protocol regression,
  OAuth callback**: manual checks (above) until a non-admin Windows test
  environment exists.
- **ARM64**: not built.
- **Microsoft Store policy text and Partner Center screens change**: the steps
  above were written against Microsoft's documentation as of December 2026.
