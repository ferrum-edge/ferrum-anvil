# Microsoft Store MSIX packaging

The Microsoft Store channel of Ferrum Anvil: an unsigned x64 MSIX the Store
signs after certification. The full guide (owner setup, Partner Center steps,
updater behaviour, data and migration, testing, evidence) is
[docs/microsoft-store.md](../../../docs/microsoft-store.md).

| File | Purpose |
| --- | --- |
| `AppxManifest.xml.template` | Package manifest (packaged classic desktop app, `runFullTrust` only) |
| `msix.mjs` | Version mapping, identity rules, family name, manifest render and check (Node, no dependencies) |
| `evidence.mjs` | Writes `msstore-evidence.json` |
| `common.ps1` | Shared PowerShell helpers (SDK tools, channel marker, logo sizes) |
| `package.ps1` | Stage and pack the MSIX; `package-info.json`, `SHA256SUMS` |
| `validate.ps1` | Static validation of a built package |
| `test-install.ps1` | Dev-signed install / launch / upgrade / uninstall test, for disposable CI machines only |
| `verify-store-install.ps1` | Records the Store signature of a copy installed from the Store |
| `generate-assets.sh`, `assets/` | Store logos from the official app icon (macOS `sips`) |

Local packaging on Windows (PowerShell 7, Windows SDK, Node 22, Rust):

```powershell
cd apps/desktop; npm ci
$env:ANVIL_DISTRIBUTION = 'microsoft-store'
npx tauri build --no-bundle --config src-tauri/tauri.microsoft-store.conf.json
cd ../..
node packaging/windows/msix/msix.mjs resolve --version 1.0.0 > msix-info.json
pwsh packaging/windows/msix/package.ps1 -Exe target/release/anvil-desktop.exe -Info msix-info.json -OutDir dist/msstore
pwsh packaging/windows/msix/validate.ps1 -Package (Get-Item dist/msstore/*.msix) -PackageInfo dist/msstore/package-info.json -Info msix-info.json -Results validation.json
```

Without the `MSSTORE_*` variables, `resolve` gives the development identity,
which the publishing workflow refuses. Never distribute a development-signed
package.
