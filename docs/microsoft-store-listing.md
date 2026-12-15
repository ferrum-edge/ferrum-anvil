# Microsoft Store listing: Ferrum Anvil

Text to paste into Partner Center for the Store submission
([microsoft-store.md](microsoft-store.md)). Owner approval needed before the
first submission: the name, the free price, the licensing paragraph, the
privacy policy URL and the restricted-capability justification.

Everything below describes what Anvil does today (see the repository
README); do not add performance or comparison claims.

## Product name

Ferrum Anvil

## Category

Developer tools

## Short description

A local-first API development, testing and diagnostics workspace for modern software engineers.

## Description

Ferrum Anvil is a local-first desktop application for developing, testing and troubleshooting APIs, built for software engineers, platform teams and API professionals.

Send requests, inspect responses, find out why a connection failed, check API descriptions and run controlled load tests, across the protocols modern systems use: HTTP/1.1, HTTP/2, HTTP/3, WebSocket, gRPC, gRPC-Web, server-sent events, TCP and TLS, UDP and DTLS, and MCP.

When a call fails, Anvil checks the response against what happened on the wire (DNS, connection, TLS and protocol) and explains what went wrong, how sure it is, and what to try next.

Authentication and TLS are built in: API keys, Basic, Bearer, JWT, OAuth 2.0 with PKCE, HMAC, DPoP, mutual TLS, private certificate authorities and SPIFFE identities.

Import from OpenAPI, WSDL, Postman, Insomnia, cURL and HAR. Check OpenAPI descriptions against your own ruleset, and compare what your API actually did with its description.

Your workspaces stay on your device, encrypted, with an optional passphrase, automatic locking and encrypted backups. No account and no hosted workspace are required.

Ferrum Anvil also works with Ferrum Edge gateways for deeper gateway diagnostics.

Developed by Ferrum Edge LLC.

Licensing: Ferrum Anvil is free to download and is licensed under the PolyForm Noncommercial License 1.0.0. Commercial use requires a commercial license from Ferrum Edge LLC; see https://ferrumedge.com for terms.

## Features (up to 20, one line each)

- HTTP/1.1, HTTP/2 and HTTP/3 requests
- WebSocket, gRPC, gRPC-Web and server-sent events sessions
- TCP/TLS and UDP/DTLS connections
- Failure explanations based on DNS, connection, TLS and protocol evidence
- Load testing with percentiles, timelines and reports
- OAuth 2.0 (with PKCE), JWT, HMAC, DPoP and mutual TLS
- Private certificate authorities and SPIFFE identities
- Import from OpenAPI, WSDL, Postman, Insomnia, cURL and HAR
- OpenAPI standards checks against your own ruleset
- Contract drift: compare real traffic with an OpenAPI description
- Encrypted local workspaces with auto-lock and encrypted backups
- Works offline; no account required
- Ferrum Edge gateway diagnostics

## Search terms (up to 7)

API client · REST · gRPC · WebSocket · HTTP/3 · load testing · OpenAPI

## System requirements (notes)

Windows 10 version 2004 or later, or Windows 11, x64. Uses the Microsoft Edge WebView2 Runtime, which Windows 11 includes and Windows 10 receives through Windows Update.

## Copyright and trademark

© 2026 Ferrum Edge LLC.

## Additional license terms

Ferrum Anvil is licensed under the PolyForm Noncommercial License 1.0.0 (https://polyformproject.org/licenses/noncommercial/1.0.0/). Commercial use requires a separate commercial license from Ferrum Edge LLC. Third-party components are listed in THIRD_PARTY_LICENSES.md, installed with the app.

## Support and links

- Website: https://ferrumedge.com
- Support: the owner's support contact (email or https://github.com/ferrum-edge/ferrum-anvil/issues)
- Privacy policy: the URL of the policy published on ferrumedge.com (owner; see [privacy checklist](microsoft-store.md#privacy))

## Accessibility

Do not tick the accessibility declaration until the app has been checked
against Microsoft's accessibility guidelines (keyboard navigation, screen
reader, high contrast). This has not been done for the Store submission.

## Languages

English (United States) only.

## Screenshots

Use real screenshots of the **Store build** running on Windows (not the
macOS app, not mock-ups), at 1920×1080 or larger, PNG. Suggested set, with no
personal data, real tokens or customer hosts visible:

1. Workbench with an HTTP request and its response.
2. A failed request with its diagnosis (for example `http://127.0.0.1:9`,
   connection refused).
3. Load test results (against a local test server).
4. The import dialog with an OpenAPI description.
5. Settings → Updates showing "The Microsoft Store installs updates".

The CI test install saves screenshots of the packaged app's first launch
(artifact `msstore-evidence`); they show the lock screen only and are
evidence, not listing material.

## Store logos

The package carries its own logos (generated from the official app icon), and
the Store shows those when no listing logo is uploaded. Partner Center's
optional 1:1 app tile icon is 300×300: upload
`packaging/windows/msix/assets/Square150x150Logo.scale-200.png`, which is
that size, or leave it empty. The other assets are other sizes (for example
`StoreLogo.scale-400.png` is 200×200 and `Square150x150Logo.scale-400.png`
600×600) and are not listing images. Optional promotional art (for example a
1920×1080 hero image) is not prepared; add it only from official Ferrum Edge
artwork.

## Certification notes

Paste into Submission options → Notes for certification. The
`runFullTrust` paragraph below is also the text for the separate
Submission options → **Restricted capabilities** box, which Partner Center
shows because the package declares `runFullTrust`; fill in both.

> Ferrum Anvil is a desktop API development and testing tool (similar in
> purpose to API clients such as cURL or Postman). It makes network requests
> only to endpoints the user enters or imports.
>
> **Restricted capability `runFullTrust`.** Anvil is a packaged classic
> desktop (Win32) application built with Rust and Tauri, running at medium
> integrity as the signed-in user, never elevated. It needs full trust
> because its networking engine opens its own TCP, UDP and QUIC sockets for
> HTTP/1.1, HTTP/2, HTTP/3, TLS, DTLS, mutual TLS, WebSocket and gRPC to any
> host and port the user chooses, including localhost and private networks
> (testing local services is a core use), and because it runs load tests in a
> separate process of its own executable. It reads and writes files only
> through the standard Windows file dialogs or in its own data folder. It
> installs no services or drivers and needs no administrator rights.
>
> **Nothing is hidden or turned off for review.** The Store build differs
> from the GitHub build only in that it has no in-app updater: the Microsoft
> Store installs its updates.
>
> **No account or external service is needed** to review it. See the
> instructions below.

## Reviewer instructions

Paste into the same field, after the notes.

> 1. Start Ferrum Anvil. Create a profile: enter a name and a passphrase of
>    your choice (it encrypts the local data). Note the recovery key shown,
>    or skip it.
> 2. In the workspace menu choose **+ New workspace…** (or keep the one
>    shown), then click **New request**. Enter `https://ferrumedge.com` and
>    click **Send**. The response, its headers and timing appear on the
>    right.
> 3. Create another request to `http://127.0.0.1:9` and send it. Nothing
>    listens there, so the connection is refused; Anvil shows its diagnosis of
>    the failure (what failed, the evidence, and what to try).
> 4. Open **Settings**. Under **Updates**, Anvil says that the Microsoft Store
>    installs its updates; there is no in-app updater. **About** shows the
>    distribution as Microsoft Store.
> 5. Click **Lock** in the top bar, then unlock with the passphrase.
>
> Load testing and the other protocols need a server the user controls;
> please do not point load tests at third-party hosts.
