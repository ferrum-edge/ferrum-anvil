# ADR 0008: Licensing and dependencies

- Anvil is licensed under Apache-2.0 (`LICENSE`) on `main` and in every release
  after `1.7.0` (owner decision, 2027-01-01, to help adoption). Releases up to
  and including `1.7.0` were dual-licensed under PolyForm Noncommercial 1.0.0
  and a commercial licence. Ferrum Edge and the rest of the suite still use
  those, except Ferrum Alloy, which changed to Apache-2.0 with Anvil.
- No gateway source is copied into Anvil. The gateway was audited read-only
  and is referenced by `path:line` citations only
  (`docs/audit/gateway-source-audit.md`). The lab runs the unmodified
  published release binary.
- Dependencies must be permissively licensed (MIT, Apache-2.0, BSD, ISC,
  Zlib, Unicode-3.0, BSL-1.0, CC0-1.0, Unlicense, 0BSD; the exact list is the
  `[licenses]` allow list in `deny.toml`). MPL-2.0 is allowed only for the
  unmodified crates named as exceptions there. `cargo deny` enforces this,
  together with advisories and sources, in CI.
- Crypto comes from audited libraries only: rustls (ring provider) for TLS,
  RustCrypto AEADs/hashes, argon2 and p256 (DPoP keys) for local primitives,
  AWS-LC (`aws-lc-rs`) for JWT signing/verification (jsonwebtoken's
  `aws_lc_rs` backend) and for DTLS (dimpl's AWS-LC provider). No primitives
  are implemented here. The RustCrypto `rsa` crate is not used (RUSTSEC-2023-0071).
- Native libraries:
  - SQLite is bundled via rusqlite.
  - AWS-LC is built from source by `aws-lc-sys` (C, plus assembly; prebuilt
    NASM objects on Windows x86_64 through `aws-lc-rs/prebuilt-nasm`). It
    needs only the C compiler the Tauri and ring builds already need.
  - WebKitGTK is required on Linux, WebView2 on Windows and WKWebView on
    macOS.
  - The OS keychain is used through `keyring` 4 (Keychain, Credential
    Manager, Secret Service). On Linux without a Secret Service, the
    passphrase vault is used, never plaintext.
- wrk and Apache JMeter are not bundled or redistributed. The JMeter
  adapter (`crates/anvil-jmeter`, see `docs/load.md`) writes test plans for
  a JMeter the user installs and reads its result files; only CI downloads
  JMeter (Apache-2.0), pinned and checksum-verified, to test the round trip.
  Its XML result files are read with `quick-xml` (MIT), a streaming parser
  already in the dependency graph, because the workspace's DOM parser
  (`roxmltree`) would hold a multi-gigabyte file in memory. wrk's modified
  Apache licence was noted and wrk is not used.
