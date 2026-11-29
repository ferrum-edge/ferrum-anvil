// Tests of the minisign verification in scripts/updater-manifest.mjs, run in
// hosted CI with `node --test`. The release workflow uses it to check every
// updater signature before it writes latest.json. These tests are supporting
// evidence for REL-003 only: the app's own refusal is tested through the
// updater plugin (apps/desktop/src-tauri/src/cmd_update/signed_update_tests.rs
// and .github/workflows/updater-e2e.yml).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  RELEASE_PLATFORMS,
  checkPublishedManifest,
  checkSignedVersion,
  decodePublicKey,
  platformSetProblems,
  signedVersion,
  verifyTrustedComment,
  verifyUpdaterSignature,
} from "../updater-manifest.mjs";

const b64 = (b) => Buffer.from(b).toString("base64");

/** A minisign key pair as `tauri signer generate` makes one; `pubkey` is the `.pub` file contents. */
function keyPair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const keyId = randomBytes(8);
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url");
  const pubFile = `untrusted comment: minisign public key: ${Buffer.from(keyId).reverse().toString("hex").toUpperCase()}\n${b64(Buffer.concat([Buffer.from("Ed"), keyId, raw]))}\n`;
  return { privateKey, keyId, pubkey: b64(pubFile) };
}

/** A prehashed minisign signature (`.sig` contents) as `tauri signer sign --app-version` writes it. */
function signFile(key, data, { version = "1.2.3", keyId = key.keyId, trusted } = {}) {
  const comment = trusted ?? `timestamp:1790000000\tfile:app.AppImage\tversion:${version}`;
  const signature = sign(null, createHash("blake2b512").update(data).digest(), key.privateKey);
  const global = sign(null, Buffer.concat([signature, Buffer.from(comment)]), key.privateKey);
  const text = `untrusted comment: signature from tauri secret key\n${b64(Buffer.concat([Buffer.from("ED"), keyId, signature]))}\ntrusted comment: ${comment}\n${b64(global)}\n`;
  return b64(text);
}

/** Edit one line of a `.sig` file. */
function editSig(sig, line, edit) {
  const lines = Buffer.from(sig, "base64").toString("utf8").split("\n");
  lines[line] = edit(lines[line]);
  return b64(lines.join("\n"));
}

const key = keyPair();
const artifact = randomBytes(4096);

test("verifyUpdaterSignature accepts the configured key's signature and returns the trusted comment", () => {
  const trusted = verifyUpdaterSignature(artifact, signFile(key, artifact), key.pubkey);
  assert.equal(signedVersion(trusted), "1.2.3");
  assert.doesNotThrow(() => checkSignedVersion(trusted, "1.2.3"));
  assert.equal(decodePublicKey(key.pubkey).keyId, key.keyId.toString("hex"));
});

test("verifyUpdaterSignature refuses a signature made with another key", () => {
  const other = keyPair();
  assert.throws(() => verifyUpdaterSignature(artifact, signFile(other, artifact), key.pubkey), /signed with a different key/);
  // Another key's signature under the configured key id fails the Ed25519 check.
  assert.throws(() => verifyUpdaterSignature(artifact, signFile(other, artifact, { keyId: key.keyId }), key.pubkey), /signature does not verify/);
});

test("verifyUpdaterSignature refuses a bad signature", () => {
  const good = signFile(key, artifact);
  const flipped = editSig(good, 1, (l) => {
    const raw = Buffer.from(l, "base64");
    raw[20] ^= 0x01;
    return b64(raw);
  });
  assert.throws(() => verifyUpdaterSignature(artifact, flipped, key.pubkey), /signature does not verify/);
  // The trusted comment (and so the signed version) is covered by the global signature.
  const relabelled = editSig(good, 2, (l) => l.replace("version:1.2.3", "version:9.9.9"));
  assert.throws(() => verifyUpdaterSignature(artifact, relabelled, key.pubkey), /trusted comment signature does not verify/);
  assert.throws(() => verifyUpdaterSignature(artifact, b64("untrusted comment: x\nnot a signature\n"), key.pubkey), /malformed minisign signature/);
});

test("verifyUpdaterSignature refuses an artifact altered after signing", () => {
  const sig = signFile(key, artifact);
  const flipped = Buffer.from(artifact);
  flipped[flipped.length >> 1] ^= 0x01;
  assert.throws(() => verifyUpdaterSignature(flipped, sig, key.pubkey), /signature does not verify/);
  assert.throws(() => verifyUpdaterSignature(Buffer.concat([artifact, Buffer.from("x")]), sig, key.pubkey), /signature does not verify/);
  assert.throws(() => verifyUpdaterSignature(artifact.subarray(1), sig, key.pubkey), /signature does not verify/);
});

test("checkSignedVersion refuses a signature for another version or with none", () => {
  const trusted = verifyUpdaterSignature(artifact, signFile(key, artifact, { version: "1.2.2" }), key.pubkey);
  assert.throws(() => checkSignedVersion(trusted, "1.2.3"), /signed for version 1\.2\.2, not 1\.2\.3/);
  const legacy = verifyUpdaterSignature(artifact, signFile(key, artifact, { trusted: "timestamp:1790000000\tfile:app.AppImage" }), key.pubkey);
  assert.throws(() => checkSignedVersion(legacy, "1.2.3"), /records no version/);
});

// The release's updater files per target, as sign-updater leaves them for publish.
const RELEASE_FILES = {
  "aarch64-apple-darwin": ["Ferrum-Anvil_1.2.3_aarch64.app.tar.gz"],
  "x86_64-apple-darwin": ["Ferrum-Anvil_1.2.3_x64.app.tar.gz"],
  "x86_64-unknown-linux-gnu": ["Ferrum-Anvil_1.2.3_amd64.AppImage"],
  "x86_64-pc-windows-msvc": ["Ferrum-Anvil_1.2.3_x64-setup.exe", "Ferrum-Anvil_1.2.3_x64_en-US.msi"],
};

/** Run updater-manifest.mjs over a dist folder holding RELEASE_FILES, signed, minus `omit`. */
function writeManifest(omit = []) {
  const dist = mkdtempSync(join(tmpdir(), "updater-manifest-"));
  try {
    for (const [target, files] of Object.entries(RELEASE_FILES)) {
      const dir = join(dist, `release-${target}`);
      mkdirSync(dir);
      writeFileSync(join(dir, "build-info.json"), JSON.stringify({ target, updater: { configured: true, pubkey: key.pubkey, embedded: true } }));
      for (const name of files.filter((f) => !omit.includes(f))) {
        const data = randomBytes(256);
        writeFileSync(join(dir, name), data);
        writeFileSync(join(dir, `${name}.sig`), signFile(key, data));
      }
    }
    const script = fileURLToPath(new URL("../updater-manifest.mjs", import.meta.url));
    const r = spawnSync(process.execPath, [script, "--dist", dist, "--repo", "ferrum-edge/ferrum-anvil", "--tag", "anvil-v1.2.3", "--version", "1.2.3"], { encoding: "utf8" });
    let manifest = null;
    try {
      manifest = JSON.parse(readFileSync(join(dist, "latest.json"), "utf8"));
    } catch {
      // not written
    }
    return { status: r.status, output: r.stdout + r.stderr, manifest };
  } finally {
    rmSync(dist, { recursive: true, force: true });
  }
}

test("a signed release's latest.json lists exactly the seven platform keys", () => {
  const full = writeManifest();
  assert.equal(full.status, 0, full.output);
  assert.deepEqual(Object.keys(full.manifest.platforms).sort(), [...RELEASE_PLATFORMS].sort());
  assert.deepEqual(platformSetProblems(RELEASE_PLATFORMS), []);
});

test("a signed release missing one updater file gets no latest.json", () => {
  // The Windows target still has its NSIS installer, so only the platform set notices.
  const noMsi = writeManifest(["Ferrum-Anvil_1.2.3_x64_en-US.msi"]);
  assert.equal(noMsi.status, 1, noMsi.output);
  assert.match(noMsi.output, /latest\.json has no entry for windows-x86_64-msi/);
  assert.equal(noMsi.manifest, null);
  const noIntelMac = writeManifest(["Ferrum-Anvil_1.2.3_x64.app.tar.gz"]);
  assert.equal(noIntelMac.status, 1, noIntelMac.output);
  assert.equal(noIntelMac.manifest, null);
  assert.deepEqual(platformSetProblems([...RELEASE_PLATFORMS, "linux-x86_64"]), ["latest.json lists unexpected platforms linux-x86_64"]);
});

test("sign-updater.sh verifies signatures via UPDATER_MANIFEST without triggering updater-manifest.mjs main()", () => {
  const dir = mkdtempSync(join(tmpdir(), "sign-updater-verify-"));
  try {
    const file = join(dir, "Ferrum-Anvil_1.2.3_amd64.AppImage");
    writeFileSync(file, artifact);
    writeFileSync(`${file}.sig`, signFile(key, artifact));
    const manifestPath = fileURLToPath(new URL("../updater-manifest.mjs", import.meta.url));
    const snippet = [
      'import { readFileSync } from "node:fs";',
      'import { pathToFileURL } from "node:url";',
      'const { checkSignedVersion, verifyUpdaterSignature } = await import(pathToFileURL(process.env.UPDATER_MANIFEST).href);',
      'const [f, version, pubkey] = process.argv.slice(1);',
      'checkSignedVersion(verifyUpdaterSignature(readFileSync(f), readFileSync(`${f}.sig`, "utf8").trim(), pubkey), version);',
    ].join("\n");
    const ok = spawnSync(process.execPath, ["--input-type=module", "-e", snippet, file, "1.2.3", key.pubkey], {
      env: { ...process.env, UPDATER_MANIFEST: manifestPath },
      encoding: "utf8",
    });
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
    const wrongVer = spawnSync(process.execPath, ["--input-type=module", "-e", snippet, file, "9.9.9", key.pubkey], {
      env: { ...process.env, UPDATER_MANIFEST: manifestPath },
      encoding: "utf8",
    });
    assert.notEqual(wrongVer.status, 0);
    assert.match(wrongVer.stderr, /signed for version 1\.2\.3, not 9\.9\.9/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The published latest.json shape (REL-003): anvil-v0.1.9's manifest as
// GitHub serves it, and the owner's updater public key (minisign key
// BFE08514FEC0E65A, also in the repository variable ANVIL_UPDATER_PUBKEY).
const fixture = (name) => readFileSync(new URL(`fixtures/updater/${name}`, import.meta.url), "utf8");
const PUBLISHED = JSON.parse(fixture("latest-anvil-v0.1.9.json"));
const OWNER_PUBKEY = fixture("updater-pubkey-BFE08514FEC0E65A.txt").trim();
const published = { repo: "ferrum-edge/ferrum-anvil", tag: "anvil-v0.1.9", version: "0.1.9", pubkey: OWNER_PUBKEY };

test("the published anvil-v0.1.9 latest.json has the shape and signatures the app accepts", () => {
  assert.equal(decodePublicKey(OWNER_PUBKEY).displayId, "BFE08514FEC0E65A");
  assert.deepEqual(checkPublishedManifest(PUBLISHED, published), [
    "darwin-aarch64",
    "darwin-aarch64-app",
    "darwin-x86_64",
    "darwin-x86_64-app",
    "linux-x86_64-appimage",
    "windows-x86_64-msi",
    "windows-x86_64-nsis",
  ]);
  for (const entry of Object.values(PUBLISHED.platforms)) assert.equal(signedVersion(verifyTrustedComment(entry.signature, OWNER_PUBKEY)), "0.1.9");
});

test("a published latest.json that the app would misread or refuse is rejected", () => {
  const clone = () => JSON.parse(JSON.stringify(PUBLISHED));
  const bad = [
    [(m) => (m.version = "0.1.8"), /version "0\.1\.8" is not 0\.1\.9/],
    [(m) => (m.pub_date = "yesterday"), /pub_date/],
    [(m) => (m.pub_date = "2026-02-30T00:00:00Z"), /pub_date/],
    [(m) => (m.platforms["linux-x86_64-appimage"].signature = `${m.platforms["linux-x86_64-appimage"].signature}\n`), /must not contain whitespace/],
    [(m) => delete m.platforms["windows-x86_64-msi"], /platforms are/],
    [(m) => (m.platforms["linux-x86_64"] = m.platforms["linux-x86_64-appimage"]), /platforms are/],
    [(m) => (m.platforms["linux-x86_64-appimage"].url = m.platforms["linux-x86_64-appimage"].url.replace("anvil-v0.1.9", "anvil-v0.1.8")), /not an asset of anvil-v0\.1\.9/],
    [(m) => (m.platforms["windows-x86_64-msi"].url = m.platforms["windows-x86_64-nsis"].url), /not that platform's updater file/],
    [(m) => (m.platforms["windows-x86_64-msi"].signature = m.platforms["windows-x86_64-nsis"].signature), /signature signed file .* does not match/],
    [
      (m) => {
        m.platforms["darwin-aarch64"].url = m.platforms["darwin-x86_64"].url;
        m.platforms["darwin-aarch64-app"].url = m.platforms["darwin-x86_64-app"].url;
      },
      /does not match architecture darwin-aarch64/,
    ],
    [
      (m) => {
        m.platforms["darwin-aarch64"].signature = m.platforms["darwin-x86_64"].signature;
        m.platforms["darwin-aarch64-app"].signature = m.platforms["darwin-x86_64-app"].signature;
      },
      /must not share a url or signature/,
    ],
    [(m) => (m.platforms["darwin-aarch64"].signature = m.platforms["linux-x86_64-appimage"].signature.slice(0, -8)), /darwin-aarch64:/],
  ];
  for (const [mutate, message] of bad) {
    const m = clone();
    mutate(m);
    assert.throws(() => checkPublishedManifest(m, published), message);
  }
  // Exact evidence + sidecar signature binding catches a same-version swap
  // even when trusted-comment filenames match (as on darwin-aarch64 vs
  // darwin-x86_64), and rejects evidence whose sidecar filename does not match
  // the matched asset.
  const signatures = Object.fromEntries(
    Object.values(PUBLISHED.platforms).map((entry) => [`${decodeURIComponent(entry.url.split("/").pop())}.sig`, entry.signature]),
  );
  const evidence = {
    updater: { signed: true, manifest: "latest.json", key_id: "BFE08514FEC0E65A" },
    targets: [
      {
        target: "aarch64-apple-darwin",
        updater: {
          artifacts: [
            {
              name: "Ferrum-Anvil_0.1.9_aarch64.app.tar.gz",
              signature: "Ferrum-Anvil_0.1.9_aarch64.app.tar.gz.sig",
              platforms: ["darwin-aarch64-app", "darwin-aarch64"],
            },
          ],
        },
      },
      {
        target: "x86_64-apple-darwin",
        updater: {
          artifacts: [
            {
              name: "Ferrum-Anvil_0.1.9_x64.app.tar.gz",
              signature: "Ferrum-Anvil_0.1.9_x64.app.tar.gz.sig",
              platforms: ["darwin-x86_64-app", "darwin-x86_64"],
            },
          ],
        },
      },
      {
        target: "x86_64-unknown-linux-gnu",
        updater: {
          artifacts: [
            {
              name: "Ferrum-Anvil_0.1.9_amd64.AppImage",
              signature: "Ferrum-Anvil_0.1.9_amd64.AppImage.sig",
              platforms: ["linux-x86_64-appimage"],
            },
          ],
        },
      },
      {
        target: "x86_64-pc-windows-msvc",
        updater: {
          artifacts: [
            {
              name: "Ferrum-Anvil_0.1.9_x64-setup.exe",
              signature: "Ferrum-Anvil_0.1.9_x64-setup.exe.sig",
              platforms: ["windows-x86_64-nsis"],
            },
            {
              name: "Ferrum-Anvil_0.1.9_x64_en-US.msi",
              signature: "Ferrum-Anvil_0.1.9_x64_en-US.msi.sig",
              platforms: ["windows-x86_64-msi"],
            },
          ],
        },
      },
    ],
  };
  assert.doesNotThrow(() => checkPublishedManifest(PUBLISHED, { ...published, evidence, signatures }));
  const swappedMac = clone();
  const armSig = swappedMac.platforms["darwin-aarch64"].signature;
  const x64Sig = swappedMac.platforms["darwin-x86_64"].signature;
  swappedMac.platforms["darwin-aarch64"].signature = x64Sig;
  swappedMac.platforms["darwin-aarch64-app"].signature = x64Sig;
  swappedMac.platforms["darwin-x86_64"].signature = armSig;
  swappedMac.platforms["darwin-x86_64-app"].signature = armSig;
  assert.throws(() => checkPublishedManifest(swappedMac, { ...published, evidence, signatures }), /inline signature differs from/);
  const swappedEvidence = JSON.parse(JSON.stringify(evidence));
  swappedEvidence.targets[0].updater.artifacts[0].signature = "Ferrum-Anvil_0.1.9_x64.app.tar.gz.sig";
  swappedEvidence.targets[1].updater.artifacts[0].signature = "Ferrum-Anvil_0.1.9_aarch64.app.tar.gz.sig";
  assert.throws(() => checkPublishedManifest(swappedMac, { ...published, evidence: swappedEvidence, signatures }), /sidecar .* does not match/);
  // Signed by another key, or for another version.
  const other = keyPair();
  const m = clone();
  m.platforms["linux-x86_64-appimage"].signature = signFile(other, Buffer.from("x"), { version: "0.1.9" });
  assert.throws(() => checkPublishedManifest(m, published), /different key/);
  assert.throws(() => checkPublishedManifest(PUBLISHED, { ...published, version: "0.2.0", tag: "anvil-v0.1.9" }), /version "0\.1\.9" is not 0\.2\.0/);
  // A trusted comment edited after signing no longer verifies.
  const forged = clone();
  const sig = Buffer.from(forged.platforms["linux-x86_64-appimage"].signature, "base64").toString("utf8").replace("version:0.1.9", "version:0.2.0");
  forged.platforms["linux-x86_64-appimage"].signature = Buffer.from(sig).toString("base64");
  assert.throws(() => checkPublishedManifest(forged, published), /trusted comment signature does not verify/);
});
