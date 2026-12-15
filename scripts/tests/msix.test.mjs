// Tests of the Microsoft Store packaging rules in packaging/windows/msix/msix.mjs
// (version mapping, package identity, manifest rendering and checks), run in
// hosted CI with `node --test`.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  DEVELOPMENT_IDENTITY,
  compareVersions,
  familyName,
  identityProblems,
  manifestProblems,
  msixVersion,
  publisherId,
  readManifest,
  renderManifest,
  resolve,
} from "../../packaging/windows/msix/msix.mjs";

const template = readFileSync(fileURLToPath(new URL("../../packaging/windows/msix/AppxManifest.xml.template", import.meta.url)), "utf8");

// Shaped like Partner Center's values (Product identity page); not a real listing.
const STORE_ENV = {
  MSSTORE_PACKAGE_NAME: "FerrumEdgeLLC.FerrumAnvil",
  MSSTORE_PUBLISHER: "CN=0F4D9C2A-6B1E-4E77-9A0B-3C5D7E9F1A2B",
  MSSTORE_PUBLISHER_DISPLAY_NAME: "Ferrum Edge LLC",
  MSSTORE_PRODUCT_ID: "9N0ABCDEFGHJ",
};

test("stable versions map to X.Y.Z.0", () => {
  assert.equal(msixVersion("1.0.0"), "1.0.0.0");
  assert.equal(msixVersion("1.0.1"), "1.0.1.0");
  assert.equal(msixVersion("1.1.0"), "1.1.0.0");
  assert.equal(msixVersion("2.0.0"), "2.0.0.0");
  assert.equal(msixVersion("65535.65535.65535"), "65535.65535.65535.0");
});

test("prereleases, build metadata, out-of-range and malformed versions are refused", () => {
  for (const v of ["1.0.0-rc.1", "1.0.0+build.5", "1.0", "1.0.0.0", "01.0.0", "1.00.0", "v1.0.0", "", "65536.0.0", "1.65536.0", "1.0.65536", "0.9.9", "0.1.0"]) {
    assert.throws(() => msixVersion(v), undefined, v);
  }
});

test("versions compare part by part", () => {
  assert.equal(compareVersions("1.0.0.0", "1.0.0.0"), 0);
  assert.equal(compareVersions("1.0.10.0", "1.0.9.0"), 1);
  assert.equal(compareVersions("1.9.0.0", "2.0.0.0"), -1);
});

test("publisher IDs match the ones Windows derives", () => {
  // Microsoft's own publisher, whose package families all end in _8wekyb3d8bbwe.
  assert.equal(publisherId("CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"), "8wekyb3d8bbwe");
  assert.equal(familyName("Microsoft.WindowsCalculator", "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"), "Microsoft.WindowsCalculator_8wekyb3d8bbwe");
  assert.match(publisherId(STORE_ENV.MSSTORE_PUBLISHER), /^[0-9a-hjkmnp-tv-z]{13}$/);
});

test("a run without Store values gets the development identity", () => {
  const info = resolve("1.2.3", { env: {} });
  assert.equal(info.kind, "development");
  assert.equal(info.name, DEVELOPMENT_IDENTITY.name);
  assert.equal(info.msixVersion, "1.2.3.0");
  assert.equal(info.familyName, familyName(DEVELOPMENT_IDENTITY.name, DEVELOPMENT_IDENTITY.publisher));
});

test("the display name is the name reserved in Partner Center", () => {
  assert.equal(resolve("1.0.0", { production: true, env: STORE_ENV }).displayName, "Ferrum Anvil");
  assert.equal(resolve("1.0.0", { production: true, env: { ...STORE_ENV, MSSTORE_DISPLAY_NAME: " Ferrum Anvil API Workbench " } }).displayName, "Ferrum Anvil API Workbench");
  assert.throws(() => resolve("1.0.0", { production: true, env: { ...STORE_ENV, MSSTORE_DISPLAY_NAME: "<reserved name>" } }), /display name/);
});

test("a production build needs every Store value and never the development identity", () => {
  assert.throws(() => resolve("1.0.0", { production: true, env: {} }), /MSSTORE_PRODUCT_ID is not set/);
  // Setting some values means a Store build was meant: all are then required.
  assert.throws(() => resolve("1.0.0", { env: { MSSTORE_PACKAGE_NAME: STORE_ENV.MSSTORE_PACKAGE_NAME } }), /publisher/);
  const info = resolve("1.0.0", { production: true, env: STORE_ENV });
  assert.equal(info.kind, "production");
  assert.equal(info.displayName, "Ferrum Anvil");
  assert.equal(info.productId, "9N0ABCDEFGHJ");
  assert.equal(info.expectedFamilyName, undefined);
  const dev = { ...DEVELOPMENT_IDENTITY, kind: "production", productId: "9N0ABCDEFGHJ" };
  assert.ok(identityProblems(dev, { production: true }).some((p) => p.includes("development identity")));
  assert.ok(identityProblems({ ...dev, kind: "development" }, { production: true }).some((p) => p.includes("not a production identity")));
});

test("placeholders and malformed identity values are refused", () => {
  const bad = [
    { MSSTORE_PACKAGE_NAME: "PLACEHOLDER.FerrumAnvil" },
    { MSSTORE_PACKAGE_NAME: "Ferrum Anvil" },
    { MSSTORE_PUBLISHER: "Ferrum Edge LLC" },
    { MSSTORE_PUBLISHER: "CN=<publisher>" },
    { MSSTORE_PRODUCT_ID: "STORE_PRODUCT_ID" },
    { MSSTORE_PRODUCT_ID: "9n0abcdefghj" },
    { MSSTORE_PUBLISHER_DISPLAY_NAME: " " },
  ];
  for (const override of bad) assert.throws(() => resolve("1.0.0", { production: true, env: { ...STORE_ENV, ...override } }), undefined, JSON.stringify(override));
});

test("a package family name that disagrees with the name and publisher is refused", () => {
  const right = familyName(STORE_ENV.MSSTORE_PACKAGE_NAME, STORE_ENV.MSSTORE_PUBLISHER);
  assert.doesNotThrow(() => resolve("1.0.0", { production: true, env: { ...STORE_ENV, MSSTORE_PACKAGE_FAMILY_NAME: right } }));
  assert.throws(() => resolve("1.0.0", { production: true, env: { ...STORE_ENV, MSSTORE_PACKAGE_FAMILY_NAME: `${STORE_ENV.MSSTORE_PACKAGE_NAME}_0000000000000` } }), /copied wrong/);
});

test("the rendered manifest carries the identity, escaped, and passes its own check", () => {
  for (const info of [resolve("1.0.0", { env: {} }), resolve("3.4.5", { production: true, env: { ...STORE_ENV, MSSTORE_PUBLISHER_DISPLAY_NAME: 'Ferrum Edge "LLC" & Co' } })]) {
    const text = renderManifest(template, info);
    assert.ok(!text.includes("{{"));
    assert.deepEqual(manifestProblems(text, info), []);
    const m = readManifest(text);
    assert.equal(m.publisherDisplayName, info.publisherDisplayName);
    assert.equal(m.version, info.msixVersion);
    assert.equal(m.architecture, "x64");
    assert.equal(m.executable, "FerrumAnvil.exe");
    assert.equal(m.runtimeBehavior, "packagedClassicApp");
    assert.equal(m.trustLevel, "mediumIL");
    assert.equal(m.minVersion, "10.0.19041.0");
    assert.deepEqual(m.capabilities, ["rescap:runFullTrust"]);
  }
});

test("the manifest check catches a different identity, version, capability or dependency", () => {
  const info = resolve("1.0.0", { production: true, env: STORE_ENV });
  const text = renderManifest(template, info);
  assert.ok(manifestProblems(text, { ...info, publisher: "CN=Someone Else" }).some((p) => p.startsWith("publisher")));
  assert.ok(manifestProblems(text, { ...info, version: "1.0.1", msixVersion: "1.0.1.0" }).some((p) => p.startsWith("version")));
  const extraCap = text.replace('<rescap:Capability Name="runFullTrust" />', '<rescap:Capability Name="runFullTrust" />\n    <rescap:Capability Name="broadFileSystemAccess" />');
  assert.ok(manifestProblems(extraCap, info).some((p) => p.includes("capabilities")));
  const dep = text.replace("<Dependencies>", '<Dependencies>\n    <PackageDependency Name="Microsoft.VCLibs.140.00.UWPDesktop" MinVersion="14.0.0.0" Publisher="CN=Microsoft Corporation" />');
  assert.ok(manifestProblems(dep, info).some((p) => p.includes("package dependencies")));
  const twoIds = text.replace("<Properties>", '<Identity Name="x" />\n  <Properties>');
  assert.ok(manifestProblems(twoIds, info).some((p) => p.includes("2 <Identity>")));
});

test("an unknown or empty template key fails the render", () => {
  assert.throws(() => renderManifest("{{NOPE}}", resolve("1.0.0", { env: {} })), /NOPE/);
  assert.throws(() => renderManifest("{{IDENTITY_NAME}}", { ...resolve("1.0.0", { env: {} }), name: "" }), /IDENTITY_NAME/);
});

// ------------------------------------------------------------ evidence.mjs
import { buildEvidence, overall, REQUIRED_TEST_INSTALL, REQUIRED_VALIDATION, withSubmission } from "../../packaging/windows/msix/evidence.mjs";

const packageInfo = {
  version: "1.0.0",
  msix_version: "1.0.0.0",
  architecture: "x64",
  kind: "production",
  file: "FerrumAnvil_1.0.0.0_x64.msix",
  sha256: "ab".repeat(32),
  size: 123,
  signing: "unsigned: the Microsoft Store signs the package after certification",
  identity: { name: "FerrumEdgeLLC.FerrumAnvil", family_name: "FerrumEdgeLLC.FerrumAnvil_abc", product_id: "9N0ABCDEFGHJ" },
  executable_sha256: "cd".repeat(32),
  staged_files: [{ path: "FerrumAnvil.exe" }],
};

test("overall status: a failure wins, not_run is never a pass", () => {
  assert.equal(overall(null), "not_run");
  assert.equal(overall({ a: { status: "pass" }, b: { status: "not_run" } }), "pass");
  assert.equal(overall({ a: { status: "pass" } }, ["a", "b"]), "incomplete");
  assert.equal(overall({ a: { status: "pass" }, b: { status: "not_run" } }, ["a", "b"]), "incomplete");
  assert.equal(overall({ a: { status: "pass" }, b: { status: "pass" }, wack: { status: "not_run" } }, ["a", "b"]), "pass");
  assert.equal(overall({ a: { status: "not_run" } }), "not_run");
  assert.equal(overall({ a: { status: "pass" }, b: { status: "fail" } }), "fail");
});

test("build evidence never claims a Store signature or a later Store state", () => {
  const e = buildEvidence({ packageInfo, validation: { digest: { status: "pass" } }, testInstall: { dev_sign: { status: "pass" }, wack: { status: "not_run" } }, env: {} });
  assert.equal(e.package.signed, false);
  assert.equal(e.msix_development_signing.status, "pass");
  // Only signing ran: not a passed test install, and one digest is not a validation.
  assert.equal(e.msix_test_install.status, "incomplete");
  assert.equal(e.msix_validation.status, "incomplete");
  const pass = (keys) => Object.fromEntries(keys.map((k) => [k, { status: "pass" }]));
  const full = buildEvidence({ packageInfo, validation: pass(REQUIRED_VALIDATION), testInstall: { ...pass(REQUIRED_TEST_INSTALL), wack: { status: "not_run" } }, env: {} });
  assert.deepEqual([full.msix_validation.status, full.msix_test_install.status], ["pass", "pass"]);
  assert.deepEqual([e.store.submission, e.store.certification, e.store.publication], ["not_submitted", "unknown", "unknown"]);
  assert.equal(e.store.store_signature.verified, false);
  assert.match(e.standalone_windows_authenticode, /release-evidence\.json/);
});

test("the Store signature is verified only from a Store install of this exact package", () => {
  const e = buildEvidence({ packageInfo, validation: {}, testInstall: {}, env: {} });
  const record = { submission: "submitted", certification: "unknown", package_sha256: packageInfo.sha256.toUpperCase(), version: packageInfo.version, product_id: packageInfo.identity.product_id };
  const submitted = withSubmission(e, record);
  assert.equal(submitted.store.submission, "submitted");
  assert.equal(submitted.store.publication, "unknown");
  assert.equal(submitted.store.store_signature.verified, false);
  const good = {
    signature_kind: "Store",
    family_name: packageInfo.identity.family_name,
    version: packageInfo.msix_version.replace(/\.0$/, ".7"), // the Store may set the fourth part
    channel: "microsoft-store",
    executable_sha256: packageInfo.executable_sha256.toUpperCase(),
  };
  assert.equal(withSubmission(e, { store_install: good }).store.store_signature.verified, true);
  // A submission record of another package is refused, not merged.
  for (const bad of [{ package_sha256: "11".repeat(32) }, { package_sha256: undefined }, { version: "9.9.9" }, { product_id: "9NOTTHISAPP0" }]) {
    assert.throws(() => withSubmission(e, { ...record, ...bad }), /not of this package/, JSON.stringify(bad));
  }
  // A bare state update of unknown provenance is refused too, as is an unknown shape.
  assert.throws(() => withSubmission(e, { certification: "passed", publication: "published" }), /not of this package/);
  assert.throws(() => withSubmission(e, { ...record, signed: true }), /unknown field/);
  // A development package never gets Store submission state, whatever product a record names.
  const dev = buildEvidence({ packageInfo: { ...packageInfo, kind: "development", identity: { ...packageInfo.identity, product_id: null } }, validation: {}, testInstall: {}, env: {} });
  assert.throws(() => withSubmission(dev, { ...record, publication: "published" }), /development identity/);
  for (const bad of [
    { signature_kind: "Developer" },
    { family_name: "Someone.Else_abc" },
    { version: "0.9.9.0" }, // an older Store release installed
    { channel: "standalone" },
    { executable_sha256: "00".repeat(32) },
    { executable_sha256: undefined },
  ]) {
    const r = withSubmission(e, { store_install: { ...good, ...bad } }).store.store_signature;
    assert.equal(r.verified, false, JSON.stringify(bad));
    assert.ok(r.problems.length > 0);
  }
});
