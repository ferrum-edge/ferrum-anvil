#!/usr/bin/env node
// Microsoft Store MSIX: version mapping, package identity, manifest rendering
// and manifest checks. Pure Node (no dependencies) so the same rules run on
// the Windows packaging job, on the Linux publishing job and in local tests
// (scripts/tests/msix.test.mjs). See docs/microsoft-store.md.
//
//   node msix.mjs resolve --version 1.2.3 [--production]   -> identity JSON (stdout)
//   node msix.mjs render --info info.json --template AppxManifest.xml.template --out AppxManifest.xml
//   node msix.mjs check-manifest --info info.json --manifest AppxManifest.xml
//   node msix.mjs family-name --name N --publisher P
//
// `resolve` reads the Store identity from MSSTORE_PACKAGE_NAME,
// MSSTORE_PUBLISHER, MSSTORE_PUBLISHER_DISPLAY_NAME and, optionally,
// MSSTORE_PRODUCT_ID, MSSTORE_DISPLAY_NAME (the name reserved in Partner
// Center, when it is not "Ferrum Anvil") and MSSTORE_PACKAGE_FAMILY_NAME (GitHub variables; none
// of them is a credential). With --production all of them except the family
// name must be set and valid; without it, a run that has none of them gets
// the development identity below, which the publishing workflow refuses.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

/** A package identity only for local and CI test installs. Never submitted. */
export const DEVELOPMENT_IDENTITY = Object.freeze({
  kind: "development",
  name: "FerrumEdge.FerrumAnvil.Development",
  publisher: "CN=Ferrum Anvil Development Build",
  publisherDisplayName: "Ferrum Edge LLC (development build)",
  displayName: "Ferrum Anvil (development build)",
  productId: null,
});

/** Shown in the Start menu and the Store; the listing's own name is set in Partner Center. */
export const DISPLAY_NAME = "Ferrum Anvil";
/** The executable's name inside the package. */
export const EXECUTABLE = "FerrumAnvil.exe";
/** The only architecture packaged and validated so far (ARM64 is not claimed). */
export const ARCHITECTURE = "x64";
/** The one capability the package declares: a packaged full-trust desktop app. */
export const CAPABILITIES = Object.freeze(["rescap:runFullTrust"]);

const STABLE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

/**
 * The MSIX package version of a stable Anvil release: `X.Y.Z` -> `X.Y.Z.0`.
 * The Store reserves the fourth part (it must be 0), every part is at most
 * 65535 and the first cannot be 0. Prereleases and build metadata are refused:
 * only stable releases go to the Store.
 */
export function msixVersion(version) {
  const m = STABLE.exec(String(version ?? "").trim());
  if (!m) throw new Error(`'${version}' is not a stable release version (X.Y.Z, no prerelease or build metadata); only stable releases are packaged for the Microsoft Store`);
  const parts = m.slice(1, 4).map(Number);
  if (parts.some((p) => p > 65535)) throw new Error(`version ${version} has a part above 65535, which MSIX does not allow`);
  if (parts[0] === 0) throw new Error(`version ${version} starts with 0; the Microsoft Store does not accept a package version whose first part is 0`);
  return `${parts.join(".")}.0`;
}

/** -1, 0 or 1, comparing two dotted numeric versions part by part. */
export function compareVersions(a, b) {
  const pa = String(a).split(".").map(Number);
  const pb = String(b).split(".").map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}

/**
 * The 13-character publisher ID Windows derives from the Publisher string:
 * SHA-256 over its UTF-16LE bytes, the first 64 bits, in Crockford base32
 * (lower case, the last group padded with a zero bit).
 */
export function publisherId(publisher) {
  const hash = createHash("sha256").update(Buffer.from(publisher, "utf16le")).digest();
  let bits = "";
  for (const byte of hash.subarray(0, 8)) bits += byte.toString(2).padStart(8, "0");
  bits += "0";
  const alphabet = "0123456789abcdefghjkmnpqrstvwxyz";
  let out = "";
  for (let i = 0; i < 65; i += 5) out += alphabet[parseInt(bits.slice(i, i + 5), 2)];
  return out;
}

/** The package family name: `<Name>_<publisher ID>`. */
export function familyName(name, publisher) {
  return `${name}_${publisherId(publisher)}`;
}

const PLACEHOLDER = /placeholder|example|changeme|todo|xxxx|<|>|\{\{/i;

/** Problems with an identity (empty when it is usable); `production` adds the Store-only rules. */
export function identityProblems(id, { production = false } = {}) {
  const problems = [];
  const name = id?.name ?? "";
  const publisher = id?.publisher ?? "";
  if (!/^[A-Za-z0-9.-]{3,50}$/.test(name)) problems.push(`package name '${name}' must be 3 to 50 letters, digits, periods or hyphens (Partner Center: Package/Identity/Name)`);
  if (!/^CN=[^,=]+(,\s*[A-Za-z]+=[^,=]+)*$/.test(publisher) || publisher.length > 8192) problems.push(`publisher '${publisher}' is not a distinguished name starting with CN= (Partner Center: Package/Identity/Publisher)`);
  if (id?.displayName != null && (!id.displayName.trim() || id.displayName.length > 256)) problems.push("display name must be 1 to 256 characters (the app name reserved in Partner Center)");
  if (!id?.publisherDisplayName?.trim() || id.publisherDisplayName.length > 256) problems.push("publisher display name must be 1 to 256 characters (Partner Center: Package/Properties/PublisherDisplayName)");
  if (id?.productId != null && !/^9[0-9A-Z]{11}$/.test(id.productId)) problems.push(`Store product ID '${id.productId}' must be 12 characters starting with 9 (Partner Center: Product identity → Store ID)`);
  if (id?.expectedFamilyName && id.expectedFamilyName !== familyName(name, publisher)) {
    problems.push(`MSSTORE_PACKAGE_FAMILY_NAME '${id.expectedFamilyName}' does not match the name and publisher, which give '${familyName(name, publisher)}': one of the three was copied wrong`);
  }
  if (production) {
    if (id?.kind !== "production") problems.push("the identity is not a production identity");
    if (name === DEVELOPMENT_IDENTITY.name || publisher === DEVELOPMENT_IDENTITY.publisher) problems.push("the development identity cannot be used for a Store submission");
    for (const [field, value] of [["package name", name], ["publisher", publisher], ["publisher display name", id?.publisherDisplayName ?? ""], ["display name", id?.displayName ?? ""]]) {
      if (PLACEHOLDER.test(value)) problems.push(`${field} '${value}' looks like a placeholder`);
    }
    if (!id?.productId) problems.push("MSSTORE_PRODUCT_ID is not set");
  }
  return problems;
}

/** The identity of a build of `version`: the Store's from the environment, or the development one. */
export function resolve(version, { production = false, env = process.env } = {}) {
  const v = (k) => (env[k] ?? "").trim() || null;
  const anySet = ["MSSTORE_PACKAGE_NAME", "MSSTORE_PUBLISHER", "MSSTORE_PUBLISHER_DISPLAY_NAME", "MSSTORE_PRODUCT_ID"].some((k) => v(k));
  let identity;
  if (anySet || production) {
    identity = {
      kind: "production",
      name: v("MSSTORE_PACKAGE_NAME") ?? "",
      publisher: v("MSSTORE_PUBLISHER") ?? "",
      publisherDisplayName: v("MSSTORE_PUBLISHER_DISPLAY_NAME") ?? "",
      // The manifest's DisplayName must be a name reserved for the product.
      displayName: v("MSSTORE_DISPLAY_NAME") ?? DISPLAY_NAME,
      productId: v("MSSTORE_PRODUCT_ID"),
      expectedFamilyName: v("MSSTORE_PACKAGE_FAMILY_NAME"),
    };
    const problems = identityProblems(identity, { production: true });
    if (problems.length) throw new Error(`Microsoft Store identity:\n- ${problems.join("\n- ")}`);
  } else {
    identity = { ...DEVELOPMENT_IDENTITY };
  }
  const { expectedFamilyName: _, ...rest } = identity;
  return {
    ...rest,
    version: String(version).trim(),
    msixVersion: msixVersion(version),
    architecture: ARCHITECTURE,
    executable: EXECUTABLE,
    familyName: familyName(identity.name, identity.publisher),
  };
}

const xml = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");

/** The manifest from its template: every `{{KEY}}` filled, XML-escaped; an unknown key is an error. */
export function renderManifest(template, info) {
  const values = {
    IDENTITY_NAME: info.name,
    IDENTITY_PUBLISHER: info.publisher,
    MSIX_VERSION: info.msixVersion,
    ARCHITECTURE: info.architecture,
    DISPLAY_NAME: info.displayName,
    PUBLISHER_DISPLAY_NAME: info.publisherDisplayName,
    EXECUTABLE: info.executable,
  };
  const out = template.replace(/\{\{([A-Z_]+)\}\}/g, (_, key) => {
    if (!(key in values) || values[key] == null || values[key] === "") throw new Error(`manifest template key {{${key}}} has no value`);
    return xml(values[key]);
  });
  if (out.includes("{{")) throw new Error("manifest template has an unfilled placeholder");
  return out;
}

const unxml = (s) => s.replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");

function attrs(tag) {
  const out = {};
  for (const m of tag.matchAll(/([A-Za-z0-9:]+)\s*=\s*"([^"]*)"/g)) out[m[1]] = unxml(m[2]);
  return out;
}

/** The fields of a built AppxManifest.xml that identify and describe the package. */
export function readManifest(text) {
  const one = (re, what) => {
    const all = [...text.matchAll(re)];
    if (all.length !== 1) throw new Error(`AppxManifest.xml has ${all.length} ${what} elements, expected 1`);
    return all[0];
  };
  const identity = attrs(one(/<Identity\b[^>]*>/g, "<Identity>")[0]);
  const application = attrs(one(/<Application\b[^>]*>/g, "<Application>")[0]);
  const family = attrs(one(/<TargetDeviceFamily\b[^>]*>/g, "<TargetDeviceFamily>")[0]);
  const text1 = (tag) => unxml(one(new RegExp(`<${tag}>([^<]*)</${tag}>`, "g"), `<${tag}>`)[1]);
  const caps = [...text.matchAll(/<((?:[A-Za-z0-9]+:)?(?:Device)?Capability)\b[^>]*\bName="([^"]+)"/g)].map((m) => {
    const prefix = m[1].includes(":") ? `${m[1].split(":")[0]}:` : "";
    return `${prefix}${m[2]}`;
  });
  return {
    name: identity.Name,
    publisher: identity.Publisher,
    version: identity.Version,
    architecture: identity.ProcessorArchitecture,
    displayName: text1("DisplayName"),
    publisherDisplayName: text1("PublisherDisplayName"),
    executable: application.Executable,
    runtimeBehavior: application["uap10:RuntimeBehavior"],
    trustLevel: application["uap10:TrustLevel"],
    deviceFamily: family.Name,
    minVersion: family.MinVersion,
    capabilities: caps.sort(),
    packageDependencies: [...text.matchAll(/<PackageDependency\b[^>]*>/g)].map((m) => attrs(m[0]).Name),
  };
}

/** Differences between a built manifest and the identity the build resolved (empty when they agree). */
export function manifestProblems(text, info) {
  let m;
  try {
    m = readManifest(text);
  } catch (e) {
    return [e.message];
  }
  const want = {
    name: info.name,
    publisher: info.publisher,
    version: info.msixVersion,
    architecture: info.architecture,
    displayName: info.displayName,
    publisherDisplayName: info.publisherDisplayName,
    executable: info.executable,
    runtimeBehavior: "packagedClassicApp",
    trustLevel: "mediumIL",
    deviceFamily: "Windows.Desktop",
  };
  const problems = Object.entries(want)
    .filter(([k, v]) => m[k] !== v)
    .map(([k, v]) => `${k} is '${m[k]}', expected '${v}'`);
  if (JSON.stringify(m.capabilities) !== JSON.stringify([...CAPABILITIES].sort())) problems.push(`capabilities are [${m.capabilities}], expected exactly [${CAPABILITIES}]`);
  if (m.packageDependencies.length) problems.push(`unexpected package dependencies: ${m.packageDependencies.join(", ")}`);
  if (msixVersion(info.version) !== m.version) problems.push(`package version ${m.version} is not the mapping of ${info.version}`);
  return problems;
}

function args(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--production") out.production = true;
    else if (a.startsWith("--")) out[a.slice(2)] = argv[++i];
    else out._.push(a);
  }
  return out;
}

function main(argv) {
  const a = args(argv);
  const need = (k) => {
    if (!a[k]) throw new Error(`--${k} is required`);
    return a[k];
  };
  switch (a._[0]) {
    case "resolve":
      process.stdout.write(`${JSON.stringify(resolve(need("version"), { production: !!a.production }), null, 2)}\n`);
      return 0;
    case "render": {
      const info = JSON.parse(readFileSync(need("info"), "utf8"));
      writeFileSync(need("out"), renderManifest(readFileSync(need("template"), "utf8"), info));
      return 0;
    }
    case "check-manifest": {
      const info = JSON.parse(readFileSync(need("info"), "utf8"));
      const problems = manifestProblems(readFileSync(need("manifest"), "utf8"), info);
      if (info.kind === "production") problems.push(...identityProblems({ ...info, kind: "production" }, { production: true }));
      for (const p of problems) console.error(`::error::${p}`);
      if (!problems.length) console.log(`ok: ${info.name} ${info.msixVersion} ${info.architecture} (${info.kind}), family ${info.familyName}`);
      return problems.length ? 1 : 0;
    }
    case "family-name":
      console.log(familyName(need("name"), need("publisher")));
      return 0;
    default:
      console.error("usage: msix.mjs resolve|render|check-manifest|family-name ...");
      return 2;
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (e) {
    console.error(`::error::${e.message.replace(/\n/g, "%0A")}`);
    process.exitCode = 1;
  }
}
