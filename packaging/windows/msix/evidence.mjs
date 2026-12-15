#!/usr/bin/env node
// Microsoft Store evidence: what is known about one MSIX package, kept apart
// from the GitHub release's release-evidence.json (whose Windows signing is
// the MSI/NSIS installers' Authenticode signature, never the Store's).
//
//   node evidence.mjs build --package-info p.json --validation v.json --test-install t.json --out msstore-evidence.json
//   node evidence.mjs submission --evidence msstore-evidence.json --submission s.json --out msstore-evidence.json
//
// A status is only ever what a step observed: "pass"/"fail" from a check that
// ran, "not_run" for one that did not, and the Store's own states for
// submission, certification and publication. Nothing here infers a later
// state (certified, published, Store-signed) from an earlier one; the Store
// signature is "verified" only from storeInstall evidence recorded by
// verify-store-install.ps1 on a machine that installed Anvil from the Store.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const read = (p) => (p && existsSync(p) ? JSON.parse(readFileSync(p, "utf8").replace(/^﻿/, "")) : null);

/** The checks validate.ps1 and test-install.ps1 must pass; the App Certification Kit (wack) is reported but optional. */
export const REQUIRED_VALIDATION = ["digest", "unpack", "unsigned", "manifest", "contents", "channel", "logos", "imports"];
export const REQUIRED_TEST_INSTALL = ["dev_sign", "install", "launch", "channel_log", "no_standalone_data", "upgrade", "uninstall", "reinstall"];

/**
 * "fail" when a recorded check failed; "not_run" when none ran;
 * "incomplete" when a required check is missing or did not run;
 * "pass" only when every required check passed.
 */
export function overall(results, required = []) {
  const entries = Object.entries(results ?? {});
  const statuses = entries.map(([, r]) => r?.status);
  if (statuses.some((s) => s !== "pass" && s !== "not_run")) return "fail";
  if (!statuses.length || statuses.every((s) => s === "not_run")) return "not_run";
  if (required.some((k) => results[k]?.status !== "pass")) return "incomplete";
  return "pass";
}

export function buildEvidence({ packageInfo, validation, testInstall, env = process.env }) {
  if (!packageInfo) throw new Error("package-info.json is required");
  const run = env.GITHUB_RUN_ID ? `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}` : null;
  return {
    format: "anvil-msstore-evidence",
    version: 1,
    generated_at: new Date().toISOString(),
    product: "Ferrum Anvil",
    channel: "microsoft-store",
    release: { version: packageInfo.version, tag: env.MSSTORE_TAG || null },
    source: { repository: env.GITHUB_REPOSITORY ?? null, commit: packageInfo.commit ?? env.GITHUB_SHA ?? null },
    build_run: run,
    package: {
      file: packageInfo.file,
      sha256: packageInfo.sha256,
      size: packageInfo.size,
      msix_version: packageInfo.msix_version,
      executable_sha256: packageInfo.executable_sha256 ?? null,
      architecture: packageInfo.architecture,
      identity_kind: packageInfo.kind,
      identity: packageInfo.identity,
      signed: false,
      signing: packageInfo.signing,
    },
    msix_build: { status: "pass", detail: `${packageInfo.file}, ${packageInfo.staged_files?.length ?? 0} staged files` },
    msix_validation: { status: overall(validation, REQUIRED_VALIDATION), checks: validation ?? {} },
    msix_development_signing: {
      status: testInstall?.dev_sign?.status ?? "not_run",
      detail: "an ephemeral self-signed certificate signed a copy for the CI test install only; that copy is never uploaded or distributed",
    },
    msix_test_install: { status: overall(testInstall, REQUIRED_TEST_INSTALL), checks: testInstall ?? {} },
    // Owned by the Store; filled in by microsoft-store-publish.yml and verify-store-install.ps1.
    store: {
      product_id: packageInfo.identity?.product_id ?? null,
      submission: "not_submitted",
      certification: "unknown",
      publication: "unknown",
      store_signature: { verified: false, detail: "verified only from a package installed from the Microsoft Store (verify-store-install.ps1)" },
    },
    standalone_windows_authenticode: "not part of this evidence: see release-evidence.json platform_signing.windows of the GitHub release",
  };
}

/** The first three parts of an MSIX version (the Store owns the fourth). */
const release = (v) => String(v ?? "").split(".").slice(0, 3).join(".");

/**
 * Why a Store install (store-install.json) does not show the Store signature
 * of THIS package: it must be Store-signed, of this package family, of this
 * release, and run this package's Store-channel executable.
 */
export function storeInstallProblems(pkg, s) {
  const problems = [];
  if (s.signature_kind !== "Store") problems.push(`Windows reports SignatureKind '${s.signature_kind}', not 'Store'`);
  if (!pkg.identity?.family_name || s.family_name !== pkg.identity.family_name) problems.push(`package family ${s.family_name}, expected ${pkg.identity?.family_name}`);
  if (!pkg.msix_version || release(s.version) !== release(pkg.msix_version)) problems.push(`installed version ${s.version}, expected ${pkg.msix_version}`);
  if (s.channel !== "microsoft-store") problems.push(`installed executable's channel ${s.channel}, expected microsoft-store`);
  if (!pkg.executable_sha256 || String(s.executable_sha256 ?? "").toLowerCase() !== pkg.executable_sha256.toLowerCase()) {
    problems.push(`installed executable sha256 ${s.executable_sha256}, expected ${pkg.executable_sha256}`);
  }
  return problems;
}

/**
 * Why a submission record (submission.json from microsoft-store-publish.yml)
 * is not a record of THIS package: it must name this package's digest,
 * release version and Store product.
 */
export function submissionProblems(evidence, sub) {
  const problems = [];
  const sha = String(sub.package_sha256 ?? "").toLowerCase();
  if (!sha || sha !== String(evidence.package?.sha256 ?? "").toLowerCase()) problems.push(`submission is of package sha256 ${sub.package_sha256}, this evidence is of ${evidence.package?.sha256}`);
  if (sub.version !== evidence.release?.version) problems.push(`submission is of version ${sub.version}, this evidence is of ${evidence.release?.version}`);
  if (evidence.package?.identity_kind !== "production") problems.push(`this package has the ${evidence.package?.identity_kind} identity, which is never submitted`);
  if (!evidence.store?.product_id || sub.product_id !== evidence.store.product_id) problems.push(`submission is for product ${sub.product_id}, this package for ${evidence.store?.product_id}`);
  return problems;
}

/**
 * The evidence with a Store submission recorded (submission.json from
 * microsoft-store-publish.yml) and/or a Store install (store_install, from
 * verify-store-install.ps1). A submission record of another package is
 * refused, not merged.
 */
const SUBMISSION_FIELDS = ["submission", "certification", "publication", "run", "submitted_at", "cli", "product_id", "package_sha256", "version"];

export function withSubmission(evidence, submission) {
  const e = structuredClone(evidence);
  const unknown = Object.keys(submission).filter((k) => !SUBMISSION_FIELDS.includes(k) && !["store_install", "package", "family_name", "commit", "build_run"].includes(k));
  if (unknown.length) throw new Error(`unknown field(s) in the submission record: ${unknown.join(", ")}`);
  // Any Store state or metadata must come with this package's identity; only
  // a bare store_install record (checked on its own below) may omit it.
  if (SUBMISSION_FIELDS.some((k) => submission[k] !== undefined)) {
    const problems = submissionProblems(e, submission);
    if (problems.length) throw new Error(`the submission record is not of this package: ${problems.join("; ")}`);
  }
  e.store = {
    ...e.store,
    product_id: e.store.product_id,
    submission: submission.submission ?? e.store.submission,
    certification: submission.certification ?? e.store.certification,
    publication: submission.publication ?? e.store.publication,
    submission_run: submission.run ?? e.store.submission_run ?? null,
    submitted_at: submission.submitted_at ?? e.store.submitted_at ?? null,
    cli: submission.cli ?? e.store.cli ?? null,
  };
  if (submission.store_install) {
    const s = submission.store_install;
    const problems = storeInstallProblems(e.package, s);
    e.store.store_signature = { verified: problems.length === 0, problems, detail: s.detail ?? null, observed: s };
  }
  return e;
}

function arg(name) {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  try {
    const mode = process.argv[2];
    let out;
    if (mode === "build") out = buildEvidence({ packageInfo: read(arg("--package-info")), validation: read(arg("--validation")), testInstall: read(arg("--test-install")) });
    else if (mode === "submission") out = withSubmission(read(arg("--evidence")), read(arg("--submission")));
    else throw new Error("usage: evidence.mjs build|submission ...");
    writeFileSync(arg("--out"), `${JSON.stringify(out, null, 2)}\n`);
    console.log(`msstore evidence: build ${out.msix_build.status}, validation ${out.msix_validation.status}, test install ${out.msix_test_install.status}, submission ${out.store.submission}, Store signature verified: ${out.store.store_signature.verified}`);
  } catch (e) {
    console.error(`::error::${e.message}`);
    process.exitCode = 1;
  }
}
