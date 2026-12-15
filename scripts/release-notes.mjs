#!/usr/bin/env node
// Write the release notes a GitHub release is published with.
//
//   node scripts/release-notes.mjs --version <x.y.z> --evidence <release-evidence.json> --out <notes.md> [--tag <tag>]
//   node scripts/release-notes.mjs --version <x.y.z> --check
//
// The notes come from the version's CHANGELOG.md section and the release
// evidence: the signing warning (or signing line), the section's lead
// paragraphs as the summary, a security line when the section has a Security
// heading, upgrade notes repeating its Breaking section, and the build line
// with links to the CHANGELOG and the security advisories index.
//
// The release workflow publishes the release with exactly this body, so the
// published body is never a draft placeholder. Draft-only text ("this draft is
// not published", review reminders) is refused here and by the release job.
//
// --check only verifies that CHANGELOG.md has a usable section for --version
// (a summary, only known ### headings, a non-empty Breaking section), so
// preflight fails before anything is built.
import { existsSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

export const UNSIGNED = "unsigned — owner credentials not configured";
export const SIGNED = "signed and verified on the build runner (see targets[].signing)";
export const PARTIAL = "partially signed — see platform_signing and targets[].signing";
// Per-platform signing status in release-evidence.json `platform_signing`.
// Linux packages have no platform code signing, so Linux is "not applicable".
export const PLATFORM_STATUS = ["signed", "unsigned", "partial", "not applicable"];
// release-evidence.json format versions this script reads (release-evidence.mjs writes the last).
export const EVIDENCE_VERSIONS = [1, 2];
const PLATFORM_NAMES = { macos: "macOS", windows: "Windows", linux: "Linux" };
const PLATFORM_OF_OS = { macOS: "macos", Windows: "windows", Linux: "linux" };
const UNSIGNED_EFFECT = { macos: "macOS Gatekeeper will warn", windows: "Windows SmartScreen will warn" };
// Text that marks a draft placeholder body, as a case-insensitive POSIX ERE.
// None of it may reach a release body. This is the only definition: the
// release job (DRAFT_TEXT in release.yml) and docs/release.md grep with
// exactly this pattern, and a test keeps them equal.
export const DRAFT_TEXT = "draft release of|this draft is not published|review the evidence .* before publishing";
const DRAFT_MARKER = new RegExp(DRAFT_TEXT, "i");
// The ### headings a version section may use: Keep a Changelog's and Breaking.
// A heading is matched on its first word, so "Breaking changes" is Breaking.
export const HEADINGS = ["Added", "Changed", "Deprecated", "Removed", "Fixed", "Security", "Breaking"];
const HEADING_PATTERNS = HEADINGS.map((k) => [k, new RegExp(`^${k}\\b`, "i")]);
const headingKind = (h) => HEADING_PATTERNS.find(([, re]) => re.test(h))?.[0];
const LIST_ITEM = /^\s*(?:[-*+]|\d+[.)])\s/;
const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const LINE_BREAK = /\r?\n/;
const VERSION_HEADING_LINE = /^## /;
const SUBHEADING_LINE = /^### /;
// A relative Markdown link target (not a URL with a scheme, an anchor or an absolute path).
const RELATIVE_LINK = /\]\((?![A-Za-z][A-Za-z0-9+.-]*:|[#/])(?:\.\/)?([^()\s]+)\)/g;
const SUMMARY_LEAD = /^([A-Z][A-Za-z ,-]{0,80} release): ([\s\S]*)$/;
const LEADING_LOWERCASE = /^[a-z]/;
const UPDATER_KEY_ID = /^[0-9A-F]{16}$/;
const REPOSITORY_SLUG = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const COMMIT_SHA = /^[0-9a-f]{40}$/;
const HTTPS_URL = /^https:\/\/[^\s()<>[\]]+$/;
const REGEXP_SPECIAL = /[.*+?^${}()|[\]\\]/g;
const escapeRegExp = (s) => s.replace(REGEXP_SPECIAL, "\\$&");

// Blank-line separated Markdown blocks. GitHub keeps line breaks in a release
// body, so hard-wrapped lines are joined; list items stay one per line (with
// their indentation), and an item's wrapped lines are joined into it.
export function blocks(lines) {
  const out = [];
  let current = [];
  for (const line of [...lines, ""]) {
    if (line.trim() === "") {
      if (current.length) out.push(current.join("\n"));
      current = [];
    } else if (LIST_ITEM.test(line)) {
      current.push(line.trimEnd());
    } else if (current.length === 0) {
      current.push(line.trim());
    } else {
      current[current.length - 1] += ` ${line.trim()}`;
    }
  }
  return out;
}

// The `## [version]` section of a Keep a Changelog file: its lead paragraphs,
// its `###` headings, whether it has a Security heading, and the blocks of its
// Breaking section(s).
export function changelogSection(text, version) {
  if (!VERSION.test(version)) throw new Error(`invalid version ${JSON.stringify(version)}`);
  const lines = text.split(LINE_BREAK);
  const heading = new RegExp(`^## \\[${escapeRegExp(version)}\\](?:\\s|$)`);
  const start = lines.findIndex((l) => heading.test(l));
  if (start < 0) throw new Error(`CHANGELOG.md has no "## [${version}]" section`);
  let end = lines.findIndex((l, i) => i > start && VERSION_HEADING_LINE.test(l));
  if (end < 0) end = lines.length;
  const body = lines.slice(start + 1, end);
  const at = body.flatMap((l, i) => (SUBHEADING_LINE.test(l) ? [i] : []));
  const headings = at.map((i) => body[i].slice(4).trim());
  for (const h of headings) {
    if (!headingKind(h)) {
      throw new Error(`CHANGELOG.md section ${version} has an unknown heading "### ${h}" (use ${HEADINGS.join(", ")})`);
    }
  }
  const paragraphs = blocks(at.length ? body.slice(0, at[0]) : body);
  if (paragraphs.length === 0) {
    throw new Error(`CHANGELOG.md section ${version} has no summary paragraph before its first ### heading`);
  }
  const breakingLines = [];
  at.forEach((i, n) => {
    if (headingKind(headings[n]) === "Breaking") breakingLines.push(...body.slice(i + 1, at[n + 1] ?? body.length), "");
  });
  const breaking = blocks(breakingLines);
  if (breaking.length === 0 && headings.some((h) => headingKind(h) === "Breaking")) {
    throw new Error(`CHANGELOG.md section ${version} has an empty Breaking section`);
  }
  const security = headings.some((h) => headingKind(h) === "Security");
  return { paragraphs, headings, security, breaking };
}

// Relative Markdown links in CHANGELOG text resolve against `base` (the
// repository at the tag); a release page would otherwise resolve them wrongly.
export function absoluteLinks(text, base) {
  return text.replace(RELATIVE_LINK, (_, path) => `](${base}/${path})`);
}

// "Compatibility release: Anvil adopts ..." -> "**Compatibility release.** Anvil adopts ..."
export function summaryParagraph(paragraph) {
  const m = SUMMARY_LEAD.exec(paragraph);
  if (!m) return paragraph;
  const rest = m[2].replace(LEADING_LOWERCASE, (c) => c.toUpperCase());
  return `**${m[1]}.** ${rest}`;
}

// The release evidence is data written by an earlier job: read it as JSON and
// check every field the notes use before using it.
export function checkEvidence(evidence, version) {
  if (!evidence || typeof evidence !== "object" || Array.isArray(evidence)) {
    throw new Error("release evidence must be a JSON object");
  }
  // Version 2 adds `platform_signing` and `targets[].signing_applicable`;
  // version 1 (releases up to 0.1.9) has neither and is still read, so the
  // notes of a published release can be regenerated from its evidence.
  if (evidence.format !== "anvil-release-evidence" || !EVIDENCE_VERSIONS.includes(evidence.version)) {
    throw new Error("unsupported release evidence format or version");
  }
  if (evidence.release?.version !== version) {
    throw new Error(`release evidence is for version ${JSON.stringify(evidence.release?.version)}, not ${version}`);
  }
  if (![SIGNED, UNSIGNED, PARTIAL].includes(evidence.signing) || typeof evidence.signed !== "boolean") {
    throw new Error("release evidence signing has an invalid value");
  }
  if (evidence.signed !== (evidence.signing === SIGNED)) {
    throw new Error("release evidence signed and signing disagree");
  }
  const platforms = evidence.platform_signing;
  if (evidence.version === 1 && platforms === undefined) {
    if (evidence.signing === PARTIAL) throw new Error("release evidence partial signing needs platform_signing");
  } else if (
    !platforms ||
    typeof platforms !== "object" ||
    Array.isArray(platforms) ||
    Object.keys(platforms).length === 0 ||
    Object.entries(platforms).some(([k, v]) => !Object.hasOwn(PLATFORM_NAMES, k) || !PLATFORM_STATUS.includes(v))
  ) {
    throw new Error("release evidence platform_signing has an invalid shape");
  }
  // The platform statuses must say what `signing` says.
  const statuses = platforms === undefined ? null : Object.values(platforms).filter((v) => v !== "not applicable");
  const expected = statuses === null ? evidence.signing : statuses.length > 0 && statuses.every((v) => v === "signed") ? SIGNED : statuses.some((v) => v === "signed" || v === "partial") ? PARTIAL : UNSIGNED;
  if (evidence.signing !== expected) {
    throw new Error("release evidence signing and platform_signing disagree");
  }
  // Version 2: the summary must be the one its own targets give, and only
  // Linux targets may have no platform signing.
  if (evidence.version >= 2) {
    const targets = evidence.targets;
    if (
      !Array.isArray(targets) ||
      targets.length === 0 ||
      targets.some(
        (t) =>
          !t ||
          typeof t !== "object" ||
          !Object.hasOwn(PLATFORM_OF_OS, t.os) ||
          typeof t.signed !== "boolean" ||
          t.signing_applicable !== (t.os !== "Linux") ||
          (t.signed && !t.signing_applicable),
      )
    ) {
      throw new Error("release evidence targets have an invalid signing record");
    }
    const summary = signingSummary(targets);
    const same = (a, b) => JSON.stringify(Object.entries(a).sort()) === JSON.stringify(Object.entries(b).sort());
    if (summary.signed !== evidence.signed || summary.signing !== evidence.signing || !same(summary.platform_signing, platforms)) {
      throw new Error("release evidence platform_signing disagrees with its targets");
    }
  }
  const updater = evidence.updater;
  if (!updater || typeof updater !== "object" || Array.isArray(updater)) {
    throw new Error("release evidence updater must be an object");
  }
  if (
    typeof updater.signed !== "boolean" ||
    !(updater.key_id === null || (typeof updater.key_id === "string" && UPDATER_KEY_ID.test(updater.key_id))) ||
    (updater.signed && updater.key_id === null)
  ) {
    throw new Error("release evidence updater has an invalid shape");
  }
  const repository = evidence.source?.repository;
  if (typeof repository !== "string" || !REPOSITORY_SLUG.test(repository)) {
    throw new Error("release evidence source.repository is missing or invalid");
  }
  const commit = evidence.source?.commit;
  if (typeof commit !== "string" || !COMMIT_SHA.test(commit)) {
    throw new Error("release evidence source.commit is missing or invalid");
  }
  const runId = evidence.build?.run_id;
  if (!Number.isSafeInteger(runId) || runId <= 0) {
    throw new Error("release evidence build.run_id is missing or invalid");
  }
  const runUrl = evidence.build?.run_url;
  if (typeof runUrl !== "string" || !runUrl.endsWith(`/${repository}/actions/runs/${runId}`) || !HTTPS_URL.test(runUrl)) {
    throw new Error("release evidence build.run_url is missing or invalid");
  }
  return { repository, commit, runId, runUrl, server: runUrl.slice(0, -`/${repository}/actions/runs/${runId}`.length) };
}

// The signing summary of a set of build targets (release-evidence.json
// targets: `os`, `signed`, `signing_applicable`): `signed` is true only when
// every target that has platform code signing (macOS, Windows) is signed and
// verified, and at least one exists; Linux never counts as signed or unsigned.
/** Workflows a tagged release needs a successful run of on its commit
 * (docs/release.md, "Cutting a release", step 1). */
export const REQUIRED_RUNS = ["CI", "Desktop E2E", "Lab"];

/** Events whose run tests a merge commit, not the listed head commit. */
const MERGE_EVENTS = new Set(["pull_request", "pull_request_target", "merge_group"]);

/** The required workflows with no `completed`/`success` run of the release
 * commit itself among `runs` (the Actions runs whose head is the release
 * commit, as release.yml lists them). A skipped, failed, cancelled or
 * still-running run does not count, nor does a pull request run, which
 * tested a merge of that head into its base. */
export function missingRequiredRuns(runs) {
  const list = Array.isArray(runs) ? runs : [];
  return REQUIRED_RUNS.filter(
    (wf) => !list.some((r) => r?.workflow === wf && r.status === "completed" && r.conclusion === "success" && !MERGE_EVENTS.has(r.event)),
  );
}

export function signingSummary(targets) {
  const groups = {};
  for (const t of targets) {
    const platform = PLATFORM_OF_OS[t.os];
    if (!platform) throw new Error(`unknown build OS ${JSON.stringify(t.os)}`);
    (groups[platform] ??= []).push(t);
  }
  const platform_signing = {};
  for (const [platform, ts] of Object.entries(groups)) {
    const applicable = ts.filter((t) => t.signing_applicable);
    platform_signing[platform] =
      applicable.length === 0 ? "not applicable" : applicable.every((t) => t.signed) ? "signed" : applicable.some((t) => t.signed) ? "partial" : "unsigned";
  }
  const applicable = targets.filter((t) => t.signing_applicable);
  const signed = applicable.length > 0 && applicable.every((t) => t.signed);
  const signing = signed ? SIGNED : targets.some((t) => t.signed) ? PARTIAL : UNSIGNED;
  return { signed, signing, platform_signing };
}

export function assertNoDraftText(body) {
  const m = DRAFT_MARKER.exec(body);
  if (m) throw new Error(`release notes contain draft-only text (${JSON.stringify(m[0])})`);
}

export function releaseNotes({ changelog, version, tag, evidence }) {
  const expectedTag = `anvil-v${version}`;
  if (tag && tag !== expectedTag) throw new Error(`tag ${tag} does not match version ${version} (expected ${expectedTag})`);
  const section = changelogSection(changelog, version);
  const { repository, commit, runId, runUrl, server } = checkEvidence(evidence, version);
  const repoUrl = `${server}/${repository}`;
  const changelogUrl = `${repoUrl}/blob/${expectedTag}/CHANGELOG.md`;
  const advisoriesUrl = `${repoUrl}/security/advisories`;
  const updater = evidence.updater.signed
    ? `In-app updates *are* signed and verified (minisign key \`${evidence.updater.key_id}\`).`
    : "In-app updates are not signed for this release: the app links to this release page instead.";

  const out = [];
  // Version 1 evidence (no platform_signing) keeps the wording those
  // releases were published with.
  const platforms = evidence.platform_signing ?? {};
  const legacy = evidence.platform_signing === undefined;
  const named = (status) => Object.keys(PLATFORM_NAMES).filter((p) => platforms[p] === status);
  const list = (ps) => ps.map((p) => PLATFORM_NAMES[p]).join(" and ");
  const linux = platforms.linux === "not applicable" ? " Linux packages (`.deb`, `.rpm`, AppImage) have no platform code signing." : "";
  if (evidence.signed && legacy) {
    out.push(`**Signing:** the installers are code-signed and verified on the build runner. Verify downloads with \`SHA256SUMS\`. ${updater}`, "");
  } else if (evidence.signed) {
    out.push(`**Signing:** the ${list(named("signed"))} installers are code-signed and verified on the build runner.${linux} Verify downloads with \`SHA256SUMS\`. ${updater}`, "");
  } else if (evidence.signing === UNSIGNED) {
    out.push(
      "> [!WARNING]",
      `> **Unsigned installers.** The installers are not code-signed yet (no Apple Developer ID or Windows certificate): macOS Gatekeeper and Windows SmartScreen will warn. Verify downloads with \`SHA256SUMS\` before running them. ${updater}`,
      "",
    );
  } else {
    // Some platforms signed, some not: say which, per platform.
    const signedPart = named("signed").length ? ` Code-signed and verified on the build runner: ${list(named("signed"))}.` : "";
    const partialPart = named("partial").length ? ` Only some ${list(named("partial"))} installers are code-signed (see \`release-evidence.json\`).` : "";
    const unsigned = named("unsigned");
    const unsignedPart = unsigned.length ? ` Not code-signed: ${list(unsigned)} (${unsigned.map((p) => UNSIGNED_EFFECT[p]).join("; ")}).` : "";
    out.push(
      "> [!WARNING]",
      `> **Unsigned installers.** Not every installer is code-signed.${signedPart}${partialPart}${unsignedPart}${linux} Verify downloads with \`SHA256SUMS\` before running them. ${updater}`,
      "",
    );
  }
  const link = (text) => absoluteLinks(text, `${repoUrl}/blob/${expectedTag}`);
  section.paragraphs.forEach((p, i) => out.push(link(i === 0 ? summaryParagraph(p) : p), ""));
  if (section.security) {
    out.push(`**Security:** this release fixes security issues present in earlier releases; upgrading is recommended. See the Security section of the [CHANGELOG](${changelogUrl}) and the [security advisories](${advisoriesUrl}).`, "");
  }
  // A summary may say "read the Breaking section below": the upgrade notes
  // repeat that section, so the body has it below the summary too.
  if (section.breaking.length) {
    out.push(`**Upgrade notes:** this release has breaking changes; read them before upgrading. From the Breaking section of the [CHANGELOG](${changelogUrl}):`, "");
    for (const b of section.breaking) out.push(link(b), "");
  } else {
    out.push("**Upgrade notes:** the CHANGELOG lists no breaking changes for this release.", "");
  }
  out.push(
    `Built from \`${commit}\` by [run ${runId}](${runUrl}). \`release-evidence.json\` ties every artifact to its hash, platform, release check, SBOM, license report, compatibility catalog and test runs. See the [CHANGELOG](${changelogUrl}) for the full list and the [security advisories](${advisoriesUrl}) for published advisories.`,
    "",
  );
  const body = out.join("\n");
  assertNoDraftText(body);
  return body;
}

function main() {
  const arg = (name) => {
    const i = process.argv.indexOf(name);
    return i >= 0 ? process.argv[i + 1] : undefined;
  };
  const usage = "usage: release-notes.mjs --version <x.y.z> (--check | --evidence <release-evidence.json> --out <notes.md> [--tag <tag>])";
  const version = arg("--version");
  if (!version) {
    console.error(usage);
    process.exit(2);
  }
  const changelog = readFileSync(join(root, "CHANGELOG.md"), "utf8");
  if (process.argv.includes("--check")) {
    const section = changelogSection(changelog, version);
    console.log(`CHANGELOG.md ${version}: ${section.paragraphs.length} summary paragraph(s), ${section.breaking.length} Breaking block(s), headings: ${section.headings.join(", ") || "none"}`);
    return;
  }
  const evidencePath = arg("--evidence");
  const outPath = arg("--out");
  if (!evidencePath || !outPath) {
    console.error(usage);
    process.exit(2);
  }
  if (!existsSync(evidencePath) || !lstatSync(evidencePath).isFile()) throw new Error("release evidence must be a regular file");
  const evidence = JSON.parse(readFileSync(evidencePath, "utf8"));
  const body = releaseNotes({ changelog, version, tag: arg("--tag") || undefined, evidence });
  mkdirSync(dirname(resolve(outPath)), { recursive: true });
  writeFileSync(outPath, body);
  console.log(body);
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) main();
