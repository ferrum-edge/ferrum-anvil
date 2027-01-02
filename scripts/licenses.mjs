#!/usr/bin/env node
// Third-party license inventory for the shipped Ferrum Anvil artifacts.
//
//   node scripts/licenses.mjs                 regenerate THIRD_PARTY_LICENSES.md
//   node scripts/licenses.mjs --check         fail if it is stale, a license is not allowed or a license text is missing
//   node scripts/licenses.mjs --json <file>   also write a machine-readable report (release evidence)
//
// It also keeps the LICENSE in each published crate equal to the repository's: a
// package cannot reach outside its directory, and a symbolic link becomes a text
// file holding its path in a checkout without symlinks (the default on Windows).
//
// Scope: Rust crates reachable through normal/build edges from the shipped
// packages (anvil-desktop with its default = release feature set, and the
// `anvil` CLI) on every shipped target platform (deny.toml `[graph] targets`,
// which `cargo deny` checks too), plus the npm production dependencies
// bundled into the desktop UI. Dev/test-only dependencies (including the
// E2E-only WebDriver plugin, which is behind the non-default `e2e` feature)
// are excluded because they are not distributed.
//
// License policy is read from deny.toml ([licenses] allow + exceptions) so the
// crate check here and `cargo deny check licenses` cannot drift apart; npm
// packages are held to the same allowlist.
//
// License texts: installers and CLI archives ship only the generated file, so it
// reproduces every license, copyright and notice file of each package (crates
// from the cargo registry or vendor/, npm packages from the tarballs that
// package-lock.json pins by hash). Where a package offers a choice ("A OR B"),
// every text that it ships is kept. The texts must cover the declared license:
// at least one side of each OR and both sides of each AND, by licenses that the
// policy allows, and at least one of them from the package itself and not only
// from code bundled in it. A package that falls short fails the run until
// scripts/third-party-texts/index.json names the reviewed texts for that exact
// version; a copyright line is never made up. Some notices are only comments in
// source files (code copied from another project): those that state license terms
// are collected too, and index.json adds the few that only refer to a license.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(root, "THIRD_PARTY_LICENSES.md");
const TEXTS = join(root, "scripts/third-party-texts");
const SHIPPED = ["anvil-desktop", "ferrum-anvil-cli"];
const PATH_SEPARATOR = /[\\/]/;
/** A third-party crate vendored under vendor/ (a path package that is not Anvil's). */
const isVendored = (p) => !p.source && relative(join(root, "vendor"), p.manifest_path).split(PATH_SEPARATOR)[0] !== "..";
// The `g` patterns below are used only with matchAll/match/replace, which reset or ignore lastIndex.
const LICENSES_TABLE = /^\[licenses\]\s*$/m;
const GRAPH_TABLE = /^\[graph\]\s*$/m;
const NEXT_TABLE = /^\[(?!\[)[^\]]+\]\s*$/m;
const ALLOW_LIST = /^allow\s*=\s*\[([\s\S]*?)\]/m;
const TARGETS_LIST = /^targets\s*=\s*\[([\s\S]*?)\]/m;
const QUOTED = /"([^"]+)"/g;
const EXCEPTION = /\{\s*allow\s*=\s*\[([^\]]*)\]\s*,\s*crate\s*=\s*"([^"]+)"[^}]*\}/g;
const SLASH = /\//g;
const SPDX_TOKEN = /\(|\)|[^\s()]+/g;
const SPDX_WORD = /^(?:\(|\)|AND|OR)$/;
const WITH = /\s+WITH\s+/g;
const NOTICE_FILE = /(?:^|-)NOTICES?(?:[.-]|$)/i;
/** Files at the top of a package that are about code of others. */
const OTHERS_FILE = /^NOTICE|THIRD[-_ ]?PARTY/i;
/** License, copyright and notice files by name, without source code such as `copying.rs`. */
const TEXT_FILE = /^(?:UN)?LICEN[SC]E|^COPYING|^COPYRIGHT|^NOTICE|^THIRD[-_ ]?PARTY/i;
const CODE_FILE = /\.(?:rs|c|cc|cpp|h|hpp|js|mjs|cjs|ts|py|go|pl|sh|json|toml|ya?ml|lock|snap|png|svg)$/i;
/** The directory of the REUSE convention: every file in it is a license text. */
const TEXT_DIR = /(?:^|\/)LICENSES\/[^/]+$/;
const SKIPPED_DIR = /^(?:\..*|target|node_modules)$/;
const SOURCE_FILE = /\.(?:rs|c|cc|cpp|h|hpp|m|mm|s|asm|inc|js|mjs|cjs|ts)$/i;
/** Directories whose source code is not compiled into a dependent. */
const TEST_DIR = /^(?:tests?|examples?|benches|fuzz|docs?|testdata)$/i;
/** A block comment, or line comments (`//`, `#`, `;`) on consecutive lines. `#include` and `#[allow]` are code. */
const COMMENT = /\/\*[\s\S]*?\*\/|(?:^[ \t]*(?:\/\/|#(?![a-z!\[])|;).*(?:\r?\n|$))+/gm;
const BLOCK_ENDS = /^\/\*+|\*+\/$/g;
const COMMENT_LINE = /^[ \t]*(?:\/\/+!?|#+|;+|\*+(?!\*))?[ \t]?/gm;
/** Words of a license grant or its conditions, over a line break and its comment mark too. */
const TERMS = /permission is hereby granted|permission to (?:use,? )?copy|redistribution and use in source|altered source versions/i;
/** Words of the disclaimers that end a license. Documentation can say `as is` too, in single backticks. */
const DISCLAIMER = /(?:["“”']|``)as[- ]is\b|without (?:any )?(?:express(?:ed)? or implied )?warrant|warrant(?:y|ies)[^.]{0,80}disclaimed|disclaims? (?:all|any)\b[^.]{0,40}warrant|in no event (?:shall|will)|not be (?:held )?liable|dealings in the software|such damage|performance of this software/i;
const COPYRIGHT = /copyright|\(c\)|©/i;
/** The same in undecoded bytes, to skip most files quickly. */
const COPYRIGHT_BYTES = /copyright|\(c\)|\xa9/i;
const LINE_END = /[ \t]*(?:\r\n?|\n)/g;
const OUTER_BLANK = /^\n+|\s+$/g;
const SPACES = /\s+/g;
/** Comment marks at the start of a line, in a license copied from a source file. */
const COMMENT_MARK = /^[ \t]*(?:\/\/+|#+|\*+|>+)(?=\s|$)/gm;
const BACKTICKS = /`{3,}/g;
const NODE_MODULES_PREFIX = /^.*node_modules\//;
const args = process.argv.slice(2);
const check = args.includes("--check");
const jsonAt = args.indexOf("--json");
const jsonOut = jsonAt >= 0 ? args[jsonAt + 1] : null;
/** Name order that does not depend on the machine's locale. */
const compare = new Intl.Collator("en").compare;
const compareVersions = new Intl.Collator("en", { numeric: true }).compare;

// ---------------------------------------------------------------- policy
function policy() {
  const toml = readFileSync(join(root, "deny.toml"), "utf8");
  const section = toml.split(LICENSES_TABLE)[1]?.split(NEXT_TABLE)[0];
  if (!section) throw new Error("deny.toml has no [licenses] section");
  const allowBlock = section.match(ALLOW_LIST);
  if (!allowBlock) throw new Error("deny.toml [licenses] has no allow list");
  const allow = new Set([...allowBlock[1].matchAll(QUOTED)].map((m) => m[1]));
  const exceptions = new Map();
  for (const m of section.matchAll(EXCEPTION)) {
    exceptions.set(m[2], new Set([...m[1].matchAll(QUOTED)].map((x) => x[1])));
  }
  return { allow, exceptions };
}

// Small SPDX expression evaluator: AND binds tighter than OR, parentheses
// group, legacy "/" means OR, and "X WITH Y" must be allowed verbatim (deny.toml
// lists it that way). Anything it cannot parse or satisfy is reported, never
// silently accepted.
function satisfied(expr, allowed) {
  if (!expr) return false;
  const tokens = expr.replace(SLASH, " OR ").match(SPDX_TOKEN) ?? [];
  let i = 0;
  const peek = () => tokens[i];
  const factor = () => {
    if (peek() === "(") {
      i++;
      const v = or();
      if (tokens[i++] !== ")") throw new Error(`unbalanced SPDX expression: ${expr}`);
      return v;
    }
    let id = tokens[i++];
    if (!id || id === "AND" || id === "OR" || id === ")") throw new Error(`bad SPDX expression: ${expr}`);
    if (peek() === "WITH") {
      i++;
      id = `${id} WITH ${tokens[i++]}`;
    }
    return allowed.has(id);
  };
  const and = () => {
    let v = factor();
    while (peek() === "AND") {
      i++;
      v = factor() && v;
    }
    return v;
  };
  const or = () => {
    let v = and();
    while (peek() === "OR") {
      i++;
      v = and() || v;
    }
    return v;
  };
  try {
    const v = or();
    return i === tokens.length && v;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- license texts
/** UTF-8 (or Latin-1) text with LF line ends, no byte order mark, no trailing spaces and no outer blank lines. */
function normalized(bytes) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    text = new TextDecoder("latin1").decode(bytes);
  }
  return text.replace(LINE_END, "\n").replace(OUTER_BLANK, "");
}

/** The license, copyright and notice files of an unpacked package: `/`-separated paths, its own first, then those of bundled code. */
function textFiles(dir) {
  const found = [];
  const walk = (prefix) => {
    for (const e of readdirSync(join(dir, prefix), { withFileTypes: true })) {
      const path = prefix + e.name;
      if (e.isDirectory()) {
        if (!SKIPPED_DIR.test(e.name)) walk(`${path}/`);
      } else if ((TEXT_FILE.test(e.name) || TEXT_DIR.test(path)) && !CODE_FILE.test(e.name)) {
        found.push(path);
      }
    }
  };
  walk("");
  const depth = (p) => p.split("/").length;
  return found
    .sort((a, b) => depth(a) - depth(b) || (a < b ? -1 : 1))
    .map((file) => ({ file, text: normalized(readFileSync(join(dir, file))) }))
    .filter((t) => t.text);
}

/** The source files of a package, without tests and examples. */
function sourceFiles(dir, prefix = "") {
  return readdirSync(join(dir, prefix), { withFileTypes: true }).flatMap((e) => {
    if (e.isDirectory()) return SKIPPED_DIR.test(e.name) || TEST_DIR.test(e.name) ? [] : sourceFiles(dir, `${prefix}${e.name}/`);
    return SOURCE_FILE.test(e.name) ? [prefix + e.name] : [];
  });
}

/** The comments of a source file, in groups with only blank space between them, as text. */
function commentGroups(code) {
  const groups = [];
  let end = -1;
  for (const m of code.matchAll(COMMENT)) {
    const text = m[0].replace(BLOCK_ENDS, "").replace(COMMENT_LINE, "").replace(LINE_END, "\n").replace(OUTER_BLANK, "");
    if (end < 0 || code.slice(end, m.index).trim()) groups.push([]);
    groups.at(-1).push(text);
    end = m.index + m[0].length;
  }
  return groups;
}

/** The license notices in a group of comments: license terms, with the copyright lines before them if they have none, and the rest of the license after them. */
function noticesIn(group) {
  const terms = group.map((text) => TERMS.test(text.replace(SPACES, " ")));
  const notices = [];
  for (let at = 0; at < group.length; at++) {
    if (!terms[at]) continue;
    let from = at;
    if (!COPYRIGHT.test(group[at])) for (let i = at - 1; i >= 0 && !terms[i]; i--) if (COPYRIGHT.test(group[i])) from = i;
    let to = at;
    // A license can have more than one disclaimer: the last one before the next notice ends it.
    for (let i = at + 1; i < group.length && !terms[i]; i++) if (DISCLAIMER.test(group[i].replace(SPACES, " "))) to = i;
    const text = group.slice(from, to + 1).join("\n\n");
    if (COPYRIGHT.test(text)) notices.push(text);
  }
  return notices;
}

/** The notices in a package's source code that carry a copyright line and license terms, each once with all its `files`. */
function sourceNotices(dir) {
  const found = new Map();
  for (const file of sourceFiles(dir).sort()) {
    const code = readFileSync(join(dir, file), "latin1");
    if (!COPYRIGHT_BYTES.test(code)) continue;
    for (const text of commentGroups(normalized(Buffer.from(code, "latin1"))).flatMap(noticesIn)) {
      if (!found.has(text)) found.set(text, { files: [], text, bundled: true });
      const { files } = found.get(text);
      if (!files.includes(file)) files.push(file);
    }
  }
  return [...found.values()].map((t) => ({ ...t, file: t.files[0] }));
}

/** The passages of `text` from each `start` to its `end`. One that is cut off before `end` does not count. */
const passages = (text, start, end) =>
  text
    .split(start)
    .slice(1)
    .filter((p) => p.includes(end))
    .map((p) => p.split(end)[0]);

/** SPDX ids of the full license texts in `text`. A mere mention ("MIT OR Apache-2.0", a link) is not a text. */
function licensesIn(text) {
  const t = text.replace(COMMENT_MARK, "").replace(SPACES, " ").toLowerCase();
  const ids = new Set();
  const has = (...parts) => parts.every((p) => t.includes(p));
  // Each ends with the last words of its disclaimer, which binaries must carry too.
  for (const p of passages(t, "permission is hereby granted, free of charge, to any person", "dealings in the software")) {
    if (p.includes("to deal in the software without restriction")) ids.add(p.includes("shall be included in all") ? "MIT" : "MIT-0");
  }
  for (const p of passages(t, "redistribution and use in source and binary forms", "such damage")) {
    ids.add(p.includes("endorse or promote") ? "BSD-3-Clause" : "BSD-2-Clause");
  }
  for (const p of passages(t, "distribute this software for any purpose with or without fee is hereby granted", "performance of this software")) {
    ids.add(p.startsWith(", provided that") ? "ISC" : "0BSD");
  }
  if (has("apache license", "terms and conditions for use, reproduction, and distribution", "9. accepting warranty or additional liability", "accepting any such warranty or additional liability")) {
    ids.add("Apache-2.0");
    if (has("llvm exceptions to the apache 2.0 license", "as an exception, if, as a result of your compiling your source code", "only with respect to the combined software")) ids.add("Apache-2.0 WITH LLVM-exception");
  }
  if (has("boost software license - version 1.0", "permission is hereby granted", "dealings in the software")) ids.add("BSL-1.0");
  if (has("cc0 1.0 universal", "affirmer", "no duty or obligation with respect to this cc0 or use of the work")) ids.add("CC0-1.0");
  if (has("mozilla public license", "2.0", "1. definitions", "10. versions of the license", "the notice described in exhibit b of this license must be attached")) ids.add("MPL-2.0");
  if (has("unicode license v3", "permission is hereby granted", "without prior written authorization of the copyright holder")) ids.add("Unicode-3.0");
  if (has("this is free and unencumbered software released into the public domain", "dealings in the software")) ids.add("Unlicense");
  if (has("without any express or implied warranty", "origin of this software must not be misrepresented", "altered source versions must be plainly marked", "may not be removed or altered from any source distribution")) ids.add("Zlib");
  return [...ids].sort();
}

/** The license ids that an SPDX expression names. */
const namedIds = (expr) => (expr.replace(SLASH, " OR ").replace(WITH, "_WITH_").match(SPDX_TOKEN) ?? []).filter((x) => !SPDX_WORD.test(x)).map((x) => x.replace("_WITH_", " WITH "));

/** A text for the package's own code: not one for code bundled in it, from a subdirectory or a third-party list. */
const isOwn = (t) => !t.bundled && (t.source || TEXT_DIR.test(`/${t.file}`) || (!t.file.includes("/") && !OTHERS_FILE.test(t.file)));

/** Text without layout, to compare notices. */
const words = (text) => text.replace(COMMENT_MARK, "").replace(SPACES, " ").trim().toLowerCase();

/** Applies scripts/third-party-texts/index.json to the components and returns its entries that need a review. */
function reviewTexts(components) {
  const index = JSON.parse(readFileSync(join(TEXTS, "index.json"), "utf8"));
  const problems = [];
  for (const { package: name, file, unless_feature: feature } of index.skip) {
    // A `file` that ends with a slash is a directory.
    const skips = (path) => (file.endsWith("/") ? path.startsWith(file) : path === file);
    const hits = components.filter((c) => c.name === name && (c.texts.some((t) => skips(t.file)) || c.inSource.some((t) => t.files.some(skips))));
    if (!hits.length) problems.push(`index.json skips ${file} of ${name}, which no shipped version has: remove the entry`);
    for (const c of hits) {
      if (feature && c.features.includes(feature)) problems.push(`index.json skips ${file} of ${name}, but ${c.version} is built with its \`${feature}\` feature: review the entry`);
      else {
        c.texts = c.texts.filter((t) => !skips(t.file));
        // A notice that another file has too stays.
        c.inSource = c.inSource
          .map((t) => ({ ...t, files: t.files.filter((f) => !skips(f)) }))
          .filter((t) => t.files.length)
          .map((t) => ({ ...t, file: t.files[0] }));
      }
    }
  }
  for (const { packages, reason, bundled, texts } of index.add) {
    for (const id of packages) {
      const c = components.find((x) => `${x.name} ${x.version}` === id);
      if (!c) {
        problems.push(`index.json has texts for ${id}, which is not shipped: remove or review the entry`);
        continue;
      }
      c.reviewed.push(reason);
      c.texts.push(...texts.map(({ file, source }) => ({ file, source, bundled, text: normalized(readFileSync(join(TEXTS, file))) })));
    }
  }
  return { problems, skipped: index.skip };
}

/** Adds the notices in source files that no license file has, and returns the components whose texts do not cover their license. */
function missingTexts(components, allowedFor) {
  const problems = [];
  for (const c of components) {
    // Most files repeat a notice that the license file already has.
    const known = c.texts.map((t) => words(t.text));
    c.texts.push(...c.inSource.filter((t) => !known.some((k) => k.includes(words(t.text)))));
    if (!c.license) continue;
    const idsOf = (texts) => new Set(texts.flatMap((t) => licensesIn(t.text)));
    const ids = idsOf(c.texts);
    const own = idsOf(c.texts.filter(isOwn));
    const allowed = allowedFor(c);
    const problem = (what) => problems.push(`${c.ecosystem} ${c.name} ${c.version} (${c.license}): ${what}`);
    if (!ids.size) problem("no license text found");
    else if (!satisfied(c.license, ids)) problem(`has only the text of ${[...ids].join(", ")}`);
    else if (!satisfied(c.license, new Set([...ids].filter((id) => allowed.has(id))))) problem(`has no text of a license that deny.toml allows, only of ${[...ids].join(", ")}`);
    else if (!namedIds(c.license).some((id) => own.has(id))) problem("has license texts only for code bundled in it");
    else if (!namedIds(c.license).some((id) => own.has(id) && allowed.has(id))) problem(`has its own text only of ${[...own].join(", ")}, which deny.toml does not allow`);
  }
  return problems;
}

/** The shipped target triples: deny.toml `[graph] targets`. */
function targets() {
  const toml = readFileSync(join(root, "deny.toml"), "utf8");
  const section = toml.split(GRAPH_TABLE)[1]?.split(NEXT_TABLE)[0];
  const block = section?.match(TARGETS_LIST);
  if (!block) throw new Error("deny.toml [graph] has no targets list");
  return [...block[1].matchAll(QUOTED)].map((m) => m[1]);
}

// ---------------------------------------------------------------- cargo
function metadata() {
  // Dependencies only a platform Anvil does not ship for (wasm32, Android, …) are not compiled into any artifact.
  const platforms = targets().flatMap((t) => ["--filter-platform", t]);
  return JSON.parse(
    execFileSync("cargo", ["metadata", "--format-version", "1", "--locked", ...platforms], { cwd: root, maxBuffer: 256 * 1024 * 1024, encoding: "utf8" }),
  );
}

function crates(meta) {
  const byId = new Map(meta.packages.map((p) => [p.id, p]));
  const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));
  const start = meta.packages.filter((p) => SHIPPED.includes(p.name) && meta.workspace_members.includes(p.id)).map((p) => p.id);
  if (start.length !== SHIPPED.length) throw new Error(`shipped packages not found: ${SHIPPED.join(", ")}`);
  const seen = new Set(start);
  const queue = [...start];
  while (queue.length) {
    const n = nodes.get(queue.shift());
    for (const d of n?.deps ?? []) {
      const shippedEdge = d.dep_kinds.some((k) => k.kind === null || k.kind === "build");
      if (shippedEdge && !seen.has(d.pkg)) {
        seen.add(d.pkg);
        queue.push(d.pkg);
      }
    }
  }
  return [...seen]
    .map((id) => byId.get(id))
    // Workspace members are Anvil's own code. Vendored third-party forks
    // (vendor/, published as ferrum-anvil-*) have no registry source but are
    // still third-party and keep their upstream license; their `homepage` names
    // the upstream project (their `repository` is Anvil's).
    .filter((p) => p.source || isVendored(p))
    .map((p) => {
      return {
        ecosystem: "cargo",
        name: p.name,
        version: p.version,
        license: p.license ?? (p.license_file ? `SEE FILE ${p.license_file}` : null),
        source: isVendored(p)
          ? `${p.homepage ?? p.repository ?? `https://crates.io/crates/${p.name}/${p.version}`} (vendored fork: ${relative(root, dirname(p.manifest_path)).split(PATH_SEPARATOR).join("/")})`
          : (p.repository ?? `https://crates.io/crates/${p.name}/${p.version}`),
        features: nodes.get(p.id).features,
        texts: textFiles(dirname(p.manifest_path)),
        inSource: sourceNotices(dirname(p.manifest_path)),
        reviewed: [],
      };
    })
    .sort((a, b) => compare(a.name, b.name) || compareVersions(a.version, b.version));
}

// ---------------------------------------------------------------- npm
/** The registry tarball that package-lock.json pins. Installed packages are not read: they may be absent or changed. */
async function tarball(url, integrity) {
  const [algorithm, want] = (integrity ?? "").split(/-(.*)/s);
  if (algorithm !== "sha512") throw new Error(`package-lock.json has no sha512 integrity for ${url}`);
  for (let attempt = 1; ; attempt++) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(60_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const bytes = Buffer.from(await res.arrayBuffer());
      if (createHash(algorithm).update(bytes).digest("base64") !== want) throw new Error("it does not match the integrity in package-lock.json");
      return bytes;
    } catch (e) {
      if (attempt === 3) throw new Error(`cannot read ${url}: ${e.cause?.message ?? e.message}`);
    }
  }
}

/** The `texts` and `inSource` notices of an npm package. */
async function npmTexts(path, p) {
  const read = (dir) => ({ texts: textFiles(dir), inSource: sourceNotices(dir) });
  if (!p.resolved) return read(join(root, "apps/desktop", path)); // a local package
  const bytes = await tarball(p.resolved, p.integrity);
  const tmp = mkdtempSync(join(tmpdir(), "anvil-licenses-"));
  try {
    // Relative names: GNU tar on Windows takes the `C:` of an absolute path for a host.
    writeFileSync(join(tmp, "package.tgz"), bytes);
    mkdirSync(join(tmp, "package"));
    execFileSync("tar", ["-xzf", "package.tgz", "-C", "package", "--strip-components=1"], { cwd: tmp });
    return read(join(tmp, "package"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

async function npmPackages() {
  const lock = JSON.parse(readFileSync(join(root, "apps/desktop/package-lock.json"), "utf8"));
  const shipped = Object.entries(lock.packages)
    // A `link` entry only points at a local package, which has its own entry with
    // the version, license and `dev` flag; npm puts none of them on the link.
    .filter(([path, p]) => path && !p.link && !p.dev && !p.devOptional);
  const packages = await Promise.all(
    shipped.map(async ([path, p]) => {
      const name = path.replace(NODE_MODULES_PREFIX, "");
      return {
        ecosystem: "npm",
        name,
        version: p.version,
        license: p.license ?? null,
        source: `https://www.npmjs.com/package/${name}/v/${p.version}`,
        features: [],
        ...(await npmTexts(path, p)),
        reviewed: [],
      };
    }),
  );
  return packages.sort((a, b) => compare(a.name, b.name) || compareVersions(a.version, b.version));
}

// ---------------------------------------------------------------- render
/** Each distinct text once, with every file it came from, in component order. */
function groupTexts(components) {
  const groups = new Map();
  for (const c of components) {
    for (const { file, files, source, text } of c.texts) {
      if (!groups.has(text)) groups.set(text, { text, ids: licensesIn(text), names: new Set(), files: [] });
      const g = groups.get(text);
      g.names.add(`${c.name} ${c.version}`);
      g.files.push(`${c.name} ${c.version} (${source ? `[${file}](${source})` : `\`${file}\`${files?.length > 1 ? ` and ${files.length - 1} more` : ""}`})`);
    }
  }
  return [...groups.values()];
}

function renderText({ text, ids, names, files }) {
  const [first, ...others] = names;
  const more = others.length ? ` and ${others.length} more` : "";
  // A fence longer than any run of backticks in the text.
  const fence = "`".repeat(Math.max(2, ...[...text.matchAll(BACKTICKS)].map((m) => m[0].length)) + 1);
  return [`### ${ids.join(", ") || "Notice"}: ${first}${more}`, "", `Applies to: ${files.join(", ")}.`, "", `${fence}text`, text, fence, ""];
}

function render(rust, npm, pol, skipped) {
  const all = [...rust, ...npm];
  const groups = groupTexts(all);
  const summary = new Map();
  for (const c of all) summary.set(c.license ?? "(none declared)", (summary.get(c.license ?? "(none declared)") ?? 0) + 1);
  const exceptionRows = rust.filter((c) => pol.exceptions.has(c.name));
  const esc = (s) => String(s).replace(/\|/g, "\\|");
  const table = (rows) =>
    ["| Component | Version | License | Source |", "| --- | --- | --- | --- |", ...rows.map((c) => `| ${esc(c.name)} | ${esc(c.version)} | ${esc(c.license ?? "(none declared)")} | ${c.source} |`)].join("\n");
  const lines = [
    "# Third-party licenses",
    "",
    "<!-- Generated by `node scripts/licenses.mjs` — do not edit by hand. CI fails when this file is stale. -->",
    "",
    "Ferrum Anvil itself is licensed under the Apache License 2.0 (see `LICENSE`). The components listed here remain",
    "under their own licenses.",
    "",
    "**Scope.** Rust crates compiled into the shipped binaries — the desktop app (`anvil-desktop`, release feature set)",
    "and the `anvil` CLI — on any supported platform, and the npm packages bundled into the desktop UI. Build-only",
    "tooling, test-only and development dependencies (including the E2E-only WebDriver plugin) are not distributed and",
    "are not listed. Inputs: `Cargo.lock` via `cargo metadata --locked` and `apps/desktop/package-lock.json`.",
    "",
    "**Policy.** Every component must satisfy the permissive allowlist in `deny.toml` (`[licenses] allow`), or be a",
    "reviewed per-crate exception. `cargo deny check licenses` enforces the same list for the whole Rust graph.",
    "",
    "## Summary",
    "",
    `${rust.length} Rust crates, ${npm.length} npm packages.`,
    "",
    "| License expression | Components |",
    "| --- | --- |",
    ...[...summary.entries()].sort((a, b) => b[1] - a[1] || compare(a[0], b[0])).map(([l, n]) => `| ${esc(l)} | ${n} |`),
    "",
    "## Reviewed weak-copyleft exceptions",
    "",
    "These crates are MPL-2.0 (file-level copyleft). They are used unmodified from crates.io; their source, including",
    "any MPL-covered file, is available at the linked location. Modifying one of these files would require publishing",
    "the modified file under MPL-2.0.",
    "",
    table(exceptionRows),
    "",
    `## Rust crates (${rust.length})`,
    "",
    table(rust),
    "",
    `## npm packages bundled into the desktop UI (${npm.length})`,
    "",
    table(npm),
    "",
    "## License texts and notices",
    "",
    "Every license, copyright and notice file that the packages above ship, and the license notices in the comments of",
    "their source files, for their own code and for code bundled in them. Identical texts appear once, with the packages",
    "and files they come from. Only line endings, trailing spaces, outer blank lines and comment marks are changed. Where",
    "a package offers a choice (`A OR B` in its license expression above), every text that it ships is included, and the",
    "choice is yours. A text for bundled code applies to that code, whatever the package's own license is.",
    "",
    "### Texts that are not in the package",
    "",
    "These packages lack a text that their license or bundled code requires. The reviewed text comes from the linked",
    "source in the sections below. No copyright line was added to any of them.",
    "",
    "| Component | Why, and where the text comes from |",
    "| --- | --- |",
    ...all.flatMap((c) => c.reviewed.map((reason) => `| ${esc(c.name)} ${esc(c.version)} | ${esc(reason)} |`)),
    "",
    "### Files left out",
    "",
    "| Component | File | Why |",
    "| --- | --- | --- |",
    ...skipped.map((s) => `| ${esc(s.package)} | \`${s.file}\` | ${esc(s.reason)} |`),
    "",
    ...groups.flatMap(renderText),
  ];
  return lines.join("\n");
}

// ---------------------------------------------------------------- crate license copies
/**
 * LICENSE paths of the published workspace crates that are not a regular copy of the repository's.
 * A crate is published as .github/scripts/publish_crates.py decides: `publish` is null for any
 * registry, a list of registries otherwise, and empty for `publish = false`.
 */
function staleCrateLicenses(meta, license) {
  const published = meta.packages.filter((p) => meta.workspace_members.includes(p.id) && (!p.publish || p.publish.includes("crates-io")));
  if (!published.length) throw new Error("cargo metadata lists no published workspace crate");
  return published
    .map((p) => join(dirname(p.manifest_path), "LICENSE"))
    .sort()
    .filter((file) => !lstatSync(file, { throwIfNoEntry: false })?.isFile() || !readFileSync(file).equals(license));
}

// ---------------------------------------------------------------- main
const pol = policy();
const meta = metadata();
const rust = crates(meta);
const npm = await npmPackages();
const allowedFor = (c) => new Set([...pol.allow, ...(c.ecosystem === "cargo" ? (pol.exceptions.get(c.name) ?? []) : [])]);
const { problems, skipped } = reviewTexts([...rust, ...npm]);
problems.push(...missingTexts([...rust, ...npm], allowedFor));
const violations = [...rust, ...npm].filter((c) => !satisfied(c.license, allowedFor(c)));
const text = render(rust, npm, pol, skipped);
if (jsonOut) {
  writeFileSync(
    jsonOut,
    JSON.stringify(
      {
        format: "anvil-license-report",
        version: 1,
        scope: { rust_roots: SHIPPED, npm: "apps/desktop production dependencies" },
        policy: { allow: [...pol.allow].sort(), exceptions: Object.fromEntries([...pol.exceptions].map(([k, v]) => [k, [...v]])) },
        violations: violations.map(({ ecosystem, name, version, license }) => ({ ecosystem, name, version, license })),
        missing_texts: problems,
        components: [...rust, ...npm].map(({ ecosystem, name, version, license, source, texts }) => ({
          ecosystem,
          name,
          version,
          license,
          source,
          // A reviewed text is not in the package: its file here and where it came from.
          license_files: texts.map((t) => (t.source ? `${t.file} (${t.source})` : t.file)),
          notice_files: texts.filter((t) => NOTICE_FILE.test(t.file.split("/").pop())).map((t) => t.file),
        })),
      },
      null,
      2,
    ) + "\n",
  );
}
let failed = false;
const license = readFileSync(join(root, "LICENSE"));
for (const file of staleCrateLicenses(meta, license)) {
  if (check) {
    failed = true;
    console.error(`${relative(root, file)} is not a copy of LICENSE — run \`node scripts/licenses.mjs\` and commit the result.`);
  } else {
    rmSync(file, { force: true });
    writeFileSync(file, license);
    console.log(`wrote ${relative(root, file)}`);
  }
}
if (violations.length) {
  failed = true;
  console.error("License policy violations (not satisfiable by the deny.toml allowlist or a per-crate exception):");
  for (const v of violations) console.error(`  ${v.ecosystem} ${v.name} ${v.version}: ${v.license ?? "(none declared)"}`);
}
if (problems.length) {
  failed = true;
  console.error("License texts are missing or need review (scripts/third-party-texts/index.json, docs/release.md \"SBOMs and licensing\"):");
  for (const p of problems) console.error(`  ${p}`);
}
if (check) {
  // A checkout may have CRLF line ends; the repository and every release have LF (.gitattributes).
  const current = existsSync(OUT) ? readFileSync(OUT, "utf8").replaceAll("\r\n", "\n") : "";
  if (current !== text) {
    failed = true;
    console.error(`${relative(root, OUT)} is stale — run \`node scripts/licenses.mjs\` and commit the result.`);
  } else {
    console.log(`${relative(root, OUT)} is up to date (${rust.length} crates, ${npm.length} npm packages).`);
  }
} else {
  writeFileSync(OUT, text);
  console.log(`wrote ${relative(root, OUT)} (${rust.length} crates, ${npm.length} npm packages)`);
}
process.exit(failed ? 1 : 0);
