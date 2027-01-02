// Tests of scripts/licenses.mjs, run in hosted CI with `node --test`. Each test
// runs a copy of the script in a small workspace of its own: two shipped
// packages, third-party crates under vendor/, npm packages served by a local
// registry, and a Rust toolchain directory with a standard library that links
// one crate. It needs cargo and tar, and no network.
import { execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "../..");
const mit = (holder) => `MIT License

Copyright (c) 2020 ${holder}

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED. IN NO EVENT SHALL THE AUTHORS BE LIABLE FOR ANY CLAIM ARISING FROM THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
`;
const ZLIB = `Copyright (c) 2021 Zoe

This software is provided 'as-is', without any express or implied warranty.

1. The origin of this software must not be misrepresented.
2. Altered source versions must be plainly marked as such.
3. This notice may not be removed or altered from any source distribution.
`;
const MPL = `Mozilla Public License Version 2.0

1. Definitions
10. Versions of the License
the notice described in Exhibit B of this License must be attached.
`;
/** `text` as a comment in Rust or C source code. */
const lineComment = (text) => text.trimEnd().replace(/^/gm, "// ");
const blockComment = (text) => `/*\n${text.trimEnd().replace(/^/gm, " * ")}\n */`;

const TARGET = "x86_64-unknown-linux-gnu";
const LIBRARY = "toolchain/lib/rustlib/src/rust/library";
const COPYRIGHT_HTML = `<li><a href="#in-tree-files">In-tree files</a></li>
<h2 id="in-tree-files">In-tree files</h2>
<p><b>File/Directory:</b> <code>library/std</code></p>
<p><b>Copyright:</b> 2014 Stella &#38; the &lt;std&gt; authors</p>
<h2 id="out-of-tree-dependencies">Out-of-tree dependencies</h2>
<p><b>Copyright:</b> not read</p>
`;

/** A toolchain directory whose `std` links the crate `memlib`; `test` is in the toolchain but not in `std`. */
function toolchain(root, put) {
  const config = ["--config", 'source.crates-io.replace-with="v"', "--config", `source.v.directory=${JSON.stringify(join(root, LIBRARY, "vendor"))}`];
  put("toolchain/share/doc/rust/COPYRIGHT-library.html", COPYRIGHT_HTML);
  put(`${LIBRARY}/Cargo.toml`, '[workspace]\nresolver = "1"\nmembers = ["std", "sysroot", "test"]\n');
  put(`${LIBRARY}/std/Cargo.toml`, '[package]\nname = "std"\nversion = "0.0.0"\nedition = "2021"\n[features]\nbacktrace = ["dep:memlib"]\n[dependencies]\nmemlib = { version = "1", optional = true }\n');
  put(`${LIBRARY}/test/Cargo.toml`, '[package]\nname = "test"\nversion = "0.0.0"\nedition = "2021"\n');
  put(`${LIBRARY}/sysroot/Cargo.toml`, '[package]\nname = "sysroot"\nversion = "0.0.0"\nedition = "2021"\n[features]\nbacktrace = ["std/backtrace"]\nprofiler = []\n[dependencies]\nstd = { path = "../std" }\ntest = { path = "../test" }\n');
  for (const name of ["std", "test", "sysroot"]) put(`${LIBRARY}/${name}/src/lib.rs`, "");
  put(`${LIBRARY}/std/src/search.rs`, "// Copyright 2015 Nico, taken from elsewhere\n\n/// Searches for (a), (b) and (c).\nfn search() {}\n");
  put(`${LIBRARY}/compiler-builtins/LICENSE.txt`, readFileSync(join(REPO, "scripts/third-party-texts/llvm-libunwind-LICENSE.txt"), "utf8"));
  for (const name of ["std", "test", "memlib"]) put(`toolchain/lib/rustlib/${TARGET}/lib/lib${name}-0123456789abcdef.rlib`, "");
  /** Vendors `memlib` in `version` and locks it. */
  const memlib = (version) => {
    rmSync(join(root, LIBRARY, "vendor"), { recursive: true, force: true });
    put(`${LIBRARY}/vendor/memlib/Cargo.toml`, `[package]\nname = "memlib"\nversion = "${version}"\nedition = "2021"\nlicense = "MIT"\nrepository = "https://example.test/memlib"\n`);
    put(`${LIBRARY}/vendor/memlib/src/lib.rs`, "");
    put(`${LIBRARY}/vendor/memlib/LICENSE-MIT`, mit("Mem"));
    put(`${LIBRARY}/vendor/memlib/.cargo-checksum.json`, JSON.stringify({ files: {}, package: "0".repeat(64) }));
    rmSync(join(root, LIBRARY, "Cargo.lock"), { force: true });
    execFileSync("cargo", ["generate-lockfile", "--offline", "--manifest-path", join(root, LIBRARY, "Cargo.toml"), ...config], { cwd: root, stdio: "pipe" });
  };
  memlib("1.0.0");
  return memlib;
}

/** A local server for `files`, a map of URL paths to bytes. */
async function serve(t, files) {
  const server = createServer((req, res) => res.end(files.get(req.url)));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  return `http://127.0.0.1:${server.address().port}`;
}

/** A workspace whose packages all have their license text. `crates` maps a vendored crate to its license and files. */
async function workspace(t, { crates = {}, npm = {}, index = {}, bundled = {}, cli } = {}) {
  const root = mkdtempSync(join(tmpdir(), "anvil-licenses-test-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const put = (path, text) => {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  };
  const all = { alpha: { license: "MIT", files: { LICENSE: mit("Ada") } }, ...crates };
  for (const [name, { license, files }] of Object.entries(all)) {
    put(`vendor/${name}/Cargo.toml`, `[package]\nname = "${name}"\nversion = "1.0.0"\nedition = "2021"\nlicense = "${license}"\n[features]\nbundled = []\n`);
    put(`vendor/${name}/src/lib.rs`, "");
    for (const [file, text] of Object.entries(files)) put(`vendor/${name}/${file}`, text);
  }
  const deps = Object.keys(all).map((name) => `${name} = { path = "../vendor/${name}" }\n`).join("");
  put("Cargo.toml", '[workspace]\nresolver = "2"\nmembers = ["app", "cli"]\nexclude = ["vendor"]\n');
  put("app/Cargo.toml", `[package]\nname = "anvil-desktop"\nversion = "1.0.0"\nedition = "2021"\npublish = false\n[dependencies]\n${deps}`);
  put("app/src/lib.rs", "");
  put("cli/Cargo.toml", '[package]\nname = "ferrum-anvil-cli"\nversion = "1.0.0"\nedition = "2021"\n');
  put("cli/src/lib.rs", "");
  put("LICENSE", "Anvil's own license\n");
  put("cli/LICENSE", "Anvil's own license\n");
  put("deny.toml", '[graph]\ntargets = ["x86_64-unknown-linux-gnu"]\n\n[licenses]\nallow = ["MIT", "Zlib", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "Unicode-3.0"]\n');
  put("scripts/third-party-texts/index.json", JSON.stringify({ add: [], skip: [], ...index }));
  for (const file of ["scripts/licenses.mjs", "scripts/third-party-texts/rust-Unicode-3.0.txt", "rust-toolchain.toml"]) copyFileSync(join(REPO, file), join(root, file));
  put("scripts/third-party-texts/rust.txt", mit("Rusty"));
  const rust_std = ["rust.txt", "rust-Unicode-3.0.txt"].map((file) => ({ file, source: `https://example.test/${file}` }));
  put("scripts/third-party-texts/bundled.json", JSON.stringify({ tauri_cli: cli, rust_std, components: [], ...bundled }));
  const memlib = toolchain(root, put);

  const packages = { "": { name: "ui" } };
  if (cli) packages["node_modules/@tauri-apps/cli"] = { version: cli, dev: true };
  const tarballs = new Map();
  for (const [name, { license, files, integrity }] of Object.entries(npm)) {
    const files_ = { "package.json": JSON.stringify({ name, version: "2.0.0" }), ...files };
    for (const [file, text] of Object.entries(files_)) put(`pack/${name}/package/${file}`, text);
    execFileSync("tar", ["-czf", `${name}.tgz`, "-C", name, "package"], { cwd: join(root, "pack") });
    const bytes = readFileSync(join(root, "pack", `${name}.tgz`));
    tarballs.set(`/${name}.tgz`, bytes);
    packages[`node_modules/${name}`] = { version: "2.0.0", license, resolved: `/${name}.tgz`, integrity: integrity ?? `sha512-${createHash("sha512").update(bytes).digest("base64")}` };
  }
  if (tarballs.size) {
    const url = await serve(t, tarballs);
    for (const p of Object.values(packages)) if (p.resolved) p.resolved = url + p.resolved;
  }
  put("apps/desktop/package-lock.json", JSON.stringify({ lockfileVersion: 3, packages }));
  execFileSync("cargo", ["generate-lockfile", "--offline"], { cwd: root, stdio: "pipe" });

  return {
    root,
    put,
    memlib,
    remove: (path) => rmSync(join(root, path)),
    inventory: () => readFileSync(join(root, "THIRD_PARTY_LICENSES.md"), "utf8"),
    /** Runs the script; asynchronous, because this process serves the npm tarballs. */
    run: (...args) =>
      new Promise((resolve) => {
        execFile(process.execPath, [join(root, "scripts/licenses.mjs"), ...args], { cwd: root, encoding: "utf8", env: { ...process.env, ANVIL_LICENSES_SYSROOT: join(root, "toolchain") } }, (error, stdout, stderr) =>
          resolve({ status: error ? error.code : 0, stdout, stderr }),
        );
      }),
  };
}

async function passes(w, ...args) {
  const r = await w.run(...args);
  assert.equal(r.status, 0, r.stderr);
}

/** `--check` fails with `message`, before and after the inventory is regenerated: a fresh inventory must not hide the gap. */
async function checkFails(w, message) {
  for (const regenerate of [false, true]) {
    if (regenerate) await w.run();
    const r = await w.run("--check");
    assert.equal(r.status, 1, r.stdout);
    assert.match(r.stderr, message);
    if (regenerate) assert.doesNotMatch(r.stderr, /is stale/);
  }
}

test("the inventory carries each license text and copyright line, identical texts once", async (t) => {
  const w = await workspace(t, {
    crates: {
      beta: { license: "MIT", files: { "LICENSE-MIT": mit("Ada"), NOTICE: "Beta notice" } },
      gamma: { license: "MIT", files: { "COPYING.txt": mit("Grace"), "src/copying.rs": "// not a license" } },
    },
    npm: { ui: { license: "MIT", files: { LICENSE: mit("Una") } } },
  });
  await passes(w);
  await passes(w, "--check");
  const text = w.inventory();
  assert.equal(text.split("Copyright (c) 2020 Ada").length, 2, "one copy of the shared text");
  assert.match(text, /Applies to: alpha 1\.0\.0 \(`LICENSE`\), beta 1\.0\.0 \(`LICENSE-MIT`\)\./);
  assert.match(text, /Copyright \(c\) 2020 Grace/);
  assert.match(text, /### MIT: ui 2\.0\.0\n\nApplies to: ui 2\.0\.0 \(`LICENSE`\)\./);
  assert.match(text, /### Notice: beta 1\.0\.0\n[\s\S]*Beta notice/);
  assert.doesNotMatch(text, /not a license/);
});

test("--check fails when a crate's license text is missing", async (t) => {
  const w = await workspace(t);
  await passes(w);
  w.remove("vendor/alpha/LICENSE");
  await checkFails(w, /cargo alpha 1\.0\.0 \(MIT\): no license text found/);
});

test("--check fails when an npm package's license text is missing", async (t) => {
  const w = await workspace(t, { npm: { ui: { license: "MIT", files: { "README.md": "MIT" } } } });
  await checkFails(w, /npm ui 2\.0\.0 \(MIT\): no license text found/);
});

test("an npm tarball that does not match package-lock.json is refused", async (t) => {
  const w = await workspace(t, { npm: { ui: { license: "MIT", files: { LICENSE: mit("Una") }, integrity: "sha512-AAAA" } } });
  const r = await w.run("--check");
  assert.equal(r.status, 1);
  assert.match(r.stderr, /does not match the integrity in package-lock\.json/);
});

test("a file that only names the license is not its text", async (t) => {
  const w = await workspace(t, { crates: { beta: { license: "MIT OR Apache-2.0", files: { LICENSE: "MIT OR Apache-2.0\n" } } } });
  await checkFails(w, /beta 1\.0\.0 \(MIT OR Apache-2\.0\): no license text found/);
});

test("OR needs one of the texts, AND needs all of them", async (t) => {
  const files = { "LICENSE-MIT": mit("Bea") };
  const w = await workspace(t, { crates: { either: { license: "MIT OR Zlib", files }, both: { license: "MIT AND Zlib", files } } });
  await checkFails(w, /both 1\.0\.0 \(MIT AND Zlib\): has only the text of MIT/);
  assert.doesNotMatch((await w.run("--check")).stderr, /either/);
  w.put("vendor/both/third_party/z/LICENSE", ZLIB);
  await passes(w);
  assert.match(w.inventory(), /both 1\.0\.0 \(`third_party\/z\/LICENSE`\)/);
});

test("a license that is cut off is not its text", async (t) => {
  const cut = (text, end) => text.slice(0, text.indexOf(end));
  const w = await workspace(t, {
    crates: {
      beta: { license: "MIT", files: { LICENSE: cut(mit("Bea"), "THE SOFTWARE IS PROVIDED") } },
      gamma: { license: "Zlib", files: { LICENSE: cut(ZLIB, "3. ") } },
    },
  });
  await checkFails(w, /beta 1\.0\.0 \(MIT\): no license text found[\s\S]*gamma 1\.0\.0 \(Zlib\): no license text found/);

  // Each start is enough to recognize the license, but only its last words complete it.
  const ends = {
    "Unicode-3.0": ["UNICODE LICENSE V3\n\nPermission is hereby granted, free of charge, ...", "without prior written authorization of the copyright holder."],
    "BSL-1.0": ["Boost Software License - Version 1.0\n\nPermission is hereby granted, free of charge, ...", "OTHER DEALINGS IN THE SOFTWARE."],
    "CC0-1.0": ["CC0 1.0 Universal\n\nthe Affirmer ...", "no duty or obligation with respect to this CC0 or use of the Work."],
    "CPL-1.0": ["Common Public License Version 1.0\n\n1. DEFINITIONS ...\n\n7. GENERAL ...", "Each party waives its rights to a jury trial in any resulting litigation."],
    "MS-RL": ["Microsoft Reciprocal License (Ms-RL)\n\n2. Grant of Rights ...\n\n(A) Reciprocal Grants ...", "fitness for a particular purpose and non-infringement."],
    "MPL-2.0": ["Mozilla Public License Version 2.0\n\n1. Definitions ...\n\n10. Versions of the License ...", "the notice described in Exhibit B of this License must be attached."],
  };
  for (const [license, [start, end]] of Object.entries(ends)) {
    const one = await workspace(t, { crates: { beta: { license, files: { LICENSE: start } } } });
    await checkFails(one, new RegExp(`beta 1\\.0\\.0 \\(${license}\\): no license text found`));
    one.put("vendor/beta/LICENSE", `${start}\n\n${end}`);
    assert.doesNotMatch((await one.run("--check")).stderr, /no license text found/);
  }

  // The heading of the LLVM exception is not its text.
  const license = "Apache-2.0 WITH LLVM-exception";
  const heading = `${readFileSync(join(REPO, "scripts/third-party-texts/Apache-2.0.txt"), "utf8")}\n---- LLVM Exceptions to the Apache 2.0 License ----\n`;
  const llvm = await workspace(t, { crates: { beta: { license, files: { LICENSE: heading } } } });
  await checkFails(llvm, /beta 1\.0\.0 \(Apache-2\.0 WITH LLVM-exception\): has only the text of Apache-2\.0\n/);
  llvm.put("vendor/beta/LICENSE", `${heading}\nAs an exception, if, as a result of your compiling your source code, ... and only with\nrespect to the Combined Software.\n`);
  assert.doesNotMatch((await llvm.run("--check")).stderr, /has only the text of/);
});

test("a license of bundled code does not stand in for the package's own", async (t) => {
  const w = await workspace(t, {
    crates: {
      nested: { license: "MIT", files: { "third_party/other/LICENSE": mit("Otto") } },
      listed: { license: "MIT", files: { "LICENSE-THIRD-PARTY": mit("Otto") } },
      copied: { license: "MIT", files: { "src/copied.rs": lineComment(mit("Otto")) } },
      reuse: { license: "MIT", files: { "LICENSES/MIT.txt": mit("Rita") } },
    },
  });
  const only = "has license texts only for code bundled in it";
  await checkFails(w, new RegExp(["copied", "listed", "nested"].map((n) => `${n} 1\\.0\\.0 \\(MIT\\): ${only}`).join("[\\s\\S]*")));
  assert.doesNotMatch((await w.run("--check")).stderr, /reuse/);
});

test("the text must be of a license that the policy allows", async (t) => {
  const w = await workspace(t, { crates: { beta: { license: "MIT OR MPL-2.0", files: { LICENSE: MPL } } } });
  await checkFails(w, /beta 1\.0\.0 \(MIT OR MPL-2\.0\): has no text of a license that deny\.toml allows, only of MPL-2\.0/);
  // Code bundled in it has an allowed one, but that is not the package's own.
  w.put("vendor/beta/third_party/other/LICENSE", mit("Otto"));
  await checkFails(w, /beta 1\.0\.0 \(MIT OR MPL-2\.0\): has its own text only of MPL-2\.0, which deny\.toml does not allow/);
});

test("license notices in source files are included, without those that the package's files already have", async (t) => {
  const files = {
    LICENSE: mit("Bea"),
    "src/own.rs": `${lineComment(mit("Bea"))}\n\nfn own() {}\n`,
    "src/queue.rs": `fn before() {}\n\n// Copied from elsewhere.\n${lineComment(mit("Quinn"))}\nfn after() {}\n`,
    "src/table.c": `${blockComment(mit("Tess"))}\nint table;\n`,
    "src/table.h": `${blockComment(mit("Tess"))}\nextern int table;\n`,
    "src/plain.rs": "// Copyright (c) 2020 Pat, no terms here\n",
    "tests/check.rs": lineComment(mit("Tim")),
  };
  const w = await workspace(t, { crates: { beta: { license: "MIT", files } } });
  await passes(w);
  await passes(w, "--check");
  const text = w.inventory();
  assert.equal(text.split("Copyright (c) 2020 Bea").length, 2, "one copy of the package's own license");
  assert.match(text, /Applies to: beta 1\.0\.0 \(`src\/queue\.rs`\)\.\n\n```text\nCopied from elsewhere\.\nMIT License\n\nCopyright \(c\) 2020 Quinn\n/);
  assert.match(text, /Applies to: beta 1\.0\.0 \(`src\/table\.c` and 1 more\)\./);
  assert.doesNotMatch(text, /2020 (?:Pat|Tim)|fn (?:before|after)/);
});

test("a source notice that blank lines split is kept whole", async (t) => {
  const split = (holder) => mit(holder).replace(" IN NO EVENT", "\n\nIN NO EVENT").split("\n\n").map(lineComment).join("\n\n");
  const files = {
    LICENSE: mit("Bea"),
    "src/queue.rs": `${split("Quinn")}\n\n/// Queues work.\nfn queue() {}\n`,
    "src/heap.rs": `${lineComment(mit("Hal").split("\n\nTHE SOFTWARE")[0])}\n\n// THE SOFTWARE IS SUPPLIED \`AS IS\`.\n\n// THE AUTHORS DISCLAIM ALL WARRANTIES.\n\n// Heaps work.\nfn heap() {}\n`,
    "src/stack.rs": `// Copyright (c) 2020 Pat, no terms here\nfn stack() {}\n${split("Sue")}\n`,
  };
  const w = await workspace(t, { crates: { beta: { license: "MIT", files } } });
  await passes(w);
  const text = w.inventory();
  for (const holder of ["Quinn", "Sue"]) {
    const block = text.split("```text\n").find((b) => b.includes(`2020 ${holder}`));
    assert.match(block, /Permission is hereby granted[\s\S]*DEALINGS IN THE\s+SOFTWARE/, holder);
  }
  assert.doesNotMatch(text, /Queues work|Heaps work|2020 Pat/);
  assert.match(text, /Software\.\n\nTHE SOFTWARE IS SUPPLIED `AS IS`\.\n\nTHE AUTHORS DISCLAIM ALL WARRANTIES\.\n```/);
});

test("the report names nested and reviewed notices", async (t) => {
  const entry = { packages: ["beta 1.0.0"], bundled: true, reason: "Linked.", texts: [{ file: "sdk-NOTICE.txt", source: "https://example.test/sdk" }] };
  const files = { LICENSE: mit("Bea"), "third_party/z/NOTICE": "Z notice" };
  const w = await workspace(t, { crates: { beta: { license: "MIT", files } }, index: { add: [entry] } });
  w.put("scripts/third-party-texts/sdk-NOTICE.txt", "SDK notice\n");
  await passes(w, "--json", join(w.root, "report.json"));
  const beta = JSON.parse(readFileSync(join(w.root, "report.json"), "utf8")).components.find((c) => c.name === "beta");
  assert.deepEqual(beta.notice_files, ["third_party/z/NOTICE", "sdk-NOTICE.txt"]);
  assert.deepEqual(beta.license_files, ["LICENSE", "third_party/z/NOTICE", "sdk-NOTICE.txt (https://example.test/sdk)"]);
});

test("line endings change neither the output nor the check", async (t) => {
  const w = await workspace(t);
  await passes(w);
  const lf = w.inventory();
  w.put("vendor/alpha/LICENSE", `\ufeff${mit("Ada").replaceAll("\n", "  \r\n")}`);
  await passes(w);
  assert.equal(w.inventory(), lf);
  w.put("THIRD_PARTY_LICENSES.md", lf.replaceAll("\n", "\r\n"));
  await passes(w, "--check");
});

test("a reviewed text covers only the version that it names", async (t) => {
  const entry = { packages: ["beta 1.0.0"], reason: "Left out upstream.", texts: [{ file: "beta.txt", source: "https://example.test/LICENSE" }] };
  const w = await workspace(t, { crates: { beta: { license: "MIT", files: {} } }, index: { add: [entry] } });
  w.put("scripts/third-party-texts/beta.txt", mit("Bea"));
  await passes(w);
  await passes(w, "--check");
  assert.match(w.inventory(), /\| beta 1\.0\.0 \| Left out upstream\. \|/);
  assert.match(w.inventory(), /beta 1\.0\.0 \(\[beta\.txt\]\(https:\/\/example\.test\/LICENSE\)\)/);
  w.put("scripts/third-party-texts/index.json", JSON.stringify({ add: [{ ...entry, packages: ["beta 0.9.0"] }], skip: [] }));
  await checkFails(w, /texts for beta 0\.9\.0, which is not shipped[\s\S]*beta 1\.0\.0 \(MIT\): no license text found/);
});

test("a skipped file is left out while its condition holds, and a stale skip fails", async (t) => {
  const skip = { package: "alpha", file: "bundled/COPYING", unless_feature: "bundled", reason: "Not compiled." };
  const w = await workspace(t, { crates: { alpha: { license: "MIT", files: { LICENSE: mit("Ada"), "bundled/COPYING": "Other terms" } } }, index: { skip: [skip] } });
  await passes(w);
  assert.doesNotMatch(w.inventory(), /Other terms/);
  const manifest = readFileSync(join(w.root, "app/Cargo.toml"), "utf8");
  w.put("app/Cargo.toml", manifest.replace('path = "../vendor/alpha"', 'path = "../vendor/alpha", features = ["bundled"]'));
  await checkFails(w, /is built with its `bundled` feature/);
  w.put("app/Cargo.toml", manifest);
  w.remove("vendor/alpha/bundled/COPYING");
  await checkFails(w, /skips bundled\/COPYING of alpha, which no shipped version has/);
  // A directory: its license files and the notices in its source files.
  w.put("vendor/alpha/bundled/COPYING", "Other terms");
  w.put("vendor/alpha/bundled/lib.c", blockComment(mit("Otto")));
  w.put("scripts/third-party-texts/index.json", JSON.stringify({ add: [], skip: [{ ...skip, file: "bundled/" }] }));
  await passes(w);
  assert.doesNotMatch(w.inventory(), /Other terms|Otto/);
  // The same notice in a file that is not skipped stays.
  w.put("vendor/alpha/src/z.c", blockComment(mit("Otto")));
  await passes(w);
  assert.match(w.inventory(), /Applies to: alpha 1\.0\.0 \(`src\/z\.c`\)\./);
  // A source file without a license file beside it can be skipped too.
  w.put("scripts/third-party-texts/index.json", JSON.stringify({ add: [], skip: [{ ...skip, file: "src/z.c" }, { ...skip, file: "bundled/" }] }));
  await passes(w);
  assert.doesNotMatch(w.inventory(), /Otto/);
});

test("the Rust standard library's texts and those of its crates are shipped", async (t) => {
  const w = await workspace(t);
  await passes(w);
  const text = w.inventory();
  assert.match(text, /\| memlib \| MIT \| https:\/\/example\.test\/memlib \|/);
  assert.match(text, /Applies to: memlib in the Rust standard library \(`LICENSE-MIT`\)\./);
  assert.match(text, /Copyright: 2014 Stella & the <std> authors/);
  assert.doesNotMatch(text, /not read/);
  assert.match(text, /Copyright \(c\) 2020 Rusty/);
  assert.match(text, /Applies to: Rust standard library \(`library\/std\/src\/search\.rs`\)\.\n\n```text\nCopyright 2015 Nico, taken from elsewhere\n```/);
  assert.doesNotMatch(text, /Searches for/);
  // The library's own code needs the MIT license, whatever the choice is for the rest.
  const llvm = readFileSync(join(w.root, LIBRARY, "compiler-builtins/LICENSE.txt"), "utf8");
  w.put(`${LIBRARY}/compiler-builtins/LICENSE.txt`, llvm.slice(0, llvm.indexOf("Permission is hereby granted"))); // it also has the MIT text
  w.put("scripts/third-party-texts/rust.txt", ZLIB);
  await checkFails(w, /rust-std Rust standard library [\s\S]*has only the text of (?!.*\bMIT\b)/);
  w.put("scripts/third-party-texts/rust.txt", mit("Rusty"));
  w.remove(`${LIBRARY}/vendor/memlib/LICENSE-MIT`);
  await checkFails(w, /rust-std memlib 1\.0\.0 \(MIT\): no license text found/);
});

test("another Rust toolchain makes the inventory stale only when a text changes", async (t) => {
  const w = await workspace(t);
  await passes(w);
  w.memlib("1.0.1");
  await passes(w, "--check");
  w.put(`${LIBRARY}/vendor/memlib/LICENSE-MIT`, mit("Somebody else"));
  const r = await w.run("--check");
  assert.equal(r.status, 1);
  assert.match(r.stderr, /is stale .* Checked with rustc /);
});

test("a standard library crate that the script does not find fails", async (t) => {
  const w = await workspace(t);
  w.put(`toolchain/lib/rustlib/${TARGET}/lib/libnew_crate-0123456789abcdef.rlib`, "");
  await checkFails(w, /the Rust standard library for x86_64-unknown-linux-gnu contains new_crate, which/);
});

test("markup in the toolchain's copyright list that is not understood fails", async (t) => {
  const w = await workspace(t);
  w.put("toolchain/share/doc/rust/COPYRIGHT-library.html", COPYRIGHT_HTML.replace("2014 Stella", "2014 <b Stella").replace(/<h2 id="out[\s\S]*/, "<p"));
  await checkFails(w, /COPYRIGHT-library\.html has markup that this script does not understand/);
});

test("the toolchain's sources are downloaded when they are not installed, and checked against its manifest", async (t) => {
  const w = await workspace(t);
  await passes(w);
  const top = join(w.root, "pack/rust-src-1/rust-src");
  mkdirSync(join(top, "lib/rustlib"), { recursive: true });
  renameSync(join(w.root, "toolchain/lib/rustlib/src"), join(top, "lib/rustlib/src"));
  execFileSync("tar", ["-czf", "rust-src.tgz", "rust-src-1"], { cwd: join(w.root, "pack") });
  const bytes = readFileSync(join(w.root, "pack/rust-src.tgz"));
  const url = await serve(t, new Map([["/rust-src.tgz", bytes]]));
  const manifest = (hash) => w.put("toolchain/lib/rustlib/multirust-channel-manifest.toml", `[pkg.rust-src.target."*"]\navailable = true\nurl = "${url}/rust-src.tgz"\nhash = "${hash}"\n`);
  manifest(createHash("sha256").update(bytes).digest("hex"));
  await passes(w, "--check");
  manifest("0".repeat(64));
  const r = await w.run("--check");
  assert.equal(r.status, 1);
  assert.match(r.stderr, /does not match the hash in the toolchain's manifest/);
});

test("code that the bundler adds needs its texts, and a review for another Tauri CLI", async (t) => {
  const component = { name: "Setup stub", version: "3", license: "MIT AND Zlib", source: "https://example.test/stub", shipped_in: ["setup.exe"], what: "The setup program.", texts: [{ file: "rust.txt", source: "https://example.test/COPYING" }] };
  const w = await workspace(t, { cli: "2.0.0", bundled: { components: [component] } });
  await checkFails(w, /bundled Setup stub 3 \(MIT AND Zlib\): has only the text of MIT/);
  w.put("scripts/third-party-texts/rust.txt", mit("Rusty") + ZLIB);
  await passes(w);
  await passes(w, "--check");
  assert.match(w.inventory(), /\| Setup stub \| 3 \| MIT AND Zlib \| setup\.exe \| The setup program\. \| https:\/\/example\.test\/stub \|/);
  w.put("apps/desktop/package-lock.json", JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/@tauri-apps/cli": { version: "2.1.0", dev: true } } }));
  await checkFails(w, /what Tauri CLI 2\.0\.0 adds to the installers, but package-lock\.json has 2\.1\.0/);
});
