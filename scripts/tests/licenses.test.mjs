// Tests of scripts/licenses.mjs, run in hosted CI with `node --test`. Each test
// runs a copy of the script in a small workspace of its own: two shipped
// packages, third-party crates under vendor/ and npm packages served by a local
// registry. It needs cargo and tar, and no network.
import { execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.
`;
const ZLIB = `Copyright (c) 2021 Zoe

This software is provided 'as-is', without any express or implied warranty.

2. Altered source versions must be plainly marked as such.
`;

/** A workspace whose packages all have their license text. `crates` maps a vendored crate to its license and files. */
async function workspace(t, { crates = {}, npm = {}, index = {} } = {}) {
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
  put("deny.toml", '[graph]\ntargets = ["x86_64-unknown-linux-gnu"]\n\n[licenses]\nallow = ["MIT", "Zlib", "Apache-2.0"]\n');
  put("scripts/third-party-texts/index.json", JSON.stringify({ add: [], skip: [], ...index }));
  for (const file of ["scripts/licenses.mjs", "rust-toolchain.toml"]) copyFileSync(join(REPO, file), join(root, file));

  const packages = { "": { name: "ui" } };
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
    const server = createServer((req, res) => res.end(tarballs.get(req.url)));
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    t.after(() => {
      server.closeAllConnections();
      server.close();
    });
    for (const p of Object.values(packages)) if (p.resolved) p.resolved = `http://127.0.0.1:${server.address().port}${p.resolved}`;
  }
  put("apps/desktop/package-lock.json", JSON.stringify({ lockfileVersion: 3, packages }));
  execFileSync("cargo", ["generate-lockfile", "--offline"], { cwd: root, stdio: "pipe" });

  return {
    root,
    put,
    remove: (path) => rmSync(join(root, path)),
    inventory: () => readFileSync(join(root, "THIRD_PARTY_LICENSES.md"), "utf8"),
    /** Runs the script; asynchronous, because this process serves the npm tarballs. */
    run: (...args) =>
      new Promise((resolve) => {
        execFile(process.execPath, [join(root, "scripts/licenses.mjs"), ...args], { cwd: root, encoding: "utf8" }, (error, stdout, stderr) =>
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
});
