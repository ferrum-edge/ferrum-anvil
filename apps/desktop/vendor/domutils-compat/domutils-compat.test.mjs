// @vitest-environment node
//
// Guards the temporary domutils shim (see README.md in this directory). The
// modules are loaded the way WebdriverIO loads them, from its own location and
// by Node.js itself, so these tests see what the E2E run sees.
import { readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";

// vitest runs in apps/desktop.
const root = process.cwd();
const shimDir = realpathSync(join(root, "vendor/domutils-compat"));
const fromWebdriverIO = createRequire(realpathSync(join(root, "node_modules/webdriverio/package.json")));
const fromCheerio = createRequire(fromWebdriverIO.resolve("cheerio"));
const fromShim = createRequire(join(shimDir, "index.js"));
const lock = JSON.parse(readFileSync(join(root, "package-lock.json"), "utf8")).packages;

const REMOVE =
  "No installed package needs domutils 3 any more, so the shim has done its job. " +
  "Remove it: apps/desktop/vendor/domutils-compat/README.md, \"How to remove it\".";

/** Lockfile entries, other than the root and the shim, that depend on domutils. */
const consumers = Object.entries(lock).filter(
  ([path, entry]) => path !== "" && !path.startsWith("vendor/") && entry.dependencies?.domutils,
);

describe("domutils shim", () => {
  it("is still needed", () => {
    const onVersion3 = consumers.filter(([, entry]) => /^[\^~]?3\./.test(entry.dependencies.domutils));
    expect(onVersion3.length, REMOVE).toBeGreaterThan(0);
  });

  it("is the only domutils that any package gets, on top of a patched release", () => {
    const copies = Object.entries(lock).filter(
      ([path, entry]) => path.endsWith("node_modules/domutils") || entry.name === "domutils",
    );
    expect(copies.map(([path]) => path).sort()).toEqual([
      "node_modules/domutils",
      "node_modules/domutils-upstream",
      "vendor/domutils-compat",
    ]);
    expect(lock["node_modules/domutils"]).toEqual({ resolved: "vendor/domutils-compat", link: true });

    // GHSA-42h4-gpjh-8xhf and the related advisories are fixed in 4.1.0.
    const [major, minor] = lock["node_modules/domutils-upstream"].version.split(".").map(Number);
    expect(major).toBe(4);
    expect(minor).toBeGreaterThanOrEqual(1);

    for (const name of ["cheerio-select", "htmlparser2"]) {
      const resolve = createRequire(fromCheerio.resolve(name)).resolve;
      expect(dirname(realpathSync(resolve("domutils"))), name).toBe(shimDir);
    }
    expect(dirname(realpathSync(fromCheerio.resolve("domutils")))).toBe(shimDir);
  });

  it("adds exactly the exports that domutils 4 dropped", () => {
    const shim = Object.keys(fromCheerio("domutils"));
    const upstream = Object.keys(fromShim("domutils-upstream"));
    expect(shim.filter((name) => !upstream.includes(name)).sort()).toEqual([
      "findOneChild",
      "hasChildren",
      "isCDATA",
      "isComment",
      "isDocument",
      "isTag",
      "isText",
    ]);
    expect(upstream.filter((name) => !shim.includes(name))).toEqual([]);
  });

  const HTML =
    '<!-- top --><div id="a"><p class="x">one <b>two</b></p><!-- in --><p>three</p><ul><li>1</li><li>2</li></ul></div>';

  // WebdriverIO imports cheerio as an ES module; both builds use the shim.
  describe.each([
    ["import", () => import(/* @vite-ignore */ "cheerio")],
    ["require", async () => fromWebdriverIO("cheerio")],
  ])("cheerio through %s", (_, loadCheerio) => {
    it("answers selectors", async () => {
      const $ = (await loadCheerio()).load(HTML);
      const count = (selector) => $(selector).length;
      expect(count("p")).toBe(2);
      expect(count("#a > p.x")).toBe(1);
      expect(count("p + p")).toBe(1);
      expect(count("p ~ ul")).toBe(1);
      expect(count("p:has(b)")).toBe(1);
      expect(count("p:not(.x)")).toBe(1);
      expect(count("li:first-child")).toBe(1);
      expect(count("li:nth-child(2)")).toBe(1);
      expect(count("p:contains(three)")).toBe(1);
      expect(count("li:eq(1)")).toBe(1);
      expect($("div").find("b").text()).toBe("two");
      expect($("b").closest("div").attr("id")).toBe("a");
      expect($("li").last().prev().text()).toBe("1");
    });

    it("changes a document the way WebdriverIO's getHTML does", async () => {
      const $ = (await loadCheerio()).load(HTML);
      $("ul").remove();
      const removeComments = (node) =>
        $(node)
          .contents()
          .each((_index, child) => {
            if (child.type === "comment") $(child).remove();
            else removeComments(child);
          });
      removeComments($.root()[0]);
      $("p.x").append("<i>new</i>");
      expect($("body").html()).toBe('<div id="a"><p class="x">one <b>two</b><i>new</i></p><p>three</p></div>');
    });
  });
});
