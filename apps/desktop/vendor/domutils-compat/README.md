# domutils shim (temporary)

This package takes the place of `domutils` in the desktop app's development
dependencies. It is the real, patched domutils 4 plus the seven exports that
domutils 4 dropped and cheerio 1.2.0 still uses. **Remove it once cheerio
depends on domutils 4** ([how](#how-to-remove-it)).

It is test tooling only. `domutils` reaches this repository through WebdriverIO,
which runs the native E2E suite; nothing here is in the shipped app.

## Why it exists

domutils up to 4.0.2 has denial of service advisories: a deeply nested or very
wide document keeps the CPU busy for a long time. All are fixed in 4.1.0, and
there is no fix for 3.x:

- [GHSA-42h4-gpjh-8xhf](https://github.com/advisories/GHSA-42h4-gpjh-8xhf) (high)
- [GHSA-67qx-9g9r-35qr](https://github.com/advisories/GHSA-67qx-9g9r-35qr) (high)
- [GHSA-qx47-vpjg-465w](https://github.com/advisories/GHSA-qx47-vpjg-465w)
- [GHSA-pvqx-4ghw-x6gp](https://github.com/advisories/GHSA-pvqx-4ghw-x6gp)
- [GHSA-f3vc-4w2g-4762](https://github.com/advisories/GHSA-f3vc-4w2g-4762)
- [GHSA-5pwf-qwq7-cwxj](https://github.com/advisories/GHSA-5pwf-qwq7-cwxj)

These packages ask for domutils 3, and on 2026-12-31 no release of cheerio or
cheerio-select asks for 4:

```text
webdriverio → cheerio 1.2.0 → domutils ^3.2.2
                            → htmlparser2 10.1.0 → domutils ^3.2.2
                            → cheerio-select 2.1.0 → domutils ^3.0.1
                                                   → css-select 5.2.2 → domutils ^3.0.1
```

A plain override (`"domutils": "^4.1.2"`) installs without a warning and then
fails on every selector with `adapter.isTag is not a function`: domutils 4 no
longer re-exports `isTag`, `isText`, `isCDATA`, `isComment`, `isDocument` and
`hasChildren` from domhandler, and drops the deprecated `findOneChild`.
Overriding css-select to 7 does not help, because cheerio-select 2.1.0 calls
`DomUtils.isTag` itself and uses css-select internals that 7 does not have.

Upstream has the change on the main branches of cheerio and cheerio-select, not
yet in a release: [cheeriojs/cheerio#5852](https://github.com/cheeriojs/cheerio/issues/5852).

## How it works

| Where | What |
| --- | --- |
| `index.js` | Re-exports domutils 4 and adds the seven exports |
| `package.json` here | Named `domutils`; gets the real one from npm under the alias `domutils-upstream` |
| `devDependencies` in `apps/desktop/package.json` | `"domutils": "file:vendor/domutils-compat"` |
| `overrides` in `apps/desktop/package.json` | `"domutils": "$domutils"`, so every package gets the shim |
| `domutils-compat.test.mjs` | Runs with `npm test`; see below |

Both entries in `apps/desktop/package.json` are needed. With `file:` in
`overrides` alone, npm resolves the path from each package that depends on
domutils and writes a lockfile that installs without `domutils-upstream`.

The six domhandler functions come from domhandler 5, which cheerio 1.2.0 uses
to build its documents. There are no type declarations: nothing in this
repository imports the shim from TypeScript.

To take a newer domutils 4, run `npm update domutils-upstream` in
`apps/desktop`, and set `version` in this directory's `package.json` to match.

## When to remove it

`npm test` fails in "is still needed" as soon as no installed package asks for
domutils 3. That happens when an update brings the fixed cheerio into
`package-lock.json`. A new cheerio release alone does not change the lockfile,
so also check now and then (in `apps/desktop`):

```sh
npm view cheerio version dependencies.domutils dependencies.cheerio-select
npm view cheerio-select version dependencies.domutils
npm view webdriverio@9 dependencies.cheerio
```

It is time when cheerio **and** the cheerio-select it depends on ask for
domutils `^4.1.0` or later, and WebdriverIO's range accepts that cheerio
version. If the fixed cheerio is a new major version that WebdriverIO does not
accept yet, wait for WebdriverIO, or replace the shim with a `cheerio` override
and run the E2E suite.

## How to remove it

Use the npm version that `packageManager` pins, in `apps/desktop`:

1. In `package.json`, delete `"domutils"` from `devDependencies` and from
   `overrides`.
2. Delete `vendor/domutils-compat/`, and `vendor/` if it is empty.
3. Run `npm install`, then `npm update cheerio domutils`. Naming domutils too
   merges the separate copies that `npm install` leaves under each package that
   uses it. Do not use `npm dedupe`: it changes unrelated packages.
4. Check the result:

   ```sh
   npm ls domutils      # every copy is 4.1.0 or later; no "vendor/domutils-compat"
   npm audit            # no domutils advisory
   npm run e2e:typecheck && npm test
   npm run e2e:build && npm run e2e
   ```

5. Delete the paragraph on the shim in `docs/release.md` ("npm"), and add a line
   to `CHANGELOG.md`.

Keep the rule in `scripts/licenses.mjs` that skips `link` entries: it is right
for any local package. The `css-what` and `parse5` overrides are for other
advisories; the fixed cheerio may make them unnecessary too, so check them at
the same time.
