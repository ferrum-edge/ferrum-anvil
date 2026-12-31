// TEMPORARY: remove this package once cheerio depends on domutils 4.
// README.md in this directory says why it exists and how to remove it.
//
// Everything comes from the real, patched domutils 4. Below are only the seven
// exports that domutils 3 had and domutils 4 dropped. Do not add anything else.

export * from "domutils-upstream";

// domutils 3 re-exported these from domhandler. css-select 5 and cheerio-select 2
// use domutils as their adapter and call `isTag` on it for every selector.
export {
  hasChildren,
  isCDATA,
  isComment,
  isDocument,
  isTag,
  isText,
} from "domhandler";

// Same as in domutils 3.2.2, where it was already deprecated.
export function findOneChild(test, nodes) {
  return nodes.find(test);
}
