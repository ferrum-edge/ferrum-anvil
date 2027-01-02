#!/usr/bin/env python3
"""License texts of the system libraries inside the AppImage.

linuxdeploy copies libraries and data of the build machine's Debian or Ubuntu
packages into the AppImage. It adds the `copyright` file of a library that it
copies itself, but not of what its GTK plugin copies (GIO modules, typelibs,
schemas, pixbuf loaders), and not the license texts in
/usr/share/common-licenses that those files refer to.

  appimage-licenses.py collect <AppDir> <out>
      Write every missing text for the files of a bundled AppDir to <out>, as
      usr/share/doc/<package>/copyright and usr/share/common-licenses/<name>.
      The AppImage is then bundled again with them (release.yml).
  appimage-licenses.py check <AppImage>
      Fail if a file in the AppImage belongs to no package and is not a known
      one, if a text is missing or differs from the package's, or if the
      libraries that the AppImage runtime names are not those in
      scripts/third-party-texts/bundled.json. The AppImage is unpacked with
      unsquashfs and never run.

Run it on the machine that bundled the AppImage: it reads the package database.
"""
import argparse
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

BUNDLED = Path(__file__).resolve().parent.parent / "third-party-texts/bundled.json"
DOC = "usr/share/doc"
COMMON = "usr/share/common-licenses"
# Files that come from no package: Anvil's own, and those that the bundler
# writes. THIRD_PARTY_LICENSES.md covers the bundler's.
NOT_PACKAGED = re.compile(
    r"""AppRun(\.wrapped)?
    | [^/]+\.(desktop|png)
    | apprun-hooks/linuxdeploy-plugin-gtk\.sh
    | usr/bin/anvil-desktop
    | usr/lib/Ferrum\ Anvil/licenses/[^/]+
    | usr/share/applications/Ferrum\ Anvil\.desktop
    | usr/share/icons/hicolor/[^/]+/apps/anvil-desktop\.png
    | usr/lib/gdk-pixbuf-2\.0/[^/]+/loaders\.cache
    | usr/lib/gio/modules/giomodule\.cache
    | usr/lib/gtk-3\.0/[^/]+/immodules\.cache
    | usr/share/glib-2\.0/schemas/gschemas\.compiled
    | usr/share/doc/.+
    | usr/share/common-licenses/[^/]+""",
    re.VERBOSE,
)
COMMON_REFERENCE = re.compile(r"/usr/share/common-licenses/([A-Za-z0-9][A-Za-z0-9.+-]*)")
RUNTIME_PART = re.compile(rb"\* +([^\n\0]+?),? +licensed under")


class Packages:
    """Which installed package owns a file, from dpkg's file lists."""

    def __init__(self, system: Path):
        self.system = system
        self.by_path = defaultdict(set)
        self.by_name = defaultdict(set)
        for listing in sorted((system / "var/lib/dpkg/info").glob("*.list")):
            package = listing.stem.split(":")[0]
            for line in listing.read_text(encoding="utf-8").splitlines():
                path = re.sub(r"^/lib", "/usr/lib", line)
                self.by_path[path].add(package)
                if path.startswith("/usr/lib/"):
                    parts = path.split("/")
                    self.by_name[parts[-1]].add(package)
                    self.by_name["/".join(parts[-2:])].add(package)
        if not self.by_path:
            raise SystemExit(f"{system}: no dpkg package database")
        self.library_dirs = sorted(p.name for p in (system / "usr/lib").glob("*-linux-gnu*"))

    def owners(self, path: str) -> set:
        """Packages of `path` in the AppDir, whose usr/lib/ also holds what the system has in usr/lib/<architecture>/."""
        candidates = [f"/{path}"]
        if path.startswith("usr/lib/"):
            rest = path.removeprefix("usr/lib/")
            candidates += [f"/usr/lib/{d}/{rest}" for d in self.library_dirs]
        for candidate in candidates:
            if candidate in self.by_path:
                return self.by_path[candidate]
        if not path.startswith("usr/lib/"):
            return set()
        # A library that linuxdeploy moved from a directory of its own, such as
        # libproxy/libpxbackend-1.0.so, to usr/lib/ itself. Anything deeper must
        # also be in a directory of the same name.
        return self.by_name.get("/".join(rest.split("/")[-2:]), set())

    def copyright(self, package: str):
        try:
            return (self.system / DOC / package / "copyright").read_bytes() or None
        except OSError:
            return None

    def common_license(self, name: str):
        try:
            return (self.system / COMMON / name).read_bytes() or None
        except OSError:
            return None


def required_texts(tree: Path, packages: Packages):
    """({path in the AppDir: text}, problems) for the files in `tree`."""
    owners = set()
    problems = []
    for file in sorted(tree.rglob("*")):
        if file.is_symlink() or not file.is_file():
            continue
        path = file.relative_to(tree).as_posix()
        if NOT_PACKAGED.fullmatch(path):
            continue
        found = packages.owners(path)
        if not found:
            problems.append(f"{path}: no installed package owns it; find its license, then add it to this script or to bundled.json")
        owners |= found
    texts = {}
    for package in sorted(owners):
        text = packages.copyright(package)
        if text is None:
            problems.append(f"{package}: has no {DOC}/{package}/copyright")
        else:
            texts[f"{DOC}/{package}/copyright"] = text
    names = {m.rstrip(".-+") for t in texts.values() for m in COMMON_REFERENCE.findall(t.decode("utf-8", "replace"))}
    for name in sorted(names):
        text = packages.common_license(name)
        if text is None:
            users = [p.split("/")[-2] for p, t in texts.items() if f"/{COMMON}/{name}".encode() in t]
            problems.append(f"{COMMON}/{name}: not on this system, but the copyright file of {', '.join(users)} refers to it")
        else:
            texts[f"{COMMON}/{name}"] = text
    if not owners:
        problems.append("no file of a system package found: is this an AppDir?")
    return texts, problems


def missing_texts(tree: Path, packages: Packages):
    """(number of texts, problems) for an unpacked AppImage."""
    texts, problems = required_texts(tree, packages)
    for path, text in texts.items():
        file = tree / path
        if not file.is_file():
            problems.append(f"{path}: missing")
        elif file.read_bytes() != text:
            problems.append(f"{path}: differs from the package's")
    return len(texts), problems


def runtime_problems(runtime: bytes, bundled: dict):
    """Differences between the libraries that the AppImage runtime says it contains and bundled.json."""
    named = {m.decode() for m in RUNTIME_PART.findall(runtime)}
    if not named:
        return ["the AppImage runtime no longer names its libraries: review its entries in bundled.json"]
    known = {c["runtime_name"] for c in bundled["components"] if "runtime_name" in c}
    return [f"the AppImage runtime contains {n}, which bundled.json does not list" for n in sorted(named - known)] + [
        f"the AppImage runtime no longer names {n}: review its entry in bundled.json" for n in sorted(known - named)
    ]


def filesystem_offset(image: bytes) -> int:
    """Where the SquashFS image starts: after the section headers of the ELF runtime."""
    if image[:6] != b"\x7fELF\x02\x01" or image[8:11] != b"AI\x02":
        raise SystemExit("not a 64-bit little-endian Type 2 AppImage")
    table = struct.unpack_from("<Q", image, 40)[0]
    size, count = struct.unpack_from("<HH", image, 58)
    offset = table + size * count
    if image[offset : offset + 4] != b"hsqs":
        raise SystemExit(f"no SquashFS image at offset {offset}")
    return offset


def report(problems, done: str) -> int:
    for problem in problems:
        print(f"::error::AppImage license texts: {problem}", file=sys.stderr)
    if not problems:
        print(done)
    return 1 if problems else 0


def collect(appdir: Path, out: Path, packages: Packages) -> int:
    texts, problems = required_texts(appdir, packages)
    if problems:
        return report(problems, "")
    for path, text in texts.items():
        file = out / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(text)
    return report([], f"wrote {len(texts)} license texts to {out}")


def check(appimage: Path, packages: Packages, bundled: dict) -> int:
    image = appimage.read_bytes()
    offset = filesystem_offset(image)
    unsquashfs = shutil.which("unsquashfs")
    if not unsquashfs:
        raise SystemExit("unsquashfs (squashfs-tools) is required")
    with tempfile.TemporaryDirectory(prefix="anvil-appimage-") as tmp:
        tree = Path(tmp) / "root"
        command = [unsquashfs, "-no-progress", "-no-xattrs", "-strict-errors", "-quiet", "-d", str(tree), "-o", str(offset), str(appimage)]
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        count, problems = missing_texts(tree, packages)
    return report(problems + runtime_problems(image[:offset], bundled), f"ok: {appimage.name} has all {count} license texts of its system packages")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--system", type=Path, default=Path("/"), help=argparse.SUPPRESS)  # for the tests
    commands = parser.add_subparsers(dest="command", required=True)
    c = commands.add_parser("collect")
    c.add_argument("appdir", type=Path)
    c.add_argument("out", type=Path)
    commands.add_parser("check").add_argument("appimage", type=Path)
    args = parser.parse_args(argv)
    packages = Packages(args.system)
    if args.command == "collect":
        return collect(args.appdir, args.out, packages)
    return check(args.appimage, packages, json.loads(BUNDLED.read_text(encoding="utf-8")))


if __name__ == "__main__":
    sys.exit(main())
