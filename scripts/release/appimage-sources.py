#!/usr/bin/env python3
"""Source code of the system libraries inside the AppImage, as a release asset.

Several of them (WebKitGTK, GTK, GLib and libfuse among others) are under the
LGPL, which asks whoever distributes a library to offer its source as well.

  appimage-sources.py <list.json> <out.tar>

<list.json> comes from `appimage-licenses.py check --sources`. The archive has
the Ubuntu source package of every package in it, in the version that was
copied into the AppImage, and the `source_archive`s of
scripts/third-party-texts/bundled.json: the AppImage runtime and the libfuse
that is linked into it. The run fails if any source cannot be found.

Ubuntu's package index lists only current versions, and a build machine's image
may be older, so the files come from Launchpad, which keeps all of them. Each is
checked against the SHA-256 in the package's .dsc file. Nothing is unpacked or run.
"""
import argparse
import hashlib
import http.client
import json
import os
import re
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BUNDLED = Path(__file__).resolve().parent.parent / "third-party-texts/bundled.json"
LAUNCHPAD = "https://launchpad.net/ubuntu/+archive/primary/+sourcefiles"
CHECKSUMS = re.compile(r"^Checksums-Sha256: *\n((?: .+\n)+)", re.MULTILINE)
FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+~_-]*")
GITHUB_ASSET_LIMIT = 2 * 1024**3
ATTEMPTS = 5

README = """# Source code of the libraries in {appimage}

`{appimage}` contains libraries of the Ubuntu system that built it. This archive
has their source code, so that you can read, change and replace them. Their
licenses are in the AppImage, in `usr/share/doc/<package>/copyright`.

- `ubuntu/<source package>_<version>/`: the source packages that Ubuntu built the
  libraries from. `dpkg-source -x <file>.dsc` unpacks one with Ubuntu's patches,
  and its `debian/` directory has the build instructions.
- `runtime/`: the program at the start of the AppImage and libfuse, which is
  linked into it. The runtime's `patches/` has its change to libfuse, and its
  `scripts/` build both.
- `packages.json`: the source package of each library package in the AppImage.

## Changes to Ubuntu's files

Anvil does not change the source code. When the AppImage is built, the tools
change the compiled files:

- linuxdeploy strips debug symbols and sets the library search path (`RUNPATH`)
  to the AppImage's own directories.
- Tauri replaces `/usr` with `././` in the files named `libwebkit*`:
  `sed -i -e "s|/usr|././|g"`.

## Use a changed library

1. `./{appimage} --appimage-extract` unpacks the AppImage to `squashfs-root/`.
2. Replace the library in `squashfs-root/usr/lib/` with your build.
3. Start `squashfs-root/AppRun`, or make a new AppImage with
   [appimagetool](https://github.com/AppImage/appimagetool). Its `--runtime-file`
   option takes a runtime that you built, for example with a changed libfuse.
"""


def fetch(url: str, target: Path, sha256: str | None = None) -> None:
    """Downloads `url` to `target`, with retries, and checks its hash."""
    for attempt in range(1, ATTEMPTS + 1):
        digest = hashlib.sha256()
        try:
            with urllib.request.urlopen(url, timeout=60) as response, target.open("wb") as out:
                while chunk := response.read(1 << 20):
                    digest.update(chunk)
                    out.write(chunk)
            if sha256 and digest.hexdigest() != sha256:
                raise ValueError(f"its SHA-256 is {digest.hexdigest()}, not {sha256}")
            return
        except (OSError, ValueError, http.client.HTTPException) as error:  # URLError and timeouts are OSErrors
            gone = isinstance(error, urllib.error.HTTPError) and error.code in (404, 410)
            if gone or attempt == ATTEMPTS:
                raise SystemExit(f"::error::AppImage library sources: {url}: {error}") from error
            time.sleep(2**attempt)


def dsc_files(text: str, source: str, version: str) -> dict:
    """{file name: SHA-256} of the source package that the .dsc file `text` describes."""
    lines = text.splitlines()
    block = CHECKSUMS.search(text)
    if f"Source: {source}" not in lines or f"Version: {version}" not in lines or not block:
        raise SystemExit(f"::error::AppImage library sources: the .dsc file of {source} {version} is not for that version or has no checksums")
    files = {name: sha256 for sha256, _size, name in (line.split() for line in block[1].splitlines())}
    if bad := [name for name in files if not FILE_NAME.fullmatch(name)]:
        raise SystemExit(f"::error::AppImage library sources: {source} {version}: unexpected file name {bad[0]!r}")
    return files


def without_epoch(version: str) -> str:
    return version.split(":", 1)[-1]


def source_package(source: str, version: str, out: Path, launchpad: str) -> None:
    """Downloads one Ubuntu source package to `out`."""
    directory = out / f"{source}_{without_epoch(version)}"
    directory.mkdir(parents=True)
    base = f"{launchpad}/{urllib.parse.quote(source)}/{urllib.parse.quote(version)}"
    dsc = directory / f"{source}_{without_epoch(version)}.dsc"
    fetch(f"{base}/{urllib.parse.quote(dsc.name)}", dsc)
    for name, sha256 in dsc_files(dsc.read_text(encoding="utf-8"), source, version).items():
        fetch(f"{base}/{urllib.parse.quote(name)}", directory / name, sha256)


def pack(tree: Path, out: Path, epoch: int) -> None:
    """An uncompressed tar of `tree` (its files are compressed already) that depends on nothing but their content and `epoch`."""
    with tarfile.open(out, "w", format=tarfile.PAX_FORMAT) as tar:
        for file in sorted(p for p in tree.rglob("*") if p.is_file()):
            info = tarfile.TarInfo(f"{out.stem}/{file.relative_to(tree).as_posix()}")
            info.size, info.mtime, info.mode = file.stat().st_size, epoch, 0o644
            with file.open("rb") as content:
                tar.addfile(info, content)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("list", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--launchpad", default=LAUNCHPAD, help=argparse.SUPPRESS)  # these two for the tests
    parser.add_argument("--bundled", type=Path, default=BUNDLED, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    listed = json.loads(args.list.read_text(encoding="utf-8"))
    sources = sorted({(p["source"], p["version"]) for p in listed["packages"]})
    archives = [c["source_archive"] for c in json.loads(args.bundled.read_text(encoding="utf-8"))["components"] if "source_archive" in c]
    if not sources or not archives:
        raise SystemExit("::error::AppImage library sources: the list or bundled.json names no source")
    with tempfile.TemporaryDirectory(prefix="anvil-sources-", dir=args.out.resolve().parent) as tmp:
        tree = Path(tmp)
        (tree / "runtime").mkdir()
        with ThreadPoolExecutor(max_workers=6) as pool:
            jobs = [pool.submit(source_package, source, version, tree / "ubuntu", args.launchpad) for source, version in sources]
            jobs += [pool.submit(fetch, a["url"], tree / "runtime" / a.get("file", a["url"].rsplit("/", 1)[1]), a["sha256"]) for a in archives]
            try:
                for job in jobs:
                    job.result()
            except SystemExit:
                pool.shutdown(cancel_futures=True)
                raise
        (tree / "README.md").write_text(README.format(appimage=listed["appimage"]), encoding="utf-8")
        (tree / "packages.json").write_bytes(args.list.read_bytes())
        pack(tree, args.out, int(os.environ.get("SOURCE_DATE_EPOCH", "0")))
    size = args.out.stat().st_size
    if size >= GITHUB_ASSET_LIMIT:
        raise SystemExit(f"::error::AppImage library sources: {args.out.name} has {size} bytes, more than GitHub accepts for a release asset: split it")
    print(f"wrote {args.out.name}: {len(sources)} Ubuntu source packages and {len(archives)} other archives, {size / 1e6:.0f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
