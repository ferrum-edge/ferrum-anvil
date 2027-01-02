"""Tests of scripts/release/appimage-sources.py, which downloads the source code
of the AppImage's libraries. They run against a local server. Standard library only.

    python3 -I scripts/tests/test_appimage_sources.py
"""

import functools
import hashlib
import http.server
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/release/appimage-sources.py"
spec = importlib.util.spec_from_file_location("appimage_sources", SCRIPT)
appimage_sources = importlib.util.module_from_spec(spec)
spec.loader.exec_module(appimage_sources)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_):
        pass


class AppImageSources(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.www = self.tmp / "www"
        self.www.mkdir()
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=str(self.www)))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_port}"
        self.source("web", "1:2.4-1", {"web_2.4.orig.tar.xz": b"web", "web_2.4-1.debian.tar.xz": b"patches"})
        self.source("libproxy", "0.5-3", {"libproxy_0.5.orig.tar.gz": b"proxy"})
        (self.www / "fuse.tar.xz").write_bytes(b"fuse")
        self.archive = {"url": f"{self.url}/fuse.tar.xz", "sha256": sha256(b"fuse")}
        self.packages = [("libweb1", "web", "1:2.4-1"), ("libweb-data", "web", "1:2.4-1"), ("libproxy1", "libproxy", "0.5-3")]
        self.out = self.tmp / "Ferrum-Anvil_1.2.3_appimage-sources.tar"

    def source(self, name, version, files):
        directory = self.www / name / version
        directory.mkdir(parents=True, exist_ok=True)
        for file, data in files.items():
            (directory / file).write_bytes(data)
        sums = "".join(f" {sha256(data)} {len(data)} {file}\n" for file, data in files.items())
        self.dsc = directory / f"{name}_{version.split(':')[-1]}.dsc"
        self.dsc.write_text(f"-----BEGIN PGP SIGNED MESSAGE-----\n\nSource: {name}\nVersion: {version}\nChecksums-Sha256:\n{sums}Files:\n 0 0 {name}\n", encoding="utf-8")

    def run_script(self):
        listing, bundled = self.tmp / "list.json", self.tmp / "bundled.json"
        listing.write_text(json.dumps({"appimage": "Ferrum-Anvil_1.2.3_amd64.AppImage", "packages": [dict(zip(("package", "source", "version"), p)) for p in self.packages]}), encoding="utf-8")
        bundled.write_text(json.dumps({"components": [{"name": "zlib"}, {"name": "libfuse", "source_archive": self.archive}]}), encoding="utf-8")
        command = [sys.executable, "-I", str(SCRIPT), str(listing), str(self.out), "--launchpad", self.url, "--bundled", str(bundled)]
        return subprocess.run(command, capture_output=True, text=True, check=False)

    def fails(self, message):
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(message, result.stderr)
        self.assertFalse(self.out.exists())
        self.assertEqual([p.name for p in self.tmp.glob("anvil-sources-*")], [])

    def test_packs_each_source_once_with_the_readme_and_the_list(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        with tarfile.open(self.out) as tar:
            files = {m.name.removeprefix("Ferrum-Anvil_1.2.3_appimage-sources/"): tar.extractfile(m).read() for m in tar}
        self.assertEqual(
            sorted(files),
            [
                "README.md",
                "packages.json",
                "runtime/fuse.tar.xz",
                "ubuntu/libproxy_0.5-3/libproxy_0.5-3.dsc",
                "ubuntu/libproxy_0.5-3/libproxy_0.5.orig.tar.gz",
                "ubuntu/web_2.4-1/web_2.4-1.debian.tar.xz",
                "ubuntu/web_2.4-1/web_2.4-1.dsc",
                "ubuntu/web_2.4-1/web_2.4.orig.tar.xz",
            ],
        )
        self.assertEqual(files["ubuntu/web_2.4-1/web_2.4.orig.tar.xz"], b"web")
        self.assertIn(b"Ferrum-Anvil_1.2.3_amd64.AppImage", files["README.md"])
        first = self.out.read_bytes()
        self.out.unlink()
        again = self.run_script()
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(self.out.read_bytes(), first)

    def test_a_source_that_is_not_there_fails(self):
        self.packages.append(("private1", "private", "1.0"))
        self.fails(f"{self.url}/private/1.0/private_1.0.dsc: HTTP Error 404")

    def test_a_dsc_of_another_version_fails(self):
        self.dsc.write_text(self.dsc.read_text(encoding="utf-8").replace("Version: 0.5-3", "Version: 0.5-4"), encoding="utf-8")
        self.fails("libproxy 0.5-3 is not for that version")

    def test_a_file_name_that_leaves_the_directory_fails(self):
        self.dsc.write_text(self.dsc.read_text(encoding="utf-8").replace("libproxy_0.5.orig.tar.gz", "../libproxy.tar.gz"), encoding="utf-8")
        self.fails("unexpected file name '../libproxy.tar.gz'")

    def test_a_changed_file_is_downloaded_again_and_then_fails(self):
        with mock.patch.object(appimage_sources.time, "sleep") as sleep, self.assertRaises(SystemExit) as failure:
            appimage_sources.fetch(self.archive["url"], self.tmp / "fuse", "0" * 64)
        self.assertIn(f"its SHA-256 is {self.archive['sha256']}, not 000", str(failure.exception))
        self.assertEqual(sleep.call_count, appimage_sources.ATTEMPTS - 1)

    def test_an_empty_list_fails(self):
        self.packages = []
        self.fails("names no source")


if __name__ == "__main__":
    unittest.main()
