"""Tests of scripts/release/appimage-licenses.py, which puts the license texts
of the build machine's system libraries into the AppImage. They run against a
small package database and AppDir of their own. Standard library only.

    python3 -I scripts/tests/test_appimage_licenses.py
"""

import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/release/appimage-licenses.py"
spec = importlib.util.spec_from_file_location("appimage_licenses", SCRIPT)
appimage_licenses = importlib.util.module_from_spec(spec)
spec.loader.exec_module(appimage_licenses)

LIBRARIES = "usr/lib/x86_64-linux-gnu"
STATUS = """Package: libweb1
Architecture: amd64
Source: web (1:2.4-1)
Version: 1:2.4-1+b2
Built-Using: gcc-16 (= 16.1.0-2ubuntu1), icon-theme (= 48-1)
Description: a library
 Version: not a field

Package: gio-tls
Version: 2.80-1ubuntu1

Package: libproxy1
Source: libproxy
Version: 0.5-3

Package: unrelated
Version: 9
"""


class AppImageLicenses(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.system = self.tmp / "system"
        self.appdir = self.tmp / "AppDir"
        self.out = self.tmp / "out"
        self.package("libweb1:amd64", [f"/{LIBRARIES}/libweb.so.1"], "Web authors. See /usr/share/common-licenses/LGPL-2.1.\n")
        self.package("gio-tls", [f"/{LIBRARIES}/gio/modules/libtls.so"], "TLS authors\n")
        self.package("libproxy1", [f"/{LIBRARIES}/libproxy/libbackend.so"], "Proxy authors\n")
        self.put(self.system, "usr/share/common-licenses/LGPL-2.1", "The LGPL\n")
        self.put(self.system, "var/lib/dpkg/status", STATUS)
        for path in ("usr/lib/libweb.so.1", "usr/lib/gio/modules/libtls.so", "usr/lib/libbackend.so", "usr/bin/anvil-desktop", "AppRun", "usr/lib/gio/modules/giomodule.cache"):
            self.put(self.appdir, path, "x")

    def put(self, root, path, text):
        file = root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")

    def package(self, name, files, text):
        self.put(self.system, f"var/lib/dpkg/info/{name}.list", "\n".join(["/.", *files]) + "\n")
        for path in files:
            self.put(self.system, path.lstrip("/"), "x")
        self.put(self.system, f"usr/share/doc/{name.split(':')[0]}/copyright", text)

    def run_script(self, *args):
        return subprocess.run([sys.executable, "-I", str(SCRIPT), "--system", str(self.system), *map(str, args)], capture_output=True, text=True, check=False)

    def missing(self):
        return appimage_licenses.missing_texts(self.appdir, appimage_licenses.Packages(self.system))[1]

    def collect(self):
        result = self.run_script("collect", self.appdir, self.out)
        self.assertEqual(result.returncode, 0, result.stderr)
        shutil.copytree(self.out, self.appdir, dirs_exist_ok=True)

    def collect_fails(self, message):
        result = self.run_script("collect", self.appdir, self.out)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(message, result.stderr)
        self.assertFalse(self.out.exists())

    def test_collects_the_text_of_each_package_and_what_it_refers_to(self):
        self.assertEqual(len(self.missing()), 4)
        self.collect()
        self.assertEqual(self.missing(), [])
        found = sorted(p.relative_to(self.out).as_posix() for p in self.out.rglob("*") if p.is_file())
        self.assertEqual(found, ["usr/share/common-licenses/LGPL-2.1", "usr/share/doc/gio-tls/copyright", "usr/share/doc/libproxy1/copyright", "usr/share/doc/libweb1/copyright"])

    def test_a_missing_or_changed_text_is_found(self):
        self.collect()
        for path in ("usr/share/doc/gio-tls/copyright", "usr/share/common-licenses/LGPL-2.1"):
            file = self.appdir / path
            text = file.read_text(encoding="utf-8")
            file.write_text("", encoding="utf-8")
            self.assertEqual(self.missing(), [f"{path}: differs from the package's"])
            file.unlink()
            self.assertEqual(self.missing(), [f"{path}: missing"])
            file.write_text(text, encoding="utf-8")

    def test_a_file_of_no_package_fails(self):
        self.put(self.appdir, "usr/lib/libstray.so", "x")
        self.collect_fails("usr/lib/libstray.so: no installed package owns it")

    def test_a_name_that_a_package_has_elsewhere_is_not_enough(self):
        self.put(self.appdir, "usr/lib/unknown/libtls.so", "x")
        self.collect_fails("usr/lib/unknown/libtls.so: no installed package owns it")

    def test_a_package_without_a_copyright_file_fails(self):
        (self.system / "usr/share/doc/gio-tls/copyright").unlink()
        self.collect_fails("gio-tls: has no usr/share/doc/gio-tls/copyright")

    def test_an_unknown_common_license_fails(self):
        (self.system / "usr/share/common-licenses/LGPL-2.1").unlink()
        self.collect_fails("usr/share/common-licenses/LGPL-2.1: not on this system, but the copyright file of libweb1 refers to it")
        self.put(self.system, "usr/share/common-licenses/LGPL-2.1", "")
        self.collect_fails("usr/share/common-licenses/LGPL-2.1: not on this system")

    def test_an_empty_appdir_fails(self):
        (self.tmp / "empty").mkdir()
        self.appdir = self.tmp / "empty"
        self.collect_fails("no file of a system package found")

    def test_runtime_libraries_must_be_listed(self):
        bundled = json.loads((ROOT / "scripts/third-party-texts/bundled.json").read_text(encoding="utf-8"))
        part = b"  * %s, licensed under the terms of\n    https://example.test\n"
        names = [b"runtime", b"musl libc", b"libfuse", b"squashfuse", b"libzstd", b"zlib"]
        commit = b"https://github.com/AppImage/type2-runtime/commit/fedfad5\n"
        listed = b"".join(part % n for n in names) + commit
        self.assertEqual(appimage_licenses.runtime_problems(listed, bundled), [])
        self.assertEqual(appimage_licenses.runtime_problems(listed + part % b"liblzma", bundled), ["the AppImage runtime contains liblzma, which bundled.json does not list"])
        self.assertEqual(appimage_licenses.runtime_problems(listed + part % b"liblzma (XZ Utils)", bundled), ["the AppImage runtime contains liblzma (XZ Utils), which bundled.json does not list"])
        self.assertEqual(appimage_licenses.runtime_problems(listed.replace(part % b"zlib", b""), bundled), ["the AppImage runtime no longer names zlib: review its entry in bundled.json"])
        self.assertEqual(len(appimage_licenses.runtime_problems(b"no list", bundled)), 1)
        for other, version in ((commit.replace(b"fedfad5", b"0123456"), "0123456"), (b"", "unknown")):
            found = appimage_licenses.runtime_problems(listed.replace(commit, other), bundled)
            self.assertEqual(found, [f"the AppImage runtime is version {version}, but bundled.json has fedfad5: review the runtime's entries and those of its libraries"])

    def test_lists_the_source_of_each_package(self):
        packages = appimage_licenses.Packages(self.system)
        listed, problems = appimage_licenses.source_list(self.appdir, packages)
        self.assertEqual(problems, [])
        self.assertEqual(
            [tuple(p.values()) for p in listed],
            [
                ("gio-tls", "gio-tls", "2.80-1ubuntu1"),
                ("libproxy1", "libproxy", "0.5-3"),
                ("libweb1", "gcc-16", "16.1.0-2ubuntu1"),
                ("libweb1", "icon-theme", "48-1"),
                ("libweb1", "web", "1:2.4-1"),
            ],
        )
        self.put(self.system, "var/lib/dpkg/status", STATUS.replace("Package: gio-tls", "Package: other"))
        self.assertEqual(appimage_licenses.source_list(self.appdir, packages)[1], ["gio-tls: dpkg's status file does not have it, so its source package is unknown"])

    def test_the_filesystem_starts_after_the_section_headers(self):
        header = bytearray(64)
        header[:11] = b"\x7fELF\x02\x01\x01\x00AI\x02"
        struct.pack_into("<Q", header, 40, 64)
        struct.pack_into("<HH", header, 58, 64, 2)
        image = bytes(header) + bytes(128) + b"hsqs"
        self.assertEqual(appimage_licenses.filesystem_offset(image), 192)
        with self.assertRaises(SystemExit):
            appimage_licenses.filesystem_offset(image[:-4] + b"none")


if __name__ == "__main__":
    unittest.main()
