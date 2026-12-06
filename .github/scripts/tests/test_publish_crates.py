"""Tests for publish_crates.py, the crates.io release helper.

Nothing here reaches the network or runs cargo: the index, cargo and the
clock are replaced, so the plan, resume and rate-limit logic run fast and
deterministically.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

HELPER = Path(__file__).resolve().parent.parent / "publish_crates.py"
_spec = importlib.util.spec_from_file_location("publish_crates", HELPER)
assert _spec and _spec.loader
pc = importlib.util.module_from_spec(_spec)
sys.modules["publish_crates"] = pc
_spec.loader.exec_module(pc)


def crate(name: str, version: str = "1.2.3", manifest: str | None = None):
    return pc.Crate(name, version, manifest)


class FakeWorkspace:
    """Stands in for `Workspace`: fixed candidates and package digests."""

    def __init__(self, extras=(), members=(), digests=None):
        self.extras = list(extras)
        self.members = list(members)
        self.digests = digests or {}
        self.packaged: list[list] = []
        self.commands: list[list[str]] = []

    @property
    def candidates(self):
        return self.extras + self.members

    def package_digests(self, crates, overlay):
        self.packaged.append(list(crates))
        return {c: self.digests[c.name] for c in crates}

    def cargo(self, verb, crates, *options):
        command = ["cargo", verb, *options, *[c.name for c in crates]]
        self.commands.append(command)
        return command


_ERRORS: list[urllib.error.HTTPError] = []


def http_error(code: int) -> urllib.error.HTTPError:
    error = urllib.error.HTTPError("https://index.crates.io/x", code, "x", {}, io.BytesIO(b""))
    _ERRORS.append(error)
    return error


class IndexTests(unittest.TestCase):
    def tearDown(self):
        while _ERRORS:
            _ERRORS.pop().close()

    def test_index_path_follows_the_sparse_layout(self):
        self.assertEqual(pc.index_path("a"), "1/a")
        self.assertEqual(pc.index_path("ab"), "2/ab")
        self.assertEqual(pc.index_path("abc"), "3/a/abc")
        self.assertEqual(pc.index_path("Ferrum-Alloy"), "fe/rr/ferrum-alloy")

    def test_only_a_404_means_never_published(self):
        with mock.patch.object(pc.urllib.request, "urlopen", side_effect=http_error(404)):
            self.assertIsNone(pc.fetch("https://index.crates.io/x"))

    def test_a_403_is_retried_then_reported_not_read_as_absent(self):
        with mock.patch.object(
            pc.urllib.request, "urlopen", side_effect=http_error(403)
        ) as urlopen, mock.patch.object(pc.time, "sleep"):
            with self.assertRaisesRegex(pc.Failure, "HTTP 403"):
                pc.fetch("https://index.crates.io/x")
        self.assertEqual(urlopen.call_count, pc.LOOKUP_ATTEMPTS)

    def test_a_transient_error_is_retried(self):
        body = mock.MagicMock()
        body.__enter__.return_value.read.return_value = b'{"vers":"1.0.0"}\n'
        with mock.patch.object(
            pc.urllib.request, "urlopen", side_effect=[http_error(503), body]
        ), mock.patch.object(pc.time, "sleep"):
            self.assertEqual(pc.fetch("https://index.crates.io/x"), '{"vers":"1.0.0"}\n')

    def test_an_unexpected_status_fails_at_once(self):
        with mock.patch.object(pc.urllib.request, "urlopen", side_effect=http_error(410)):
            with self.assertRaisesRegex(pc.Failure, "HTTP 410"):
                pc.fetch("https://index.crates.io/x")

    def test_index_entries_are_keyed_by_version(self):
        lines = '{"vers":"1.0.0","cksum":"a"}\n\n{"vers":"1.1.0","cksum":"b","yanked":true}\n'
        with mock.patch.object(pc, "fetch", return_value=lines):
            entries = pc.index_entries("x")
        self.assertEqual(sorted(entries), ["1.0.0", "1.1.0"])
        self.assertTrue(entries["1.1.0"]["yanked"])
        with mock.patch.object(pc, "fetch", return_value=None):
            self.assertEqual(pc.index_entries("x"), {})


class SelectionTests(unittest.TestCase):
    def test_publishable_means_any_registry_or_crates_io(self):
        self.assertTrue(pc.is_publishable({"publish": None}))
        self.assertTrue(pc.is_publishable({}))
        self.assertTrue(pc.is_publishable({"publish": ["crates-io"]}))
        self.assertFalse(pc.is_publishable({"publish": []}))
        self.assertFalse(pc.is_publishable({"publish": ["other-registry"]}))

    def test_extras_go_first_one_at_a_time_then_the_members_together(self):
        a, b = crate("a", manifest="a/Cargo.toml"), crate("b", manifest="b/Cargo.toml")
        x, y = crate("x"), crate("y")
        self.assertEqual(pc.groups([a, x, b, y]), [[a], [b], [x, y]])
        self.assertEqual(pc.groups([x]), [[x]])
        self.assertEqual(pc.groups([]), [])


class PlanTests(unittest.TestCase):
    def plan(self, workspace, index):
        with mock.patch.object(pc, "index_entries", side_effect=lambda n: index.get(n, {})):
            with contextlib.redirect_stdout(io.StringIO()):
                return pc.plan(workspace)

    def test_unpublished_versions_are_pending(self):
        x, y = crate("x"), crate("y")
        workspace = FakeWorkspace(members=[x, y])
        index = {"y": {"1.0.0": {"vers": "1.0.0", "cksum": "old"}}}
        self.assertEqual(self.plan(workspace, index), [x, y])
        self.assertEqual(workspace.packaged, [])

    def test_a_published_version_is_skipped_only_with_this_checkouts_checksum(self):
        x, y = crate("x"), crate("y")
        workspace = FakeWorkspace(members=[x, y], digests={"x": "same"})
        index = {"x": {"1.2.3": {"vers": "1.2.3", "cksum": "same"}}}
        self.assertEqual(self.plan(workspace, index), [y])
        self.assertEqual(workspace.packaged, [[x]])

    def test_a_published_version_with_other_contents_fails(self):
        x = crate("x")
        workspace = FakeWorkspace(members=[x], digests={"x": "ours"})
        index = {"x": {"1.2.3": {"vers": "1.2.3", "cksum": "theirs"}}}
        with self.assertRaisesRegex(pc.Failure, "was not published from this release"):
            self.plan(workspace, index)

    def test_a_yanked_version_fails(self):
        x = crate("x")
        index = {"x": {"1.2.3": {"vers": "1.2.3", "cksum": "c", "yanked": True}}}
        with self.assertRaisesRegex(pc.Failure, "yanked"):
            self.plan(FakeWorkspace(members=[x]), index)


class PublishTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(pc.time, "sleep")
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)
        out = contextlib.redirect_stdout(io.StringIO())
        out.__enter__()
        self.addCleanup(out.__exit__, None, None, None)

    def test_a_rate_limit_waits_and_resumes_with_what_is_still_missing(self):
        x, y = crate("x"), crate("y")
        workspace = FakeWorkspace(members=[x, y])
        published: set[str] = set()

        def index(name):
            return {"1.2.3": {}} if name in published else {}

        def run_publish(command):
            if len(workspace.commands) == 1:
                published.add("x")  # x went out, then crates.io said 429
                return False
            published.update(n for n in command if n in ("x", "y"))
            return True

        with mock.patch.object(pc, "index_entries", side_effect=index), mock.patch.object(
            pc, "run_publish", side_effect=run_publish
        ):
            pc.publish(workspace, [x, y], None, rate_limit_minutes=60)
        self.assertEqual(workspace.commands[-1][-1:], ["y"])
        self.assertNotIn("x", workspace.commands[-1])
        self.assertIn("--no-verify", workspace.commands[0])
        self.assertTrue(self.sleep.called)

    def test_a_rate_limit_without_an_allowance_fails_with_resume_advice(self):
        x = crate("x")
        with mock.patch.object(pc, "index_entries", return_value={}), mock.patch.object(
            pc, "run_publish", return_value=False
        ):
            with self.assertRaisesRegex(pc.Failure, "rate-limited"):
                pc.publish(FakeWorkspace(members=[x]), [x], None, rate_limit_minutes=0)

    def test_a_version_that_never_shows_in_the_index_fails(self):
        x = crate("x")
        clock = iter(range(0, 10_000, 100))
        with mock.patch.object(pc, "index_entries", return_value={}), mock.patch.object(
            pc.time, "monotonic", side_effect=lambda: next(clock)
        ):
            with self.assertRaisesRegex(pc.Failure, "not visible"):
                pc.wait_visible([x], timeout=300)

    def test_an_upload_must_match_its_verified_archive(self):
        x = crate("x")
        with tempfile.TemporaryDirectory() as archives:
            path = Path(archives, x.archive)
            path.write_bytes(b"verified")
            good = hashlib.sha256(b"verified").hexdigest()
            pc.check_archives(FakeWorkspace(digests={"x": good}), [x], archives)
            with self.assertRaisesRegex(pc.Failure, "refusing to upload"):
                pc.check_archives(FakeWorkspace(digests={"x": "other"}), [x], archives)
            path.unlink()
            with self.assertRaisesRegex(pc.Failure, "no verified archive"):
                pc.check_archives(FakeWorkspace(digests={"x": good}), [x], archives)


class MainTests(unittest.TestCase):
    def main(self, argv, env, workspace=None):
        workspace = workspace or FakeWorkspace(members=[crate("x")])
        with mock.patch.object(sys, "argv", ["publish_crates.py", *argv]), mock.patch.dict(
            os.environ, env, clear=True
        ), mock.patch.object(pc, "Workspace", return_value=workspace), mock.patch.object(
            pc, "plan", return_value=[]
        ), mock.patch.object(pc, "wait_visible"), contextlib.redirect_stdout(io.StringIO()):
            return pc.main()

    def test_a_real_run_needs_the_token(self):
        with self.assertRaisesRegex(pc.Failure, "CARGO_REGISTRY_TOKEN is not set"):
            self.main([], {})
        self.assertEqual(self.main([], {"CARGO_REGISTRY_TOKEN": "t"}), 0)

    def test_a_dry_run_refuses_to_build_with_the_token_present(self):
        with self.assertRaisesRegex(pc.Failure, "without CARGO_REGISTRY_TOKEN"):
            self.main(["--dry-run"], {"CARGO_REGISTRY_TOKEN": "t"})
        self.assertEqual(self.main(["--dry-run"], {}), 0)

    def test_the_workspace_version_must_match_the_release(self):
        workspace = FakeWorkspace(members=[crate("x", "1.0.0"), crate("y", "1.0.1")])
        with self.assertRaisesRegex(pc.Failure, "expected version 1.0.0, found: y 1.0.1"):
            self.main(["--dry-run", "--expect-version", "1.0.0"], {}, workspace)

    def test_mode_specific_options_are_refused_in_the_other_mode(self):
        with self.assertRaisesRegex(pc.Failure, "--archives applies to a real run"):
            self.main(["--dry-run", "--archives", "d"], {})
        with self.assertRaisesRegex(pc.Failure, "--package-dir applies to a dry run"):
            self.main(["--package-dir", "d"], {"CARGO_REGISTRY_TOKEN": "t"})


if __name__ == "__main__":
    unittest.main()
