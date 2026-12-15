"""Tests of scripts/release/check-size.py, the release size check (#744), run
the way the release workflow runs it (a subprocess, `python3 -I`), and of the
agreement between scripts/release/size-budget.json and the budget table in
docs/performance.md. Standard library only.

    python3 -I scripts/tests/test_release_size.py
"""

import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / "scripts" / "release" / "check-size.py"
BUDGET = ROOT / "scripts" / "release" / "size-budget.json"
PERF_DOC = ROOT / "docs" / "performance.md"
MIB = 1024 * 1024
ARCH = {"aarch64-apple-darwin": "aarch64", "x86_64-apple-darwin": "x64"}


def ceiling_mismatch(stated, ceilings):
    """Why the budget table's ceiling cell `stated` disagrees with `ceilings`
    ({target: MiB}), or None. Only the text before a parenthetical note is
    the current ceiling (the note may give earlier ones). It is either one
    ceiling for every target, "<n> MiB", or each target's,
    "<n> MiB aarch64, <n> MiB x64" (each arch once)."""
    current = stated.split(" (", 1)[0].strip()
    num = r"\d+(?:\.\d+)?"
    if re.fullmatch(rf"{num} MiB", current):
        shared = float(current.split()[0])
        wrong = {t: c for t, c in ceilings.items() if float(c) != shared}
        return f"{stated!r} states {current} for every target, the budget has {wrong}" if wrong else None
    if not re.fullmatch(rf"{num} MiB (?:aarch64|x64)(?:, {num} MiB (?:aarch64|x64))*", current):
        return f"{stated!r} does not start with a ceiling (\"<n> MiB\" or \"<n> MiB aarch64, <n> MiB x64\")"
    got = {}
    for n, arch in re.findall(rf"({num}) MiB (aarch64|x64)", current):
        if arch in got:
            return f"{stated!r} states {arch} twice"
        got[arch] = float(n)
    want = {ARCH[t]: float(c) for t, c in ceilings.items()}
    return None if got == want else f"{stated!r} states {got}, the budget is {want}"


def run(*args):
    return subprocess.run([sys.executable, "-I", str(CHECK), *map(str, args)], capture_output=True, text=True)


class SizeCheckTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.budget = self.tmp / "budget.json"
        self.write_budget({"aarch64-apple-darwin": {"dmg": 2, "desktop_binary": 3}})

    def tearDown(self):
        self._tmp.cleanup()

    def write_budget(self, targets, unit="MiB"):
        self.budget.write_text(json.dumps({"unit": unit, "targets": targets}))

    def file(self, name, size):
        p = self.tmp / name
        with open(p, "wb") as f:
            f.truncate(size)
        return p

    def check(self, *files, binary=None, target="aarch64-apple-darwin", summary=None):
        args = ["--budget", self.budget, "--target", target]
        if binary is not None:
            args += ["--binary", binary]
        if summary is not None:
            args += ["--summary", summary]
        return run(*args, *files)

    def test_within_budget_passes_and_writes_the_summary(self):
        summary = self.tmp / "summary.md"
        p = self.check(self.file("App_1.0.0_aarch64.dmg", 2 * MIB - 1), binary=self.file("anvil-desktop", MIB), summary=summary)
        self.assertEqual(p.returncode, 0, p.stderr)
        text = summary.read_text()
        self.assertIn("App_1.0.0_aarch64.dmg", text)
        self.assertIn("| 2 MiB | within |", text)
        self.assertNotIn("over", text)

    def test_exactly_at_the_ceiling_passes(self):
        p = self.check(self.file("a.dmg", 2 * MIB), binary=self.file("anvil-desktop", 3 * MIB))
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_one_byte_over_the_dmg_ceiling_fails_and_names_the_file(self):
        p = self.check(self.file("App_1.0.0_aarch64.dmg", 2 * MIB + 1), binary=self.file("anvil-desktop", MIB))
        self.assertEqual(p.returncode, 1)
        self.assertIn("::error::size check: App_1.0.0_aarch64.dmg is 2.0 MiB (2097153 bytes), over the 2 MiB", p.stderr)
        self.assertIn("**over**", p.stdout)

    def test_binary_over_its_ceiling_fails(self):
        p = self.check(self.file("a.dmg", MIB), binary=self.file("anvil-desktop", 4 * MIB))
        self.assertEqual(p.returncode, 1)
        self.assertIn("anvil-desktop is 4.0 MiB", p.stderr)
        self.assertIn("by 1.0 MiB", p.stderr)

    def test_every_dmg_is_checked(self):
        p = self.check(self.file("ok.dmg", MIB), self.file("big.dmg", 5 * MIB), binary=self.file("anvil-desktop", MIB))
        self.assertEqual(p.returncode, 1)
        self.assertIn("big.dmg is 5.0 MiB", p.stderr)
        self.assertNotIn("ok.dmg is", p.stderr)

    def test_a_missing_installer_is_not_a_pass(self):
        # The workflow globs dist/<target>/*.dmg: a renamed or absent DMG must
        # not silently skip the check.
        p = self.check(binary=self.file("anvil-desktop", MIB))
        self.assertEqual(p.returncode, 1)
        self.assertIn("no macOS disk image (.dmg) was given for aarch64-apple-darwin", p.stderr)

    def test_a_missing_binary_argument_is_an_error(self):
        p = self.check(self.file("a.dmg", MIB))
        self.assertEqual(p.returncode, 2)
        self.assertIn("pass --binary", p.stderr)

    def test_a_target_without_a_budget_is_an_error(self):
        p = self.check(self.file("a.dmg", MIB), binary=self.file("anvil-desktop", MIB), target="x86_64-apple-darwin")
        self.assertEqual(p.returncode, 2)
        self.assertIn("no size budget for target x86_64-apple-darwin", p.stderr)

    def test_a_file_the_budget_does_not_cover_is_an_error(self):
        p = self.check(self.file("a.dmg", MIB), self.file("a.msi", MIB), binary=self.file("anvil-desktop", MIB))
        self.assertEqual(p.returncode, 2)
        self.assertIn("a.msi: not a kind of file the size budget covers", p.stderr)

    def test_an_unreadable_file_is_an_error(self):
        p = self.check(self.tmp / "gone.dmg", binary=self.file("anvil-desktop", MIB))
        self.assertEqual(p.returncode, 2)
        self.assertIn("cannot read", p.stderr)

    def test_malformed_budgets_are_refused(self):
        for targets, unit, needle in [
            ({"t": {"dmg": 1}}, "MB", "expected"),
            ({"t": {}}, "MiB", "has no ceilings"),
            ({"t": {"dmg": 0}}, "MiB", "positive number"),
            ({"t": {"dmg": True}}, "MiB", "positive number"),
            ({"t": {"dmg": "32"}}, "MiB", "positive number"),
            ({"t": {"exe": 1}}, "MiB", "unknown kind"),
        ]:
            with self.subTest(targets=targets, unit=unit):
                self.write_budget(targets, unit=unit)
                p = self.check(self.file("a.dmg", 1), binary=self.file("anvil-desktop", 1), target="t")
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertIn(needle, p.stderr)


class CeilingMismatchTest(unittest.TestCase):
    """The doc/budget agreement rule itself, on made-up cells and budgets."""

    BOTH = ("aarch64-apple-darwin", "x86_64-apple-darwin")

    def budget(self, arm, x64):
        return dict(zip(self.BOTH, (arm, x64)))

    def test_agreeing_cells_pass(self):
        self.assertIsNone(ceiling_mismatch("32 MiB (20 MiB until 2026-12-14)", self.budget(32, 32)))
        self.assertIsNone(ceiling_mismatch("64 MiB aarch64, 70 MiB x64 (from #744)", self.budget(64, 70)))
        self.assertIsNone(ceiling_mismatch("64 MiB aarch64, 64 MiB x64", self.budget(64, 64)))

    def test_a_shared_ceiling_must_match_every_target(self):
        self.assertIsNotNone(ceiling_mismatch("64 MiB (from #744)", self.budget(64, 70)))
        self.assertIsNotNone(ceiling_mismatch("32 MiB (20 MiB until 2026-12-14)", self.budget(20, 20)))

    def test_per_target_cells_must_match_even_when_the_budget_is_shared(self):
        # The budget file lowered to one value while the doc still names two.
        self.assertIsNotNone(ceiling_mismatch("64 MiB aarch64, 70 MiB x64 (from #744)", self.budget(64, 64)))

    def test_per_target_cells_must_name_every_target_once(self):
        self.assertIsNotNone(ceiling_mismatch("64 MiB aarch64", self.budget(64, 70)))
        self.assertIsNotNone(ceiling_mismatch("64 MiB aarch64, 70 MiB x64, 72 MiB x64", self.budget(64, 70)))

    def test_only_the_leading_text_is_the_current_ceiling(self):
        # Earlier ceilings in the note are history, not the limit.
        self.assertIsNotNone(ceiling_mismatch("60 MiB (64 MiB aarch64, 70 MiB x64 until 2026-12-15)", self.budget(64, 70)))
        self.assertIsNotNone(ceiling_mismatch("about 64 MiB aarch64, 70 MiB x64", self.budget(64, 70)))
        self.assertIsNone(ceiling_mismatch("64 MiB aarch64, 70 MiB x64 (60 MiB until 2026-12-15)", self.budget(64, 70)))

    def test_numbers_are_matched_whole(self):
        self.assertIsNotNone(ceiling_mismatch("164 MiB aarch64, 70 MiB x64", self.budget(64, 70)))
        self.assertIsNotNone(ceiling_mismatch("64.5 MiB aarch64, 70 MiB x64", self.budget(64, 70)))
        self.assertIsNotNone(ceiling_mismatch("no ceiling yet", self.budget(64, 70)))


class ShippedBudgetTest(unittest.TestCase):
    """The budget the release workflow uses agrees with docs/performance.md."""

    def setUp(self):
        self.targets = json.loads(BUDGET.read_text())["targets"]
        self.doc = PERF_DOC.read_text()

    def test_the_checker_accepts_the_shipped_budget(self):
        # Loaded the way the release step loads it (the default --budget), so
        # a unit or shape the checker refuses fails here, not at release.
        self.assertEqual(json.loads(BUDGET.read_text())["unit"], "MiB")
        with tempfile.TemporaryDirectory() as tmp:
            dmg, binary = Path(tmp) / "a.dmg", Path(tmp) / "anvil-desktop"
            dmg.write_bytes(b"x")
            binary.write_bytes(b"x")
            for target in self.targets:
                p = run("--target", target, "--binary", binary, dmg)
                self.assertEqual(p.returncode, 0, f"{target}: {p.stderr}")

    def test_both_macos_targets_have_both_ceilings(self):
        # The release build matrix bundles a .dmg for each of these.
        self.assertEqual(set(self.targets), {"aarch64-apple-darwin", "x86_64-apple-darwin"})
        for target, limits in self.targets.items():
            self.assertEqual(set(limits), {"dmg", "desktop_binary"}, target)

    def budget_row(self, first_cell):
        rows = [line for line in self.doc.splitlines() if line.startswith(f"| {first_cell} |")]
        self.assertEqual(len(rows), 1, f"expected one '{first_cell}' row in the docs/performance.md budget table")
        return rows[0]

    def test_docs_state_the_enforced_ceilings(self):
        for kind, cell in [("dmg", "`.dmg` download size"), ("desktop_binary", "`anvil-desktop` binary")]:
            stated = [c.strip() for c in self.budget_row(cell).strip("|").split("|")][1]
            ceilings = {target: limits[kind] for target, limits in self.targets.items()}
            self.assertIsNone(ceiling_mismatch(stated, ceilings), cell)

    def test_the_release_workflow_runs_the_check_on_macos(self):
        wf = (ROOT / ".github" / "workflows" / "release.yml").read_text()
        self.assertIn("scripts/release/check-size.py", wf)


if __name__ == "__main__":
    unittest.main()
