#!/usr/bin/env python3
"""Release size check: a target's installers and desktop binary against the
ceilings in scripts/release/size-budget.json (documented in
docs/performance.md, "Budgets").

    python3 -I scripts/release/check-size.py --target <triple> \
        --binary target/<triple>/release/anvil-desktop [--summary FILE] \
        dist/<triple>/*.dmg

Every kind of file the target's budget names must be given at least once: a
missing installer fails the check, it does not pass it. A target without a
budget is an error too, so a new release target cannot skip the check. Exit
status 0 when every file is within its ceiling (a file exactly at the ceiling
passes), 1 when a file is over its ceiling or a budgeted kind of file is
missing, 2 for a usage or budget error.

Raising a ceiling is a reviewed change to size-budget.json and the budget
table in docs/performance.md together (scripts/tests/test_release_size.py
checks that they agree). Standard library only; run with `-I`.
"""

import argparse
import json
import os
import sys

MIB = 1024 * 1024
DEFAULT_BUDGET = os.path.join(os.path.dirname(os.path.abspath(__file__)), "size-budget.json")

# Budget key -> how a file of that kind is recognized and named.
KINDS = {
    "dmg": ("macOS disk image (.dmg)", lambda path: path.endswith(".dmg")),
    "desktop_binary": ("desktop binary (anvil-desktop)", None),
}


class BudgetError(Exception):
    pass


def load_budget(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        raise BudgetError(f"cannot read the size budget {path}: {e}") from e
    if not isinstance(data, dict) or data.get("unit") != "MiB" or not isinstance(data.get("targets"), dict):
        raise BudgetError(f"{path}: expected {{\"unit\": \"MiB\", \"targets\": {{...}}}}")
    for target, limits in data["targets"].items():
        if not isinstance(limits, dict) or not limits:
            raise BudgetError(f"{path}: target {target} has no ceilings")
        for kind, ceiling in limits.items():
            if kind not in KINDS:
                raise BudgetError(f"{path}: target {target} has an unknown kind {kind!r} (known: {', '.join(KINDS)})")
            if isinstance(ceiling, bool) or not isinstance(ceiling, (int, float)) or ceiling <= 0:
                raise BudgetError(f"{path}: target {target} {kind} ceiling must be a positive number of MiB")
    return data["targets"]


def mib(n):
    return f"{n / MIB:.1f} MiB"


def check(budget, target, binary, files):
    """Return (rows, problems). Each row: (kind label, file, bytes, ceiling MiB, ok)."""
    if target not in budget:
        raise BudgetError(f"no size budget for target {target}; add it to size-budget.json and docs/performance.md")
    limits = budget[target]
    by_kind = {kind: [] for kind in limits}
    if "desktop_binary" in limits:
        if not binary:
            raise BudgetError(f"the {target} budget has a desktop_binary ceiling; pass --binary")
        by_kind["desktop_binary"].append(binary)
    elif binary:
        raise BudgetError(f"the {target} budget has no desktop_binary ceiling, but --binary was given")
    for path in files:
        kind = next((k for k, (_, match) in KINDS.items() if match and match(path)), None)
        if kind is None:
            raise BudgetError(f"{path}: not a kind of file the size budget covers")
        if kind not in limits:
            raise BudgetError(f"{path}: the {target} budget has no {kind} ceiling")
        by_kind[kind].append(path)
    rows, problems = [], []
    for kind, paths in by_kind.items():
        label = KINDS[kind][0]
        if not paths:
            problems.append(f"no {label} was given for {target}, but its budget has a ceiling for one")
            continue
        ceiling = limits[kind]
        for path in paths:
            try:
                size = os.stat(path).st_size
            except OSError as e:
                raise BudgetError(f"cannot read {path}: {e}") from e
            ok = size <= ceiling * MIB
            rows.append((label, path, size, ceiling, ok))
            if not ok:
                problems.append(
                    f"{os.path.basename(path)} is {mib(size)} ({size} bytes), over the {ceiling} MiB "
                    f"{label} ceiling for {target} by {mib(size - ceiling * MIB)}"
                )
    return rows, problems


def table(target, rows):
    out = [f"### Size budget · {target}", "", "| File | Size | Ceiling | Result |", "|---|---|---|---|"]
    for label, path, size, ceiling, ok in rows:
        out.append(f"| {label}: `{os.path.basename(path)}` | {mib(size)} | {ceiling} MiB | {'within' if ok else '**over**'} |")
    return "\n".join(out) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--budget", default=DEFAULT_BUDGET, help="size budget JSON (default: size-budget.json beside this script)")
    p.add_argument("--target", required=True, help="Rust target triple of the build")
    p.add_argument("--binary", help="the raw desktop binary (anvil-desktop)")
    p.add_argument("--summary", help="append a Markdown table to this file (the workflow step summary)")
    p.add_argument("files", nargs="*", help="installers to check (.dmg)")
    a = p.parse_args(argv)
    try:
        rows, problems = check(load_budget(a.budget), a.target, a.binary, a.files)
    except BudgetError as e:
        print(f"::error::size check: {e}", file=sys.stderr)
        return 2
    report = table(a.target, rows)
    print(report, end="")
    if a.summary:
        with open(a.summary, "a", encoding="utf-8") as f:
            f.write(report)
    for msg in problems:
        print(f"::error::size check: {msg}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
