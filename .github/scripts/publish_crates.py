#!/usr/bin/env python3
"""Publish this repository's crates to crates.io, resuming safely on re-run.

Every package `cargo metadata` reports as publishable (its manifest does not set
`publish = false`) is a candidate, plus any extra manifests named with
`--manifest` (crates kept outside the workspace, such as vendored forks).
A candidate whose exact version is already in the crates.io index is skipped,
so re-running a release after a partial failure picks up where it stopped
instead of failing on the first crate that already went out: a crates.io
version can never be replaced, only yanked.

Workspace candidates go to a single `cargo publish -p ... -p ...` call, which
orders them by dependency, verifies each against the crates it is about to
publish, and waits for each to appear in the index before publishing the next.
Extra manifests are published first, one at a time, in the order given.

`--dry-run` packages and verifies everything without uploading; it needs no
token. A real run reads the token from CARGO_REGISTRY_TOKEN, as cargo does.

A dry run cannot fetch an extra manifest's crate from crates.io if that version
is not published yet, so everything depending on it (a later fork, the
workspace crates) could not be verified. For the dry run only, each such crate
is overlaid on crates.io with `--config patch.crates-io.<name>.path=<its
directory>` (patches passed on the command line, nothing written to disk), so
the later verify builds compile against that directory instead of its uploaded
package; the crate's own dry run has already verified that package. What a
dry run still cannot see is crates.io's own server-side checks (name
ownership, metadata limits, rate limits) and the index propagation a real run
waits for. A real run never patches.

Standard library only, so it runs on a bare runner with `python3 -I`.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

INDEX = "https://index.crates.io"
USER_AGENT = "ferrum-edge-release-ci (+https://github.com/ferrum-edge)"


def index_path(name: str) -> str:
    """The sparse-index path for a crate name (see the cargo registry docs)."""
    lower = name.lower()
    if len(lower) == 1:
        return f"1/{lower}"
    if len(lower) == 2:
        return f"2/{lower}"
    if len(lower) == 3:
        return f"3/{lower[0]}/{lower}"
    return f"{lower[0:2]}/{lower[2:4]}/{lower}"


def published_versions(name: str) -> set[str]:
    request = urllib.request.Request(
        f"{INDEX}/{index_path(name)}", headers={"User-Agent": USER_AGENT}
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        # The sparse index answers 404 (or 403 on some CDN edges) for a name
        # that has never been published. Anything else is a real failure:
        # guessing "not published" would turn a transient error into a
        # failed upload, and guessing "published" would silently skip one.
        if error.code in (403, 404):
            return set()
        raise
    return {json.loads(line)["vers"] for line in body.splitlines() if line.strip()}


def cargo_metadata(manifest: str | None = None) -> dict:
    command = ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"]
    if manifest:
        command += ["--manifest-path", manifest]
    output = subprocess.run(command, check=True, capture_output=True, text=True).stdout
    return json.loads(output)


def is_publishable(package: dict) -> bool:
    # `publish` is null for "any registry" and a list of allowed registry
    # names otherwise; `publish = false` is the empty list.
    allowed = package.get("publish")
    return allowed is None or "crates-io" in allowed


def run(command: list[str]) -> None:
    print("+ " + " ".join(command), flush=True)
    subprocess.run(command, check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true", help="package and verify only")
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="pass --allow-dirty to cargo (local checks of uncommitted work; never in CI)",
    )
    parser.add_argument(
        "--manifest",
        action="append",
        default=[],
        metavar="PATH",
        help="extra Cargo.toml outside the workspace to publish first (repeatable, in order)",
    )
    parser.add_argument(
        "--expect-version",
        metavar="VERSION",
        help="fail unless every workspace candidate has exactly this version",
    )
    args = parser.parse_args()

    if not args.dry_run and not os.environ.get("CARGO_REGISTRY_TOKEN"):
        print("::error::CARGO_REGISTRY_TOKEN is not set; refusing to publish.", file=sys.stderr)
        return 1

    extra: list[tuple[str, str, str]] = []
    for manifest in args.manifest:
        packages = [
            p
            for p in cargo_metadata(manifest)["packages"]
            if os.path.samefile(p["manifest_path"], manifest)
        ]
        if len(packages) != 1 or not is_publishable(packages[0]):
            print(f"::error::{manifest} is not a single publishable package.", file=sys.stderr)
            return 1
        extra.append((packages[0]["name"], packages[0]["version"], manifest))

    metadata = cargo_metadata()
    members = set(metadata["workspace_members"])
    workspace = [
        (p["name"], p["version"])
        for p in metadata["packages"]
        if p["id"] in members and is_publishable(p)
    ]
    if not workspace and not extra:
        print("::error::No publishable crates found.", file=sys.stderr)
        return 1
    if args.expect_version:
        wrong = [f"{n} {v}" for n, v in workspace if v != args.expect_version]
        if wrong:
            print(
                f"::error::Expected version {args.expect_version}, found: {', '.join(wrong)}",
                file=sys.stderr,
            )
            return 1

    def pending(name: str, version: str) -> bool:
        if version in published_versions(name):
            print(f"skip {name} {version}: already on crates.io")
            return False
        print(f"publish {name} {version}")
        return True

    mode = (["--dry-run"] if args.dry_run else []) + (["--allow-dirty"] if args.allow_dirty else [])
    overlay: list[str] = []
    for name, version, manifest in extra:
        if pending(name, version):
            # Extra manifests sit outside the workspace lockfile on purpose
            # (a vendored fork carries its upstream lockfile or none), so
            # `--locked` is not applied to them.
            run(["cargo", "publish", "--manifest-path", manifest, *mode, *overlay])
            if args.dry_run:
                # Later crates resolve this unpublished one from its directory
                # (see the module docstring). The TOML string is a JSON string.
                directory = os.path.dirname(os.path.abspath(manifest))
                overlay += ["--config", f"patch.crates-io.{name}.path={json.dumps(directory)}"]

    names = [name for name, version in workspace if pending(name, version)]
    if names:
        command = ["cargo", "publish", "--locked", *mode, *overlay]
        for name in names:
            command += ["-p", name]
        run(command)
    print("crates.io publish " + ("dry run complete" if args.dry_run else "complete"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as error:
        print(
            f"::error::`{' '.join(error.cmd)}` failed (exit {error.returncode}). Crates "
            "published before the failure stay published; fix the cause and re-run "
            "this job, which skips every version already on crates.io. A 429 from "
            "crates.io is its new-crate rate limit: wait and re-run.",
            file=sys.stderr,
        )
        sys.exit(1)
