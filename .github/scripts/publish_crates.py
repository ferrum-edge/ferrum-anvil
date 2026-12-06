#!/usr/bin/env python3
"""Verify, then publish, this repository's crates on crates.io, resuming on re-run.

Candidates are every package `cargo metadata` reports as publishable to
crates.io (its manifest does not set `publish = false` or name only other
registries), plus any extra manifests named with `--manifest` (crates kept
outside the workspace, such as vendored forks), which go first, in the order
given. Workspace candidates go to one `cargo publish -p ... -p ...`, which
orders them by dependency and waits for each in the index before the next.

Two modes, meant for two jobs:

* `--dry-run` (no token): packages each pending crate and builds it from the
  packaged sources, exactly as crates.io users will. This runs dependency
  build scripts and proc macros, so it belongs in a job that holds no
  credential. `--package-dir` copies the verified `.crate` archives out, for
  attestation. An extra manifest's crate that is not on crates.io yet is
  overlaid on crates.io for the later builds with `--config
  patch.crates-io.<name>.path=<directory>` (on the command line, nothing
  written), since a dry run cannot fetch it; its own dry run has already
  verified its package.
* a real run (CARGO_REGISTRY_TOKEN set): uploads with `--no-verify`, so no
  third-party build code runs while the token is in the environment.
  `--archives` first requires each upload to be byte-identical to the
  archive the dry run verified (and attested).

Before anything is built or uploaded, every candidate is checked against the
sparse index (index.crates.io). A version that is already there is skipped
only if it is not yanked and its checksum equals this checkout's package; any
other match (another owner's upload of the name, different contents) fails
the run instead of turning green. A crates.io version can never be replaced,
only yanked, so the job never "fixes" one.

A real run waits until every candidate version is visible in the index before
it reports success. With `--rate-limit-minutes N` it also rides out crates.io's
new-crate rate limit (HTTP 429): it waits and resumes with the crates still
missing, for up to N minutes in all.

Standard library only, so it runs on a bare runner with `python3 -I`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

INDEX = "https://index.crates.io"
REGISTRY = "crates-io"
USER_AGENT = "ferrum-edge-release-ci (+https://github.com/ferrum-edge)"
# HTTP statuses worth another try: throttling and server-side trouble. A 403
# is not "absent" (a missing name is a 404 on the sparse index), so it is
# retried and then reported rather than read as permission to publish.
TRANSIENT = {403, 408, 429, 500, 502, 503, 504}
LOOKUP_ATTEMPTS = 5
VISIBLE_TIMEOUT = 600  # seconds to wait for a published version in the index
POLL = 15
RATE_LIMIT_MARKERS = ("429", "too many requests", "rate limit")


class Failure(Exception):
    """A release-blocking problem with a message fit for the job log."""


@dataclass(frozen=True)
class Crate:
    name: str
    version: str
    manifest: str | None  # an extra manifest; None for a workspace member

    @property
    def label(self) -> str:
        return f"{self.name} {self.version}"

    @property
    def archive(self) -> str:
        return f"{self.name}-{self.version}.crate"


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


def fetch(url: str) -> str | None:
    """The body at `url`, or None for a 404. Retries transient failures."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    last = ""
    for attempt in range(LOOKUP_ATTEMPTS):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.read().decode("utf-8")
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            if error.code not in TRANSIENT:
                raise Failure(f"GET {url} answered HTTP {error.code}") from error
            last = f"HTTP {error.code}"
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            last = str(getattr(error, "reason", error))
        if attempt + 1 < LOOKUP_ATTEMPTS:
            time.sleep(2 ** (attempt + 1))
    raise Failure(f"GET {url} failed {LOOKUP_ATTEMPTS} times (last: {last})")


def index_entries(name: str) -> dict[str, dict]:
    """Every version of `name` in the sparse index; empty if never published."""
    body = fetch(f"{INDEX}/{index_path(name)}")
    if body is None:
        return {}
    entries = {}
    for line in body.splitlines():
        if line.strip():
            entry = json.loads(line)
            entries[entry["vers"]] = entry
    return entries


def capture(command: list[str]) -> str:
    """Run a command for its stdout; on failure show cargo's own diagnosis."""
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        raise Failure(f"`{' '.join(command)}` failed (exit {result.returncode})")
    return result.stdout


def run(command: list[str]) -> None:
    print("+ " + " ".join(command), flush=True)
    result = subprocess.run(command)
    if result.returncode != 0:
        raise Failure(f"`{' '.join(command)}` failed (exit {result.returncode})")


def run_publish(command: list[str]) -> bool:
    """Run a real `cargo publish`; True on success, False on a 429.

    Output is streamed to the log and kept, to tell crates.io's rate limit
    apart from every other failure, which is fatal.
    """
    print("+ " + " ".join(command), flush=True)
    process = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    assert process.stdout is not None
    seen = []
    for line in process.stdout:
        sys.stdout.write(line)
        seen.append(line.lower())
    if process.wait() == 0:
        sys.stdout.flush()
        return True
    if any(marker in line for line in seen for marker in RATE_LIMIT_MARKERS):
        return False
    raise Failure(f"`{' '.join(command)}` failed (exit {process.returncode})")


def cargo_metadata(manifest: str | None = None) -> dict:
    command = ["cargo", "metadata", "--no-deps", "--format-version", "1"]
    # A vendored fork carries no lockfile of its own; the workspace's must hold.
    command += ["--manifest-path", manifest] if manifest else ["--locked"]
    return json.loads(capture(command))


def is_publishable(package: dict) -> bool:
    # `publish` is null for "any registry" and a list of allowed registry
    # names otherwise; `publish = false` is the empty list.
    allowed = package.get("publish")
    return allowed is None or REGISTRY in allowed


def groups(crates: list[Crate]) -> list[list[Crate]]:
    """Publication units, in order: each extra manifest alone, then the members."""
    members = [c for c in crates if not c.manifest]
    return [[c] for c in crates if c.manifest] + ([members] if members else [])


def sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


class Workspace:
    def __init__(self, manifests: list[str], allow_dirty: bool) -> None:
        self.allow_dirty = allow_dirty
        self.extras: list[Crate] = []
        self.targets: dict[str | None, str] = {}
        for manifest in manifests:
            metadata = cargo_metadata(manifest)
            packages = [
                p
                for p in metadata["packages"]
                if os.path.samefile(p["manifest_path"], manifest)
            ]
            if len(packages) != 1 or not is_publishable(packages[0]):
                raise Failure(f"{manifest} is not a single package publishable to crates.io")
            self.extras.append(Crate(packages[0]["name"], packages[0]["version"], manifest))
            self.targets[manifest] = metadata["target_directory"]
        metadata = cargo_metadata()
        self.targets[None] = metadata["target_directory"]
        members = set(metadata["workspace_members"])
        self.members = [
            Crate(p["name"], p["version"], None)
            for p in metadata["packages"]
            if p["id"] in members and is_publishable(p)
        ]

    @property
    def candidates(self) -> list[Crate]:
        return self.extras + self.members

    def built_archive(self, crate: Crate) -> str:
        return os.path.join(self.targets[crate.manifest], "package", crate.archive)

    def cargo(self, verb: str, crates: list[Crate], *options: str) -> list[str]:
        """A `cargo <verb>` for one extra manifest or a set of workspace members."""
        command = ["cargo", verb, "--registry", REGISTRY, *options]
        if self.allow_dirty:
            command.append("--allow-dirty")
        if crates[0].manifest is not None:
            # Extra manifests are outside the workspace lockfile on purpose (a
            # vendored fork carries its upstream lockfile or none), so they
            # take no `--locked`; a library's lockfile is not packaged anyway.
            assert len(crates) == 1
            return command + ["--manifest-path", crates[0].manifest]
        command.append("--locked")
        for crate in crates:
            command += ["-p", crate.name]
        return command

    def package_digests(self, crates: list[Crate], overlay: list[str]) -> dict[Crate, str]:
        """Package without building; return each archive's SHA-256."""
        digests: dict[Crate, str] = {}
        for group in groups(crates):
            run(self.cargo("package", group, "--no-verify", *overlay))
            for crate in group:
                digests[crate] = sha256(self.built_archive(crate))
        return digests


def plan(workspace: Workspace) -> list[Crate]:
    """The candidates still to publish. Fails on any version crates.io holds
    that is not this checkout's own upload."""
    pending: list[Crate] = []
    already: dict[Crate, dict] = {}
    for crate in workspace.candidates:
        entry = index_entries(crate.name).get(crate.version)
        if entry is None:
            print(f"pending {crate.label}")
            pending.append(crate)
        elif entry.get("yanked"):
            raise Failure(
                f"{crate.label} is yanked on crates.io; a version cannot be "
                "republished, so release a new version"
            )
        else:
            already[crate] = entry
    if already:
        # A crate already on crates.io had its dependencies published first, so
        # these package from the registry without an overlay.
        digests = workspace.package_digests(list(already), [])
        for crate, entry in already.items():
            if digests[crate] != entry.get("cksum"):
                raise Failure(
                    f"crates.io holds {crate.label} with checksum {entry.get('cksum')}, "
                    f"but this checkout packages it as {digests[crate]}. It was not "
                    "published from this release (another owner, or different "
                    "contents); stop and investigate instead of skipping it"
                )
            print(f"skip {crate.label}: already on crates.io with this checkout's checksum")
    return pending


def wait_visible(crates: list[Crate], timeout: int = VISIBLE_TIMEOUT) -> None:
    deadline = time.monotonic() + timeout
    missing = list(crates)
    while missing:
        missing = [c for c in missing if c.version not in index_entries(c.name)]
        if not missing:
            return
        if time.monotonic() >= deadline:
            raise Failure(
                "not visible in the crates.io index after "
                f"{timeout}s: {', '.join(c.label for c in missing)}"
            )
        time.sleep(POLL)


def verify(workspace: Workspace, pending: list[Crate], keep_archives: bool) -> None:
    overlay: list[str] = []
    for group in groups(pending):
        run(workspace.cargo("publish", group, "--dry-run", *overlay))
        if keep_archives:
            # The dry run keeps its archives in a private scratch directory, so
            # package the same sources again without building: packaging is
            # deterministic, and this is the exact command a real run's
            # `cargo publish --no-verify` repeats before it uploads.
            workspace.package_digests(group, overlay)
        if group[0].manifest:
            directory = os.path.dirname(os.path.abspath(group[0].manifest))
            # Later crates resolve this unpublished one from its directory. The
            # TOML string is a JSON string.
            overlay += [
                "--config",
                f"patch.crates-io.{group[0].name}.path={json.dumps(directory)}",
            ]


def export_archives(workspace: Workspace, package_dir: str) -> None:
    """Copy every candidate's archive out: the pending ones the dry run just
    verified, and the published ones `plan` packaged and matched to crates.io."""
    os.makedirs(package_dir, exist_ok=True)
    for crate in workspace.candidates:
        shutil.copyfile(workspace.built_archive(crate), os.path.join(package_dir, crate.archive))
        print(f"archive {crate.archive}")


def check_archives(workspace: Workspace, group: list[Crate], archives: str) -> None:
    """Require the upload to be byte-identical to the verified archive."""
    digests = workspace.package_digests(group, [])
    for crate in group:
        path = os.path.join(archives, crate.archive)
        if not os.path.isfile(path):
            raise Failure(f"no verified archive {path} for {crate.label}")
        if sha256(path) != digests[crate]:
            raise Failure(
                f"{crate.label} packages to {digests[crate]}, not the verified "
                f"archive's {sha256(path)}; refusing to upload unverified contents"
            )
        print(f"{crate.label} matches its verified archive")


def publish(
    workspace: Workspace, pending: list[Crate], archives: str | None, rate_limit_minutes: int
) -> None:
    deadline = time.monotonic() + rate_limit_minutes * 60
    for group in groups(pending):
        if archives:
            check_archives(workspace, group, archives)
        remaining = group
        while True:
            if run_publish(workspace.cargo("publish", remaining, "--no-verify")):
                break
            if time.monotonic() >= deadline:
                raise Failure(
                    "crates.io rate-limited this run (HTTP 429) and the "
                    f"{rate_limit_minutes}-minute allowance is spent. Re-run this job "
                    "later: it skips every version already published"
                )
            wait = min(600, max(60, int(deadline - time.monotonic())))
            print(f"::warning::crates.io rate limit (HTTP 429); waiting {wait}s to resume")
            time.sleep(wait)
            remaining = [
                c for c in remaining if c.version not in index_entries(c.name)
            ]
            if not remaining:
                break
        # cargo waits for each upload in the index but can give up and still
        # exit 0; the next group may depend on these, so confirm first.
        wait_visible(group)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="package and build every pending crate without uploading (no token)",
    )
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
    parser.add_argument(
        "--package-dir",
        metavar="DIR",
        help="dry run: copy the verified .crate archives here",
    )
    parser.add_argument(
        "--archives",
        metavar="DIR",
        help="real run: refuse an upload that differs from the verified archive in DIR",
    )
    parser.add_argument(
        "--rate-limit-minutes",
        type=int,
        default=0,
        metavar="N",
        help="real run: wait out crates.io's HTTP 429 and resume, for up to N minutes",
    )
    args = parser.parse_args()

    if args.dry_run and args.archives:
        raise Failure("--archives applies to a real run only")
    if not args.dry_run and args.package_dir:
        raise Failure("--package-dir applies to a dry run only")
    if args.dry_run:
        if os.environ.get("CARGO_REGISTRY_TOKEN"):
            raise Failure(
                "a dry run builds third-party code; run it in a job without "
                "CARGO_REGISTRY_TOKEN"
            )
    elif not os.environ.get("CARGO_REGISTRY_TOKEN"):
        raise Failure("CARGO_REGISTRY_TOKEN is not set; refusing to publish")

    workspace = Workspace(args.manifest, args.allow_dirty)
    if not workspace.candidates:
        raise Failure("no publishable crates found")
    if args.expect_version:
        wrong = [c.label for c in workspace.members if c.version != args.expect_version]
        if wrong:
            raise Failure(f"expected version {args.expect_version}, found: {', '.join(wrong)}")

    pending = plan(workspace)
    if args.dry_run:
        if pending:
            verify(workspace, pending, keep_archives=bool(args.package_dir))
        if args.package_dir:
            export_archives(workspace, args.package_dir)
        print("crates.io dry run complete")
        return 0
    if pending:
        publish(workspace, pending, args.archives, args.rate_limit_minutes)
    wait_visible(workspace.candidates)
    print("crates.io publish complete: " + ", ".join(c.label for c in workspace.candidates))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Failure as failure:
        print(
            f"::error::{failure}. Versions published before a failure stay "
            "published; once the cause is fixed, re-run only this job, which skips "
            "every version already on crates.io.",
            file=sys.stderr,
        )
        sys.exit(1)
