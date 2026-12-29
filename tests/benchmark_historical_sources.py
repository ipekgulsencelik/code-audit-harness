"""Materialize pinned historical test sources from trusted local Git repositories."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING

if TYPE_CHECKING or __package__:
    from . import benchmark_historical_fixes as historical
    from .benchmark_real_projects import MAX_SOURCE_BYTES
else:
    import benchmark_historical_fixes as historical
    from benchmark_real_projects import MAX_SOURCE_BYTES


SCHEMA = "historical-source-materialization-v1"
MAX_COMMIT_BYTES = 256 * 1024
GIT_TIMEOUT = 30


def git_environment():
    # Ignore inherited Git overrides and block all transport protocols, including
    # partial-clone lazy fetches. Use Git's raw object commands, never checkout.
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
    })
    return env


def git_object(repo, *args):
    env = git_environment()
    env["GIT_CEILING_DIRECTORIES"] = str(repo.parent)
    result = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(repo), *args],
        env=env, stdin=subprocess.DEVNULL, capture_output=True,
        check=False, timeout=GIT_TIMEOUT,
    )
    if result.returncode:
        raise ValueError(f"Local Git object unavailable: {repo.name} {' '.join(args)}")
    return result.stdout


def bounded_object(repo, kind, oid, limit):
    if git_object(repo, "cat-file", "-t", oid).strip() != kind.encode("ascii"):
        raise ValueError(f"Expected {kind} object: {oid}")
    size = int(git_object(repo, "cat-file", "-s", oid).strip())
    if not 0 <= size <= limit:
        raise ValueError(f"{kind} object exceeds size limit: {oid}")
    raw = git_object(repo, "cat-file", kind, oid)
    if len(raw) != size:
        raise ValueError(f"Unexpected {kind} object size: {oid}")
    header = kind.encode("ascii") + b" " + str(size).encode("ascii") + b"\0"
    actual = hashlib.sha1(header + raw, usedforsecurity=False).hexdigest()
    if actual != oid:
        raise ValueError(f"Git {kind} hash mismatch: {oid}")
    return raw


def check_pair_commits(repo, pair):
    before, after = (pair[phase]["commit"] for phase in historical.PHASES)
    bounded_object(repo, "commit", before, MAX_COMMIT_BYTES)
    raw = bounded_object(repo, "commit", after, MAX_COMMIT_BYTES)
    headers = raw.split(b"\n\n", 1)[0].splitlines()
    parents = [line.removeprefix(b"parent ") for line in headers if line.startswith(b"parent ")]
    if not parents or parents[0] != before.encode("ascii"):
        raise ValueError(f"Before revision is not the first parent: {pair['repo']}")


def source_bytes(repo, pair, phase):
    revision = pair[phase]
    path = pair["path"]
    entry = git_object(repo, "ls-tree", "-z", "--full-tree", revision["commit"], "--", path)
    expected = b" blob " + revision["blob"].encode("ascii") + b"\t" + path.encode("ascii") + b"\0"
    if entry not in (b"100644" + expected, b"100755" + expected):
        raise ValueError(f"Pinned regular file/blob not found: {pair['repo']}:{path} ({phase})")
    raw = bounded_object(repo, "blob", revision["blob"], MAX_SOURCE_BYTES)
    if hashlib.sha256(raw).hexdigest() != revision["sha256"]:
        raise ValueError(f"SHA-256 mismatch: {pair['repo']}:{path} ({phase})")
    raw.decode("utf-8")
    return raw


def materialize_pair(repos, staging, pair):
    repo = repos / pair["project"]
    if repo.resolve() != repo or not repo.is_dir():
        raise ValueError(f"Missing or symlinked local repository: {repo}")
    check_pair_commits(repo, pair)
    for phase in historical.PHASES:
        raw = source_bytes(repo, pair, phase)
        path = staging / pair["project"] / phase / pair["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        # Reuse the same verification path used by the offline benchmark.
        historical.get_source(staging, pair, phase)


def output_path(sources):
    parent = sources.parent.resolve(strict=True)
    dest = parent / sources.name
    if dest.exists() or dest.is_symlink():
        raise ValueError(f"Output directory already exists: {dest}")
    return dest


def run(repos, sources, manifest_path=historical.MANIFEST):
    raw = manifest_path.read_bytes()
    pairs = historical.validate_manifest(json.loads(raw))
    repos = repos.resolve(strict=True)
    dest = output_path(sources)
    # Stage all files privately; publish only after every pair validates. The
    # caller must control the output parent directory (no concurrent writers).
    with TemporaryDirectory(prefix=".historical-stage-", dir=dest.parent) as temp:
        staging = Path(temp).resolve()
        for pair in pairs:
            materialize_pair(repos, staging, pair)
        if dest.exists() or dest.is_symlink():
            raise ValueError(f"Output directory already exists: {dest}")
        staging.rename(dest)
    return {
        "schema": SCHEMA,
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "sources": str(dest),
        "pairs": len(pairs),
        "verified_files": len(pairs) * len(historical.PHASES),
        "scope": "local Git commit, first-parent, regular file/blob and SHA-256 verification",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repos", type=Path, required=True, help="Directory of trusted local Git repositories by project name")
    parser.add_argument("--sources", type=Path, required=True, help="New output directory; parent must exist")
    parser.add_argument("--manifest", type=Path, default=historical.MANIFEST)
    args = parser.parse_args(argv)
    try:
        report = run(args.repos, args.sources, args.manifest)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
