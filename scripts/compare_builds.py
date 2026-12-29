"""Compare two independently built distribution sets without modifying either."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

MAX_ARTIFACT_BYTES = 64 * 1024 * 1024


def digest(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Distribution must be a regular file.")
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as stream:
        while chunk := stream.read(65536):
            total += len(chunk)
            if total > MAX_ARTIFACT_BYTES:
                raise ValueError("Distribution exceeds size limit.")
            hasher.update(chunk)
    if total == 0:
        raise ValueError("Empty distribution.")
    return hasher.hexdigest()


def inventory(directory: Path) -> dict[str, str]:
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Expected a distribution directory.")
    paths = sorted(directory.iterdir())
    wheels = [path for path in paths if path.name.endswith(".whl")]
    sdists = [path for path in paths if path.name.endswith(".tar.gz")]
    if len(paths) != 2 or len(wheels) != 1 or len(sdists) != 1:
        raise ValueError("Expected exactly one wheel and one source distribution.")
    return {path.name: digest(path) for path in paths}


def compare(first: Path, second: Path) -> dict:
    left, right = inventory(first), inventory(second)
    return {"schema_version": 1, "algorithm": "sha256",
            "first": left, "second": right, "reproducible": left == right}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    args = parser.parse_args()
    try:
        result = compare(args.first, args.second)
    except (OSError, ValueError):
        print("Distribution comparison evidence incomplete.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["reproducible"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
