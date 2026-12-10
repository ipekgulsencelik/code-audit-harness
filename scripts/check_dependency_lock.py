"""Validate the committed Linux verification lock before installation."""
import argparse
from pathlib import Path
import platform
import re
import sys
import tomllib

from scripts.generate_dependency_lock import canonical, roots

LINE = re.compile(r"([a-z0-9]+(?:-[a-z0-9]+)*)==([0-9]+(?:\.[0-9]+)*) --hash=sha256:[0-9a-f]{64}")
MAX_LOCK_BYTES = 128_000


def validate_lock(content: str, expected: dict[str, str]) -> dict[str, str]:
    """Reject options, duplicate pins, missing hashes and drift in direct pins."""
    pins: dict[str, str] = {}
    for line in content.splitlines():
        if not line or line.startswith("#"):
            continue
        match = LINE.fullmatch(line)
        if not match:
            raise ValueError("Invalid locked requirement.")
        name, version = match.groups()
        if name != canonical(name) or name in pins or len(pins) >= 500:
            raise ValueError("Duplicate or oversized inventory.")
        pins[name] = version
    if not expected or any(pins.get(name) != version for name, version in expected.items()):
        raise ValueError("Lock does not match project verification pins.")
    return pins


def selected_lock() -> Path:
    version = f"{sys.version_info.major}.{sys.version_info.minor}"
    if (sys.implementation.name != "cpython" or sys.platform != "linux"
            or platform.machine() != "x86_64" or version not in {"3.11", "3.12", "3.13"}):
        raise ValueError("No verified lock for this interpreter/platform.")
    return Path("requirements") / f"verification-py{version}-linux-x86_64.txt"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        path = selected_lock()
        with Path("pyproject.toml").open("rb") as stream:
            expected = roots(tomllib.load(stream))
        with path.open("rb") as stream:
            data = stream.read(MAX_LOCK_BYTES + 1)
        if len(data) > MAX_LOCK_BYTES:
            raise ValueError("Lock exceeds size limit.")
        validate_lock(data.decode("utf-8"), expected)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        print("Verification dependency lock missing, invalid or unsupported.", file=sys.stderr)
        return 2
    print(path.as_posix())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
