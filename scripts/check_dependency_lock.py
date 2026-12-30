"""Validate a committed Linux dependency lock before installation."""
import argparse
from pathlib import Path
import platform
import re
import sys
import tomllib

from scripts.generate_dependency_lock import canonical, exact_roots, roots

LINE = re.compile(r"([a-z0-9]+(?:-[a-z0-9]+)*)==([0-9]+(?:\.[0-9]+)*) --hash=sha256:[0-9a-f]{64}")
MAX_LOCK_BYTES = 128_000


def _parse_pins(content: str) -> dict[str, str]:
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
    return pins


def validate_lock(content: str, expected: dict[str, str]) -> dict[str, str]:
    """Reject options, duplicate pins, missing hashes and drift in direct pins."""
    pins = _parse_pins(content)
    if not expected or any(pins.get(name) != version for name, version in expected.items()):
        raise ValueError("Lock does not match required direct pins.")
    return pins


def selected_lock(profile: str = "verification") -> Path:
    version = f"{sys.version_info.major}.{sys.version_info.minor}"
    if (sys.implementation.name != "cpython" or sys.platform != "linux"
            or platform.machine() != "x86_64" or version not in {"3.11", "3.12", "3.13"}):
        raise ValueError("No verified lock for this interpreter/platform.")
    if profile not in {"verification", "build", "signature", "replay-postgres"} or (profile == "build" and version != "3.12"):
        raise ValueError("No verified lock for this profile.")
    return Path("requirements") / f"{profile}-py{version}-linux-x86_64.txt"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("verification", "build", "signature", "replay-postgres"), default="verification")
    args = parser.parse_args()
    try:
        path = selected_lock(args.profile)
        if args.profile in {"build", "signature", "replay-postgres"}:
            with Path(f"requirements/{args.profile}-roots.txt").open("rb") as stream:
                raw = stream.read(MAX_LOCK_BYTES + 1)
            if len(raw) > MAX_LOCK_BYTES:
                raise ValueError("Root profile exceeds size limit.")
            expected = exact_roots(raw.decode("utf-8").splitlines())
        else:
            with Path("pyproject.toml").open("rb") as stream:
                expected = roots(tomllib.load(stream))
        with path.open("rb") as stream:
            data = stream.read(MAX_LOCK_BYTES + 1)
        if len(data) > MAX_LOCK_BYTES:
            raise ValueError("Lock exceeds size limit.")
        validate_lock(data.decode("utf-8"), expected)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        print("Dependency lock missing, invalid or unsupported.", file=sys.stderr)
        return 2
    print(path.as_posix())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
