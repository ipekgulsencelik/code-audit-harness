"""Generate reviewable, platform-specific requirements from pip report v1.

This does not trust a report as installation evidence. A separate clean
hash-checked installation must succeed before adopting the candidate.
"""
import argparse
import json
from pathlib import Path
import re
import sys
import tomllib
from urllib.parse import urlsplit

NAME = re.compile(r"[A-Za-z0-9]+(?:[-_.][A-Za-z0-9]+)*")
VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)*")
SHA256 = re.compile(r"[0-9a-f]{64}")
SUPPORTED = {"3.11", "3.12", "3.13"}
MAX_REPORT_BYTES = 4 * 1024 * 1024


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def roots(project: dict) -> dict[str, str]:
    """Derive exact direct verification pins from the trusted project file."""
    return exact_roots(project["project"]["optional-dependencies"]["verification"])


def exact_roots(requirements: list[str]) -> dict[str, str]:
    """Validate exact direct pins from a trusted profile."""
    pins: dict[str, str] = {}
    if not isinstance(requirements, list) or not requirements:
        raise ValueError("Missing verification requirements.")
    for requirement in requirements:
        if not isinstance(requirement, str):
            raise ValueError("Invalid direct requirement.")
        name, sep, version = requirement.partition("==")
        if not sep or not NAME.fullmatch(name) or not VERSION.fullmatch(version):
            raise ValueError("Expected exact numeric direct pins.")
        key = canonical(name)
        if key in pins:
            raise ValueError("Duplicate direct requirement.")
        pins[key] = version
    return pins


def _validate_wheel_url(value: str) -> None:
    url = urlsplit(value)
    if (url.scheme != "https" or url.netloc != "files.pythonhosted.org"
            or not url.path.startswith("/packages/") or not url.path.endswith(".whl")
            or url.query or url.fragment):
        raise ValueError("Expected a PyPI-hosted wheel.")


def wheel_hash(item: dict) -> str:
    """Accept only hashed, non-yanked PyPI wheels, not direct URL inputs."""
    if item.get("is_direct") is not False or item.get("is_yanked") is not False:
        raise ValueError("Direct or yanked artifact.")
    info = item["download_info"]
    _validate_wheel_url(info["url"])
    digest = info["archive_info"]["hashes"]["sha256"]
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise ValueError("Invalid artifact digest.")
    return digest


def validate_platform(document: dict, python_version: str) -> None:
    if python_version not in SUPPORTED or document.get("version") != "1":
        raise ValueError("Unsupported report or Python version.")
    environment = document["environment"]
    expected = {"implementation_name": "cpython", "sys_platform": "linux",
                "platform_machine": "x86_64", "python_version": python_version}
    if any(environment.get(key) != value for key, value in expected.items()):
        raise ValueError("Report platform does not match lock target.")


def _package_pin(metadata: dict) -> tuple[str, str]:
    name, version = metadata["name"], metadata["version"]
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ValueError("Invalid package name.")
    if not isinstance(version, str) or not VERSION.fullmatch(version):
        raise ValueError("Invalid package version.")
    return canonical(name), version


def render_lock(document: dict, expected: dict[str, str], python_version: str) -> str:
    validate_platform(document, python_version)
    rows = document["install"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 500:
        raise ValueError("Missing or oversized dependency inventory.")
    pins: dict[str, tuple[str, str]] = {}
    direct: dict[str, str] = {}
    for item in rows:
        key, version = _package_pin(item["metadata"])
        if key in pins:
            raise ValueError("Duplicate package.")
        pins[key] = (version, wheel_hash(item))
        requested = item["requested"]
        if type(requested) is not bool:
            raise ValueError("Invalid requested flag.")
        if requested:
            direct[key] = version
    if direct != expected:
        raise ValueError("Resolved direct pins do not match project.")
    header = f"# Candidate: CPython {python_version}, Linux x86_64. Review before adoption.\n"
    return header + "".join(f"{name}=={version} --hash=sha256:{digest}\n"
                            for name, (version, digest) in sorted(pins.items()))


def read_report(path: Path) -> dict:
    with path.open("rb") as stream:
        payload = stream.read(MAX_REPORT_BYTES + 1)
    if len(payload) > MAX_REPORT_BYTES:
        raise ValueError("Report exceeds size limit.")
    return json.loads(payload)


def _load_roots(project: Path, roots_file: Path | None) -> dict[str, str]:
    if roots_file is None:
        with project.open("rb") as stream:
            return roots(tomllib.load(stream))
    with roots_file.open("rb") as stream:
        raw = stream.read(128_001)
    if len(raw) > 128_000:
        raise ValueError("Root profile exceeds size limit.")
    return exact_roots(raw.decode("utf-8").splitlines())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=Path("pyproject.toml"))
    parser.add_argument("--roots", action="store_true")
    parser.add_argument("--roots-file", type=Path, help="Trusted exact-pin build profile")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--python-version")
    args = parser.parse_args()
    try:
        expected = _load_roots(args.project, args.roots_file)
        if args.roots and args.report is None and args.python_version is None:
            output = "".join(f"{name}=={version}\n" for name, version in sorted(expected.items()))
        elif not args.roots and args.report is not None and args.python_version is not None:
            output = render_lock(read_report(args.report), expected, args.python_version)
        else:
            raise ValueError("Invalid lock generation options.")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        print("Dependency lock candidate evidence invalid.", file=sys.stderr)
        return 2
    sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
