"""Explicit online advisory lookup for a flat, fully pinned dependency inventory."""
from dataclasses import replace
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from .models import Finding, Report, Severity

PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9_.-]*)==([0-9]+(?:\.[0-9]+)*)")
MAX_LOCK_BYTES = 128_000


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def read_pins(root: Path, relative: str) -> dict[str, str]:
    root = root.resolve()
    path = root / relative
    if Path(relative).is_absolute() or ".." in Path(relative).parts:
        raise ValueError("Expected a relative inventory path.")
    if not path.is_file() or path.resolve() != path.absolute():
        raise ValueError("Inventory must be a regular, non-symlink file.")
    with path.open("rb") as stream:
        data = stream.read(MAX_LOCK_BYTES + 1)
    if len(data) > MAX_LOCK_BYTES:
        raise ValueError("Inventory exceeds limit.")
    pins = {}
    for raw in data.decode("utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = PIN.fullmatch(line)
        if not match:
            raise ValueError("Only name==numeric.version entries are supported.")
        name, version = match.groups()
        name = canonical(name)
        if name in pins or len(pins) >= 500:
            raise ValueError("Duplicate dependency or inventory exceeds limit.")
        pins[name] = version
    if not pins:
        raise ValueError("Empty dependency inventory.")
    return pins


def parse_advisories(output: str, pins: dict[str, str], path: str) -> list[Finding]:
    data = json.loads(output)
    rows = data["dependencies"]
    if not isinstance(rows, list):
        raise ValueError("Invalid dependency evidence.")
    seen = set()
    findings = []
    for row in rows:
        name = canonical(row["name"])
        if "skip_reason" in row or name in seen or pins.get(name) != row["version"]:
            raise ValueError("Unverified dependency.")
        seen.add(name)
        if not isinstance(row["vulns"], list):
            raise ValueError("Invalid advisory list.")
        for advisory in row["vulns"]:
            identifier = advisory["id"]
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,79}", identifier):
                raise ValueError("Invalid advisory ID.")
            findings.append(Finding("DEP-" + identifier, Severity.HIGH, path, 1,
                                    f"Known advisory {identifier} for {name}=={pins[name]}.",
                                    "Review the advisory and update or independently adjudicate the dependency."))
    if seen != set(pins):
        raise ValueError("Incomplete dependency evidence.")
    return findings


def lookup(pins: dict[str, str], path: str) -> list[Finding]:
    with tempfile.TemporaryDirectory(prefix="codeaudit-deps-") as tmp:
        inventory = Path(tmp) / "requirements.txt"
        inventory.write_text("".join(f"{n}=={v}\n" for n, v in sorted(pins.items())), encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-I", "-m", "pip_audit", "--no-deps", "--disable-pip",
             "--strict", "--format", "json", "--progress-spinner", "off",
             "--vulnerability-service", "pypi", "-r", str(inventory)],
            cwd=tmp, stdin=subprocess.DEVNULL, capture_output=True,
            encoding="utf-8", errors="strict", timeout=120, check=False, shell=False)
        if result.returncode not in (0, 1):
            raise ValueError("Dependency auditor failed.")
        findings = parse_advisories(result.stdout, pins, path)
        if bool(findings) != (result.returncode == 1):
            raise ValueError("Advisory exit code disagrees with evidence.")
        return findings


def audit_dependencies(report: Report, root: Path, relative: str) -> Report:
    statuses = dict(report.engine_status)
    statuses.setdefault("builtin", "incomplete" if report.errors else "completed")
    try:
        pins = read_pins(root, relative)
        findings = lookup(pins, Path(relative).as_posix())
        statuses["pip-audit"] = "completed"
        merged = sorted((*report.findings, *findings),
                        key=lambda f: (-int(f.severity), f.path, f.line, f.rule))
        return replace(report, findings=tuple(merged), engine_status=tuple(statuses.items()))
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, AttributeError):
        statuses["pip-audit"] = "incomplete"
        return replace(report, errors=(*report.errors, "pip-audit: invalid inventory or incomplete advisory lookup."),
                       engine_status=tuple(statuses.items()))
