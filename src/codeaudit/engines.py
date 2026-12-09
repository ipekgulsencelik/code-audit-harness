"""Opt-in static engines on a Python-only snapshot; never install target dependencies."""
from dataclasses import replace
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from .models import Finding, Report, Severity
from .module_graph import GraphPolicy, merge_graph
from .scanner import MAX_BYTES, SKIP, scan

ENGINES = ("ruff", "bandit", "mypy")
MAX_TOTAL = 32_000_000
MAX_FILES = 4000
COMMANDS = {
    "ruff": ("check", "--isolated", "--no-cache", "--no-fix", "--ignore-noqa",
             "--output-format", "json", "--select", "E4,E7,E9,F", "source"),
    "bandit": ("-r", "source", "-f", "json", "-q", "--ignore-nosec"),
    "mypy": ("--config-file=", "--no-site-packages", "--no-incremental",
             "--check-untyped-defs", "--no-error-summary", "--no-color-output",
             "--no-pretty", "--show-error-codes", "source"),
}


class EngineError(Exception):
    pass


def snapshot(root: Path, destination: Path) -> set[str]:
    files = set()
    total = 0
    def walk_error(exc):
        raise EngineError("Snapshot traversal failed.") from exc

    for directory, dirs, names in os.walk(root, followlinks=False, onerror=walk_error):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        if any((Path(directory) / d).is_symlink() for d in dirs):
            raise EngineError("Snapshot includes a symlink directory.")
        for name in sorted(names):
            if not name.endswith(".py"):
                continue
            path = Path(directory) / name
            if path.is_symlink() or not path.is_file():
                raise EngineError("Snapshot includes non-regular Python file.")
            with path.open("rb") as stream:
                data = stream.read(MAX_BYTES + 1)
            total += len(data)
            if len(data) > MAX_BYTES or total > MAX_TOTAL or len(files) >= MAX_FILES:
                raise EngineError("Snapshot resource limit exceeded.")
            relative = path.relative_to(root)
            out = destination / relative
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
            files.add(relative.as_posix())
    if not files:
        raise EngineError("No Python files in snapshot.")
    return files


def parse(engine: str, output: str, cwd: Path, files: set[str]) -> list[Finding]:
    if engine == "mypy":
        return parse_mypy(output, cwd, files)
    document = json.loads(output)
    if engine == "ruff":
        records = document
    else:
        if not isinstance(document["errors"], list) or document["errors"]:
            raise EngineError("Bandit reported scan errors.")
        records = document["results"]
        metrics = document["metrics"]
        if not isinstance(metrics, dict):
            raise EngineError("Bandit scan metrics missing.")
    if not isinstance(records, list):
        raise EngineError("Invalid engine records.")
    findings = []
    for item in records:
        raw = Path(item["filename"])
        absolute = raw if raw.is_absolute() else cwd / raw
        path = absolute.resolve().relative_to((cwd / "source").resolve()).as_posix()
        if path not in files:
            raise EngineError("Finding outside audited snapshot.")
        if engine == "ruff":
            code = item["code"]
            line = item["location"]["row"]
            severity = Severity.HIGH if code in {"F821", "F822", "F823"} or code.startswith("E9") else Severity.MEDIUM
        else:
            code = item["test_id"]
            line = item["line_number"]
            severity = Severity[item["issue_severity"]]
        if not isinstance(code, str) or not re.fullmatch(r"[A-Z][0-9]{3,4}", code):
            raise EngineError("Invalid rule identifier.")
        if type(line) is not int or line < 1:
            raise EngineError("Invalid finding line.")
        # Never copy tool messages, source snippets or credential values into reports.
        findings.append(Finding(f"{engine.upper()}-{code}", severity, path, line,
                                f"{engine} reported rule {code}.",
                                f"Review the {engine} rule documentation and fix or independently adjudicate the finding."))
    return findings


def parse_mypy(output: str, cwd: Path, files: set[str]) -> list[Finding]:
    findings = []
    for line in output.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"(.+?):([0-9]+)(?::[0-9]+)?: (error|note): (.*)", line)
        if not match:
            raise EngineError("Unrecognized mypy output.")
        raw, number, level, message = match.groups()
        path = (cwd / raw).resolve().relative_to((cwd / "source").resolve()).as_posix()
        if path not in files or int(number) < 1:
            raise EngineError("Mypy finding outside snapshot.")
        if level == "note":
            continue
        code = re.search(r"\[([a-z0-9-]+)\]$", message)
        rule = code.group(1) if code else "error"
        findings.append(Finding("MYPY-" + rule, Severity.HIGH, path, int(number),
                                f"Mypy reported rule {rule}.",
                                "Review the type error using trusted type information."))
    return findings


def run_engine(engine: str, cwd: Path, files: set[str]) -> list[Finding]:
    # A clean cwd and isolated interpreter prevent target configuration/plugin imports.
    # Tools and interpreter must themselves be trusted.
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("PYTHON", "RUFF", "BANDIT", "MYPY"))}
    args = COMMANDS[engine]
    if engine == "mypy":
        # Explicit files avoid recursive discovery exclusions; OS argument limits fail closed.
        args = (*args[:-1], *("source/" + name for name in sorted(files)))
    result = subprocess.run(
        [sys.executable, "-I", "-m", engine, *args],
        cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True,
        timeout=60, shell=False, check=False, encoding="utf-8", errors="strict",
    )
    if result.returncode not in (0, 1):
        raise EngineError("Tool unavailable or abnormal exit.")
    findings = parse(engine, result.stdout, cwd, files)
    if bool(findings) != (result.returncode == 1):
        raise EngineError("Tool exit code disagrees with diagnostics.")
    return findings


def verify(root: Path, severity: Severity, require_tests: bool, engines: tuple[str, ...], design_checks: bool = False, graph_policy: GraphPolicy | None = None) -> Report:
    if any(engine not in ENGINES for engine in engines):
        raise ValueError("Unknown verification engine.")
    statuses = {}
    try:
        with tempfile.TemporaryDirectory(prefix="codeaudit-") as temp:
            cwd = Path(temp)
            source = cwd / "source"
            source.mkdir()
            files = snapshot(root.resolve(), source)
            report = scan(source, severity, require_tests, design_checks)
            findings = list(report.findings)
            errors = list(report.errors)
            statuses["builtin"] = "incomplete" if report.errors else "completed"
            for engine in dict.fromkeys(engines):
                try:
                    findings.extend(run_engine(engine, cwd, files))
                    statuses[engine] = "completed"
                except (EngineError, OSError, subprocess.TimeoutExpired, UnicodeError,
                        ValueError, KeyError, TypeError, AttributeError):
                    statuses[engine] = "incomplete"
                    errors.append(f"{engine}: unavailable, failed or returned invalid evidence.")
            findings.sort(key=lambda f: (-int(f.severity), f.path, f.line, f.rule))
            report = replace(report, findings=tuple(findings), errors=tuple(sorted(errors)),
                             scope="python-snapshot", engine_status=tuple(statuses.items()))
            return merge_graph(report, source, files, graph_policy) if graph_policy is not None else report
    except (EngineError, OSError) as exc:
        return Report((), (f"Cannot build Python snapshot ({type(exc).__name__}).",),
                      0, severity, scope="python-snapshot",
                      engine_status=tuple((engine, "incomplete") for engine in ("builtin", *dict.fromkeys(engines), *(("module-graph",) if graph_policy is not None else ()))))
