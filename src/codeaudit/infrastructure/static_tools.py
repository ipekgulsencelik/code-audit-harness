"""Concrete tool strategies and normalized evidence parsers."""
from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Callable

from ..domain.models import Finding, Severity
from ..domain.ports import AuditContext, EngineError, ProcessRunner


def normalize(engine, code, line, severity, filename, cwd, files):
    raw = Path(filename)
    path = (raw if raw.is_absolute() else cwd / raw).resolve().relative_to(
        (cwd / "source").resolve()).as_posix()
    if path not in files:
        raise EngineError("Finding outside audited snapshot.")
    if not isinstance(code, str) or not re.fullmatch(r"[A-Z][0-9]{3,4}", code):
        raise EngineError("Invalid rule identifier.")
    if type(line) is not int or line < 1:
        raise EngineError("Invalid finding line.")
    return Finding(f"{engine.upper()}-{code}", severity, path, line,
                   f"{engine} reported rule {code}.",
                   f"Review the {engine} rule documentation and fix or independently adjudicate the finding.")


def parse_ruff(output, cwd, files):
    records = json.loads(output)
    if not isinstance(records, list):
        raise EngineError("Invalid Ruff records.")
    findings = []
    for item in records:
        code = item["code"]
        if code is None:
            # Ruff reports syntax errors with a null code; keep them as high
            # evidence instead of failing the whole engine run.
            code = "E999"
        severity = Severity.HIGH if code in {"F821", "F822", "F823"} or code.startswith("E9") else Severity.MEDIUM
        findings.append(normalize("ruff", code, item["location"]["row"], severity,
                                  item["filename"], cwd, files))
    return findings


def parse_bandit(output, cwd, files):
    document = json.loads(output)
    if not isinstance(document["errors"], list) or document["errors"]:
        raise EngineError("Bandit reported scan errors.")
    records = document["results"]
    if not isinstance(records, list) or not isinstance(document["metrics"], dict):
        raise EngineError("Invalid Bandit records or metrics.")
    return [normalize("bandit", item["test_id"], item["line_number"],
                      Severity[item["issue_severity"]], item["filename"], cwd, files)
            for item in records]


MYPY_IMPORT_CODES = frozenset({"import-not-found", "import-untyped"})
MYPY_CONFIG = "codeaudit-mypy.ini"


def mypy_setup(context: AuditContext) -> tuple[str, ...]:
    """Write a harness-owned mypy config outside the snapshot.

    Explicit package bases (snapshot root and an optional ``src`` layout) give
    same-named modules in different directories distinct names and resolve
    local imports, without reading any target configuration.
    """
    bases = (["source/src"] if any(name.startswith("src/") for name in context.files) else []) + ["source"]
    (context.cwd / MYPY_CONFIG).write_text("[mypy]\nmypy_path = " + ",".join(bases) + "\n",
                                           encoding="utf-8")
    return ("--config-file=" + MYPY_CONFIG, "--explicit-package-bases")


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
        # Third-party packages are intentionally not installed in the audit
        # environment, so unresolved imports are review signals, not type errors.
        severity = Severity.MEDIUM if rule in MYPY_IMPORT_CODES else Severity.HIGH
        findings.append(Finding("MYPY-" + rule, severity, path, int(number),
                                f"Mypy reported rule {rule}.",
                                "Review the type error using trusted type information."))
    return findings


Parser = Callable[[str, Path, set[str]], list[Finding]]


@dataclass(frozen=True)
class StaticTool:
    name: str
    args: tuple[str, ...]
    parser: Parser
    runner: ProcessRunner
    explicit_files: bool = False
    setup: Callable[[AuditContext], tuple[str, ...]] | None = None

    def analyze(self, context: AuditContext) -> tuple[Finding, ...]:
        args = self.args
        try:
            if self.setup is not None:
                args = (*args, *self.setup(context))
            if self.explicit_files:
                args = (*args, *("source/" + name for name in sorted(context.files)))
            result = self.runner.run(self.name, args, context.cwd)
            if result.returncode not in (0, 1):
                raise EngineError("Tool unavailable or abnormal exit.")
            findings = self.parser(result.stdout, context.cwd, set(context.files))
            if bool(findings) != (result.returncode == 1):
                raise EngineError("Tool exit code disagrees with diagnostics.")
            return tuple(findings)
        except (OSError, UnicodeError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise EngineError("Invalid or unavailable tool evidence.") from exc
