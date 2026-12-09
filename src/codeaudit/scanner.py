import io
import os
from pathlib import Path
import tokenize
from .models import Report, Severity
from .rules import analyze, finding, is_test

SKIP = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__", ".tox", ".nox", "build", "dist", ".mypy_cache", ".pytest_cache", ".ruff_cache"})
from .domain.limits import MAX_BYTES


def scan(root: Path, fail_on: Severity = Severity.HIGH, require_tests: bool = False, design_checks: bool = False) -> Report:
    findings = []
    errors: list[str] = []
    scanned = 0
    tests = 0
    if not root.is_dir():
        return Report((), ("Audit target must be an existing directory.",), 0, fail_on)
    root = root.resolve()

    def walk_error(exc: OSError) -> None:
        errors.append(f"Directory traversal failed ({type(exc).__name__}).")

    for directory, dirs, files in os.walk(root, topdown=True, followlinks=False, onerror=walk_error):
        for d in sorted(dirs):
            if d not in SKIP and (Path(directory) / d).is_symlink():
                relative_dir = (Path(directory) / d).relative_to(root).as_posix()
                errors.append(f"{relative_dir}: symbolic-link directory skipped.")
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not (Path(directory) / d).is_symlink())
        for name in sorted(files):
            if not name.endswith(".py"):
                continue
            path = Path(directory) / name
            relative = path.relative_to(root).as_posix()
            try:
                if path.is_symlink() or not path.is_file():
                    errors.append(f"{relative}: symbolic link or non-regular Python file skipped.")
                    continue
                if path.stat().st_size > MAX_BYTES:
                    errors.append(f"{relative}: file exceeds {MAX_BYTES} byte limit.")
                    continue
                with path.open("rb") as stream:
                    data = stream.read(MAX_BYTES + 1)
                if len(data) > MAX_BYTES:
                    errors.append(f"{relative}: file exceeds {MAX_BYTES} byte limit.")
                    continue
                encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
                source = data.decode(encoding)
                findings.extend(analyze(source, relative, design_checks))
                scanned += 1
                tests += int(is_test(relative))
            except (OSError, UnicodeError, LookupError, SyntaxError, ValueError, RecursionError) as exc:
                errors.append(f"{relative}: unable to analyze ({type(exc).__name__}).")
    if scanned == 0:
        errors.append("No Python files were analyzed.")
    if require_tests and tests == 0:
        findings.append(finding("tests", "."))
    findings.sort(key=lambda f: (-int(f.severity), f.path, f.line, f.rule))
    return Report(tuple(findings), tuple(sorted(errors)), scanned, fail_on)
