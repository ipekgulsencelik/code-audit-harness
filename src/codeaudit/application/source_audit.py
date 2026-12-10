"""Source analysis independent of filesystem traversal."""
import io
from pathlib import PurePosixPath
import tokenize

from ..domain.ast_rules import RuleStrategy, analyze_ast, default_strategies, is_test
from ..domain.limits import MAX_BYTES
from ..domain.models import Finding, Report, Severity
from ..domain.ports import SourceError, SourceFile, SourceProvider
from ..domain.rule_catalog import finding


def audit_sources(provider: SourceProvider, fail_on: Severity = Severity.HIGH,
                  require_tests: bool = False, design_checks: bool = False, *,
                  strategies: tuple[RuleStrategy, ...] | None = None) -> Report:
    """Analyze provider entries. ``strategies`` overrides the default rule set."""
    findings: list[Finding] = []
    errors: list[str] = []
    scanned = 0
    tests = 0
    seen: set[str] = set()
    if strategies is None:
        strategies = default_strategies(design_checks)
    try:
        for entry in provider.entries():
            if isinstance(entry, SourceError):
                errors.append(entry.message if isinstance(entry.message, str) and entry.message else
                              "Source provider returned invalid error evidence.")
                continue
            if not isinstance(entry, SourceFile):
                errors.append("Source provider returned invalid evidence.")
                continue
            if not isinstance(entry.path, str):
                errors.append("Source provider returned invalid path.")
                continue
            path = PurePosixPath(entry.path)
            if (not entry.path or path.is_absolute() or ".." in path.parts
                    or path.as_posix() != entry.path or path.suffix != ".py"
                    or entry.path in seen or not isinstance(entry.data, bytes)):
                errors.append("Source provider returned invalid or duplicate source.")
                continue
            seen.add(entry.path)
            if len(entry.data) > MAX_BYTES:
                errors.append(f"{entry.path}: file exceeds {MAX_BYTES} byte limit.")
                continue
            try:
                encoding, _ = tokenize.detect_encoding(io.BytesIO(entry.data).readline)
                findings.extend(analyze_ast(entry.data.decode(encoding), entry.path, strategies))
                scanned += 1
                tests += int(is_test(entry.path))
            except (UnicodeError, LookupError, SyntaxError, ValueError, RecursionError) as exc:
                errors.append(f"{entry.path}: unable to analyze ({type(exc).__name__}).")
    except OSError as exc:
        errors.append(f"Source provider failed ({type(exc).__name__}).")
    if scanned == 0:
        errors.append("No Python files were analyzed.")
    if require_tests and tests == 0:
        findings.append(finding("tests", "."))
    findings.sort(key=lambda f: (-int(f.severity), f.path, f.line, f.rule))
    return Report(tuple(findings), tuple(sorted(errors)), scanned, fail_on)
