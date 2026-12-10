"""Source analysis independent of filesystem traversal."""
import io
from pathlib import PurePosixPath
import tokenize

from ..domain.ast_rules import RuleStrategy, analyze_ast, default_strategies, is_test
from ..domain.limits import MAX_BYTES
from ..domain.models import Finding, Report, Severity, ordered
from ..domain.ports import SourceError, SourceFile, SourceProvider
from ..domain.rule_catalog import finding

# Failures that make one source unanalyzable without aborting the audit.
ANALYSIS_ERRORS = (UnicodeError, LookupError, SyntaxError, ValueError, RecursionError)


def analyze_bytes(data: bytes, path: str, strategies: tuple[RuleStrategy, ...]) -> list[Finding]:
    """Decode with the PEP 263 encoding and run the rules; raises ANALYSIS_ERRORS."""
    encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
    return analyze_ast(data.decode(encoding), path, strategies)


def safe_python_path(name: str) -> bool:
    """A normalized, relative POSIX path to a ``.py`` file inside the audit root."""
    path = PurePosixPath(name)
    return (bool(name) and not path.is_absolute() and ".." not in path.parts
            and path.as_posix() == name and path.suffix == ".py")


def checked_source(entry: object, seen: set[str]) -> SourceFile | str:
    """The entry as a valid new source, or why it cannot be analyzed."""
    if isinstance(entry, SourceError):
        return (entry.message if isinstance(entry.message, str) and entry.message else
                "Source provider returned invalid error evidence.")
    if not isinstance(entry, SourceFile):
        return "Source provider returned invalid evidence."
    if not isinstance(entry.path, str):
        return "Source provider returned invalid path."
    if not safe_python_path(entry.path) or entry.path in seen or not isinstance(entry.data, bytes):
        return "Source provider returned invalid or duplicate source."
    return entry


class SourceTally:
    """Collects findings, errors and counts across provider entries."""

    def __init__(self, strategies: tuple[RuleStrategy, ...]):
        self.strategies = strategies
        self.findings: list[Finding] = []
        self.errors: list[str] = []
        self.seen: set[str] = set()
        self.scanned = 0
        self.tests = 0

    def add(self, entry: object) -> None:
        """Validate and analyze one provider entry, recording findings or an error."""
        entry = checked_source(entry, self.seen)
        if isinstance(entry, str):
            self.errors.append(entry)
            return
        self.seen.add(entry.path)
        if len(entry.data) > MAX_BYTES:
            self.errors.append(f"{entry.path}: file exceeds {MAX_BYTES} byte limit.")
            return
        try:
            self.findings.extend(analyze_bytes(entry.data, entry.path, self.strategies))
        except ANALYSIS_ERRORS as exc:
            self.errors.append(f"{entry.path}: unable to analyze ({type(exc).__name__}).")
            return
        self.scanned += 1
        self.tests += int(is_test(entry.path))


def audit_sources(provider: SourceProvider, fail_on: Severity = Severity.HIGH,
                  require_tests: bool = False, design_checks: bool = False, *,
                  strategies: tuple[RuleStrategy, ...] | None = None) -> Report:
    """Analyze provider entries. ``strategies`` overrides the default rule set."""
    tally = SourceTally(default_strategies(design_checks) if strategies is None else strategies)
    try:
        for entry in provider.entries():
            tally.add(entry)
    except OSError as exc:
        tally.errors.append(f"Source provider failed ({type(exc).__name__}).")
    if tally.scanned == 0:
        tally.errors.append("No Python files were analyzed.")
    if require_tests and tally.tests == 0:
        tally.findings.append(finding("tests", "."))
    return Report(ordered(tally.findings), tuple(sorted(tally.errors)), tally.scanned, fail_on)
