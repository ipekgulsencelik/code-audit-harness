"""Immutable audit evidence: severities, findings and the report verdict policy."""
from dataclasses import asdict, dataclass
from enum import IntEnum


class Severity(IntEnum):
    """Finding severity; the integer order is used for ``--fail-on`` thresholds."""
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


WEIGHTS = {Severity.LOW: 5, Severity.MEDIUM: 15, Severity.HIGH: 35, Severity.CRITICAL: 70}


@dataclass(frozen=True)
class Finding:
    """One rule violation at a file and line.

    Messages and remediation come from the rule catalog or a harness-authored
    template; they never contain source text or credential values.
    """
    rule: str
    severity: Severity
    path: str
    line: int
    message: str
    remediation: str

    def to_dict(self) -> dict:
        """JSON-ready form with the severity as a lowercase name."""
        return {**asdict(self), "severity": self.severity.name.lower()}


def finding_order(finding: Finding) -> tuple:
    """Deterministic report order: most severe first, then location and rule."""
    return (-int(finding.severity), finding.path, finding.line, finding.rule, finding.message)


def ordered(findings) -> tuple[Finding, ...]:
    """Findings in the single report order used by every audit and merge."""
    return tuple(sorted(findings, key=finding_order))


@dataclass(frozen=True)
class Report:
    """The complete result of one audit run.

    ``errors`` lists every input, tool or evidence problem. Any error means
    the evidence is incomplete; ``exit_code`` turns findings and errors into the
    PASS/FAIL/INCOMPLETE verdict.
    """
    findings: tuple[Finding, ...]
    errors: tuple[str, ...]
    files_scanned: int
    fail_on: Severity
    scope: str = "directory"
    base_commit: str | None = None
    head_commit: str | None = None
    engine_status: tuple[tuple[str, str], ...] = ()
    graph_policy_sha256: str | None = None
    graph_policy_pin_verified: bool = False

    @property
    def risk_score(self) -> int:
        """Sum of severity weights, capped at 100; triage only, not part of the verdict."""
        return min(100, sum(WEIGHTS[f.severity] for f in self.findings))

    @property
    def exit_code(self) -> int:
        # A blocking finding is a definite FAIL even when other input could not
        # be analyzed: missing evidence can never turn it into a PASS. Errors
        # without blocking findings remain INCOMPLETE.
        """0 PASS, 1 FAIL (a finding at or above ``fail_on``), 2 INCOMPLETE (errors only)."""
        if any(f.severity >= self.fail_on for f in self.findings):
            return 1
        return 2 if self.errors else 0

    def to_dict(self) -> dict:
        """Versioned JSON report (``schema_version`` 1) including the verdict status."""
        result: dict[str, object] = {"schema_version": 1, "status": {0: "pass", 1: "fail", 2: "incomplete"}[self.exit_code],
                "risk_score": self.risk_score, "files_scanned": self.files_scanned,
                "fail_on": self.fail_on.name.lower(), "findings": [f.to_dict() for f in self.findings],
                "errors": list(self.errors), "scope": self.scope,
                "base_commit": self.base_commit, "head_commit": self.head_commit,
                "engine_status": dict(self.engine_status)}
        if self.graph_policy_sha256 is not None:
            result["graph_policy_sha256"] = self.graph_policy_sha256
            result["graph_policy_pin_verified"] = self.graph_policy_pin_verified
        return result
