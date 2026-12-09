from dataclasses import asdict, dataclass
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


WEIGHTS = {Severity.LOW: 5, Severity.MEDIUM: 15, Severity.HIGH: 35, Severity.CRITICAL: 70}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    path: str
    line: int
    message: str
    remediation: str

    def to_dict(self) -> dict:
        return {**asdict(self), "severity": self.severity.name.lower()}


@dataclass(frozen=True)
class Report:
    findings: tuple[Finding, ...]
    errors: tuple[str, ...]
    files_scanned: int
    fail_on: Severity
    scope: str = "directory"
    base_commit: str | None = None
    head_commit: str | None = None
    engine_status: tuple[tuple[str, str], ...] = ()

    @property
    def risk_score(self) -> int:
        return min(100, sum(WEIGHTS[f.severity] for f in self.findings))

    @property
    def exit_code(self) -> int:
        if self.errors:
            return 2
        return int(any(f.severity >= self.fail_on for f in self.findings))

    def to_dict(self) -> dict:
        return {"schema_version": 1, "status": {0: "pass", 1: "fail", 2: "incomplete"}[self.exit_code],
                "risk_score": self.risk_score, "files_scanned": self.files_scanned,
                "fail_on": self.fail_on.name.lower(), "findings": [f.to_dict() for f in self.findings],
                "errors": list(self.errors), "scope": self.scope,
                "base_commit": self.base_commit, "head_commit": self.head_commit,
                "engine_status": dict(self.engine_status)}
