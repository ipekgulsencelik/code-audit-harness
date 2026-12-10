"""Non-executing contracts for future isolated test acceptance."""
from dataclasses import dataclass, field
from enum import Enum
import re
from typing import Protocol

from .sandbox import SandboxPolicy

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
MAX_TEST_CASES = 10_000


@dataclass(frozen=True)
class IsolatedTestRequest:
    """Bind a trusted test manifest to a particular immutable target snapshot.

    Digests are syntactically checked identifiers, not proof of provenance.
    No filesystem path, environment, shell command or executable is accepted.
    """
    policy: SandboxPolicy
    snapshot_digest: str
    suite_digest: str
    expected_cases: int

    def __post_init__(self) -> None:
        if type(self.policy) is not SandboxPolicy:
            raise ValueError("Validated sandbox policy required.")
        for value in (self.snapshot_digest, self.suite_digest):
            if type(value) is not str or _DIGEST.fullmatch(value) is None:
                raise ValueError("Expected canonical SHA-256 content digest.")
        if type(self.expected_cases) is not int or not 1 <= self.expected_cases <= MAX_TEST_CASES:
            raise ValueError("Expected a positive bounded test inventory.")


class ExecutionOutcome(Enum):
    COMPLETED = "completed"
    TIMEOUT = "timeout"
    OOM = "oom"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class IsolatedTestEvidence:
    """Untrusted adapter report, not a security attestation.

    Counts describe mutually exclusive case outcomes, not subtest events.
    Only completed reports with every case accounted for can be assessed.
    """
    request: IsolatedTestRequest
    outcome: ExecutionOutcome
    exit_code: int | None
    passed: int
    failed: int
    errors: int
    skipped: int
    execution_performed: bool
    configuration_verified: bool
    deadline_verified: bool
    output_bounded: bool
    cleanup_verified: bool


class ReportedTestStatus(Enum):
    REPORTED_PASS = "reported-pass"
    REPORTED_FAIL = "reported-fail"
    INCOMPLETE = "incomplete"


@dataclass(frozen=True)
class TestEvidenceAssessment:
    """Consistency assessment only; never a runtime authorization or gate."""
    status: ReportedTestStatus
    reason: str
    runtime_verified: bool = field(default=False, init=False)
    quality_gate_passed: bool = field(default=False, init=False)


class IsolatedTestRunner(Protocol):
    """Reserved boundary for a future independently trusted execution adapter.

    No implementation is registered or invoked by this phase.
    """

    def run(self, request: IsolatedTestRequest) -> IsolatedTestEvidence:
        ...
