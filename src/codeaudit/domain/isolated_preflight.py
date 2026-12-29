"""Non-authorizing evidence contract for isolated-request preparation."""
from dataclasses import dataclass, field
from enum import Enum
import re
from typing import Protocol

from .approval_trust import ApprovalTrustStore
from .isolated_bundle import TargetBundle, TestSuiteBundle
from .isolated_tests import IsolatedTestRequest
from .sandbox import SandboxPolicy

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


@dataclass(frozen=True)
class PreflightInputs:
    """Trusted registry and time are supplied independently of the candidate."""

    manifest: bytes = field(repr=False)
    store: ApprovalTrustStore = field(repr=False)
    now: int
    request: IsolatedTestRequest
    target: TargetBundle = field(repr=False)
    suite: TestSuiteBundle = field(repr=False)


class ReadOnlyInspector(Protocol):
    """Only read-only daemon and approved-image evidence may be requested."""

    def info(self) -> dict:
        ...

    def image_identity(self, policy: SandboxPolicy) -> str:
        ...


class PreflightStatus(Enum):
    WORKER_UNTRUSTED = "worker-untrusted"
    APPROVAL_UNMATCHED = "approval-unmatched"
    STAGING_UNVERIFIED = "staging-unverified"
    PREREQUISITES_UNAVAILABLE = "prerequisites-unavailable"
    CLEANUP_UNVERIFIED = "cleanup-unverified"
    REPORTED = "preflight-reported"


@dataclass(frozen=True)
class PreflightObservation:
    """Bound identities of a completed, cleaned-up, read-only observation."""

    request: IsolatedTestRequest
    manifest_digest: str
    image_id: str

    def __post_init__(self) -> None:
        if type(self.request) is not IsolatedTestRequest:
            raise ValueError("Invalid preflight request identity.")
        if any(type(value) is not str or _DIGEST.fullmatch(value) is None
               for value in (self.manifest_digest, self.image_id)):
            raise ValueError("Invalid preflight digest identity.")


@dataclass(frozen=True)
class PreflightAssessment:
    """Observation only; no start permission or retained staging path."""

    status: PreflightStatus
    observation: PreflightObservation | None = None
    approval_consumed: bool = field(default=False, init=False)
    execution_performed: bool = field(default=False, init=False)
    execution_authorized: bool = field(default=False, init=False)
    runtime_verified: bool = field(default=False, init=False)
    quality_gate_passed: bool = field(default=False, init=False)


    def __post_init__(self) -> None:
        if type(self.status) is not PreflightStatus:
            raise ValueError("Invalid preflight status.")
        if self.status is PreflightStatus.REPORTED:
            if type(self.observation) is not PreflightObservation:
                raise ValueError("Missing reported preflight observation.")
        elif self.observation is not None:
            raise ValueError("Incomplete preflight cannot carry a positive observation.")
