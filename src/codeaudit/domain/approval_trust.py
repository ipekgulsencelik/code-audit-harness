"""Immutable approval pin registry, supplied by a trusted deployment boundary.

This is not a signature verifier or a durable replay ledger. Never populate
the registry or clock from audited code or candidate-controlled configuration.
"""
from dataclasses import dataclass
import re

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
MAX_APPROVAL_PINS = 1024


@dataclass(frozen=True)
class ApprovalPin:
    digest: str
    not_before: int
    expires_at: int
    revoked: bool = False

    def __post_init__(self) -> None:
        if type(self.digest) is not str or _DIGEST.fullmatch(self.digest) is None:
            raise ValueError("Invalid approval digest.")
        if (type(self.not_before) is not int or type(self.expires_at) is not int
                or not 0 <= self.not_before < self.expires_at <= 253402300799):
            raise ValueError("Invalid approval validity interval.")
        if type(self.revoked) is not bool:
            raise ValueError("Invalid revocation flag.")


@dataclass(frozen=True)
class ApprovalTrustStore:
    pins: tuple[ApprovalPin, ...]

    def __post_init__(self) -> None:
        if type(self.pins) is not tuple or not 1 <= len(self.pins) <= MAX_APPROVAL_PINS:
            raise ValueError("Invalid approval registry size or type.")
        if any(type(pin) is not ApprovalPin for pin in self.pins):
            raise ValueError("Invalid approval registry entry.")
        if len({pin.digest for pin in self.pins}) != len(self.pins):
            raise ValueError("Duplicate approval digest.")

    def permits(self, digest: str, *, now: int) -> bool:
        """Check membership, revocation and half-open validity interval."""
        if (type(digest) is not str or _DIGEST.fullmatch(digest) is None
                or type(now) is not int or not 0 <= now <= 253402300799):
            return False
        return any(pin.digest == digest and not pin.revoked
                   and pin.not_before <= now < pin.expires_at for pin in self.pins)
