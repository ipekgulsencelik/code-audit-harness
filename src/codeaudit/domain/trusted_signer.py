"""Trusted signer records; no cryptographic operations or runtime authority."""
from dataclasses import dataclass
import re

_SIGNER = re.compile(r"[a-zA-Z0-9_-]{1,64}")


@dataclass(frozen=True)
class TrustedSigner:
    signer_id: str
    public_key: bytes
    not_before: int
    expires_at: int
    revoked: bool = False

    def __post_init__(self) -> None:
        if type(self.signer_id) is not str or _SIGNER.fullmatch(self.signer_id) is None:
            raise ValueError("Invalid signer identifier.")
        if type(self.public_key) is not bytes or len(self.public_key) != 32:
            raise ValueError("Invalid Ed25519 public key.")
        if (type(self.not_before) is not int or type(self.expires_at) is not int
                or not 0 <= self.not_before < self.expires_at <= 253402300799):
            raise ValueError("Invalid signer validity interval.")
        if type(self.revoked) is not bool:
            raise ValueError("Invalid revocation flag.")


@dataclass(frozen=True)
class TrustedSignerRegistry:
    signers: tuple[TrustedSigner, ...]

    def __post_init__(self) -> None:
        if type(self.signers) is not tuple or not 1 <= len(self.signers) <= 1024:
            raise ValueError("Invalid signer registry.")
        if any(type(signer) is not TrustedSigner for signer in self.signers):
            raise ValueError("Invalid signer entry.")
        if len({s.signer_id for s in self.signers}) != len(self.signers):
            raise ValueError("Duplicate signer identifier.")
        if len({s.public_key for s in self.signers}) != len(self.signers):
            raise ValueError("Duplicate signer public key.")

    def active_key(self, signer_id: str, *, now: int) -> bytes | None:
        if (type(signer_id) is not str or _SIGNER.fullmatch(signer_id) is None
                or type(now) is not int or not 0 <= now <= 253402300799):
            return None
        for signer in self.signers:
            if (signer.signer_id == signer_id and not signer.revoked
                    and signer.not_before <= now < signer.expires_at):
                return signer.public_key
        return None
