"""Trust metadata supplied independently by a protected control plane.

Neither a generation number nor a validity interval is independently proof
of freshness. The trusted caller must obtain the anchor, current generation
floor and time from sources that cannot be rolled back with the snapshot.
"""
from dataclasses import dataclass
import re

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
MAX_GENERATION = 2**63 - 1
MAX_TIME = 253402300799


@dataclass(frozen=True)
class TrustAnchor:
    digest: str
    generation: int
    not_before: int
    expires_at: int

    def __post_init__(self) -> None:
        if type(self.digest) is not str or _DIGEST.fullmatch(self.digest) is None:
            raise ValueError("Invalid trust anchor digest.")
        if (type(self.generation) is not int
                or not 1 <= self.generation <= MAX_GENERATION):
            raise ValueError("Invalid trust generation.")
        if (type(self.not_before) is not int or type(self.expires_at) is not int
                or not 0 <= self.not_before < self.expires_at <= MAX_TIME):
            raise ValueError("Invalid trust anchor validity.")

    def is_current(self, *, generation_floor: int, now: int) -> bool:
        """Reject stale generations and expired or not-yet-valid anchors."""
        return (type(generation_floor) is int
                and 1 <= generation_floor <= MAX_GENERATION
                and self.generation == generation_floor
                and type(now) is int and 0 <= now <= MAX_TIME
                and self.not_before <= now < self.expires_at)
