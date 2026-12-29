"""Offline egress permission and conservative token/cost reservation contracts."""
from dataclasses import dataclass
import re

from .review_budget import MAX_REVIEW_PROVIDERS

MAX_INPUT_TOKENS = 32_768
MAX_OUTPUT_TOKENS = 4_096
MAX_RATE_MICROUSD_PER_MILLION = 1_000_000_000
MAX_RUN_COST_MICROUSD = 1_000_000_000
_TOKEN_RATE_DENOMINATOR = 1_000_000
_ROUTE = re.compile(r"[a-z][a-z0-9-]{0,31}")
_DIGEST = re.compile(r"[0-9a-f]{64}")


def _bounded_int(value: object, minimum: int, maximum: int) -> bool:
    return type(value) is int and minimum <= value <= maximum


def _cost(tokens: int, rate: int) -> int:
    # Round each component up; avoid floating-point under-reservation.
    return (tokens * rate + _TOKEN_RATE_DENOMINATOR - 1) // _TOKEN_RATE_DENOMINATOR


@dataclass(frozen=True)
class ReviewCallCap:
    """Trusted configured maxima and hypothetical rates, not provider usage."""
    input_tokens: int
    output_tokens: int
    input_rate_microusd_per_million: int
    output_rate_microusd_per_million: int

    def __post_init__(self) -> None:
        if not (_bounded_int(self.input_tokens, 1, MAX_INPUT_TOKENS)
                and _bounded_int(self.output_tokens, 1, MAX_OUTPUT_TOKENS)
                and _bounded_int(self.input_rate_microusd_per_million, 0, MAX_RATE_MICROUSD_PER_MILLION)
                and _bounded_int(self.output_rate_microusd_per_million, 0, MAX_RATE_MICROUSD_PER_MILLION)):
            raise ValueError("Invalid review call cap.")

    @property
    def reserved_cost_microusd(self) -> int:
        return (_cost(self.input_tokens, self.input_rate_microusd_per_million)
                + _cost(self.output_tokens, self.output_rate_microusd_per_million))


@dataclass(frozen=True)
class ReviewRunLimit:
    """Maximum conservative reservations across one locally scoped run."""
    calls: int
    input_tokens: int
    output_tokens: int
    cost_microusd: int

    def __post_init__(self) -> None:
        if not (_bounded_int(self.calls, 1, MAX_REVIEW_PROVIDERS)
                and _bounded_int(self.input_tokens, 1, MAX_INPUT_TOKENS * self.calls)
                and _bounded_int(self.output_tokens, 1, MAX_OUTPUT_TOKENS * self.calls)
                and _bounded_int(self.cost_microusd, 0, MAX_RUN_COST_MICROUSD)):
            raise ValueError("Invalid review run budget.")


def valid_review_digest(digest: object) -> bool:
    return type(digest) is str and len(digest) == 64 and _DIGEST.fullmatch(digest) is not None


@dataclass(frozen=True)
class ReviewEgressPermit:
    """Trusted operator-provided approval for one digest, route and call cap.

    The local route is an opaque configured identifier, not a URL or proof
    of destination identity. A permit object does not authenticate itself.
    """
    route: str
    request_digest: str
    cap: ReviewCallCap

    def __post_init__(self) -> None:
        if (type(self.route) is not str or len(self.route) > 32
                or _ROUTE.fullmatch(self.route) is None
                or not valid_review_digest(self.request_digest)
                or type(self.cap) is not ReviewCallCap):
            raise ValueError("Invalid review egress permit.")
