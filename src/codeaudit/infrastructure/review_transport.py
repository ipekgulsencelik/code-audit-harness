"""Offline bounded transport adapter; no network implementation or credentials."""
from dataclasses import dataclass
import json
from typing import Callable, ContextManager, Protocol

from .review_quota import ReviewQuota
from ..domain.review_budget import MAX_REVIEW_CALL_MS
from ..domain.review_egress import ReviewCallCap, ReviewEgressPermit
from ..domain.review_evidence import ReviewRequest, validate_review_request
from ..domain.review_ports import MAX_REVIEW_RESPONSE_BYTES, require_review_response_bytes

MAX_REVIEW_REQUEST_BYTES = 8192
MAX_REVIEW_READ_BYTES = 1024


@dataclass(frozen=True)
class TransportCall:
    """Trusted transport instructions; payload is canonical metadata only."""
    route: str
    payload: bytes
    cap: ReviewCallCap
    deadline_ms: int


class ReviewStream(Protocol):
    def read(self, *, max_bytes: int, timeout_ms: int) -> bytes | None:
        """Read up to max_bytes before timeout; None is explicit end of body."""
        ...


class ReviewTransport(Protocol):
    def open(self, call: TransportCall) -> ContextManager[ReviewStream]:
        """Open a single approved route and close/cancel on exit.

        The trusted implementation must enforce the absolute deadline, token
        maxima including prompt overhead, destination binding and cost limits.
        No redirects, hidden retries, request expansion or automatic fallback.
        """
        ...


class ReviewTransportError(RuntimeError):
    """Fixed diagnostic for an unavailable or rejected advisory transport."""


class _Deadline:
    def __init__(self, clock_ms: Callable[[], int], timeout_ms: int):
        self._clock = clock_ms
        self._last = 0
        self.end_ms = self._read() + timeout_ms

    def _read(self) -> int:
        value = self._clock()
        if type(value) is not int or value < self._last:
            raise ValueError("Invalid transport clock.")
        self._last = value
        return value

    def remaining(self) -> int:
        remaining = self.end_ms - self._read()
        if remaining <= 0:
            raise ValueError("Review transport deadline exhausted.")
        return remaining


def _serialize(request: ReviewRequest, permit: ReviewEgressPermit) -> bytes:
    canonical = validate_review_request(request)
    if canonical.digest != permit.request_digest:
        raise ValueError("Review egress digest mismatch.")
    payload = json.dumps(canonical.to_dict(), sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True).encode("ascii")
    if not 1 <= len(payload) <= MAX_REVIEW_REQUEST_BYTES:
        raise ValueError("Review request byte bound exceeded.")
    return payload


def _read_body(stream: ReviewStream, deadline: _Deadline) -> bytes:
    body = bytearray()
    while True:
        # One sentinel byte distinguishes an exact-limit response from overflow.
        size = min(MAX_REVIEW_READ_BYTES, MAX_REVIEW_RESPONSE_BYTES - len(body) + 1)
        chunk = stream.read(max_bytes=size, timeout_ms=deadline.remaining())
        deadline.remaining()
        if chunk is None:
            return require_review_response_bytes(bytes(body))
        if type(chunk) is not bytes or not 1 <= len(chunk) <= size:
            raise ValueError("Invalid review response chunk.")
        if len(body) + len(chunk) > MAX_REVIEW_RESPONSE_BYTES:
            raise ValueError("Review response byte bound exceeded.")
        body.extend(chunk)


class BoundedReviewAdapter:
    """TimedReviewProvider over an explicitly injected trusted transport.

    No live implementation exists. An independently approved permit and a
    shared run quota must come from protected caller configuration, not an
    audited project, response, or self-generated approval.
    """
    def __init__(self, transport: ReviewTransport, permit: ReviewEgressPermit,
                 quota: ReviewQuota, clock_ms: Callable[[], int], *, enabled: bool = False):
        self._transport = transport
        self._permit = permit
        self._quota = quota
        self._clock = clock_ms
        self._enabled = enabled

    def review(self, request: ReviewRequest, *, timeout_ms: int) -> bytes:
        """Reject or return bounded raw bytes; never expose transport details."""
        try:
            return self._review(request, timeout_ms)
        except Exception:
            raise ReviewTransportError("Review transport unavailable or rejected.") from None

    def _review(self, request: ReviewRequest, timeout_ms: int) -> bytes:
        if (self._enabled is not True or type(self._permit) is not ReviewEgressPermit
                or type(self._quota) is not ReviewQuota
                or type(timeout_ms) is not int or not 1 <= timeout_ms <= MAX_REVIEW_CALL_MS):
            raise ValueError("Review transport not approved.")
        deadline = _Deadline(self._clock, timeout_ms)
        payload = _serialize(request, self._permit)
        deadline.remaining()
        self._quota.reserve(self._permit)
        deadline.remaining()
        call = TransportCall(self._permit.route, payload, self._permit.cap, deadline.end_ms)
        raw: bytes | None = None
        with self._transport.open(call) as stream:
            raw = _read_body(stream, deadline)
        # A context manager suppressing an exception must not manufacture success.
        deadline.remaining()
        return require_review_response_bytes(raw)
