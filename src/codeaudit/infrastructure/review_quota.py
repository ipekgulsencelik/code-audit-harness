"""Thread-safe conservative reservation ledger for one advisory review run."""
from threading import Lock

from ..domain.review_egress import ReviewEgressPermit, ReviewRunLimit, valid_review_digest


class ReviewQuota:
    """Reserve before transport; no refunds, retries or cross-run guarantees."""
    def __init__(self, request_digest: str, limit: ReviewRunLimit):
        if not valid_review_digest(request_digest) or type(limit) is not ReviewRunLimit:
            raise ValueError("Invalid review quota configuration.")
        self._digest = request_digest
        self._limit = limit
        self._routes: set[str] = set()
        self._input = 0
        self._output = 0
        self._cost = 0
        self._lock = Lock()

    def reserve(self, permit: ReviewEgressPermit) -> None:
        """Atomically commit the full declared maxima even if transport fails."""
        if type(permit) is not ReviewEgressPermit or permit.request_digest != self._digest:
            raise ValueError("Review quota digest mismatch.")
        cap = permit.cap
        with self._lock:
            if permit.route in self._routes or len(self._routes) >= self._limit.calls:
                raise ValueError("Review call quota exhausted.")
            next_input = self._input + cap.input_tokens
            next_output = self._output + cap.output_tokens
            next_cost = self._cost + cap.reserved_cost_microusd
            if (next_input > self._limit.input_tokens or next_output > self._limit.output_tokens
                    or next_cost > self._limit.cost_microusd):
                raise ValueError("Review resource quota exhausted.")
            self._routes.add(permit.route)
            self._input = next_input
            self._output = next_output
            self._cost = next_cost
