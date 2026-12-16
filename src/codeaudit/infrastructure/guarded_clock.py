"""Process-local sanity guard for an independently authenticated clock."""
from collections.abc import Callable
from threading import Lock
from time import monotonic_ns

from ..domain.trusted_time import TrustedClock, TrustedTimeWindow

_NS = 1_000_000_000
_MAX_READ_NS = 2 * _NS
_DRIFT_ALLOWANCE_SECONDS = 2


class GuardedClock:
    """Fail closed on unhealthy time; replacement requires trusted revalidation.

    The source is responsible for authentication, freshness and uncertainty.
    The guard cannot interrupt a blocked source or persist state across
    restart. Monotonic elapsed time is a sanity check, not a UTC source.
    """

    def __init__(
        self, source: TrustedClock, *,
        monotonic: Callable[[], int] = monotonic_ns,
    ) -> None:
        self._source = source
        self._monotonic = monotonic
        self._lock = Lock()
        self._failed = False
        self._previous: TrustedTimeWindow | None = None
        self._previous_end: int | None = None

    def read(self) -> TrustedTimeWindow | None:
        with self._lock:
            if self._failed:
                return None
            try:
                start = self._monotonic()
                observation = self._source.read()
                end = self._monotonic()
                if (type(start) is not int or type(end) is not int
                        or not 0 <= start <= end
                        or end - start > _MAX_READ_NS
                        or type(observation) is not TrustedTimeWindow):
                    raise ValueError("Unhealthy time observation.")
                previous = self._previous
                previous_end = self._previous_end
                if previous is not None and previous_end is not None:
                    if start < previous_end:
                        raise ValueError("Monotonic clock regressed.")
                    elapsed = (start - previous_end) // _NS
                    if (observation.earliest < previous.earliest
                            or observation.latest < previous.latest
                            or observation.latest < previous.earliest + elapsed
                            - _DRIFT_ALLOWANCE_SECONDS):
                        raise ValueError("UTC observation regressed or stalled.")
                self._previous = observation
                self._previous_end = end
                return observation
            except Exception:
                self._failed = True
                return None
