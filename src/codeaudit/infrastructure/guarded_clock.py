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
        # Strongest UTC lower bound projected onto the monotonic axis.
        self._utc_floor_offset: int | None = None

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
                    if (observation.earliest < previous.earliest
                            or observation.latest < previous.latest):
                        raise ValueError("UTC observation regressed.")
                self._check_progress(observation, start, end)
                self._previous = observation
                self._previous_end = end
                return observation
            except Exception:
                self._failed = True
                return None


    def _check_progress(
        self, observation: TrustedTimeWindow, start: int, end: int,
    ) -> None:
        """Preserve the strongest prior bound; never renew drift on a stall."""
        offset = self._utc_floor_offset
        if offset is not None:
            minimum = (start + offset) // _NS - _DRIFT_ALLOWANCE_SECONDS
            if observation.latest < minimum:
                raise ValueError("UTC observation stalled.")
        # Anchor the earliest reported second at the end of the read to
        # avoid overstating elapsed time while the source was responding.
        candidate = observation.earliest * _NS - end
        self._utc_floor_offset = candidate if offset is None else max(offset, candidate)
