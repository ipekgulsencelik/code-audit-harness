"""Trusted-time contract and process-local clock guard tests."""
import unittest
from unittest.mock import Mock

from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.infrastructure.guarded_clock import GuardedClock


class TrustedTimeTest(unittest.TestCase):
    def test_entire_window_must_be_valid(self) -> None:
        window = TrustedTimeWindow(100, 102)
        self.assertTrue(window.within(not_before=100, expires_at=103))
        self.assertFalse(window.within(not_before=101, expires_at=103))
        self.assertFalse(window.within(not_before=100, expires_at=102))

    def test_invalid_observations_rejected(self) -> None:
        for earliest, latest in ((True, 1), (1, True), (-1, 1), (3, 2),
                                 (1, 4), (253402300799, 253402300800)):
            with self.subTest(earliest=earliest, latest=latest), self.assertRaises(ValueError):
                TrustedTimeWindow(earliest, latest)


class GuardedClockTest(unittest.TestCase):
    def setUp(self) -> None:
        self.source = Mock()
        self.monotonic = Mock()
        self.clock = GuardedClock(self.source, monotonic=self.monotonic)
        self.source.read.return_value = TrustedTimeWindow(100, 101)
        self.monotonic.side_effect = [0, 1, 1_000_000_000, 1_000_000_001]

    def test_healthy_progress(self) -> None:
        self.source.read.side_effect = [TrustedTimeWindow(100, 101),
                                        TrustedTimeWindow(101, 102)]
        self.assertEqual(self.clock.read(), TrustedTimeWindow(100, 101))
        self.assertEqual(self.clock.read(), TrustedTimeWindow(101, 102))

    def test_regression_latches_denial(self) -> None:
        self.source.read.side_effect = [TrustedTimeWindow(100, 101),
                                        TrustedTimeWindow(99, 100)]
        self.assertIsNotNone(self.clock.read())
        self.assertIsNone(self.clock.read())
        self.assertIsNone(self.clock.read())
        self.assertEqual(self.source.read.call_count, 2)

    def test_stalled_source_denied(self) -> None:
        self.monotonic.side_effect = [0, 1, 10_000_000_000, 10_000_000_001]
        self.assertIsNotNone(self.clock.read())
        self.assertIsNone(self.clock.read())

    def test_monotonic_regression_denied(self) -> None:
        self.monotonic.side_effect = [10, 20, 19, 21]
        self.assertIsNotNone(self.clock.read())
        self.assertIsNone(self.clock.read())

    def test_slow_read_denied(self) -> None:
        self.monotonic.side_effect = [0, 2_000_000_001]
        self.assertIsNone(self.clock.read())

    def test_missing_observation_denied(self) -> None:
        self.source.read.return_value = None
        self.assertIsNone(self.clock.read())

    def test_source_exception_latches_denial(self) -> None:
        self.source.read.side_effect = OSError("offline")
        self.assertIsNone(self.clock.read())
        self.assertIsNone(self.clock.read())
        self.source.read.assert_called_once()

    def test_untyped_observation_denied(self) -> None:
        self.source.read.return_value = (100, 101)
        self.assertIsNone(self.clock.read())


    def test_frequent_frozen_reads_cannot_reset_drift_allowance(self) -> None:
        self.monotonic.side_effect = [
            second * 1_000_000_000 for second in range(5) for _ in range(2)
        ]
        for _ in range(4):
            self.assertIsNotNone(self.clock.read())
        self.assertIsNone(self.clock.read())
        self.assertIsNone(self.clock.read())
        self.assertEqual(self.source.read.call_count, 5)

    def test_forward_progress_updates_lower_bound(self) -> None:
        self.monotonic.side_effect = [
            second * 1_000_000_000 for second in range(6) for _ in range(2)
        ]
        self.source.read.side_effect = (
            [TrustedTimeWindow(100, 101)] + [TrustedTimeWindow(110, 111)] * 5
        )
        for _ in range(5):
            self.assertIsNotNone(self.clock.read())
        self.assertIsNone(self.clock.read())

    def test_frequent_healthy_reads_remain_accepted(self) -> None:
        self.monotonic.side_effect = [
            second * 1_000_000_000 for second in range(10) for _ in range(2)
        ]
        self.source.read.side_effect = [
            TrustedTimeWindow(100 + second, 101 + second) for second in range(10)
        ]
        for second in range(10):
            self.assertEqual(self.clock.read(), TrustedTimeWindow(100 + second, 101 + second))

    def test_gradual_stall_is_detected_cumulatively(self) -> None:
        self.monotonic.side_effect = [
            second * 1_000_000_000 for second in range(8) for _ in range(2)
        ]
        self.source.read.side_effect = [
            TrustedTimeWindow(100 + second // 2, 101 + second // 2)
            for second in range(8)
        ]
        for _ in range(7):
            self.assertIsNotNone(self.clock.read())
        self.assertIsNone(self.clock.read())
