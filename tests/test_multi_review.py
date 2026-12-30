"""Deterministic multi-provider budget and consensus tests, without I/O."""
from dataclasses import replace
import json
from typing import cast
import unittest

from codeaudit.application.multi_review import MultiReviewStatus, ReviewTarget, review_models
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.domain.review_budget import ReviewBudget
from codeaudit.domain.review_evidence import ReviewRequest
from codeaudit.infrastructure.review_response import decode_review_response


def report() -> Report:
    return Report((
        Finding("SEC001", Severity.HIGH, "private/path.py", 12, "private", "private fix"),
        Finding("SEC002", Severity.HIGH, "private/path.py", 13, "private", "private fix"),
        Finding("INT004", Severity.LOW, "private/path.py", 14, "private", "private fix"),
    ), (), 1, Severity.HIGH)


class FakeClock:
    def __init__(self):
        self.now = 0
        self.reads = 0

    def __call__(self) -> int:
        self.reads += 1
        return self.now


class TimedFake:
    def __init__(self, clock: FakeClock, *, duration: int = 0,
                 order: tuple[str, ...] = ("SEC002", "SEC001", "INT004"),
                 raw: bytes | None = None, fail: bool = False):
        self.clock = clock
        self.duration = duration
        self.order = order
        self.raw = raw
        self.fail = fail
        self.requests: list[ReviewRequest] = []
        self.timeouts: list[int] = []

    def review(self, request: ReviewRequest, *, timeout_ms: int) -> bytes:
        self.requests.append(request)
        self.timeouts.append(timeout_ms)
        self.clock.now += self.duration
        if self.fail:
            raise RuntimeError("private adapter details")
        if self.raw is not None:
            return self.raw
        return json.dumps({"schema_version": 1, "request_digest": request.digest,
                           "rule_order": list(self.order)}).encode("utf-8")


def targets(*providers: TimedFake) -> tuple[ReviewTarget, ...]:
    return tuple(ReviewTarget(f"model-{index}", provider)
                 for index, provider in enumerate(providers))


class ReviewBudgetTest(unittest.TestCase):
    def test_valid_bounds(self):
        self.assertEqual(ReviewBudget(4, 120_000, 30_000).max_calls, 4)
        self.assertEqual(ReviewBudget(2, 1, 1).per_call_ms, 1)

    def test_invalid_bounds_and_booleans(self):
        cases = (
            (1, 100, 10), (5, 100, 10), (True, 100, 10),
            (2, 0, 1), (2, 120_001, 1), (2, True, 1),
            (2, 100, 0), (2, 100, 101), (2, 40_000, 30_001),
            (2, 100, True),
        )
        for case in cases:
            with self.subTest(case=case), self.assertRaises(ValueError):
                ReviewBudget(*case)


class MultiReviewTest(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.budget = ReviewBudget(4, 1000, 800)

    def test_disabled_by_default_and_exact_opt_in(self):
        first, second = TimedFake(self.clock), TimedFake(self.clock)
        default = review_models(report(), targets(first, second), decode_review_response,
                                self.clock, budget=self.budget)
        self.assertEqual(default.status, MultiReviewStatus.DISABLED)
        for enabled in (False, cast(bool, 1)):
            result = review_models(report(), targets(first, second), decode_review_response,
                                   self.clock, budget=self.budget, enabled=enabled)
            self.assertEqual(result.status, MultiReviewStatus.DISABLED)
            self.assertEqual(result.attempted, ())
        self.assertEqual(first.requests + second.requests, [])
        self.assertEqual(self.clock.reads, 0)

    def test_invalid_plan_never_invokes_clock_or_provider(self):
        first, second = TimedFake(self.clock), TimedFake(self.clock)
        invalid_plans = (
            targets(), targets(first), targets(first, first),
            (ReviewTarget("same", first), ReviewTarget("same", second)),
            (ReviewTarget("bad\nname", first), ReviewTarget("fine", second)),
            (ReviewTarget("a" * 33, first), ReviewTarget("fine", second)),
            cast(tuple[ReviewTarget, ...], [ReviewTarget("a", first), ReviewTarget("b", second)]),
        )
        for plan in invalid_plans:
            result = review_models(report(), plan, decode_review_response,
                                   self.clock, budget=self.budget, enabled=True)
            self.assertEqual(result.status, MultiReviewStatus.INVALID_PLAN)
        self.assertEqual(first.requests + second.requests, [])
        self.assertEqual(self.clock.reads, 0)

    def test_plan_must_fit_call_budget(self):
        providers = tuple(TimedFake(self.clock) for _ in range(3))
        result = review_models(report(), targets(*providers), decode_review_response,
                               self.clock, budget=ReviewBudget(2, 100, 50), enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.INVALID_PLAN)
        self.assertEqual(result.attempted, ())
        self.assertEqual([len(provider.requests) for provider in providers], [0, 0, 0])

    def test_incomplete_evidence_never_invokes_provider(self):
        first, second = TimedFake(self.clock), TimedFake(self.clock)
        data = replace(report(), engine_status=(("ruff", "incomplete"),))
        result = review_models(data, targets(first, second), decode_review_response,
                               self.clock, budget=self.budget, enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.EVIDENCE_UNAVAILABLE)
        self.assertEqual(first.requests + second.requests, [])
        self.assertEqual(self.clock.reads, 0)

    def test_unanimous_four_provider_consensus(self):
        providers = tuple(TimedFake(self.clock, duration=10) for _ in range(4))
        data = report()
        before = data.to_dict()
        result = review_models(data, targets(*providers), decode_review_response,
                               self.clock, budget=self.budget, enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.COMPLETED)
        self.assertEqual(result.attempted, ("model-0", "model-1", "model-2", "model-3"))
        self.assertEqual(result.validated, result.attempted)
        self.assertEqual(tuple(row.rule for row in result.ordered_evidence),
                         ("SEC002", "SEC001", "INT004"))
        for provider in providers:
            self.assertEqual(len(provider.requests), 1)
            self.assertIs(provider.requests[0], providers[0].requests[0])
            self.assertNotIn("private", json.dumps(provider.requests[0].to_dict()))
        self.assertEqual(data.to_dict(), before)
        self.assertEqual(data.exit_code, 1)

    def test_remaining_budget_reduces_second_timeout(self):
        first = TimedFake(self.clock, duration=300)
        second = TimedFake(self.clock, duration=100)
        result = review_models(report(), targets(first, second), decode_review_response,
                               self.clock, budget=self.budget, enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.COMPLETED)
        self.assertEqual(first.timeouts, [800])
        self.assertEqual(second.timeouts, [700])

    def test_late_response_rejected_at_exact_per_call_deadline(self):
        first = TimedFake(self.clock, duration=800)
        second = TimedFake(self.clock)
        result = review_models(report(), targets(first, second), decode_review_response,
                               self.clock, budget=self.budget, enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.DEADLINE_EXHAUSTED)
        self.assertEqual(result.attempted, ("model-0",))
        self.assertEqual(result.validated, ())
        self.assertEqual(result.ordered_evidence, ())
        self.assertEqual(second.requests, [])

    def test_total_deadline_rejects_second_response(self):
        first = TimedFake(self.clock, duration=300)
        second = TimedFake(self.clock, duration=700)
        result = review_models(report(), targets(first, second), decode_review_response,
                               self.clock, budget=self.budget, enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.DEADLINE_EXHAUSTED)
        self.assertEqual(result.attempted, ("model-0", "model-1"))
        self.assertEqual(result.validated, ("model-0",))
        self.assertEqual(result.ordered_evidence, ())

    def test_budget_can_expire_between_calls(self):
        first, second = TimedFake(self.clock), TimedFake(self.clock)
        readings = iter((0, 0, 10, 1000))
        result = review_models(report(), targets(first, second), decode_review_response,
                               lambda: next(readings), budget=self.budget, enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.DEADLINE_EXHAUSTED)
        self.assertEqual(result.attempted, ("model-0",))
        self.assertEqual(second.requests, [])

    def test_decode_time_counts_against_call_budget(self):
        first, second = TimedFake(self.clock), TimedFake(self.clock)

        def slow_decode(raw: bytes) -> object:
            self.clock.now += 800
            return decode_review_response(raw)

        result = review_models(report(), targets(first, second), slow_decode,
                               self.clock, budget=self.budget, enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.DEADLINE_EXHAUSTED)
        self.assertEqual(result.validated, ())
        self.assertEqual(second.requests, [])

    def test_invalid_initial_clock_is_fail_closed(self):
        first, second = TimedFake(self.clock), TimedFake(self.clock)
        for clock in (lambda: -1, lambda: True):
            result = review_models(report(), targets(first, second), decode_review_response,
                                   clock, budget=self.budget, enabled=True)
            self.assertEqual(result.status, MultiReviewStatus.CLOCK_UNAVAILABLE)
        self.assertEqual(first.requests + second.requests, [])

    def test_clock_rollback_after_call_rejects_result(self):
        first, second = TimedFake(self.clock, duration=-1), TimedFake(self.clock)
        result = review_models(report(), targets(first, second), decode_review_response,
                               self.clock, budget=self.budget, enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.CLOCK_UNAVAILABLE)
        self.assertEqual(result.attempted, ("model-0",))
        self.assertEqual(result.validated, ())
        self.assertEqual(second.requests, [])

    def test_clock_exception_does_not_leak_detail(self):
        first, second = TimedFake(self.clock), TimedFake(self.clock)

        def broken_clock() -> int:
            raise RuntimeError("private clock detail")

        result = review_models(report(), targets(first, second), decode_review_response,
                               broken_clock, budget=self.budget, enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.CLOCK_UNAVAILABLE)
        self.assertNotIn("private", repr(result))
        self.assertEqual(first.requests + second.requests, [])

    def test_provider_failure_stops_no_retry_or_fallback(self):
        first = TimedFake(self.clock)
        second = TimedFake(self.clock, fail=True)
        third = TimedFake(self.clock)
        data = replace(report(), fail_on=Severity.CRITICAL)
        before = data.to_dict()
        result = review_models(data, targets(first, second, third), decode_review_response,
                               self.clock, budget=self.budget, enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.PROVIDER_FAILED)
        self.assertEqual(result.attempted, ("model-0", "model-1"))
        self.assertEqual(result.validated, ("model-0",))
        self.assertEqual(result.ordered_evidence, ())
        self.assertEqual(len(second.requests), 1)
        self.assertEqual(third.requests, [])
        self.assertNotIn("private", repr(result))
        self.assertEqual(data.to_dict(), before)
        self.assertEqual(data.exit_code, 0)

    def test_invalid_response_cannot_be_outvoted(self):
        first = TimedFake(self.clock, raw=b'{"verdict":"PASS"}')
        second = TimedFake(self.clock)
        result = review_models(report(), targets(first, second), decode_review_response,
                               self.clock, budget=self.budget, enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.RESPONSE_REJECTED)
        self.assertEqual(result.ordered_evidence, ())
        self.assertEqual(result.validated, ())
        self.assertEqual(second.requests, [])

    def test_disagreement_returns_no_order_and_stops(self):
        first = TimedFake(self.clock)
        second = TimedFake(self.clock, order=("SEC001", "SEC002", "INT004"))
        third = TimedFake(self.clock)
        result = review_models(report(), targets(first, second, third), decode_review_response,
                               self.clock, budget=self.budget, enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.DISAGREEMENT)
        self.assertEqual(result.attempted, ("model-0", "model-1"))
        self.assertEqual(result.validated, ("model-0", "model-1"))
        self.assertEqual(result.ordered_evidence, ())
        self.assertEqual(third.requests, [])

    def test_maximum_length_model_id_is_accepted(self):
        plan = (ReviewTarget("a" * 32, TimedFake(self.clock)), ReviewTarget("b", TimedFake(self.clock)))
        result = review_models(report(), plan, decode_review_response,
                               self.clock, budget=self.budget, enabled=True)
        self.assertEqual(result.validated, ("a" * 32, "b"))
        self.assertEqual(result.status, MultiReviewStatus.COMPLETED)

    def test_malformed_target_rejected_before_clock_read(self):
        plan = (ReviewTarget("a", TimedFake(self.clock)), cast(ReviewTarget, object()))
        result = review_models(report(), plan, decode_review_response,
                               self.clock, budget=self.budget, enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.INVALID_PLAN)
        self.assertEqual(self.clock.reads, 0)

    def test_total_deadline_takes_priority_over_provider_failure(self):
        first = TimedFake(self.clock, duration=300)
        second = TimedFake(self.clock, duration=700, fail=True)
        result = review_models(report(), targets(first, second), decode_review_response,
                               self.clock, budget=self.budget, enabled=True)
        self.assertEqual(second.timeouts, [700])
        self.assertEqual(result.status, MultiReviewStatus.DEADLINE_EXHAUSTED)
        self.assertEqual(result.validated, ("model-0",))
        self.assertEqual(result.ordered_evidence, ())

    def test_call_timeout_takes_priority_over_invalid_response(self):
        first = TimedFake(self.clock, duration=800, raw=b"invalid")
        second = TimedFake(self.clock)
        result = review_models(report(), targets(first, second), decode_review_response,
                               self.clock, budget=self.budget, enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.DEADLINE_EXHAUSTED)
        self.assertEqual(result.validated, ())
        self.assertEqual(second.requests, [])
