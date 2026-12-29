"""Synthetic transport, quota and exact permission regression tests; no network."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
import json
from typing import Iterator, cast
import unittest

from codeaudit.application.multi_review import MultiReviewStatus, ReviewTarget, review_models
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.domain.review_budget import ReviewBudget
from codeaudit.domain.review_egress import ReviewCallCap, ReviewEgressPermit, ReviewRunLimit
from codeaudit.domain.review_evidence import (
    ReviewEvidence, ReviewRequest, build_review_request, validate_review_request,
)
from codeaudit.domain.review_ports import MAX_REVIEW_RESPONSE_BYTES
from codeaudit.infrastructure.review_quota import ReviewQuota
from codeaudit.infrastructure.review_response import decode_review_response
from codeaudit.infrastructure.review_transport import (
    BoundedReviewAdapter, ReviewStream, ReviewTransportError, TransportCall,
)


def report() -> Report:
    return Report((
        Finding("SEC001", Severity.HIGH, "private/path.py", 1, "private", "private fix"),
        Finding("SEC002", Severity.HIGH, "private/path.py", 2, "private", "private fix"),
    ), (), 1, Severity.HIGH)


class Clock:
    def __init__(self):
        self.now = 0

    def __call__(self) -> int:
        return self.now


class FakeStream:
    def __init__(self, clock: Clock, chunks: tuple[bytes | None, ...], read_ms: int = 0):
        self.clock = clock
        self.chunks = iter(chunks)
        self.read_ms = read_ms
        self.reads: list[tuple[int, int]] = []

    def read(self, *, max_bytes: int, timeout_ms: int) -> bytes | None:
        self.reads.append((max_bytes, timeout_ms))
        self.clock.now += self.read_ms
        return next(self.chunks, None)


class FakeTransport:
    def __init__(self, clock: Clock, chunks: tuple[bytes | None, ...] = (b"{}", None),
                 *, open_ms: int = 0, read_ms: int = 0, close_ms: int = 0,
                 fail: bool = False, suppress: bool = False):
        self.clock = clock
        self.stream = FakeStream(clock, chunks, read_ms)
        self.open_ms = open_ms
        self.close_ms = close_ms
        self.fail = fail
        self.suppress = suppress
        self.calls: list[TransportCall] = []
        self.closed = 0

    @contextmanager
    def open(self, call: TransportCall) -> Iterator[ReviewStream]:
        self.calls.append(call)
        self.clock.now += self.open_ms
        try:
            if self.fail:
                raise RuntimeError("private transport error")
            yield self.stream
        except Exception:
            if not self.suppress:
                raise
        finally:
            self.clock.now += self.close_ms
            self.closed += 1


class EgressPolicyTest(unittest.TestCase):
    def test_canonical_validation_accepts_only_local_shape(self):
        request = build_review_request(report())
        self.assertIs(validate_review_request(request), request)
        rows = request.evidence
        invalid: tuple[object, ...] = (
            None, replace(request, evidence=()),
            replace(request, evidence=tuple(reversed(rows))),
            replace(request, evidence=(rows[0], rows[0])),
            replace(request, evidence=(ReviewEvidence("private", Severity.HIGH, 1),)),
            replace(request, evidence=(replace(rows[0], severity=Severity.LOW),)),
            replace(request, evidence=(replace(rows[0], count=True),)),
            replace(request, evidence=(replace(rows[0], count=0),)),
            replace(request, evidence=(replace(rows[0], count=10_001),)),
            replace(request, excluded=True),
            replace(request, excluded=-1),
            replace(request, excluded=10_000),
            replace(request, evidence=cast(tuple[ReviewEvidence, ...], list(rows))),
        )
        for candidate in invalid:
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                validate_review_request(candidate)

    def test_cost_rounds_components_up_independently(self):
        self.assertEqual(ReviewCallCap(1, 1, 1, 1).reserved_cost_microusd, 2)
        self.assertEqual(ReviewCallCap(1000, 500, 1_000_000, 2_000_000)
                         .reserved_cost_microusd, 2000)
        self.assertEqual(ReviewCallCap(1, 1, 0, 0).reserved_cost_microusd, 0)

    def test_numeric_caps_and_limits_reject_invalid_values(self):
        for args in ((0, 1, 1, 1), (True, 1, 1, 1), (32_769, 1, 1, 1),
                     (1, 4097, 1, 1), (1, 1, -1, 1), (1, 1, 1, 1_000_000_001),
                     (1, 1, True, 1)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                ReviewCallCap(*args)
        for args in ((0, 1, 1, 1), (5, 1, 1, 1), (1, 32_769, 1, 1),
                     (1, 1, 4097, 1), (1, 1, 1, -1), (1, 1, 1, True)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                ReviewRunLimit(*args)

    def test_permit_needs_exact_route_digest_and_cap(self):
        cap = ReviewCallCap(1, 1, 1, 1)
        for route in ("", "https://example.invalid", "bad\nroute", "A", "a" * 33):
            with self.subTest(route=route), self.assertRaises(ValueError):
                ReviewEgressPermit(route, "a" * 64, cap)
        for digest in ("", "A" * 64, "a" * 63, "a" * 65):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                ReviewEgressPermit("route", digest, cap)
        with self.assertRaises(ValueError):
            ReviewEgressPermit("route", "a" * 64, cast(ReviewCallCap, None))


class QuotaTest(unittest.TestCase):
    def setUp(self):
        self.digest = "a" * 64
        self.cap = ReviewCallCap(100, 50, 1_000_000, 2_000_000)

    def permit(self, route: str) -> ReviewEgressPermit:
        return ReviewEgressPermit(route, self.digest, self.cap)

    def test_each_resource_budget_is_checked_before_reservation(self):
        for limit in (ReviewRunLimit(2, 199, 100, 400),
                      ReviewRunLimit(2, 200, 99, 400),
                      ReviewRunLimit(2, 200, 100, 399),
                      ReviewRunLimit(1, 200, 100, 400)):
            with self.subTest(limit=limit):
                quota = ReviewQuota(self.digest, limit)
                quota.reserve(self.permit("first"))
                with self.assertRaises(ValueError):
                    quota.reserve(self.permit("second"))

    def test_failed_reservation_does_not_spend_quota(self):
        quota = ReviewQuota(self.digest, ReviewRunLimit(1, 100, 50, 200))
        oversized = ReviewEgressPermit("other", self.digest, replace(self.cap, input_tokens=101))
        with self.assertRaises(ValueError):
            quota.reserve(oversized)
        quota.reserve(self.permit("first"))
        with self.assertRaises(ValueError):
            quota.reserve(self.permit("second"))

    def test_digest_and_duplicate_route_rejected(self):
        quota = ReviewQuota(self.digest, ReviewRunLimit(2, 200, 100, 400))
        with self.assertRaises(ValueError):
            quota.reserve(ReviewEgressPermit("first", "b" * 64, self.cap))
        quota.reserve(self.permit("first"))
        with self.assertRaises(ValueError):
            quota.reserve(self.permit("first"))
        quota.reserve(self.permit("second"))

    def test_concurrent_reservation_cannot_exceed_call_limit(self):
        quota = ReviewQuota(self.digest, ReviewRunLimit(1, 100, 50, 200))

        def reserve(route: str) -> bool:
            try:
                quota.reserve(self.permit(route))
            except ValueError:
                return False
            return True

        with ThreadPoolExecutor(max_workers=2) as pool:
            accepted = list(pool.map(reserve, ("first", "second")))
        self.assertEqual(sum(accepted), 1)


class TransportTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.request = build_review_request(report())
        self.cap = ReviewCallCap(100, 50, 1_000_000, 2_000_000)
        self.permit = ReviewEgressPermit("route-a", self.request.digest, self.cap)
        self.quota = ReviewQuota(self.request.digest, ReviewRunLimit(2, 200, 100, 400))

    def adapter(self, transport: FakeTransport, *, enabled: bool = True,
                permit: ReviewEgressPermit | None = None, quota: ReviewQuota | None = None):
        return BoundedReviewAdapter(
            transport, self.permit if permit is None else permit,
            self.quota if quota is None else quota, self.clock, enabled=enabled,
        )

    def test_disabled_and_nonboolean_opt_in_never_open(self):
        transport = FakeTransport(self.clock)
        default = BoundedReviewAdapter(transport, self.permit, self.quota, self.clock)
        with self.assertRaises(ReviewTransportError):
            default.review(self.request, timeout_ms=100)
        with self.assertRaises(ReviewTransportError):
            self.adapter(transport, enabled=cast(bool, 1)).review(self.request, timeout_ms=100)
        self.assertEqual(transport.calls, [])

    def test_digest_mismatch_and_wrong_quota_never_open(self):
        transport = FakeTransport(self.clock)
        other_permit = replace(self.permit, request_digest="b" * 64)
        other_quota = ReviewQuota("b" * 64, ReviewRunLimit(2, 200, 100, 400))
        for adapter in (self.adapter(transport, permit=other_permit),
                        self.adapter(transport, quota=other_quota)):
            with self.assertRaises(ReviewTransportError):
                adapter.review(self.request, timeout_ms=100)
        self.assertEqual(transport.calls, [])

    def test_matching_digest_does_not_allow_arbitrary_metadata(self):
        forged = ReviewRequest((ReviewEvidence("private", Severity.HIGH, 1),), 0)
        permit = replace(self.permit, request_digest=forged.digest)
        quota = ReviewQuota(forged.digest, ReviewRunLimit(1, 100, 50, 200))
        transport = FakeTransport(self.clock)
        with self.assertRaises(ReviewTransportError):
            self.adapter(transport, permit=permit, quota=quota).review(forged, timeout_ms=100)
        self.assertEqual(transport.calls, [])

    def test_expired_preflight_never_opens_or_reserves(self):
        transport = FakeTransport(self.clock)
        readings = iter((0, 100))
        adapter = BoundedReviewAdapter(transport, self.permit, self.quota,
                                       lambda: next(readings), enabled=True)
        with self.assertRaises(ReviewTransportError):
            adapter.review(self.request, timeout_ms=100)
        self.assertEqual(transport.calls, [])
        # The unused reservation is still available.
        self.assertEqual(self.adapter(transport).review(self.request, timeout_ms=100), b"{}")

    def test_exact_metadata_route_and_limits_only(self):
        transport = FakeTransport(self.clock, (b"{", b"}", None), open_ms=10, read_ms=5)
        result = self.adapter(transport).review(self.request, timeout_ms=100)
        self.assertEqual(result, b"{}")
        self.assertEqual(len(transport.calls), 1)
        call = transport.calls[0]
        self.assertEqual(call.route, "route-a")
        self.assertEqual(call.cap, self.cap)
        self.assertEqual(call.deadline_ms, 100)
        self.assertEqual(json.loads(call.payload), self.request.to_dict())
        self.assertNotIn(b"private", call.payload)
        self.assertEqual(transport.stream.reads, [(1024, 90), (1024, 85), (1024, 80)])
        self.assertEqual(transport.closed, 1)

    def test_invalid_timeout_rejected_before_open(self):
        transport = FakeTransport(self.clock)
        for timeout in (0, -1, 30_001, True):
            with self.assertRaises(ReviewTransportError):
                self.adapter(transport).review(self.request, timeout_ms=timeout)
        self.assertEqual(transport.calls, [])

    def test_exact_response_byte_limit_requires_eof_sentinel(self):
        chunks = (b"a" * 1024,) * 8 + (None,)
        transport = FakeTransport(self.clock, chunks)
        result = self.adapter(transport).review(self.request, timeout_ms=100)
        self.assertEqual(len(result), MAX_REVIEW_RESPONSE_BYTES)
        self.assertEqual(transport.stream.reads[-1][0], 1)
        self.assertEqual(transport.closed, 1)

    def test_overflow_sentinel_rejected_and_stream_closed(self):
        transport = FakeTransport(self.clock, (b"a" * 1024,) * 8 + (b"x", None))
        with self.assertRaises(ReviewTransportError):
            self.adapter(transport).review(self.request, timeout_ms=100)
        self.assertEqual(len(transport.stream.reads), 9)
        self.assertEqual(transport.closed, 1)

    def test_invalid_chunk_and_empty_body_reject(self):
        cases: tuple[tuple[bytes | None, ...], ...] = (
            (b"a" * 1025, None), (b"", None),
            (cast(bytes, "not bytes"), None), (None,),
        )
        for chunks in cases:
            with self.subTest(chunks=chunks):
                quota = ReviewQuota(self.request.digest, ReviewRunLimit(1, 100, 50, 200))
                transport = FakeTransport(self.clock, chunks)
                with self.assertRaises(ReviewTransportError):
                    self.adapter(transport, quota=quota).review(self.request, timeout_ms=100)
                self.assertEqual(transport.closed, 1)

    def test_suppressed_stream_failure_does_not_return_success(self):
        transport = FakeTransport(self.clock, (b"", None), suppress=True)
        with self.assertRaises(ReviewTransportError):
            self.adapter(transport).review(self.request, timeout_ms=100)
        self.assertEqual(transport.closed, 1)

    def test_late_open_read_and_close_reject(self):
        for transport in (FakeTransport(self.clock, open_ms=100),
                          FakeTransport(self.clock, read_ms=100),
                          FakeTransport(self.clock, close_ms=100)):
            with self.subTest(transport=transport):
                quota = ReviewQuota(self.request.digest, ReviewRunLimit(1, 100, 50, 200))
                with self.assertRaises(ReviewTransportError):
                    self.adapter(transport, quota=quota).review(self.request, timeout_ms=100)
                self.assertEqual(transport.closed, 1)

    def test_clock_rollback_rejects_late_result(self):
        transport = FakeTransport(self.clock, read_ms=-1)
        with self.assertRaises(ReviewTransportError):
            self.adapter(transport).review(self.request, timeout_ms=100)
        self.assertEqual(transport.closed, 1)

    def test_failed_transport_spends_reservation_and_never_retries(self):
        transport = FakeTransport(self.clock, fail=True)
        adapter = self.adapter(transport)
        with self.assertRaises(ReviewTransportError) as error:
            adapter.review(self.request, timeout_ms=100)
        self.assertNotIn("private", str(error.exception))
        with self.assertRaises(ReviewTransportError):
            adapter.review(self.request, timeout_ms=100)
        self.assertEqual(len(transport.calls), 1)
        second = FakeTransport(self.clock)
        result = self.adapter(second, permit=replace(self.permit, route="route-b")).review(
            self.request, timeout_ms=100,
        )
        self.assertEqual(result, b"{}")
        self.assertEqual(len(second.calls), 1)
        third = FakeTransport(self.clock)
        with self.assertRaises(ReviewTransportError):
            self.adapter(third, permit=replace(self.permit, route="route-c")).review(
                self.request, timeout_ms=100,
            )
        self.assertEqual(third.calls, [])

    def test_exhausted_quota_prevents_second_model_transport(self):
        raw = json.dumps({"schema_version": 1, "request_digest": self.request.digest,
                          "rule_order": ["SEC002", "SEC001"]}).encode()
        quota = ReviewQuota(self.request.digest, ReviewRunLimit(2, 100, 50, 200))
        first, second = FakeTransport(self.clock, (raw,)), FakeTransport(self.clock, (raw,))
        targets = (
            ReviewTarget("model-a", self.adapter(first, quota=quota)),
            ReviewTarget("model-b", self.adapter(second, quota=quota,
                                                 permit=replace(self.permit, route="route-b"))),
        )
        result = review_models(report(), targets, decode_review_response, self.clock,
                               budget=ReviewBudget(2, 1000, 500), enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.PROVIDER_FAILED)
        self.assertEqual(result.ordered_evidence, ())
        self.assertEqual(len(first.calls), 1)
        self.assertEqual(second.calls, [])

    def test_integration_with_multi_review_and_shared_quota(self):
        raw = json.dumps({"schema_version": 1, "request_digest": self.request.digest,
                          "rule_order": ["SEC002", "SEC001"]}).encode()
        first, second = FakeTransport(self.clock, (raw,)), FakeTransport(self.clock, (raw,))
        targets = (
            ReviewTarget("model-a", self.adapter(first)),
            ReviewTarget("model-b", self.adapter(second, permit=replace(self.permit, route="route-b"))),
        )
        data = report()
        before = data.to_dict()
        result = review_models(data, targets, decode_review_response, self.clock,
                               budget=ReviewBudget(2, 1000, 500), enabled=True)
        self.assertEqual(result.status, MultiReviewStatus.COMPLETED)
        self.assertEqual(data.to_dict(), before)
        self.assertEqual(data.exit_code, 1)
        self.assertEqual(len(first.calls + second.calls), 2)
