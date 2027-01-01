"""Local inference contract and real process isolation with synthetic output."""
from dataclasses import replace
import json
from pathlib import Path
from time import sleep
import unittest
from unittest.mock import Mock, patch

from codeaudit.application.llm_review import ReviewStatus, review_report
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.domain.review_egress import ReviewCallCap, ReviewEgressPermit, ReviewRunLimit
from codeaudit.domain.review_evidence import build_review_request
from codeaudit.infrastructure import local_llama as local
from codeaudit.infrastructure.review_quota import ReviewQuota
from codeaudit.infrastructure.review_response import decode_review_response
from codeaudit.infrastructure.review_transport import TransportCall


def synthetic_worker(path, call, buffer):
    data = json.loads(call.payload)
    raw = json.dumps({"schema_version": 1, "request_digest": data["request_digest"],
                      "rule_order": ["SEC001"]}).encode()
    buffer[2:2 + len(raw)] = raw
    buffer[:2] = len(raw).to_bytes(2, "big")


def slow_worker(path, call, buffer):
    sleep(60)


def chunk(text, reason=None):
    return {"choices": [{"text": text, "finish_reason": reason}]}


class LocalTest(unittest.TestCase):
    def setUp(self):
        self.report = Report((Finding("SEC001", Severity.HIGH, "private.py", 1,
                                      "secret", "secret"),), (), 1, Severity.HIGH)
        self.request = build_review_request(self.report)
        self.path = Path(__file__).resolve().with_suffix(".gguf")
        self.cap = ReviewCallCap(512, 128, 0, 0)
        self.permit = ReviewEgressPermit("local-llama", self.request.digest, self.cap)
        self.call = TransportCall(self.permit.route, json.dumps(self.request.to_dict()).encode(),
                                  self.cap, local._clock() + 10000)

    def provider(self, permit=None, path=None, **options):
        quota = ReviewQuota(self.request.digest, ReviewRunLimit(1, 512, 128, 1))
        return local.LocalLlamaProvider(path or self.path, permit or self.permit, quota, **options)

    def run_review(self, provider):
        return review_report(self.report, provider, decode_review_response, enabled=True)

    def test_denied_before_worker(self):
        paid = replace(self.cap, input_rate_microusd_per_million=1)
        with patch.object(local, "_invoke") as invoke:
            for provider in (self.provider(), self.provider(path=Path("x.gguf"), enabled=True),
                             self.provider(replace(self.permit, route="elsewhere"), enabled=True),
                             self.provider(replace(self.permit, cap=paid), enabled=True),
                             self.provider(replace(self.permit, request_digest="0"*64), enabled=True)):
                self.assertEqual(self.run_review(provider).status, ReviewStatus.PROVIDER_FAILED)
            invoke.assert_not_called()

    def test_spawn_and_no_retry(self):
        with patch.object(local, "_worker", synthetic_worker):
            provider = self.provider(enabled=True)
            self.assertEqual(self.run_review(provider).status, ReviewStatus.COMPLETED)
            self.assertEqual(self.run_review(provider).status, ReviewStatus.PROVIDER_FAILED)
            self.assertEqual(self.report.exit_code, 1)

    def test_kills_slow_worker(self):
        with patch.object(local, "_worker", slow_worker):
            with self.assertRaises(RuntimeError):
                local._invoke(str(self.path), replace(self.call, deadline_ms=local._clock() + 200))

    def test_bad_response_and_metadata_only(self):
        with patch.object(local, "_invoke", return_value=b"{}") as invoke:
            result = self.run_review(self.provider(enabled=True))
            self.assertEqual(result.status, ReviewStatus.RESPONSE_REJECTED)
            self.assertEqual(json.loads(invoke.call_args.args[1].payload), self.request.to_dict())

    def test_tokenized_prompt_and_output_cap(self):
        model = Mock()
        model.tokenize.return_value = [1, 2]
        model.create_completion.return_value = [chunk("{"), chunk("}", "stop")]
        self.assertEqual(local._complete(model, self.call, "grammar"), b"{}")
        self.assertIn(self.call.payload, model.tokenize.call_args.args[0])
        model.create_completion.assert_called_once_with(prompt=[1, 2], max_tokens=128,
                                                        temperature=0.0, stream=True, echo=False, grammar="grammar")

    def test_overlong_prompt(self):
        model = Mock()
        model.tokenize.return_value = [1] * 513
        with self.assertRaises(ValueError):
            local._complete(model, self.call, "grammar")
        model.create_completion.assert_not_called()

    def test_reject_truncation_overflow_or_no_stop(self):
        model = Mock()
        model.tokenize.return_value = [1]
        for chunks in ([chunk("{}", "length")], [chunk("{}")], [chunk("é"*4097, "stop")],
                       [chunk("", "stop")], [chunk("x"*8192), chunk("y", "stop")]):
            model.create_completion.return_value = chunks
            with self.assertRaises(ValueError):
                local._complete(model, self.call, "grammar")

    def test_runtime_error_sanitized(self):
        buffer = bytearray(8194)
        with patch.object(local, "import_module", side_effect=ImportError("private")):
            local._worker(str(self.path), self.call, buffer)
        self.assertFalse(any(buffer))

    def test_optional_runtime_wiring(self):
        buffer = bytearray(8194)
        with patch.object(local, "import_module") as module:
            factory = module.return_value.Llama
            model = factory.return_value
            model.tokenize.return_value = [1]
            model.create_completion.return_value = [chunk("{}", "stop")]
            local._worker(str(self.path), self.call, buffer)
            module.assert_called_once_with("llama_cpp")
            factory.assert_called_once_with(model_path=str(self.path), verbose=False, n_ctx=640)
            model.close.assert_called_once_with()
            self.assertEqual(buffer[:4], b"\x00\x02{}")

    def test_grammar_binds_digest_and_permits_ordering(self):
        data = self.request.to_dict()
        data["evidence"].append({"rule": "SEC002", "severity": "high", "count": 1})
        grammar = local._grammar(json.dumps(data).encode())
        self.assertIn(self.request.digest, grammar)
        self.assertIn('rule "," rule', grammar)
        self.assertIn(' | ', grammar)
        for code in ("SEC001", "SEC002"):
            self.assertIn(json.dumps(json.dumps(code)), grammar)
        self.assertNotIn("private.py", grammar)

    def test_model_closed_even_on_inference_failure(self):
        buffer = bytearray(8194)
        with patch.object(local, "import_module") as module:
            model = module.return_value.Llama.return_value
            model.tokenize.side_effect = RuntimeError("private")
            local._worker(str(self.path), self.call, buffer)
            model.close.assert_called_once_with()
        self.assertFalse(any(buffer))
