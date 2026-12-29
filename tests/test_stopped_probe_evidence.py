"""Validate stopped-probe evidence without contacting Docker."""
import unittest

from scripts.verify_stopped_probe import REQUIRED, validate_result


class StoppedProbeEvidenceTest(unittest.TestCase):
    def test_complete_evidence(self):
        self.assertTrue(validate_result(dict(REQUIRED)))

    def test_missing_key(self):
        for key in REQUIRED:
            with self.subTest(key=key):
                result = dict(REQUIRED)
                del result[key]
                self.assertFalse(validate_result(result))

    def test_extra_key(self):
        result = dict(REQUIRED)
        result["unexpected"] = False
        self.assertFalse(validate_result(result))

    def test_integer_not_boolean(self):
        result = dict(REQUIRED)
        result["cleanup_verified"] = 1
        self.assertFalse(validate_result(result))

    def test_incomplete_lifecycle(self):
        result = dict(REQUIRED)
        result["status"] = "incomplete"
        self.assertFalse(validate_result(result))

    def test_execution_not_claimed(self):
        for key in ("execution_performed", "runtime_verified", "quality_gate_passed",
                    "discard_worker_required"):
            with self.subTest(key=key):
                result = dict(REQUIRED)
                result[key] = True
                self.assertFalse(validate_result(result))

    def test_configuration_must_be_verified(self):
        for value in (False, 1, None, "true"):
            with self.subTest(value=value):
                result = dict(REQUIRED)
                result["configuration_verified"] = value
                self.assertFalse(validate_result(result))
