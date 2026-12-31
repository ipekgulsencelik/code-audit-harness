"""Lifecycle tests use only fake mutation operations."""
import unittest
from unittest.mock import Mock, call

from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.docker_lifecycle import prepare_stopped_probe
from codeaudit.infrastructure.docker_transport import DockerTransportError


IMAGE = "docker.io/library/python@sha256:" + "a" * 64
CID = "c" * 64


class DockerLifecycleTest(unittest.TestCase):
    def setUp(self):
        self.policy = SandboxPolicy(IMAGE)
        self.inspector = Mock()
        self.inspector.info.return_value = {
            "OSType": "linux", "Architecture": "x86_64", "ServerVersion": "28.0",
            "KernelVersion": "6.8.0", "MemoryLimit": True, "SwapLimit": True,
            "CpuCfsQuota": True, "PidsLimit": True, "CgroupVersion": "2",
            "SecurityOptions": ["name=seccomp,profile=builtin"],
        }
        self.inspector.image_identity.return_value = "sha256:" + "b" * 64
        self.lifecycle = Mock()
        self.lifecycle.create.return_value = CID
        self.lifecycle.is_stopped.return_value = True
        self.lifecycle.absent.return_value = True

    def prepare(self):
        return prepare_stopped_probe(self.policy, self.inspector, self.lifecycle)

    def test_stopped_probe_cleanup(self):
        result = self.prepare()
        self.assertEqual(result["status"], "stopped-probe-cleaned")
        self.assertTrue(result["cleanup_verified"])
        self.assertFalse(result["runtime_verified"])
        self.assertFalse(result["execution_performed"])
        self.lifecycle.remove.assert_called_once_with(CID)

    def test_preflight_blocks_create(self):
        self.inspector.info.return_value = {}
        self.assertEqual(self.prepare()["status"], "incomplete")
        self.lifecycle.create.assert_not_called()

    def test_ambiguous_create_never_claims_cleanup(self):
        self.lifecycle.create.side_effect = TimeoutError()
        result = self.prepare()
        self.assertTrue(result["creation_attempted"])
        self.assertFalse(result["cleanup_verified"])
        self.lifecycle.remove.assert_not_called()

    def test_inspect_failure_still_cleans(self):
        self.lifecycle.is_stopped.side_effect = OSError()
        result = self.prepare()
        self.assertEqual(result["status"], "incomplete")
        self.lifecycle.remove.assert_called_once_with(CID)

    def test_cleanup_failure_is_incomplete(self):
        self.lifecycle.absent.return_value = False
        result = self.prepare()
        self.assertEqual(result["status"], "incomplete")
        self.assertFalse(result["cleanup_verified"])

    def test_success_has_no_failure_diagnostics(self):
        result = self.prepare()
        self.assertNotIn("failure_stage", result)
        self.assertNotIn("failure_category", result)

    def test_create_failure_category_is_safe(self):
        self.lifecycle.create.side_effect = DockerTransportError("private fixture text", "mount-rejected")
        result = self.prepare()
        self.assertEqual(result["failure_stage"], "create")
        self.assertEqual(result["failure_category"], "mount-rejected")
        self.assertNotIn("private fixture text", repr(result))
        self.lifecycle.remove.assert_not_called()

    def test_unrecognized_category_is_not_replayed(self):
        self.lifecycle.create.side_effect = DockerTransportError("fixture", "private text")
        self.assertEqual(self.prepare()["failure_category"], "unclassified")

    def test_stopped_mismatch_reports_stage_and_cleans(self):
        self.lifecycle.is_stopped.return_value = False
        result = self.prepare()
        self.assertEqual(result["failure_stage"], "stopped-state")
        self.assertTrue(result["cleanup_verified"])

    def test_remove_failure_blocks_absence_claim(self):
        self.lifecycle.remove.side_effect = OSError()
        result = self.prepare()
        self.assertEqual(result["failure_stage"], "remove")
        self.assertFalse(result["cleanup_verified"])
        self.lifecycle.absent.assert_not_called()

    def test_absence_failure_reports_stage(self):
        self.lifecycle.absent.return_value = False
        self.assertEqual(self.prepare()["failure_stage"], "absence")

    def test_invalid_container_identity_never_inspects_or_removes(self):
        for identity in (None, 1, "", "c" * 63, "C" * 64, "c" * 64 + "\n"):
            with self.subTest(identity=identity):
                self.lifecycle.reset_mock()
                self.lifecycle.create.return_value = identity
                result = self.prepare()
                self.assertEqual(result["failure_stage"], "container-identity")
                self.assertFalse(result["cleanup_verified"])
                self.assertEqual(self.lifecycle.method_calls, [
                    call.create(self.policy, self.inspector.image_identity.return_value),
                ])

    def test_cleanup_requires_exact_boolean_evidence(self):
        for stopped, absent, expected_stage in ((1, True, "stopped-state"),
                                                (True, 1, "absence"),
                                                (1, 1, "absence")):
            with self.subTest(stopped=stopped, absent=absent):
                self.lifecycle.reset_mock()
                self.lifecycle.is_stopped.return_value = stopped
                self.lifecycle.absent.return_value = absent
                result = self.prepare()
                self.assertEqual(result["status"], "incomplete")
                self.assertEqual(result["failure_stage"], expected_stage)
                self.assertIs(result["cleanup_verified"], absent is True)
                self.assertEqual(self.lifecycle.method_calls, [
                    call.create(self.policy, self.inspector.image_identity.return_value),
                    call.is_stopped(CID), call.remove(CID), call.absent(CID),
                ])

    def test_cleanup_failure_overrides_inspect_failure(self):
        self.lifecycle.is_stopped.side_effect = DockerTransportError("private inspect", "timeout")
        self.lifecycle.absent.side_effect = DockerTransportError("private absence", "permission-denied")
        result = self.prepare()
        self.assertEqual(result["failure_stage"], "absence")
        self.assertEqual(result["failure_category"], "permission-denied")
        self.assertNotIn("private", repr(result))
        self.assertFalse(result["cleanup_verified"])
        self.assertEqual(self.lifecycle.method_calls, [
            call.create(self.policy, self.inspector.image_identity.return_value),
            call.is_stopped(CID), call.remove(CID), call.absent(CID),
        ])

    def test_cleanup_runs_even_when_inspection_is_interrupted(self):
        self.lifecycle.is_stopped.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.prepare()
        self.assertEqual(self.lifecycle.method_calls, [
            call.create(self.policy, self.inspector.image_identity.return_value),
            call.is_stopped(CID), call.remove(CID), call.absent(CID),
        ])

    def test_specific_mount_failures_preserve_worker_discard_evidence(self):
        for category in ("mount-source-missing", "mount-propagation-rejected",
                         "mount-recursive-readonly-rejected"):
            with self.subTest(category=category):
                self.lifecycle.create.side_effect = DockerTransportError("fixture", category)
                result = self.prepare()
                self.assertEqual(result["failure_stage"], "create")
                self.assertEqual(result["failure_category"], category)
                self.assertTrue(result["creation_attempted"])
                self.assertFalse(result["cleanup_verified"])
                self.assertEqual(result["status"], "incomplete")
                self.lifecycle.remove.assert_not_called()
