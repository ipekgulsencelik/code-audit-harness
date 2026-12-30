"""Mocked timeout lifecycle; no Docker daemon required."""
import ast
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.docker_transport import DockerTransportError
from scripts.timeout_probe_fixture import TIMEOUT_CODE
from scripts.verify_runtime_probe import FIXTURE_IMAGE
from scripts.verify_timeout_probe import (
    WAIT_SECONDS, _TimeoutProbe, owned_state, running, terminated, run_timeout_probe,
)

CID = "a" * 64
IMAGE = "sha256:" + "b" * 64
NAME = "codeaudit-fixture"
TRANSPORT = "scripts.verify_timeout_probe._invoke_local"
RUNNING = {"Status": "running", "Running": True, "Pid": 123, "OOMKilled": False, "Error": ""}
EXITED = {"Status": "exited", "Running": False, "Pid": 0, "ExitCode": 42,
          "OOMKilled": False, "Error": ""}


class TimeoutProbeTest(unittest.TestCase):
    def test_fixture_syntax(self):
        ast.parse(TIMEOUT_CODE)

    def test_owned_state_rejects_identity_drift(self):
        row = {"Id": CID, "Name": "/" + NAME, "Image": IMAGE, "State": RUNNING}
        self.assertEqual(owned_state([row], CID, NAME, IMAGE), RUNNING)
        for key in ("Id", "Name", "Image"):
            with self.subTest(key=key), self.assertRaises(DockerTransportError):
                owned_state([{**row, key: "wrong"}], CID, NAME, IMAGE)

    def test_running_requires_positive_exact_pid(self):
        self.assertTrue(running(RUNNING))
        for value in (True, 0, -1, "123"):
            with self.subTest(value=value):
                self.assertFalse(running({**RUNNING, "Pid": value}))

    def test_termination_requires_fixture_exit_not_sigkill_or_oom(self):
        self.assertTrue(terminated(EXITED))
        for key, value in (("ExitCode", 137), ("ExitCode", 4), ("ExitCode", "42"),
                           ("OOMKilled", True), ("Running", True), ("Pid", False)):
            with self.subTest(key=key):
                self.assertFalse(terminated({**EXITED, key: value}))

    def test_unverified_or_wrong_policy_never_starts(self):
        with tempfile.TemporaryDirectory() as directory:
            probe = _TimeoutProbe(Path(directory))
            with patch(TRANSPORT) as invoke:
                with self.assertRaises(DockerTransportError):
                    probe.start(CID)
                probe._identity = CID
                probe._policy = SandboxPolicy(FIXTURE_IMAGE)
                with self.assertRaises(DockerTransportError):
                    probe.start(CID)
                probe._policy = SandboxPolicy(FIXTURE_IMAGE, timeout_seconds=WAIT_SECONDS)
                with patch.object(probe, "is_stopped", return_value=False):
                    with self.assertRaises(DockerTransportError):
                        probe.start(CID)
                invoke.assert_not_called()

    def test_wait_accepts_only_timeout_category(self):
        with tempfile.TemporaryDirectory() as directory:
            probe = _TimeoutProbe(Path(directory))
            probe._identity = CID
            with patch(TRANSPORT, side_effect=DockerTransportError("fixture", "timeout")) as invoke:
                self.assertTrue(probe.wait_timed_out(CID))
                invoke.assert_called_once_with(("container", "wait", CID), timeout=WAIT_SECONDS)
            with patch(TRANSPORT, side_effect=DockerTransportError("fixture", "output-limit")):
                with self.assertRaises(DockerTransportError):
                    probe.wait_timed_out(CID)
            with patch(TRANSPORT, return_value=b"4"):
                self.assertFalse(probe.wait_timed_out(CID))

    def test_stop_requires_running_owned_state(self):
        with tempfile.TemporaryDirectory() as directory:
            probe = _TimeoutProbe(Path(directory))
            with patch.object(probe, "state", return_value=EXITED), patch(TRANSPORT) as invoke:
                with self.assertRaises(DockerTransportError):
                    probe.terminate(CID)
                invoke.assert_not_called()
            with patch.object(probe, "state", return_value=RUNNING), patch(TRANSPORT) as invoke:
                probe.terminate(CID)
                invoke.assert_called_once_with(("container", "stop", "--signal=SIGTERM", "--time=2", CID))

    def test_remove_refuses_running_state(self):
        with tempfile.TemporaryDirectory() as directory:
            probe = _TimeoutProbe(Path(directory))
            with patch.object(probe, "state", return_value=RUNNING), patch(
                    "codeaudit.infrastructure.docker_stopped_probe._invoke_local") as invoke:
                with self.assertRaises(DockerTransportError):
                    probe.remove(CID)
                invoke.assert_not_called()

    def test_lifecycle_success_requires_timeout_termination_and_cleanup(self):
        with patch("scripts.verify_timeout_probe.inspect_prerequisites",
                   return_value={"image_id": IMAGE}), patch(
                       "scripts.verify_timeout_probe._TimeoutProbe") as adapter:
            probe = adapter.return_value
            probe.create.return_value = CID
            probe.is_stopped.return_value = True
            probe.wait_timed_out.return_value = True
            probe.state.side_effect = [RUNNING, EXITED]
            probe.absent.return_value = True
            result = run_timeout_probe()
            self.assertEqual(result["status"], "fixed-timeout-probe-cleaned")
            self.assertTrue(result["termination_verified"])
            self.assertTrue(result["cleanup_verified"])
            self.assertFalse(result["runtime_verified"])
            self.assertFalse(result["quality_gate_passed"])
            probe.terminate.assert_called_once_with(CID)

    def test_cleanup_requires_confirmed_absence_after_termination(self):
        with patch("scripts.verify_timeout_probe.inspect_prerequisites",
                   return_value={"image_id": IMAGE}), patch(
                       "scripts.verify_timeout_probe._TimeoutProbe") as adapter:
            probe = adapter.return_value
            probe.create.return_value = CID
            probe.is_stopped.return_value = True
            probe.wait_timed_out.return_value = True
            probe.state.side_effect = [RUNNING, EXITED]
            probe.absent.return_value = 1
            result = run_timeout_probe()
            probe.remove.assert_called_once_with(CID)
            probe.absent.assert_called_once_with(CID)
            self.assertTrue(result["termination_verified"])
            self.assertFalse(result["cleanup_verified"])
            self.assertEqual(result["failure_stage"], "cleanup")
            self.assertEqual(result["status"], "incomplete")
            self.assertTrue(result["discard_worker_required"])

    def test_remove_error_takes_precedence_over_wait_failure(self):
        with patch("scripts.verify_timeout_probe.inspect_prerequisites",
                   return_value={"image_id": IMAGE}), patch(
                       "scripts.verify_timeout_probe._TimeoutProbe") as adapter:
            probe = adapter.return_value
            probe.create.return_value = CID
            probe.is_stopped.return_value = True
            probe.wait_timed_out.return_value = False
            probe.remove.side_effect = DockerTransportError("fixture")
            result = run_timeout_probe()
            probe.absent.assert_not_called()
            self.assertEqual(result["failure_stage"], "cleanup")
            self.assertFalse(result["cleanup_verified"])
            self.assertTrue(result["discard_worker_required"])

    def test_wait_failure_does_not_trigger_termination(self):
        with patch("scripts.verify_timeout_probe.inspect_prerequisites",
                   return_value={"image_id": IMAGE}), patch(
                       "scripts.verify_timeout_probe._TimeoutProbe") as adapter:
            probe = adapter.return_value
            probe.create.return_value = CID
            probe.is_stopped.return_value = True
            probe.wait_timed_out.return_value = False
            probe.absent.return_value = True
            result = run_timeout_probe()
            self.assertEqual(result["status"], "incomplete")
            self.assertTrue(result["discard_worker_required"])
            probe.terminate.assert_not_called()

    def test_failed_termination_requires_discard(self):
        with patch("scripts.verify_timeout_probe.inspect_prerequisites",
                   return_value={"image_id": IMAGE}), patch(
                       "scripts.verify_timeout_probe._TimeoutProbe") as adapter:
            probe = adapter.return_value
            probe.create.return_value = CID
            probe.is_stopped.return_value = True
            probe.wait_timed_out.return_value = True
            probe.state.side_effect = [RUNNING, {**EXITED, "ExitCode": 137}]
            probe.absent.return_value = True
            result = run_timeout_probe()
            self.assertEqual(result["status"], "incomplete")
            self.assertFalse(result["termination_verified"])
            self.assertTrue(result["discard_worker_required"])
