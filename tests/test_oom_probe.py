"""Synthetic OOM evidence and mocked lifecycle; no memory stress in unit tests."""
import ast
import json
import tempfile
from pathlib import Path
from typing import Any
import unittest
from unittest.mock import patch

from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.docker_transport import DockerTransportError
from scripts.oom_probe_fixture import OOM_CODE
from scripts.verify_oom_probe import MEMORY_MIB, _OOMProbe, run_oom_probe, validate_oom_exit
from scripts.verify_runtime_probe import FIXTURE_IMAGE

CID = "a" * 64
IMAGE_ID = "sha256:" + "b" * 64
NAME = "codeaudit-fixture"
TRANSPORT = "scripts.verify_oom_probe._invoke_local"


class OOMProbeTest(unittest.TestCase):
    def evidence(self) -> list[dict[str, Any]]:
        return [{"Id": CID, "Name": "/" + NAME, "Image": IMAGE_ID,
                 "State": {"Status": "exited", "Running": False, "Pid": 0,
                           "ExitCode": 137, "OOMKilled": True, "Error": ""}}]

    def test_exact_oom_exit(self):
        self.assertTrue(validate_oom_exit(self.evidence(), CID, NAME, IMAGE_ID))

    def test_exit_137_without_oom_rejected(self):
        row = self.evidence()
        row[0]["State"]["OOMKilled"] = False
        self.assertFalse(validate_oom_exit(row, CID, NAME, IMAGE_ID))

    def test_exit_state_drift_rejected(self):
        cases: tuple[tuple[str, object], ...] = (
            ("Status", "running"), ("Running", True), ("Pid", False),
            ("ExitCode", "137"), ("ExitCode", 0), ("OOMKilled", 1), ("Error", "fixture"))
        for key, value in cases:
            with self.subTest(key=key):
                row = self.evidence()
                row[0]["State"][key] = value
                self.assertFalse(validate_oom_exit(row, CID, NAME, IMAGE_ID))

    def test_identity_drift_rejected(self):
        for key in ("Id", "Name", "Image"):
            with self.subTest(key=key):
                row = self.evidence()
                row[0][key] = "unexpected"
                self.assertFalse(validate_oom_exit(row, CID, NAME, IMAGE_ID))

    def test_invalid_document_rejected(self):
        values: tuple[object, ...] = (None, {}, [], [None], [self.evidence()[0]] * 2)
        for value in values:
            with self.subTest(value=value):
                self.assertFalse(validate_oom_exit(value, CID, NAME, IMAGE_ID))

    def test_fixture_syntax_and_fixed_policy(self):
        ast.parse(OOM_CODE)
        with tempfile.TemporaryDirectory() as directory:
            probe = _OOMProbe(Path(directory))
            self.assertEqual(probe._probe_code, OOM_CODE)
            self.assertEqual(MEMORY_MIB, 128)

    def test_unowned_or_unverified_or_wrong_policy_never_starts(self):
        with tempfile.TemporaryDirectory() as directory:
            probe = _OOMProbe(Path(directory))
            with patch(TRANSPORT) as invoke:
                with self.assertRaises(DockerTransportError):
                    probe.execute(CID)
                probe._identity = CID
                probe._policy = SandboxPolicy(FIXTURE_IMAGE)
                with self.assertRaises(DockerTransportError):
                    probe.execute(CID)
                probe._policy = SandboxPolicy(FIXTURE_IMAGE, memory_mib=128)
                with patch.object(probe, "is_stopped", return_value=False):
                    with self.assertRaises(DockerTransportError):
                        probe.execute(CID)
                invoke.assert_not_called()

    def test_only_a_late_oom_flag_can_be_rechecked(self):
        pending = self.evidence()
        pending[0]["State"]["OOMKilled"] = False
        invalid = self.evidence()
        invalid[0]["Id"] = "different"
        malformed = self.evidence()
        malformed[0]["State"]["OOMKilled"] = 0
        for documents, expected in (
            ([self.evidence()], True), ([pending, self.evidence()], True),
            ([pending] * 4 + [self.evidence()], True), ([pending] * 5, False),
            ([invalid], False), ([pending, invalid], False),
            ([malformed], False),
        ):
            with self.subTest(documents=documents), tempfile.TemporaryDirectory() as directory:
                probe = _OOMProbe(Path(directory))
                probe._identity, probe._image_id, probe._name = CID, IMAGE_ID, NAME
                responses = [json.dumps(doc).encode() for doc in documents]
                with patch(TRANSPORT, side_effect=responses) as invoke, patch(
                        "scripts.verify_oom_probe.time.sleep") as sleep:
                    self.assertEqual(probe.oom_exited(CID), expected)
                    self.assertEqual(probe.inspections, len(documents))
                    self.assertEqual(sleep.call_count, len(documents) - 1)
                    for call in invoke.call_args_list:
                        self.assertEqual(call.args, (("container", "inspect", CID),))

    def test_pending_flag_has_bounded_inspect_only_window(self):
        row = self.evidence()
        row[0]["State"]["OOMKilled"] = False
        with tempfile.TemporaryDirectory() as directory:
            probe = _OOMProbe(Path(directory))
            probe._identity, probe._image_id, probe._name = CID, IMAGE_ID, NAME
            with patch(TRANSPORT, return_value=json.dumps(row).encode()) as invoke, patch(
                    "scripts.verify_oom_probe.time.sleep") as sleep:
                self.assertFalse(probe.oom_exited(CID))
                self.assertEqual(probe.observation, "oom-flag-false")
                self.assertEqual(invoke.call_count, 5)
                self.assertEqual([call.args[0] for call in sleep.call_args_list], [0.1, 0.3, 0.6, 1.0])
                for call in invoke.call_args_list[1:]:
                    self.assertEqual(call.args, (("container", "inspect", CID),))
                    self.assertEqual(call.kwargs, {"timeout": 2})

    def test_transport_error_after_pending_flag_stops_inspection(self):
        row = self.evidence()
        row[0]["State"]["OOMKilled"] = False
        with tempfile.TemporaryDirectory() as directory:
            probe = _OOMProbe(Path(directory))
            probe._identity, probe._image_id, probe._name = CID, IMAGE_ID, NAME
            responses = [json.dumps(row).encode(), DockerTransportError("timeout")]
            with patch(TRANSPORT, side_effect=responses) as invoke, patch(
                    "scripts.verify_oom_probe.time.sleep"):
                with self.assertRaises(DockerTransportError):
                    probe.oom_exited(CID)
                self.assertEqual(invoke.call_count, 2)
                self.assertEqual(probe.observation, "inspection-error")

    def test_failed_inspection_is_not_retried(self):
        with tempfile.TemporaryDirectory() as directory:
            probe = _OOMProbe(Path(directory))
            probe._identity, probe._image_id, probe._name = CID, IMAGE_ID, NAME
            with patch(TRANSPORT, side_effect=DockerTransportError("timeout")) as invoke:
                with self.assertRaises(DockerTransportError):
                    probe.oom_exited(CID)
                self.assertEqual(invoke.call_count, 1)
                self.assertEqual(probe.observation, "inspection-error")

    def test_fixed_start_and_wait(self):
        with tempfile.TemporaryDirectory() as directory:
            probe = _OOMProbe(Path(directory))
            probe._identity = CID
            probe._policy = SandboxPolicy(FIXTURE_IMAGE, memory_mib=128)
            with patch.object(probe, "is_stopped", return_value=True), patch(
                    TRANSPORT, side_effect=[b"fixture", b"137\n"]) as invoke:
                self.assertTrue(probe.execute(CID))
                self.assertEqual([call.args for call in invoke.call_args_list],
                                 [(("container", "start", CID),), (("container", "wait", CID),)])

    def test_wait_requires_exact_expected_code(self):
        with tempfile.TemporaryDirectory() as directory:
            probe = _OOMProbe(Path(directory))
            probe._identity = CID
            probe._policy = SandboxPolicy(FIXTURE_IMAGE, memory_mib=128)
            with patch.object(probe, "is_stopped", return_value=True), patch(
                    TRANSPORT, side_effect=[b"fixture", b"4\n"]):
                self.assertFalse(probe.execute(CID))

    def test_success_requires_both_exit_evidence_and_cleanup(self):
        for wait_ok, oom_ok, cleanup_ok in ((True, True, True), (False, True, True),
                                            (True, False, True), (True, True, False)):
            with self.subTest(wait_ok=wait_ok, oom_ok=oom_ok, cleanup_ok=cleanup_ok), patch(
                    "scripts.verify_oom_probe.inspect_prerequisites",
                    return_value={"image_id": IMAGE_ID}), patch(
                    "scripts.verify_oom_probe._OOMProbe") as adapter:
                probe = adapter.return_value
                probe.create.return_value = CID
                probe.is_stopped.return_value = True
                probe.execute.return_value = wait_ok
                probe.oom_exited.return_value = oom_ok
                probe.absent.return_value = cleanup_ok
                result = run_oom_probe()
                if not wait_ok:
                    probe.oom_exited.assert_not_called()
                passed = wait_ok and oom_ok and cleanup_ok
                self.assertEqual(result["status"], "fixed-oom-probe-cleaned" if passed else "incomplete")
                self.assertEqual(result["discard_worker_required"], not passed)
                self.assertFalse(result["runtime_verified"])
                self.assertFalse(result["quality_gate_passed"])
                probe.remove.assert_called_once_with(CID)

    def test_wait_timeout_cannot_be_reinterpreted_as_oom(self):
        with patch("scripts.verify_oom_probe.inspect_prerequisites", return_value={"image_id": IMAGE_ID}), patch(
                "scripts.verify_oom_probe._OOMProbe") as adapter:
            probe = adapter.return_value
            probe.create.return_value = CID
            probe.is_stopped.return_value = True
            probe.execute.side_effect = DockerTransportError("fixture timeout", "timeout")
            probe.remove.side_effect = DockerTransportError("fixture running")
            result = run_oom_probe()
            self.assertEqual(result["status"], "incomplete")
            self.assertFalse(result["oom_exit_verified"])
            self.assertTrue(result["discard_worker_required"])
            probe.oom_exited.assert_not_called()

    def test_non_mapping_state_rejected(self):
        states: tuple[object, ...] = (None, [], "exited")
        for state in states:
            with self.subTest(state=state):
                row = self.evidence()
                row[0]["State"] = state
                self.assertFalse(validate_oom_exit(row, CID, NAME, IMAGE_ID))

    def test_invalid_exit_prevents_late_flag_retry(self):
        row = self.evidence()
        row[0]["State"].update(ExitCode=137.0, OOMKilled=False)
        with tempfile.TemporaryDirectory() as directory:
            probe = _OOMProbe(Path(directory))
            probe._identity, probe._image_id, probe._name = CID, IMAGE_ID, NAME
            with patch(TRANSPORT, return_value=json.dumps(row).encode()) as invoke:
                self.assertFalse(probe.oom_exited(CID))
                self.assertEqual(probe.observation, "invalid-exit-or-identity")
                invoke.assert_called_once()

    def test_failed_creation_does_not_remove_an_unknown_container(self):
        with patch("scripts.verify_oom_probe.inspect_prerequisites", return_value={"image_id": IMAGE_ID}), patch(
                "scripts.verify_oom_probe._OOMProbe") as adapter:
            probe = adapter.return_value
            probe.create.side_effect = DockerTransportError("creation uncertain")
            result = run_oom_probe()
            self.assertEqual(result["failure_stage"], "create")
            self.assertTrue(result["discard_worker_required"])
            probe.remove.assert_not_called()
            probe.absent.assert_not_called()

    def test_uncertain_absence_after_verified_oom_requires_discard(self):
        with patch("scripts.verify_oom_probe.inspect_prerequisites", return_value={"image_id": IMAGE_ID}), patch(
                "scripts.verify_oom_probe._OOMProbe") as adapter:
            probe = adapter.return_value
            probe.create.return_value = CID
            probe.is_stopped.return_value = True
            probe.execute.return_value = True
            probe.oom_exited.return_value = True
            probe.absent.side_effect = DockerTransportError("inspection unavailable")
            result = run_oom_probe()
            self.assertTrue(result["oom_exit_verified"])
            self.assertFalse(result["cleanup_verified"])
            self.assertEqual(result["failure_stage"], "cleanup")
            self.assertTrue(result["discard_worker_required"])
            probe.remove.assert_called_once_with(CID)
            probe.absent.assert_called_once_with(CID)

    def test_allocation_pacing_stays_inside_deadline(self):
        tree = ast.parse(OOM_CODE)
        loop, = [node for node in tree.body if isinstance(node, ast.For)]
        self.assertEqual(ast.unparse(loop.iter), "range(20)")
        pause, guard, allocation = loop.body
        self.assertEqual(ast.unparse(pause), "time.sleep(0.05)")
        self.assertIsInstance(guard, ast.If)
        self.assertIn("time.monotonic() >= deadline", ast.unparse(guard))
        self.assertIn("blocks.append(", ast.unparse(allocation))
