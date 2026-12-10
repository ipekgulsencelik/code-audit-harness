"""Concrete stopped-probe commands are verified with fake daemon responses."""
import json
from pathlib import Path
import tempfile
import unittest
from typing import Any
from unittest.mock import patch

from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.docker_stopped_probe import _StoppedProbe, probe_stopped_container
from codeaudit.infrastructure.docker_transport import DockerTransportError


IMAGE = "docker.io/library/python@sha256:" + "a" * 64
IMAGE_ID = "sha256:" + "b" * 64
CID = "c" * 64
TRANSPORT = "codeaudit.infrastructure.docker_stopped_probe._invoke_local"


class StoppedProbeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.probe = _StoppedProbe(Path(tmp.name))
        self.policy = SandboxPolicy(IMAGE)

    def create(self):
        with patch(TRANSPORT, return_value=(CID + "\n").encode()):
            return self.probe.create(self.policy, IMAGE_ID)

    def test_explicit_opt_in_required(self):
        with patch(TRANSPORT) as run, self.assertRaises(DockerTransportError):
            probe_stopped_container(self.policy)
        run.assert_not_called()

    def test_create_fixed_probe_on_empty_snapshot(self):
        with patch(TRANSPORT, return_value=(CID + "\n").encode()) as run:
            self.assertEqual(self.probe.create(self.policy, IMAGE_ID), CID)
        args = run.call_args.args[0]
        self.assertEqual(args[0], "create")
        self.assertIn(IMAGE_ID, args)
        self.assertNotIn(IMAGE, args)
        self.assertIn("--pull=never", args)
        self.assertEqual(list(self.probe._snapshot.iterdir()), [])
        self.assertEqual(args[-1], "print('codeaudit-probe')")

    def test_repeated_create_blocked(self):
        self.create()
        with patch(TRANSPORT) as run, self.assertRaises(DockerTransportError):
            self.probe.create(self.policy, IMAGE_ID)
        run.assert_not_called()

    def test_invalid_identity_never_removed(self):
        with patch(TRANSPORT, return_value=b"bad"), self.assertRaises(DockerTransportError):
            self.probe.create(self.policy, IMAGE_ID)
        with patch(TRANSPORT) as run, self.assertRaises(DockerTransportError):
            self.probe.remove(CID)
        run.assert_not_called()

    def test_unowned_id_never_removed(self):
        self.create()
        with patch(TRANSPORT) as run, self.assertRaises(DockerTransportError):
            self.probe.remove("d" * 64)
        run.assert_not_called()

    def test_inspect_created_state(self):
        self.create()
        data: list[dict[str, Any]] = [{"Id": CID, "Name": "/" + self.probe._name, "Image": IMAGE_ID,
                 "State": {"Status": "created", "Running": False, "Pid": 0}}]
        with patch(TRANSPORT, return_value=json.dumps(data).encode()):
            self.assertTrue(self.probe.is_stopped(CID))
        data[0]["State"]["Running"] = True
        with patch(TRANSPORT, return_value=json.dumps(data).encode()):
            self.assertFalse(self.probe.is_stopped(CID))

    def test_remove_never_forces(self):
        self.create()
        with patch(TRANSPORT) as run:
            self.probe.remove(CID)
        run.assert_called_once_with(("container", "rm", CID))

    def test_absence_requires_successful_list(self):
        self.create()
        with patch(TRANSPORT, return_value=b""):
            self.assertTrue(self.probe.absent(CID))
        with patch(TRANSPORT, return_value=(CID + "\n").encode()):
            self.assertFalse(self.probe.absent(CID))
        with patch(TRANSPORT, return_value=b"unexpected"), self.assertRaises(DockerTransportError):
            self.probe.absent(CID)
        with patch(TRANSPORT, side_effect=DockerTransportError("daemon unavailable")):
            with self.assertRaises(DockerTransportError):
                self.probe.absent(CID)

    def test_ambiguous_creation_requires_worker_discard(self):
        outcome = {"creation_attempted": True, "cleanup_verified": False, "status": "incomplete"}
        with patch("codeaudit.infrastructure.docker_stopped_probe.prepare_stopped_probe",
                   return_value=outcome):
            result = probe_stopped_container(self.policy, trusted_disposable_worker=True)
        self.assertTrue(result["discard_worker_required"])

    def test_unexpected_state_requires_worker_discard_even_after_cleanup(self):
        outcome = {"creation_attempted": True, "cleanup_verified": True, "status": "incomplete"}
        with patch("codeaudit.infrastructure.docker_stopped_probe.prepare_stopped_probe",
                   return_value=outcome):
            result = probe_stopped_container(self.policy, trusted_disposable_worker=True)
        self.assertTrue(result["discard_worker_required"])
