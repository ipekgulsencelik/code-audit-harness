"""Concrete stopped-probe commands are verified with fake daemon responses."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from typing import Any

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

    def evidence(self) -> dict[str, Any]:
        return {"Id": CID, "Name": "/" + self.probe._name, "Image": IMAGE_ID,
                "State": {"Status": "created", "Running": False, "Pid": 0},
                "HostConfig": {"NanoCpus": 1_000_000_000, "Memory": 536870912,
                               "MemorySwap": 536870912, "PidsLimit": 64, "ShmSize": 16777216,
                               "Ulimits": [{"Name": "core", "Hard": 0, "Soft": 0}],
                               "Privileged": False, "ReadonlyRootfs": True, "Init": True,
                               "IpcMode": "private", "CgroupnsMode": "private", "PidMode": "",
                               "NetworkMode": "none", "PublishAllPorts": False,
                               "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges=true"],
                               "CapAdd": None, "Devices": [], "DeviceRequests": None,
                               "DeviceCgroupRules": None, "PortBindings": {}, "VolumesFrom": None,
                               "Binds": None, "RestartPolicy": {"Name": "no", "MaximumRetryCount": 0},
                               "LogConfig": {"Type": "none"},
                               "Tmpfs": {"/tmp": "rw,nosuid,nodev,noexec,size=64m,mode=1777"},
                               "Mounts": [{"Type": "bind", "Source": str(self.probe._snapshot),
                                           "Target": "/workspace", "ReadOnly": True,
                                           "BindOptions": {"Propagation": "rprivate",
                                                           "ReadOnlyForceRecursive": True}}]},
                "Config": {"User": "65532:65532", "WorkingDir": "/workspace",
                           "Entrypoint": ["/usr/local/bin/python"],
                           "Cmd": ["-I", "-B", "-c", "print('codeaudit-probe')"],
                           "Healthcheck": {"Test": ["NONE"]}},
                "Mounts": [{"Type": "bind", "Source": str(self.probe._snapshot),
                            "Destination": "/workspace", "RW": False, "Propagation": "rprivate"}]}

    def test_inspect_created_state(self):
        self.create()
        row = self.evidence()
        with patch(TRANSPORT, return_value=json.dumps([row]).encode()):
            self.assertTrue(self.probe.is_stopped(CID))
            self.assertTrue(self.probe.configuration_verified)
        row["State"]["Running"] = True
        with patch(TRANSPORT, return_value=json.dumps([row]).encode()):
            self.assertFalse(self.probe.is_stopped(CID))
            self.assertFalse(self.probe.configuration_verified)

    def test_identity_and_state_mismatch_skip_configuration_validation(self):
        self.create()
        row = self.evidence()
        with patch(TRANSPORT, return_value=json.dumps([row]).encode()):
            self.assertTrue(self.probe.is_stopped(CID))
        self.assertTrue(self.probe.configuration_verified)
        overrides: tuple[dict[str, object], ...] = (
            {"Id": "d" * 64}, {"Name": "/other"}, {"Image": "sha256:" + "d" * 64},
            {"State": None}, {"State": []},
            {"State": {"Status": "running", "Running": False, "Pid": 0}},
            {"State": {"Status": "created", "Running": 0, "Pid": 0}},
            {"State": {"Status": "created", "Running": False, "Pid": 0.0}},
            {"State": {"Status": "created", "Running": False, "Pid": 1}},
        )
        for override in overrides:
            with self.subTest(override=override), patch(
                    TRANSPORT, return_value=json.dumps([{**row, **override}]).encode()) as run, patch(
                    "codeaudit.infrastructure.docker_stopped_probe.validate_stopped_configuration") as validate:
                self.assertFalse(self.probe.is_stopped(CID))
                self.assertFalse(self.probe.configuration_verified)
                validate.assert_not_called()
                run.assert_called_once_with(("container", "inspect", CID))

    def test_malformed_inspection_evidence_resets_verification(self):
        self.create()
        row = self.evidence()
        with patch(TRANSPORT, return_value=json.dumps([row]).encode()):
            self.assertTrue(self.probe.is_stopped(CID))
        invalid: tuple[object, ...] = (None, {}, [], [None], [row, row])
        for document in invalid:
            with self.subTest(document_type=type(document)), patch(
                    TRANSPORT, return_value=json.dumps(document).encode()), self.assertRaisesRegex(
                    DockerTransportError, "Invalid container evidence"):
                self.probe.is_stopped(CID)
            self.assertFalse(self.probe.configuration_verified)

    def test_matching_state_without_policy_never_verifies_configuration(self):
        self.create()
        self.probe._policy = None
        with patch(TRANSPORT, return_value=json.dumps([self.evidence()]).encode()), patch(
                "codeaudit.infrastructure.docker_stopped_probe.validate_stopped_configuration") as validate:
            with self.assertRaisesRegex(DockerTransportError, "Missing probe policy"):
                self.probe.is_stopped(CID)
            validate.assert_not_called()
        self.assertFalse(self.probe.configuration_verified)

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

    def test_bool_pid_is_not_zero(self):
        self.create()
        row = self.evidence()
        row["State"]["Pid"] = False
        with patch(TRANSPORT, return_value=json.dumps([row]).encode()):
            self.assertFalse(self.probe.is_stopped(CID))
            self.assertFalse(self.probe.configuration_verified)

    def check_drift(self, section, changes, category):
        self.create()
        for key, value in changes:
            with self.subTest(key=key):
                row = self.evidence()
                row[section][key] = value
                with patch(TRANSPORT, return_value=json.dumps([row]).encode()):
                    with self.assertRaises(DockerTransportError) as failure:
                        self.probe.is_stopped(CID)
                    self.assertEqual(failure.exception.category, category)
                    self.assertFalse(self.probe.configuration_verified)

    def test_reject_resource_drift(self):
        self.check_drift("HostConfig", (("NanoCpus", 0), ("Memory", 0),
                         ("MemorySwap", -1), ("PidsLimit", 0), ("ShmSize", 0),
                         ("Ulimits", [])), "isolation-resources")

    def test_reject_privilege_and_network_drift(self):
        self.check_drift("HostConfig", (("Privileged", True), ("ReadonlyRootfs", False),
                         ("NetworkMode", "host"), ("PidMode", "host"), ("IpcMode", "host"),
                         ("CgroupnsMode", "host"), ("CapDrop", []),
                         ("CapAdd", ["SYS_ADMIN"]), ("SecurityOpt", []),
                         ("Devices", [{"PathOnHost": "/dev/null"}]),
                         ("PublishAllPorts", True)), "isolation-privileges")

    def test_reject_command_drift(self):
        self.check_drift("Config", (("User", "0"), ("Entrypoint", []), ("Cmd", []),
                         ("WorkingDir", "/"), ("Healthcheck", {"Test": ["CMD", "fixture"]})),
                         "isolation-command")

    def test_reject_mount_drift(self):
        self.create()
        for key, value in (("RW", True), ("Destination", "/other"), ("Propagation", "shared")):
            with self.subTest(key=key):
                row = self.evidence()
                row["Mounts"][0][key] = value
                with patch(TRANSPORT, return_value=json.dumps([row]).encode()):
                    with self.assertRaises(DockerTransportError) as failure:
                        self.probe.is_stopped(CID)
                    self.assertEqual(failure.exception.category, "isolation-mounts")

    def test_reject_missing_recursive_readonly(self):
        self.create()
        row = self.evidence()
        del row["HostConfig"]["Mounts"][0]["BindOptions"]["ReadOnlyForceRecursive"]
        with patch(TRANSPORT, return_value=json.dumps([row]).encode()):
            with self.assertRaises(DockerTransportError) as failure:
                self.probe.is_stopped(CID)
            self.assertEqual(failure.exception.category, "isolation-mounts")

    def test_reject_missing_host_configuration(self):
        self.create()
        row = self.evidence()
        del row["HostConfig"]
        with patch(TRANSPORT, return_value=json.dumps([row]).encode()):
            with self.assertRaises(DockerTransportError) as failure:
                self.probe.is_stopped(CID)
            self.assertEqual(failure.exception.category, "isolation-shape")

    def test_reject_restart_and_logging_drift(self):
        self.check_drift("HostConfig", (("RestartPolicy", {"Name": "always"}),
                         ("LogConfig", {"Type": "json-file"})), "isolation-lifecycle")

    def test_reject_malformed_mount_list_shapes(self):
        self.create()
        invalid_mounts: tuple[object, ...] = (None, {}, [], [None], [True], [{}, {}])
        for section in ("HostConfig", "container"):
            for value in invalid_mounts:
                with self.subTest(section=section, value=value):
                    row = self.evidence()
                    target = row["HostConfig"] if section == "HostConfig" else row
                    target["Mounts"] = value
                    with patch(TRANSPORT, return_value=json.dumps([row]).encode()):
                        with self.assertRaises(DockerTransportError) as failure:
                            self.probe.is_stopped(CID)
                        self.assertEqual(failure.exception.category, "isolation-mounts")
                        self.assertFalse(self.probe.configuration_verified)
