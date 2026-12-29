"""Synthetic evidence and mocked runtime lifecycle; no daemon in unit tests."""
import ast
import json
import stat
import sys
from pathlib import Path
import tempfile
from typing import Any
import unittest
from unittest.mock import patch

from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.docker_transport import DockerTransportError
from scripts.runtime_probe_fixture import PROBE_CODE
from scripts.verify_runtime_probe import FIXTURE_IMAGE, _RuntimeProbe, filesystem_diagnostics, network_diagnostics, resource_diagnostics, run_probe, validate_controls


class FixedRuntimeProbeTest(unittest.TestCase):
    def evidence(self) -> dict[str, Any]:
        return {"uid": 65532, "euid": 65532, "gid": 65532, "egid": 65532, "groups": [],
                "no_new_privileges": 1, "seccomp": 2,
                "capabilities": dict.fromkeys(("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"), 0),
                "interfaces": ["lo"], "cgroup": "0::/", "cpu_max": "100000 100000",
                "memory_max": "536870912", "swap_max": "0", "pids_max": "64",
                "mounts": {"/": {"options": ["ro"], "type": "overlay"},
                           "/workspace": {"options": ["ro"], "type": "ext4"},
                           "/tmp": {"options": ["rw", "nosuid", "nodev", "noexec"], "type": "tmpfs"},
                           "/dev/shm": {"options": ["rw"], "type": "tmpfs"}},
                "tmp_bytes": 67108864, "shm_bytes": 16777216,
                "root_write": "read-only", "workspace_write": "read-only", "tmp_round_trip": True,
                "network_behavior": {"loopback_round_trip": True,
                                     "external_ipv4_route": "network-unreachable"},
                "cpu_behavior": {"workers_completed": 2, "throttle_delta": 3, "bounded_completion": True},
                "pid_behavior": {"baseline": 2, "peak": 64, "event_delta": 1,
                                 "recovered": True, "creation_rejected": True}}

    def test_complete_kernel_evidence(self):
        controls = validate_controls(self.evidence(), SandboxPolicy(FIXTURE_IMAGE))
        self.assertEqual(len(controls), 12)
        self.assertTrue(all(controls.values()))

    def test_missing_and_extra_evidence(self):
        row = self.evidence()
        del row["uid"]
        self.assertEqual(validate_controls(row, SandboxPolicy(FIXTURE_IMAGE)), {})
        row = self.evidence()
        row["extra"] = True
        self.assertEqual(validate_controls(row, SandboxPolicy(FIXTURE_IMAGE)), {})

    def test_resource_drift(self):
        cases: tuple[tuple[str, object, str], ...] = (
            ("cpu_max", "max 100000", "cpu_limit"), ("cpu_max", "100000 0", "cpu_limit"),
            ("memory_max", "max", "memory_limit"), ("swap_max", "1", "swap_limit"),
            ("pids_max", "max", "pids_limit"), ("cgroup", "0::/other", "cgroup_namespace"))
        for field, value, control in cases:
            with self.subTest(field=field, value=value):
                row = self.evidence()
                row[field] = value
                self.assertFalse(validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))[control])

    def test_privilege_drift(self):
        for field, value in (("uid", 0), ("seccomp", 0), ("no_new_privileges", True)):
            with self.subTest(field=field):
                row = self.evidence()
                row[field] = value
                self.assertFalse(validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))["privileges"])
        row = self.evidence()
        row["capabilities"]["CapEff"] = 1
        self.assertFalse(validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))["privileges"])

    def test_network_drift(self):
        row = self.evidence()
        row["interfaces"].append("eth0")
        self.assertFalse(validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))["network_interfaces"])

    def test_mount_drift(self):
        row = self.evidence()
        row["mounts"]["/workspace"]["options"] = ["rw"]
        self.assertFalse(validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))["filesystem_mounts"])
        row = self.evidence()
        row["mounts"]["/tmp"]["options"].remove("noexec")
        self.assertFalse(validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))["filesystem_mounts"])

    def test_fixture_is_fixed_and_syntactically_valid(self):
        ast.parse(PROBE_CODE)
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(_RuntimeProbe(Path(directory))._probe_code, PROBE_CODE)

    def test_start_requires_owned_and_verified_stopped_probe(self):
        with tempfile.TemporaryDirectory() as directory:
            probe = _RuntimeProbe(Path(directory))
            with patch("scripts.verify_runtime_probe._invoke_local") as invoke:
                with self.assertRaises(DockerTransportError):
                    probe.execute("a" * 64)
                invoke.assert_not_called()
                probe._identity = "a" * 64
                with patch.object(probe, "is_stopped", return_value=False):
                    with self.assertRaises(DockerTransportError):
                        probe.execute("a" * 64)
                invoke.assert_not_called()

    def test_only_fixed_attached_start(self):
        with tempfile.TemporaryDirectory() as directory:
            probe = _RuntimeProbe(Path(directory))
            probe._identity = "a" * 64
            with patch.object(probe, "is_stopped", return_value=True), patch(
                    "scripts.verify_runtime_probe._invoke_local", return_value=b"fixture") as invoke:
                self.assertEqual(probe.execute("a" * 64), b"fixture")
                invoke.assert_called_once_with(("container", "start", "--attach", "a" * 64))

    def test_preflight_failure_never_creates(self):
        with patch("scripts.verify_runtime_probe.inspect_prerequisites", side_effect=ValueError()), patch(
                "scripts.verify_runtime_probe._RuntimeProbe") as adapter:
            result = run_probe()
            adapter.return_value.create.assert_not_called()
            self.assertFalse(result["execution_attempted"])
            self.assertFalse(result["runtime_verified"])
            self.assertEqual(result["failure_stage"], "preflight")

    def test_ambiguous_execution_discards_worker(self):
        with patch("scripts.verify_runtime_probe.inspect_prerequisites", return_value={"image_id": "sha256:" + "b" * 64}), patch(
                "scripts.verify_runtime_probe._RuntimeProbe") as adapter:
            probe = adapter.return_value
            probe.create.return_value = "a" * 64
            probe.is_stopped.return_value = True
            probe.execute.side_effect = DockerTransportError("fixture timeout")
            probe.remove.side_effect = DockerTransportError("fixture still running")
            result = run_probe()
            self.assertTrue(result["execution_attempted"])
            self.assertFalse(result["execution_performed"])
            self.assertFalse(result["cleanup_verified"])
            self.assertTrue(result["discard_worker_required"])
            self.assertEqual(result["status"], "incomplete")

    def test_success_does_not_claim_full_runtime_or_quality_gate(self):
        with patch("scripts.verify_runtime_probe.inspect_prerequisites",
                   return_value={"image_id": "sha256:" + "b" * 64}), patch(
                "scripts.verify_runtime_probe._RuntimeProbe") as adapter:
            probe = adapter.return_value
            probe.create.return_value = "a" * 64
            probe.is_stopped.return_value = True
            probe.execute.return_value = json.dumps(self.evidence()).encode()
            probe.exited_cleanly.return_value = True
            probe.absent.return_value = True
            result = run_probe()
            self.assertEqual(result["status"], "fixed-runtime-probe-cleaned")
            self.assertTrue(result["effective_controls_verified"])
            self.assertTrue(result["cleanup_verified"])
            self.assertFalse(result["runtime_verified"])
            self.assertFalse(result["quality_gate_passed"])
            self.assertFalse(result["discard_worker_required"])
            probe.remove.assert_called_once_with("a" * 64)

    def test_failed_configuration_never_starts(self):
        with patch("scripts.verify_runtime_probe.inspect_prerequisites",
                   return_value={"image_id": "sha256:" + "b" * 64}), patch(
                "scripts.verify_runtime_probe._RuntimeProbe") as adapter:
            probe = adapter.return_value
            probe.create.return_value = "a" * 64
            probe.is_stopped.return_value = False
            probe.absent.return_value = True
            result = run_probe()
            self.assertEqual(result["status"], "incomplete")
            self.assertFalse(result["execution_attempted"])
            self.assertTrue(result["discard_worker_required"])
            probe.execute.assert_not_called()

    def test_filesystem_behavior_requires_readonly_errno(self):
        for field in ("root_write", "workspace_write"):
            for value in ("other-error", "unexpected-write", True, None):
                with self.subTest(field=field, value=value):
                    row = self.evidence()
                    row[field] = value
                    controls = validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))
                    self.assertTrue(controls["filesystem_mounts"])
                    self.assertFalse(controls["filesystem_behavior"])

    def test_tmp_round_trip_requires_exact_boolean(self):
        for value in (False, 1, "true", None):
            with self.subTest(value=value):
                row = self.evidence()
                row["tmp_round_trip"] = value
                self.assertFalse(validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))["filesystem_behavior"])

    def test_mount_flags_cannot_substitute_for_behavior_evidence(self):
        row = self.evidence()
        del row["workspace_write"]
        self.assertEqual(validate_controls(row, SandboxPolicy(FIXTURE_IMAGE)), {})

    def test_behavior_failure_blocks_runtime_success_even_after_cleanup(self):
        row = self.evidence()
        row["workspace_write"] = "unexpected-write"
        with patch("scripts.verify_runtime_probe.inspect_prerequisites",
                   return_value={"image_id": "sha256:" + "b" * 64}), patch(
                "scripts.verify_runtime_probe._RuntimeProbe") as adapter:
            probe = adapter.return_value
            probe.create.return_value = "a" * 64
            probe.is_stopped.return_value = True
            probe.execute.return_value = json.dumps(row).encode()
            probe.exited_cleanly.return_value = True
            probe.absent.return_value = True
            result = run_probe()
            self.assertEqual(result["schema_version"], 4)
            self.assertEqual(result["status"], "incomplete")
            self.assertFalse(result["effective_controls_verified"])
            self.assertTrue(result["cleanup_verified"])
            self.assertTrue(result["discard_worker_required"])

    @unittest.skipUnless(sys.platform == "linux", "POSIX fixture permissions")
    def test_only_private_synthetic_child_changes_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            probe = _RuntimeProbe(parent)
            self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(probe._snapshot.stat().st_mode), 0o1733)
            self.assertEqual(list(probe._snapshot.iterdir()), [])

    @unittest.skipUnless(sys.platform == "linux", "POSIX fixture permissions")
    def test_shared_fixture_parent_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            parent.chmod(0o755)
            with self.assertRaises(DockerTransportError):
                _RuntimeProbe(parent)
            self.assertEqual(list(parent.iterdir()), [])

    def test_filesystem_diagnostics_are_allowlisted(self):
        row = self.evidence()
        row["root_write"] = "permission-denied"
        row["workspace_write"] = "private fixture text"
        row["tmp_round_trip"] = 1
        self.assertEqual(filesystem_diagnostics(row), {"root_write": "permission-denied",
                                                       "workspace_write": "invalid-evidence",
                                                       "tmp_round_trip": False})

    def test_dac_and_fixture_mount_errors_do_not_pass(self):
        for outcome in ("permission-denied", "already-exists", "fixture-permissions", "fixture-mount"):
            with self.subTest(outcome=outcome):
                row = self.evidence()
                row["root_write"] = outcome
                self.assertFalse(validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))["filesystem_behavior"])

    def test_network_behavior_requires_positive_loopback_control(self):
        values: tuple[object, ...] = (False, 1, "true", None)
        for value in values:
            with self.subTest(value=value):
                row = self.evidence()
                row["network_behavior"]["loopback_round_trip"] = value
                controls = validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))
                self.assertTrue(controls["network_interfaces"])
                self.assertFalse(controls["network_behavior"])

    def test_network_behavior_requires_exact_unreachable_route(self):
        values: tuple[object, ...] = ("unexpected-route", "other-error", "interface-mismatch",
                                     "timeout", "permission-denied", True, None)
        for value in values:
            with self.subTest(value=value):
                row = self.evidence()
                row["network_behavior"]["external_ipv4_route"] = value
                self.assertFalse(validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))["network_behavior"])

    def test_network_behavior_rejects_extra_or_missing_nested_keys(self):
        for key in ("external_ipv4_route", "loopback_round_trip"):
            with self.subTest(key=key):
                row = self.evidence()
                del row["network_behavior"][key]
                self.assertFalse(validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))["network_behavior"])
        row = self.evidence()
        row["network_behavior"]["unexpected"] = True
        self.assertFalse(validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))["network_behavior"])

    def test_network_diagnostics_never_replays_arbitrary_text(self):
        row = self.evidence()
        row["network_behavior"]["external_ipv4_route"] = "private fixture text"
        self.assertEqual(network_diagnostics(row), {"loopback_round_trip": True,
                                                    "external_ipv4_route": "invalid-evidence"})

    def test_network_failure_prevents_success_after_clean_exit(self):
        row = self.evidence()
        row["network_behavior"]["external_ipv4_route"] = "unexpected-route"
        with patch("scripts.verify_runtime_probe.inspect_prerequisites",
                   return_value={"image_id": "sha256:" + "b" * 64}), patch(
                "scripts.verify_runtime_probe._RuntimeProbe") as adapter:
            probe = adapter.return_value
            probe.create.return_value = "a" * 64
            probe.is_stopped.return_value = True
            probe.execute.return_value = json.dumps(row).encode()
            probe.exited_cleanly.return_value = True
            probe.absent.return_value = True
            result = run_probe()
            self.assertEqual(result["status"], "incomplete")
            self.assertFalse(result["effective_controls_verified"])
            self.assertTrue(result["cleanup_verified"])
            self.assertTrue(result["discard_worker_required"])
            self.assertEqual(result["network_diagnostics"]["external_ipv4_route"], "unexpected-route")

    def test_cpu_behavior_requires_throttling_and_worker_completion(self):
        cases: tuple[tuple[str, object], ...] = (
            ("workers_completed", 1), ("throttle_delta", 0),
            ("bounded_completion", False), ("bounded_completion", 1))
        for key, value in cases:
            with self.subTest(key=key):
                row = self.evidence()
                row["cpu_behavior"][key] = value
                controls = validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))
                self.assertTrue(controls["cpu_limit"])
                self.assertFalse(controls["cpu_behavior"])

    def test_pid_behavior_requires_limit_rejection_and_recovery(self):
        cases: tuple[tuple[str, object], ...] = (
            ("baseline", 0), ("baseline", 64), ("peak", 63), ("peak", 65),
            ("event_delta", 0), ("recovered", False), ("creation_rejected", False))
        for key, value in cases:
            with self.subTest(key=key):
                row = self.evidence()
                row["pid_behavior"][key] = value
                controls = validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))
                self.assertTrue(controls["pids_limit"])
                self.assertFalse(controls["pid_behavior"])

    def test_resource_diagnostics_reject_invalid_counters(self):
        values: tuple[object, ...] = (True, -1, 1001, "1", None)
        for value in values:
            with self.subTest(value=value):
                row = self.evidence()
                row["cpu_behavior"]["throttle_delta"] = value
                self.assertEqual(resource_diagnostics(row), {})
        row = self.evidence()
        row["pid_behavior"]["unknown"] = 1
        self.assertEqual(resource_diagnostics(row), {})

    def test_missing_resource_behavior_evidence_fails_closed(self):
        row = self.evidence()
        del row["cpu_behavior"]
        self.assertEqual(validate_controls(row, SandboxPolicy(FIXTURE_IMAGE)), {})

    def test_resource_behavior_failure_blocks_success_after_cleanup(self):
        row = self.evidence()
        row["pid_behavior"]["recovered"] = False
        with patch("scripts.verify_runtime_probe.inspect_prerequisites",
                   return_value={"image_id": "sha256:" + "b" * 64}), patch(
                "scripts.verify_runtime_probe._RuntimeProbe") as adapter:
            probe = adapter.return_value
            probe.create.return_value = "a" * 64
            probe.is_stopped.return_value = True
            probe.execute.return_value = json.dumps(row).encode()
            probe.exited_cleanly.return_value = True
            probe.absent.return_value = True
            result = run_probe()
            self.assertEqual(result["status"], "incomplete")
            self.assertFalse(result["effective_controls_verified"])
            self.assertTrue(result["cleanup_verified"])
            self.assertTrue(result["discard_worker_required"])

    def test_mount_options_reject_conflicting_modes(self):
        for path, mount in self.evidence()["mounts"].items():
            conflict = "rw" if "ro" in mount["options"] else "ro"
            with self.subTest(path=path):
                row = self.evidence()
                row["mounts"][path]["options"].append(conflict)
                controls = validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))
                self.assertFalse(controls["filesystem_mounts"])
                self.assertTrue(controls["filesystem_behavior"])

    def test_fractional_cpu_quota_requires_matching_policy(self):
        row = self.evidence()
        row["cpu_max"] = "25000 100000"
        for millis, expected in ((250, True), (251, False)):
            controls = validate_controls(row, SandboxPolicy(FIXTURE_IMAGE, cpu_millis=millis))
            self.assertIs(controls["cpu_limit"], expected)
            self.assertIs(controls["cpu_behavior"], expected)

    def test_resource_diagnostics_are_all_or_nothing_at_upper_bound(self):
        row = self.evidence()
        row["pid_behavior"]["event_delta"] = 1000
        self.assertEqual(resource_diagnostics(row)["event_delta"], 1000)
        row["pid_behavior"]["event_delta"] = 1001
        self.assertEqual(resource_diagnostics(row), {})

    def test_clean_exit_requires_typed_state_and_matching_image(self):
        identity = "a" * 64
        state: dict[str, Any] = {"Status": "exited", "Running": False, "Pid": 0, "ExitCode": 0,
                 "OOMKilled": False, "Error": ""}
        row = {"Id": identity, "Name": "/fixture", "Image": "image", "State": state}
        with patch("scripts.verify_runtime_probe._invoke_local") as inspect, \
                patch.object(_RuntimeProbe, "_require_owned"):
            probe = object.__new__(_RuntimeProbe)
            probe._name = "fixture"
            probe._image_id = "image"
            inspect.return_value = json.dumps([row]).encode()
            self.assertTrue(probe.exited_cleanly(identity))
            state["ExitCode"] = False
            inspect.return_value = json.dumps([row]).encode()
            self.assertFalse(probe.exited_cleanly(identity))
            state["ExitCode"] = 0
            row["Image"] = "other"
            inspect.return_value = json.dumps([row]).encode()
            self.assertFalse(probe.exited_cleanly(identity))

    def test_pid_probe_precedes_cpu_workers(self):
        # Inspect the fixed fixture without starting threads or contacting Docker.
        calls = sorted((node.lineno, node.func.id) for node in ast.walk(ast.parse(PROBE_CODE))
                       if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                       and node.func.id in {"pid_behavior", "cpu_behavior"})
        self.assertEqual([name for _, name in calls], ["pid_behavior", "cpu_behavior"])

    def test_transient_pid_baseline_cannot_pass_on_peak_alone(self):
        row = self.evidence()
        row["pid_behavior"].update(baseline=3, peak=64, event_delta=0,
                                   creation_rejected=False, recovered=False)
        controls = validate_controls(row, SandboxPolicy(FIXTURE_IMAGE))
        self.assertTrue(controls["pids_limit"])
        self.assertFalse(controls["pid_behavior"])
