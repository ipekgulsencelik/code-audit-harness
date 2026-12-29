"""The integrated preflight is a non-consuming, non-executing observation."""
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Iterator
import unittest
from unittest.mock import Mock, call, patch

from codeaudit.application.bundle_integrity import suite_digest, target_digest
from codeaudit.domain.approval_trust import ApprovalPin, ApprovalTrustStore
from codeaudit.domain.isolated_bundle import TargetBundle, TestSuiteBundle
from codeaudit.domain.isolated_preflight import (
    PreflightAssessment, PreflightInputs, PreflightObservation, PreflightStatus,
)
from codeaudit.domain.isolated_tests import IsolatedTestRequest
from codeaudit.domain.ports import SourceFile
from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.bundle_materialization import (
    MaterializationError, PreparedBundles, prepare_bundles,
)
from codeaudit.infrastructure.docker_transport import LocalDockerInspector
from codeaudit.infrastructure.isolated_preflight import assess_isolated_preflight

MODULE = "codeaudit.infrastructure.isolated_preflight"
IMAGE = "docker.io/library/python@sha256:" + "a" * 64
IDENTITY = "sha256:" + "b" * 64
INFO = {"OSType": "linux", "Architecture": "x86_64", "ServerVersion": "28.0.1",
        "KernelVersion": "6.8.0", "MemoryLimit": True, "SwapLimit": True,
        "CpuCfsQuota": True, "PidsLimit": True, "CgroupVersion": "2",
        "SecurityOptions": ["name=seccomp,profile=builtin"]}


class PreflightFixture:
    def setUp(self) -> None:
        target = TargetBundle((SourceFile("app.py", b"raise RuntimeError('must not execute')"),))
        suite = TestSuiteBundle((SourceFile("test_app.py", b"raise RuntimeError('untrusted')"),),
                                ("case.one",))
        request = IsolatedTestRequest(SandboxPolicy(IMAGE), target_digest(target),
                                      suite_digest(suite), 1)
        raw = json.dumps({"schema_version": 1, **asdict(request)}).encode("ascii")
        self.digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        self.pin = ApprovalPin(self.digest, 100, 200)
        self.inputs = PreflightInputs(raw, ApprovalTrustStore((self.pin,)), 150,
                                      request, target, suite)
        self.inspector = Mock()
        self.inspector.info.return_value = INFO
        self.inspector.image_identity.return_value = IDENTITY
        self.roots: list[Path] = []

    @contextmanager
    def stage(self, request: IsolatedTestRequest, target: TargetBundle,
              suite: TestSuiteBundle) -> Iterator[PreparedBundles]:
        with prepare_bundles(request, target, suite) as prepared:
            self.roots.append(prepared.root)
            yield prepared

    def assess(self, inputs: PreflightInputs | None = None, *, trusted: bool = True):
        return assess_isolated_preflight(self.inputs if inputs is None else inputs,
                                         inspector=self.inspector,
                                         trusted_disposable_worker=trusted)

class IsolatedPreflightTest(PreflightFixture, unittest.TestCase):
    def test_worker_attestation_is_explicit_before_side_effects(self) -> None:
        non_boolean: Any = 1
        for trusted in (False, non_boolean):
            with patch(MODULE + ".prepare_bundles") as stage:
                self.assertIs(self.assess(trusted=trusted).status, PreflightStatus.WORKER_UNTRUSTED)
                stage.assert_not_called()
        self.inspector.info.assert_not_called()

    def test_unmatched_approval_rejected_before_staging_or_docker(self) -> None:
        variants = (
            replace(self.inputs, now=200), replace(self.inputs, now=99),
            replace(self.inputs, manifest=self.inputs.manifest + b" "),
            replace(self.inputs, store=ApprovalTrustStore((replace(self.pin, revoked=True),))),
            replace(self.inputs, target=TargetBundle((SourceFile("app.py", b"changed"),))),
            replace(self.inputs, request=replace(self.inputs.request, expected_cases=2)),
        )
        with patch(MODULE + ".prepare_bundles") as stage:
            for inputs in variants:
                result = self.assess(inputs)
                self.assertIs(result.status, PreflightStatus.APPROVAL_UNMATCHED)
                self.assertIsNone(result.observation)
            stage.assert_not_called()
        self.inspector.info.assert_not_called()

    def test_invalid_inputs_or_approval_exception_fail_closed(self) -> None:
        invalid: Any = {}
        with patch(MODULE + ".prepare_bundles") as stage:
            self.assertIs(self.assess(invalid).status, PreflightStatus.APPROVAL_UNMATCHED)
            with patch(MODULE + ".assess_registered_approval", side_effect=RuntimeError("fixture")):
                self.assertIs(self.assess().status, PreflightStatus.APPROVAL_UNMATCHED)
            stage.assert_not_called()
        self.inspector.info.assert_not_called()

    def test_result_contract_rejects_inconsistent_observations(self) -> None:
        observation = PreflightObservation(self.inputs.request, self.digest, IDENTITY)
        with self.assertRaises(ValueError):
            PreflightAssessment(PreflightStatus.REPORTED)
        with self.assertRaises(ValueError):
            PreflightAssessment(PreflightStatus.CLEANUP_UNVERIFIED, observation)
        with self.assertRaises(ValueError):
            PreflightObservation(self.inputs.request, "bad", IDENTITY)

    def test_authority_flags_cannot_be_enabled_in_constructor_or_replace(self) -> None:
        observation = PreflightObservation(self.inputs.request, self.digest, IDENTITY)
        result = PreflightAssessment(PreflightStatus.REPORTED, observation)
        for flag in ("approval_consumed", "execution_performed", "execution_authorized",
                     "runtime_verified", "quality_gate_passed"):
            flags: dict[str, Any] = {flag: True}
            with self.assertRaises((ValueError, TypeError)):
                replace(result, **flags)

    def test_entry_failure_cannot_confirm_cleanup_or_inspect_docker(self) -> None:
        with patch(MODULE + ".prepare_bundles", side_effect=MaterializationError("fixture")):
            result = self.assess()
        self.assertIs(result.status, PreflightStatus.CLEANUP_UNVERIFIED)
        self.assertIsNone(result.observation)
        self.inspector.info.assert_not_called()


@unittest.skipUnless(sys.platform == "linux", "private Linux staging required")
class LinuxIsolatedPreflightTest(PreflightFixture, unittest.TestCase):
    def test_completed_observation_is_exact_cleaned_and_not_authority(self) -> None:
        with patch(MODULE + ".prepare_bundles", side_effect=self.stage):
            result = self.assess()
        self.assertIs(result.status, PreflightStatus.REPORTED)
        observed = result.observation
        self.assertIsNotNone(observed)
        if observed is None:
            self.fail("Expected observation")
        self.assertEqual(observed.request, self.inputs.request)
        self.assertEqual(observed.manifest_digest, self.digest)
        self.assertEqual(observed.image_id, IDENTITY)
        self.assertEqual(len(self.roots), 1)
        self.assertFalse(self.roots[0].exists())
        self.assertNotIn(str(self.roots[0]), repr(result))
        for field in ("approval_consumed", "execution_performed", "execution_authorized",
                      "runtime_verified", "quality_gate_passed"):
            self.assertIs(getattr(result, field), False)
        self.assertEqual(self.inspector.mock_calls, [call.info(), call.image_identity(self.inputs.request.policy)])

    def test_real_readonly_adapter_only_requests_info_and_digest_inspect(self) -> None:
        document = [{"Id": IDENTITY, "RepoDigests": [IMAGE], "Os": "linux",
                     "Architecture": "amd64", "Config": {"Volumes": None}}]
        with patch("codeaudit.infrastructure.docker_transport._run_readonly",
                   side_effect=[json.dumps(INFO).encode(), json.dumps(document).encode()]) as run:
            result = assess_isolated_preflight(self.inputs, inspector=LocalDockerInspector(),
                                               trusted_disposable_worker=True)
        self.assertIs(result.status, PreflightStatus.REPORTED)
        self.assertEqual(run.call_args_list,
                         [call(("info", "--format", "{{json .}}")), call(("image", "inspect", IMAGE))])

    def test_missing_daemon_controls_or_wrong_image_fail_and_clean(self) -> None:
        for info, identity in (({**INFO, "CgroupVersion": "1"}, IDENTITY), (INFO, "bad")):
            self.inspector.info.return_value = info
            self.inspector.image_identity.return_value = identity
            with patch(MODULE + ".prepare_bundles", side_effect=self.stage):
                result = self.assess()
            self.assertIs(result.status, PreflightStatus.PREREQUISITES_UNAVAILABLE)
            self.assertIsNone(result.observation)
            self.assertFalse(self.roots[-1].exists())

    def test_prerequisite_exception_does_not_leak_diagnostics(self) -> None:
        self.inspector.info.side_effect = RuntimeError("private fixture message")
        with patch(MODULE + ".prepare_bundles", side_effect=self.stage):
            result = self.assess()
        self.assertIs(result.status, PreflightStatus.PREREQUISITES_UNAVAILABLE)
        self.assertNotIn("private fixture message", repr(result))
        self.assertFalse(self.roots[-1].exists())

    def test_invalid_prerequisite_report_never_becomes_positive(self) -> None:
        invalid: tuple[object, ...] = (
            {}, {"image_id": IDENTITY},
            {"image_id": IDENTITY, "status": "prerequisites-reported", "execution_performed": True,
             "runtime_verified": False, "quality_gate_passed": False},
            {"image_id": "bad", "status": "prerequisites-reported", "execution_performed": False,
             "runtime_verified": False, "quality_gate_passed": False},
        )
        for evidence in invalid:
            with patch(MODULE + ".inspect_prerequisites", return_value=evidence):
                result = self.assess()
            self.assertIs(result.status, PreflightStatus.PREREQUISITES_UNAVAILABLE)
            self.assertIsNone(result.observation)

    def test_mutation_during_inspection_is_rejected(self) -> None:
        def change() -> dict:
            path = self.roots[-1] / "target" / "app.py"
            path.chmod(0o600)
            path.write_bytes(b"changed")
            path.chmod(0o400)
            return INFO

        self.inspector.info.side_effect = change
        with patch(MODULE + ".prepare_bundles", side_effect=self.stage):
            result = self.assess()
        self.assertIs(result.status, PreflightStatus.STAGING_UNVERIFIED)
        self.assertIsNone(result.observation)
        self.assertFalse(self.roots[-1].exists())

    def test_still_present_staging_path_blocks_observation(self) -> None:
        with prepare_bundles(self.inputs.request, self.inputs.target, self.inputs.suite) as prepared:
            with patch(MODULE + ".prepare_bundles", return_value=nullcontext(prepared)):
                result = self.assess()
            self.assertTrue(prepared.root.exists())
            self.assertIs(result.status, PreflightStatus.CLEANUP_UNVERIFIED)
            self.assertIsNone(result.observation)

    def test_cleanup_exception_blocks_observation_even_if_root_removed(self) -> None:
        @contextmanager
        def cleanup_error(request: IsolatedTestRequest, target: TargetBundle,
                          suite: TestSuiteBundle) -> Iterator[PreparedBundles]:
            with self.stage(request, target, suite) as prepared:
                yield prepared
            raise OSError("fixture cleanup error")

        with patch(MODULE + ".prepare_bundles", side_effect=cleanup_error):
            result = self.assess()
        self.assertIs(result.status, PreflightStatus.CLEANUP_UNVERIFIED)
        self.assertIsNone(result.observation)
        self.assertFalse(self.roots[-1].exists())

    def test_repeated_observations_do_not_consume_approval(self) -> None:
        for _ in range(2):
            result = self.assess()
            self.assertIs(result.status, PreflightStatus.REPORTED)
            self.assertFalse(result.approval_consumed)
