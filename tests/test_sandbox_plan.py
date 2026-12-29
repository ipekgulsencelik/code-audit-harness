"""Phase 3.1 contract tests: no Docker or target execution."""
import contextlib
import io
import json
import unittest
from typing import Any, cast
from unittest.mock import patch

from codeaudit.application.sandbox_plan import build_sandbox_plan
from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.sandbox_cli import main


IMAGE = "docker.io/library/python@sha256:" + "a" * 64


class SandboxPlanTest(unittest.TestCase):
    def test_valid_plan_is_not_execution_evidence(self):
        plan = build_sandbox_plan(SandboxPolicy(IMAGE))
        self.assertEqual(plan["status"], "planned")
        self.assertFalse(plan["execution_performed"])
        self.assertFalse(plan["runtime_verified"])
        self.assertFalse(plan["quality_gate_passed"])

    def test_default_limits(self):
        controls = build_sandbox_plan(SandboxPolicy(IMAGE))["required_controls"]
        self.assertEqual((controls["cpu_millis"], controls["memory_mib"],
                          controls["pids"], controls["timeout_seconds"]), (1000, 512, 64, 60))
        self.assertEqual(controls["memory_plus_swap_mib"], controls["memory_mib"])

    def test_required_security_controls(self):
        controls = build_sandbox_plan(SandboxPolicy(IMAGE))["required_controls"]
        self.assertEqual(controls["network"], "none")
        self.assertEqual(controls["pull"], "never")
        self.assertEqual(controls["drop_capabilities"], ["ALL"])
        self.assertEqual(controls["user"], "65532:65532")
        self.assertTrue(controls["read_only_root"])
        self.assertTrue(controls["no_new_privileges"])
        for name in ("privileged", "host_namespaces", "host_environment_inherited",
                     "host_secrets", "docker_socket_mounted", "raw_output_retained"):
            self.assertFalse(controls[name])

    def test_reject_mutable_or_malformed_images(self):
        for image in ("python:latest", "docker.io/library/python:3.13",
                      "python@sha256:" + "a" * 64, IMAGE + " ", IMAGE + "\n",
                      "docker.io/library/python@sha256:abc",
                      "--privileged", "https://" + IMAGE):
            with self.subTest(image=image), self.assertRaises(ValueError):
                SandboxPolicy(image)

    def test_reject_out_of_range_limits(self):
        for name, value in (("cpu_millis", 0), ("cpu_millis", 2001),
                            ("memory_mib", 127), ("memory_mib", 2049),
                            ("pids", -1), ("pids", 129),
                            ("timeout_seconds", 0), ("timeout_seconds", 301)):
            with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                SandboxPolicy(IMAGE, **{name: value})

    def test_reject_bool_and_float_limits(self):
        for value in (True, 1000.0, "1000"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                SandboxPolicy(IMAGE, cpu_millis=cast(Any, value))

    def test_custom_limits(self):
        controls = build_sandbox_plan(SandboxPolicy(IMAGE, 500, 256, 32, 15))["required_controls"]
        self.assertEqual((controls["cpu_millis"], controls["memory_mib"],
                          controls["pids"], controls["timeout_seconds"]), (500, 256, 32, 15))

    def test_deterministic_plan(self):
        self.assertEqual(build_sandbox_plan(SandboxPolicy(IMAGE)),
                         build_sandbox_plan(SandboxPolicy(IMAGE)))

    def test_cli_does_not_launch_process(self):
        output = io.StringIO()
        with patch("subprocess.run") as run, patch("subprocess.Popen") as popen:
            with contextlib.redirect_stdout(output):
                result = main(["--image", IMAGE])
            run.assert_not_called()
            popen.assert_not_called()
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output.getvalue())["status"], "planned")

    def test_invalid_cli_policy(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            main(["--image", "python:latest"])
        self.assertEqual(error.exception.code, 2)

    def test_no_unsafe_override_flags(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            main(["--image", IMAGE, "--privileged"])
        self.assertEqual(error.exception.code, 2)
