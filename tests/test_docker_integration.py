"""Opt-in end-to-end sandbox tests against a real local Docker daemon.

Skipped unless CODEAUDIT_SANDBOX_IMAGE names an approved, already pulled,
digest-pinned Python image. Fixtures are trusted synthetic test files.
"""
import os
from pathlib import Path
import tempfile
import textwrap
import unittest

from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.docker_runtime import run_tests_in_sandbox

IMAGE = os.environ.get("CODEAUDIT_SANDBOX_IMAGE")

ISOLATION_TESTS = """
import os, socket, unittest
class Isolation(unittest.TestCase):
    def test_no_network(self):
        with self.assertRaises(OSError):
            socket.create_connection(("1.1.1.1", 53), timeout=2)
    def test_read_only_workspace_and_root(self):
        for path in ("/workspace/written", "/usr/written"):
            with self.assertRaises(OSError):
                open(path, "w")
    def test_unprivileged_user(self):
        self.assertEqual((os.getuid(), os.getgid()), (65532, 65532))
"""


@unittest.skipUnless(IMAGE, "set CODEAUDIT_SANDBOX_IMAGE to run real Docker tests")
class DockerIntegrationTest(unittest.TestCase):
    def run_fixture(self, source, timeout=60):
        with tempfile.TemporaryDirectory() as temp:
            Path(temp, "test_fixture.py").write_text(textwrap.dedent(source), encoding="utf-8")
            result = run_tests_in_sandbox(SandboxPolicy(IMAGE, timeout_seconds=timeout), Path(temp))
        self.assertTrue(result["cleanup_verified"], result)
        return result

    def test_isolation_controls_hold(self):
        result = self.run_fixture(ISOLATION_TESTS)
        self.assertEqual(result["status"], "passed", result)
        self.assertEqual(result["tests_ran"], 3)
        self.assertTrue(result["container_config_verified"])

    def test_failing_test_fails(self):
        result = self.run_fixture("""
            import unittest
            class T(unittest.TestCase):
                def test_a(self): self.fail()
        """)
        self.assertEqual(result["status"], "failed", result)

    def test_deadline_is_incomplete(self):
        result = self.run_fixture("""
            import time, unittest
            class T(unittest.TestCase):
                def test_a(self): time.sleep(60)
        """, timeout=3)
        self.assertEqual(result["status"], "incomplete", result)
        self.assertTrue(result["timed_out"])

    def test_memory_limit_is_incomplete(self):
        result = self.run_fixture("""
            import unittest
            class T(unittest.TestCase):
                def test_a(self):
                    blocks = []
                    while True: blocks.append(bytearray(50_000_000))
        """)
        self.assertEqual(result["status"], "incomplete", result)
        self.assertTrue(result["oom_killed"])
