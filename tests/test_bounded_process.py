"""Run only trusted synthetic child processes to verify output/timeout bounds."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from codeaudit.domain.ports import EngineError
from codeaudit.infrastructure.process import LocalProcessRunner, _capture, tool_environment


class BoundedProcessTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def capture(self, code, *, timeout=5, limit=1024):
        return _capture([sys.executable, "-I", "-c", code], self.root,
                        tool_environment(self.root), timeout, limit)

    def test_stdout_and_exit_code_preserved(self):
        result = self.capture("print('fixture'); raise SystemExit(3)")
        self.assertEqual(result.returncode, 3)
        self.assertEqual(result.stdout.replace("\r\n", "\n"), "fixture\n")

    def test_stderr_discarded(self):
        result = self.capture("import sys; sys.stderr.write('private diagnostic'); print('fixture')")
        self.assertNotIn("private diagnostic", result.stdout)

    def test_exact_output_limit(self):
        result = self.capture("import sys; sys.stdout.buffer.write(b'x' * 32)", limit=32)
        self.assertEqual(result.stdout, "x" * 32)

    def test_combined_output_limit(self):
        with self.assertRaisesRegex(EngineError, "exceeds limit"):
            self.capture("import sys; sys.stdout.buffer.write(b'x' * 20); "
                         "sys.stderr.buffer.write(b'y' * 20)", limit=32)

    def test_large_stderr_is_bounded(self):
        with self.assertRaisesRegex(EngineError, "exceeds limit"):
            self.capture("import sys; sys.stderr.buffer.write(b'x' * 1000000)", limit=64)

    def test_timeout(self):
        with self.assertRaisesRegex(EngineError, "timed out"):
            self.capture("import time; time.sleep(10)", timeout=1)

    def test_invalid_utf8_rejected(self):
        with self.assertRaises(UnicodeError):
            self.capture("import sys; sys.stdout.buffer.write(bytes([255]))")

    def test_invalid_limits_rejected(self):
        for timeout in (0, -1, 301, True):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                LocalProcessRunner(timeout=timeout)
        for limit in (0, -1, 9 * 1024 * 1024, True):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                LocalProcessRunner(max_output=limit)

    def test_environment_does_not_inherit_caller_variables(self):
        with patch.dict(os.environ, {"CODEAUDIT_TEST_MARKER": "fixture",
                                     "PYTHONPATH": "untrusted", "HTTP_PROXY": "fixture",
                                     "PIP_INDEX_URL": "fixture"}):
            env = tool_environment(self.root)
        for name in ("CODEAUDIT_TEST_MARKER", "PYTHONPATH", "HTTP_PROXY", "PIP_INDEX_URL"):
            self.assertNotIn(name, env)
        self.assertEqual(env["HOME"], str(self.root))
        self.assertEqual(env["PIP_CONFIG_FILE"], os.devnull)

    def test_runner_wraps_launch_errors(self):
        with patch("codeaudit.infrastructure.process._capture", side_effect=OSError):
            with self.assertRaises(EngineError):
                LocalProcessRunner().run("ruff", (), self.root)

    def test_runner_wraps_wait_timeout(self):
        with patch("codeaudit.infrastructure.process._capture",
                   side_effect=subprocess.TimeoutExpired("fixture", 1)):
            with self.assertRaises(EngineError):
                LocalProcessRunner().run("ruff", (), self.root)
