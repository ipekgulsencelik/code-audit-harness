"""Exercise the trusted composite-action wrapper without running target code."""
from hashlib import sha256
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "action" / "run_audit.sh"


@unittest.skipUnless(sys.platform == "linux" and shutil.which("bash"), "Linux bash required")
class ActionWrapperTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.runner = self.root / "runner"
        self.runner.mkdir()
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        (self.workspace / "a.py").write_text("value = 1\n")
        venv = self.root / "venv"
        (venv / "bin").mkdir(parents=True)
        launcher = venv / "bin" / "python"
        launcher.write_text("#!/bin/bash\nexec " + shlex.quote(sys.executable) + ' "$@"\n')
        launcher.chmod(0o700)
        self.output = self.root / "outputs"
        self.summary = self.root / "summary"
        self.env = {
            "PATH": "/usr/bin:/bin",
            "RUNNER_TEMP": str(self.runner),
            "GITHUB_OUTPUT": str(self.output),
            "GITHUB_STEP_SUMMARY": str(self.summary),
            "CODEAUDIT_VENV": str(venv),
            "INPUT_PATH": ".",
            "INPUT_FORMAT": "json",
            "INPUT_FAIL_ON": "high",
            "INPUT_UPLOAD_SARIF": "false",
            "INPUT_OUTPUT_FILE": "",
            "INPUT_GIT_BASE": "",
            "INPUT_GIT_TRUST_OWNER": "false",
            "INPUT_ALLOW_NO_PYTHON_CHANGES": "false",
            "INPUT_REQUIRE_TESTS": "false",
            "INPUT_DESIGN_CHECKS": "false",
            "INPUT_GRAPH_POLICY": "",
            "INPUT_ENGINES": "",
            "INPUT_DEPENDENCY_LOCK": "",
        }

    def run_wrapper(self, **overrides):
        self.output.write_text("")
        result = subprocess.run(["/bin/bash", str(SCRIPT)], cwd=self.workspace,
                                env={**self.env, **overrides}, capture_output=True,
                                text=True, timeout=30, shell=False)
        outputs = dict(line.split("=", 1) for line in self.output.read_text().splitlines())
        return result, outputs

    def test_unique_reports_for_repeated_calls(self):
        first, a = self.run_wrapper()
        second, b = self.run_wrapper()
        self.assertEqual((first.returncode, second.returncode), (0, 0))
        self.assertEqual((a["status"], b["status"]), ("PASS", "PASS"))
        self.assertNotEqual(a["report-file"], b["report-file"])
        self.assertTrue(Path(a["report-file"]).is_file())
        self.assertTrue(Path(b["report-file"]).is_file())

    def test_custom_basename(self):
        result, outputs = self.run_wrapper(INPUT_OUTPUT_FILE="my-report.json")
        self.assertEqual(result.returncode, 0)
        path = Path(outputs["report-file"])
        self.assertEqual(path.name, "my-report.json")
        self.assertTrue(path.is_relative_to(self.runner))

    def test_reject_absolute_traversal_and_newline_paths(self):
        victim = self.root / "victim"
        victim.write_text("unchanged")
        for name in (str(victim), "../victim", "a/b", "a\nstatus=PASS", ".hidden"):
            with self.subTest(name=name):
                result, outputs = self.run_wrapper(INPUT_OUTPUT_FILE=name)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(outputs, {})
                self.assertEqual(victim.read_text(), "unchanged")

    def test_existing_symlink_at_old_default_is_not_used(self):
        victim = self.root / "victim"
        victim.write_text("unchanged")
        (self.runner / "codeaudit-report.json").symlink_to(victim)
        result, outputs = self.run_wrapper()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(outputs["status"], "PASS")
        self.assertEqual(victim.read_text(), "unchanged")

    def test_path_cannot_become_cli_option(self):
        target = self.workspace / "--help"
        target.mkdir()
        (target / "a.py").write_text("value = 1\n")
        result, outputs = self.run_wrapper(INPUT_PATH="--help")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(outputs["status"], "PASS")

    def test_empty_cli_report_blocks_gate(self):
        result, outputs = self.run_wrapper(INPUT_GIT_BASE="HEAD", INPUT_REQUIRE_TESTS="true")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(outputs["status"], "INCOMPLETE")
        self.assertEqual(outputs["exit-code"], "2")
        self.assertEqual(outputs["report-file"], "")

    def test_engine_glob_and_multiline_inputs_rejected(self):
        (self.workspace / "ruff").touch()
        for engines in ("*", "ruff\n--help"):
            with self.subTest(engines=engines):
                result, outputs = self.run_wrapper(INPUT_ENGINES=engines)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(outputs, {})

    def test_target_pythonpath_and_cwd_cannot_shadow_harness(self):
        (self.workspace / "codeaudit.py").write_text("raise RuntimeError('must not execute')\n")
        result, outputs = self.run_wrapper(PYTHONPATH=str(self.workspace))
        self.assertEqual(result.returncode, 0)
        self.assertEqual(outputs["status"], "PASS")

    def test_policy_pin_forwarded_and_mismatch_incomplete(self):
        policy = self.root / "trusted.json"
        raw = b'{"package":"app","source_root":"."}'
        policy.write_bytes(raw)
        (self.workspace / "app").mkdir()
        (self.workspace / "app" / "a.py").write_text("value = 1\n")
        pin = sha256(raw).hexdigest()
        for expected, status in ((pin, "PASS"), ("0" * 64, "INCOMPLETE")):
            result, outputs = self.run_wrapper(INPUT_GRAPH_POLICY=str(policy),
                                               INPUT_GRAPH_POLICY_SHA256=expected)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(outputs["status"], status)
            report = json.loads(Path(outputs["report-file"]).read_text())
            if status == "PASS":
                self.assertEqual(report["graph_policy_sha256"], pin)
                self.assertIs(report["graph_policy_pin_verified"], True)
            else:
                self.assertNotIn("graph_policy_pin_verified", report)
