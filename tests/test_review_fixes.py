"""Regression tests for the review findings: evasion gaps, engine robustness and exit policy."""
import importlib.util
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeaudit.application.audit import AuditRequest, InvalidAuditRequest
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.domain.ports import AuditContext
from tests.harness_helpers import parse, verify
from tests.harness_helpers import scan_git
from codeaudit.infrastructure.git_reader import GitReader
from codeaudit.infrastructure.static_tools import MYPY_CONFIG, mypy_setup, parse_mypy
from tests.harness_helpers import analyze
from tests.harness_helpers import scan


def rules(source, path="app.py"):
    return [f.rule for f in analyze(source, path)]


class SkippedDirectoryTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, relative, source="eval(x)\n"):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")

    def test_nested_build_and_dist_packages_are_audited(self):
        self.write("app/build/__init__.py")
        self.write("app/dist/tool.py")
        report = scan(self.root)
        self.assertEqual(report.files_scanned, 2)
        self.assertEqual({f.path for f in report.findings}, {"app/build/__init__.py", "app/dist/tool.py"})
        self.assertEqual(report.exit_code, 1)

    def test_root_build_outputs_are_still_skipped(self):
        self.write("build/lib/x.py")
        self.write("dist/x.py")
        self.write("venv/lib/x.py")
        self.write("a.py", "x = 1\n")
        self.assertEqual(scan(self.root).files_scanned, 1)

    def test_nested_venv_only_skipped_when_real_environment(self):
        self.write("app/venv/__init__.py")
        self.write("tools/venv/lib/site.py")
        (self.root / "tools/venv/pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
        report = scan(self.root)
        self.assertEqual([f.path for f in report.findings], ["app/venv/__init__.py"])

    def test_cache_directories_skipped_at_any_depth(self):
        self.write("app/__pycache__/x.py")
        self.write("app/.venv/x.py")
        self.write("app/ok.py", "x = 1\n")
        self.assertEqual(scan(self.root).files_scanned, 1)


class ShellRuleTest(unittest.TestCase):
    def test_always_shell_functions(self):
        source = ("import os, subprocess, asyncio\n"
                  "os.popen(cmd)\n"
                  "subprocess.getoutput(cmd)\n"
                  "subprocess.getstatusoutput(cmd)\n"
                  "asyncio.create_subprocess_shell(cmd)\n")
        self.assertEqual(rules(source), ["SEC002"] * 4)

    def test_truthy_shell_literal(self):
        self.assertEqual(rules("import subprocess\nsubprocess.run(cmd, shell=1)"), ["SEC002"])
        self.assertEqual(rules("import subprocess\nsubprocess.run(cmd, shell=0)"), [])


class DeserializationRuleTest(unittest.TestCase):
    def test_unsafe_yaml_loaders(self):
        self.assertEqual(rules("import yaml\nyaml.load(data, Loader=yaml.Loader)"), ["SEC003"])
        self.assertEqual(rules("import yaml\nyaml.load(data, yaml.UnsafeLoader)"), ["SEC003"])
        self.assertEqual(rules("from yaml import full_load\nfull_load(data)"), ["SEC003"])

    def test_safe_yaml_loaders(self):
        self.assertEqual(rules("import yaml\nyaml.load(data, Loader=yaml.SafeLoader)"), [])
        self.assertEqual(rules("import yaml\nyaml.safe_load(data)"), [])

    def test_other_unsafe_deserializers(self):
        self.assertEqual(rules("import pickle\npickle.Unpickler(f).load()"), ["SEC003"])
        self.assertEqual(rules("import marshal\nmarshal.loads(data)"), ["SEC003"])
        self.assertEqual(rules("import shelve\nshelve.open(path)"), ["SEC003"])


class TlsRuleTest(unittest.TestCase):
    def test_session_and_client_instances(self):
        self.assertEqual(rules("session.get(url, verify=False)"), ["SEC004"])
        self.assertEqual(rules("client.request('GET', url, verify=0)"), ["SEC004"])

    def test_ssl_context_assignments(self):
        source = "import ssl\nctx.check_hostname = False\nctx.verify_mode = ssl.CERT_NONE\nsession.verify = False"
        self.assertEqual(rules(source), ["SEC004"] * 3)

    def test_safe_tls(self):
        self.assertEqual(rules("session.get(url, verify=None)"), [])
        self.assertEqual(rules("session.get(url, verify=ca_bundle)"), [])
        self.assertEqual(rules("import ssl\nctx.verify_mode = ssl.CERT_REQUIRED"), [])
        self.assertEqual(rules("checker.run(verify=False)"), [])


class SecretRuleTest(unittest.TestCase):
    def test_keyword_dict_camel_and_tuple(self):
        self.assertEqual(rules("connect(password='s3cr3t-value')"), ["SEC005"])
        self.assertEqual(rules("config = {'api_key': 's3cr3t-value'}"), ["SEC005"])
        self.assertEqual(rules("dbPassword = 's3cr3t-value'"), ["SEC005"])
        self.assertEqual(rules("user, password = 'admin', 's3cr3t-value'"), ["SEC005"])
        self.assertEqual(rules("GITHUB_TOKEN = 'ghp-realistic-value'"), ["SEC005"])

    def test_test_prefix_is_not_a_blanket_exemption(self):
        self.assertEqual(rules("api_key = 'testingLiveKey123'"), ["SEC005"])

    def test_placeholders(self):
        source = ("password = 'test'\napi_key = 'test-key-value'\nsecret = 'example_secret'\n"
                  "token = 'xxxxxx'\nconnect(password='changeme')\nconnect(password=env_value)\n")
        self.assertEqual(rules(source), [])

    def test_values_are_not_copied(self):
        found = analyze("connect(password='do-not-leak-1')", "app.py")
        self.assertNotIn("do-not-leak-1", repr(found))


class EngineParserTest(unittest.TestCase):
    def test_ruff_syntax_error_with_null_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            payload = [{"code": None, "filename": "source/a.py", "location": {"row": 2}}]
            result = parse("ruff", json.dumps(payload), Path(tmp), {"a.py"})
        self.assertEqual([(f.rule, f.severity, f.line) for f in result], [("RUFF-E999", Severity.HIGH, 2)])

    def test_mypy_unresolved_imports_are_medium(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = ('source/a.py:1: error: Library stubs not installed for "requests"  [import-untyped]\n'
                      'source/a.py:1: note: Hint: install stubs\n'
                      'source/a.py:2: error: Cannot find module  [import-not-found]\n'
                      'source/a.py:3: error: Incompatible types  [assignment]\n')
            result = parse_mypy(output, Path(tmp), {"a.py"})
        self.assertEqual([(f.rule, f.severity) for f in result],
                         [("MYPY-import-untyped", Severity.MEDIUM),
                          ("MYPY-import-not-found", Severity.MEDIUM),
                          ("MYPY-assignment", Severity.HIGH)])

    def test_mypy_setup_writes_harness_config_outside_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            args = mypy_setup(AuditContext(cwd, frozenset({"src/app/a.py", "tools/b.py"})))
            config = (cwd / MYPY_CONFIG).read_text(encoding="utf-8")
        self.assertIn("--explicit-package-bases", args)
        self.assertIn(f"--config-file={MYPY_CONFIG}", args)
        self.assertIn("mypy_path = source/src,source", config)

    @unittest.skipUnless(importlib.util.find_spec("mypy"), "Install verification extras for mypy")
    def test_real_mypy_same_named_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("a", "b"):
                (root / name).mkdir()
                (root / name / "utils.py").write_text("x: int = 1\n", encoding="utf-8")
            (root / "src" / "app").mkdir(parents=True)
            (root / "src" / "app" / "__init__.py").write_text("", encoding="utf-8")
            (root / "src" / "app" / "models.py").write_text("class M: ...\n", encoding="utf-8")
            (root / "src" / "app" / "svc.py").write_text("from app.models import M\nm: M = M()\n",
                                                         encoding="utf-8")
            report = verify(root, Severity.HIGH, False, ("mypy",))
        self.assertFalse(report.errors, report.errors)
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(dict(report.engine_status)["mypy"], "completed")

    def test_snapshot_failure_keeps_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "project"
            root.mkdir()
            (root / "a.py").write_text("x = 1\n", encoding="utf-8")
            outside = Path(tmp) / "outside"
            outside.mkdir()
            try:
                (root / "linked").symlink_to(outside, target_is_directory=True)
            except OSError:
                self.skipTest("Symbolic links unavailable")
            report = verify(root, Severity.HIGH, False, ())
        self.assertEqual(report.exit_code, 2)
        self.assertIn("linked: symbolic-link directory skipped", report.errors[0])


class ExitPolicyTest(unittest.TestCase):
    def finding(self, severity):
        return Finding("X001", severity, "a.py", 1, "m", "r")

    def test_blocking_finding_fails_even_when_incomplete(self):
        report = Report((self.finding(Severity.HIGH),), ("other.py: unreadable",), 1, Severity.HIGH)
        self.assertEqual(report.exit_code, 1)
        self.assertEqual(report.to_dict()["status"], "fail")
        self.assertEqual(report.to_dict()["errors"], ["other.py: unreadable"])

    def test_errors_without_blocking_findings_are_incomplete(self):
        report = Report((self.finding(Severity.MEDIUM),), ("other.py: unreadable",), 1, Severity.HIGH)
        self.assertEqual(report.exit_code, 2)


class GitOptionsTest(unittest.TestCase):
    def test_git_only_options_require_git_mode(self):
        for request in (AuditRequest(Path("."), git_trust_owner=True),
                        AuditRequest(Path("."), allow_no_python_changes=True)):
            with self.subTest(request=request), self.assertRaises(InvalidAuditRequest):
                request.validate()
        AuditRequest(Path("."), git_base="main", git_trust_owner=True,
                     allow_no_python_changes=True).validate()


@unittest.skipUnless(shutil.which("git"), "Git required")
class GitModeFixesTest(unittest.TestCase):
    def setUp(self):
        executable = shutil.which("git")
        if not executable:
            self.skipTest("Git unavailable")
            return
        self.git_executable = str(Path(executable).resolve())
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.git("init", "-q")
        self.git("config", "user.email", "audit@example.com")
        self.git("config", "user.name", "Audit Test")
        self.git("config", "commit.gpgsign", "false")
        (self.root / "app.py").write_text("x = 1\n", encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD").strip()

    def git(self, *args):
        return subprocess.check_output([self.git_executable, *args], cwd=self.root, text=True, shell=False)

    def commit_docs(self):
        (self.root / "README.md").write_text("docs\n", encoding="utf-8")
        self.git("add", "README.md")
        self.git("commit", "-qm", "docs")

    def test_no_python_changes_incomplete_by_default(self):
        self.commit_docs()
        self.assertEqual(scan_git(self.root, self.base).exit_code, 2)

    def test_no_python_changes_can_pass_when_opted_in(self):
        self.commit_docs()
        report = scan_git(self.root, self.base, allow_no_python_changes=True)
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(report.files_scanned, 0)

    def test_opt_in_does_not_hide_read_failures(self):
        report = scan_git(self.root, "does-not-exist", allow_no_python_changes=True)
        self.assertEqual(report.exit_code, 2)

    def test_trust_owner_adds_scoped_safe_directory(self):
        self.assertNotIn("safe.directory", " ".join(GitReader(self.root).config))
        trusted = GitReader(self.root, trust_owner=True)
        self.assertIn(f"safe.directory={self.root.resolve()}", trusted.config)
        self.commit_docs()
        self.assertEqual(scan_git(self.root, self.base, trust_owner=True,
                                  allow_no_python_changes=True).exit_code, 0)


if __name__ == "__main__":
    unittest.main()
