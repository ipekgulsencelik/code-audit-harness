import json
from pathlib import Path
import unittest

from codeaudit.application.git_audit import audit_git
from codeaudit.application.dependency_audit import audit_inventory
from codeaudit.domain.models import Report, Severity
from codeaudit.domain.ports import EngineError, GitAuditError, ProcessResult
from codeaudit.infrastructure.advisories import lookup_advisories


class FakeGit:
    def commit(self, ref):
        return "head" if ref == "HEAD" else "base"

    def tree(self, commit):
        return {} if commit == "base" else {"a.py": ("100644", "blob", "oid")}

    def blob_size(self, oid):
        return len(self.blob(oid))

    def blob(self, oid):
        return b"eval(x)"


class FakeRunner:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def run(self, module, args, cwd):
        inventory = Path(args[-1]).read_text(encoding="utf-8")
        self.calls.append((module, args, inventory))
        return self.result


class InfrastructurePortTest(unittest.TestCase):
    def test_git_reader_injection(self):
        report = audit_git(Path("unused"), "base", Severity.HIGH, False, lambda root: FakeGit())
        self.assertEqual(report.exit_code, 1)
        self.assertEqual(report.findings[0].rule, "SEC001")
        self.assertEqual(report.head_commit, "head")

    def test_unchanged_python_tree_requires_opt_in(self):
        class Unchanged(FakeGit):
            def tree(self, commit):
                return {"a.py": ("100644", "blob", "same")}

        for opt_in, expected in ((False, 2), (True, 0)):
            with self.subTest(opt_in=opt_in):
                report = audit_git(Path("unused"), "base", Severity.HIGH, False,
                                   lambda root: Unchanged(), allow_no_python_changes=opt_in)
                self.assertEqual(report.files_scanned, 0)
                self.assertEqual(report.exit_code, expected)

    def test_empty_diff_opt_in_does_not_allow_deletion(self):
        class Deleted(FakeGit):
            def tree(self, commit):
                return {"a.py": ("100644", "blob", "old")} if commit == "base" else {}

        report = audit_git(Path("unused"), "base", Severity.HIGH, False,
                           lambda root: Deleted(), allow_no_python_changes=True)
        self.assertEqual(report.exit_code, 2)
        self.assertEqual(report.errors, ("No added or modified Python blobs were analyzed.",))

    def test_empty_diff_opt_in_requires_readable_tree(self):
        class Unreadable(FakeGit):
            def tree(self, commit):
                raise GitAuditError("unavailable")

        report = audit_git(Path("unused"), "base", Severity.HIGH, False,
                           lambda root: Unreadable(), allow_no_python_changes=True)
        self.assertEqual(report.exit_code, 2)
        self.assertIn("unavailable", report.errors)
        self.assertIn("No added or modified Python blobs were analyzed.", report.errors)

    def test_git_reader_failure(self):
        def fail(root):
            raise GitAuditError("unavailable")
        report = audit_git(Path("unused"), "base", Severity.HIGH, False, fail)
        self.assertEqual(report.exit_code, 2)

    def test_git_oversized_blob_not_read(self):
        class Oversize(FakeGit):
            def blob_size(self, oid):
                return 1000001

            def blob(self, oid):
                raise RuntimeError("must not read")
        report = audit_git(Path("unused"), "base", Severity.HIGH, False, lambda root: Oversize())
        self.assertEqual(report.exit_code, 2)

    def test_advisory_runner_injection(self):
        evidence = {"dependencies": [{"name": "foo", "version": "1.2", "vulns": []}]}
        runner = FakeRunner(ProcessResult(0, json.dumps(evidence)))
        self.assertEqual(lookup_advisories({"foo": "1.2"}, "pins.txt", runner), [])
        module, args, inventory = runner.calls[0]
        self.assertEqual(module, "pip_audit")
        self.assertIn("--disable-pip", args)
        self.assertIn("--no-deps", args)
        self.assertEqual(inventory, "foo==1.2\n")

    def test_advisory_exit_mismatch(self):
        evidence = {"dependencies": [{"name": "foo", "version": "1.2", "vulns": []}]}
        with self.assertRaises(ValueError):
            lookup_advisories({"foo": "1.2"}, "pins.txt", FakeRunner(ProcessResult(1, json.dumps(evidence))))

    def test_application_inventory_injection(self):
        report = Report((), (), 1, Severity.HIGH)
        result = audit_inventory(report, Path("unused"), "pins.txt",
                                 lambda root, path: {"foo": "1.2"},
                                 lambda pins, path: [])
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(dict(result.engine_status)["pip-audit"], "completed")

    def test_provider_failure_is_incomplete(self):
        def fail(pins, path):
            raise EngineError("offline")
        report = Report((), (), 1, Severity.HIGH)
        result = audit_inventory(report, Path("unused"), "pins.txt",
                                 lambda root, path: {"foo": "1.2"}, fail)
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(dict(result.engine_status)["pip-audit"], "incomplete")
