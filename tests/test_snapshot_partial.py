"""Snapshot mode keeps blocking findings when some input cannot be read."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from codeaudit.application.snapshot_audit import EntrySource, SnapshotAuditOptions, audit_snapshot
from codeaudit.application.verification import EngineRegistry
from codeaudit.cli import main
from codeaudit.domain.limits import MAX_BYTES
from codeaudit.domain.models import Finding, Severity
from codeaudit.domain.module_graph import GraphPolicy
from codeaudit.domain.ports import AuditContext, EngineError, Snapshot, SourceError, SourceFile
from tests.harness_helpers import verify


class PartialSnapshotTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "project"
        (self.root / "src" / "app").mkdir(parents=True)
        (self.root / "src" / "app" / "a.py").write_text("eval(data)\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def link_outside_directory(self):
        outside = Path(self.tmp.name) / "outside"
        outside.mkdir()
        try:
            (self.root / "linked").symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest("Symbolic links unavailable")

    def test_symlink_keeps_blocking_finding(self):
        self.link_outside_directory()
        report = verify(self.root, Severity.HIGH, False, ())
        self.assertEqual(report.exit_code, 1)
        self.assertIn("SEC001", {f.rule for f in report.findings})
        self.assertTrue(any("linked: symbolic-link directory skipped" in e for e in report.errors))
        self.assertEqual(dict(report.engine_status)["builtin"], "incomplete")

    def test_oversized_file_keeps_blocking_finding(self):
        (self.root / "big.py").write_bytes(b"#" * (MAX_BYTES + 1))
        report = verify(self.root, Severity.HIGH, False, ())
        self.assertEqual(report.exit_code, 1)
        self.assertIn("SEC001", {f.rule for f in report.findings})
        self.assertTrue(any("big.py: file exceeds" in e for e in report.errors))

    def test_unreadable_input_without_blocking_finding_is_incomplete(self):
        (self.root / "src" / "app" / "a.py").write_text("x = 1\n", encoding="utf-8")
        self.link_outside_directory()
        report = verify(self.root, Severity.HIGH, False, ())
        self.assertEqual(report.exit_code, 2)
        self.assertEqual(report.files_scanned, 1)

    def test_graph_policy_cli_fails_and_marks_graph_incomplete(self):
        self.link_outside_directory()
        policy = self.root / "policy.json"
        policy.write_text('{"package":"app","source_root":"src"}', encoding="utf-8")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main([str(self.root), "--graph-policy", str(policy), "--format", "json"])
        document = json.loads(output.getvalue())
        self.assertEqual(result, 1)
        self.assertEqual(document["status"], "fail")
        self.assertIn("SEC001", {f["rule"] for f in document["findings"]})
        self.assertEqual(document["engine_status"]["module-graph"], "incomplete")

    def test_only_unreadable_input_is_incomplete(self):
        (self.root / "src" / "app" / "a.py").unlink()
        self.link_outside_directory()
        report = verify(self.root, Severity.HIGH, False, ())
        self.assertEqual(report.exit_code, 2)
        self.assertIn("linked: symbolic-link directory skipped", report.errors[0])


class SnapshotContractTest(unittest.TestCase):
    def setUp(self):
        self.root = Path("unused")
        self.engine = Mock()
        self.engine.name = "fake"
        self.engine.analyze.return_value = ()
        self.registry = EngineRegistry((self.engine,))
        self.policy = GraphPolicy("app", "src")
        self.source = SourceFile("src/app/a.py", b"value = 1")
        self.context = AuditContext(self.root, frozenset({self.source.path}))

    def test_construction_error_preserves_status_order_and_redacts_os_paths(self):
        for error, detail in ((EngineError("bounded snapshot unavailable"), "bounded snapshot unavailable"),
                              (EngineError(), "EngineError"),
                              (OSError("/private/host/path"), "OSError")):
            for policy in (None, self.policy):
                with self.subTest(error=error, policy=policy):
                    factory = Mock(side_effect=error)
                    options = SnapshotAuditOptions(severity=Severity.HIGH, require_tests=False,
                                                   engines=("fake", "fake"), design_checks=False, graph_policy=policy)
                    report = audit_snapshot(self.root, options, snapshot_factory=factory, registry=self.registry)
                    expected: tuple[tuple[str, str], ...] = (("builtin", "incomplete"), ("fake", "incomplete"))
                    if policy is not None:
                        expected += (("module-graph", "incomplete"),)
                    self.assertEqual(report.engine_status, expected)
                    self.assertEqual(report.errors, (f"Cannot build Python snapshot: {detail}",))
                    self.assertEqual(report.exit_code, 2)
                    self.assertEqual(report.files_scanned, 0)
                    self.assertEqual(report.scope, "python-snapshot")
        self.engine.analyze.assert_not_called()

    def test_context_exit_failure_returns_incomplete(self):
        @contextlib.contextmanager
        def factory(root):
            yield Snapshot(self.context, EntrySource((self.source,)))
            raise OSError("private cleanup details")

        finding = Finding("FAKE", Severity.HIGH, self.source.path, 1, "issue", "fix")
        self.engine.analyze.return_value = (finding,)
        options = SnapshotAuditOptions(severity=Severity.HIGH, require_tests=False,
                                       engines=("fake",), design_checks=False, graph_policy=self.policy)
        report = audit_snapshot(self.root, options, snapshot_factory=factory, registry=self.registry)
        self.assertEqual(report.exit_code, 2)
        self.assertEqual(report.findings, ())
        self.assertEqual(report.errors, ("Cannot build Python snapshot: OSError",))
        self.assertEqual(report.engine_status, (("builtin", "incomplete"), ("fake", "incomplete"),
                                               ("module-graph", "incomplete")))
        self.engine.analyze.assert_called_once_with(self.context)

    def test_partial_entries_preserve_independent_engine_findings(self):
        snapshot = Snapshot(self.context, EntrySource((self.source, SourceError("missing source"))))
        finding = Finding("FAKE", Severity.HIGH, self.source.path, 1, "issue", "fix")
        self.engine.analyze.return_value = (finding,)
        options = SnapshotAuditOptions(severity=Severity.HIGH, require_tests=False,
                                       engines=("fake",), design_checks=False, graph_policy=self.policy)
        report = audit_snapshot(self.root, options,
                                snapshot_factory=lambda root: contextlib.nullcontext(snapshot),
                                registry=self.registry)
        self.assertEqual(report.exit_code, 1)
        self.assertEqual(report.findings, (finding,))
        self.assertEqual(report.engine_status, (("builtin", "incomplete"), ("fake", "completed"),
                                               ("module-graph", "incomplete")))
        self.assertEqual(report.errors, ("missing source", "module-graph: source indexing or parsing failed."))

    def test_nondefault_options_and_explicit_empty_strategies(self):
        source = SourceFile(self.source.path, b"eval(value)")
        provider = Mock()
        provider.entries.return_value = (source,)
        snapshot = Snapshot(self.context, provider)
        factory = Mock(return_value=contextlib.nullcontext(snapshot))
        options = SnapshotAuditOptions(severity=Severity.LOW, require_tests=True,
                                       engines=("fake", "fake"), design_checks=True, graph_policy=self.policy)
        report = audit_snapshot(self.root, options, snapshot_factory=factory,
                                registry=self.registry, strategies=())
        self.assertEqual(report.fail_on, Severity.LOW)
        self.assertEqual([finding.rule for finding in report.findings], ["QA001"])
        self.assertEqual(report.engine_status, (("builtin", "completed"), ("fake", "completed"),
                                               ("module-graph", "completed")))
        factory.assert_called_once_with(self.root)
        provider.entries.assert_called_once_with()
        self.engine.analyze.assert_called_once_with(self.context)

    def test_unknown_engine_rejected_before_snapshot_creation(self):
        factory = Mock()
        options = SnapshotAuditOptions(severity=Severity.HIGH, require_tests=False,
                                       engines=("fake", "unknown"), design_checks=False, graph_policy=self.policy)
        with self.assertRaisesRegex(ValueError, "Unknown verification engine"):
            audit_snapshot(self.root, options, snapshot_factory=factory, registry=self.registry)
        factory.assert_not_called()
        self.engine.analyze.assert_not_called()


if __name__ == "__main__":
    unittest.main()
