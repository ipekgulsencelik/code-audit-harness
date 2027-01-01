"""Trusted policy integrity checks and evidence through public interfaces."""
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from codeaudit.application.audit import AuditRequest
from codeaudit.bootstrap import default_audit_service
from codeaudit.cli import main
from codeaudit.domain.module_graph import MAX_POLICY_BYTES
from codeaudit.infrastructure.graph_policy import PolicyPinMismatch, load_policy_evidence
from codeaudit.infrastructure.history import record


class GraphPolicyPinTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "target"
        self.root.mkdir()
        source = self.root / "src/app/a.py"
        source.parent.mkdir(parents=True)
        source.write_text("value = 1\n", encoding="utf-8")
        self.policy = self.root.parent / "trusted.json"
        self.raw = b'{"package":"app","source_root":"src"}'
        self.policy.write_bytes(self.raw)
        self.pin = sha256(self.raw).hexdigest()

    def audit_cli(self, *args: str) -> tuple[int, str]:
        output = StringIO()
        with redirect_stdout(output), redirect_stderr(StringIO()):
            result = main([str(self.root), "--graph-policy", str(self.policy), *args])
        return result, output.getvalue()

    def test_exact_bytes_verified_and_parsed(self) -> None:
        loaded = load_policy_evidence(self.policy, self.pin)
        self.assertEqual(loaded.sha256, self.pin)
        self.assertEqual(loaded.policy.package, "app")
        self.assertEqual(loaded.policy.source_root, "src")

    def test_whitespace_difference_rejected_before_parsing(self) -> None:
        self.policy.write_bytes(self.raw + b"\n")
        with patch("codeaudit.infrastructure.graph_policy.parse_policy") as parser:
            with self.assertRaises(PolicyPinMismatch):
                load_policy_evidence(self.policy, self.pin)
            parser.assert_not_called()

    def test_invalid_pins_rejected_without_opening(self) -> None:
        with patch.object(Path, "open") as stream:
            for value in ("", "0" * 63, "G" * 64, "A" * 64, self.pin + "\n"):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    load_policy_evidence(self.policy, value)
            stream.assert_not_called()

    def test_duplicate_fields_rejected_even_with_matching_pin(self) -> None:
        for raw in (b'{"package":"app","package":"other"}',
                    b'{"package":"app","forbidden":[{"from":"app","to":"x","to":"y"}]}'):
            self.policy.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                load_policy_evidence(self.policy, sha256(raw).hexdigest())

    def test_oversize_and_deep_policy_rejected(self) -> None:
        for raw in (b" " * (MAX_POLICY_BYTES + 1), b"[" * 2000 + b"]" * 2000):
            self.policy.write_bytes(raw)
            with self.assertRaises(ValueError):
                load_policy_evidence(self.policy, sha256(raw).hexdigest())

    def test_json_records_verified_and_unpinned_evidence(self) -> None:
        for options, expected in (((), False), (("--graph-policy-sha256", self.pin), True)):
            code, output = self.audit_cli("--format", "json", *options)
            report = json.loads(output)
            self.assertEqual(code, 0)
            self.assertEqual(report["graph_policy_sha256"], self.pin)
            self.assertIs(report["graph_policy_pin_verified"], expected)
            self.assertEqual(report["engine_status"]["module-graph"], "completed")

    def test_sarif_text_and_html_record_verified_evidence(self) -> None:
        html = self.root.parent / "report.html"
        code, output = self.audit_cli("--format", "sarif", "--graph-policy-sha256", self.pin,
                                      "--html-report", str(html))
        self.assertEqual(code, 0)
        properties = json.loads(output)["runs"][0]["properties"]
        self.assertEqual(properties["graphPolicySha256"], self.pin)
        self.assertIs(properties["graphPolicyPinVerified"], True)
        self.assertIn(self.pin, html.read_text(encoding="utf-8"))
        self.assertIn("Pin matched", html.read_text(encoding="utf-8"))
        code, output = self.audit_cli("--graph-policy-sha256", self.pin)
        self.assertEqual(code, 0)
        self.assertIn(self.pin, output)
        self.assertIn("pin matched", output)

    def test_mismatch_blocks_before_snapshot_and_omits_verified_evidence(self) -> None:
        self.policy.write_bytes(self.raw + b"\n")
        with patch("codeaudit.application.directory_audit.audit_snapshot") as snapshot:
            code, output = self.audit_cli("--format", "json", "--graph-policy-sha256", self.pin)
            snapshot.assert_not_called()
        report = json.loads(output)
        self.assertEqual(code, 2)
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["files_scanned"], 0)
        self.assertEqual(report["engine_status"]["module-graph"], "incomplete")
        self.assertIn("SHA-256 mismatch", report["errors"][0])
        self.assertNotIn("graph_policy_sha256", report)
        self.assertNotIn("graph_policy_pin_verified", report)

    def test_mismatch_blocks_optional_dependency_lookup(self) -> None:
        self.policy.write_bytes(self.raw + b"\n")
        with patch("codeaudit.infrastructure.dependency_audit_adapter.lookup_advisories") as lookup:
            code, output = self.audit_cli("--format", "json", "--graph-policy-sha256", self.pin,
                                          "--dependency-lock", "pins.txt")
            lookup.assert_not_called()
        report = json.loads(output)
        self.assertEqual(code, 2)
        self.assertEqual(report["engine_status"]["pip-audit"], "incomplete")
        self.assertEqual(len(report["errors"]), 1)
        self.assertIn("SHA-256 mismatch", report["errors"][0])

    def test_pin_does_not_override_blocking_findings(self) -> None:
        (self.root / "src/app/a.py").write_text("import app.missing\n", encoding="utf-8")
        code, output = self.audit_cli("--format", "json", "--graph-policy-sha256", self.pin)
        self.assertEqual(code, 1)
        self.assertTrue(json.loads(output)["graph_policy_pin_verified"])

    def test_cli_rejects_invalid_options(self) -> None:
        for args in (["--graph-policy-sha256", self.pin],
                     ["--graph-policy", str(self.policy), "--graph-policy-sha256", "bad"],
                     ["--graph-policy", str(self.policy), "--graph-policy-sha256", self.pin,
                      "--git-base", "HEAD"]):
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
                main([str(self.root), *args])
            self.assertEqual(error.exception.code, 2)

    def test_history_partitions_policy_versions_and_pin_status(self) -> None:
        service = default_audit_service()
        directory = self.root.parent / "history"
        request = AuditRequest(self.root, graph_policy=self.policy)
        first = service.execute(request)
        self.assertEqual(len(record(directory, request, first).recent), 1)
        self.policy.write_bytes(self.raw + b"\n")
        second = service.execute(request)
        self.assertEqual(len(record(directory, request, second).recent), 1)
        self.assertEqual(len(record(directory, request, second).recent), 2)
        pinned = AuditRequest(self.root, graph_policy=self.policy,
                              graph_policy_sha256=second.graph_policy_sha256)
        self.assertEqual(len(record(directory, pinned, service.execute(pinned)).recent), 1)
