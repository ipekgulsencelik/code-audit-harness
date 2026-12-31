"""Bundle integrity tests operate on data only; no source is executed."""
from dataclasses import replace
from typing import Any
import unittest

from codeaudit.application.bundle_integrity import matches_request, suite_digest, target_digest
from codeaudit.domain.isolated_bundle import MAX_BUNDLE_BYTES, MAX_BUNDLE_FILES, TargetBundle, TestSuiteBundle
from codeaudit.domain.isolated_tests import IsolatedTestRequest, MAX_TEST_CASES
from codeaudit.domain.limits import MAX_BYTES
from codeaudit.domain.ports import SourceFile
from codeaudit.domain.sandbox import SandboxPolicy

IMAGE = "docker.io/library/python@sha256:" + "a" * 64


class BundleIntegrityTest(unittest.TestCase):
    def target(self) -> TargetBundle:
        return TargetBundle((SourceFile("app/math.py", b"x = 1\n"), SourceFile("app/__init__.py", b"")))

    def suite(self) -> TestSuiteBundle:
        return TestSuiteBundle((SourceFile("test_math.py", b"# fixture"),),
                               ("test_math:case_one", "test_math:case_two"))

    def request(self) -> IsolatedTestRequest:
        return IsolatedTestRequest(SandboxPolicy(IMAGE), target_digest(self.target()),
                                   suite_digest(self.suite()), 2)

    def test_known_hash_vectors(self):
        files = (SourceFile("example.py", b"x = 1\n"),)
        self.assertEqual(target_digest(TargetBundle(files)),
                         "sha256:c346e612cf44c536a5bc56ac312e15dbb08ce1e36c7b7b4b9ffc63cc3eb12de4")
        self.assertEqual(suite_digest(TestSuiteBundle(files, ("test_math:case_one",))),
                         "sha256:b457be9d74ff509d438aab2800535054b1fdc2afe71e968cad463f1221cbc9ca")

    def test_order_independent(self):
        target = self.target()
        suite = replace(self.suite(), files=self.suite().files + (SourceFile("helpers.py", b""),))
        self.assertEqual(target_digest(target), target_digest(TargetBundle(target.files[::-1])))
        self.assertEqual(suite_digest(suite), suite_digest(replace(suite, files=suite.files[::-1], case_ids=suite.case_ids[::-1])))

    def test_path_and_content_changes_change_digest(self):
        original = self.target()
        for changed in (SourceFile("app/other.py", original.files[0].data),
                        SourceFile(original.files[0].path, b"x = 2\n"),
                        SourceFile(original.files[0].path, b"x = 1\r\n")):
            with self.subTest(changed=changed):
                self.assertNotEqual(target_digest(original),
                                    target_digest(TargetBundle((changed, original.files[1]))))

    def test_addition_and_removal_change_digest(self):
        target = self.target()
        self.assertNotEqual(target_digest(target), target_digest(TargetBundle(target.files[:1])))
        self.assertNotEqual(target_digest(target),
                            target_digest(TargetBundle(target.files + (SourceFile("extra.py", b""),))))

    def test_case_inventory_is_bound(self):
        suite = self.suite()
        self.assertNotEqual(suite_digest(suite), suite_digest(replace(suite, case_ids=("different",))))
        self.assertNotEqual(suite_digest(suite),
                            suite_digest(replace(suite, case_ids=("different", suite.case_ids[1]))))

    def test_request_binding(self):
        request = self.request()
        self.assertTrue(matches_request(request, self.target(), self.suite()))
        for changed in (replace(request, expected_cases=1),
                        replace(request, snapshot_digest="sha256:" + "b" * 64),
                        replace(request, suite_digest="sha256:" + "b" * 64)):
            self.assertFalse(matches_request(changed, self.target(), self.suite()))

    def test_invalid_paths(self):
        paths = ("../x.py", "/x.py", "a/../x.py", "a//x.py", "a/./x.py", "a\\x.py",
                 "C:/x.py", "a b.py", "x\n.py", "é.py", "x.txt", "a./x.py",
                 "a" * 81 + ".py", "/".join(("a" * 80,) * 4) + ".py")
        for path in paths:
            with self.subTest(path=path), self.assertRaises(ValueError):
                TargetBundle((SourceFile(path, b""),))

    def test_duplicate_and_conflicting_paths(self):
        for first, second in (("x.py", "x.py"), ("X.py", "x.py"),
                              ("a.py", "a.py/x.py"), ("a.py/x.py", "a.py"),
                              ("A/x.py", "a/y.py")):
            with self.subTest(first=first, second=second), self.assertRaises(ValueError):
                TargetBundle((SourceFile(first, b""), SourceFile(second, b"")))

    def test_file_limits(self):
        with self.assertRaises(ValueError):
            TargetBundle(())
        with self.assertRaises(ValueError):
            TargetBundle((SourceFile("x.py", b""),) * (MAX_BUNDLE_FILES + 1))
        with self.assertRaises(ValueError):
            TargetBundle((SourceFile("x.py", b"x" * (MAX_BYTES + 1)),))
        block = b"x" * MAX_BYTES
        with self.assertRaises(ValueError):
            TargetBundle(tuple(SourceFile(f"f{index}.py", block) for index in range(33)))

    def test_exact_file_count_limit(self):
        files = tuple(SourceFile(f"f{index}.py", b"") for index in range(MAX_BUNDLE_FILES))
        self.assertEqual(TargetBundle(files).files, files)
        with self.assertRaisesRegex(ValueError, "Invalid bundle file inventory"):
            TargetBundle(files + (SourceFile("extra.py", b""),))

    def test_exact_aggregate_byte_limit(self):
        block = b"x" * MAX_BYTES
        complete, remainder = divmod(MAX_BUNDLE_BYTES, MAX_BYTES)
        files = tuple(SourceFile(f"f{index}.py", block) for index in range(complete))
        if remainder:
            files += (SourceFile("tail.py", b"x" * remainder),)
        self.assertEqual(TargetBundle(files).files, files)
        with self.assertRaisesRegex(ValueError, "Bundle byte limit exceeded"):
            TargetBundle(files + (SourceFile("extra.py", b"x"),))

    def test_nested_directory_registration_and_conflict_diagnostics(self):
        shared = (SourceFile("Pkg/Sub/a.py", b""), SourceFile("Pkg/Sub/b.py", b""),
                  SourceFile("Pkg/Other/c.py", b""))
        self.assertEqual(TargetBundle(shared).files, shared)
        cases = (
            ("Pkg/Sub/a.py", "Pkg/sub/b.py", "Conflicting bundle directory"),
            ("Pkg.py", "Pkg.py/sub/a.py", "Conflicting bundle directory"),
            ("Pkg.py/sub/a.py", "Pkg.py", "Duplicate or conflicting bundle path"),
            ("Pkg/Sub/a.py", "pkg/sub/A.py", "Duplicate or conflicting bundle path"),
        )
        for first, second, message in cases:
            with self.subTest(first=first, second=second), self.assertRaisesRegex(ValueError, message):
                TargetBundle((SourceFile(first, b""), SourceFile(second, b"")))

    def test_requires_immutable_exact_types(self):
        mutable_data: Any = bytearray(b"x")
        invalid: tuple[Any, ...] = ([SourceFile("x.py", b"")], (None,),
                                    (SourceFile("x.py", mutable_data),))
        for files in invalid:
            with self.subTest(files=files), self.assertRaises(ValueError):
                TargetBundle(files)

    def test_invalid_case_inventory(self):
        cases: tuple[Any, ...] = ((), ("same", "same"), ("",), ("a/b",), ("a\n",),
                                  ("a" * 241,), (True,), ["case"], ("case",) * (MAX_TEST_CASES + 1))
        for ids in cases:
            with self.subTest(ids_type=type(ids)), self.assertRaises(ValueError):
                TestSuiteBundle(self.suite().files, ids)

    def test_bundle_types_not_interchangeable(self):
        wrong: Any = self.suite()
        with self.assertRaises(ValueError):
            target_digest(wrong)
        wrong = self.target()
        with self.assertRaises(ValueError):
            suite_digest(wrong)
        self.assertFalse(matches_request(self.request(), wrong, wrong))
