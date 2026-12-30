"""Check the fixed developer mutation runner without running any audited project."""
from contextlib import redirect_stdout
from io import StringIO
import json
import subprocess
import unittest
from unittest.mock import patch

from scripts import mutation_review as runner


def snapshot(source: bytes) -> dict[str, bytes]:
    return {path: source if path == runner.TARGET else b"" for path in runner.FILES}


def result(**changes):
    return {"ids": ["test_a"], "failures": [], "errors": [], "target_errors": [], **changes}


class MutationReviewTest(unittest.TestCase):
    def test_chain_edits_are_independent_and_byte_aligned(self):
        source = "if 0 <= café < 9: pass\r\n".encode()
        sites = runner.plan(source)
        self.assertEqual([s.apply(source).decode() for s in sites],
                         ["if 0 < café < 9: pass\r\n", "if 0 <= café <= 9: pass\r\n"])

    def test_strings_comments_and_computed_gaps(self):
        source = b"# a == b\nx = 'a > b'\nif (a) < (b): pass\nif x != y: pass\n"
        site, = runner.plan(source)
        self.assertEqual(site.line, 4)
        self.assertEqual(site.apply(source), source.replace(b"!=", b"=="))
        with self.assertRaises(ValueError):
            site.apply(source.replace(b"!=", b">="))

    def test_bounds(self):
        for source in (b"pass", b"a == b\n" * (runner.LIMIT + 1)):
            with self.assertRaises(ValueError):
                runner.plan(source)

    def test_baseline_must_be_clean(self):
        for bad in (result(ids=[]), result(failures=["test_a"]), result(errors=["test_a"]),
                    result(target_errors=["test_a"])):
            with patch.object(runner, "run_suite", return_value=bad) as run:
                with self.assertRaises(ValueError):
                    runner.evaluate(snapshot(b"x > y"))
                run.assert_called_once()

    def test_changed_selection_is_incomplete(self):
        with patch.object(runner, "run_suite", side_effect=[result(), result(ids=["test_b"])]):
            with self.assertRaises(ValueError):
                runner.evaluate(snapshot(b"x > y"))

    def test_same_input_for_every_mutation(self):
        files = snapshot(b"x < y == z > w")
        outcomes = [result(), result(failures=["test_a"]), result(), result(target_errors=["test_a"])]
        with patch.object(runner, "run_suite", side_effect=outcomes) as run:
            report = runner.evaluate(files)
        self.assertEqual(report["score"], 2 / 3)
        self.assertEqual(report["survived"], 1)
        self.assertEqual([c.args[0][runner.TARGET] for c in run.call_args_list],
                         [b"x < y == z > w", b"x <= y == z > w", b"x < y != z > w", b"x < y == z >= w"])
        self.assertEqual(files[runner.TARGET], b"x < y == z > w")

    def test_infrastructure_error_is_not_a_kill(self):
        bad = result(errors=["test_a"], failures=["test_a"])
        with patch.object(runner, "run_suite", side_effect=[result(), bad]):
            report = runner.evaluate(snapshot(b"x == y"))
        self.assertEqual(report["error"], 1)
        self.assertEqual(report["killed"], 0)
        self.assertIsNone(report["score"])

    def test_timeout_is_not_a_score(self):
        with patch.object(runner, "evaluate", side_effect=subprocess.TimeoutExpired("worker", 10)):
            with redirect_stdout(StringIO()) as output:
                self.assertEqual(runner.main(), 2)
        self.assertIsNone(json.loads(output.getvalue())["score"])

    def test_real_worker_baseline_and_one_boundary(self):
        files = {path: (runner.ROOT / path).read_bytes() for path in runner.FILES}
        site = next(s for s in runner.plan(files[runner.TARGET]) if s.original == ">")
        with patch.object(runner, "plan", return_value=[site]):
            report = runner.evaluate(files)
        self.assertGreater(report["tests"], 0)
        self.assertEqual(report["killed"], 1)
        self.assertEqual(report["error"], 0)


class ExtendedMutationTest(unittest.TestCase):
    def variants(self, source, family):
        return [s.apply(source) for s in runner.plan(source, extended=True) if s.family == family]

    def test_arithmetic_one_edit_per_copy(self):
        source = b"count += 1\nx = a - b\ny = x * 2\nz = y / 3\n"
        self.assertEqual(self.variants(source, "arithmetic"), [
            source.replace(b"+=", b"-="), source.replace(b" - ", b" + "),
            source.replace(b"*", b"/"), source.replace(b"/", b"*")])

    def test_non_numeric_literals_and_comments(self):
        source = b"prefix = b'abc' + data\n# a + b\ns = 'ok' * 2\nx = value + 1"
        self.assertEqual(self.variants(source, "arithmetic"), [source.replace(b"value +", b"value -")])

    def test_boolean_chain_and_utf8_offsets(self):
        source = "ready = (été and valid\r\n         and enabled) or force".encode()
        self.assertEqual(self.variants(source, "logical"), [
            source.replace(b"and valid", b"or valid"),
            source.replace(b"and enabled", b"or enabled"),
            source.replace(b"or force", b"and force")])

    def test_multiline_guard_does_not_change_body(self):
        source = b"if (valid\r\n    or ready):\r\n    submit()\r\n"
        self.assertEqual(self.variants(source, "conditional"),
                         [b"if (not (valid\r\n    or ready)):\r\n    submit()\r\n"])

    def test_conditional_expression_and_elif(self):
        source = b"if a: pass\nelif b: x = 1 if enabled else 0"
        self.assertEqual(self.variants(source, "conditional"), [
            source.replace(b"if a", b"if not (a)"), source.replace(b"elif b", b"elif not (b)"),
            source.replace(b"if enabled", b"if not (enabled)")])

    def test_default_report_retains_legacy_shape(self):
        files = snapshot(b"if a < b and c: x += 1")
        with patch.object(runner, "run_suite", return_value=result()):
            old = runner.evaluate(files)
            new = runner.evaluate(files, extended=True)
        self.assertEqual(old["schema_version"], 1)
        self.assertNotIn("by_family", old)
        self.assertNotIn("family", old["mutations"][0])
        self.assertEqual(old["total"], 1)
        self.assertEqual(new["schema_version"], 2)
        self.assertEqual(new["total"], 4)
        self.assertEqual(new["by_family"]["comparison"]["score"], old["score"])

    def test_incomplete_family_invalidates_overall_score(self):
        outcomes = [result(), result(errors=["test_a"]), result(failures=["test_a"])]
        with patch.object(runner, "run_suite", side_effect=outcomes):
            report = runner.evaluate(snapshot(b"if sensitive_guard: x += 1"), extended=True)
        self.assertIsNone(report["score"])
        self.assertIsNone(report["by_family"]["conditional"]["score"])
        self.assertEqual(report["by_family"]["arithmetic"]["score"], 1)
        self.assertNotIn("sensitive_guard", json.dumps(report))

    def test_real_sites_are_distinct_and_parse(self):
        source = (runner.ROOT / runner.TARGET).read_bytes()
        variants = [site.apply(source) for site in runner.plan(source, extended=True)]
        self.assertEqual(len(variants), len(set(variants)))
        for variant in variants:
            compile(variant, runner.TARGET, "exec")

    def test_limit_applies_across_families(self):
        with self.assertRaises(ValueError):
            runner.plan(b"if a and b: x += 1\n" * 22, extended=True)


class CoreProfileTest(unittest.TestCase):
    def test_fixed_core_suites_run_in_isolation(self):
        for name, expected in (("budget", "review_budget.py"), ("verdict", "models.py")):
            with self.subTest(name=name):
                profile = runner.PROFILES[name]
                files = {path: (runner.ROOT / path).read_bytes() for path in profile.files}
                report = runner.evaluate(files, extended=True, name=name)
                self.assertEqual(report["target"], "src/codeaudit/domain/" + expected)
                self.assertGreater(report["total"], 0)
                self.assertEqual(report["killed"], report["total"])

    def test_arbitrary_target_rejected_before_execution(self):
        with patch.object(runner, "run_suite") as run:
            with self.assertRaises(KeyError):
                runner.evaluate({}, name="../custom.py")
            run.assert_not_called()


class ScopedPlanTest(unittest.TestCase):
    def test_only_named_function_is_mutated_with_original_offsets(self):
        source = b"def other(): return a > b\ndef target(): return a > b\n"
        site, = runner.plan(source, extended=True, function="target")
        self.assertEqual(site.line, 2)
        self.assertEqual(site.apply(source), b"def other(): return a > b\ndef target(): return a >= b\n")

    def test_missing_or_duplicate_definition_rejected(self):
        for source in (b"def f(): return a > b", b"def target(): return a > b\n" * 2):
            with self.assertRaises(ValueError):
                runner.plan(source, extended=True, function="target")


class MutationBoundaryTest(unittest.TestCase):
    def test_boolean_constants_excluded_on_either_side(self):
        source = b"left = True + x\nright = y * False\ncount += 1\n"
        site, = runner.plan(source, extended=True)
        self.assertEqual(site.apply(source), source.replace(b"+=", b"-="))

    def test_combined_families_accept_exact_site_limit(self):
        source = b"if a and b: x += 1\n" * 21 + b"x = a < b\n"
        sites = runner.plan(source, extended=True)
        self.assertEqual(len(sites), 64)
        self.assertEqual(sites[-1].family, "comparison")

    def test_target_error_in_baseline_stops_before_variants(self):
        with patch.object(runner, "run_suite", return_value=result(target_errors=["test_a"])) as run:
            with self.assertRaisesRegex(ValueError, "A passing baseline is required"):
                runner.evaluate(snapshot(b"x = a < b"))
            run.assert_called_once()

    def test_infrastructure_error_takes_precedence_over_detection(self):
        mixed = result(errors=["test_a"], failures=["test_a"], target_errors=["test_a"])
        with patch.object(runner, "run_suite", side_effect=[result(), mixed]):
            report = runner.evaluate(snapshot(b"if flag: pass"), extended=True)
        self.assertEqual(report["mutations"][0]["outcome"], "error")
        self.assertEqual(report["killed"], 0)
        self.assertIsNone(report["by_family"]["conditional"]["score"])
