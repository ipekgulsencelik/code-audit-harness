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
