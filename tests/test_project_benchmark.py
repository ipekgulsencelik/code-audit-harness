"""Exercise offline benchmarking without installing any fixture."""
from importlib.metadata import PackagePath
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from scripts.benchmark_projects import benchmark


class ProjectBenchmarkTest(unittest.TestCase):
    def test_warmup_excluded_and_source_never_imported(self) -> None:
        with TemporaryDirectory() as tmp, patch("scripts.benchmark_projects.distribution") as dist:
            path = Path(tmp) / "module.py"
            path.write_text("raise RuntimeError()\nassert x\n", encoding="utf-8")
            dist.return_value.files = [PackagePath("module.py"), PackagePath("data.txt")]
            dist.return_value.version = "1"
            with patch.object(PackagePath, "locate", return_value=path), patch(
                "scripts.benchmark_projects.perf_counter", side_effect=[0, 1, 2, 5, 6, 8]
            ):
                result = benchmark("fixture", 3)
            self.assertEqual(result["files"], 1)
            self.assertEqual(result["rule_counts"], {"REL002": 1})
            self.assertEqual(result["median_ms"], 2000)
            self.assertEqual(result["lines_per_second"], 1)

    def test_declared_encoding(self) -> None:
        with TemporaryDirectory() as tmp, patch("scripts.benchmark_projects.distribution") as dist:
            path = Path(tmp) / "latin.py"
            path.write_bytes(b"# coding: latin-1\nlabel = 'caf\xe9'\nassert label\n")
            dist.return_value.files = [PackagePath("latin.py")]
            with patch.object(PackagePath, "locate", return_value=path):
                result = benchmark("fixture", 1)
            self.assertEqual(result["rule_counts"], {"REL002": 1})
            self.assertEqual(result["physical_lines"], 3)

    def test_digest_uses_sorted_python_paths_and_raw_bytes(self) -> None:
        with patch("scripts.benchmark_projects.distribution") as dist:
            dist.return_value.files = [PackagePath("z.py"), PackagePath("data.txt"), PackagePath("a.py")]
            sources = {"a.py": b"x = 1\n", "z.py": b"# coding: latin-1\ny = 'caf\xe9'\n"}
            with patch.object(PackagePath, "read_binary", autospec=True,
                              side_effect=lambda path: sources[path.as_posix()]):
                result = benchmark("fixture", 1)
            self.assertEqual(result["files"], 2)
            self.assertEqual(result["sha256"], "249b9db70d6d1af97ae5e29ba0bab28538e134b370c61bf1e7eddd068ab5722c")

    def test_bad_inputs(self) -> None:
        with patch("scripts.benchmark_projects.distribution") as dist:
            for files in ([], [PackagePath("../outside.py")]):
                dist.return_value.files = files
                with self.assertRaises(ValueError):
                    benchmark("fixture", 1)
            with self.assertRaises(ValueError):
                benchmark("fixture", 0)
