"""Compare default AST throughput on trusted installed Python distributions.

Run PYTHONPATH=src python scripts/benchmark_projects.py packaging click python-dateutil
in a trusted environment. No installation, candidate imports or network calls.
Counts are observations without correctness labels. Timing excludes file I/O.
"""
import argparse
from collections import Counter
import hashlib
from importlib.metadata import Distribution, distribution
from io import BytesIO
import json
import tokenize
import platform
from statistics import median
from time import perf_counter

from codeaudit.domain.ast_rules import analyze_ast, default_strategies


def _load_sources(dist: Distribution, name: str) -> tuple[list[tuple[str, str]], str]:
    paths = sorted(p for p in dist.files or () if p.suffix == ".py")
    if not paths:
        raise ValueError(f"No recorded Python sources for {name}")
    digest = hashlib.sha256()
    sources = []
    for path in paths:
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("Expected package-relative source paths")
        raw = path.read_binary()
        digest.update(path.as_posix().encode() + b"\0" + hashlib.sha256(raw).digest())
        encoding, _ = tokenize.detect_encoding(BytesIO(raw).readline)
        sources.append((path.as_posix(), raw.decode(encoding)))
    return sources, digest.hexdigest()


def benchmark(name: str, repeats: int) -> dict[str, object]:
    if repeats < 1:
        raise ValueError("At least one timed pass required")
    dist = distribution(name)
    sources, source_digest = _load_sources(dist, name)
    strategies = default_strategies()

    def scan() -> Counter[str]:
        return Counter(item.rule for path, source in sources
                       for item in analyze_ast(source, path, strategies))

    baseline = scan()
    if baseline["PY001"]:
        raise ValueError(f"Incomplete parse for {name}")
    elapsed = []
    for _ in range(repeats):
        start = perf_counter()
        result = scan()
        elapsed.append(perf_counter() - start)
        if result != baseline:
            raise ValueError("Rule counts changed across passes")
    seconds = median(elapsed)
    lines = sum(len(source.splitlines()) for _, source in sources)
    return {
        "distribution": name, "version": dist.version, "sha256": source_digest,
        "files": len(sources), "physical_lines": lines, "rule_counts": dict(baseline),
        "median_ms": round(seconds * 1000, 3), "lines_per_second": round(lines / seconds),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("projects", nargs="+")
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    print(json.dumps({
        "python": platform.python_version(), "timed_passes": args.repeats,
        "projects": [benchmark(name, args.repeats) for name in args.projects],
    }, indent=2, sort_keys=True))
