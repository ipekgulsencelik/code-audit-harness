"""Observed direct local module coupling; no runtime import resolution."""
from pathlib import PurePosixPath
from typing import Mapping

from .models import Finding, Severity

MIN_FAN_OUT = 8


def fan_out_findings(
    graph: Mapping[str, set[str]], modules: Mapping[str, str],
) -> list[Finding]:
    """INT004: at least eight distinct outgoing explicit local module edges."""
    findings = []
    for module, targets in sorted(graph.items()):
        path = modules[module]
        name = PurePosixPath(path).name
        if name == "__init__.py" or name.startswith("test_") or name.endswith("_test.py"):
            continue
        count = len(targets)
        if count >= MIN_FAN_OUT:
            findings.append(Finding(
                "INT004", Severity.LOW, path, 1,
                "Module has high direct local import fan-out.",
                f"{count} distinct local module dependencies. Review coupling and "
                "whether independent responsibilities can be separated or mediated by a port.",
            ))
    return findings
