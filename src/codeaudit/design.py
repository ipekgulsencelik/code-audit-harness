"""Compatibility exports for the original design checks."""
from .domain.design_rules import (
    LAYER_RANK, FRAMEWORKS, FUNCTIONS, SCOPE_BOUNDARIES, BRANCHES,
    local_nodes, complexity, layer, imports_in, constant_assertion, design_findings,
)

__all__ = [
    "LAYER_RANK", "FRAMEWORKS", "FUNCTIONS", "SCOPE_BOUNDARIES", "BRANCHES",
    "local_nodes", "complexity", "layer", "imports_in", "constant_assertion", "design_findings",
]
