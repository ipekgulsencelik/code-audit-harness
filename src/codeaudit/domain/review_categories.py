"""Exact design review categories shared by reporting views.

These categories are observed signals, not estimates of remediation cost.
"""

REVIEW_CATEGORIES = (
    ("Architecture", ("ARC001", "ARC002", "ARC003")),
    ("Complexity and maintainability", ("DES001", "DES002", "DES003")),
    ("Parameter design", ("DEBT001",)),
    ("SOLID", ("SOL001", "SOL002", "SOL003", "SOL004", "SOL005",
               "SOL006", "SOL007", "SOL008", "SOL009", "SOL010")),
)
REVIEW_RULES = frozenset(rule for _, rules in REVIEW_CATEGORIES for rule in rules)
