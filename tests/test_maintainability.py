"""Boundary cases for production-only design signals."""
import unittest

from codeaudit.domain.ast_rules import analyze_ast, default_strategies


def signals(source: str, path: str = "service.py", enabled: bool = True) -> list[tuple[str, int]]:
    return [(f.rule, f.line) for f in analyze_ast(source, path, default_strategies(enabled))
            if f.rule in {"SOL001", "SOL002", "DES003", "DEBT001"}]


SPLIT = """class Service:
    def read(self): return self.data
    def save(self): self.data = 1
    def send(self): return self.client
    async def close(self): await self.client.close()
"""


def nested(depth: int) -> str:
    return ("async def task():\n" + "".join("    " * i + "if ready:\n" for i in range(1, depth + 1))
            + "    " * (depth + 1) + "return 1\n")


class MaintainabilityTest(unittest.TestCase):
    def test_separate_groups_and_shared_bridge(self) -> None:
        self.assertEqual(signals(SPLIT), [("SOL001", 1)])
        self.assertFalse(signals(SPLIT + "    def bridge(self): return self.read(), self.send()\n"))

    def test_nested_methods_do_not_connect_groups(self) -> None:
        extra = "    def wrapper(self):\n        def inner(): return self.data, self.client\n"
        self.assertEqual(signals(SPLIT + extra), [("SOL001", 1)])

    def test_protocol_counts_distinct_public_methods(self) -> None:
        src = "class API(typing.Protocol[T]):\n" + "".join(
            f"    def method{i}(self): ...\n" for i in range(7))
        self.assertFalse(signals(src + "    def _private(self): ...\n    def method1(self): ..."))
        self.assertEqual(signals(src + "    async def more(self): ..."), [("SOL002", 1)])
        self.assertFalse(signals(src.replace("typing.Protocol[T]", "object") + "    def more(self): ..."))

    def test_nesting_threshold_and_elif(self) -> None:
        self.assertFalse(signals(nested(4)))
        self.assertEqual(signals(nested(5)), [("DES003", 1)])
        self.assertFalse(signals("def f():\n    if a: pass\n" + "    elif b: pass\n" * 6))

    def test_nested_function_has_its_own_depth(self) -> None:
        src = "def outer():\n" + "".join("    " + line for line in nested(5).splitlines(True))
        self.assertEqual(signals(src), [("DES003", 2)])

    def test_named_parameters_and_receivers(self) -> None:
        src = "class A:\n    def f(self, a, /, b, c, d, e, *, f, g, **extras): pass"
        self.assertFalse(signals(src))
        self.assertEqual(signals(src.replace("g,", "g, h,")), [("DEBT001", 2)])
        self.assertEqual(signals(src.replace("def f", "@staticmethod\n    def f")), [("DEBT001", 3)])
        self.assertEqual(signals("def f(self,a,b,c,d,e,f,g): pass"), [("DEBT001", 1)])

    def test_default_and_test_files(self) -> None:
        src = SPLIT + nested(5) + "def many(a,b,c,d,e,f,g,h): pass\n"
        self.assertFalse(signals(src, enabled=False))
        self.assertFalse(signals(src, "tests/test_sample.py"))
