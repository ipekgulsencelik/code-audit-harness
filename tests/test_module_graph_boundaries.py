"""Boundary cases for the static module graph."""
import unittest

from codeaudit.domain import module_graph as graph


class ModuleGraphBoundaryTests(unittest.TestCase):
    def test_edge_limit_applies_before_deduplication(self):
        edge = {"from": "pkg", "to": "external"}
        policy = graph.parse_policy({"package": "pkg", "forbidden": [edge] * 100})
        self.assertEqual(policy.forbidden, (("pkg", "external"),))
        with self.assertRaisesRegex(ValueError, "Invalid forbidden edges"):
            graph.parse_policy({"package": "pkg", "forbidden": [edge] * 101})

    def test_namespace_parents_exclude_files_outside_root(self):
        modules, packages = graph.index_modules(
            {"src/pkg/ns/a.py", "pkg/b.py", "src/pkg2/c.py", "src/pkg/ns/d.pyi"},
            graph.GraphPolicy("pkg", "src"),
        )
        self.assertEqual(modules, {"pkg.ns.a": "src/pkg/ns/a.py"})
        self.assertEqual(packages, {"pkg", "pkg.ns"})

    def test_relative_import_depth_in_package_initializer(self):
        findings = graph.analyze_graph(
            {"pkg/sub/__init__.py": b"from .. import item\nfrom ... import other\n",
             "pkg/item.py": b""},
            graph.GraphPolicy("pkg", ".", (("pkg.sub", "pkg.item"),)),
        )
        self.assertEqual([(f.line, f.rule) for f in findings], [(1, "ARC002"), (2, "MOD001")])

    def test_missing_local_module_can_also_violate_policy(self):
        findings = graph.analyze_graph(
            {"pkg/a.py": b"import pkg.missing\n"},
            graph.GraphPolicy("pkg", ".", (("pkg.a", "pkg.missing"),)),
        )
        self.assertEqual([f.rule for f in findings], ["ARC002", "MOD001"])

    def test_one_way_link_keeps_cycles_separate(self):
        edges = {"a": {"b"}, "b": {"a", "c"}, "c": {"d"}, "d": {"c"}, "e": {"e"}}
        self.assertEqual(graph.cyclic_components(edges), [("a", "b"), ("c", "d"), ("e",)])
