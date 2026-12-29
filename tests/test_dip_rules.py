"""SOL010 concrete dependency construction review."""
import unittest

from codeaudit.domain.models import Severity
from tests.harness_helpers import analyze


class ConcreteDependencyTest(unittest.TestCase):
    def findings(self, source: str, path: str = "app/application/service.py",
                 enabled: bool = True):
        return [item for item in analyze(source, path, enabled) if item.rule == "SOL010"]

    def test_application_constructs_http_client(self):
        results = self.findings("import httpx\nclient = httpx.Client()\n")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].line, 2)
        self.assertEqual(results[0].severity, Severity.LOW)
        self.assertIn("composition root", results[0].remediation)

    def test_domain_constructs_database_connection(self):
        self.assertEqual(len(self.findings("import sqlite3\nconn = sqlite3.connect(':memory:')",
                                           path="app/domain/model.py")), 1)

    def test_module_alias(self):
        self.assertEqual(len(self.findings("import httpx as h\nh.AsyncClient()")), 1)

    def test_from_import_alias(self):
        self.assertEqual(len(self.findings("from requests import Session as S\nS()")), 1)

    def test_qualified_module_import(self):
        self.assertEqual(len(self.findings("import requests.sessions\nrequests.sessions.Session()")), 1)

    def test_local_import(self):
        self.assertEqual(len(self.findings("def use():\n    from psycopg import connect\n    return connect()")), 1)

    def test_known_factories(self):
        for module, factory in (("redis", "Redis"), ("sqlalchemy", "create_engine"),
                                ("boto3", "client"), ("boto3", "resource")):
            with self.subTest(module=module, factory=factory):
                self.assertEqual(len(self.findings(f"import {module}\n{module}.{factory}()")), 1)

    def test_injected_dependency_and_unrelated_calls(self):
        source = ("import httpx\n"
                  "def use(client):\n    return client.get('/health')\n"
                  "def factory():\n    return httpx.Timeout(5)\n")
        self.assertEqual(self.findings(source), [])

    def test_local_shadowing(self):
        source = ("import httpx as h\n"
                  "def use(h):\n    return h.Client()\n"
                  "def other():\n    h = factory()\n    return h.Client()\n")
        self.assertEqual(self.findings(source), [])

    def test_unresolved_names_relative_imports_and_stars(self):
        for source in ("httpx.Client()", "Client()", "from .httpx import Client\nClient()",
                       "from httpx import *\nClient()", "from other import Client\nClient()"):
            with self.subTest(source=source):
                self.assertEqual(self.findings(source), [])

    def test_outer_layers_and_composition_root_skipped(self):
        for path in ("app/infrastructure/client.py", "app/presentation/view.py",
                     "app/bootstrap.py", "service.py", "app/adapters/client.py"):
            with self.subTest(path=path):
                self.assertEqual(self.findings("import httpx\nhttpx.Client()", path=path), [])

    def test_opt_in_and_test_exclusion(self):
        source = "import httpx\nhttpx.Client()"
        self.assertEqual(self.findings(source, enabled=False), [])
        self.assertEqual(self.findings(source, path="app/application/test_client.py"), [])

    def test_source_never_executed(self):
        source = "raise RuntimeError('not executed')\nimport httpx\nhttpx.Client()"
        self.assertEqual(len(self.findings(source)), 1)
