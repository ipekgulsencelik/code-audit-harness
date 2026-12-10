import unittest
from tests.harness_helpers import analyze


class RulesTest(unittest.TestCase):
    def rules(self, source, path="app.py"):
        return [f.rule for f in analyze(source, path)]

    def test_dynamic(self):
        self.assertEqual(self.rules("eval(x)\nexec(x)"), ["SEC001", "SEC001"])

    def test_alias(self):
        self.assertEqual(self.rules("from subprocess import run as launch\nlaunch(cmd, shell=True)"), ["SEC002"])

    def test_safe_subprocess(self):
        self.assertEqual(self.rules("import subprocess\nsubprocess.run(['echo','hi'], shell=False)"), [])

    def test_os(self):
        self.assertEqual(self.rules("import os as o\no.system(x)"), ["SEC002"])

    def test_pickle(self):
        self.assertEqual(self.rules("import pickle as p\np.loads(data)"), ["SEC003"])

    def test_tls(self):
        self.assertEqual(self.rules("import requests as r\nr.get(url, verify=False)"), ["SEC004"])

    def test_ssl(self):
        self.assertEqual(self.rules("import ssl\nssl._create_unverified_context()"), ["SEC004"])

    def test_secret_redaction(self):
        found = analyze("api_key = 'sensitive-string-123'", "app.py")
        self.assertEqual(found[0].rule, "SEC005")
        self.assertNotIn("sensitive-string-123", repr(found))

    def test_placeholder(self):
        self.assertEqual(self.rules("password='changeme'\napi_key = 'YOUR_API_KEY'"), [])

    def test_sql(self):
        self.assertEqual(self.rules('cursor.execute(f"SELECT * FROM x WHERE id={id}")'), ["SEC006"])

    def test_parameterized(self):
        self.assertEqual(self.rules('cursor.execute("SELECT * FROM x WHERE id=?", (id,))'), [])

    def test_exception(self):
        self.assertEqual(self.rules("try:\n    x()\nexcept Exception:\n    pass"), ["REL001"])

    def test_specific_exception(self):
        self.assertEqual(self.rules("try:\n    x()\nexcept ValueError:\n    pass"), [])

    def test_assert(self):
        self.assertEqual(self.rules("assert x"), ["REL002"])
        self.assertEqual(self.rules("assert x", "tests/test_x.py"), [])

    def test_syntax(self):
        self.assertEqual(self.rules("def ("), ["PY001"])
        self.assertEqual(self.rules("return 42"), ["PY001"])

    def test_deterministic(self):
        source = "eval(x); exec(x)\nassert x"
        self.assertEqual(analyze(source, "a.py"), analyze(source, "a.py"))
