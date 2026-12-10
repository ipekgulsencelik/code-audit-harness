"""Known bypasses of the built-in rules that are now detected, and safe variants."""
import unittest

from tests.harness_helpers import analyze


def rules(source, path="app.py"):
    return sorted(f.rule for f in analyze(source, path))


class DynamicLookupTest(unittest.TestCase):
    def test_getattr_shell(self):
        self.assertEqual(rules("import os\ngetattr(os, 'system')(cmd)"), ["SEC002"])

    def test_getattr_eval(self):
        self.assertEqual(rules("import builtins\ngetattr(builtins, 'eval')(code)"), ["SEC001"])

    def test_dunder_import(self):
        self.assertEqual(rules("__import__('os').system(cmd)"), ["SEC002"])
        self.assertEqual(rules("__import__('pickle').loads(data)"), ["SEC003"])

    def test_import_module(self):
        self.assertEqual(rules("import importlib\nimportlib.import_module('subprocess')"
                               ".run(cmd, shell=True)"), ["SEC002"])

    def test_dunder_import_returns_top_level_package(self):
        # __import__('os.path') returns os, so .system is os.system.
        self.assertEqual(rules("__import__('os.path').system(cmd)"), ["SEC002"])

    def test_safe_dynamic_lookups(self):
        self.assertEqual(rules("import os\ngetattr(os, 'getcwd')()"), [])
        self.assertEqual(rules("import os\ngetattr(os, name)(cmd)"), [])
        self.assertEqual(rules("__import__(name).system(cmd)"), [])
        self.assertEqual(rules("getattr(obj, 'system')(cmd)"), [])


class StarImportTest(unittest.TestCase):
    def test_subprocess_star(self):
        self.assertEqual(rules("from subprocess import *\nrun(cmd, shell=True)"), ["SEC002"])

    def test_os_star(self):
        self.assertEqual(rules("from os import *\nsystem(cmd)"), ["SEC002"])

    def test_yaml_star_loader(self):
        self.assertEqual(rules("from yaml import *\nload(data, Loader=Loader)"), ["SEC003"])

    def test_safe_star_use(self):
        self.assertEqual(rules("from subprocess import *\nrun(['ls'])"), [])

    def test_local_definition_wins(self):
        source = "from os import *\ndef system(cmd):\n    return cmd\nsystem(x)"
        self.assertEqual(rules(source), [])

    def test_explicit_import_wins(self):
        self.assertEqual(rules("from os import *\nfrom mylib import system\nsystem(x)"), [])

    def test_unknown_module_star(self):
        self.assertEqual(rules("from mylib import *\nsystem(x)\nrun(x, shell=True)"), [])


class SqlVariableTest(unittest.TestCase):
    def test_fstring_variable(self):
        source = "def f(cur, uid):\n    q = f'SELECT * FROM t WHERE id={uid}'\n    cur.execute(q)"
        self.assertEqual(rules(source), ["SEC006"])

    def test_concat_and_format_variables(self):
        self.assertEqual(rules("q = 'SELECT * FROM t WHERE id=' + uid\ncur.execute(q)"), ["SEC006"])
        self.assertEqual(rules("q = 'SELECT {}'.format(col)\ncur.executemany(q, rows)"), ["SEC006"])
        self.assertEqual(rules("q = 'DELETE FROM t WHERE id=%s' % uid\ncur.execute(q)"), ["SEC006"])

    def test_augmented_assignment(self):
        source = "q = 'SELECT * FROM t'\nq += ' WHERE name=' + name\ncur.execute(q)"
        self.assertEqual(rules(source), ["SEC006"])

    def test_safe_variables(self):
        self.assertEqual(rules("q = 'SELECT * FROM t WHERE id=?'\ncur.execute(q, (uid,))"), [])
        self.assertEqual(rules("q = 'SELECT * ' + 'FROM t'\ncur.execute(q)"), [])
        self.assertEqual(rules("q = f'SELECT * FROM t'\ncur.execute(q)"), [])
        self.assertEqual(rules("q = '{}'.format()\ncur.execute(q)"), [])

    def test_scope_is_local(self):
        source = ("q = f'SELECT {x}'\n"
                  "def f(cur, q):\n    cur.execute(q)\n")
        self.assertEqual(rules(source), [])

    def test_no_double_report_inline(self):
        self.assertEqual(rules("cur.execute(f'SELECT {x}')"), ["SEC006"])


class ExceptTupleTest(unittest.TestCase):
    def test_tuple_with_broad_exception(self):
        source = "try:\n    x()\nexcept (Exception, ValueError):\n    pass"
        self.assertEqual(rules(source), ["REL001"])

    def test_tuple_of_specific_exceptions(self):
        source = "try:\n    x()\nexcept (KeyError, ValueError):\n    pass"
        self.assertEqual(rules(source), [])

    def test_tuple_with_handling(self):
        source = "try:\n    x()\nexcept (Exception, ValueError):\n    log()"
        self.assertEqual(rules(source), [])


class EnvironmentSecretTest(unittest.TestCase):
    def test_environ_subscript(self):
        self.assertEqual(rules("import os\nos.environ['API_KEY'] = 'sk-live-123456789'"), ["SEC005"])

    def test_mapping_subscript(self):
        self.assertEqual(rules("settings['password'] = 'hunter2-real'"), ["SEC005"])

    def test_env_setters(self):
        self.assertEqual(rules("import os\nos.putenv('AUTH_TOKEN', 'abc123def456')"), ["SEC005"])
        self.assertEqual(rules("import os\nos.environ.setdefault('SECRET_KEY', 'q8w7e6r5t4')"), ["SEC005"])

    def test_safe_environment(self):
        self.assertEqual(rules("import os\nos.environ['API_KEY'] = 'changeme'"), [])
        self.assertEqual(rules("import os\nos.environ['API_KEY'] = value"), [])
        self.assertEqual(rules("import os\nos.environ['HOME'] = '/home/user'"), [])
        self.assertEqual(rules("import os\nos.environ.setdefault('TOKEN', os.urandom(8).hex())"), [])

    def test_value_not_in_report(self):
        found = analyze("import os\nos.environ['API_KEY'] = 'sk-live-123456789'", "app.py")
        self.assertNotIn("sk-live-123456789", repr(found))


if __name__ == "__main__":
    unittest.main()
