# Rule catalog

All rules are static. Rule IDs and severities are stable, so they are safe to
reference in CI policies and SARIF tooling. Every finding carries a rule ID,
severity, relative path, line, message and remediation. Source lines and
credential values are never copied into a finding.

Findings with the same rule, file and line are reported once. Import aliases
(`import subprocess as sp`, `from os import system`) are resolved in
lexical scopes, including nested functions, classes, lambdas and
comprehensions. Local parameters and non-import bindings shadow inherited
aliases; class namespaces are not enclosing function scopes. Default
arguments and the first comprehension iterable use the surrounding scope.
Literal dynamic lookups also resolve aliased import functions.

This is a flow-insensitive approximation, not a Python interpreter or
control-flow analysis. Explicit imports take precedence over other bindings
in the same scope; multiple imports of one name use the last traversed
import. Global/nonlocal declarations, assignment expressions in
comprehensions, class body evaluation order, type-parameter scopes,
reassignment, conditional imports and indirect calls are not fully modeled.
Unresolved bare names may still be matched by a rule. Star imports bind only
known risky public names and yield to explicit imports and local bindings.
Both false positives and false negatives remain possible.

## Built-in rules (always on)

| ID | Severity | Detects | Known blind spots |
| --- | --- | --- | --- |
| SEC001 | high | Calls to `eval` / `exec` (including `builtins.eval`, `getattr(builtins, "eval")(...)` and `__import__("builtins").eval(...)`) | A lookup name held in a variable, a looked-up function stored and called later, `compile` + indirect execution |
| SEC002 | high | `os.system`, `os.popen`, `subprocess.getoutput`, `subprocess.getstatusoutput`, `asyncio.create_subprocess_shell`; `subprocess.run/Popen/call/check_call/check_output` with a truthy literal `shell` | `shell` passed through a variable or `**kwargs`; a looked-up function stored in a variable and called later |
| SEC003 | high | `pickle`/`_pickle`/`cPickle`/`dill`/`cloudpickle` load functions and Unpicklers, `marshal.load(s)`, `shelve.open`, `jsonpickle.decode`, `pandas.read_pickle`, `yaml.unsafe_load(_all)`, `yaml.full_load(_all)`, `yaml.load(_all)` with `Loader`, `UnsafeLoader`, `FullLoader` or their C variants | A loader passed through a variable; `torch.load` and other framework loaders |
| SEC004 | high | `verify` set to a falsy literal (not `None`) on `requests.*`/`httpx.*` or on session/client calls (`get`, `post`, `request`, `send`, `Session`, `Client`, …); `ssl._create_unverified_context()`; `x.check_hostname = False`; `x.verify_mode = ssl.CERT_NONE`; `x.verify = False` | Verification disabled through environment variables or config objects |
| SEC005 | high | String literal of 6+ characters assigned to a credential-like name (`password`, `passwd`, `api_key`, `token`, `access_token`, `secret`, `secret_key`, `client_secret`, `private_key`). Covers assignments, annotated and tuple assignments, keyword arguments, string dict keys, string subscript targets (`os.environ["API_KEY"] = ...`), `os.putenv` / `os.environ.setdefault` and camelCase names | Secrets under unrelated names or computed keys, in comments, or encoded/concatenated |
| SEC006 | high | `execute` / `executemany` / `executescript` whose first argument is an f-string, `+` or `%` expression, or `.format()` call; or a local variable that the same function (or module level) assigns such an expression with a non-literal part (`q = f"... {x}"`, `q += " AND " + name`) | Queries built in another function, passed in as a parameter, or copied through a second variable; ORMs' raw-SQL helpers |
| REL001 | medium | Bare `except:` or `except Exception/BaseException:` (also inside a tuple such as `except (Exception, ValueError):`) whose body is only `pass` or `...` | Bodies that only `continue` or `return` |
| REL002 | medium | `assert` outside a test file (`test_*.py`, `*_test.py`); asserts are stripped under `python -O` | Test helpers and `conftest.py` are not recognized as test files |
| PY001 | high | Syntax errors from the parser or compiler | — |
| QA001 | high | No test file found (only with `--require-tests`) | Presence check only: an empty test file satisfies it |

Values that are clearly placeholders are not reported by SEC005: for example
`changeme`, `example`, `test`, `xxxxxx`, `<token>`, `${VAR}`, or values
starting with a placeholder word and a separator (`test-key`,
`your_api_key`).

## Design and test-quality rules (`--design-checks`)

These are review signals based on syntax and conventional names. They do not
prove SOLID compliance or test adequacy.

| ID | Severity | Detects |
| --- | --- | --- |
| ARC001 | high | A module under a `domain` or `application` directory imports an outer conventional layer (`infrastructure`, `presentation`, `adapters`, `api`), or a `domain` module imports a framework (`fastapi`, `django`, `flask`, `sqlalchemy`, `requests`, `httpx`, `redis`, `psycopg`, `boto3`) |
| DES001 | medium | Estimated cyclomatic complexity above 10 (nested functions are counted separately) |
| DES002 | medium | Function longer than 80 source lines |
| DES003 | medium | More than four nested control blocks in one function |
| DEBT001 | low | More than seven named parameters, including positional-only and keyword-only arguments |
| SOL001 | low | At least two disconnected groups of two or more public methods using separate sets of self members |
| SOL002 | low | A directly declared Protocol with more than seven distinct public method names |
| SOL003 | low | Direct same-module override introduces required keyword-only parameters not required by the base method |
| SOL004 | low | Direct same-module override removes positional argument capacity, including removal of variadic positional acceptance |
| SOL005 | low | Direct same-module override loses accepted keyword argument names or variadic keyword acceptance |
| SOL006 | low | Direct same-module override increases required positional-only arity, or increases both required positional and total arity |
| SOL007 | low | Direct local override narrows recognized builtin input annotations on matched parameters |
| SOL008 | low | Direct local override has a recognized builtin return annotation incompatible with the base return contract |
| SOL009 | low | One uniform `if`/`elif` chain explicitly dispatches on at least three distinct simple type names for one subject |
| SOL010 | low | A conventional inner layer directly calls an explicitly imported, recognized infrastructure client constructor or factory |
| INT001 | medium | First statement after a direct return, raise, break or continue in the same statement suite |
| INT002 | low | Consecutive local function or loop body assignments of literal constants to the same simple local name |
| INT003 | medium | Direct list, dict, set or corresponding comprehension used as a function or lambda default argument |
| TST001 | medium | Always-true assertion in a test (`assert True`, `assert 1 == 1`, `assertTrue(True)`, `assertEqual(1, 1)`) |
| TST002 | high | Test function whose body is only `pass`, docstrings, constants or literal returns |
| TST003 | medium | A recognized assertion method appears alone or directly as the condition of a Python assert |
| TST004 | medium | Discarded exception context or a terminal try block that may silently succeed |
| TST005 | medium | Direct equality, identity or inclusive-order assertion comparing the same name or dotted attribute chain |
| TST006 | medium | Assertions confined to a final top-level conditional with no alternate branch after simple setup |
| TST007 | medium | A simple top-level early-return guard may bypass later direct checks after local setup |
| TST008 | medium | Direct checks in a simple test try are protected by a silent explicit AssertionError handler |
| TST009 | medium | Positive truth check of a guaranteed nonempty container literal rather than its contents |
| TST010 | medium | Direct Boolean truth check can be satisfied by a truthy OR or falsey AND literal operand |

TST003 runs under `--design-checks` inside sync or async `test_*` functions
in recognized test files. Examples include `sender.assert_called_once`,
`assert client.send.assert_awaited` and `self.assertEqual`. A bound method
can be truthy even when the expected call never happened. Invoke the method
with its intended arguments. For example, use `sender.assert_called_once()`.

The rule recognizes selected unittest methods directly on `self` and mock
assertion names on a simple name or attribute chain. It does not resolve
receiver types. Custom attributes sharing these names may produce false
positives. Calls, callbacks, assigned references and computed receivers are
outside this check. A clean result cannot prove that a test covers its target.

TST004 uses the same opt-in test scope. It flags discarded calls to
`pytest.raises`, `self.assertRaises` and `self.assertRaisesRegex` with
context-manager arguments. Passing a callable, using a context manager
or saving the result does not trigger this check.

It also checks a final top-level `try` with one standalone call or awaited
call and one typed handler containing only assertions, selected unittest
checks, pass or an empty return. There must be no else or finally clause.
Direct literal-false assertions (including empty collection literals and
negated truthy constants) and literal failures in `self.assertTrue` or
`self.assertFalse` (positional or named `expr`) are excluded, like explicit
`self.fail()` calls.
If the operation returns normally, the handler checks never run. For example,
replace a final `try: parse(data)` / `except ValueError: pass` with

```python
with pytest.raises(ValueError):
    parse(data)
```

Calls are matched by syntax. Aliases and more complex control flow can be
missed. Tests that intentionally accept both outcomes may be flagged.
Review intent before changing the test.

TST005 uses the same opt-in test scope. It reviews direct assertions such as
`assert result == result`, `assert obj.state is obj.state`, and
`assert count >= count`. It also recognizes direct calls to `self.assertEqual`,
`self.assertIs`, `self.assertGreaterEqual`, `self.assertLessEqual` and the
`self` methods `assertListEqual`, `assertTupleEqual`, `assertDictEqual`,
`assertSetEqual`, `assertSequenceEqual`, `assertCountEqual` and
`assertMultiLineEqual` with two positional operands. For `self.assertTrue`,
the comparison can be positional or supplied as `expr`. For example,
`self.assertTrue(expr=result.id == result.id)` is flagged.
Binary keyword operands, unpacking and extra options such as `seq_type`
are excluded.
An optional positional or keyword `msg` is supported. Prefer an independent
expected value, for example `assert result == expected`.

This is a syntactic review signal, not a claim that every match always passes:
custom comparison methods, non-reflexive values (such as NaN), dynamic
attributes and intentional reflexivity tests can make these assertions meaningful.
Calls, subscripts, chained or compound comparisons, literal-only checks
(covered separately by TST001), strict comparisons and inequality are outside
TST005. Aliases, custom assertion methods and equivalent but differently written
references are not resolved. Review intent before changing a flagged test.

TST006 uses the same opt-in test scope. It flags a final top-level `if`
with no `else` or `elif`, preceded only by string literals or simple local
assignments, when its body consists of direct non-literal assertions or
recognized unittest/mock assertion calls. The guard must be a simple name,
dotted attribute, negation of either, a single comparison of such references
or literals, or a false literal. For example:

```python
def test_total():
    result = calculate()
    if result:
        assert result.amount == 42
```

If `result` is false, the assertion may never execute. If a result is required,
assert that separately, then assert its amount without the conditional. If
both outcomes are valid, test the expected behavior for each instead.

Prior standalone calls, control flow, recognized checks in setup expressions,
alternate branches, unconditional true literal guards, computed guards,
explicit literal failure assertions and direct opposite-condition checks
(using bare assertions or `self.assertTrue`/`self.assertFalse` in recognized
forms) are excluded, including direct ordered pairs such as `<` / `>=`
and `>` / `<=` with the same operands. This is a syntactic exclusion, not
proof about custom ordering behavior or non-reflexive values. The rule does
not infer types, values, call behavior or general path coverage. Valid conditional contracts and checks hidden inside setup calls
may still produce findings; more complex skipped checks may be missed.

TST007 uses the same opt-in test scope. It checks the first non-setup
statement for a top-level `if` with no alternate branch and a body containing
only `return` or `return None`. The guard must be a simple reference,
negated reference, direct comparison, or a recognized truthy literal; known
false literals are excluded. The remaining statements must consist of simple
local setup and at least one direct recognized assertion (including selected
unittest or mock checks, and named `expr` truth checks). For example:

```python
def test_total():
    result = calculate()
    if result is None:
        return
    assert result.amount == 42
```

Require a result with `assert result is not None` before checking its amount,
or verify the expected alternative result. Use an explicit test-framework skip
if the test genuinely cannot execute. A sole direct assertion immediately after
the guard that repeats the same condition is excluded, including supported
unittest comparison forms and opposite truth checks: it may implement a valid
early-success/failure contract. A preceding check, standalone helper call,
compound control flow, explicit skip, non-None return, and an unconditional
return are outside TST007.

This is a review signal, not path-coverage proof: intentional conditional
contracts, dynamic comparisons and hidden setup-call checks can affect intent;
more complex control flow and unrecognized assertion forms may be missed.

TST008 uses the same opt-in test scope. It reviews each top-level
`try` in a test where the body consists only of simple local setup and direct
recognized checks, with at least one such check. Supported checks include
nontrivial bare asserts (and literal failure asserts), selected unittest
and mock checks, and explicit literal failures in unary unittest truth
checks. The sole handler must catch `AssertionError` or
`builtins.AssertionError` directly and contain only `pass`, `...`, `return`
or `return None`. The try must have no else or finally clause.

```python
def test_total():
    result = calculate()
    try:
        assert result.amount == 42
    except AssertionError:
        pass
```

A wrong amount may cause this test to pass. Let the assertion failure
propagate instead. If an operation is actually expected to raise, verify it
using `pytest.raises` or `self.assertRaises`. TST008 reports once at the
handler line even when several assertions are protected by it. Broader catches
(some are already reviewed by REL001), tuple handlers, nested try statements,
ordinary calls expected to raise, re-raises, explicit skips, and more complex
handlers are outside its scope. The rule does not resolve exception or receiver
types, aliases, or test intent; an intentionally caught assertion failure
can be valid, and more complex suppression can be missed.

TST009 uses the same opt-in test scope. It checks bare `assert`
statements and direct conventional `self.assertTrue` calls (one positional
operand with optional positional or keyword message, or named `expr` with
optional `msg`). The checked expression must be a tuple, list, set or
dictionary literal with at least one explicit non-starred element or explicit
key. For example:

```python
def test_total():
    result = calculate()
    assert (result.amount == 42, "unexpected amount")
```

If the tuple is constructed successfully, it is truthy regardless of the
comparison result. Write `assert result.amount == 42, "unexpected amount"`
instead. Mixed unpacking with an explicit element or key is also covered;
unpack-only containers may be empty and are excluded. Empty containers,
comprehensions, constructors, variables, comparisons, negations and
`assertFalse` are outside this rule. It does not duplicate TST001's constant
scalar assertions or infer types or evaluate elements. Element evaluation can
still raise, and deliberate checks of container construction or custom
assertion methods can be valid; review intent before changing a test.

TST010 uses the same opt-in test scope. It reviews direct `assert`
statements and conventional `self.assertTrue` / `self.assertFalse` calls
with the same positional and named operand forms as TST009. For an expected
true result it checks a top-level `or` with at least one recognized truthy
literal; for an expected false result it checks a top-level `and` with
at least one recognized falsey literal. A single outer `not` reverses the
expected truth. Direct literal operands may appear in any position.
Recognized literals include scalar constants, immediate negations of scalar
constants, empty collection literals and guaranteed nonempty collection
literals as described for TST009.

```python
def test_total():
    result = calculate()
    assert result.amount == 42 or "unexpected amount"
```

The nonempty string can satisfy the assertion even when the comparison fails.
Use `assert result.amount == 42, "unexpected amount"` to supply a diagnostic
message without changing the condition. Similarly,
`self.assertFalse(result.error and False)` can pass without verifying that
`result.error` is false. Remove the masking literal. A direct assertion of a
scalar or container is handled independently by TST001 or TST009 where
applicable. Opposite-polarity expressions (for example `condition or False`
for a positive check), meaningful alternatives with no recognized masking
literal, deeper Boolean expressions, multiple outer negations, comparisons
of Boolean results, constructors and aliases are excluded. The analysis is
syntactic: operand evaluation may raise or have side effects, custom
truthiness may change between evaluations, and custom assertion methods or
intentional tests can have different semantics. Review intent before changing
the test; this is not a guarantee of runtime success.

The maintainability checks skip recognized test files. DES003 counts
if, loops, with, try and match blocks, including async forms. An elif chain
shares one depth. Nested definitions start a new scope. DEBT001 excludes
variadic arguments and a leading self or cls on direct methods unless marked
with a bare @staticmethod. Check whether related inputs change together.
A long signature alone cannot estimate the cost of maintenance.

SOL001 prompts a single-responsibility review. It links undecorated public
methods with a self receiver by direct self attribute names and references
to each other. Private helpers, aliases, decorators and dynamic access can
hide relationships. A shared logger can also connect unrelated methods.
SOL002 prompts an interface-segregation review for Protocol, typing.Protocol
and typing_extensions.Protocol, including generic forms. It does not resolve
aliases, inheritance or actual client usage. Check callers before splitting
a class or interface. The names alone cannot establish the imported type.

SOL003 prompts a Liskov-substitution review. It compares unique direct public
instance methods with a conventional self receiver in unique undecorated
top-level classes with one earlier plain-name local base. It skips decorated
methods, class keywords, multiple inheritance, duplicate definitions and
sync/async mismatches. An optional keyword-only parameter made required is
also flagged. It does not resolve imports, rebinding, indirect inheritance,
other signature changes (except SOL004–SOL008) or behavior. Review actual callers and type checks.

SOL004 uses the same scope restrictions. It compares the maximum number
of positional arguments (excluding the receiver), treating a variadic
positional argument as unbounded. It flags a decrease, including loss of
variadic positional acceptance; additional keyword arguments do not
restore positional capacity. It does not analyze minimum arity, keyword
renames, types, defaults or behavior.

SOL005 uses the same scope restrictions and checks accepted keyword names:
explicit positional-or-keyword and keyword-only parameters, excluding the
receiver. Loss of an accepted name or of variadic keyword acceptance is
flagged unless the override has a variadic keyword parameter. Positional-only
names are not counted; variadic positional arguments do not accept keywords.
This is a capacity signal only, not a full call-binding analysis: collisions,
required positional arguments, type changes and behavior remain out of scope.
SOL006 compares required positional-only, required positional and total
required argument counts, excluding the bound receiver and accounting for
defaults. It flags an increase in required positional-only arguments or an
increase in both required positional and total arguments. This avoids
flagging a required keyword-only parameter merely becoming positional-or-keyword.
Variadic arguments are never required. The rule does not exhaustively bind
calls and can miss incompatible changes with unchanged or reduced counts.
SOL007 checks parameter contravariance using a small explicit model of bare
builtin annotations: object, str, bytes, bool, int, float, complex and literal
None. It accounts for the conventional numeric tower and object as a wider
input. It compares explicit positional parameters only when their names and
kinds match in order, and keyword-only parameters by name. Receivers and
variadic annotations are excluded. Unrecognized, missing, string, generic,
union and qualified annotations are skipped. Bare names may be shadowed;
no binding or type inference is performed. This is not a replacement for
mypy or behavioral tests.
SOL008 uses the same recognized annotation model as SOL007 in the reverse
variance direction: the base return annotation must accept the subtype's
return annotation. Narrower compatible return types are allowed, including
numeric-tower compatibility. Missing and unrecognized annotations are skipped.
It does not inspect returned expressions, infer types, resolve shadowed names
or validate runtime values. Only same-kind direct methods are compared.
An override can trigger multiple SOL003–SOL008 findings. None proves full
substitutability.

SOL009 prompts an Open/Closed review when an entire if/elif chain uses
bare `isinstance(subject, Type)` calls for the same simple subject name and
at least three distinct simple type names. A final else is allowed. Each
chain is reported once at its head; separate nested if statements are not
combined. Mixed conditions, qualified names, tuple types and match statements
are outside the rule. Names and shadowing are not resolved. Type dispatch
can be appropriate for closed sets, parsers and boundary adapters; this
finding is an invitation to review extension costs, not proof of a violation.

SOL010 prompts a Dependency Inversion review. In conventional domain or
application paths, it detects direct calls to requests.Session (including
requests.sessions.Session), httpx.Client/AsyncClient, sqlite3.connect,
psycopg.connect, sqlalchemy.create_engine, redis.Redis and boto3.client/resource.
It reuses lexical absolute-import alias indexing; unresolved names, relative
imports, star imports and indirect factories are not matched. Calls in module
bodies, defaults and nested scopes can be reported. Same-scope reassignment
and other alias-index limitations still apply. Outer layers, composition
roots outside inner paths and recognized tests are skipped. Review whether
a port or factory should be injected. This is not a complete DIP check:
legitimate factories in inner paths and alternative architecture conventions
can produce false positives. The existing ARC001/ARC002 gates are unchanged.

INT001 is a bounded control-flow signal. It reports the first unreachable
sibling after a direct unconditional terminator in a module, function,
branch, loop, exception handler, match case or finally suite. Each suite
is independent; nested suites may also have their own finding. It does not
infer conditions, exceptional edges, calls that never return or termination
of compound statements. Recognized test files are skipped. It runs only
with `--design-checks`, with no model, network or target execution.

INT002 reviews consecutive single-target assignments of AST constants to
one simple name directly in a function body or in the same local `for`,
`async for` or `while` body. Nested loops are visited independently, including
loops inside branches and handlers. No comparison spans iterations or suites.
The first store is reported. Module/class bodies, direct statements of other
suites (including loop `else` clauses),
nonliteral expressions, annotated, chained, unpacking and attribute/subscript
assignments, the discard name `_`, and names declared global/nonlocal anywhere
in that function's AST are skipped. It does not infer liveness across
intervening statements, branches, calls or scopes. Debuggers, tracing and
object-lifetime effects can observe stores; this is not a proof of safe removal.
It runs only with `--design-checks` and excludes recognized test files.

INT003 reviews direct list, dict and set literals and their comprehensions
as positional-only, positional-or-keyword or keyword-only default expressions
in functions, async functions and lambdas. Defaults are evaluated when the
function is defined, not on each call. One finding per definition includes
the count of matching defaults; no identifiers or literal values are copied.
Names, calls (including list(), dict(), set()), tuples containing mutable
objects and generator expressions are not resolved. Intentional shared
state is possible; this rule does not prove mutation or a defect. It runs
only with `--design-checks` and skips recognized test files.

Layer names can match by coincidence. Dynamic imports, alternate layouts, test
helpers and mocks can escape detection. Thresholds are fixed.

## Module-graph rules (`--graph-policy`)

| ID | Severity | Detects |
| --- | --- | --- |
| ARC002 | high | An import that matches a forbidden `from → to` prefix pair in the policy |
| ARC003 | medium | A cycle (strongly connected component) in the static local import graph |
| INT004 | low | At least eight distinct outgoing explicit local module edges (requires both graph policy and design checks) |
| MOD001 | high | An import inside the declared package that resolves to no module, or a relative import that climbs above the package |

The graph covers explicit `import` statements only. It does not resolve
third-party APIs, attributes, dynamic imports, compiled extensions or import
hooks. Conditional and `TYPE_CHECKING` imports can form cycles that are
harmless at runtime. Edges from a package's `__init__` are approximate, and
self-edges are ignored.

INT004 reuses these same distinct edges for a direct fan-out review. It
reports one finding at line 1 with a numeric dependency count. It excludes
package initializer and conventionally named test source files. External,
unresolved, duplicate and self edges do not count; explicit edges to indexed
package initializers may count. Conditional and type-only imports still count.
The fixed threshold is a review heuristic, not a coupling or defect proof.
No transitive dependencies or runtime behavior are inferred. INT004 is only
enabled with both `--graph-policy` and `--design-checks` in directory mode.

## Engine rules (`--engine`)

| Prefix | Source | Severity |
| --- | --- | --- |
| `RUFF-<code>` | Ruff rules `E4`, `E7`, `E9`, `F`; `RUFF-E999` for syntax errors | high for `F821`–`F823` and `E9xx`, otherwise medium |
| `BANDIT-<test_id>` | Bandit checks | Bandit's severity |
| `MYPY-<error-code>` | mypy errors | medium for `import-not-found` / `import-untyped`, otherwise high |

Look up the code in the upstream tool's documentation for details.

## Dependency rules (`--dependency-lock`)

| Prefix | Severity | Detects |
| --- | --- | --- |
| `DEP-<advisory id>` | high | A known advisory (for example `PYSEC-…` or `GHSA-…`) for an exact pinned version |

Severity is conservative and is not a CVSS rating.
