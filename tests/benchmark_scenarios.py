"""Frozen synthetic mutation pairs. Labels come from the edits, without analyzer imports."""
from typing import NamedTuple


class Edit(NamedTuple):
    name: str
    rule: str
    template: str
    flagged: str
    control: str


EDITS = (
    Edit("formula", "SEC001", "def parse_formula(text):\n    return @",
         "eval(text)", "parse_expression(text)"),
    Edit("hook", "SEC001", "def run_hook(source, registry):\n    @",
         "exec(source)", "registry[source]()"),
    Edit("transform", "SEC001", "import builtins\n\ndef transform(rows):\n    return [@ for row in rows]",
         "builtins.eval(row)", "row.strip()"),
    Edit("export", "SEC002", "import subprocess\n\ndef export(args):\n    return subprocess.run(args, @, check=True)",
         "shell=True", "shell=False"),
    Edit("maintenance", "SEC002", "import os\nimport subprocess\n\ndef maintenance(job):\n    return @",
         "os.system(job)", "subprocess.call([job])"),
    Edit("session", "SEC003", "import json\nimport pickle\n\ndef restore_session(blob):\n    return @",
         "pickle.loads(blob)", "json.loads(blob)"),
    Edit("snapshot", "SEC003", "import json\nimport pickle as codec\n\ndef snapshot(path):\n    with path.open('rb') as stream:\n        return @",
         "codec.load(stream)", "json.load(stream)"),
    Edit("catalog", "SEC004", "def catalog(client, url):\n    return client.get(url, timeout=3, verify=@)",
         "False", "True"),
    Edit("hostname", "SEC004", "def configure_tls(context):\n    context.check_hostname = @\n    return context",
         "False", "True"),
    Edit("invoice", "SEC006", "def invoice(cursor, number):\n    cursor.execute(@)\n    return cursor.fetchone()",
         "f'SELECT amount FROM invoices WHERE id={number}'", "'SELECT amount FROM invoices WHERE id=?', (number,)"),
    Edit("archive", "SEC006", "def archive(db, cutoff):\n    with db:\n        db.execute(@)",
         "f'DELETE FROM events WHERE ts < {cutoff}'", "'DELETE FROM events WHERE ts < ?', (cutoff,)"),
    Edit("commit", "REL001", "def commit(tx):\n    try:\n        tx.commit()\n    except Exception:\n        @",
         "pass", "raise"),
    Edit("flush", "REL001", "async def flush(queue):\n    try:\n        await queue.flush()\n    except @:\n        pass",
         "Exception", "TimeoutError"),
    Edit("notify", "REL001", "def notify(users, send):\n    for user in users:\n        try:\n            send(user)\n        except Exception as error:\n            @",
         "pass", "raise RuntimeError('delivery') from error"),
    Edit("price", "REL002", "def price(amount):\n    @\n    return round(amount, 2)",
         "assert amount >= 0", "if amount < 0: raise ValueError('amount')"),
    Edit("publish", "REL002", "async def publish(client, event):\n    @\n    await client.send(event)",
         "assert event is not None", "if event is None: raise ValueError('event')"),
    Edit("batch", "REL002", "def batch(items):\n    for item in items:\n        @\n        yield item.value",
         "assert item.valid", "if not item.valid: raise ValueError('invalid')"),
    Edit("receipt", "INT001", "def receipt(order):\n    @",
         "return order.id\n    order.save()", "order.save()\n    return order.id"),
    Edit("quota", "INT001", "def quota(limit, log):\n    if limit < 0:\n        @\n    return limit",
         "raise ValueError('limit')\n        log(limit)", "log(limit)\n        raise ValueError('limit')"),
    Edit("retry", "INT001", "def retry(jobs):\n    for job in jobs:\n        if job.done:\n            @\n        job.run()",
         "continue\n            job.close()", "job.close()\n            continue"),
    Edit("search", "INT001", "def search(records, key):\n    match = None\n    for row in records:\n        if row.key == key:\n            @\n    return match",
         "break\n            match = row", "match = row\n            break"),
    Edit("cancel", "INT001", "async def cancel(task):\n    if task.pending:\n        @\n    return False",
         "return True\n        await task.cancel()", "await task.cancel()\n        return True"),
    Edit("region", "INT002", "def region(settings):\n    code = 'us'\n    @\n    return code",
         "code = 'eu'", "code = settings.get('region', code)"),
    Edit("timeout", "INT002", "def timeout(debug):\n    seconds = 10\n    @\n    return seconds",
         "seconds = 30", "if debug: seconds = 30"),
    Edit("attempts", "INT002", "async def attempts(queue):\n    count = 0\n    @\n    await queue.record(count)",
         "count = 1", "count += 1"),
    Edit("status", "INT002", "def status(events):\n    for event in events:\n        sent = False\n        @\n        yield sent",
         "sent = True", "if event.sent: sent = True"),
    Edit("tags", "INT003", "def tags(item, labels=@):\n    return [item, *(labels or ())]",
         "[]", "None"),
    Edit("headers", "INT003", "async def fetch(http, *, headers=@):\n    return await http.get(headers=headers)",
         "{}", "None"),
    Edit("cache", "INT003", "def cache(key, store=@):\n    if store is None: store = {}\n    return store.get(key)",
         "{i: i for i in range(3)}", "None"),
    Edit("features", "INT003", "def features(flags=@):\n    return sorted(flags)",
         "{'reports'}", "('reports',)"),
    Edit("columns", "INT003", "def columns(values=@):\n    return tuple(values)",
         "[i for i in range(4)]", "(0, 1, 2, 3)"),
    Edit("delivery", "DEBT001", "def delivery(name, street, city, state, country, code, phone@):\n    return name, city",
         ", notes=None", ""),
    Edit("query", "DEBT001", "async def query(client, path, *, page, size, order, filters, locale@):\n    return await client.get(path)",
         ", retries=1", ""),
    Edit("writer", "SOL003", "class Writer:\n    def write(self, data): return data\nclass DiskWriter(Writer):\n    def write(self, data, *, @): return data",
         "path", "path=None"),
    Edit("reader", "SOL003", "class Reader:\n    def read(self, *, limit=10): return limit\nclass PageReader(Reader):\n    def read(self, *, @): return limit",
         "limit", "limit=20"),
    Edit("finder", "SOL005", "class Finder:\n    def find(self, key): return key\nclass Index(Finder):\n    def find(self, @): return None",
         "identifier", "key"),
    Edit("logger", "SOL005", "class Logger:\n    def log(self, *, level=1): pass\nclass FileLogger(Logger):\n    def log(self, *, @=1): pass",
         "priority", "level"),
    Edit("loader", "SOL006", "class Loader:\n    def load(self, source=None): return source\nclass CsvLoader(Loader):\n    def load(self, @): return source",
         "source", "source=None"),
    Edit("renderer", "SOL006", "class Renderer:\n    def render(self, text, width=80): return text\nclass Html(Renderer):\n    def render(self, text, @): return text",
         "width", "width=100"),
    Edit("sink", "SOL007", "class Sink:\n    def push(self, value: object): pass\nclass QueueSink(Sink):\n    def push(self, value: @): pass",
         "str", "object"),
    Edit("counter", "SOL007", "class Counter:\n    def add(self, n: object): pass\nclass VisitCounter(Counter):\n    def add(self, n: @): pass",
         "int", "object"),
    Edit("size", "SOL008", "class File:\n    def size(self) -> int: return 0\nclass Blob(File):\n    def size(self) -> @",
         "str: return '0'", "int: return 1"),
    Edit("title", "SOL008", "class Document:\n    def title(self) -> str: return ''\nclass Report(Document):\n    def title(self) -> @",
         "int: return 1", "str: return 'report'"),
)


def scenarios():
    """Five cyclic offsets give each edit ten distinct partners across both positions."""
    rows: list[tuple[str, str, set[str]]] = []
    for index, left in enumerate(EDITS):
        for offset in (5, 8, 11, 14, 17):
            right = EDITS[(index + offset) % len(EDITS)]
            path = f"services/{left.name}_{right.name}.py"
            for flagged in (True, False):
                edits = (left, right)
                source = "\n\n".join(edit.template.replace("@", edit.flagged if flagged else edit.control)
                                     for edit in edits)
                labels = {edit.rule for edit in edits} if flagged else set()
                rows.append((path, source + "\n", labels))
    return rows
