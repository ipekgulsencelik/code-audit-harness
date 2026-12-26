"""Synthetic test-quality labels frozen independently of scanner predictions.

The snippets are source-only; no fixture is imported, executed or treated as
a real-world or independently adjudicated accuracy sample.
"""
from textwrap import indent
from typing import NamedTuple


class ScenarioPair(NamedTuple):
    name: str
    rule: str
    flagged: str
    control: str
    style: str = "function"


PAIRS = (
    ScenarioPair("quota_constant", "TST001", "assert True", "assert quota.remaining == 3"),
    ScenarioPair("invoice_constant", "TST001", "assert 120 == 120", "assert invoice.total == 120"),
    ScenarioPair("profile_constant", "TST001", "self.assertTrue(True)", "self.assertTrue(profile.active)", "case"),
    ScenarioPair("locale_constant", "TST001", "self.assertEqual('en', 'en')",
             "self.assertEqual(settings.locale, 'en')", "case"),
    ScenarioPair("stream_constant", "TST001", "assert 'complete'",
             "assert (await stream.read()).complete", "async"),
    ScenarioPair("cache_placeholder", "TST002", "pass", "assert cache.get(key) == expected"),
    ScenarioPair("search_placeholder", "TST002", "'Search result checks'",
             "assert search(query).count == expected_count"),
    ScenarioPair("session_placeholder", "TST002", "return None", "assert session.closed"),
    ScenarioPair("queue_placeholder", "TST002", "return 'TODO'",
             "assert (await queue.receive()) == item", "async"),
    ScenarioPair("payment_placeholder", "TST002", "'Payment contract'\npass",
             "'Payment contract'\nself.assertEqual(payment.amount, expected)", "case"),
    ScenarioPair("email_uncalled", "TST003", "mailer.send.assert_called_once",
             "mailer.send.assert_called_once()"),
    ScenarioPair("event_uncalled", "TST003", "assert publisher.assert_called_with",
             "publisher.assert_called_with(event)"),
    ScenarioPair("sync_uncalled", "TST003", "gateway.assert_awaited_once",
             "gateway.assert_awaited_once()", "async"),
    ScenarioPair("version_uncalled", "TST003", "self.assertEqual",
             "self.assertEqual(version, expected)", "case"),
    ScenarioPair("token_uncalled", "TST003", "assert self.assertIsNotNone",
             "self.assertIsNotNone(token)", "case"),
    ScenarioPair("parser_context", "TST004", "pytest.raises(ValueError)",
             "with pytest.raises(ValueError):\n    parse(invalid)"),
    ScenarioPair("decoder_context", "TST004", "self.assertRaises(UnicodeError)",
             "with self.assertRaises(UnicodeError):\n    decode(invalid)", "case"),
    ScenarioPair("schema_context", "TST004", "self.assertRaisesRegex(ValueError, 'missing')",
             "with self.assertRaisesRegex(ValueError, 'missing'):\n    validate(payload)", "case"),
    ScenarioPair("lookup_try", "TST004", "try:\n    lookup(missing)\nexcept KeyError:\n    pass",
             "try:\n    lookup(missing)\nexcept KeyError:\n    pass\nelse:\n    raise AssertionError('expected key error')"),
    ScenarioPair("fetch_try", "TST004", "try:\n    await fetch(missing)\nexcept TimeoutError:\n    pass",
             "with pytest.raises(TimeoutError):\n    await fetch(missing)", "async"),
    ScenarioPair("price_self", "TST005", "assert bill.price == bill.price",
             "assert bill.price == expected_price"),
    ScenarioPair("identity_self", "TST005", "assert resource is resource",
             "assert resource is cached_resource"),
    ScenarioPair("capacity_self", "TST005", "self.assertLessEqual(capacity, capacity)",
             "self.assertLessEqual(capacity, upper_limit)", "case"),
    ScenarioPair("counter_self", "TST005", "self.assertEqual(stats.count, stats.count)",
             "self.assertEqual(stats.count, expected_count)", "case"),
    ScenarioPair("balance_self", "TST005", "assert account.balance >= account.balance",
             "assert account.balance >= minimum"),
    ScenarioPair("response_conditional", "TST006",
             "response = fetch()\nif response.ok:\n    assert response.total == expected",
             "response = fetch()\nassert response.ok\nassert response.total == expected"),
    ScenarioPair("receipt_conditional", "TST006",
             "if receipt.valid:\n    self.assertEqual(receipt.code, expected)",
             "self.assertTrue(receipt.valid)\nself.assertEqual(receipt.code, expected)", "case"),
    ScenarioPair("notification_conditional", "TST006", "if enabled:\n    channel.assert_called_once()",
             "if enabled:\n    channel.assert_called_once()\nelse:\n    channel.assert_not_called()"),
    ScenarioPair("chunk_conditional", "TST006",
             "chunk = await stream.read()\nif chunk:\n    assert chunk.size == limit",
             "chunk = await stream.read()\nassert chunk\nassert chunk.size == limit", "async"),
    ScenarioPair("status_conditional", "TST006", "if response.status == 200:\n    assert response.body",
             "if response.status != 200:\n    assert response.status == 200"),
    ScenarioPair("inventory_early", "TST007", "if missing:\n    return\nassert inventory.count == expected",
             "if missing:\n    pytest.skip('inventory unavailable')\nassert inventory.count == expected"),
    ScenarioPair("report_early", "TST007",
             "report = create()\nif not report:\n    return None\nself.assertEqual(report.code, expected)",
             "report = create()\nself.assertTrue(report)\nself.assertEqual(report.code, expected)", "case"),
    ScenarioPair("packet_early", "TST007",
             "packet = await receive()\nif packet is None:\n    return\nassert packet.size == expected",
             "packet = await receive()\nassert packet is not None\nassert packet.size == expected", "async"),
    ScenarioPair("dispatch_early", "TST007", "if offline:\n    return\nworker.assert_called_once()",
             "if offline:\n    pytest.skip('offline')\nworker.assert_called_once()"),
    ScenarioPair("feature_early", "TST007", "if feature.enabled:\n    return\nassert feature.ready",
             "if feature.enabled:\n    return\nassert feature.enabled"),
    ScenarioPair("record_swallow", "TST008",
             "try:\n    assert record.total == expected\nexcept AssertionError:\n    pass",
             "try:\n    assert record.total == expected\nexcept AssertionError:\n    raise"),
    ScenarioPair("delivery_swallow", "TST008",
             "try:\n    self.assertEqual(delivery.status, expected)\nexcept AssertionError:\n    return",
             "self.assertEqual(delivery.status, expected)", "case"),
    ScenarioPair("audit_swallow", "TST008",
             "try:\n    observer.assert_called_once()\nexcept builtins.AssertionError:\n    ...",
             "observer.assert_called_once()"),
    ScenarioPair("upload_swallow", "TST008",
             "try:\n    uploaded = await upload()\n    assert uploaded.ok\nexcept AssertionError:\n    return None",
             "uploaded = await upload()\nassert uploaded.ok", "async"),
    ScenarioPair("archive_swallow", "TST008",
             "try:\n    self.assertTrue(expr=archive.valid)\nexcept AssertionError as err:\n    pass",
             "try:\n    self.assertTrue(expr=archive.valid)\nexcept AssertionError as err:\n    raise", "case"),
    ScenarioPair("amount_tuple", "TST009", "assert (order.amount == expected, 'amount')",
             "assert order.amount == expected, 'amount'"),
    ScenarioPair("setting_list", "TST009", "assert [settings.enabled]", "assert settings.enabled"),
    ScenarioPair("role_set", "TST009", "assert {user.role == expected}", "assert user.role == expected"),
    ScenarioPair("health_dict", "TST009", "self.assertTrue({'ready': service.ready})",
             "self.assertTrue(service.ready)", "case"),
    ScenarioPair("queue_list", "TST009", "assert [*items, ready]", "assert [*items]", "async"),
    ScenarioPair("receipt_mask", "TST010", "assert receipt.total == expected or 'total'",
             "assert receipt.total == expected, 'total'"),
    ScenarioPair("batch_mask", "TST010", "self.assertFalse(batch.error and False)",
             "self.assertFalse(batch.error)", "case"),
    ScenarioPair("account_mask", "TST010", "assert account.active or True",
             "assert account.active or account.pending"),
    ScenarioPair("service_mask", "TST010", "assert not (service.failed and False)",
             "assert not service.failed"),
    ScenarioPair("pipeline_mask", "TST010", "self.assertTrue(expr=pipeline.ready or [False])",
             "self.assertTrue(expr=pipeline.ready or pipeline.recovering)", "case"),
)

Case = tuple[str, str, set[str]]


def source(pair: ScenarioPair, flagged: bool) -> str:
    """Give each edit a distinct test function or unittest class."""
    body = pair.flagged if flagged else pair.control
    definition = f"def test_{pair.name}"
    if pair.style == "case":
        return f"class Test_{pair.name}(unittest.TestCase):\n    {definition}(self):\n" + indent(body, "        ")
    prefix = "async " if pair.style == "async" else ""
    return prefix + definition + "():\n" + indent(body, "    ")


def single_cases() -> list[Case]:
    return [(f"tests/test_intelligence_{pair.name}.py", source(pair, flagged) + "\n",
             {pair.rule} if flagged else set())
            for pair in PAIRS for flagged in (True, False)]


def mixed_cases() -> list[Case]:
    """Mix two distinct-rule edits; include all four label combinations."""
    rows: list[Case] = []
    for index, left in enumerate(PAIRS):
        for offset in (5, 15):
            right = PAIRS[(index + offset) % len(PAIRS)]
            path = f"tests/test_intelligence_{left.name}__{right.name}.py"
            for a, b in ((True, True), (True, False), (False, True), (False, False)):
                labels = {pair.rule for pair, flagged in ((left, a), (right, b)) if flagged}
                rows.append((path, f"{source(left, a)}\n\n{source(right, b)}\n", labels))
    return rows
