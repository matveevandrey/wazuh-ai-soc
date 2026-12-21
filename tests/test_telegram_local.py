"""Offline checks for the installed Telegram gateway's local query tool."""
import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, patch

TOOLS = Path(__file__).resolve().parents[1] / "tools"
with patch.object(sys, "path", [str(TOOLS), *sys.path]):
    import telegram_local as local

gateway = runpy.run_path(str(TOOLS / "install-telegram-gateway.py"))


def inventory():
    rows = [{"id": f"{i:03}", "name": f"host-{i}", "ip": "192.0.2.1", "status": "active",
             "os": {"platform": "debian", "major": "11" if i in (84, 175, 266) else "12"},
             "padding": "x"*800, "password": "discard", "full_log": "discard",
             "message": "token=discard"} for i in range(267)]
    return {"data": {"affected_items": rows, "total_affected_items": 267, "total_failed_items": 0}}


DEBIAN = {"table": "t1", "filters": [{"field": "os.platform", "op": "eq", "value": "Debian"},
                                    {"field": "os.major", "op": "eq", "value": 11}],
          "select": ["name", "id", "ip"]}


class Tests(unittest.TestCase):
    def setUp(self):
        self.store = local.LocalResults()

    def query(self, **args):
        return json.loads(self.store.query({"table": "t1", **args}, 60000))

    def test_inventory(self):
        session = AsyncMock()
        text = "Wazuh Agents:\n" + json.dumps(inventory())
        session.call_tool.return_value = NS(isError=False, content=[NS(type="text", text=text)])
        item = NS(name="get_wazuh_agents", arguments='{"limit":1000}')
        result = asyncio.run(gateway["read_result"](session, {item.name}, item, 60000, self.store))
        self.assertNotIn("discard", result)
        self.assertLess(len(result), 1000)
        index = json.loads(result)["local_tables"][0]
        self.assertEqual(index["received"], 267)
        self.assertTrue(index["complete"])
        matched = self.query(**DEBIAN)
        self.assertEqual([r["data"]["id"] for r in matched["rows"]], ["084", "175", "266"])
        detail = self.query(refs=[matched["rows"][2]["ref"]])
        self.assertNotIn("discard", json.dumps(detail))
        self.assertIn("[REDACTED]", str(detail))
        self.assertEqual(detail["returned"], 1)
        with self.assertRaises(ValueError):
            local.LocalResults().query(DEBIAN, 60000)

    def test_groups_distinct_and_sort(self):
        self.store.add("alerts", {"data": {"affected_items": [
            {"rule": {"id": "10", "groups": ["a", "web"]}},
            {"rule": {"id": "2"}}, {"rule": {"id": "2"}}], "total_affected_items": 88}}, 200)
        result = self.query(group_by=["rule.id"], sort="count", descending=True)
        self.assertEqual(result["rows"], [{"rule.id": "2", "count": 2}, {"rule.id": "10", "count": 1}])
        self.assertFalse(result["complete"])
        self.assertEqual(self.query(distinct=["rule.id"], sort="rule.id")["rows"][0], {"rule.id": "2"})
        self.assertEqual(self.query(distinct=["rule.id"], count_only=True)["result_count"], 2)
        filtered = self.query(filters=[dict(field="rule.groups", op="eq", value="web")])
        self.assertEqual((filtered["matched"], filtered["missing_filter_fields"]), (1, 2))

    def test_group_totals(self):
        for n, total, extra, complete in (
                (163, 163, {}, True), (2, 163, {}, False), (0, 0, {}, True),
                (5, 5, {"partial": True}, False), (1, 1, {"total_failed_items": 1}, False),
                (3, None, {}, None), (3, True, {}, None)):
            with self.subTest(n=n, total=total, extra=extra):
                store = local.LocalResults()
                data = {"groups": [{"agent": str(i)} for i in range(n)], "total_groups": total,
                        "total_findings": 900, **extra}
                store.add("example", {"data": data}, 5000)
                page = json.loads(store.query({"table": "t1", "count_only": True}, 1000))
                self.assertIs(page["complete"], complete)
                self.assertEqual(page["total"], total if type(total) is int else None)
                self.assertEqual(page["matched"], n)

    def test_config(self):
        defaults = gateway["DEFAULT_LIMITS"]
        config = json.loads((TOOLS.parent / "rootfs/etc/wazuh-ai/config.json").read_bytes())
        self.assertEqual(config["telegram_dialog"], defaults)
        validate = gateway["dialog_limits"]
        self.assertEqual(validate({"max_tool_calls": 1}), dict(defaults, max_tool_calls=1))
        for bad in (None, [], {"extra": 1}, {"timeout_seconds": 0}, {"api_timeout_seconds": True},
                    {"final_max_output_tokens": 1}, {"max_local_rows": -2}):
            with self.assertRaises(ValueError):
                validate(bad)
        store = local.LocalResults(max_rows=1, max_chars=90, max_tables=1)
        self.assertFalse(store.add("t", [{"a": 1}, {"a": 2}], 20))
        self.assertFalse(store.add("t", [{"a": 1}], 91))
        self.assertTrue(store.add("t", [{"a": 1}], 20))
        self.assertFalse(store.add("t", [{"a": 2}], 20))

    def test_pagination_and_limits(self):
        self.store.add("agents", inventory(), 250000)
        page = json.loads(self.store.query({"table": "t1"}, 4000))
        self.assertGreater(page["returned"], 0)
        self.assertEqual(page["next_offset"], page["returned"])
        self.assertEqual(self.query(offset=page["next_offset"])["rows"][0]["ref"], f"t1:{page['returned']}")
        with self.assertRaises(ValueError):
            self.store.query({"table": "t1"}, 400)
        self.assertEqual(self.store.add("large", inventory(), local.MAX_CHARS), [])
        self.assertEqual(self.query(**DEBIAN)["matched"], 3)

    def test_shape_and_validation(self):
        index = self.store.add("summary", {"by_level": [{"level": 10}], "top_agents": [{"id": "001"}]}, 80)
        self.assertEqual(len(index), 2)
        self.assertIsNone(self.query()["complete"])
        self.assertEqual(self.query(table="t2")["rows"][0]["data"]["id"], "001")
        for bad in ({"table": "t3"}, {"offset": -1}, {"limit": True}, {"select": ["__class__"]},
                    {"filters": [{"field": "level", "op": "python", "value": "x"}]},
                    {"refs": ["t2:0"]}, {"sql": "SELECT 1"}, {"group_by": ["missing"]}):
            with self.assertRaises(ValueError):
                self.query(**bad)

    def test_server_truncation(self):
        session = AsyncMock()
        session.call_tool.return_value = NS(isError=False, content=[NS(type="text", text=
            'Wazuh Agents:\n{"data": {} }\n\n[Truncated: the result exceeded 100,000 characters.]')])
        item = NS(name="get_wazuh_agents", arguments='{}')
        result = asyncio.run(gateway["read_result"](session, {item.name}, item, 60000, self.store))
        self.assertIn("не вернул полный", result)
        self.assertFalse(self.store.saved)

    def test_dialog(self):
        session = AsyncMock()
        name = "get_wazuh_agents"
        tool = NS(name=name, description="Agents", inputSchema={"type": "object"})
        session.list_tools.return_value = NS(tools=[tool], nextCursor=None)
        session.call_tool.return_value = NS(isError=False, structuredContent=inventory())

        @asynccontextmanager
        async def open_mcp(*args):
            yield session, "test"

        client = AsyncMock()
        client.__aenter__.return_value = client
        def call(fn, args):
            return NS(status="completed", output=[NS(type="function_call", name=fn, arguments=json.dumps(args), call_id=fn)])
        client.responses.create.side_effect = [
            call(name, {"limit": 1000}), call(local.NAME, DEBIAN),
            NS(output=[], status="completed", output_text="READY"),
            NS(output=[], status="completed", output_text="3 хоста")]
        answer = gateway["answer_dialog"]
        with patch.dict(sys.modules, {"openai": NS(AsyncOpenAI=lambda **kwargs: client)}), \
                patch.dict(answer.__globals__, {"open_mcp": open_mcp}):
            result = asyncio.run(answer("", None, dict(model="test", openai_api_key="test", instructions="test"),
                                        "Хосты Debian 11", ""))
        self.assertEqual(result, "3 хоста")
        session.call_tool.assert_awaited_once_with(name, {"limit": 1000})
        second = client.responses.create.await_args_list[1].kwargs
        self.assertIn(local.TOOL, second["tools"])
        last = client.responses.create.await_args.kwargs
        self.assertEqual(json.loads(last["input"][-1]["output"])["matched"], 3)
        self.assertNotIn("discard", str(last["input"]))
        self.assertEqual(second["max_output_tokens"], 3500)
        self.assertEqual(last["max_output_tokens"], 16000)
        self.assertEqual(last["tools"], [])
        state = json.loads(second["instructions"].splitlines()[-1])
        self.assertEqual(state["tool_calls_available"], 11)
        self.assertEqual(state["available_datasets"][0]["received"], 267)
        self.assertEqual(state["total_tool_chars_remaining"], 120000 - len(second["input"][-1]["output"]))
        self.assertNotIn("Debian", second["instructions"])


class Rounds(unittest.TestCase):
    def run_dialog(self, question, responses, limits=None, evidence=None):
        session = AsyncMock()
        tool = NS(name="get_wazuh_alerts", description="Events", inputSchema={"type": "object"})
        session.list_tools.return_value = NS(tools=[tool], nextCursor=None)
        session.call_tool.return_value = NS(isError=False, structuredContent=evidence or {"n": 1})

        @asynccontextmanager
        async def open_mcp(*args):
            yield session, "test"

        client = AsyncMock()
        client.__aenter__.return_value = client
        client.responses.create.side_effect = responses
        prompt = TOOLS.parent / "rootfs/etc/wazuh-ai/prompts/telegram-dialog.txt"
        settings = dict(model="test", openai_api_key="test-key", limits=limits or {},
                        instructions=prompt.read_text(encoding="utf-8"))
        answer = gateway["answer_dialog"]
        with patch.dict(sys.modules, {"openai": NS(AsyncOpenAI=lambda **kwargs: client)}), \
                patch.dict(answer.__globals__, {"open_mcp": open_mcp}), \
                self.assertLogs(gateway["LOG"], "INFO") as logs:
            result = asyncio.run(answer("", None, settings, question, "private-quote"))
        self.logs = "\n".join(logs.output)
        self.calls = [c.kwargs for c in client.responses.create.await_args_list]
        self.states = [json.loads(c["instructions"].splitlines()[-1]) for c in self.calls]
        self.session = session
        return result

    @staticmethod
    def text(value):
        return NS(output=[], output_text=value, status="completed",
                  usage=NS(input_tokens=42, input_tokens_details=NS(cached_tokens=4),
                           output_tokens=15, output_tokens_details=NS(reasoning_tokens=8)))

    @staticmethod
    def tool():
        return NS(status="completed", output=[NS(type="function_call", name="get_wazuh_alerts",
                                                arguments="{}", call_id="abc")])

    def test_explanation_and_usage(self):
        q = "Чем отличается событие от инцидента?"
        result = self.run_dialog(q, [self.text("READY"), self.text("Пояснение")])
        self.assertEqual(result, "Пояснение")
        self.session.call_tool.assert_not_awaited()
        self.assertEqual([s["phase"] for s in self.states], ["work", "final"])
        self.assertEqual(self.logs.count("Telegram LLM round="), 2)
        self.assertIn("input_tokens=42 cached_tokens=4 output_tokens=15 reasoning_tokens=8", self.logs)
        for secret in (q, "test-key", "private-quote", result):
            self.assertNotIn(secret, self.logs)

    def test_long_table_and_call_cap(self):
        table = "| ID | Событие |\n| --- | --- |\n" + "\n".join(
            f"| {n} | Событие {n} |" for n in range(400))
        result = self.run_dialog("Покажи все события таблицей", [self.tool(), self.text(table)],
                                 {"max_tool_calls": 1, "max_output_tokens": 511,
                                  "final_max_output_tokens": 9000, "api_timeout_seconds": 42},
                                 {"events": [{"id": n, "name": f"Событие {n}"} for n in range(400)],
                                  "total_matches": 400})
        self.assertEqual(result, table)
        self.assertEqual(len(gateway["dialog_blocks"](result)[0]["cells"]), 401)
        self.assertEqual(self.states[-1]["stop_reason"], "max_tool_calls")
        self.assertEqual(self.calls[-1]["tools"], [])
        self.assertEqual([c["max_output_tokens"] for c in self.calls], [511, 9000])
        self.assertEqual(self.states[0]["request_timeout_seconds"], 42)

    def test_char_budget(self):
        self.run_dialog("Сколько событий?", [self.tool(), self.text("Одно")],
                        {"max_tool_result_chars": 12, "max_total_tool_chars": 8})
        self.assertEqual(self.states[0]["tool_result_chars_available"], 8)
        self.assertEqual(self.states[-1]["stop_reason"], "max_total_tool_chars")
        self.assertIn("tool_chars=8", self.logs)

    def test_incomplete_rounds(self):
        cutoff = NS(output=[], status="incomplete", output_text="partial",
                    incomplete_details=NS(reason="max_output_tokens"))
        result = self.run_dialog("Дай сводку", [self.tool(), cutoff, self.text("Вывод")])
        self.assertEqual(result, "Вывод")
        self.assertEqual(self.states[-1]["stop_reason"], "max_output_tokens")
        self.assertNotIn("partial", str(self.calls[-1]["input"]))
        self.assertIn("phase=work status=incomplete reason=max_output_tokens", self.logs)
        result = self.run_dialog("Повтори", [self.text("READY"), cutoff])
        self.assertIn("токенов", result)
        self.assertIn("phase=final status=incomplete reason=max_output_tokens", self.logs)

    def test_api_timeout(self):
        result = self.run_dialog("Статус", [asyncio.TimeoutError("private-error")])
        self.assertIn("время", result)
        self.assertIn("reason=api_timeout", self.logs)
        self.assertNotIn("private-error", self.logs)


if __name__ == "__main__":
    unittest.main()
