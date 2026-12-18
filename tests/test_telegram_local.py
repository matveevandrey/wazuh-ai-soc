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
            return NS(output=[NS(type="function_call", name=fn, arguments=json.dumps(args), call_id=fn)])
        client.responses.create.side_effect = [
            call(name, {"limit": 1000}), call(local.NAME, DEBIAN),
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
        self.assertEqual(last["max_output_tokens"], 3500)


if __name__ == "__main__":
    unittest.main()
