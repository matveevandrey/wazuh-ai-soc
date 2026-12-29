"""Offline inventory contracts for both MCP clients. No live credentials."""
import json
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, MagicMock, Mock, patch

ROOT = Path(__file__).resolve().parents[1]
APP, TOOLS = ROOT/"rootfs/opt/wazuh-ai", ROOT/"tools"
with patch.object(sys, "path", [str(APP), str(TOOLS), *sys.path]):
    import known_activity
    import mcp_results as results
    import telegram_batch
    import telegram_local
    with patch.dict(sys.modules, {name: MagicMock() for name in
                    ("httpx", "openai", "mcp", "mcp.client.streamable_http")}):
        SOC = runpy.run_path(str(APP/"analyst.py"))
GW = runpy.run_path(str(TOOLS/"install-telegram-gateway.py"))

FLEET = {"search_installed_software": "packages", "search_service_inventory": "services",
         "search_process_inventory": "processes"}
AGENT = {"get_agent_os", "get_agent_hotfixes", "get_agent_services"}
NAMES = AGENT | FLEET.keys()


def tool(name, **hints):
    props = {} if name == "get_agent_os" else {"limit": {"type": "integer", "default": 100}}
    if name in ("get_agent_services", "search_service_inventory"):
        props["service_id"] = {"type": "string"}
    return NS(name=name, inputSchema={"type": "object", "properties": props},
              description="Inventory", annotations=NS(**hints))


def payload(doc):
    return {"content": [{"type": "text", "text": "Inventory:\n" + json.dumps(doc)}]}


def reply(doc):
    return NS(isError=False, structuredContent=doc, model_dump=lambda **kw: payload(doc))


def fleet(field, n=2, missing=1):
    return {"data": {field: [{"agent_id": str(i), "name": "sample", "command_line": "sensitive",
                             "args": ["sensitive"], "info": "x"*190} for i in range(n)],
                     "returned": n, "total_matches": n, "affected_agents": n,
                     "offset": 0, "has_more": False,
                     "coverage": {"agents_in_scope": 20, "agents_with_inventory": 20-missing,
                                  "agents_without_inventory": missing}}}


class Inventory(unittest.IsolatedAsyncioTestCase):
    def test_scopes_and_hints(self):
        self.assertEqual(NAMES, set(results.INVENTORY))
        self.assertEqual(set(SOC["TOOLS"]), {"patrol", "daily", "weekly", "vulnerability"})
        for scope in SOC["TOOLS"].values():
            self.assertTrue(NAMES <= scope)
        self.assertEqual(set(GW["dialog_tools"]({k: tool(k) for k in NAMES})), NAMES)
        self.assertEqual(results.inventory_guidance({"get_wazuh_agents": tool("get_wazuh_agents")}), "")
        for hint in (dict(readOnlyHint=False), dict(destructiveHint=True), dict(openWorldHint=True)):
            self.assertFalse(GW["dialog_tools"]({k: tool(k, **hint) for k in NAMES}))
        one = tool("get_agent_services")
        self.assertIn("service_id", results.inventory_guidance({one.name: one}))
        one.inputSchema["properties"].pop("service_id")
        prompt = results.inventory_guidance({one.name: one})
        self.assertNotIn("service_id", prompt)
        self.assertNotIn("search_service_inventory", prompt)

    async def test_soc_call_uses_live_schema_and_page_cap(self):
        session, transport, api = MagicMock(), MagicMock(), MagicMock()
        transport.__aenter__.return_value = (None, None)
        session.__aenter__.return_value = session
        session.initialize = AsyncMock()
        api.__aenter__.return_value = api
        name = "search_process_inventory"
        session.call_tool = AsyncMock(return_value=reply(fleet("processes")))
        call = NS(type="function_call", name=name, arguments="{}", call_id="abc")
        api.responses.create = AsyncMock(side_effect=[
            NS(output=[call], usage=None), NS(output=[], usage=None, status="completed", output_text="ok")])
        cfg = dict(max_initial_context_chars=1500, max_total_tool_chars=5000, max_tool_calls=4,
                   max_mcp_page_size=37, max_tool_result_chars=1200, api_timeout_seconds=10,
                   max_ai_rounds=3, max_output_tokens=1200)
        analyze = SOC["analyze"]
        tools = [tool(name), tool("get_agent_os", destructiveHint=True)]
        with patch.dict(analyze.__globals__, get_token=AsyncMock(return_value="t"),
                        streamablehttp_client=Mock(return_value=transport), ClientSession=Mock(return_value=session),
                        list_tools=AsyncMock(return_value=tools), AsyncOpenAI=Mock(return_value=api)):
            _, usage = await analyze("weekly", {}, "", cfg, dict(mcp_url="", model="test", openai_api_key="test"))
        session.call_tool.assert_awaited_once_with(name, arguments={"limit": 37})
        req = api.responses.create.call_args.kwargs
        self.assertEqual([t["name"] for t in req["tools"]], [name])
        self.assertIn(name, req["instructions"])
        self.assertNotIn("get_agent_os", req["instructions"])
        self.assertNotIn("sensitive", str(req["input"]))
        self.assertIn("agents_without_inventory", str(req["input"]))
        self.assertEqual(usage["tool_calls"], 1)
        self.assertEqual(req["max_output_tokens"], 1200)

    def test_soc_budget_offsets_and_redaction(self):
        prepare = SOC["prepare_tool_result"]
        doc = fleet("packages", 15)
        doc["data"].update(offset=20, total_matches=60, has_more=True)
        for limit in (0, 1, 2, 20, 200, 990):
            output, _, _, reason = prepare(payload(doc), 1000, limit, inventory=True)
            self.assertLessEqual(len(output), limit)
            self.assertIn("max_total_tool_chars", reason)
            if output:
                info = json.loads(output)
        self.assertNotIn("sensitive", output)
        self.assertTrue(info["partial"])
        self.assertEqual(info["coverage"]["agents_without_inventory"], 1)
        self.assertGreater(info["sent"], 0)
        self.assertEqual(info["next_offset"], 20 + len(info["packages"]))
        self.assertEqual(info["sent"], len(info["packages"]))

    def test_soc_cut_and_partial(self):
        prepare = SOC["prepare_tool_result"]
        data = payload(fleet("services", 1))
        data["content"][0]["text"] += results.MARKER + "\n- shard timeout"
        result = json.loads(prepare(data, 5000, 5000, inventory=True)[0])
        self.assertTrue(result["partial"])
        self.assertIn("timeout", result["mcp_issues"])
        data["content"][0]["text"] += "\n- response: cut at 1,000 characters"
        cut = json.loads(prepare(data, 5000, 5000, inventory=True)[0])
        self.assertTrue(cut["retry_with_smaller_query"])
        self.assertNotIn("data", cut)

    async def test_gateway_fleet_local_and_empty(self):
        for name, field in FLEET.items():
            for n in (0, 8):
                store = telegram_local.LocalResults()
                session = AsyncMock()
                session.call_tool.return_value = reply(fleet(field, n))
                result = await GW["read_result"](session, {name}, NS(name=name, arguments="{}"), 3000,
                                                 store, batch=dict(GW["DEFAULT_BATCH"], inline_chars=0))
                summary = json.loads(result)
                self.assertNotIn("response", summary)
                self.assertEqual(summary["inventory"]["coverage"]["agents_in_scope"], 20)
                table = summary["local_tables"][0]
                self.assertFalse(table["complete"])
                self.assertEqual(table["total"], n)
                self.assertNotIn("sensitive", str(store.saved))
                if n:
                    data = json.loads(store.query({"table": table["table"], "select": ["agent_id"]}, 3000))
                    self.assertEqual(data["matched"], n)

    def test_group_counts_and_per_agent_pages(self):
        data = fleet("groups", 2, 0)
        data["data"].update(total_groups=2, total_matches=120, group_by="agent")
        index = telegram_local.LocalResults().add("search_service_inventory", data)[0]
        self.assertEqual(index["total"], 2)
        self.assertTrue(index["complete"])
        for name in AGENT:
            doc = {"data": {"affected_items": [{"id": "1"}], "total_affected_items": 1}}
            self.assertEqual(telegram_batch.project(doc, [])[0], "ok")
            doc["page"] = dict(offset=2, returned=1, total_matches=10, has_more=True, next_offset=3)
            self.assertEqual(telegram_batch.project(doc, [])[0], "partial")
            self.assertEqual(results.inventory_summary(doc)["next_offset"], 3)
            self.assertFalse(telegram_local.LocalResults().add(name, doc)[0]["complete"])

    async def test_smaller_page_preserves_metadata(self):
        name = "search_service_inventory"
        doc = fleet("services")
        doc["data"].update(total_matches=7, has_more=True)
        session = AsyncMock()
        session.call_tool.side_effect = [
            NS(isError=False, content=[NS(type="text", text="bad\n\n[Truncated]")]), reply(doc)]
        value = await GW["read_result"](session, {name: tool(name)}, NS(name=name, arguments='{"limit":4}'),
                                        3000, telegram_local.LocalResults())
        info = json.loads(value)
        self.assertEqual(info["inventory"]["next_offset"], 2)
        self.assertEqual(info["inventory"]["coverage"]["agents_without_inventory"], 1)
        self.assertFalse(info["local_tables"][0]["complete"])


if __name__ == "__main__":
    unittest.main()
