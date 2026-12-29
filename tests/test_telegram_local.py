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
    import telegram_batch

gateway = runpy.run_path(str(TOOLS / "install-telegram-gateway.py"))


def review(**changes):
    result = dict(scope="ok", coverage="ok", consistency="ok", summary="Проверено")
    result.update(changes)
    return NS(output=[], status="completed", output_text=json.dumps(result, ensure_ascii=False))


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
            {"rule": {"id": "2"}}, {"rule": {"id": "2"}}], "total_affected_items": 88}})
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
                store.add("example", {"data": data})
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
        store = local.LocalResults(max_rows=1, max_bytes=90, max_tables=1)
        self.assertFalse(store.add("t", [{"a": 1}, {"a": 2}]))
        self.assertFalse(store.add("t", [{"a": "Я"*50}]))
        self.assertTrue(store.add("t", [{"a": 1}]))
        self.assertFalse(store.add("t", [{"a": 2}]))

    def test_utf8_storage_boundaries(self):
        rows = [{"value":"А😀"}]
        size = len('[{"value":"А😀"}]'.encode("utf-8"))
        self.assertEqual(local.json_size(rows),size)
        self.assertGreater(size,len(local.dump(rows)))
        store = local.LocalResults(max_bytes=2*size)
        for _ in range(2):
            self.assertTrue(store.add("t",rows))
        self.assertFalse(store.add("t",rows))
        self.assertEqual(store.used_bytes,2*size)
        self.assertEqual(store.rows,2)
        self.assertFalse(local.LocalResults(max_bytes=size-1).add("t",rows))
        self.assertEqual(local.LocalResults().max_bytes,8*1048576)

    def test_cache_counts_before_compression_and_lru(self):
        cfg = gateway["batch_settings"]({"cache_size":"1MB"})
        store = local.LocalResults()
        # Two quote bytes + 524287 two-byte Cyrillic characters = 1 MiB.
        text = "Я"*524287
        store.remember("full",text,cfg)
        self.assertEqual(store.cache_bytes,1048576)
        self.assertGreater(store.compressed_bytes,0)
        self.assertLess(store.compressed_bytes,1048576)
        self.assertEqual(store.recall("full"),text)
        store.remember("too-large",text+"a",cfg)
        self.assertEqual(store.cache_skips,1)
        self.assertEqual(store.cache_bytes,1048576)
        store.remember("one",{"k":"д"},cfg)
        self.assertEqual(store.evictions,1)
        store.remember("one",{"k":"😀"},cfg)
        self.assertEqual(store.compressed_bytes,len(store.cache["one"][0]))
        self.assertEqual(store.cache_bytes,len('{"k":"😀"}'.encode()))
        self.assertEqual(store.cache_rows,1)
        self.assertEqual(store.used_bytes,0)

    def test_storage_unit_in_value(self):
        for text in ("64MB","64МБ","64mb","64мб"):
            self.assertEqual(local.storage_limit(text),64*1048576)
        for text in ("64 MB", "64", "64B", "-1MB", "1025MB", "0MB", "1.5MB", 64, None):
            with self.assertRaises(ValueError):
                local.storage_limit(text)
        self.assertEqual(local.storage_limit("0MB",allow_zero=True),0)
        self.assertEqual(local.storage_limit("1024MB"),1024*1048576)

    def test_mb_config_and_storage_log(self):
        self.assertEqual(gateway["DEFAULT_BATCH"]["cache_size"],"64MB")
        self.assertEqual(gateway["DEFAULT_LIMITS"]["max_local_size"],"8MB")
        for key, validate, bad in [
                ("cache_size",gateway["batch_settings"],[-1,False,0.5,"64",1025]),
                ("max_local_size",gateway["dialog_limits"],[0,-1,True,0.5,"8",1025])]:
            for n in bad:
                with self.assertRaises(ValueError):
                    validate({key:n})
        cfg = gateway["batch_settings"]({"cache_size":"0MB"})
        self.store.remember("a",{"id":"private-value"},cfg)
        self.assertEqual(self.store.cache_bytes,0)
        with self.assertLogs(gateway["LOG"],"INFO") as logs:
            self.store.log_storage(gateway["LOG"],"test",cfg)
        line = logs.output[0]
        for marker in ("cache_limit=0MB","cache_usage=0.00%","tables_limit=8MB","compressed=0.0000MB"):
            self.assertIn(marker,line)
        self.assertNotIn("private-value",line)

    def test_pagination_and_limits(self):
        self.store.add("agents", inventory())
        page = json.loads(self.store.query({"table": "t1"}, 4000))
        self.assertGreater(page["returned"], 0)
        self.assertEqual(page["next_offset"], page["returned"])
        self.assertEqual(self.query(offset=page["next_offset"])["rows"][0]["ref"], f"t1:{page['returned']}")
        with self.assertRaises(ValueError):
            self.store.query({"table": "t1"}, 400)
        self.assertEqual(self.store.add("large", [{"a": "A"*local.MAX_BYTES}]), [])
        self.assertEqual(self.query(**DEBIAN)["matched"], 3)

    def test_shape_and_validation(self):
        index = self.store.add("summary", {"by_level": [{"level": 10}], "top_agents": [{"id": "001"}]})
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
            NS(output=[], status="completed", output_text="Выбрано 3 строки"), review(),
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
        outputs = [c["output"] for c in last["input"] if isinstance(c, dict) and "output" in c]
        self.assertEqual(json.loads(outputs[-1])["matched"], 3)
        self.assertNotIn("discard", str(last["input"]))
        self.assertEqual(second["max_output_tokens"], 3500)
        self.assertEqual(last["max_output_tokens"], 16000)
        self.assertEqual(last["tools"], [])
        state = json.loads(second["instructions"].splitlines()[-1])
        self.assertEqual(state["tool_calls_available"], 11)
        self.assertEqual(state["available_datasets"][0]["received"], 267)
        self.assertEqual(state["total_tool_chars_remaining"], 120000 - len(second["input"][-1]["output"]))
        self.assertNotIn("Debian", second["instructions"])


class Typing(unittest.IsolatedAsyncioTestCase):
    async def test_typing_refresh_and_stop_before_reply(self):
        started = asyncio.Event()
        actions = []
        tasks = []

        async def call(method, payload, **kwargs):
            actions.append(method)
            if method == "sendChatAction":
                tasks.append(asyncio.current_task())
                self.assertEqual(payload, {"action": "typing", "chat_id": -10, "message_thread_id": 41})
                if len(tasks) == 2:
                    started.set()
                    await asyncio.Event().wait()
            return {}

        async def dialog(*args):
            await started.wait()
            return "OK"

        message = {"chat": {"id": -10}, "from": {"id": 5}, "message_id": 77,
                   "text": "@bot вопрос", "is_topic_message": True, "message_thread_id": 41}
        with patch.object(asyncio, "sleep", AsyncMock()) as delay:
            await asyncio.wait_for(gateway["handle"]({"message": message}, call, -10, "bot",
                                                     None, dialog, gateway["access_settings"]({"mode":"all_members"})), 2)
        self.assertTrue(3 < delay.await_args.args[0] <= 4)
        self.assertEqual(actions, ["sendChatAction", "sendChatAction", "sendRichMessage"])
        self.assertTrue(tasks[0].done())

    async def test_status_error_does_not_break_answer(self):
        async def dialog(*args):
            await asyncio.sleep(0)
            return "OK"

        call = AsyncMock(side_effect=[gateway["TelegramError"](429), {}])
        message = {"chat": {"id": -10}, "from": {"id": 5}, "message_id": 77, "text": "@bot вопрос"}
        with self.assertLogs(gateway["LOG"], "WARNING"):
            await gateway["handle"]({"message": message}, call, -10, "bot", None, dialog, gateway["access_settings"]({"mode":"all_members"}))
        self.assertEqual([a.args[0] for a in call.await_args_list], ["sendChatAction", "sendRichMessage"])
        self.assertNotIn("message_thread_id", call.await_args_list[0].args[1])

    async def test_dialog_timeout_stops_typing(self):
        tasks = []

        async def dialog(*args):
            await asyncio.sleep(0)
            raise asyncio.TimeoutError()

        async def call(method, payload, **kwargs):
            if method == "sendChatAction":
                tasks.append(asyncio.current_task())
            return {}
        message = {"chat": {"id": -10}, "from": {"id": 5}, "message_id": 77, "text": "@bot вопрос"}
        with self.assertLogs(gateway["LOG"], "WARNING"):
            await gateway["handle"]({"message": message}, call, -10, "bot", None, dialog, gateway["access_settings"]({"mode":"all_members"}))
        self.assertTrue(tasks[0].done())


class Rounds(unittest.TestCase):
    def run_dialog(self, question, responses, limits=None, evidence=None, catalog=None):
        session = AsyncMock()
        tool = NS(name="get_wazuh_alerts", description="Events", inputSchema={"type": "object"})
        session.list_tools.return_value = NS(tools=catalog or [tool], nextCursor=None)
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

    def test_live_inventory_subset_in_dialog(self):
        name = "search_service_inventory"
        schema = {"type": "object", "properties": {"service_id": {"type": "string"}}}
        permitted = NS(name=name, description="Service inventory", inputSchema=schema)
        denied = NS(name="get_agent_os", annotations=NS(readOnlyHint=False))
        call = self.tool()
        call.output[0].name = name
        call.output[0].arguments = '{"service_id":"example"}'
        data = {"data": {"services": [{"agent_id":"123"}], "total_matches":1,
                         "coverage":{"agents_with_inventory":1, "agents_in_scope":2, "agents_without_inventory":1}}}
        self.run_dialog("inventory", [call, self.text("draft"), review(coverage="partial"), self.text("result")],
                        catalog=[permitted, denied], evidence=data)
        self.assertEqual([t["name"] for t in self.calls[0]["tools"]], [name])
        self.assertEqual(self.calls[0]["tools"][0]["parameters"], schema)
        self.assertIn("service_id", self.calls[0]["instructions"])
        self.assertNotIn(denied.name, self.calls[0]["instructions"])
        self.assertIn("agents_without_inventory", str(self.calls[1]["input"]))
        self.assertIn("query_mcp_result", [t["name"] for t in self.calls[1]["tools"]])
        self.session.call_tool.assert_awaited_once()

    def test_review_timeout_uses_evidence_without_draft(self):
        result = self.run_dialog("q",[self.tool(),self.text("private-draft"),asyncio.TimeoutError(),
                                      self.text("Предварительные данные")],evidence={"items":[{"id":"abc"}],"total":1})
        self.assertIn("Самопроверка не завершена",result)
        self.assertNotIn("private-draft",str(self.calls[-1]["input"]))
        self.assertTrue(self.states[-1]["review_incomplete"])
        self.assertEqual(self.calls[-1]["tools"],[])
        self.assertTrue(all(x["request_timeout_seconds"]>=10 for x in self.states))

    def test_final_timeout_uses_validated_review(self):
        result = self.run_dialog("q",[self.text("private-draft"),review(coverage="partial",summary="Есть данные"),
                                       asyncio.TimeoutError()])
        self.assertIn("Есть данные",result)
        self.assertIn("частично",result)
        self.assertNotIn("private-draft",result)

    def test_phase_deadlines_skip_short_requests(self):
        now = [0.0]
        scope = gateway["answer_dialog"].__globals__
        real_tool = scope["dialog_tool"]
        async def slow_tool(*args, **kwargs):
            result = await real_tool(*args, **kwargs)
            now[0] = 168.2 if args[8]=="work" else 198.4
            return result
        with patch.dict(scope, time=NS(monotonic=lambda:now[0]),dialog_tool=slow_tool):
            result = self.run_dialog("q",[self.tool(),self.tool(),self.text("Неполный ответ")],
                                     evidence={"items":[{"id":"abc"}],"total":1})
        self.assertIn("Неполный ответ",result)
        self.assertEqual([x["phase"] for x in self.states],["work","verify","final"])
        self.assertTrue(all(x["request_timeout_seconds"]>=10 for x in self.states))
        self.assertIn("time_reserved",self.logs)

    def test_explanation_and_usage(self):
        q = "Чем отличается событие от инцидента?"
        result = self.run_dialog(q, [self.text("Тезис"), review(), self.text("Пояснение")])
        self.assertEqual(result, "Пояснение")
        self.session.call_tool.assert_not_awaited()
        self.assertEqual([s["phase"] for s in self.states], ["work", "verify", "final"])
        self.assertEqual(self.logs.count("Telegram LLM round="), 3)
        self.assertTrue(self.calls[1]["text"]["format"]["strict"])
        self.assertNotIn("text", self.calls[-1])
        self.assertIn("input_tokens=42 cached_tokens=4 output_tokens=15 reasoning_tokens=8", self.logs)
        for secret in (q, "test-key", "private-quote", result):
            self.assertNotIn(secret, self.logs)

    def test_long_table_and_call_cap(self):
        table = "| ID | Событие |\n| --- | --- |\n" + "\n".join(
            f"| {n} | Событие {n} |" for n in range(400))
        result = self.run_dialog("Покажи все события таблицей", [self.tool(), review(), self.text(table)],
                                 {"max_tool_calls": 1, "max_output_tokens": 511,
                                  "final_max_output_tokens": 9000, "api_timeout_seconds": 42},
                                 {"events": [{"id": n, "name": f"Событие {n}"} for n in range(400)],
                                  "total_matches": 400})
        self.assertEqual(result, table)
        self.assertEqual(len(gateway["dialog_blocks"](result)[0]["cells"]), 401)
        self.assertEqual(self.states[-1]["stop_reason"], "max_tool_calls")
        self.assertEqual(self.calls[-1]["tools"], [])
        self.assertEqual([c["max_output_tokens"] for c in self.calls], [511, 511, 9000])
        self.assertEqual(self.calls[1]["tools"], [])
        self.assertEqual(self.states[1]["phase"], "verify")
        self.assertEqual(self.states[0]["request_timeout_seconds"], 42)

    def test_char_budget(self):
        self.run_dialog("Сколько событий?", [self.tool(), review(), self.text("Одно")],
                        {"max_tool_result_chars": 12, "max_total_tool_chars": 8})
        self.assertEqual(self.states[0]["tool_result_chars_available"], 8)
        self.assertEqual(self.states[-1]["stop_reason"], "max_total_tool_chars")
        self.assertIn("tool_chars=8", self.logs)

    def test_incomplete_rounds(self):
        cutoff = NS(output=[], status="incomplete", output_text="partial",
                    incomplete_details=NS(reason="max_output_tokens"))
        result = self.run_dialog("Дай сводку", [self.tool(), cutoff, review(), self.text("Вывод")])
        self.assertEqual(result, "Вывод")
        self.assertEqual(self.states[-1]["stop_reason"], "max_output_tokens")
        self.assertNotIn("partial", str(self.calls[-1]["input"]))
        self.assertIn("phase=work status=incomplete reason=max_output_tokens", self.logs)
        result = self.run_dialog("Повтори", [self.text("Черновик"), review(), cutoff])
        self.assertIn("токенов", result)
        self.assertIn("phase=final status=incomplete reason=max_output_tokens", self.logs)

    def test_api_timeout(self):
        result = self.run_dialog("Статус", [asyncio.TimeoutError("private-error")])
        self.assertIn("время", result)
        self.assertIn("reason=api_timeout", self.logs)
        self.assertNotIn("private-error", self.logs)

    def test_verify_can_correct_selection_and_log_parameters(self):
        data = {"items": [{"category": "X", "tags": ["X"], "id": "01"},
                          {"category": "X", "tags": ["Y"], "id": "02"}], "total": 2}

        def local_query(field, call_id):
            args = dict(table="t1", filters=[dict(field=field, op="eq", value="X")],
                        select=["id"], sort="id", limit=20)
            return NS(status="completed", output=[NS(type="function_call", name=local.NAME,
                                                     arguments=json.dumps(args), call_id=call_id)])

        result = self.run_dialog("Сколько объектов категории X?", [
            self.tool(), local_query("tags", "first"), self.text("1 объект"),
            local_query("category", "second"), review(summary="2 объекта по category"), self.text("Два")],
            evidence=data)
        self.assertEqual(result, "Два")
        self.assertEqual([s["phase"] for s in self.states][-3:], ["verify", "verify", "final"])
        self.assertEqual(self.calls[3]["input"][-1]["content"], "1 объект")
        self.assertEqual(json.loads(self.calls[4]["input"][-1]["output"])["matched"], 2)
        self.assertIn("2 объекта по category", self.calls[-1]["input"][-1]["content"])
        self.assertNotIn("2 объекта по category", self.logs)
        self.assertIn("status=ok scope=ok coverage=ok consistency=ok", self.logs)
        self.assertIn("tool_calls=3", self.logs)
        lines = [s for s in self.logs.splitlines() if " params=" in s]
        self.assertEqual(len(lines), 2)
        self.assertIn("phase=verify", lines[-1])
        details = json.loads(lines[-1].split(" params=")[1])
        self.assertEqual(details["filters"], [dict(field="category", op="eq", value="X")])
        self.assertEqual((details["limit"], details["sort"], details["select"]), (20, "id", ["id"]))

    def test_review_required_and_invalid_review_not_published(self):
        for r in [self.text("READY"), self.text("{}"), review(coverage="bad"),
                  review(summary=""), asyncio.TimeoutError()]:
            with self.subTest(r=r):
                result = self.run_dialog("Вопрос", [self.text("Черновик"), r])
                self.assertNotIn("Черновик", result)
                self.assertIn("status=failed reason=", self.logs)
                self.assertNotIn("phase=final", self.logs)

    def test_review_limits_qualification(self):
        for status, expected in (("partial", "частично"), ("conflict", "расхождения")):
            answer = self.run_dialog("Вопрос", [self.text("Тезис"), review(coverage=status),
                                                 self.text("Доступная часть")])
            self.assertIn(expected, answer)
            self.assertEqual(self.states[-1]["review"]["coverage"], status)

    def test_local_log_redaction(self):
        filters = [dict(field=k, op="contains", value=v) for k, v in [
            ("message", "private-message"), ("label", "Bearer dontprint"), ("name", "token=abc"),
            ("description", "private-text"), ("tag", "bad\\nline"), ("session_id", "77")]]
        params = json.loads(gateway["local_parameters"]({"table": "t1", "filters": filters,
                                                         "group_by": ["id"], "count_only": True}))
        self.assertTrue(all(c["value"] == "[REDACTED]" for c in params["filters"]))
        self.assertTrue(params["count_only"])
        self.assertEqual(params["group_by"], ["id"])
        bad = NS(status="completed", output=[NS(type="function_call", name=local.NAME,
                 arguments='{"table":"t1","invalid":"private-value"}', call_id="invalid")])
        self.run_dialog("Вопрос", [self.tool(), bad, self.text("Нет"), review(coverage="partial"),
                                    self.text("Нет данных")], evidence={"items": [{"n": 1}]})
        self.assertIn("local query rejected", self.logs)
        self.assertNotIn("private-value", self.logs)


if __name__ == "__main__":
    unittest.main()
