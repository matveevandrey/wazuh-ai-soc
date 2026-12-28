"""Read-only synthetic end-to-end checks for the gateway's batch tool."""
import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path
import runpy
import sys
import time
from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, patch

TOOLS = Path(__file__).resolve().parents[1] / "tools"
with patch.object(sys, "path", [str(TOOLS), *sys.path]):
    import telegram_local as local
    import telegram_batch as batch

gw = runpy.run_path(str(TOOLS/"install-telegram-gateway.py"))
NAME = "get_agent_packages"
FILTER = [dict(field="zone", op="eq", value="X")]
QUERY = dict(table="t1", tool=NAME, bind={"agent_id":"id"}, arguments={"package_name":"Example"},
             filters=FILTER, keep=["id","os.name"], select=["data.status"])


def response(data):
    return NS(isError=False, structuredContent=data)


def tool(name=NAME):
    return NS(name=name, description="test", inputSchema={
        "type":"object", "required":["agent_id","package_name"],
        "properties":{"agent_id":{"type":"string"}, "package_name":{"type":"string"}}})


def source(count=54):
    return [{"id":f"{n:03}", "zone":"x" if n<=count else "y", "os":{"name":"OS"}}
            for n in range(1,count+3)]


def store(rows, total=None, **kw):
    obj = {"items":rows, "total":total if total is not None else len(rows)}
    s = local.LocalResults(**kw)
    s.add("get_wazuh_agents",obj)
    return s


class Series(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.data = store(source())
        self.session = AsyncMock()
        self.session.call_tool.return_value = response({"data":{"status":"installed"}})
        self.catalog = {NAME:tool()}

    async def execute(self, q=None, budget=60000, seconds=5, **overrides):
        item = NS(name=batch.NAME, arguments=json.dumps(QUERY if q is None else q))
        return await gw["dialog_tool"](self.session,self.catalog,item,budget,self.data,local,
                                      gw["DEFAULT_LIMITS"],"test","work",2,
                                      batch=gw["batch_settings"](overrides),deadline=time.monotonic()+seconds)

    async def test_preflight_cached_correction_across_172_rows(self):
        self.data = store(source(172))
        self.session.call_tool.return_value = response({"data":{"affected_items":[
            {"name":"demo", "n":2}, {"name":"other", "n":5}], "total_affected_items":2,
            "token":"sensitive"}})
        with self.assertLogs(gw["LOG"], "INFO") as logs:
            bad = json.loads(await self.execute(dict(QUERY,select=["bad.path"])))
            self.assertTrue(bad["preflight_stopped"])
            self.assertEqual((bad["attempts"],bad["processed"],bad["pending"]),(3,3,169))
            self.assertIn("data.affected_items.name",bad["available_paths"])
            self.assertNotIn("sensitive",str(self.data.cache))
            good = dict(QUERY,select=["data.affected_items[].name"],array_path="data.affected_items",
                        item_filters=[dict(field="name",op="eq",value="demo"),dict(field="n",op="gte",value=2)])
            fixed = json.loads(await self.execute(good))
        self.assertNotIn("demo", str(logs.output))
        self.assertEqual(fixed["cache_hits"],3)
        self.assertEqual(self.session.call_tool.await_count,172)
        self.assertTrue(fixed["complete"])
        self.assertEqual(fixed["states"],{"ok":172})
        query = {"table":fixed["table"],"select":["result.data.affected_items[].name"],"limit":1}
        first = json.loads(self.data.query(query,6000))
        self.assertEqual(first["rows"][0]["data"][query["select"][0]],["demo"])
        none = dict(good, item_filters=[dict(field="name",op="eq",value="demo"),
                                      dict(field="n",op="gt",value=3)])
        again = json.loads(await self.execute(none))
        self.assertEqual(again["attempts"],0)
        self.assertEqual(self.data.saved[again["table"]][1][0]["result"]["data.affected_items[].name"],[])

    async def test_resume_only_transient_rows(self):
        self.data = store(source(4))
        ok = response({"data":{"status":"ok"}})
        self.session.call_tool.side_effect = [ok, asyncio.TimeoutError(), ok, ok, ok]
        first = json.loads(await self.execute(max_retries=0))
        self.assertEqual((first["processed"],first["pending"]),(3,1))
        resume = dict(QUERY,resume_table=first["resume_table"])
        self.assertIn("resume_table", await self.execute(dict(resume,keep=["id"])))
        result = json.loads(await self.execute(resume))
        self.assertEqual(result["states"],{"ok":4})
        self.assertTrue(result["complete"])
        self.assertEqual(result["attempts"],1)
        self.assertEqual(self.session.call_tool.await_args.kwargs["arguments"]["agent_id"],"002")

    async def test_cache_scope_eviction_and_disabled(self):
        await self.execute(cache_size="1MB",cache_rows=2)
        self.assertLessEqual(self.data.cache_bytes,local.MB)
        self.assertEqual(self.data.evictions,52)
        self.assertLessEqual(self.data.cache_bytes+self.data.used_bytes,self.data.max_bytes)
        self.assertLessEqual(self.data.cache_rows+self.data.rows,self.data.max_rows)
        self.assertFalse(store(source()).cache)
        other = dict(QUERY,select=[],arguments={"package_name":"different"})
        self.assertEqual(json.loads(await self.execute(other))["cache_hits"],0)
        self.data = store(source(2))
        await self.execute(cache_size="0MB")
        self.assertFalse(self.data.cache)

    async def test_invalid_filter_and_unknown(self):
        bad = dict(QUERY,array_path="data.items",item_filters=[dict(field="name",op="unknown",value="z")])
        self.assertIn("фильтры",await self.execute(bad))
        self.session.call_tool.assert_not_awaited()
        self.session.call_tool.return_value = response({"data":{"items":[{"x":1}]}})
        bad.update(item_filters=[dict(field="name",op="eq",value="z")],select=["data.items"])
        self.assertEqual(json.loads(await self.execute(bad))["states"],{"missing_fields":3,"not_started":51})

    def test_nested_and_partial(self):
        data = {"data":{"items":[{"tags":[{"n":1},{"n":2}]},{"tags":[]}],"total":3}}
        for path in ("data.items.tags.n","data.items[].tags[].n"):
            self.assertEqual(batch.project(data,[path]), ("partial",{path:[[1,2],[]]}))
        self.assertEqual(batch.project([{"x":3}],["[].x"]),("ok",{"[].x":[3]}))
        self.assertEqual(batch.project({"items":[{"x":3},{}]},["items.x"]),
                         ("partial",{"items.x":[3,None]}))
        self.assertEqual(batch.project({"items":[]},["items.n"]),("ok",{"items.n":[]}))
        self.assertEqual(batch.project({"items":[{"other":2}]},["items.n"]),("missing_fields",None))

    async def test_deadline_and_resume_keep_success(self):
        self.data = store(source(5))
        ok = response({"data":{"status":"ok"}})
        async def stall(name, arguments):
            if arguments["agent_id"] == "002":
                await asyncio.sleep(10)
            return ok
        self.session.call_tool.side_effect = stall
        first = json.loads(await self.execute(seconds=.15, max_concurrent_requests=1))
        self.assertEqual((first["processed"],first["pending"]),(1,4))
        self.session.call_tool.side_effect = None
        result = json.loads(await self.execute(dict(QUERY,resume_table=first["resume_table"])))
        self.assertEqual((result["attempts"],result["processed"],result["pending"]),(4,5,0))
        self.assertTrue(result["complete"])

    def test_adaptive_reserve_and_pacing(self):
        cfg = gw["batch_settings"]({})
        self.assertEqual(batch.read_rate(cfg),90)
        self.assertEqual(batch.read_rate(dict(cfg,requests_per_minute=30)),30)
        self.assertEqual(gw["phase_deadlines"](240,cfg),(170,200))
        self.assertEqual(gw["phase_deadlines"](240,dict(cfg,review_reserve_seconds=60)),(140,200))

    async def test_large_refilter_without_network(self):
        self.data = store(source(172))
        async def read(name, arguments):
            data = [{"name":"other","value":"a"*230} for _ in range(205)]
            if int(arguments["agent_id"]) <= 7:
                data[0]["name"] = "target"
            return response({"data":{"affected_items":data, "total_affected_items":205}})
        self.session.call_tool.side_effect = read
        def query(value, **kw):
            return dict(QUERY,select=["data.affected_items[].name"],array_path="data.affected_items",
                        item_filters=[dict(field="name",op="eq",value=value)], **kw)
        first = json.loads(await self.execute(query("none"), seconds=35))
        self.assertEqual(first["rows_with_matches"],0)
        self.assertGreater(self.data.cache_bytes,8000000)
        self.assertGreater(self.data.cache_rows,25000)
        self.assertEqual(self.data.evictions,0)
        self.assertNotIn("rows", first)
        result = await self.execute(query("target",cache_only=True), seconds=35)
        self.assertLess(len(result),4096)
        second = json.loads(result)
        self.assertEqual((second["cache_hits"],second["attempts"],second["rows_with_matches"]),(172,0,7))
        self.assertEqual(len(second["match_preview"]),3)
        self.assertEqual(self.data.checkpoint["positive"],7)
        self.assertIn("не завершена",self.data.fallback())
        self.assertEqual(self.session.call_tool.await_count,172)
        self.assertNotIn("target", self.data.fallback())

    async def test_installer_smoke_uses_three_reads(self):
        check = runpy.run_path(str(TOOLS/"check-telegram-dialog.py"))["check_batch"]
        async def handler(name, arguments):
            return response({"data":{"affected_items":[{"id":arguments["agent_id"]}],
                                      "total_affected_items":1}})
        self.session.call_tool.side_effect = handler
        name = "get_wazuh_agents"
        entry = NS(name=name,inputSchema={"properties":{"agent_id":{"type":"string"}}})
        with patch.dict(sys.modules, telegram_batch=batch, telegram_local=local):
            await check(NS(dialog_tool=gw["dialog_tool"]),self.session,{name:entry},self.data,
                        "t1",gw["DEFAULT_BATCH"],gw["DEFAULT_LIMITS"])
        self.assertEqual(self.session.call_tool.await_count,3)

    async def test_over_budget_requires_partial_opt_in(self):
        from telegram_transport import Gate, LimitedSession
        gate = Gate()
        gate.next_start = time.monotonic()+30
        self.session = LimitedSession(self.session,gw["DEFAULT_BATCH"],"test",gate)
        plan = json.loads(await self.execute())
        self.assertFalse(plan["executed"])
        self.assertEqual(plan["estimate"]["reachable_rows"],0)
        data = json.loads(await self.execute(dict(QUERY,allow_partial=True)))
        self.assertEqual(data["states"],{"deadline":54})
        self.assertEqual(data["attempts"],0)

    async def test_plan_and_cache_only_miss(self):
        self.data = store(source(4))
        plan = json.loads(await self.execute(dict(QUERY,estimate_only=True),seconds=1))
        self.assertFalse(plan["executed"])
        self.assertEqual(plan["estimate"]["network_reads"],4)
        self.assertLess(plan["estimate"]["reachable_rows"],4)
        miss = json.loads(await self.execute(dict(QUERY,cache_only=True)))
        self.assertEqual(miss["states"],{"cache_miss":4})
        self.assertEqual(miss["pending"],4)
        self.session.call_tool.assert_not_awaited()
        result = json.loads(await self.execute(dict(QUERY,resume_table=miss["resume_table"]),cache_rows=2))
        self.assertEqual(result["processed"],4)
        self.assertEqual(self.data.evictions,2)
        result = json.loads(await self.execute(cache_rows=2))
        self.assertEqual((result["attempts"],result["cache_hits"]),(2,2))

    async def test_bound_and_order_and_filter(self):
        running = peak = 0

        async def request(name,arguments):
            nonlocal running, peak
            running += 1
            peak = max(peak,running)
            await asyncio.sleep(.001 if int(arguments["agent_id"])%2 else 0)
            running -= 1
            return response({"data":{"status":arguments["agent_id"]},"token":"private-value"})

        self.session.call_tool.side_effect = request
        with self.assertLogs(gw["LOG"],"INFO") as logs:
            data = json.loads(await self.execute(inline_chars=60000))
        self.assertEqual((peak,data["matched"],data["attempts"],data["complete"]),(5,54,54,True))
        self.assertEqual(data["states"],{"ok":54})
        self.assertEqual([x["result"]["data.status"] for x in data["rows"]],
                         [f"{i:03}" for i in range(1,55)])
        self.assertNotIn("private-value",str(data))
        self.assertNotIn("Example",str(logs.output))
        self.assertIn("attempts=54",str(logs.output))
        query = {"table":data["table"],"filters":[dict(field="result.data.status",op="eq",value="001")],
                 "select":["source.os.name","source.id"]}
        page = json.loads(self.data.query(query,2000))
        self.assertEqual(page["rows"][0]["data"],{"source.os.name":"OS","source.id":"001"})

    async def test_repeated_inputs_and_preservation_of_errors(self):
        rows = source(5)[:5]
        rows[1]["id"] = "001"
        del rows[2]["id"]
        self.data = store(rows)
        self.session.call_tool.side_effect = [
            NS(isError=False,content=[NS(type="text",text='Result:\n{"data":{"status":"not_found"}}')]),
            NS(isError=True), NS(isError=False,content=[NS(type="text",text="broken")])]
        data = json.loads(await self.execute())
        self.assertEqual(data["states"],{"ok":2,"missing_input":1,"mcp_error":1,"unreadable":1})
        self.assertFalse(data["complete"])
        self.assertEqual(data["attempts"],3)
        self.assertEqual([r["source_ref"] for r in data["rows"]],[f"t1:{i}" for i in range(5)])
        self.assertEqual(data["rows"][1]["result"]["data.status"],"not_found")
        self.assertNotIn("result",data["rows"][3])

    async def test_refusal_before_any_request(self):
        for extra in (dict(tool="delete_agent"),dict(tool=batch.NAME),dict(tool=local.NAME),
                      dict(bind={"agent_id":"wrong"}),dict(arguments={}),dict(table="t999"),
                      dict(arguments={"agent_id":"001","package_name":"Z"}),dict(offset=-1),
                      dict(limit=301),dict(bind={"other":"id"}),dict(filters=[{"x":1}])):
            self.assertFalse((await self.execute(dict(QUERY,**extra))).startswith("{"))
        self.catalog[NAME].annotations=NS(destructiveHint=True)
        await self.execute()
        await self.execute(enabled=False)
        self.session.call_tool.assert_not_awaited()

    async def test_page_and_budget(self):
        first = json.loads(await self.execute(budget=600,max_requests_per_batch=30))
        self.assertEqual(first["next_offset"],30)
        self.assertFalse(first["complete"])
        self.assertNotIn("rows",first)
        self.assertEqual(len(self.data.saved[first["table"]][1]),30)
        second = json.loads(await self.execute(dict(QUERY,offset=30),max_requests_per_batch=30))
        self.assertIsNone(second["next_offset"])
        self.assertEqual(second["rows"][0]["source"]["id"],"031")
        self.assertEqual(self.session.call_tool.await_count,54)

    async def test_timeout_retry_and_cancel(self):
        self.session.call_tool.side_effect = [asyncio.TimeoutError(), response({"data":{"status":"ok"}})]
        data = json.loads(await self.execute(dict(QUERY,limit=1)))
        self.assertEqual((data["attempts"],data["states"]),(2,{"ok":1}))
        self.data = store(source())  # Test the transport in a fresh question without a cached success.
        self.session.call_tool.side_effect = asyncio.TimeoutError()
        data = json.loads(await self.execute(dict(QUERY,limit=1),max_retries=0))
        self.assertEqual(data["states"],{"timeout":1})
        stopped = asyncio.Event()
        async def stall(*args,**kwargs):
            try:
                await asyncio.sleep(10)
            finally:
                stopped.set()
        self.session.call_tool.side_effect = stall
        data = json.loads(await self.execute(seconds=.1,max_concurrent_requests=1))
        self.assertEqual(data["states"],{"deadline":1,"not_started":53})
        self.assertTrue(stopped.is_set())

    async def test_partial_and_secret_cleaning(self):
        self.data = store(source(1),total=25)
        self.session.call_tool.return_value = response({"data":{"items":[{"ok":1,"token":"private"}],
            "total":3,"full_log":"discard","note":"password=private"}})
        result = await self.execute(dict(QUERY,select=[]))
        self.assertNotIn("private",result)
        self.assertNotIn("discard",result)
        self.assertEqual(json.loads(result)["states"],{"partial":1})
        self.assertFalse(self.data.saved["t2"][0]["complete"])

    async def test_local_limits(self):
        self.data = store(source(1),max_tables=1)
        await self.execute()
        self.session.call_tool.assert_not_awaited()
        self.data = store(source(1),max_bytes=2000)
        self.session.call_tool.return_value = response({"data":{"status":"Я"*1500}})
        info = json.loads(await self.execute())
        self.assertEqual(info["states"],{"storage_limit":1})
        self.assertFalse(info["complete"])
        self.assertLess(self.data.used_bytes,2000)

    async def test_schema_and_readonly(self):
        self.data = store([dict(zone="x",id=11),dict(zone="x",id="011")])
        await self.execute(dict(QUERY,keep=["id"],arguments={"package_name":False}))
        self.session.call_tool.assert_not_awaited()
        data = json.loads(await self.execute(dict(QUERY,keep=["id"])))
        self.assertEqual(data["states"],{"invalid_input":1,"ok":1})
        self.session.call_tool.assert_awaited_once_with(NAME,arguments={"agent_id":"011","package_name":"Example"})

    async def test_no_matches(self):
        self.data = store(source(0))
        result = json.loads(await self.execute())
        self.assertEqual(result["matched"],0)
        self.session.call_tool.assert_not_awaited()

    async def test_live_check_fixture(self):
        checker = runpy.run_path(str(TOOLS/"check-telegram-dialog.py"))
        read = "get_wazuh_agents"
        async def answer(name,arguments):
            return response({"data":{"affected_items":[{"id":arguments["agent_id"]}],"total_affected_items":1}})
        self.session.call_tool.side_effect = answer
        agent_tool = tool(read)
        agent_tool.inputSchema["required"] = []
        await checker["check_batch"](NS(**gw),self.session,{read:agent_tool},self.data,"t1",
                                     gw["DEFAULT_BATCH"],gw["DEFAULT_LIMITS"])
        self.assertEqual(self.session.call_tool.await_count,3)


class Dialog(unittest.TestCase):
    def test_config(self):
        cfg = json.loads((TOOLS.parent/"rootfs/etc/wazuh-ai/config.json").read_bytes())
        self.assertEqual(gw["batch_settings"]({}),cfg["batch_mcp"])
        self.assertEqual(cfg["telegram_dialog"],gw["DEFAULT_LIMITS"])
        for bad in (None,{"enabled":1},{"max_concurrent_requests":0},{"max_retries":-1},
                    {"max_requests_per_batch":True},{"request_timeout_seconds":0},{"foo":1}):
            with self.assertRaises(ValueError):
                gw["batch_settings"](bad)

    def test_one_dialog_call_for_54_requests(self):
        session = AsyncMock()
        read = "get_wazuh_agents"
        session.list_tools.return_value = NS(tools=[tool(),tool(read)],nextCursor=None)
        async def request(name,arguments):
            if name==read:
                return response({"items":source(),"total":56})
            return response({"data":{"status":"ok"}})
        session.call_tool.side_effect=request
        @asynccontextmanager
        async def opened(*args):
            yield session, "test"
        def call(name, args):
            return NS(status="completed",output=[NS(type="function_call",name=name,
                      arguments=json.dumps(args),call_id=name)])
        def text(value):
            return NS(output=[],status="completed",output_text=value)
        client = AsyncMock()
        client.__aenter__.return_value = client
        client.responses.create.side_effect = [
            call(read,{}),call(batch.NAME,QUERY),text("draft"),
            text(json.dumps(dict(scope="ok",coverage="ok",consistency="ok",summary="54"))),text("54")]
        answer = gw["answer_dialog"]
        with patch.dict(sys.modules,{"openai":NS(AsyncOpenAI=lambda **kwargs:client)}), \
             patch.dict(answer.__globals__,open_mcp=opened):
            result=asyncio.run(answer("",None,dict(model="test",openai_api_key="test",instructions="test"),"test",""))
        self.assertEqual(result,"54")
        calls = [c.kwargs for c in client.responses.create.await_args_list]
        self.assertNotIn(batch.TOOL,calls[0]["tools"])
        self.assertIn(batch.TOOL,calls[1]["tools"])
        self.assertEqual(calls[-1]["tools"],[])
        self.assertEqual(session.call_tool.await_count,55)
        self.assertEqual(json.loads(calls[2]["instructions"].splitlines()[-1])["tool_calls_available"],10)
        self.assertEqual(json.loads(calls[2]["input"][-1]["output"])["states"],{"ok":54})
        self.assertEqual([c["max_output_tokens"] for c in calls],[3500]*4+[16000])


if __name__=="__main__":
    unittest.main()
