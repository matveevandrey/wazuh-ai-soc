"""Read-only gateway recovery and transport checks. No external connections."""
import asyncio
import json
from pathlib import Path
import runpy
import sys
import tempfile
import time
from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, patch

TOOLS = Path(__file__).resolve().parents[1] / "tools"
with patch.object(sys, "path", [str(TOOLS), *sys.path]):
    import telegram_local as local
    import telegram_batch as batch
    import telegram_transport as tr

gw = runpy.run_path(str(TOOLS / "install-telegram-gateway.py"))
NAME = "get_wazuh_agents"
CUT = NS(isError=False, content=[NS(type="text", text='{"data":\n\n[Truncated: the result exceeded 250,000 characters.]')])
CFG = gw["batch_settings"]({"requests_per_minute": 60000, "upstream_requests_per_minute": 60000})


def page(rows, total):
    return NS(isError=False, structuredContent={"data":{"affected_items":rows,"total_affected_items":total}})


class Recovery(unittest.IsolatedAsyncioTestCase):
    async def test_local_admission_deadline_is_not_a_429(self):
        gate = tr.Gate()
        session = tr.LimitedSession(AsyncMock(),CFG,"test",gate)
        gate.next_start = time.monotonic()+10
        with self.assertRaises(tr.AdmissionDeadline):
            await session.read(NAME,{},5,time.monotonic()+1)
        gate.pause(20)
        with self.assertRaises(tr.Throttled):
            await session.read(NAME,{},5,time.monotonic()+1)
        self.assertEqual(session.attempts,0)

    async def fetch(self, props, replies, **params):
        self.store = local.LocalResults()
        self.client = AsyncMock()
        self.client.call_tool.side_effect = replies
        schema = {"properties":{"limit":{"type":"integer","maximum":500}, **props}}
        item = NS(name=NAME,arguments=json.dumps({"limit":20,**params}))
        return await gw["read_result"](self.client, {NAME:NS(inputSchema=schema)}, item, 60000,
                                       self.store, batch=CFG)

    async def test_enum(self):
        rows = [dict(id="01",zone="x"),dict(id="02",zone="y")]
        await self.fetch({"zone":{"enum":["x","y","z"]}},[CUT,page(rows[:1],2),page(rows[:1],1),
                                                          page(rows[1:],1),page([],0)])
        meta, result, _ = self.store.saved["t1"]
        self.assertTrue(meta["complete"])
        self.assertEqual(result,rows)

    async def test_duplicates_and_existing_filters(self):
        rows = [dict(id="01",zone="x"),dict(id="01",zone="y")]
        schema = {"zone":{"enum":["x","y"]}}
        await self.fetch(schema,[CUT,page(rows[:1],2),page(rows[:1],1),page(rows[1:],1)])
        self.assertFalse(self.store.summary()[0]["complete"])
        await self.fetch(schema,[CUT,page(rows[:1],2)],zone="x")
        self.assertEqual(self.client.call_tool.await_count,2)
        self.assertFalse(self.store.summary()[0]["complete"])

    async def test_offset_and_overlap(self):
        rows = [{"id":i} for i in range(3)]
        for tail, full in [(rows[2:],True),(rows[:1],False)]:
            await self.fetch({"offset":{"type":"integer"}},[CUT,CUT,page(rows[:2],3),page(tail,3)])
            self.assertIs(self.store.summary()[0]["complete"],full)
            self.assertEqual(self.client.call_tool.await_args.args[1]["offset"],2)

    async def test_unavailable_pagination(self):
        await self.fetch({},[CUT,page([{"id":"a"}],15)])
        self.assertFalse(self.store.summary()[0]["complete"])
        result = await self.fetch({},[CUT,CUT,CUT,CUT,CUT,CUT])
        self.assertFalse(self.store.saved)
        self.assertIn("обрезан",result)

    async def test_partial_batch_keeps_successes(self):
        gate, sdk = tr.Gate(), AsyncMock()
        src = local.LocalResults()
        src.add(NAME, {"items":[{"id":"01"},{"id":"02"},{"id":"03"}],"total":3})
        class Failure(Exception):
            error = NS(code=tr.THROTTLED)
        async def answer(name,arguments):
            if arguments["key"]=="02":
                gate.pause(60)
                raise Failure()
            return page([arguments],1)
        sdk.call_tool.side_effect = answer
        permitted = {NAME:NS(inputSchema={"properties":{"key":{"type":"string"}}})}
        cfg = dict(CFG,max_concurrent_requests=1)
        result = await batch.execute(tr.LimitedSession(sdk,cfg,"test",gate),permitted,
            dict(table="t1",tool=NAME,bind={"key":"id"}),src,cfg,60000,gw["batch_evidence"],
            time.monotonic()+3,gw["LOG"],"test","work",1)
        data = json.loads(result)
        self.assertEqual(data["states"],{"ok":1,"rate_limited":2})
        self.assertFalse(data["complete"])
        self.assertEqual(data["rows"][0]["result"]["data"]["affected_items"],[{"key":"01"}])
        self.assertEqual(sdk.call_tool.await_count,2)

    async def test_pacing_and_retry(self):
        gate = tr.Gate()
        self.assertTrue(await gate.acquire(60,time.monotonic()+1))
        self.assertFalse(await gate.acquire(60,time.monotonic()+.1))
        self.assertEqual(tr.retry_seconds("19",60),19)
        self.assertEqual(tr.retry_seconds("bad",60),60)
        with patch.object(tr.time,"time",return_value=0):
            self.assertEqual(tr.retry_seconds("Thu, 01 Jan 1970 00:00:07 GMT",60),7)
        self.assertEqual(gw["exception_types"](ExceptionGroup("secret",[
            ExceptionGroup("nested",[RuntimeError("secret")])])), "RuntimeError")

    async def test_full_batch_with_throttle(self):
        session = AsyncMock()
        gate = tr.Gate()
        src = local.LocalResults()
        src.add(NAME, {"items":[{"id":str(i)} for i in range(172)],"total":172})
        class Failure(Exception):
            error = NS(code=tr.THROTTLED)
        jobs = []
        async def answer(name,arguments):
            jobs.append(arguments["key"])
            if len(jobs) == 85:
                gate.pause(.02)
                raise Failure()
            return page([arguments],1)
        session.call_tool.side_effect = answer
        result = await batch.execute(tr.LimitedSession(session,CFG,"test",gate),
            {NAME:NS(inputSchema={"properties":{"key":{"type":"string"}}})},
            dict(table="t1",tool=NAME,bind={"key":"id"}),src,CFG,60000,gw["batch_evidence"],
            time.monotonic()+12,gw["LOG"],"test","work",1)
        data = json.loads(result)
        self.assertTrue(data["complete"])
        self.assertEqual(data["states"],{"ok":172})
        self.assertEqual(data["attempts"],173)
        self.assertEqual((len(jobs),len(set(jobs)),jobs.count(jobs[84])), (173,172,2))
        self.assertEqual([x["result"]["data"]["affected_items"][0]["key"]
                          for x in src.saved[data["table"]][1]],[str(i) for i in range(172)])

    def test_server_config(self):
        update = runpy.run_path(str(TOOLS / "update-telegram-mcp.py"))
        edit = update["edit"]
        source = b'OTHER="preserved"\nMAX_TOOL_RESPONSE_CHARS="250000"\n'
        settings = {"MAX_TOOL_RESPONSE_CHARS":2000000,"RATE_LIMIT_REQUESTS":600,"RATE_LIMIT_WINDOW":60}
        result = edit(source,settings)
        self.assertEqual(edit(result,settings),result)
        self.assertIn(b'OTHER="preserved"',result)
        self.assertIn(b'MAX_TOOL_RESPONSE_CHARS="2000000"',result)
        with self.assertRaises(ValueError):
            edit(source+source,settings)

    def test_installer_stages_stopped_gateway(self):
        # Exercise the actual deploy() code, including its preflight and startup order.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            conf, gateway = root/"config.json", root/"gateway.py"
            backup = root/"backup"
            backup.mkdir()
            conf.write_text(json.dumps(dict(model="mock",credentials_file="credentials.json",
                                            telegram_chat="-1")), encoding="utf-8")
            (root/"credentials.json").write_text(json.dumps({
                "external_context_token":"test-external", "indexer_password":"not-for-gateway",
                "telegram_token":str(gw["BOT_ID"])+":"+"a"*32, "openai_api_key":"test"
            }), encoding="utf-8")
            templates = TOOLS.parent/"rootfs/etc/wazuh-ai"
            cfg = json.loads((templates/"external-context.json").read_bytes())
            cfg["enabled"] = True
            (root/"external-context.json").write_text(json.dumps(cfg))
            mapping = "external-context-mapping.json"
            (root/mapping).write_bytes((templates/mapping).read_bytes())
            gateway.write_text("async def internal_token(): pass\napp = Starlette(lifespan=lifespan)\n",
                               encoding="utf-8")
            commands = []

            def run(*cmd):
                if cmd[:2] == ("systemctl","start"):
                    self.assertTrue((root/"telegram_transport.py").is_file())
                commands.append(cmd)

            from unittest.mock import Mock
            version = root/"VERSION"
            version.write_text("test-before")
            def path(value):
                if str(value) == "/opt/wazuh-ai/VERSION":
                    return version
                return conf if str(value) == "/etc/wazuh-ai/config.json" else Path(value)

            def atomic(dest, data, *args):
                self.assertEqual(root, dest.parent)
                dest.write_bytes(data)

            with patch.dict(gw["deploy"].__globals__, Path=path, GATEWAY=gateway,
                            SECRET=root/"secret.json", DROPIN=root/"gateway.conf",
                            DIALOG_PROMPT=root/"telegram-dialog.txt", previous_listener=lambda:None,
                            atomic=atomic, run=run, ready=lambda:commands.append(("ready",))), \
                 patch.object(tempfile,"mkdtemp",return_value=str(backup)), \
                 patch.dict("os.environ",{"SOC_TELEGRAM_ALLOWED_USER_IDS":"999"}):
                before = conf.read_bytes()
                with patch.dict(gw["deploy"].__globals__, ready=Mock(side_effect=RuntimeError("test"))):
                    with self.assertRaises(RuntimeError):
                        gw["deploy"](gateway_stopped=True, access_mode="all_members", record_version=True)
                self.assertEqual(conf.read_bytes(), before)
                self.assertEqual(version.read_text(), "test-before")
                self.assertFalse((root/"secret.json").exists())
                commands.clear()
                gw["deploy"](gateway_stopped=True, access_mode="all_members", record_version=True)
                self.assertEqual(version.read_bytes(), (TOOLS.parent/"VERSION").read_bytes())
            saved = json.loads((root/"secret.json").read_bytes())
            self.assertNotIn("not-for-gateway",str(saved))
            policy = json.loads(conf.read_bytes())["telegram_access"]
            self.assertEqual(policy, gw["access_settings"]({"mode":"all_members"}))
            self.assertEqual(saved["dialog"]["telegram_access"], policy)
            external = saved["dialog"]["external_context"]
            self.assertEqual(external["config"],cfg)
            self.assertEqual(external["token"],"test-external")
            self.assertEqual(external["mapping"],json.loads((root/mapping).read_bytes()))
            self.assertTrue((root/"external_context.py").is_file())
            self.assertEqual([cmd for cmd in commands if cmd[0] != "systemd-analyze"],
                             [("systemctl","daemon-reload"), ("systemctl","start",gw["UNIT"]),
                              ("ready",), ("systemctl","is-active","--quiet",gw["UNIT"])])

    def test_external_check_rollback(self):
        self.simulate_update("external")

    def test_530_context_check_rollback(self):
        self.simulate_update("context")

    def test_batch_rollback_includes_version_and_prompt(self):
        self.simulate_update("batch")

    def test_roll_back_on_failed_live_check(self):
        self.simulate_update("live")

    def test_roll_back_before_deploy(self):
        self.simulate_update("upstream")

    def test_gateway_stopped_during_mcp_restart(self):
        self.simulate_update("success")

    def test_storage_update_rejects_changed_model_limits_before_deploy(self):
        update = runpy.run_path(str(TOOLS / "update-telegram-mcp.py"))
        apply = update["apply"]
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp)/"config.json"
            original = {"telegram_dialog":{"max_tool_calls":12,"max_local_chars":8000000},
                        "batch_mcp":{"cache_chars":32000000}}
            config.write_text(json.dumps(original))
            unsafe = {"telegram_dialog":{"max_tool_calls":13,"max_local_size":"8MB"},
                      "batch_mcp":{"cache_size":"64MB"}}
            with patch.dict(apply.__globals__,CONFIG=config,ready=lambda:"5.3.0",run=lambda *args:None):
                with self.assertRaisesRegex(RuntimeError,"outside local storage"):
                    apply({},staged={config:json.dumps(unsafe).encode()})
            self.assertEqual(json.loads(config.read_bytes()),original)

    def test_repeat_without_mcp_restart(self):
        self.simulate_update("repeat")

    def simulate_update(self, scenario):
        update = runpy.run_path(str(TOOLS / "update-telegram-mcp.py"))
        apply = update["apply"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            backup = root / "backup"
            backup.mkdir()
            env, config = root / "server.env", root / "config.json"
            values = dict(MAX_TOOL_RESPONSE_CHARS=2000000,RATE_LIMIT_REQUESTS=600,RATE_LIMIT_WINDOW=60)
            if scenario == "context":
                values = {"WAZUH_VULN_INTEL": "true"}
            original = b'OTHER="preserved"\n'
            if scenario == "repeat":
                original = update["edit"](original,values)
            env.write_bytes(original)
            config.write_text('{"telegram_dialog":{}}')
            gwcopy = dict(update["gw"])
            for key in ("GATEWAY","SECRET","DIALOG_PROMPT","DROPIN"):
                gwcopy[key] = root/key
            commands = []
            unit, server = update["UNIT"], update["SERVER"]
            active = {unit,server}
            mcp_ready = True
            staged = root/"telegram_transport.py"
            changes = {}
            if scenario == "external":
                values = {}
                staged = root/"external_context.py"
            if scenario == "batch":
                values = {}
                changes = {root/"VERSION":b"new", gwcopy["DIALOG_PROMPT"]:b"new prompt"}
                for path in changes:
                    path.write_bytes(b"old")

            def run(*cmd):
                nonlocal mcp_ready
                commands.append(cmd)
                if cmd == ("systemctl","restart",server):
                    active.discard(unit)
                    mcp_ready = False
                elif cmd == ("systemctl","stop",unit):
                    active.discard(unit)
                elif cmd[:2] in (("systemctl","start"),("systemctl","restart")) and cmd[-1] == unit:
                    self.assertTrue(mcp_ready)
                    active.add(unit)
                elif cmd[:2] == ("systemctl","is-active"):
                    self.assertEqual(len(cmd),4)
                    self.assertIn(cmd[-1],active)
                elif cmd[-1].endswith("check-mcp-context.py") and scenario == "context":
                    raise RuntimeError("control failure")
                elif "--batch-only" in cmd and scenario in ("live","batch"):
                    for path, data in changes.items():
                        self.assertEqual(path.read_bytes(),data)
                    raise RuntimeError("control failure")

            def health(*args):
                nonlocal mcp_ready
                if scenario == "upstream" and env.read_bytes() != original:
                    raise RuntimeError("control failure")
                mcp_ready = True
                return "5.3.0" if scenario == "context" else "5.2.0"

            def deploy(*, gateway_stopped):
                self.assertTrue(mcp_ready)
                self.assertEqual(gateway_stopped, unit not in active)
                self.assertEqual(gateway_stopped, scenario not in ("repeat","batch","external"))
                staged.write_text("staged")
                run("systemctl","start" if gateway_stopped else "restart",unit)

            gwcopy.update(deploy=deploy,atomic=lambda p,b,*args:p.write_bytes(b),
                          ready=lambda:self.assertIn(unit,active))
            with patch.dict(apply.__globals__, ENV=env,CONFIG=config,gw=gwcopy,
                            run=run,ready=health,verify_settings=lambda settings:None), \
                 patch.object(tempfile,"mkdtemp",return_value=str(backup)):
                def postcheck():
                    if scenario == "external":
                        self.assertTrue(staged.exists())
                        raise RuntimeError("control failure")
                if scenario in ("live","upstream","context","batch","external"):
                    with self.assertRaisesRegex(RuntimeError,"control failure"):
                        apply(values, check_context=scenario == "context", staged=changes, verify_extra=postcheck)
                    self.assertEqual(env.read_bytes(),original)
                    self.assertFalse(staged.exists())
                    for path in changes:
                        self.assertEqual(path.read_bytes(),b"old")
                    count = 0 if scenario in ("batch","external") else 2
                else:
                    apply(values)
                    self.assertEqual(env.read_bytes(),update["edit"](original,values))
                    self.assertTrue(staged.exists())
                    count = 0 if scenario == "repeat" else 1
            self.assertEqual(commands.count(("systemctl","restart",server)),count)
            self.assertEqual(active,{unit,server})
            self.assertEqual(commands[-2:],[("systemctl","is-active","--quiet",service)
                                           for service in (server,unit)])

    async def test_transport_sdk_post(self):
        try:
            import httpx
            from mcp import ClientSession
            from mcp.client.streamable_http import streamablehttp_client
        except ImportError:
            self.skipTest("Run with gateway venv for HTTP transport test")
        calls = []
        async def respond(request):
            if request.method != "POST":
                return httpx.Response(405)
            body = json.loads(request.content)
            if "id" not in body:
                return httpx.Response(202)
            if body["method"] == "initialize":
                result = {"protocolVersion":body["params"]["protocolVersion"],"capabilities":{"tools":{}},
                          "serverInfo":{"name":"offline","version":"1"}}
            elif body["method"] == "tools/list":
                result = {"tools":[{"name":NAME,"inputSchema":{"type":"object"}}]}
            else:
                calls.append((body["params"]["arguments"]["key"],time.monotonic()))
                if len(calls)==2:
                    return httpx.Response(429,headers={"Retry-After":"1"})
                result = {"content":[{"type":"text","text":"ok"}]}
            return httpx.Response(200,json={"id":body["id"],"jsonrpc":"2.0","result":result})
        def factory(**kwargs):
            return tr.client_factory(CFG,"fake")(**kwargs,transport=httpx.MockTransport(respond))
        with patch.object(tr,"GATE",tr.Gate()):
            async with streamablehttp_client("https://offline.invalid/mcp",httpx_client_factory=factory) as streams:
                async with ClientSession(*streams[:2]) as session:
                    await session.initialize()
                    proxy = tr.LimitedSession(session,CFG,"test",tr.GATE)
                    for key in ["01","02","03"]:
                        reply = await proxy.read(NAME,{"key":key},.8,time.monotonic()+4)
                        self.assertFalse(reply.isError)
        self.assertEqual([x[0] for x in calls],["01","02","02","03"])
        self.assertGreaterEqual(calls[2][1]-calls[1][1],.99)


if __name__ == "__main__":
    unittest.main()
