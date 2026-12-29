"""Synthetic inventory and mocked SOC / Telegram dialogs. No credentials or external connections."""
from contextlib import asynccontextmanager
import json
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, Mock, patch

ROOT = Path(__file__).resolve().parents[1]
APP, CONF, TOOLS = ROOT/"rootfs/opt/wazuh-ai", ROOT/"rootfs/etc/wazuh-ai", ROOT/"tools"
with patch.object(sys, "path", [str(APP),str(TOOLS),*sys.path]):
    import external_context as ext
    import telegram_local as local
    import telegram_batch
    import known_activity

GW = runpy.run_path(str(TOOLS/"install-telegram-gateway.py"))
UPDATE = runpy.run_path(str(TOOLS/"update-external-context.py"))
TOKEN = "fixture-secret-only"
DEVICE = {"UUID":"id-1","ClientID":"007","NetworkName":"host.test","Наименование":"demo",
          "СтрокаПодключения":"private","Email":"private","Комментарий":"private",
          "Сети":[{"IPАдрес":"192.0.2.1/24","IPАдрес2":"192.0.2.2","VLAN":"61"}]}
HOST = "get_device_by_hostname"
IP = "get_device_by_ip"
CLIENT = "get_client_info"
DEVICES = "get_client_devices"
NETWORKS = "get_client_networks"


def settings(**overrides):
    cfg = json.loads((CONF/ext.CONFIG).read_bytes())
    cfg.update(enabled=True)
    cfg.update(overrides)
    return dict(config=cfg,mapping=json.loads((CONF/ext.MAPPING).read_bytes()),token=TOKEN)


def fixture(path):
    if path.startswith("GetClientInfo"):
        return "ok",[{"ClientID":"7","Наименование":"Example","Телефон":"private","Email":"private"}]
    if path.startswith("GetClientNetworks"):
        return "ok",[{"IP":"192.0.2.0/24","Наименование":"Test"}]
    return "ok",[DEVICE]


class External(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.payload = settings()
        self.c = ext.Context("patrol", **self.payload)
        self.c.read = Mock(side_effect=fixture)

    def test_packaging_and_local_rollout(self):
        install = runpy.run_path(str(ROOT/"wazuh-ai-soc-install.py"))
        payload = install["payload"]()
        self.assertIn(install["APP"]/"external_context.py",payload)
        for key in (ext.MAPPING,ext.CONFIG):
            self.assertIn(install["CONF"]/key,payload)
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name).resolve()
            (folder/"VERSION").write_text("1.30.0-dev")
            (folder/"analyst.py").write_text("old")
            (folder/"config.json").write_text('{"credentials_file":"credentials.json"}')
            (folder/"credentials.json").write_text('{"existing":"preserved"}')
            token = folder/"test.key"
            token.write_text(TOKEN)
            args = NS(token_file=token, base_url="https://example.invalid/v1/", hostname=None)
            build = UPDATE["build"]
            with patch.dict(build.__globals__,CONF=folder,APP=folder,regular=lambda path,*a:path.stat()):
                files, meta, snapshot, original = build(args)
                self.assertEqual(len(meta),2)
                self.assertEqual(set(json.loads(files[folder/"credentials.json"])),{"existing",ext.TOKEN})
                self.assertNotIn(folder/"config.json",files)
                for path, data in files.items():
                    if path.name != "credentials.json":
                        self.assertNotIn(TOKEN.encode(),data)
                    path.write_bytes(data)
                repeat = build(args)
                self.assertEqual(repeat[0],files)
                self.assertEqual(repeat[2],snapshot)
                args.base_url = "https://other.invalid/"
                with self.assertRaises(RuntimeError):
                    build(args)

    def test_init_scope_preserves_config_and_repeat(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name).resolve()
            (folder/"VERSION").write_text("1.30.0-dev")
            (folder/"config.json").write_text('{"credentials_file":"credentials.json"}')
            (folder/"credentials.json").write_text(json.dumps({ext.TOKEN:TOKEN}))
            original = settings()["config"]
            original.pop("client_scope")
            original["instructions"] = "custom"
            (folder/ext.CONFIG).write_text(json.dumps(original))
            mapping = settings()["mapping"]
            mapping["network"].pop("client_id")
            mapping["device"]["name"] = "custom_name"
            (folder/ext.MAPPING).write_text(json.dumps(mapping))
            args = NS(init_client_scope=True,token_file=None,base_url=None,hostname=None)
            build = UPDATE["build"]
            with patch.dict(build.__globals__,CONF=folder,APP=folder,regular=lambda path,*a:path.stat()):
                files, _, snapshot, _ = build(args)
                self.assertEqual(snapshot["mapping"],mapping)
                self.assertEqual(snapshot["config"],dict(original,client_scope=settings()["config"]["client_scope"]))
                self.assertEqual(files[folder/"credentials.json"],(folder/"credentials.json").read_bytes())
                custom = snapshot["config"]
                custom["client_scope"]["query_parameters"] = {HOST:"account"}
                (folder/ext.CONFIG).write_text(json.dumps(custom))
                self.assertEqual(build(args)[2]["config"],custom)

    def test_gateway_refresh_and_rollback(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name).resolve()
            adapter = folder/"external_context.py"
            secret = folder/"telegram.json"
            adapter.write_bytes(b"previous")
            previous = dict(chat_id=42, dialog=dict(limits={"n":1}, model="m",external_context={"old":True}))
            secret.write_bytes(json.dumps(previous).encode())
            run = Mock()
            gateway = dict(gw=dict(GATEWAY=folder/"gateway.py",SECRET=secret,UNIT="telegram"),
                           run=run,check_services=Mock())
            update = UPDATE["update_gateway"]
            apply = UPDATE["soc"]["apply"]
            def stage(paths,verify):
                return apply(paths,verify,parent=folder)
            def failure():
                raise RuntimeError("simulated")
            with patch.dict(update.__globals__,regular=lambda path,*a:path.stat(),gateway=gateway,
                            soc={"apply":stage}), patch.dict(apply.__globals__,
                            replace=lambda path,content,info:path.write_bytes(content)):
                with self.assertRaisesRegex(RuntimeError,"simulated"):
                    update(self.payload,failure)
                self.assertEqual(adapter.read_bytes(),b"previous")
                self.assertEqual(json.loads(secret.read_bytes()),previous)
                self.assertEqual(run.call_count,2)
                update(self.payload,lambda:None)
                deployed = json.loads(secret.read_bytes())
                self.assertEqual(deployed["dialog"].pop("external_context"),self.payload)
                previous["dialog"].pop("external_context")
                self.assertEqual(deployed,previous)
                self.assertTrue(all(call.args==("systemctl","restart","telegram") for call in run.call_args_list))

    def test_optional(self):
        self.assertIsNone(ext.bundle({},CONF))
        self.assertIsNone(ext.optional("fast",self.payload))
        self.assertIsNone(ext.optional("patrol",dict(self.payload,token=None)))
        for mode in ext.MODES:
            adapter = ext.optional(mode,self.payload)
            self.assertEqual({d["name"] for d in adapter.definitions},set(ext.TOOLS))
            self.assertNotIn(TOKEN,str(adapter.definitions))
        cfg = settings(endpoints={HOST:"inventory/{hostname}"},modes=["telegram"])
        self.assertIsNone(ext.optional("patrol",cfg))
        self.assertEqual(len(ext.optional("telegram",cfg).definitions),1)

    async def test_live_check_aborts_on_different_uuid(self):
        def changed(path):
            if "ByIP" in path:
                return "ok",[dict(DEVICE,UUID="unexpected")]
            return fixture(path)
        with patch.object(ext.Context,"read",side_effect=changed) as read:
            with self.assertRaisesRegex(RuntimeError,"different devices"):
                await UPDATE["probe"](self.payload,"host.test","192.0.2.1")
        self.assertEqual(read.call_count,2)

    async def test_complete_real_check_contract(self):
        with patch.object(ext.Context,"read",side_effect=fixture) as read:
            await UPDATE["probe"](self.payload,"host.test","192.0.2.1")
        self.assertEqual(read.call_count,5)
        self.assertEqual(read.call_args_list[-1].args[0],"GetClientNetworksByID/007")

    async def test_identity_and_scope(self):
        self.assertEqual((await self.c.fetch(CLIENT,dict(client_id="007")))["status"],"resolve_device_first")
        out = await self.c.fetch(HOST,dict(hostname="HOST.test."))
        self.assertEqual(out["items"][0]["client_id"],"007")
        self.assertNotIn("private",str(out))
        self.assertEqual(out["items"][0]["interfaces"][0]["ip_prefix"],24)
        self.assertEqual((await self.c.fetch(IP,dict(ip="192.0.2.2")))["items"],out["items"])
        self.assertEqual((await self.c.fetch(CLIENT,dict(client_id="007")))["status"],"ok")
        self.assertEqual((await self.c.fetch(CLIENT,dict(client_id="008")))["status"],"resolve_device_first")
        self.assertEqual((await self.c.fetch(HOST,dict(hostname="other.test")))["status"],"no_exact_match")
        self.assertEqual((await self.c.fetch(IP,dict(ip="192.0.2.3")))["status"],"no_exact_match")

    async def test_overlap_scope(self):
        self.c.read = Mock(return_value=("ok",[DEVICE,dict(DEVICE,ClientID="008",UUID="id-2")]))
        out = await self.c.fetch(IP,dict(ip="192.0.2.1"))
        self.assertEqual(out,{"status":"ambiguous","total":2})
        self.assertFalse(self.c.clients)
        out = await self.c.fetch(IP,dict(ip="192.0.2.1",client_id="7"))
        self.assertEqual(out, {"status":"client_mismatch"})
        self.assertFalse(self.c.clients)
        self.c.read.assert_called_with("GetDeviceInfoByIP/192.0.2.1?id=7")
        self.c.read.return_value = ("ok",[DEVICE])
        out = await self.c.fetch(IP,dict(ip="192.0.2.1",client_id="7"))
        self.assertEqual(out["items"][0]["uuid"],"id-1")
        self.c.read.return_value = ("ok",[DEVICE,dict(DEVICE,ClientID="008",UUID="id-2")])
        self.assertEqual((await self.c.fetch(DEVICES,dict(client_id="7")))["status"],"client_mismatch")

    async def test_scoped_queries_in_every_mode(self):
        for mode in ext.MODES:
            c = ext.Context(mode, **settings())
            c.read = Mock(side_effect=fixture)
            self.assertEqual((await c.fetch(HOST, dict(hostname="host.test", same_client=True)))["status"],
                             "client_required")
            c.read.assert_not_called()
            self.assertEqual((await c.fetch(HOST, dict(hostname="host.test")))["status"],"ok")
            c.read.assert_called_with("GetDeviceInfoByHostname/host.test")
            await c.fetch(IP, dict(ip="192.0.2.2", same_client=True))
            c.read.assert_called_with("GetDeviceInfoByIP/192.0.2.2?id=007")
            await c.fetch(HOST, dict(hostname="host.test", client_id="007"))
            c.read.assert_called_with("GetDeviceInfoByHostname/host.test?id=007")
            await c.fetch(IP, dict(ip="192.0.2.2", client_id="007"))
            self.assertEqual(c.read.call_count,3)
            await c.fetch(IP, dict(ip="192.0.2.2"))
            c.read.assert_called_with("GetDeviceInfoByIP/192.0.2.2")
            await c.fetch(NETWORKS, dict(client_id="007"))
            c.read.assert_called_with("GetClientNetworksByID/007")

    async def test_ambiguity_and_cache_isolation(self):
        other = dict(DEVICE,ClientID="008",UUID="id-2")
        self.c.read = Mock(side_effect=[("ok",[DEVICE,other]), ("ok",[DEVICE]), ("ok",[]),
                                      ("ok",[other]), ("ok",[other,dict(other,UUID="id-3")])])
        query = {"hostname":"host.test"}
        self.assertEqual(await self.c.fetch(HOST,query),{"status":"ambiguous","total":2})
        self.assertFalse(self.c.clients)
        self.assertEqual((await self.c.fetch(HOST,dict(query,client_id="007")))["items"][0]["uuid"],"id-1")
        self.assertEqual((await self.c.fetch(HOST,dict(query,client_id="99")))["status"],"not_found")
        self.assertEqual((await self.c.fetch(HOST,dict(query,client_id="008")))["items"][0]["uuid"],"id-2")
        self.assertEqual((await self.c.fetch(HOST,dict(query,same_client=True)))["status"],"client_required")
        self.assertEqual((await self.c.fetch(IP,dict(ip="192.0.2.1",client_id="008")))["status"],"ambiguous")
        self.assertEqual(self.c.requests,5)

    async def test_configurable_query_and_local_only(self):
        opts = dict(query_parameters={HOST:"account"},reuse_confirmed_client=False)
        c = ext.Context("telegram", **settings(client_scope=opts,numeric_client_ids=False))
        c.read = Mock(return_value=("ok",[dict(DEVICE,ClientID="org_1")]))
        await c.fetch(HOST,dict(hostname="host.test",client_id="org_1"))
        c.read.assert_called_with("GetDeviceInfoByHostname/host.test?account=org_1")
        c.read.return_value = ("ok",[DEVICE,dict(DEVICE,ClientID="org_1",UUID="id-2")])
        data = await c.fetch(IP,dict(ip="192.0.2.2",client_id="org_1"))
        self.assertEqual(data["items"][0]["uuid"],"id-2")
        c.read.assert_called_with("GetDeviceInfoByIP/192.0.2.2")
        self.assertNotIn("same_client",c.definitions[0]["parameters"]["properties"])
        self.assertEqual((await c.fetch(IP,dict(ip="192.0.2.2",same_client=True)))["status"],
                         "invalid_input_or_response")
        self.assertEqual(c.requests,2)

    async def test_reserved_identifiers_and_network_scope(self):
        self.c.read = Mock(return_value=("ok",[dict(DEVICE, ClientID=0)]))
        out = await self.c.fetch(HOST,dict(hostname="host.test"))
        self.assertEqual(out["status"],"unassigned_client")
        self.assertNotIn("client_id", out["items"][0])
        self.assertFalse(self.c.clients)
        for name in (NETWORKS, CLIENT, DEVICES, IP, HOST):
            key = ext.TOOLS[name][0]
            args = {"client_id":"000"}
            if key != "client_id":
                args[key] = "192.0.2.1" if name==IP else "host.test"
            self.assertEqual((await self.c.fetch(name,args))["status"],"unassigned_client")
        self.assertEqual(self.c.read.call_count,1)
        c = ext.Context("telegram", **settings(client_scope={"unassigned_ids":[]}))
        c.read = Mock(return_value=("ok",[dict(DEVICE,ClientID=0)]))
        self.assertEqual((await c.fetch(HOST,dict(hostname="host.test")))["items"][0]["client_id"],"0")
        c.read.return_value = ("ok",[{"ClientID":8,"IP":"192.0.2.0/24"}])
        self.assertEqual(await c.fetch(NETWORKS,dict(client_id="7")),{"status":"client_mismatch"})

    async def test_empty_aliases_optional_and_errors(self):
        args = {"hostname":"host.test","client_id":"7"}
        self.c.read = Mock(return_value=("ok","[]"))
        self.assertEqual((await self.c.fetch(HOST,args))["status"],"invalid_input_or_response")
        c = ext.Context("telegram", **settings(client_scope={"empty_array_aliases":["[]","{}",""]}))
        c.read = Mock(side_effect=[("ok","[]"),("ok","{}"),("ok",""),("ok",{}),("http_400",None)])
        with self.assertLogs("external-context","WARNING") as logs:
            for _ in range(3):
                self.assertEqual((await c.fetch(HOST,args))["status"],"not_found")
        self.assertEqual(len(logs.output),3)
        self.assertEqual((await c.fetch(HOST,args))["status"],"invalid_input_or_response")
        self.assertEqual((await c.fetch(HOST,args))["status"],"http_400")

    async def test_untrusted_scope_parameters(self):
        for opts in ({"query_parameters":{HOST:"id&auth"}},{"query_parameters":{CLIENT:"id"}},
                     {"unassigned_ids":[0]}, {"reuse_confirmed_client":"true"},
                     {"empty_array_aliases":["unavailable"]},{"incorrect":True}):
            with self.assertRaises(ValueError):
                ext.Context("telegram", **settings(client_scope=opts))
        for kw in (dict(client_id="7&id=8"),dict(same_client=True,client_id="7"),dict(same_client="true")):
            out = await self.c.fetch(HOST, dict(hostname="host.test", **kw))
            self.assertEqual(out["status"],"invalid_input_or_response")
        self.c.read.assert_not_called()

    async def test_extended_probe(self):
        def read(path):
            if path.endswith("?id=9"):
                return "ok", []
            if path.endswith("/other.test"):
                return "ok", [dict(DEVICE,NetworkName="other.test",ClientID="0")]
            return fixture(path)
        with patch.object(ext.Context,"read",side_effect=read):
            await UPDATE["probe"](self.payload,"host.test","192.0.2.1","9","other.test")
        with patch.object(ext.Context,"read",side_effect=fixture):
            with self.assertRaisesRegex(RuntimeError,"negative control"):
                await UPDATE["probe"](self.payload,"host.test","192.0.2.1","9")

    async def test_mapping_and_cache(self):
        payload = settings(page_size=2)
        payload["mapping"]["device"]["name"]="nested.title"
        c = ext.Context("telegram",**payload)
        c.read = Mock(return_value=("ok",[dict(DEVICE,UUID=str(i),nested={"title":"другой"}) for i in range(186)]))
        store = local.LocalResults()
        first = json.loads(await c.answer(DEVICES,'{"client_id":"7"}',1000,store))
        self.assertEqual(first["total"],186)
        self.assertEqual(first["items"][0]["name"],"другой")
        self.assertEqual(store.rows,186)
        self.assertNotIn("private",str(store.saved))
        page = json.loads(await c.answer(DEVICES,'{"client_id":"7","offset":2}',1000))
        self.assertEqual(page["items"][0]["uuid"],"2")
        self.assertEqual(page["next_offset"],4)
        self.assertEqual(c.read.call_count,1)
        tiny = await c.answer(DEVICES,'{"client_id":"7"}',90)
        self.assertLessEqual(len(tiny),90)
        self.assertNotIn("private",tiny)

    async def test_errors_and_logs(self):
        self.c.read = Mock(side_effect=[TimeoutError(TOKEN), OSError(TOKEN), ("ok",[]),("ok",[{}])])
        with self.assertLogs("external-context", "INFO") as logs:
            for status in ("timeout","unavailable","not_found","invalid_input_or_response"):
                result = await self.c.fetch(HOST,dict(hostname="host.test"))
                self.assertEqual(result["status"],status)
        self.assertNotIn(TOKEN,str(logs.output))
        self.assertNotIn("host.test",str(logs.output))
        self.c.requests = self.c.cfg["max_requests"]
        self.assertEqual((await self.c.fetch(HOST,dict(hostname="host.test")))["status"],"request_limit")

    async def test_untrusted_arguments(self):
        for name,value in ((HOST,"../bad"),(HOST,"https://outside.test"),(HOST,"x?y"),
                           (IP,"bad"),(NETWORKS,"123/../../"),(NETWORKS,123)):
            key = ext.TOOLS[name][0]
            self.assertNotIn("items",await self.c.fetch(name,{key:value}))
        await self.c.fetch(HOST,dict(hostname="host.test",url="bad"))
        self.c.read.assert_not_called()
        for overrides in (dict(base_url="http://bad/"),dict(token_header="Host"),
                          dict(endpoints={HOST:"//bad/{hostname}"}),dict(max_response_size="0MB")):
            with self.assertRaises(ValueError):
                ext.Context("telegram",**settings(**overrides))

    def test_http_contract(self):
        with patch.object(ext.http.client,"HTTPSConnection") as https:
            conn = https.return_value
            reply = conn.getresponse.return_value
            reply.status = 302
            self.assertEqual(ext.Context.read(self.c,"inventory/host.test")[0],"http_302")
            reply.headers.get_content_type.return_value = "application/json"
            reply.status = 200
            reply.read.return_value = b"\xef\xbb\xbf[]"
            self.assertEqual(ext.Context.read(self.c,"inventory/host.test"),("ok",[]))
            self.c.maximum = 1
            self.assertEqual(ext.Context.read(self.c,"inventory/host.test")[0],"response_too_large")
            self.assertEqual(conn.request.call_args.args,("GET","/v1/inventory/host.test"))
            self.assertEqual(conn.request.call_args.kwargs["headers"]["X-CRM-Token"],TOKEN)
            self.assertTrue(https.call_args.kwargs["context"].check_hostname)

    async def test_soc_and_telegram_tool_loops(self):
        # Both routes must dispatch locally and never expose the upstream key to the model.
        session = AsyncMock()
        entry = NS(name="get_wazuh_agents",inputSchema={"type":"object"},description="Read")
        session.list_tools.return_value = NS(tools=[entry],nextCursor=None)
        @asynccontextmanager
        async def streams(*a,**kw):
            yield (None,None)
        @asynccontextmanager
        async def opened(*a,**kw):
            yield session,"test"
        call = NS(type="function_call",name=HOST,arguments='{"hostname":"host.test"}',call_id="test")
        ask = NS(usage=None,status="completed",output=[call],output_text="")
        linked = NS(usage=None,status="completed",output_text="",output=[NS(type="function_call",name=IP,
                    arguments='{"ip":"192.0.2.1","same_client":true}',call_id="linked")])
        done = NS(usage=None,status="completed",output=[],output_text="done")
        client = AsyncMock()
        client.__aenter__.return_value = client
        create = client.responses.create
        mocks = {"external_context":ext, "openai":NS(AsyncOpenAI=lambda **kwargs:client),
                 "mcp":NS(ClientSession=lambda *a:session),
                 "mcp.client.streamable_http":NS(streamablehttp_client=streams),
                 "httpx":NS(), "telegram_local":local, "telegram_batch":telegram_batch}
        with patch.dict(sys.modules,mocks), patch.object(ext.Context,"read",side_effect=fixture) as read:
            with patch.object(sys, "path", [str(APP), *sys.path]):
                module = runpy.run_path(str(APP/"analyst.py"))
            analyze = module["analyze"]
            session.__aenter__.return_value = session
            create.side_effect = [ask,linked,done]
            cfg = json.loads((CONF/"config.json").read_bytes())
            credentials = {ext.TOKEN:TOKEN, "model":"fixture","mcp_url":"http://local","openai_api_key":"test"}
            with patch.dict(analyze.__globals__,get_token=AsyncMock(return_value="t")), \
                    patch.object(ext,"bundle",return_value=self.payload):
                text, usage = await analyze("patrol",{},"test",cfg,credentials)
            self.assertEqual((text,usage["external_calls"]),("done",2))
            read.assert_called_with("GetDeviceInfoByIP/192.0.2.1?id=007")
            self.assertIn("host.test",str(create.call_args.kwargs["input"]))
            self.assertNotIn(TOKEN,str(create.await_args_list))
            create.reset_mock()
            checks = dict(scope="ok",coverage="ok",consistency="ok",summary="review")
            review = NS(usage=None,status="completed",output=[],output_text=json.dumps(checks))
            create.side_effect = [ask,linked,done,review,done]
            answer = GW["answer_dialog"]
            with patch.dict(answer.__globals__,open_mcp=opened):
                result = await answer("",None,dict(external_context=self.payload,model="example",
                                      openai_api_key="test",instructions="test"),"question",None)
            self.assertEqual(result,"done")
            read.assert_called_with("GetDeviceInfoByIP/192.0.2.1?id=007")
            self.assertEqual(read.call_count,4)
            self.assertIn("id-1",str(create.call_args.kwargs["input"]))
            self.assertNotIn(TOKEN,str(create.await_args_list))
            session.call_tool.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
