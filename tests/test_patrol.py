"""Offline checks for post-policy evidence and patrol notifications."""
import asyncio
import json
import runpy
from contextlib import nullcontext
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, Mock, patch

RUNTIME = Path(__file__).resolve().parents[1] / "rootfs/opt/wazuh-ai"
with patch.object(sys, "path", [str(RUNTIME), *sys.path]):
    import known_activity as ka
    import vulnerability_events
    import active_response
    import patrol_notifications as pn
    import rich_reporting as rich
    from patrol_evidence import SelectedEvents

START = ka.instant("2026-01-01T00:00:00+03:00")
END = ka.instant("2026-01-08T00:00:00+03:00")
EXAMPLE = RUNTIME.parents[1] / "etc/wazuh-ai/known-activity/temporary-smartcard.json.example"


def event(i, pcsc=True):
    return {"id": str(i), "timestamp": f"2026-01-02T00:00:{i:02}+03:00",
            "agent": {"id": "999", "name": "host.example.invalid"},
            "rule": {"id": "61061", "level": 10}, "full_log": "private",
            "data": {"url": "/path?token=private", "win": {"system": {
                "providerName": "pcsc" if pcsc else "capi10", "channel": "Application",
                "eventID": "100", "eventRecordID": str(i),
                "message": ("ListReaders!SCardListReaders error: 0x8010001e" if pcsc
                            else "_CryptGetProvParam!failed: LastError = 0x80090022")}}}}


class PatrolTests(unittest.TestCase):
    def test_follow_up_is_local(self):
        stub = SimpleNamespace(AsyncOpenAI=None,ClientSession=None,streamablehttp_client=None)
        with patch.dict(sys.modules, {"openai":stub,"httpx":stub,"mcp":stub,
                                      "mcp.client.streamable_http":stub}):
            with patch.object(sys, "path", [str(RUNTIME), *sys.path]):
                analyst = runpy.run_path(str(RUNTIME/"analyst.py"))
        analyze = analyst["analyze"]
        session, transport, api = MagicMock(), MagicMock(), MagicMock()
        transport.__aenter__.return_value = (None,None)
        session.__aenter__.return_value = session
        session.initialize = AsyncMock()
        api.__aenter__.return_value = api
        tool = SimpleNamespace(name="get_wazuh_alerts",description="",inputSchema={})
        call = SimpleNamespace(type="function_call",name="get_selected_events",
                               arguments='{"case_ref":"C1","offset":10}',call_id="local")
        api.responses.create = AsyncMock(side_effect=[
            SimpleNamespace(output=[call],usage=None),
            SimpleNamespace(output=[],usage=None,status="completed",output_text="ok")])
        cfg = dict(max_initial_context_chars=1500,max_total_tool_chars=5000,max_tool_calls=4,
                   max_tool_result_chars=1200,api_timeout_seconds=10,max_ai_rounds=3,max_output_tokens=1200)
        with patch.dict(analyze.__globals__,get_token=AsyncMock(return_value="test"),
                        streamablehttp_client=Mock(return_value=transport),ClientSession=Mock(return_value=session),
                        list_tools=AsyncMock(return_value=[tool]),AsyncOpenAI=Mock(return_value=api)), \
                SelectedEvents(analyst["clean"]) as store:
            stats = store.add("k",[event(i) for i in range(20)],range(20))
            ctx = {"candidates":[dict(case_ref="C1",key="k",count=20,selection=stats)]}
            _,usage = asyncio.run(analyze("patrol",ctx,"",cfg,dict(mcp_url="",model="test",
                                        openai_api_key="test"),evidence=store))
            self.assertEqual(usage["tool_calls"],1)
            self.assertEqual(usage["selected_events"]["C1"]["pages"][0]["offset"],10)
            session.call_tool.assert_not_called()
            inputs = api.responses.create.call_args.kwargs["input"]
            self.assertNotIn("private",inputs[0]["content"])
            self.assertEqual(json.loads(inputs[2]["output"])["events"][0]["id"],"9")

    def test_reaction_excludes_old_and_skipped_documents(self):
        soc = SimpleNamespace(index_client=nullcontext,ALERT_INDEX="alerts",time_filter=lambda *a:{},
                              CFG={"special_rule_ids":[]},clean_report=str)
        docs = {str(i):dict(event(i),data={"srcip":"8.8.8.8"}) for i in range(3)}
        ctx = dict(start=START.isoformat(),end=END.isoformat(),candidates=[dict(agent_id="999",rule_id="61061")])
        with patch.object(ka,"profiles",return_value={}),patch.object(ka,"documents",return_value=docs):
            result = active_response.collect(soc,ctx,{"trusted_sources":{}},[],END,
                                             evidence=SimpleNamespace(kept_ids={"1"}))
            self.assertEqual(list(result["8.8.8.8"]),["1"])

    def test_selected_not_the_latest_page(self):
        # Ten newest alerts are skipped, one older document overlaps. Only five remain.
        docs = {str(i): event(i, i<=5) for i in range(16)}
        soc = SimpleNamespace(CFG={"special_rule_ids":[]}, ALERT_INDEX="alerts",time_filter=lambda *a:{})
        win = ka.Window(soc,None,START,END,{"skip":dict(ka.CRYPTOPTO,action="skip_ai")},{"0":""})
        with SelectedEvents(lambda x:x) as store, patch.object(ka,"documents",return_value=docs):
            candidate = win.evaluate(dict(key="k",agent_id="999",rule_id="61061",count=16),store)
            self.assertEqual(candidate["policy_event_counts"], {"skip_ai":10,"unmatched":5})
            self.assertEqual(store.kept_ids, set("12345"))
            ctx = {"candidates":[dict(candidate,case_ref="C1")]}
            usage = {}
            packed = store.initial(ctx,16000,usage)
            self.assertNotIn("private",packed)
            row = json.loads(packed)["candidates"][0]
            self.assertEqual([x["id"] for x in row["events"]],list("54321"))
            self.assertEqual(row["events"][0]["code"],"0x8010001e")
            self.assertEqual(row["selection"]["top_windows"][0]["count"],5)
            self.assertIsNone(row["next_offset"])
            self.assertNotIn("events",ctx["candidates"][0])
            self.assertEqual(usage["selected_events"]["C1"]["initial"],5)
        self.assertTrue(store.stream.closed)

    def test_budget_and_pages(self):
        with SelectedEvents(lambda x:x) as store:
            rows = []
            for key in ("C1","C2"):
                stats = store.add(key,[event(i) for i in range(30)],range(30))
                rows.append(dict(case_ref=key,key=key,selection=stats,count=30))
            usage = {}
            initial = store.initial({"candidates":rows},1800,usage)
            self.assertLessEqual(len(initial),1800)
            for row in json.loads(initial)["candidates"]:
                result, offset = row["events"], row["next_offset"]
                self.assertTrue(result)
                self.assertIsNotNone(offset)
                while offset is not None:
                    text = store.page(dict(case_ref=row["case_ref"],offset=offset),1100,usage)
                    self.assertLessEqual(len(text),1100)
                    page = json.loads(text)
                    result.extend(page["events"])
                    offset = page["next_offset"]
                self.assertEqual([x["id"] for x in result],list(map(str,reversed(range(30)))))
            for args in (dict(case_ref="C3",offset=0),dict(case_ref="C1",offset=-1)):
                with self.assertRaises(ValueError):
                    store.page(args,1000,usage)

    def test_temporary_profile(self):
        p = ka.validate(json.loads(EXAMPLE.read_bytes()))
        self.assertFalse(ka.matches(p,event(1),set()))
        p["enabled"] = True
        self.assertTrue(ka.matches(p,dict(event(1),timestamp=START.isoformat()),set()))
        self.assertFalse(ka.matches(p,dict(event(1),timestamp=END.isoformat()),set()))
        self.assertFalse(ka.matches(p,dict(event(1),agent={"id":"998","name":"host.example.invalid"}),set()))
        self.assertFalse(ka.matches(p,dict(event(1),rule={"id":"61061","level":13}),set()))
        self.assertFalse(ka.matches(p,event(1,False),set()))
        self.assertFalse(ka.matches(p,event(1),{"61061"}))
        bad = event(1)
        bad["data"]["win"]["system"]["message"] = "SCardListReaders error: 0x80100012"
        self.assertFalse(ka.matches(p,bad,set()))

    def test_operator_only_rich_and_html(self):
        ctx = {"candidates":[dict(case_ref="C1",agent_id="999",agent_name="host.example.invalid",
                                 rule_id="61061",level=10)]}
        case = dict(title="Смарт-карты",summary="Пять ошибок.",candidate_refs=["C1"],
                    priority="high",confidence="high",compromise_status="not_applicable",
                    technical_report="Внутренняя диагностика: recovered_mcp.")
        usage = {"mcp_coverage":[dict(tool="get_wazuh_alerts",agent_id="999",rule_id="61061",
                                      total_matches=183,limit="max_tool_result_chars")]}
        for detailed in (False,True):
            case["actions"] = ["Проверьте службу смарт-карт."] if detailed else []
            case["evidence"] = ["Пять ошибок.", "received=10", "recovered_mcp"]
            card, = pn.prepare_cases({},{"structured":True},[case],ctx,usage,str)
            self.assertIn("max_tool_result_chars",card["technical_report"])
            rich_text = rich.render_markdown("patrol",card)
            self.assertEqual("<details>" in rich_text,detailed)
            send = Mock(return_value={"message_id":123})
            rich.deliver("patrol",card,{"telegram_rich_enabled":False},1,send,Mock())
            html = "\n".join(call.args[1]["text"] for call in send.call_args_list)
            for text in (rich_text,html):
                self.assertEqual(text.count("Пять ошибок."),1)
                self.assertEqual("Проверьте службу" in text,detailed)
                for bad in ("Компрометация","Активная реакция","recovered_mcp","received=",
                            "max_tool","Выборка","Внутренняя диагностика"):
                    self.assertNotIn(bad,text)

    def test_publication_is_scoped(self):
        card = {"structured":True,"summary":"Тест","technical_report":""}
        usage = {"active_response":{"decisions":[dict(agent_id="999",rule_id="10",status="published",
                                           ip="192.0.2.1",timeout="1h")]}}
        for agent in ("999","998"):
            pn.add_patrol_observations(card,usage,[dict(agent_id=agent,rule_id="10")])
            self.assertEqual("192.0.2.1" in rich.render_markdown("patrol",card),agent=="999")


if __name__ == "__main__":
    unittest.main()
