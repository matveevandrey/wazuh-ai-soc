"""Offline end-to-end response checks. All I/O is synthetic."""
import asyncio
import runpy
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

ROOT = Path(__file__).resolve().parents[1] / "rootfs"
sys.path.insert(0, str(ROOT / "opt/wazuh-ai"))
import active_response as ar
import fast_response as fast
import known_activity as ka
import respond_event as single

CONF = ROOT / "etc/wazuh-ai"
IP = "8.8.8.8"
NOW = datetime.now(timezone.utc)


def alert(rule="100010", ip=IP, win=None, age=4, uid="123.4", agent="000"):
    data = {"username": "demo"}
    if ip is not None:
        data["srcip"] = ip
    if win is not None:
        data["win"] = {"eventdata": {"ipAddress": win, "targetUserName": "demo", "logonType": "10"}}
    return dict(id=uid, timestamp=(NOW-timedelta(minutes=age)).isoformat(),
                rule=dict(id=rule, level=12, frequency=5, groups=["authentication_failures"],
                          mitre={"id": ["T1110"]}, description="Several failures"),
                data=data, location="10.0.0.1", predecoder={"hostname": "router-a"},
                agent=dict(id=agent, name="unit-test"), full_log="password=private-value",
                previous_output="earlier event\nAuthorization: Bearer private-value\n/path?tokenInURL")


class ResponseEvidence(unittest.TestCase):
    def setUp(self):
        self.cfg, self.ttls, self.networks = ar.load_config(CONF/"active-response.json")
        self.cfg["enabled"] = True
        self.soc = SimpleNamespace(
            CFG={"special_rule_ids": [], "indexing_delay_minutes": 2, "api_timeout_seconds": 10},
            CREDS={"openai_api_key": "test", "model": "test"}, CONF=CONF,
            ALERT_INDEX="alerts", utcnow=lambda: NOW, index_client=nullcontext, search=Mock(), excluded=lambda a,r: r=="777",
            time_filter=lambda a,b: [a.isoformat(),b.isoformat()], clean_report=str, LOG=Mock(),
            load_state=lambda k,d: d, save_state=Mock())
        self.groups = {IP: {"123.4": {"alert_id": "123.4", "rule_id": "100010", "agent_id": "000",
                                      "agent_name": "demo", "timestamp": alert()["timestamp"]}}}

    def candidate(self, event):
        return single.candidate(self.soc,event,self.cfg,self.networks,NOW,known_profiles=())[0]

    def test_external_only_all_services(self):
        for r in ("100010", "100011", "100012", "999001"):
            for bad in ("10.0.0.3", "172.20.4.10", "192.168.10.2", "100.64.5.1", "127.0.0.1",
                        "0.0.0.0/0", "0.0.0.0", "169.254.1.1", "224.1.2.3", "2001:db8::1",
                        "::ffff:10.1.2.3", "8.8.8.8/32", "192.0.0.8", "192.88.99.1"):
                self.assertEqual(self.candidate(alert(r, bad)), "excluded_source")
                self.assertEqual(self.candidate(alert(r, None, bad)), "excluded_source")
            self.assertEqual(self.candidate(alert(r)), "eligible")
            self.assertEqual(self.candidate(alert(r, None, "::ffff:" + IP)), "eligible")
        self.networks.append(ipaddress.ip_network(IP+"/32"))
        self.assertEqual(self.candidate(alert(ip=None,win="::ffff:" + IP)), "excluded_source")

    def test_conflict_and_no_fallback_to_log_or_location(self):
        for other in ("10.1.1.2","1.1.1.1","invalid",[IP]):
            self.assertEqual(self.candidate(alert(win=other)), "excluded_source")
        self.assertEqual(self.candidate(alert(win="::ffff:"+IP)), "eligible")
        self.assertEqual(self.candidate({**alert(ip="10.1.1.1"), "data.srcip": IP}), "excluded_source")
        self.assertEqual(self.candidate(dict(alert(ip=None), full_log=IP, location=IP)), "excluded_source")
        self.cfg["source_ip_fields"] = ["data.win.eventdata.ipAddress"]
        self.assertEqual(self.candidate(alert()), "excluded_source")
        self.assertEqual(self.candidate(alert(ip="10.1.1.2",win=IP)), "excluded_source")
        self.assertEqual(self.candidate(alert(ip=None,win=IP)), "eligible")
        self.assertNotIn("data.srcip", json.dumps(ar.source_query(self.cfg)))

    def test_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"config"
            for key, value in (("source_ip_fields", []), ("source_ip_fields", ["data.dstip"]),
                               ("evidence_history_minutes", True), ("evidence_max_events", 101),
                               ("evidence_excerpt_chars", -1)):
                path.write_text(json.dumps(dict(self.cfg, **{key:value})))
                with self.assertRaises(ValueError):
                    ar.load_config(path)

    def test_related_and_lower_levels(self):
        def low(n, **kwargs):
            e = alert(uid=n, age=kwargs.pop("age", 25), **kwargs)
            e["rule"].update(level=5, id="321")
            return e
        first = low("1.1", ip=None, win="::ffff:"+IP)
        second = low("1.2", agent="200")
        second["data"]["username"] = "other"
        hits = [first, first, second, low("1.3", age=65), low("1.4", age=3),
                low("1.5", win="10.1.2.3"), low("123.4"), low("1.6", ip="1.1.1.1"),
                dict(low("1.7"), rule={"id":"777"}), dict(low("1.8"), rule={"id":"888","level":5})]
        self.soc.search.return_value = {"aggregations":{"sources":{"buckets":{IP:{
            "doc_count":12, "events":{"hits":{"hits":[{"_source":h} for h in hits]}}}}}}}
        profile = dict(match=dict(rule_ids=["888"]))
        with patch.object(ka,"profiles",return_value={"skip":profile}):
            info = ar.patrol_related(self.soc,self.cfg,self.networks,self.groups)[IP]
        self.assertEqual((info["status"],info["alert_count"],info["unique_devices"],info["unique_users"]),
                         ("limited",2,2,2))
        self.assertTrue(all("alert_id" not in item and "id" not in item for item in info["events"]))
        self.assertNotIn("previous_output",json.dumps(info))
        body = self.soc.search.call_args.args[2]
        self.assertEqual(body["aggs"]["sources"]["aggs"]["events"]["top_hits"]["size"],50)
        self.assertIn("::ffff:"+IP,json.dumps(body))
        self.assertNotIn("rule.level",json.dumps(body["query"]))
        self.assertEqual(ar.utc(info["end_exclusive"])-ar.utc(info["start"]),timedelta(minutes=60))

    def test_history_unavailable(self):
        self.soc.search.side_effect = TimeoutError()
        with patch.object(ka, "profiles", return_value={}):
            self.assertEqual(ar.patrol_related(self.soc,self.cfg,self.networks,self.groups),
                             {IP:{"status":"unavailable"}})

    def test_fast_to_model_and_local_publication(self):
        event = alert("100012",None,"::ffff:"+IP,agent="022")
        proposed = dict(ip=IP, timeout="1d", reason="test", alert_ids=["123.4"])
        llm = AsyncMock()
        llm.__aenter__.return_value = llm
        llm.responses.create.return_value = SimpleNamespace(status="completed",output_text=json.dumps([proposed]))
        self.soc.search.return_value = {"aggregations":{"sources":{"buckets":{IP:{
            "doc_count":0,"events":{"hits":{"hits":[]}}}}}}}
        with patch.dict(sys.modules,openai=SimpleNamespace(AsyncOpenAI=lambda **kw:llm)), \
             patch.object(ar,"load_config",return_value=(self.cfg,self.ttls,self.networks)), \
             patch.object(ar,"load_state",return_value=[]), patch.object(ar,"write_state") as write, \
             patch.object(ar,"blocklist_lock",return_value=nullcontext()), patch.object(fast,"announce"), \
             patch.object(ka,"profiles",return_value={}),patch.object(fast,"profiles",return_value={}), \
             patch.object(fast,"documents",return_value={"e":event}) as fetch:
            fast.run(self.soc,None,NOW)
            self.assertIn("data.win.eventdata.ipAddress",json.dumps(fetch.call_args.args[2]))
            self.assertIn("previous_output",fetch.call_args.kwargs["extra_source"])
            candidate = json.loads(llm.responses.create.await_args.kwargs["input"])["candidates"][0]
            self.assertEqual(candidate["ip"],IP)
            self.assertEqual(candidate["related_events"]["status"],"ok")
            row = candidate["evidence"][0]
            self.assertEqual(row["rule.mitre.id"],["T1110"])
            self.assertEqual(row["rule.frequency"],"5")
            self.assertEqual(row["data.win.eventdata.logonType"],"10")
            self.assertIn("earlier event",row["previous_output"])
            self.assertNotIn("private-value",json.dumps(row))
            self.assertNotIn("tokenInURL",json.dumps(row))
            self.assertEqual(write.call_args.args[1][0]["duration_seconds"],86400)
            fetch.return_value = {"e":alert(ip="10.1.2.3")}
            fast.run(self.soc,None,NOW)
            write.assert_called_once()
            llm.responses.create.assert_awaited_once()
            self.soc.search.assert_called_once()

    def test_patrol_accepts_mapped_address_and_keeps_scope(self):
        ctx = dict(start=(NOW-timedelta(hours=1)).isoformat(),end=NOW.isoformat(),
                   candidates=[dict(agent_id="000",rule_id="100012")])
        events = {"a":alert("100012",None,"::ffff:"+IP), "b":alert(win="10.1.1.1",uid="2.4"),
                  "c":alert(ip="172.16.0.1", uid="3.4")}
        with patch.object(ka,"documents",return_value=events), patch.object(ka,"profiles",return_value={}):
            result = ar.collect(self.soc,ctx,self.cfg,self.networks,NOW)
            self.assertEqual(set(result),{IP})
            self.assertEqual(set(result[IP]),{"123.4"})
            self.assertEqual(result[IP]["123.4"]["predecoder.hostname"],"router-a")
            self.assertIn("previous_output", result[IP]["123.4"])
            self.assertFalse(ar.collect(self.soc,ctx,self.cfg,self.networks,NOW,SimpleNamespace(kept_ids={"b"})))

    def test_check_script_separates_index_and_llm(self):
        check = runpy.run_path(str(ROOT.parent/"tools/check-response-evidence.py"))
        fake = AsyncMock()
        fake.__aenter__.return_value = fake
        fake.responses.create.return_value = SimpleNamespace(status="completed",output_text="[]")
        examples = {"hits":{"hits":[{"_source":alert()}, {"_source":alert(ip="10.2.3.4")}]}}
        self.soc.search.side_effect = [
            {"aggregations":{"rules":{"buckets":{"123":{"doc_count":2,"examples":examples}}}}},
            {"aggregations":{"sources":{"buckets":{IP:{"doc_count":0,"events":{"hits":{"hits":[]}}}}}}}]
        with patch.dict(sys.modules,openai=SimpleNamespace(AsyncOpenAI=lambda **kw:fake)), \
             patch.object(ka,"profiles",return_value={}), patch.object(ar,"write_state") as write, \
             patch("builtins.print"):
            check["check_index"](self.soc,ar,self.cfg,self.networks,["123"])
            self.assertIn(IP, self.soc.search.call_args.args[2]["aggs"]["sources"]["filters"]["filters"])
            asyncio.run(check["check_llm"](self.soc,ar,self.cfg,self.ttls))
            write.assert_not_called()
            self.soc.save_state.assert_not_called()
            fake.responses.create.assert_awaited_once()
            payload = fake.responses.create.await_args.kwargs["input"]
            self.assertNotIn(IP,payload)
            self.assertNotIn("10.2.3.4",payload)
            self.assertIn("synthetic",payload)

    def test_patrol_context_is_not_fresh_evidence(self):
        blocks = ar.block_history(self.groups,[],NOW,self.cfg)
        old = {IP:dict(start="a",end_exclusive="b",status="complete",alert_count=2)}
        timeline = {IP:dict(status="limited",events=[{"rule_id":"123"}])}
        fake = AsyncMock()
        fake.__aenter__.return_value = fake
        proposed = dict(ip=IP,decision="publish",confidence="high",timeout="1d",
                        alert_ids=["old"],reason="test")
        fake.responses.create.return_value = SimpleNamespace(status="completed",output_text=json.dumps([proposed]))
        with patch.dict(sys.modules,openai=SimpleNamespace(AsyncOpenAI=lambda **kw:fake)):
            proposals, exposed, assessments = asyncio.run(ar.request_patrol_decisions(
                self.soc, "prompt", self.groups, self.ttls, old, blocks, timeline))
        candidate = json.loads(fake.responses.create.await_args.kwargs["input"])["candidates"][0]
        self.assertEqual(candidate["related_events"],timeline[IP])
        self.assertEqual(candidate["previous_alerts"],old[IP])
        self.assertEqual(candidate["block_history"],blocks[IP])
        self.assertEqual(proposals,[])
        self.assertEqual(set(exposed[IP]),{"123.4"})
        self.assertEqual(assessments[0]["status"],"assessment_unavailable")

    def test_commit_veto_allowlist_and_history(self):
        proposal = dict(ip=IP, timeout="1d", reason="test", alert_ids=["123.4"])
        with patch.object(ar,"blocklist_lock",return_value=nullcontext()), \
             patch.object(ar,"load_state",return_value=[]), patch.object(ar,"write_state") as write:
            for p in (dict(proposal,alert_ids=["old"]),dict(proposal,ip="10.0.0.1")):
                self.assertEqual(ar.commit_proposals([p],self.groups,self.ttls,self.cfg,str)[1],0)
            self.cfg["allowlist"].append(dict(address=IP+"/32"))
            self.assertEqual(ar.commit_proposals([proposal],self.groups,self.ttls,self.cfg,str)[1],0)
            write.assert_not_called()


if __name__ == "__main__":
    unittest.main()
