"""Offline checks for frequency selection and single delivery per publication."""
import ast
from contextlib import ExitStack, redirect_stdout
from io import StringIO
import os
import runpy
from datetime import datetime, timedelta
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

APP = Path(__file__).resolve().parents[1] / "rootfs/opt/wazuh-ai"
with patch.object(sys, "path", [str(APP), *sys.path]):
    import known_activity as ka
    import vulnerability_events
    import active_response as ar
    import fast_response as fast
    import patrol_notifications as pn
    import rich_reporting as rich

NOW = datetime.fromisoformat("2026-03-15T07:01:01+03:00")
START = NOW - timedelta(minutes=45)
RULE = "1234"
PROFILE = dict(id="test", description="example", action="skip_ai",
               match={"rule_ids": [RULE], "source_ips": ["192.0.2.1"]})


def runtime():
    soc = SimpleNamespace(
        CFG=dict(telegram_enabled=True, telegram_patrol=True, telegram_patrol_min_priority="medium",
                 level10_threshold=100, level12_threshold=3, indexing_delay_minutes=0,
                 patrol_interval_minutes=30, patrol_overlap_minutes=15,
                 special_rule_ids=[], deduplication_minutes=60),
        CREDS={"telegram_chat": "test"}, LOCAL_TZ=NOW.tzinfo, LOG=Mock(),
        telegram_request=Mock(return_value={"message_id": 42}), deliver=rich.deliver,
        TelegramRejected=rich.TelegramRejected, clean_report=str, ALERT_INDEX="alerts",
        stamp=datetime.isoformat, time_filter=lambda *a: {}, parse_time=ka.instant,
        utcnow=lambda: NOW, timedelta=timedelta, sys=sys, __name__="test_runtime",
        live_plan=ka.live_plan, load_state=lambda key, default: default, save_state=Mock(),
        investigate=Mock(), patrol_candidates=Mock())
    tree = ast.parse((APP/"soc.py").read_text(encoding="utf-8"))
    tree.body = [f for f in tree.body if isinstance(f, ast.FunctionDef)
                 and f.name in ("notify", "_run_patrol")]
    exec(compile(tree, "soc.py", "exec"), vars(soc))
    return soc


def rows(n, skipped=0, level=10):
    return {str(i): dict(timestamp=(NOW-timedelta(seconds=400-i)).isoformat(),
                         agent={"id": "001"}, rule={"id": RULE, "level": level},
                         data={"srcip": "192.0.2.1" if i < skipped else "192.0.2.2"})
            for i in range(n)}


def group(docs, reason="high_event_rate"):
    return dict(key="key", agent_id="001", rule_id=RULE, count=len(docs), reason=reason,
                latest=docs[str(len(docs)-1)]["timestamp"], level=docs["0"]["rule"]["level"])


class Frequency(unittest.TestCase):
    def setUp(self):
        self.soc = runtime()
        self.seen = {}
        self.store = Mock()
        self.store.add.return_value = {}

    def select(self, docs, reason="high_event_rate", state=None, profiles=None):
        with patch.object(ka, "documents", return_value=docs):
            return ka.plan(self.soc, None, START, NOW, NOW, [group(docs, reason)], self.seen,
                           state or {}, profiles or {"test": PROFILE}, evidence=self.store)

    def test_below_threshold_checkpoint_without_model(self):
        docs = rows(347, 329)
        self.soc.patrol_candidates.return_value = [group(docs)]
        with patch.dict(sys.modules, {"test_runtime": self.soc}), \
             patch.object(ka, "documents", return_value=docs), \
             patch.object(ka, "profiles", return_value={"test": PROFILE}):
            self.soc._run_patrol(None, self.store)
        self.store.add.assert_not_called()
        self.soc.investigate.assert_not_called()
        state = self.soc.save_state.call_args.args[1]
        self.assertEqual(state["checkpoint"], NOW.isoformat())
        self.assertEqual(len(state["policy_documents"]), 347)
        self.assertFalse(state["seen"])
        self.assertEqual(state["policy_days"][NOW.date().isoformat()], {"skip_ai":329,"unmatched":18})
        self.assertTrue(any(c.args[-5:] == (347,18,100,18,"below_threshold")
                            for c in self.soc.LOG.info.call_args_list))

    def test_boundary_and_overlap_both_levels(self):
        for level, reason, n in [(10,"high_event_rate",100), (12,"repeated_level12",3)]:
            self.seen.clear()
            first, _, state, counts = self.select(rows(n,1,level),reason)
            self.assertEqual(first, [])
            self.assertEqual(counts, {"skip_ai":1,"unmatched":n-1})
            docs = rows(n+1,1,level)
            selected, _, state, counts = self.select(docs,reason,state)
            self.assertEqual(counts, {"unmatched":1})
            item, = selected
            self.assertEqual((item["selected_group_count"],item["window_after_policy"],
                              item["frequency_threshold"],item["count"]), (n+1,n,n,1))
            self.assertEqual(self.store.add.call_args.args[2], [str(n)])
            selected, _, repeated, counts = self.select(docs,reason,state)
            self.assertEqual((selected,counts), ([],{}))
            self.assertEqual(repeated["policy_days"], state["policy_days"])
            self.assertEqual(self.soc.LOG.info.call_args.args[-1],"no_new_events")

    def test_context_wins_and_expiry_is_exclusive(self):
        docs = rows(3,3,12)
        context = dict(PROFILE,id="context",action="context_only")
        selected,_,_,counts = self.select(docs,"repeated_level12",profiles={"s":PROFILE,"c":context})
        self.assertEqual((selected[0]["count"],counts),(3,{"context_only":3}))
        expired = dict(PROFILE,validity={"expires":docs["0"]["timestamp"]})
        selected,_,_,counts = self.select(docs,"repeated_level12",profiles={"p":expired})
        self.assertEqual((selected[0]["count"],counts),(3,{"unmatched":3}))

    def test_protected_and_incomplete_groups(self):
        self.assertEqual(self.select(rows(1,1,14),"critical")[0][0]["count"],1)
        self.soc.CFG["special_rule_ids"] = [RULE]
        self.assertEqual(self.select(rows(1,1),"special_rule")[0][0]["count"],1)
        candidate = group(rows(100))
        with patch.object(ka,"documents",side_effect=ValueError):
            selected,_,state,counts = ka.plan(self.soc,None,START,NOW,NOW,[candidate],{}, {}, {"p":PROFILE})
        self.assertEqual(selected,[candidate])
        self.assertFalse(state["policy_documents"])
        self.assertEqual(counts,{"incomplete_group_attempts":1})


class Delivery(unittest.TestCase):
    def setUp(self):
        self.soc = runtime()
        self.modules = patch.dict(sys.modules, {"test_runtime": self.soc})
        self.modules.start()
        self.addCleanup(self.modules.stop)
        self.pub = dict(agent_id="001", agent_name="host", rule_id=RULE, ip="8.8.8.8",
                        alert_id="a", reason="short reason", timeout="1d", status="published",
                        expires_at="2026-03-16T04:01:01+00:00")
        self.usage = {"active_response":dict(status="evaluated",published=1,decisions=[self.pub])}
        self.card = dict(structured=True, summary="Пример.", technical_report="", priority="high",
                         confidence="high",compromise_status="not_confirmed")
        pn.add_patrol_observations(self.card, self.usage)
        self.send = self.soc.telegram_request

    def test_full_review_one_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.soc.CONF = Path(tmp)
            (Path(tmp)/"active-response.json").touch()
            usage = {}
            with patch.object(ar, "STATE", Path(tmp)/"list"), \
                 patch.object(ar, "load_config", return_value=({"enabled":True},{},[])), \
                 patch.object(ar, "collect", return_value={"ip":{}}), \
                 patch.object(ar, "decision_prompt", return_value=""), \
                 patch.object(ar, "patrol_related", return_value={}), \
                 patch.object(ar, "collect_history", return_value={}), \
                 patch.object(ar, "history_for_decision", return_value={}), \
                 patch.object(ar, "request_patrol_decisions", AsyncMock(return_value=([{}],{},[]))), \
                 patch.object(ar, "commit_proposals", return_value=([self.pub],1)):
                ar.review(self.soc,"patrol",{},self.card,usage)
            self.assertEqual(usage["active_response"]["published"],1)
            self.send.assert_not_called()
            pn.add_patrol_observations(self.card,usage)
            self.assertTrue(self.soc.notify("patrol",self.card,"test"))
            self.send.assert_called_once()
            markdown = self.send.call_args.args[1]["rich_message"]["markdown"]
            self.assertEqual(markdown.count(self.pub["ip"]),1)
            self.assertIn("1 дн",markdown)
            self.assertIn("16.03.2026 07:01:01 МСК",markdown)

    def test_already_active_actual_deadline_no_renewal(self):
        ip = self.pub["ip"]
        proposal = dict(ip=ip,timeout="7d",alert_ids=["a"],reason="example")
        prior = dict(ip=ip,created_at=NOW.isoformat(),duration_seconds=86400,alert_ids=["b"],
                     agent_id="001",agent_name="host",rule_id=RULE,alert_id="b",reason="old")
        saved, result, added = ar.apply_proposals([proposal],{ip:{"a":self.pub}},
                                                  {"7d":604800},[prior],NOW,str)
        self.assertEqual((saved,added,result[0]["timeout"]),([prior],0,"1d"))
        pn.add_patrol_observations(self.card,{"active_response":{"decisions":result}})
        self.assertFalse(self.card["patrol_publications"])
        self.assertIn("Срок сохранён", self.card["operator_response"])
        self.assertIn("16.03.2026 07:01:01", self.card["operator_response"])
        fast.announce(self.soc,result)
        self.send.assert_not_called()

    def test_independent_cards_and_ambiguous_mapping(self):
        ctx = {"candidates":[dict(case_ref="C"+n,agent_id=n,rule_id=RULE,level=10) for n in ("001","002")]}
        raw = [dict(title="События",summary="Тест.",candidate_refs=[c["case_ref"]],priority="low")
               for c in ctx["candidates"]]
        a,b = pn.prepare_cases(self.soc.CFG,self.card,raw,ctx,self.usage,str)
        self.assertTrue(self.soc.notify("patrol",a,"test"))
        self.assertFalse(self.soc.notify("patrol",b,"test"))
        self.send.assert_called_once()
        self.assertFalse(b["patrol_publications"])
        ctx["candidates"][1]["agent_id"]="001"
        self.assertEqual(pn.prepare_cases(self.soc.CFG,self.card,raw,ctx,self.usage,str),[])

    def test_transport_timeout_or_rejected_detail_no_repeat(self):
        self.send.side_effect=RuntimeError("uncertain")
        self.assertFalse(self.soc.notify("patrol",self.card,"test"))
        self.send.assert_called_once()
        self.send.reset_mock()
        self.soc.CFG["telegram_rich_enabled"]=False
        self.card["operator_details"]="## Действия\n\nПроверить."
        self.send.side_effect=[{"message_id":1},rich.TelegramRejected(400)]
        self.assertFalse(self.soc.notify("patrol",self.card,"test"))
        self.assertEqual(self.send.call_count,2)

    def test_html_then_reserve_only_on_definite_failure(self):
        self.send.side_effect=[rich.TelegramRejected(400),{"message_id":1}]
        self.assertTrue(self.soc.notify("patrol",self.card,"test"))
        self.assertIn("16.03.2026 07:01:01",self.send.call_args.args[1]["text"])
        self.assertEqual(self.send.call_count,2)
        self.send.reset_mock()
        self.send.side_effect=[rich.TelegramRejected(400),rich.TelegramRejected(400),{"message_id":1}]
        self.assertFalse(self.soc.notify("patrol",self.card,"test"))
        self.assertEqual(self.send.call_count,3)
        self.assertIn("SOC добавил IP",self.send.call_args.args[1]["text"])

    def test_many_publications_keep_whole_lines_and_count(self):
        rows = [dict(self.pub, ip=f"192.0.2.{i}") for i in range(1,151)]
        pn.add_patrol_observations(self.card,{"active_response":{"decisions":rows}})
        text = rich.render_markdown("patrol",self.card,{"telegram_rich_max_chars":8000})
        shown = text.count("192.0.2.")
        self.assertGreater(shown,0)
        self.assertEqual(shown,text.count("07:01:01 МСК"))
        self.assertIn(f"Ещё записей в локальном отчёте — {150-shown}.",text)
        self.assertLess(len(text),8000)
        self.assertEqual(len(self.card["patrol_publications"]),150)

    def test_switches_and_fast(self):
        self.soc.CFG["telegram_patrol"]=False
        self.soc.notify("patrol",self.card,"test")
        self.send.assert_called_once()
        self.send.reset_mock()
        self.soc.CFG["telegram_active_response"]=False
        self.soc.notify("patrol",self.card,"test")
        self.send.assert_not_called()
        self.soc.CFG["telegram_active_response"]=True
        fast.announce(self.soc,[dict(self.pub,reason="слово "*32)])
        self.send.assert_called_once()
        self.assertIn(("слово "*32).strip(),self.send.call_args.args[1]["text"])


class Installer(unittest.TestCase):
    def test_backup_rollback_verify_repeat(self):
        setup = runpy.run_path(str(APP.parents[2]/"tools/install-patrol-daily.py"))
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            dest = Path(tmp).resolve()
            app, conf = dest/"app", dest/"conf"
            app.mkdir()
            (conf/"prompts").mkdir(parents=True)
            for name in setup["MODULES"]:
                if name != "daily_audit":
                    (app/(name+".py")).write_bytes(b"old")
            for name in ("patrol.txt","daily.txt"):
                (conf/"prompts"/name).write_bytes(b"custom")
            files = setup["payload"](app,conf)
            if os.name == "nt":
                for method in ("fchown","fchmod"):
                    stack.enter_context(patch.object(os,method,create=True))
            stack.enter_context(redirect_stdout(StringIO()))
            with self.assertRaises(RuntimeError):
                setup["apply"](files,Mock(side_effect=RuntimeError),app,dest)
            self.assertFalse((app/"daily_audit.py").exists())
            self.assertFalse((app/"VERSION").exists())
            self.assertEqual((app/"soc.py").read_bytes(),b"old")
            self.assertEqual((conf/"prompts"/"daily.txt").read_bytes(),b"custom")
            def verify(payload):
                self.assertEqual({p:p.read_bytes() for p in payload},files)
            for _ in range(2):
                setup["apply"](files,verify,app,dest)
            self.assertEqual(len(list(dest.glob("soc-patrol-daily-backup.*"))),2)


if __name__=="__main__":
    unittest.main()
