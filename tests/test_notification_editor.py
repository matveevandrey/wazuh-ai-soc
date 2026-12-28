"""Offline checks for delivery-only shortening and immutable publication records."""
import asyncio
import copy
from datetime import datetime, timezone
from html import unescape
import json
from pathlib import Path
import re
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT/"rootfs/opt/wazuh-ai"
CONF = ROOT/"rootfs/etc/wazuh-ai"
with patch.object(sys, "path", [str(APP), *sys.path]):
    import notification_editor as editor
    import fast_response as fast
    import active_response as ar
    import patrol_notifications as pn
    import rich_reporting as rich

LONG = "Зафиксированы 36 отказов при попытках аутентификации. " + "Повторялась одна и та же последовательность. " * 6
SHORT = "Зафиксированы 36 отказов аутентификации."
TTL = "История не содержит предыдущих блокировок. " + "Выбран минимальный срок. " * 6
TTL_SHORT = "В истории нет предыдущих блокировок."
NOW = datetime.now(timezone.utc)


class DeliveryEditor(unittest.TestCase):
    def setUp(self):
        self.cfg = json.loads((CONF/"config.json").read_bytes())
        self.cfg.update(telegram_enabled=True,telegram_active_response=True,preparation_model="helper")
        self.opts = self.cfg["notification_editor"]
        self.soc = SimpleNamespace(CFG=self.cfg, CREDS={"telegram_chat":"demo", "openai_api_key":"test"},
                                   LOG=Mock(), LOCAL_TZ=timezone.utc, clean_report=str,
                                   telegram_request=Mock(return_value={"message_id":1}))
        self.row = dict(status="published", ip="8.8.8.8", agent_id="008", agent_name="hidden.example",
                        rule_id="456", alert_id="private", timeout="7d", expires_at=NOW.isoformat(),
                        reason=LONG.strip(),timeout_reason=TTL.strip())
        self.mock = patch.object(editor,"_request", new_callable=AsyncMock)
        self.call = self.mock.start()
        self.addCleanup(self.mock.stop)
        self.call.return_value = {"f0":SHORT,"f1":TTL_SHORT}

    def render(self, row):
        return fast.edited_publications(self.soc,[row])[0]

    def test_selective_per_field(self):
        row = dict(self.row,reason="a"*120)
        self.call.return_value = {"f0":TTL_SHORT}
        self.assertEqual(self.render(row),dict(row,timeout_reason=TTL_SHORT))
        payload = self.call.await_args.args[-1]
        self.assertEqual(json.loads(payload), {"f0":dict(field="timeout_reason",max_chars=120,text=TTL.strip())})
        for name in ("ip","agent_name","alert_id","timeout","reason"):
            self.assertNotIn(row[name], payload)

    def test_editor_never_mutates_input_or_state(self):
        original = self.row.copy()
        changed = self.render(self.row)
        self.assertEqual(changed,dict(original,reason=SHORT,timeout_reason=TTL_SHORT))
        self.assertEqual(self.row,original)
        self.call.assert_awaited_once()

    def test_no_extra_call(self):
        self.render(dict(self.row,reason="x"*120,timeout_reason="y"*120))
        fast.announce(self.soc,[dict(self.row,status="already_active")])
        self.soc.telegram_request.assert_not_called()
        for option in ("telegram_enabled","telegram_active_response","preparation_model"):
            old = self.cfg[option]
            self.cfg[option] = False
            fast.announce(self.soc,[self.row])
            self.cfg[option] = old
        self.opts["enabled"] = False
        self.assertEqual(self.render(self.row),self.row)
        self.call.assert_not_called()

    def test_only_caller_authorized_fields_and_profiles(self):
        self.opts["profiles"]["another"] = {"summary":50,"ip":1}
        self.call.return_value = {"f0":SHORT}
        data = dict(ip="private",summary=LONG)
        result = editor.edit(self.soc,"another",[data],("summary",))
        self.assertEqual(result,[dict(data,summary=SHORT)])
        self.assertNotIn("private",self.call.await_args.args[-1])
        self.assertEqual(editor.edit(self.soc,"other",[data],("summary",)),[data])
        self.call.assert_awaited_once()

    def test_guardrails_and_invalid_response(self):
        for result in ([],{}, {"f0":SHORT}, dict(f0=SHORT,f1=TTL_SHORT,timeout="30d")):
            self.call.return_value = result
            self.assertEqual(self.render(self.row),self.row)
        for text in (None, "Факт.", "64 отказа.", "36 отказов…", "<b>36</b> отказов.",
                     "Не зафиксированы 36 отказов.", "36 " + "а"*120 + "."):
            self.call.return_value = dict(f0=text,f1=TTL_SHORT)
            self.assertEqual(self.render(self.row),dict(self.row,timeout_reason=TTL_SHORT))
        with self.assertRaises(ValueError):
            json.loads('{"f0":"a","f0":"b"}',object_pairs_hook=editor._unique)

    def test_typography_is_normalized_before_validation(self):
        for space in ("\u00a0", "\u202f", "\u2007", "\u2009", "   "):
            self.call.return_value = dict(f0=SHORT.replace(" ", space)+"\n", f1=" "+TTL_SHORT+"  ")
            self.assertEqual(self.render(self.row), dict(self.row,reason=SHORT,timeout_reason=TTL_SHORT))

    def test_diagnostics_without_sensitive_text(self):
        for answer, code in ((None,"model_null"), ({"value":SHORT},"invalid_type"),
                             (" ", "empty"), ("36 " + "x"*120 + ".", "over_limit"),
                             ("36\u202e отказов.", "control_character"), ("36\nотказов.", "control_character"),
                             ("36 отказов…","unfinished"), ("<b>36</b> отказов.","markup"),
                             ("35 отказов.","numbers_changed"), ("Нет 36 отказов.","negation_changed"),
                             ("36 отказов.", "redacted")):
            with self.subTest(code=code):
                self.soc.LOG.reset_mock()
                self.soc.clean_report = lambda s: "[REDACTED]" if s == "36 отказов." else s
                self.call.return_value = dict(f0=answer,f1=TTL_SHORT)
                self.assertEqual(self.render(self.row), dict(self.row, timeout_reason=TTL_SHORT))
                template,*args = self.soc.LOG.info.call_args_list[0].args
                message = template % tuple(args)
                self.assertIn("field=reason reason="+code+" ", message)
                for secret in ("отказов", self.row["ip"], self.row["agent_name"], self.row["alert_id"]):
                    self.assertNotIn(secret, message)

    def test_budgets_and_timeout(self):
        self.opts["max_input_chars"]=50
        self.assertEqual(self.render(self.row),self.row)
        self.call.assert_not_called()
        self.opts.update(max_fields=1,max_input_chars=1000)
        self.call.return_value={"f0":SHORT}
        self.assertEqual(self.render(self.row),dict(self.row,reason=SHORT))
        self.call.side_effect=asyncio.TimeoutError()
        fast.announce(self.soc,[self.row])
        delivered=self.soc.telegram_request.call_args.args[1]["text"]
        self.assertIn(LONG.strip(),delivered)
        self.assertIn(TTL.strip(),delivered)
        self.assertNotIn("…",delivered)
        self.assertNotIn("отказов",str(self.soc.LOG.mock_calls))

    def test_openai_contract(self):
        self.mock.stop()
        client=AsyncMock()
        client.__aenter__.return_value=client
        factory=Mock(return_value=client)
        client.responses.create.return_value=SimpleNamespace(status="completed",output_text=json.dumps(self.call.return_value))
        with patch.dict(sys.modules,openai=SimpleNamespace(AsyncOpenAI=factory)):
            self.assertEqual(self.render(self.row)["reason"],SHORT)
            self.assertEqual(factory.call_args.kwargs["max_retries"],0)
            sent=client.responses.create.await_args.kwargs
            self.assertEqual(sent["model"],"helper")
            self.assertFalse(sent["store"])
            self.assertNotIn("tools",sent)
            self.assertEqual(sent["max_output_tokens"],self.opts["max_output_tokens"])
            client.responses.create.return_value.status="incomplete"
            self.assertEqual(self.render(self.row),self.row)

    def test_long_messages_and_many_rows(self):
        self.opts["enabled"]=False
        rows=[dict(self.row,ip=f"192.0.2.{i}",reason="🧪<&"*900+f" конец {i}.",timeout_reason="Срок объяснён.")
              for i in range(1,8)]
        fast.announce(self.soc,rows)
        output=[]
        for call in self.soc.telegram_request.call_args_list:
            text=call.args[1]["text"]
            self.assertIn("дн",text)
            visible=unescape(re.sub(r"<[^>]*>","",text))
            self.assertLessEqual(fast._size(visible),self.cfg["telegram_max_chars"])
            output.append(visible)
        for char in "🧪<&":
            self.assertEqual("".join(output).count(char),6300)
        self.assertEqual("".join(output).count("Срок объяснён."),7)
        self.call.assert_not_called()

    def test_both_fields_persist_in_full(self):
        row=self.row
        ip=row["ip"]
        fresh={"a":dict(row,timestamp=NOW.isoformat())}
        decision=dict(ip=ip,alert_ids=["a"],reason=row["reason"],timeout_reason=row["timeout_reason"],
                      timeout="7d",decision="publish",confidence="high")
        ttls={"7d":604800}
        self.assertEqual(ar.validate_patrol_decision(decision,fresh,ttls,str),decision)
        proposal={k:v for k,v in decision.items() if k not in ("decision","confidence")}
        saved,out,added=ar.apply_proposals([proposal],{ip:fresh},ttls,[],NOW,str)
        self.assertEqual(added,1)
        fast.announce(self.soc,out)
        for key in ("reason","timeout_reason"):
            self.assertEqual(saved[0][key],row[key])
            self.assertEqual(out[0][key],row[key])
        self.assertEqual(saved[0]["duration_seconds"],604800)
        compact=json.loads(ar.compact_json(ar.live_view(saved,NOW)))
        self.assertEqual(set(compact[0]),{"ip","timeout","agent_id"})
        self.assertEqual(compact[0]["timeout"],"604800s")
        self.assertIn(SHORT,self.soc.telegram_request.call_args.args[1]["text"])

    def test_patrol_card_and_rejected_card_reuse(self):
        from test_patrol_update import runtime
        soc=runtime()
        soc.CFG.update(self.cfg,telegram_patrol=True)
        card=dict(structured=True, summary="Пример.", technical_report="", priority="high",
                  confidence="high",compromise_status="not_confirmed",operator_details="## Факты\n\nИсходный вывод.")
        pn.add_patrol_observations(card,{"active_response":{"decisions":[self.row]}})
        before=copy.deepcopy(card)
        with patch.dict(sys.modules,test_runtime=soc):
            self.assertTrue(soc.notify("patrol",card,"test"))
            text=soc.telegram_request.call_args.args[1]["rich_message"]["markdown"]
            self.assertIn(SHORT,text)
            self.assertIn(TTL_SHORT,text)
            self.assertIn("Исходный вывод.",text)
            self.assertEqual(card,before)
            self.call.reset_mock()
            soc.telegram_request.side_effect=[rich.TelegramRejected(400),rich.TelegramRejected(400),{"message_id":1}]
            self.assertFalse(soc.notify("patrol",card,"test"))
            self.call.assert_awaited_once()
            self.assertIn(TTL_SHORT,soc.telegram_request.call_args.args[1]["text"])


if __name__ == "__main__":
    unittest.main()
