"""Offline packaging checks. Set WAZUH_SOC_SOURCE_132 to exercise a real source archive."""
import ast
import contextlib
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
INSTALL = runpy.run_path(str(REPO / "wazuh-ai-soc-install.py"))
UPGRADE = runpy.run_path(str(REPO / "wazuh-ai-soc-upgrade.py"))
SNAPSHOT = os.environ.get("WAZUH_SOC_SOURCE_132")


class ReleaseTests(unittest.TestCase):
    def test_patrol_shows_actual_coverage_and_scopes_it_to_the_case(self):
        module = runpy.run_path(str(INSTALL["TREE"] / "opt/wazuh-ai/patrol_notifications.py"))
        row = {"tool": "get_wazuh_alerts", "agent_id": "033", "rule_id": "31151",
               "total_matches": 355, "received": {"events": 20}, "sent": {"events": 15},
               "limit": "max_tool_result_chars"}
        usage = {"mcp_coverage": [row, {"tool": "get_alerts_aggregated", "total_matches": 4951},
                                  {**row, "agent_id": "034", "total_matches": None}],
                 "mcp_stop_reason": "max_tool_calls",
                 "active_response": {"status": "report_confidence"}}
        card = {"technical_report": "Доказательства."}
        module["add_patrol_observations"](card, usage, [{"agent_id": "033", "rule_id": "31151"}])
        self.assertEqual(card["investigation_coverage"], "15 из 355.")
        self.assertIn("| 355 | 20 → 15 |", card["technical_report"])
        self.assertIn("max_tool_result_chars", card["technical_report"])
        self.assertNotIn("4951", card["technical_report"])
        self.assertNotIn("034", card["technical_report"])
        self.assertIn("уверенности общего отчёта", card["response_observation"])
        report = {"technical_report": "Доказательства."}
        module["add_patrol_observations"](report, usage)
        self.assertIn("По 2 запросам", report["investigation_coverage"])
        self.assertIn("| Алерты (ID 034, Rule 31151) | — |", report["technical_report"])
        self.assertIn("max_tool_calls", report["technical_report"])
        published = {"status": "evaluated", "decisions": [{**row, "status": "published"}]}
        self.assertIn("Опубликовано в списке SOC: 1", module["response_observation"](published, None))
        self.assertIn("Публикаций для этого случая нет", module["response_observation"](published, {("034", "31151")}))
        runtime = INSTALL["TREE"] / "opt/wazuh-ai"
        with patch.object(sys, "path", [str(runtime), *sys.path]):
            rich = runpy.run_path(str(runtime / "rich_reporting.py"))
        rendered = rich["render_markdown"]("patrol", {**card, "structured": True, "summary": "Вывод."})
        visible, details = rendered.split("<details>", 1)
        self.assertIn("**Выборка для AI:** 15 из 355.", visible)
        self.assertNotIn("20 → 15", visible)
        self.assertIn("Этап пропущен по уверенности", visible)
        self.assertIn("max_tool_result_chars", details)
        for found, sent, expected in (
            (1, 1, "1 из 1."),
            (100, 0, "0 из 100."),
            (0, 0, "Совпадений нет."),
            (None, 5, "5 · общий объём не установлен."),
            (None, 0, "Выборка недоступна."),
        ):
            updated = {"technical_report": ""}
            module["add_patrol_observations"](updated, {
                "mcp_coverage": [{**row, "total_matches": found, "sent": {"events": sent}}],
            })
            self.assertEqual(updated["investigation_coverage"], expected)

    def test_vulnerability_feed_metadata_is_a_read_only_collapsed_table(self):
        runtime = INSTALL["TREE"] / "opt/wazuh-ai"
        tree = ast.parse((runtime / "soc.py").read_text(encoding="utf-8"))
        reader = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                      and node.name == "read_vulnerability_feed_status")
        scope = {"json": json}
        exec(compile(ast.Module(body=[reader], type_ignores=[]), "soc.py", "exec"), scope)
        load = scope[reader.name]
        with tempfile.TemporaryDirectory() as tmp, patch.object(sys, "path", [str(runtime), *sys.path]):
            config = Path(tmp) / "feeds.json"
            database = Path(tmp) / "feeds.sqlite3"
            self.assertIsNone(load(config, database, None))
            config.write_text(json.dumps({"sources": [
                {"id": "bdu"}, {"id": "msrc"}, {"id": "cisa-kev", "enabled": False},
                {"id": "cve-list-v5"},
            ]}), encoding="utf-8")
            self.assertEqual(load(config, database, None)[0]["status"], "never_checked")
            with contextlib.closing(sqlite3.connect(database)) as db:
                db.execute("CREATE TABLE source_state (source TEXT, detail TEXT)")
                db.executemany("INSERT INTO source_state VALUES (?, ?)", [
                    ("bdu", json.dumps({"version": "sha256:" + "a" * 64, "status": "updated",
                                        "last_import_at": "2026-12-11T20:48:53+00:00"})),
                    ("msrc", json.dumps({"version": "2026-Dec / 1.0", "status": "error",
                                         "last_import_at": "2026-12-11T20:53:52+00:00"})),
                ])
                db.commit()
            rows = load(config, database, None)
            self.assertEqual(rows[0]["version"], "sha256:" + "a" * 64)
            self.assertEqual(rows[1]["version"], "2026-Dec / 1.0")
            preview = runpy.run_path(str(runtime / "rich_preview.py"))
            for structured in (True, False):
                item = dict(preview["demo"]("vulnerability"), structured=structured,
                            vulnerability_feed_status=rows, technical_report="Описание\n\n" * 9000)
                rich = preview["render_markdown"]("vulnerability", item, {"telegram_rich_max_chars": 8000})
                front, details = rich.split("<details>")
                self.assertNotIn("БДУ ФСТЭК", front)
                self.assertEqual(details.count("БДУ ФСТЭК"), 1)
                for value in ("<table bordered striped compact>", "</table>", "sha256:aaaaaaaaaaaa…",
                              "11.12.2026 23:48 МСК", "Ошибка обновления", "Отключён", "Ожидает импорта"):
                    self.assertIn(value, details)
                self.assertLessEqual(len(rich.encode("utf-16-le")) // 2, 8000)

    def test_investigation_upgrade_preserves_config_and_applies_runtime_patches(self):
        stage = UPGRADE["stage_investigation_coverage"]
        runtime = INSTALL["TREE"] / "opt/wazuh-ai"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app, conf = root / "app", root / "conf"
            app.mkdir()
            (conf / "prompts").mkdir(parents=True)
            cfg = conf / "config.json"
            cfg.write_text('{"max_tool_calls": 9}', encoding="utf-8")
            prompt = conf / "prompts/patrol.txt"
            prompt.write_text("Локальный промпт\n", encoding="utf-8")
            for name, changes in UPGRADE["INVESTIGATION_PATCHES"].items():
                baseline = (runtime / name).read_text(encoding="utf-8")
                for old, new, *_ in reversed(changes):
                    self.assertEqual(baseline.count(new), 1)
                    baseline = baseline.replace(new, old, 1)
                (app / name).write_text(baseline, encoding="utf-8")
            with patch.dict(stage.__globals__, {"APP": app, "CONF": conf}):
                result = stage({})
                self.assertEqual(json.loads(result[cfg]), {"max_tool_calls": 9, "max_mcp_page_size": 50})
                self.assertTrue(result[prompt].startswith("Локальный промпт\n\n"))
                for name in UPGRADE["INVESTIGATION_PATCHES"]:
                    self.assertEqual(result[app / name], (runtime / name).read_text(encoding="utf-8"))
                for path, content in result.items():
                    path.write_text(content, encoding="utf-8")
                cfg.write_text('{"max_tool_calls":9,"max_mcp_page_size":75}', encoding="utf-8")
                self.assertEqual(stage({}), {})
                for name, changes in UPGRADE["INVESTIGATION_PATCHES"].items():
                    path = app / name
                    prior = path.read_text(encoding="utf-8")
                    for _, new, *previous in changes:
                        if previous:
                            prior = prior.replace(new, previous[0], 1)
                    path.write_text(prior, encoding="utf-8")
                for path, content in stage({}).items():
                    self.assertEqual(content, (runtime / path.name).read_text(encoding="utf-8"))

    def test_patrol_notification_threshold_keeps_protected_reports(self):
        module = runpy.run_path(str(INSTALL["TREE"]/"opt/wazuh-ai/patrol_notifications.py"))
        threshold = module["delivery_threshold"]
        cfg = {"telegram_enabled": True, "telegram_patrol": True, "special_rule_ids": ["12345"]}
        analysis = {"structured": True, "priority": "low"}
        regular = {"level": 10, "rule_id": "61061", "reason": "high_event_rate"}
        context = {"candidate_count": 1, "candidates": [regular]}
        self.assertEqual(threshold(cfg, analysis, context, {}), "medium")
        for priority in ("medium", "high", "critical", "undetermined"):
            self.assertIsNone(threshold(cfg, dict(analysis, priority=priority), context, {}))
        self.assertIsNone(threshold(cfg, dict(analysis, structured=False), context, {}))
        self.assertIsNone(threshold(cfg, analysis, context, {"active_response": {"published": 1}}))
        self.assertIsNone(threshold(cfg, analysis, dict(context, candidate_count=2), {}))
        self.assertIsNone(threshold(dict(cfg, telegram_patrol_min_priority="low"), analysis, context, {}))
        self.assertIsNone(threshold(dict(cfg, telegram_enabled=False), analysis, context, {}))
        for event in (dict(regular, level=13), dict(regular, rule_id="40112"), dict(regular, rule_id="12345"),
                      dict(regular, reason="critical"), dict(regular, level=None)):
            self.assertIsNone(threshold(cfg, analysis, dict(context, candidates=[event]), {}))

    def test_daily_digest_contains_only_patrol_reports_deferred_in_period(self):
        from unittest.mock import Mock

        module = runpy.run_path(str(INSTALL["TREE"]/"opt/wazuh-ai/patrol_notifications.py"))
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp)
            deferred = {"mode": "patrol", "created": "2026-12-07T21:00:59+03:00",
                        "summary": "На ts1 зафиксированы ошибки КриптоПро.\n\n| Хронология |",
                        "analysis": {"telegram_skip_reason": "below_min_priority"}}
            examples = (
                ("20261207-210059-000001-patrol.json", deferred),
                ("20261207-215000-000001-patrol.json", dict(deferred, summary="уже отправлен", analysis={})),
                ("20261207-235900-000001-patrol.json", dict(deferred, created="2026-12-08T00:00:00+03:00",
                                                           summary="вне периода")),
            )
            for name, report in examples:
                (reports/name).write_text(json.dumps(report), encoding="utf-8")
            analysis = {"summary": "Суточное заключение.", "technical_report": "Основные детали."}
            context = {"start": "2026-12-07T00:00:00+03:00", "end": "2026-12-08T00:00:00+03:00"}
            module["append_patrol_digest"](analysis, context, reports, Mock())
            self.assertIn("Случаев патруля в суточной сводке:** 1.", analysis["summary"])
            self.assertIn("- 21:00 На ts1 зафиксированы ошибки КриптоПро.", analysis["technical_report"])
            for omitted in ("Хронология", "уже отправлен", "вне периода"):
                self.assertNotIn(omitted, analysis["technical_report"])

    def test_patrol_cases_threshold_and_independent_digest(self):
        from unittest.mock import Mock

        module = runpy.run_path(str(INSTALL["TREE"]/"opt/wazuh-ai/patrol_notifications.py"))
        cfg = {"telegram_enabled": True, "telegram_patrol": True, "telegram_patrol_min_priority": "medium"}
        analysis = {"structured": True, "priority": "medium"}
        rows = [
            {"case_ref": "C1", "agent_id": "237", "agent_name": "ts2.example", "rule_id": "61061", "level": 10},
            {"case_ref": "C2", "agent_id": "321", "agent_name": "mail.example", "rule_id": "31533", "level": 10},
        ]
        context = {"candidate_count": 2, "candidates": rows}
        base = {"confidence": "medium", "compromise_status": "not_confirmed", "technical_report": "Хронология и рекомендации."}
        raw = [
            dict(base, candidate_refs=["C1"], title="CSP",
                 summary="## Тема: Повторная шапка\n\nСерия сбоев.\n\nУзел: guessed.example.", priority="medium"),
            dict(base, candidate_refs=["C2"], title="ActiveSync", summary="Данных на всё окно не хватило.", priority="undetermined"),
        ]
        prepare = module["prepare_cases"]
        cards = prepare(cfg, analysis, raw, context, {}, str)
        self.assertNotIn("telegram_skip_reason", cards[0])
        self.assertEqual(cards[1]["telegram_skip_reason"], "assessment_incomplete")
        self.assertNotIn("mail.example", cards[0]["summary"])
        self.assertIn("Узел: ts2.example (агент id 237)\n\nСерия сбоев.", cards[0]["summary"])
        self.assertNotIn("Повторная шапка", cards[0]["summary"])
        self.assertNotIn("guessed.example", cards[0]["summary"])
        self.assertIn("mail.example", cards[1]["digest_line"])
        self.assertFalse(prepare(cfg, analysis, raw[:1], context, {}, str))
        low = [raw[0], dict(raw[1], priority="low")]
        self.assertEqual(prepare(cfg, analysis, low, context, {}, str)[1]["telegram_skip_reason"], "below_min_priority")
        rows[1]["level"] = 13
        self.assertNotIn("telegram_skip_reason", prepare(cfg, analysis, raw, context, {}, str)[1])
        self.assertFalse(prepare(cfg, analysis, [dict(raw[0], candidate_refs=["C1", "C2"])], context, {}, str))
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp)
            (reports/"20261208-130100-000001-patrol.json").write_text(json.dumps({
                "mode": "patrol", "created": "2026-12-08T13:01:00+03:00",
                "analysis": {"telegram_cases": cards},
            }))
            digest = {"summary": "Суточная сводка", "technical_report": ""}
            period = {"start": "2026-12-08T00:00:00+03:00", "end": "2026-12-09T00:00:00+03:00"}
            module["append_patrol_digest"](digest, period, reports, Mock())
            self.assertIn("mail.example", digest["technical_report"])
            self.assertIn("оценка не завершена", digest["technical_report"])
            self.assertNotIn("ts2.example", digest["technical_report"])

    def test_llm_settings_and_migration(self):
        stage = UPGRADE["stage_llm"]
        resolve = UPGRADE["runtime_settings"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root/"credentials.json"
            legacy = dict.fromkeys(INSTALL["CREDENTIALS"], "test-secret")
            legacy.update(model="legacy",indexer_url="https://indexer",mcp_url="http://mcp",
                          mcp_auth_url="http://auth",telegram_chat=-123)
            path.write_text(json.dumps(legacy))
            conf = root/"config.json"
            for name in ("soc.py","analyst.py"):
                (root/name).write_bytes((INSTALL["TREE"]/"opt/wazuh-ai"/name).read_bytes())
            with patch.dict(stage.__globals__,CONF=root,APP=root):
                conf.write_text('{"openai_key_file":"credentials.json","max_output_tokens":8000}')
                updates = stage({})
                self.assertEqual(set(updates), {conf})
                settings = json.loads(updates[conf])
                self.assertEqual(settings["credentials_file"], "credentials.json")
                self.assertEqual(settings["telegram_chat"], -123)
                self.assertNotIn("openai_key_file",settings)
                self.assertNotIn("test-secret",updates[conf])
                conf.write_text(updates[conf])
                self.assertFalse(stage({}))
                self.assertEqual(resolve(settings,root),legacy)
                alt = root/"second.json"
                alt.write_text('{"openai_api_key":"second-key"}')
                conf.write_text(json.dumps(dict(openai_key_file="second.json")))
                split = json.loads(stage({})[conf])
                self.assertNotIn("credentials_file",split)
                self.assertEqual(resolve(split,root),dict(legacy,openai_api_key="second-key"))
                settings.update(credentials_file=str(alt),openai_key_file="missing",model="new")
                with self.assertRaises(ValueError):
                    resolve(settings,root)
                new = dict.fromkeys(INSTALL["CREDENTIALS"], "another-secret")
                alt.write_text(json.dumps(new))
                path.unlink()
                self.assertEqual(resolve(settings,root),dict(legacy,**dict(new,model="new")))
                settings["reasoning_effort"] = "invalid"
                with self.assertRaises(ValueError):
                    resolve(settings,root)

    def test_mcp_response_sizes_redaction_and_limits(self):
        from unittest.mock import MagicMock
        folder = INSTALL["TREE"] / "opt/wazuh-ai"
        modules = {name: MagicMock() for name in
                   ("httpx", "openai", "mcp", "mcp.client", "mcp.client.streamable_http")}
        with patch.dict(sys.modules, modules):
            analyst = runpy.run_path(str(folder / "analyst.py"))
        prepare = analyst["prepare_tool_result"]
        long_text = "Ж" * 5100 + " tail password=do-not-share"
        payload = {"content": [{"text": long_text}], "api_key": "do-not-share"}
        result, raw, cleaned, limit = prepare(payload, 12000, 48000)
        self.assertIn("tail [REDACTED]", result)
        self.assertNotIn("do-not-share", result)
        self.assertEqual(raw, len(json.dumps(payload,ensure_ascii=False,separators=(",",":"))))
        self.assertEqual((cleaned,limit),(len(result),"none"))
        self.assertEqual(len(analyst["clean"](long_text)),4000)
        labelled = {"text": "Aggregated Alerts:\n" + json.dumps(
            {"detail":long_text,"password":"do-not-share","raw_event":"do-not-share"})}
        safe = prepare(labelled,12000,48000)[0]
        self.assertIn("tail", safe)
        self.assertNotIn("do-not-share", safe)
        for single, remaining, reason in (
            (900,3000,"max_tool_result_chars"), (3000,900,"max_total_tool_chars"),
            (5,5,"max_tool_result_chars+max_total_tool_chars"), (100,0,"max_total_tool_chars")
        ):
            limited, measured, after, applied = prepare(payload,single,remaining)
            self.assertEqual((len(limited),measured,after,applied),
                             (min(single,remaining),raw,cleaned,reason))
            if len(limited) >= 24:
                self.assertTrue(limited.endswith("[LOCAL RESULT TRUNCATED]"))
        self.assertEqual(prepare(payload,cleaned,cleaned)[3],"none")

    def test_auth_sequence_requires_strict_identity_order_and_complete_source(self):
        from types import SimpleNamespace
        module_path = INSTALL["TREE"] / "opt/wazuh-ai/auth_correlation.py"
        with patch.dict(sys.modules, {"known_activity": SimpleNamespace(
            documents=None, field=UPGRADE["field"], instant=UPGRADE["instant"]
        )}):
            module = runpy.run_path(str(module_path))
        base = datetime(2026, 12, 9, 8, tzinfo=timezone.utc)
        soc = SimpleNamespace(CFG={}, fingerprint=tuple, stamp=lambda dt: dt.isoformat(),
                              clean_report=str, excluded=lambda *args: False)

        def ssh(at, index, succeeded=False, *, user="alice", source="192.0.2.1", agent="008"):
            return {"id": "alert-" + str(index), "timestamp": (base + timedelta(seconds=at)).isoformat(),
                    "agent": {"id": agent, "name": "mail.example"},
                    "data": {"srcip": source, "dstuser": user},
                    "rule": {"id": "5715" if succeeded else "5716",
                             "groups": ["sshd", "authentication_" + ("success" if succeeded else "failed")]}}

        failures = [ssh(i * 30, i) for i in range(1, 6)]
        misleading = [ssh(151, 6, True, user="bob"), ssh(152, 7, True, source="192.0.2.2"),
                      ssh(153, 8, True, agent="009"), ssh(154, 9, True, source="-")]
        first = base + timedelta(seconds=140)
        end = base + timedelta(minutes=10)
        options = module["settings"](soc.CFG)
        run = module["correlate"]
        self.assertEqual(run(soc, failures + misleading, "ssh", first, end, base, options)[0], [])
        success = ssh(170, 10, True)
        rows, stats = run(soc, [success, *misleading, *failures, failures[-1], ssh(175, 11, True)],
                          "ssh", first, end, base, options)
        self.assertEqual((stats["matched"], stats["invalid"], stats["duplicate"]), (1, 1, 1))
        self.assertEqual(rows[0]["agent_name"], "mail.example")
        self.assertEqual(rows[0]["failed"], 5)
        self.assertEqual(rows[0]["auth_sequence"]["success_event"]["alert_id"], "alert-10")
        self.assertEqual(run(soc, failures + [ssh(150, 12, True)], "ssh", first, end, base, options)[0], [])
        self.assertEqual(run(soc, failures + [ssh(280, 13, True)], "ssh", first, end, base, options)[0], [])
        later = base + timedelta(seconds=160)
        self.assertEqual(run(soc, failures + [success], "ssh", later, end, base, options)[0][0]["key"],
                         rows[0]["key"])

        windows = {"id": "a", "timestamp": base.isoformat(), "agent": {"id": "008"},
                   "data": {"win": {"system": {"eventID": "4625", "channel": "Security"},
                                    "eventdata": {"logonType": "10", "targetUserName": "Alice",
                                                  "targetDomainName": "CORP",
                                                  "ipAddress": "::ffff:192.0.2.1"}}}}
        self.assertEqual(module["identity"](windows, "rdp")[0],
                         ("008", "rdp", ("corp", "alice"), "192.0.2.1"))
        windows["data"]["win"]["eventdata"]["logonType"] = "3"
        self.assertIsNone(module["identity"](windows, "rdp"))

        def fetch(soc, client, start, end, service):
            if service == "rdp":
                raise ValueError("partial")
            return failures + [success]

        scan = module["scan"]
        with patch.dict(scan.__globals__, fetch=fetch):
            kept, coverage = scan(soc, None, first, end)
        self.assertEqual(kept[0]["key"], rows[0]["key"])
        self.assertEqual(coverage["rdp"]["status"], "incomplete")

    def test_structured_evidence_budget(self):
        from types import SimpleNamespace
        from unittest.mock import AsyncMock, Mock
        store = UPGRADE["StructuredEvidence"]()
        cfg = {"max_total_tool_chars":48000,"max_output_tokens":4000,"preparation_model":"gpt-6-luna"}
        usage = {"tool_errors":0}
        prep = AsyncMock(return_value=SimpleNamespace(status="completed",output_text='["events:2"]',usage=None))
        client = SimpleNamespace(responses=SimpleNamespace(create=prep))
        def pack(tool,doc,cap):
            payload = {"content":[{"type":"text","text":json.dumps(doc)}]}
            task = store.pack(tool,payload,lambda x,**kw:x,cap,48000,cfg,client,usage,Mock())
            with self.assertRaises(StopIteration) as done:
                task.send(None)
            text,_,_,_,coverage = done.exception.value
            self.assertLessEqual(len(text),cap)
            return json.loads(text),coverage
        events = [{"timestamp":"test","rule":{"id":str(i)},"large":"x"*1500} for i in range(3)]
        doc = {"data":{"total_affected_items":60,"affected_items":events}}
        out,counts = pack("get_wazuh_alerts",doc,12000)
        self.assertEqual(out["events"],events)
        prep.assert_not_called()
        out,counts = pack("get_wazuh_alerts",doc,270)
        self.assertEqual(out["total_matches"],60)
        self.assertEqual(counts["received"]["events"],3)
        self.assertEqual(out["events"][0]["rule.id"],"2")
        self.assertEqual(counts["sent"]["events"],len(out["events"]))
        ref = out["events"][0]["ref"]
        detail = store.cache.detail({"ref":ref,"path":"large"},12000,48000)[0]
        self.assertEqual(json.loads(detail)["value"],"x"*1500)
        prep.side_effect = RuntimeError("unavailable")
        agg = dict(time_range={"gte":"a","lte":"b"},total_alerts=1000,by_level=[{"level":7,"count":900}],
                   top_rules=[{"rule_id":"1","count":10,"description":"y"*3000}],
                   top_agents=[{"agent":"008","count":100}])
        out,counts = pack("get_alerts_aggregated",agg,400)
        self.assertEqual(out["total_alerts"],1000)
        self.assertEqual(out["by_level"],agg["by_level"])
        self.assertEqual(out["top_rules"],[])
        self.assertEqual(out["top_agents"],agg["top_agents"])
        self.assertEqual(usage["preparation"]["fallbacks"],1)
        out,counts = pack("get_wazuh_alerts",{},1000)
        self.assertEqual(counts["status"],"mcp_invalid_rows")

    def test_large_mcp_truncation_retries_with_same_full_query_and_recovers_whole_rows(self):
        import asyncio
        from types import SimpleNamespace
        from unittest.mock import AsyncMock, Mock

        clean = lambda value, **kw: value
        small = {"id": "1.1", "rule": {"id": "31533"}, "full_log": "sample"}
        large = dict(small, id="1.2", full_log="x" * 110000)
        document = {"data": {"affected_items": [small, large], "total_affected_items": 68}}
        allowed = {"limit": 50, "agent_id": "321", "rule_id": "31533", "compact": False,
                   "timestamp_start": "2026-12-09T07:44:05+03:00",
                   "timestamp_end": "2026-12-09T08:28:22+03:00"}
        cfg = {"max_total_tool_chars": 48000, "max_output_tokens": 4000}
        logger = Mock()
        usage = {"tool_errors": 0}
        cap = 100000
        footer = (
            f"\n\n[Truncated: the result exceeded {cap:,} characters. "
            "Narrow the query (smaller limit, shorter time range, compact=true) for complete data.]"
        )

        def payload(text):
            return {"content": [{"type": "text", "text": text}], "isError": False}

        async def direct_wait(awaitable, timeout):
            self.assertEqual(timeout, 8)
            return await awaitable

        def pack(tool, reply, retry=None, event_policy=None):
            store = UPGRADE["StructuredEvidence"](event_policy)
            task = store.pack(tool, reply, clean, 12000, 48000, cfg, None, usage, logger,
                              retry=retry, arguments=allowed)
            with patch.object(asyncio, "wait_for", direct_wait):
                with self.assertRaises(StopIteration) as done:
                    task.send(None)
            result, raw, cleaned, limit, coverage = done.exception.value
            return json.loads(result), raw, cleaned, limit, coverage

        retry_body = {"data": {"affected_items": [small], "total_affected_items": 68}}
        reply = payload("Wazuh Alerts:\n" + json.dumps(retry_body))
        retry = AsyncMock(return_value=SimpleNamespace(model_dump=lambda **kw: reply))
        for tool, title in (("get_wazuh_alerts", "Wazuh Alerts"), ("search_security_events", "Security Events")):
            original = payload((title + ":\n" + json.dumps(document, indent=2))[:cap] + footer)
            self.assertGreater(len(UPGRADE["evidence_json"](original)), cap)
            result, raw, cleaned, limit, coverage = pack(tool, original, retry)
            retry.assert_awaited_with(tool, arguments={**allowed, "limit": 10})
            self.assertEqual(result["events"], [small])
            self.assertEqual(result["total_matches"], 68)
            self.assertEqual(coverage["status"], "recovered_mcp")
            self.assertEqual(raw, len(UPGRADE["evidence_json"](reply)))
            self.assertIsNotNone(cleaned)
            self.assertEqual(limit, "none")
            result, _, _, _, coverage = pack(tool, original)
            self.assertEqual(result["events"], [small])
            self.assertIsNone(result["total_matches"])
            self.assertEqual(coverage["status"], "partial_mcp")
            filtered, _, _, _, coverage = pack(tool, original, event_policy=SimpleNamespace(filter=lambda rows: []))
            self.assertEqual(filtered["events"], [])
            self.assertEqual(coverage["skipped_by_policy"], 1)

        self.assertEqual(usage["tool_errors"], 0)
        self.assertEqual(usage["mcp_recovery_calls"], 2)
        retry.reset_mock()
        invalid = pack("get_wazuh_alerts", payload('Wazuh Alerts:\n{"data":'))[0]
        self.assertEqual(invalid["status"], "mcp_invalid_json")
        denied = pack("get_wazuh_alerts", dict(payload("Permission denied"), isError=True), retry)[0]
        self.assertEqual(denied["status"], "mcp_tool_error")
        retry.assert_not_called()

    def test_zabbix_skip_ai_mcp_replay(self):
        from types import SimpleNamespace
        from unittest.mock import Mock

        path = INSTALL["TREE"] / "etc/wazuh-ai/known-activity/zabbix-dashboard-refresh.json"
        profile = dict(json.loads(path.read_bytes()), action="skip_ai")
        soc = SimpleNamespace(CFG={"special_rule_ids":["40112"]}, LOG=Mock(), index_client=Mock())
        policy_cls = UPGRADE["McpEventPolicy"]
        with patch.dict(policy_cls.__init__.__globals__, profiles=lambda: {profile["id"]:profile}):
            policy = policy_cls(soc)

        def alert(time, url):
            return {"timestamp":"2026-12-07T" + time + "+0300",
                    "agent":{"name":"zabbix.zim-service.ru","id":"198"},
                    "rule":{"id":"31533","level":10},
                    "data":{"protocol":"POST","id":"200","url":url,"srcip":"172.16.213.2"}}

        rows = [
            alert("07:57:41.534","/zabbix/jsrpc.php?output=json-rpc"),
            alert("07:58:05.493","/zabbix/zabbix.php?action=dashboard.config.hash"),
            alert("07:58:19.496","/zabbix/zabbix.php?action=notifications.get")
        ]
        for tool, label in (("get_wazuh_alerts","Wazuh Alerts"),("search_security_events","Security Events")):
            store = UPGRADE["StructuredEvidence"](policy)
            payload = {"content":[{"type":"text","text":label+":\n"+json.dumps({
                "data":{"affected_items":rows,"total_affected_items":261}})}]}
            task = store.pack(tool,payload,lambda data,**kw:data,12000,48000,{},None,{"tool_errors":0},Mock())
            with self.assertRaises(StopIteration) as done:
                task.send(None)
            text,_,_,_,coverage = done.exception.value
            self.assertEqual((coverage["received"],coverage["skipped_by_policy"],coverage["sent"]),
                             ({"events":3},2,{"events":1}))
            result = json.loads(text)
            self.assertEqual(result["events"],rows[:1])
            self.assertEqual(result["total_matches"],261)

        incomplete = dict(rows[1],data={"protocol":"POST","id":"200"})
        protected = dict(rows[1],rule={"id":"31533","level":13})
        self.assertEqual(policy.filter([incomplete,protected]),[incomplete,protected])
        soc.index_client.assert_not_called()

        limited = dict(profile, limits=dict(profile["limits"], max_events_per_15m=1))
        policy.profiles = [limited]
        snapshot = dict(a=dict(rows[1],id="a"),b=dict(rows[2],id="b"))
        soc.index_client.side_effect = lambda: contextlib.nullcontext(Mock())
        with patch.dict(UPGRADE["Window"].rate.__globals__, documents=lambda *a,**kw:snapshot):
            soc.time_filter = lambda *a: {}
            soc.ALERT_INDEX = "alerts"
            self.assertEqual(policy.filter(list(snapshot.values())),list(snapshot.values()))
        context = dict(profile, id="review", action="context_only")
        policy.profiles = [profile,context]
        self.assertEqual(policy.filter(rows),rows)

    def test_cryptopto_exact_windows_pairs(self):
        from types import SimpleNamespace
        profile_path = INSTALL["TREE"] / "etc/wazuh-ai/known-activity/cryptopto.json"
        profile = UPGRADE["validate"](json.loads(profile_path.read_bytes()))
        self.assertEqual(profile, UPGRADE["CRYPTOPTO"])
        self.assertEqual(profile["action"], "context_only")
        self.assertNotIn("agent_names", profile["match"])

        def event(message, *, aid="158", rule="61061", provider="capi10", event_id=100,
                  channel="Application", level=10, eventdata=None):
            data = {"system": {"message":message, "providerName":provider,
                               "channel":channel, "eventID":event_id}}
            if eventdata is not None:
                data["eventdata"] = {"data":eventdata}
            return {"timestamp":"2026-12-07T10:00:00Z", "agent":{"id":aid},
                    "rule":{"id":rule,"level":level}, "data":{"win":data}}

        matches = UPGRADE["matches"]
        good = [
            event("Failure _CryptAcquireContextA 0x80090017"),
            event("Failure cryptgetprovparam 0X80090022", aid="237"),
            event(None, rule="60602", level=9, eventdata="_CryptGetProvParam 0x8009000a"),
        ]
        for row in good:
            self.assertTrue(matches(profile,row,set()))
        for row in (
            event("_CryptGetProvParam 0x80090017"),
            event("_CryptVerifySignatureA 0x80090022"),
            event("_CryptGetProvParam 0x800900220"),
            event("_CryptGetProvParam 0x80090022; CryptSignHashA 0x80090017"),
            event("_CryptGetProvParam", eventdata="0x80090022"),
            event("_CryptGetProvParam 0x80090022", provider="Other"),
            event("_CryptGetProvParam 0x80090022", channel="Security"),
            event("_CryptGetProvParam 0x80090022", event_id=101),
            event("_CryptGetProvParam 0x80090022", level=13),
        ):
            self.assertFalse(matches(profile,row,set()))
        self.assertFalse(matches(profile, good[0], {"61061"}))
        for bad in ([], [{"operation":"CryptGetProvParam"}],
                    [{"operation":"CryptGetProvParam","code":"80090022"}]):
            with self.assertRaises(ValueError):
                UPGRADE["validate"](dict(profile, match=dict(profile["match"], windows_error_signatures=bad)))

        window_type = UPGRADE["Window"]
        instant = UPGRADE["instant"]
        soc = SimpleNamespace(CFG={"special_rule_ids":[]}, ALERT_INDEX="alerts", time_filter=lambda *a:{})
        window = window_type(soc,None,instant("2026-12-07T09:59:00Z"),instant("2026-12-07T10:01:00Z"),
                             {"cryptopto":profile},{})
        def fetch(client, index, filters, count, *, include_windows_signatures):
            self.assertTrue(include_windows_signatures)
            return {"yes":good[0],"no":event("_CryptGetProvParam 0x80090017")}
        with patch.dict(window_type.evaluate.__globals__, documents=fetch):
            result = window.evaluate({"agent_id":"158","rule_id":"61061","count":2})
        self.assertEqual(result["count"],2)
        self.assertEqual(result["policy_event_counts"],{"context_only":1,"unmatched":1})
        self.assertIn("cryptopto",result["known_activity"])

    def test_active_response_empty_sources_allows_all_patrol_candidates(self):
        from types import SimpleNamespace

        module = runpy.run_path(str(INSTALL["TREE"]/"opt/wazuh-ai/active_response.py"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"active-response.json"
            cfg = json.loads((INSTALL["TREE"]/"etc/wazuh-ai/active-response.json").read_bytes())
            cfg["enabled"] = True
            path.write_text(json.dumps(cfg))
            self.assertEqual(module["load_config"](path)[0]["trusted_sources"], {})
            path.write_text(json.dumps(dict(cfg, trusted_sources=[])))
            with self.assertRaisesRegex(ValueError, "must be an object"):
                module["load_config"](path)

        now = datetime(2026, 12, 8, 2, tzinfo=timezone.utc)
        candidates = {"start": (now - timedelta(hours=1)).isoformat(), "end": now.isoformat(),
                      "candidates": [{"agent_id": agent, "rule_id": "31168"} for agent in ("085", "199")]}

        def documents(client, index, filters, **options):
            agent = filters[1]["term"]["agent.id"]
            return {i: {"id": agent + str(i), "timestamp": (now - timedelta(seconds=i)).isoformat(),
                        "data.srcip": {"085": "8.8.8.8", "199": "1.1.1.1"}[agent],
                        "data.protocol": "CONNECT", "data.id": "400",
                        "data.url": "example.test:443?secret=discard"} for i in (1,)}

        policy = SimpleNamespace(documents=documents, field=dict.get, profiles=dict, matches=lambda *args: False)
        soc = SimpleNamespace(ALERT_INDEX="alerts", index_client=contextlib.nullcontext,
                              time_filter=lambda *args: {}, clean_report=str, CFG={"special_rule_ids": []})
        with patch.dict(sys.modules, {"known_activity": policy}):
            collected = module["collect"](soc, candidates, cfg, [], now)
            self.assertEqual(set(collected), {"8.8.8.8", "1.1.1.1"})
            row = collected["8.8.8.8"]["0851"]
            self.assertEqual((row["http_method"], row["http_status"], row["request_path"]),
                             ("CONNECT", "400", "example.test:443"))
            limited = dict(cfg, trusted_sources={"085": ["31168"]})
            self.assertEqual(set(module["collect"](soc, candidates, limited, [], now)), {"8.8.8.8"})

    def test_patrol_response_history_is_scoped_deduplicated_and_explicit_on_failure(self):
        from types import SimpleNamespace
        from unittest.mock import Mock

        module = runpy.run_path(str(INSTALL["TREE"] / "opt/wazuh-ai/active_response.py"))
        start = datetime(2026, 12, 11, 20, tzinfo=timezone.utc)
        edge = start - timedelta(hours=24)
        current = {"8.8.8.8": {"fresh": {"rule_id": "31151"}},
                   "1.1.1.1": {"current": {"rule_id": "33101"}}}
        event = {"data.srcip": "8.8.8.8", "agent.id": "033", "rule.id": "31151",
                 "data.protocol": "CONNECT", "data.id": "400", "data.url": "example.test:443"}
        cases = [
            dict(event, id="older", timestamp=edge.isoformat()),
            dict(event, id="older", timestamp=edge.isoformat()),
            dict(event, id="prior", timestamp=(start - timedelta(seconds=1)).isoformat()),
            dict(event, id="fresh", timestamp=edge.isoformat()),
            dict(event, id="out", timestamp=start.isoformat()),
            dict(event, id="known", timestamp=edge.isoformat()),
            dict(event, id="other-rule", timestamp=edge.isoformat(), **{"rule.id": "33101"}),
        ]
        documents = Mock(return_value=dict(enumerate(cases)))
        policy = SimpleNamespace(documents=documents, profiles=lambda: {"p": {}}, field=dict.get,
                                 matches=lambda p, row, special: row["id"] == "known")
        soc = SimpleNamespace(ALERT_INDEX="alerts", index_client=contextlib.nullcontext, LOG=Mock(),
                              time_filter=lambda a, b: (a, b), clean_report=str, CFG={"special_rule_ids": []})
        with patch.dict(sys.modules, {"known_activity": policy}):
            history = module["collect_history"](soc, {"start": start.isoformat()}, {"trusted_sources": {}}, current)
            self.assertEqual(documents.call_args.args[2][0], (edge, start))
            found = history["8.8.8.8"]
            self.assertEqual(found["alert_count"], 2)
            self.assertEqual(found["first_seen"], edge.isoformat())
            self.assertEqual(found["series"], [{"rule_id": "31151", "http_method": "CONNECT",
                                               "http_status": "400", "request_path": "example.test:443",
                                               "alert_count": 2}])
            self.assertEqual(history["1.1.1.1"]["alert_count"], 0)
            documents.side_effect = ValueError("Incomplete history")
            unavailable = module["collect_history"](soc, {"start": start.isoformat()}, {"trusted_sources": {}}, current)
            self.assertEqual(unavailable["8.8.8.8"]["status"], "unavailable")
            self.assertNotIn("alert_count", unavailable["8.8.8.8"])

    def test_patrol_response_accepts_only_one_decision_with_fresh_evidence_per_ip(self):
        from types import SimpleNamespace

        module = runpy.run_path(str(INSTALL["TREE"] / "opt/wazuh-ai/active_response.py"))
        ips = ["1.1.1.1", "8.8.4.4", "8.8.8.8", "9.9.9.9"]
        row = {"agent_id": "033", "rule_id": "31151", "timestamp": "2026-12-11T21:00:00+00:00"}
        groups = {ip: {f"alert-{n}": dict(row, alert_id=f"alert-{n}")} for n, ip in enumerate(ips)}
        history = {ip: {"start": "2026-12-10T20:00:00+00:00", "end_exclusive": "2026-12-11T20:00:00+00:00",
                        "status": "complete", "alert_count": 7} for ip in ips}
        good = {"ip": ips[0], "decision": "publish", "confidence": "high", "timeout": "30m",
                "alert_ids": ["alert-0"], "reason": "Повтор подтверждён."}
        observe = dict(good, ip=ips[1], decision="observe", confidence="medium", timeout=None, alert_ids=[])
        invalid = dict(good, ip=ips[2], alert_ids=["from-history"])
        duplicate = dict(good, ip=ips[3], alert_ids=["alert-3"])

        async def batches(soc, prompt, candidates, timeouts):
            self.assertEqual(candidates[0]["previous_alerts"], history[ips[0]])
            self.assertEqual(candidates[0]["fresh_alert_count"], 1)
            yield candidates, [good, observe, invalid, duplicate, duplicate]

        request = module["request_patrol_decisions"]
        with patch.dict(request.__globals__, {"response_batches": batches}):
            with self.assertRaises(StopIteration) as done:
                request(SimpleNamespace(clean_report=str), "prompt", groups, {"30m": 1800}, history).send(None)
        proposals, exposed, assessments = done.exception.value
        self.assertEqual(proposals, [{key: good[key] for key in ("ip", "timeout", "alert_ids", "reason")}])
        self.assertNotIn("from-history", exposed[ips[2]])
        self.assertEqual([x["status"] for x in assessments],
                         ["publish", "observe", "assessment_unavailable", "assessment_unavailable"])

    def test_full_patrol_response_runs_with_medium_report_confidence(self):
        from types import SimpleNamespace
        from unittest.mock import AsyncMock, Mock

        module = runpy.run_path(str(INSTALL["TREE"] / "opt/wazuh-ai/active_response.py"))
        config = json.loads((INSTALL["TREE"] / "etc/wazuh-ai/active-response.json").read_bytes())
        config["enabled"] = True
        ip = "8.8.8.8"
        assessments = [{"ip": ip, "status": "observe", "confidence": "medium", "reason": "Сопоставить повторы.",
                        "history_alert_count": 2, "scopes": [("033", "31151")]}]
        request = AsyncMock(return_value=([], {}, assessments))
        write = Mock()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "active-response.json").write_text(json.dumps(config), encoding="utf-8")
            (root / "prompts").mkdir()
            (root / "prompts/patrol-active-response.txt").write_text("Prompt", encoding="utf-8")
            soc = SimpleNamespace(CONF=root, LOG=Mock(), clean_report=str)
            review = module["review"]
            with patch.dict(review.__globals__, STATE=root / "active.json", collect=Mock(return_value={ip: {}}),
                            collect_history=Mock(return_value={ip: {"status": "complete"}}),
                            request_patrol_decisions=request, commit_proposals=write):
                analysis = {"structured": True, "priority": "medium", "confidence": "medium",
                            "summary": "", "technical_report": ""}
                usage = {}
                review(soc, "patrol", {}, analysis, usage)
        request.assert_awaited_once()
        write.assert_not_called()
        self.assertEqual(usage["active_response"]["assessments"], assessments)
        self.assertIn("продолжить наблюдение", analysis["technical_report"])

    def test_active_response_expiry_and_deduplication(self):
        module = runpy.run_path(str(INSTALL["TREE"]/"opt/wazuh-ai/active_response.py"))
        cfg, timeouts, networks = module["load_config"](INSTALL["TREE"]/"etc/wazuh-ai/active-response.json")
        self.assertFalse(cfg["enabled"])
        for bad in ("10.1.1.1","172.16.0.5","192.168.3.4","0.0.0.0","0.0.0.0/0","8.8.8.8/32",
                    "224.1.1.1","100.64.10.1","127.0.0.1"):
            self.assertIsNone(module["public_ipv4"](bad))
        now = module["utc"]("2026-12-07T12:00:00Z")
        apply = module["apply_proposals"]
        ip = "8.8.8.8"
        evidence = {ip: {f"event{i}": {"alert_id":f"event{i}", "timestamp":f"2026-12-07T11:59:0{i}Z",
                                      "rule_id":"101", "agent_id":"008","agent_name":"test"}
                         for i in (0,1,2,3)}}
        proposal = {"ip":ip,"timeout":"30m","alert_ids":["event0"],"reason":"Тест"}
        self.assertEqual(apply([dict(proposal,timeout="4h")],evidence,timeouts,[],now,str)[2],1)
        self.assertEqual(apply([dict(proposal,alert_ids=[])],evidence,timeouts,[],now,str)[2],0)
        evidence[ip]["event1"]["timestamp"] = evidence[ip]["event0"]["timestamp"]
        self.assertEqual(apply([dict(proposal,alert_ids=["event0","event1"])],
                               evidence,timeouts,[],now,str)[2],1)
        self.assertEqual(apply([dict(proposal,alert_ids=["event0","invented"])],
                               evidence,timeouts,[],now,str)[2],0)
        entries, results, added = apply([proposal],evidence,timeouts,[],now,str)
        self.assertEqual((added,results[0]["status"]),(1,"published"))
        self.assertEqual(module["utc"](results[0]["expires_at"]), module["expires"](entries[-1]))
        second, results, added = apply([dict(proposal,timeout="1h")],evidence,timeouts,entries,now,str)
        self.assertEqual(second, entries)
        self.assertEqual((added,results[0]["status"]),(0,"already_active"))
        _,_,added = apply([dict(proposal,alert_ids=["event2","event3"])],evidence,timeouts,entries,
                          now + timedelta(minutes=31),str)
        self.assertEqual(added,0)
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)/"active.json"
            state.write_text(json.dumps(entries))
            conf = Path(tmp)/"active-response.json"
            conf.write_text(json.dumps(dict(cfg, allowed_timeouts=["1d", "7d", "30d"])))
            _, long_timeouts, _ = module["load_config"](conf)
            self.assertEqual(long_timeouts, {"1d": 86400, "7d": 604800, "30d": 2592000})
            for value in (0, -1, "15", True):
                conf.write_text(json.dumps(dict(cfg, history_retention_days=value)))
                with self.assertRaisesRegex(ValueError, "history_retention_days"):
                    module["load_config"](conf)
            long_entries, _, _ = apply([dict(proposal, timeout="30d")], evidence, long_timeouts, [], now, str)
            long_state = Path(tmp)/"long.json"
            long_state.write_text(json.dumps(long_entries))
            self.assertEqual(module["publish_view"](long_state, now + timedelta(days=1))[0]["timeout"], "2505600s")
            self.assertEqual(module["publish_view"](state,now+timedelta(minutes=11))[0]["timeout"],"1140s")
            self.assertFalse(module["publish_view"](state,now+timedelta(minutes=30)))
            analysis = {"summary": "Вывод", "technical_report": "Доказательства", "structured": True}
            usage = {}
            context = {"start": "2026-12-07T00:00:00Z", "end": "2026-12-08T00:00:00Z"}
            module["period_summary"](context, analysis, usage, state)
            self.assertEqual(usage["active_response"], {"published": 1, "unique_ips": 1})
            self.assertIn("Публикаций в списке SOC за период — 1", analysis["summary"])
            self.assertTrue(analysis["technical_report"].startswith("## Активная реакция"))
            context["end"] = "2026-12-07T12:00:00Z"
            module["period_summary"](context, analysis, usage, state)
            self.assertEqual(usage["active_response"]["published"], 0)

    def test_active_response_counts_follow_compact_bytes(self):
        module = runpy.run_path(str(INSTALL["TREE"]/"opt/wazuh-ai/active_response.py"))
        now = datetime(2026, 12, 7, 12, tzinfo=timezone.utc)
        groups, proposals = {}, []
        for index in range(110):
            ip = f"8.8.8.{index + 100}"
            alert_ids = [f"{index}-a", f"{index}-b"]
            groups[ip] = {
                aid: {
                    "alert_id": aid, "timestamp": (now - timedelta(seconds=second)).isoformat(),
                    "agent_id": "008", "agent_name": "agent", "rule_id": "31533",
                }
                for second, aid in enumerate(alert_ids, 1)
            }
            proposals.append({"ip": ip, "timeout": "30m", "alert_ids": alert_ids, "reason": "Тест"})
        apply = module["apply_proposals"]
        args = (proposals, groups, {"30m": 1800})
        entries, _, added = apply(*args, [], now, str)
        self.assertEqual(added, 110)
        compact = module["compact_json"]
        capacity = len(compact(module["live_view"](entries, now)))
        with patch.dict(apply.__globals__, ROUTEROS_FETCH_BYTES=capacity):
            accepted, results, added = apply(*args, entries[:109], now, str)
        self.assertEqual(added, 0)
        self.assertEqual(accepted, entries[:109])
        self.assertEqual(results[-1]["status"], "fetch_limit")
        self.assertTrue(all(result["status"] == "already_active" for result in results[:-1]))

    def test_active_response_daily_pruning_preserves_recent_and_live_entries(self):
        module = runpy.run_path(str(INSTALL["TREE"]/"opt/wazuh-ai/active_response.py"))
        now = datetime(2026, 12, 7, 12, tzinfo=timezone.utc)
        prune = module["prune_state"]
        row = dict(ip="8.8.8.8", agent_id="008", agent_name="host", rule_id="31168",
                   alert_ids=["a"], alert_id="a", reason="test", duration_seconds=3600)
        expired = dict(row, created_at=(now - timedelta(days=15, hours=1)).isoformat())
        recent = dict(row, created_at=(now - timedelta(days=8)).isoformat())
        active = dict(row, created_at=(now - timedelta(minutes=10)).isoformat())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"active.json"
            settings = Path(tmp)/"active-response.json"
            self.assertEqual(prune(path, now, settings), 0)
            self.assertFalse(path.exists())
            path.write_text(json.dumps([expired, recent, active]))
            lock = contextlib.nullcontext if os.name == "nt" else module["blocklist_lock"]
            with patch.dict(prune.__globals__, blocklist_lock=lock,
                            write_state=lambda path, rows: path.write_text(json.dumps(rows))):
                self.assertEqual(prune(path, now, settings), 1)
                self.assertEqual(module["load_state"](path), [recent, active])
                settings.write_text(json.dumps({"history_retention_days": 7, "enabled": False}))
                self.assertEqual(prune(path, now, settings), 1)
                self.assertEqual(prune(path, now, settings), 0)
            self.assertEqual(module["load_state"](path), [active])
            self.assertEqual(module["publish_view"](path, now)[0]["timeout"], "3000s")

    def test_event_reaction_validates_scope_and_uses_shared_publication(self):
        from types import SimpleNamespace
        import ipaddress

        app = INSTALL["TREE"] / "opt/wazuh-ai"
        active = runpy.run_path(str(app / "active_response.py"))
        with patch.dict(sys.modules, {"active_response": SimpleNamespace(**active),
                                      "known_activity": SimpleNamespace(
                                          field=UPGRADE["field"], profiles=lambda: {},
                                          matches=UPGRADE["matches"])}):
            runtime = runpy.run_path(str(app / "respond_event.py"))
            respond = runtime["respond"]
            config = {"enabled": True, "trusted_sources": {"008": ["31168"]}}
            alert = {"id": "123.456", "timestamp": datetime.now(timezone.utc).isoformat(),
                     "agent": {"id": "008"}, "rule": {"id": "31168", "level": 15},
                     "data": {"srcip": "8.8.8.8"}}
            commits = []

            async def decision(soc, prompt, groups, timeouts):
                return [{"ip": "8.8.8.8"}], groups

            def commit(*args):
                commits.append(args)
                return [{"status": "published"}], 1

            def run_decision(coroutine):
                with self.assertRaises(StopIteration) as completed:
                    coroutine.send(None)
                return completed.exception.value

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "prompts").mkdir()
                (root / "prompts/active-response.txt").write_text("Prompt")
                soc = SimpleNamespace(CONF=root, CFG={"special_rule_ids": []}, clean_report=lambda s: s)
                with patch.dict(respond.__globals__, load_config=lambda _: (config, {"30m": 1800}, [
                    ipaddress.IPv4Network("10.0.0.0/8")]),
                    load_state=lambda _: [], request_decisions=decision, commit_proposals=commit), \
                        patch.object(runtime["asyncio"], "run", run_decision):
                    self.assertEqual(respond(soc, alert, verify_only=True)["published"], 0)
                    self.assertEqual(respond(soc, dict(alert, data={"srcip": "10.1.2.3"}))["status"],
                                     "excluded_source")
                    self.assertEqual(respond(soc, dict(alert, rule={"id": "31168", "level": 10}))["status"],
                                     "outside_levels")
                    self.assertEqual(respond(soc, dict(alert, agent={"id": "009"}))["status"],
                                     "untrusted_source")
                    self.assertEqual(respond(soc, dict(alert, timestamp="2025-01-01T00:00:00Z"))["status"],
                                     "outside_event_age")
                    self.assertEqual(respond(soc, alert)["status"], "published")
            self.assertEqual(len(commits), 1)
            self.assertIn("123.456", commits[0][1]["8.8.8.8"])

    def test_fast_timer_and_notification(self):
        from types import SimpleNamespace

        modules = {
            "active_response": SimpleNamespace(
                utc=lambda value: datetime.fromisoformat(value).astimezone(timezone.utc)),
            "known_activity": SimpleNamespace(documents=lambda *a, **k: {}, profiles=lambda: {}),
            "respond_event": SimpleNamespace(candidate=None, MAX_EVENT_AGE=timedelta(minutes=10)),
        }
        with patch.dict(sys.modules, modules):
            app = INSTALL["TREE"] / "opt/wazuh-ai"
            runtime = runpy.run_path(str(app / "fast_response.py"))
        due = runtime["full_patrol_due"]
        when = datetime(2026, 12, 8, 12, tzinfo=timezone.utc)
        slot, should_run = due(when, None)
        self.assertTrue(should_run)
        self.assertEqual(due(when + timedelta(minutes=5), slot), (slot, False))
        self.assertEqual(due(when + timedelta(minutes=34), slot), (slot + 1, True))
        sent = []
        logs = []
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "active-response.json").touch()
            modules["active_response"].load_config = lambda x: ({"enabled": True}, {}, [])
            def telegram_request(*args):
                sent.append(args)
                return {"message_id": 42}

            soc = SimpleNamespace(
                CONF=path, ALERT_INDEX="alerts", time_filter=lambda *a: {},
                LOCAL_TZ=timezone(timedelta(hours=3)),
                CFG={"indexing_delay_minutes": 2, "telegram_enabled": True},
                CREDS={"telegram_chat": "test"},
                LOG=SimpleNamespace(info=lambda *a: logs.append(a)),
                telegram_request=telegram_request,
            )
            runtime["run"](soc, None, when)
            self.assertIn("llm=false", logs[0][0])
            row = dict(ip="8.8.8.8", timeout="30m", agent_name="host <one>",
                       agent_id="008", rule_id="31168", alert_id="123.456", reason="a & b",
                       expires_at="2026-12-08T12:30:07+00:00")
            runtime["announce"](soc, [dict(row, status="already_active")])
            self.assertFalse(sent)
            runtime["announce"](soc, [dict(row, status="published")])
            self.assertIn("host &lt;one&gt;", sent[0][1]["text"])
            self.assertIn("a &amp; b", sent[0][1]["text"])
            self.assertIn("30 мин", sent[0][1]["text"])
            self.assertIn("08.12 15:30:07 МСК", sent[0][1]["text"])
            self.assertIn("Запись доступна MikroTik для загрузки.", sent[0][1]["text"])
            self.assertEqual(logs[-1][-1], 42)

    def test_telegram_gateway_lists_actual_tools_and_isolates_commands(self):
        import asyncio
        import base64
        from types import SimpleNamespace
        from unittest.mock import AsyncMock

        module = runpy.run_path(str(REPO / "tools/install-telegram-gateway.py"))
        username = "ZIMAISOCBot"
        chat = -123
        source = {"chat": {"id": chat}, "from": {"id": 5}, "message_id": 91}
        message = dict(source, text="/status@ZIMAISOCBot")
        command = module["command"]
        self.assertEqual(command(message, chat, username), "status")
        self.assertIsNone(command(dict(message, chat={"id": -124}), chat, username))
        self.assertIsNone(command(dict(message, text="/status@OtherBot"), chat, username))
        self.assertIsNone(command(dict(message, from_={"id": 5}, **{"from": {"id": 5, "is_bot": True}}),
                                  chat, username))

        def finish(task):
            with self.assertRaises(StopIteration) as done:
                task.send(None)
            return done.exception.value

        def name(value, read):
            return SimpleNamespace(name=value, annotations=SimpleNamespace(readOnlyHint=read))

        session = AsyncMock()
        session.__aenter__.return_value = session
        session.list_tools.side_effect = [
            SimpleNamespace(tools=[name("get_wazuh_agents", True)], nextCursor="next"),
            SimpleNamespace(tools=[name("get_wazuh_alerts", True), name("block_ip", False)], nextCursor=None),
        ]
        transport = AsyncMock()
        transport.__aenter__.return_value = ("reader", "writer")
        encoded = base64.urlsafe_b64encode(b'{"scope":"wazuh:read"}').decode().rstrip("=")
        token = f"x.{encoded}.x"
        modules = {
            "mcp": SimpleNamespace(ClientSession=lambda *a: session),
            "mcp.client.streamable_http": SimpleNamespace(streamablehttp_client=lambda *a, **k: transport),
        }
        with patch.dict(sys.modules, modules):
            status = finish(module["list_mcp"]("http://127.0.0.1:3000", AsyncMock(return_value=token)))
        self.assertEqual(status, ("чтение и запись", ["block_ip", "get_wazuh_agents", "get_wazuh_alerts"],
                                  ["get_wazuh_agents", "get_wazuh_alerts"]))
        session.list_tools.assert_awaited_with(cursor="next")
        self.assertEqual(module["access_mode"](token, {False, True}), "чтение и запись")

        async def direct_wait(awaitable, timeout):
            return await awaitable

        send = AsyncMock()
        with patch.object(asyncio, "wait_for", direct_wait):
            finish(module["handle"]({"message": message}, send, chat, username, AsyncMock(return_value=status),
                                    AsyncMock()))
        method, payload = send.await_args.args
        self.assertEqual(method, "sendMessage")
        self.assertIn("Режим доступа: чтение и запись", payload["text"])
        self.assertIn("Доступно модели для чтения: 2", payload["text"])
        self.assertIn("Только в каталоге шлюза\n• block_ip", payload["text"])
        self.assertIn("get_wazuh_alerts", payload["text"])
        self.assertEqual(payload["reply_parameters"]["message_id"], 91)
        finish(module["handle"]({"message": dict(source, text="/ping@ZIMAISOCBot")},
                                send, chat, username, AsyncMock()))
        self.assertEqual(send.await_args.args[1]["text"], "SOC AI на связи.")

    def test_telegram_dialog_checks_address_and_authorization(self):
        import asyncio
        from unittest.mock import AsyncMock

        module = runpy.run_path(str(REPO / "tools/install-telegram-gateway.py"))
        chat, username = -123, "ZIMAISOCBot"
        question = "Покажи хосты с критическими уязвимостями, их ОС и IP"
        message = {"chat": {"id": chat}, "from": {"id": 5}, "message_id": 91,
                   "text": f"@{username} {question}"}
        addressed = module["addressed_question"]
        self.assertEqual(addressed(message, chat, username), (question, ""))
        self.assertIsNone(addressed(dict(message, text=question), chat, username))
        self.assertIsNone(addressed(dict(message, text=f"@{username}other {question}"), chat, username))
        self.assertIsNone(addressed(dict(message, chat={"id": -124}), chat, username))
        self.assertIsNone(addressed(dict(message, sender_chat={"id": chat}), chat, username))
        reply = dict(message, text="А только Debian?", reply_to_message={
            "from": {"id": module["BOT_ID"]}, "text": "Результат по всем ОС",
        })
        self.assertEqual(addressed(reply, chat, username), ("А только Debian?", "Результат по всем ОС"))

        async def direct_wait(awaitable, timeout):
            return await awaitable

        async def telegram_call(method, payload):
            if method == "getChatAdministrators":
                return [{"user": {"id": 5}}]
            return {"message_id": 92}

        call = AsyncMock(side_effect=telegram_call)
        dialog = AsyncMock(return_value="Узел | ОС | IP")
        status = AsyncMock()
        with patch.object(asyncio, "wait_for", direct_wait):
            for users in ((7,), (5,), ()):
                with self.assertRaises(StopIteration):
                    module["handle"]({"message": message}, call, chat, username,
                                     status, dialog, users).send(None)
        self.assertEqual(dialog.await_count, 2)
        dialog.assert_awaited_with(question, "")
        status.assert_not_awaited()
        self.assertEqual([entry.args[0] for entry in call.await_args_list],
                         ["sendRichMessage", "getChatAdministrators", "sendRichMessage"])

    def test_telegram_dialog_renders_table_and_recovers_context(self):
        from unittest.mock import AsyncMock

        module = runpy.run_path(str(REPO / "tools/install-telegram-gateway.py"))
        send_reply = module["send_dialog_reply"]
        error = module["TelegramError"]
        body = (
            "## Уязвимые хосты\n\n| Имя | ОС | IP |\n| --- | :---: | ---: |\n"
            "| web01 | Debian \\| Linux | 10.0.0.1 |\n"
            + "\n".join(f"| web{index:02} | Debian GNU/Linux 12 | 10.0.0.{index} |" for index in range(2, 95))
            + "\n\nПроверено:<b>94</b>"
        )
        self.assertGreater(len(body), 4096)
        payload = {"chat_id": -123, "reply_parameters": {"message_id": 91}}
        call = AsyncMock(return_value={"message_id": 92})
        with self.assertRaises(StopIteration):
            send_reply(call, payload, body, True).send(None)
        call.assert_awaited_once()
        method, sent = call.await_args.args
        self.assertEqual(method, "sendRichMessage")
        self.assertEqual(sent["reply_parameters"], payload["reply_parameters"])
        self.assertTrue(sent["rich_message"]["skip_entity_detection"])
        header, table, note = sent["rich_message"]["blocks"]
        self.assertEqual(header["type"], "heading")
        self.assertEqual(table["type"], "table")
        self.assertTrue(table["is_compact"])
        self.assertEqual(len(table["cells"]), 95)
        self.assertTrue(table["cells"][0][0]["is_header"])
        self.assertEqual(table["cells"][1][1]["text"], "Debian | Linux")
        self.assertEqual(table["cells"][-1][-1]["text"], "10.0.0.94")
        self.assertEqual(note["text"], "Проверено:<b>94</b>")
        self.assertEqual(module["dialog_blocks"]("| a | b |\n| --- | --- |\n| too many | cells | here |")[0]["type"],
                         "paragraph")
        reply = {
            "chat": {"id": -123}, "from": {"id": 5}, "text": "А только Debian?",
            "reply_to_message": {"from": {"id": module["BOT_ID"]}, "rich_message": {
                "blocks": [{"type": "heading", "text": ["Хосты ", {"type": "bold", "text": "Wazuh"}]},
                           {**table, "cells": table["cells"][:2]}],
            }},
        }
        self.assertEqual(module["addressed_question"](reply, -123, "ZIMAISOCBot"), (
            "А только Debian?", "Хосты Wazuh\nИмя | ОС | IP\nweb01 | Debian | Linux | 10.0.0.1",
        ))

        call = AsyncMock(side_effect=[error(400)] + [{}] * 5)
        with self.assertRaises(StopIteration):
            send_reply(call, payload, body, True).send(None)
        chunks = [entry.args[1]["text"] for entry in call.await_args_list[1:]]
        self.assertIn("web94 | Debian GNU/Linux 12 | 10.0.0.94", "\n".join(chunks))
        self.assertTrue(all(len(chunk) <= 1800 for chunk in chunks))
        self.assertNotIn("| --- |", "\n".join(chunks))
        self.assertTrue(all(entry.args[0] == "sendMessage" for entry in call.await_args_list[1:]))

        call = AsyncMock(side_effect=error("ReadTimeout"))
        with self.assertRaises(error):
            send_reply(call, payload, body, True).send(None)
        call.assert_awaited_once()

        call = AsyncMock()
        with self.assertRaises(StopIteration):
            send_reply(call, payload, "Ответ", False).send(None)
        self.assertEqual(call.await_args.args[0], "sendMessage")

    def test_telegram_dialog_formats_emphasis_code_and_lists(self):
        module = runpy.run_path(str(REPO / "tools/install-telegram-gateway.py"))
        message = (
            "## Сводка\n"
            "На `mail.example.test` найден **801 алерт** правила `31533`.\n"
            "- `192.0.2.10` — 16 алертов.\n"
            "- `192.0.2.11` — *4 алерта*.\n"
            "\n## Рекомендуемые действия\n"
            "1. Проверьте период.\n"
            "2. Уточните узел.\n"
            "**Ограничение:** в выборке `event_id` и поле rule_id."
        )
        blocks = module["dialog_blocks"](message)
        self.assertEqual([block["type"] for block in blocks],
                         ["heading", "paragraph", "list", "heading", "list", "paragraph"])
        self.assertEqual(blocks[1]["text"], [
            "На ", {"type": "code", "text": "mail.example.test"}, " найден ",
            {"type": "bold", "text": "801 алерт"}, " правила ", {"type": "code", "text": "31533"}, ".",
        ])
        self.assertEqual(blocks[2]["items"][1]["blocks"][0]["text"][-2],
                         {"type": "italic", "text": "4 алерта"})
        self.assertEqual([(item["type"], item["value"]) for item in blocks[4]["items"]],
                         [("1", 1), ("1", 2)])
        self.assertEqual(blocks[-1]["text"][0], {"type": "bold", "text": "Ограничение:"})
        plain = "\n".join(module["rich_block_lines"](blocks))
        self.assertIn("• 192.0.2.10 — 16 алертов.\n• 192.0.2.11 — 4 алерта.", plain)
        self.assertIn("1. Проверьте период.\n2. Уточните узел.", plain)
        self.assertTrue(plain.endswith("Ограничение: в выборке event_id и поле rule_id."))
        self.assertEqual(module["inline_rich_text"](r"\*обычный текст"), ["*", "обычный текст"])
        self.assertEqual(module["inline_rich_text"]("field_with_underscores"), "field_with_underscores")
        table = module["dialog_blocks"]("| **Узел** | Правило |\n| --- | --- |\n| `web1` | `31533` |")[0]
        self.assertEqual(table["cells"][0][0]["text"], {"type": "bold", "text": "Узел"})
        self.assertEqual(table["cells"][1][1]["text"], {"type": "code", "text": "31533"})

    def test_telegram_dialog_calls_only_listed_read_tools(self):
        import asyncio
        from types import SimpleNamespace
        from unittest.mock import AsyncMock

        module = runpy.run_path(str(REPO / "tools/install-telegram-gateway.py"))
        allowed = "get_wazuh_agents"
        tool = SimpleNamespace(name=allowed, description="Agents", inputSchema={"type": "object"})
        blocked = SimpleNamespace(name="block_ip", description="Change", inputSchema={"type": "object"})
        marked_write = SimpleNamespace(name="get_wazuh_statistics",
                                       annotations=SimpleNamespace(readOnlyHint=False))
        session = AsyncMock()
        session.__aenter__.return_value = session
        session.list_tools.return_value = SimpleNamespace(tools=[tool, blocked, marked_write], nextCursor=None)
        session.call_tool.return_value = SimpleNamespace(isError=False, structuredContent={"count": 1})
        transport = AsyncMock()
        transport.__aenter__.return_value = ("reader", "writer")
        client = AsyncMock()
        client.__aenter__.return_value = client
        client.responses.create.side_effect = [
            SimpleNamespace(output=[SimpleNamespace(type="function_call", name="block_ip",
                                                   call_id="denied", arguments="{}")]),
            SimpleNamespace(output=[SimpleNamespace(type="function_call", name=allowed,
                                                   call_id="allowed", arguments='{"agent_id":"008"}')]),
            SimpleNamespace(output=[], status="completed", output_text="Узел | ОС | IP"),
        ]
        modules = {
            "openai": SimpleNamespace(AsyncOpenAI=lambda **kwargs: client),
            "mcp": SimpleNamespace(ClientSession=lambda *a: session),
            "mcp.client.streamable_http": SimpleNamespace(streamablehttp_client=lambda *a, **k: transport),
        }

        async def direct_wait(awaitable, timeout):
            return await awaitable

        with patch.dict(sys.modules, modules), patch.object(asyncio, "wait_for", direct_wait):
            with self.assertRaises(StopIteration) as done:
                module["answer_dialog"]("http://127.0.0.1:3000", AsyncMock(return_value="token"),
                    {"openai_api_key": "test", "model": "test", "instructions": "Локальный промпт"},
                    "Покажи агент 008", "").send(None)
        self.assertEqual(done.exception.value, "Узел | ОС | IP")
        session.call_tool.assert_awaited_once_with(allowed, {"agent_id": "008"})
        arguments = client.responses.create.await_args.kwargs
        self.assertEqual([item["name"] for item in arguments["tools"]], [allowed])
        self.assertFalse(arguments["store"])
        self.assertEqual(arguments["instructions"], "Локальный промпт")
        outputs = [item["output"] for item in arguments["input"] if isinstance(item, dict)
                   and item.get("type") == "function_call_output"]
        self.assertEqual(outputs, ["Функция недоступна в диалоге.", '{"count": 1}'])

    def test_telegram_dialog_installs_prompt_and_preserves_local_edits(self):
        import hashlib

        installer = REPO / "tools/install-telegram-gateway.py"
        module = runpy.run_path(str(installer))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target = root / "installed" / "telegram-dialog.txt"
            target.parent.mkdir()
            source = root / "telegram-dialog.txt"
            payload = module["prompt_to_install"](target, installer)
            self.assertIn("GitHub Markdown", module["decode_prompt"](payload))
            source.write_text("Шаблон из скачанного файла", encoding="utf-8")
            standalone = root / installer.name
            self.assertEqual(module["prompt_to_install"](target, standalone), source.read_bytes())
            previous = b"previous default\n"
            target.write_bytes(previous)
            with patch.dict(module["prompt_to_install"].__globals__,
                            {"PREVIOUS_DEFAULT_PROMPT": hashlib.sha256(previous).hexdigest()}):
                self.assertEqual(module["prompt_to_install"](target, standalone), source.read_bytes())
            target.write_text("Локальная редакция промпта", encoding="utf-8")
            self.assertIsNone(module["prompt_to_install"](target, standalone))
            self.assertEqual(target.read_text(encoding="utf-8"), "Локальная редакция промпта")
            target.write_text(" \n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "is empty"):
                module["prompt_to_install"](target, standalone)

    def test_telegram_dialog_sends_whole_sanitized_evidence(self):
        import asyncio
        from types import SimpleNamespace
        from unittest.mock import AsyncMock

        module = runpy.run_path(str(REPO / "tools/install-telegram-gateway.py"))
        raw = 'Wazuh Alerts:\n{"data":{"total_affected_items":1,"affected_items":[{"id":"123",' \
              '"full_log":"discard me","password":"discard me","message":"token=discard-me next"}]}}'
        session = AsyncMock()
        item = SimpleNamespace(name="get_wazuh_alerts", arguments='{"agent_id":"008"}')

        async def direct_wait(awaitable, timeout):
            return await awaitable

        def finish(text, limit):
            session.call_tool.return_value = SimpleNamespace(isError=False, content=[
                SimpleNamespace(type="text", text=text),
            ])
            with self.assertRaises(StopIteration) as done:
                module["read_result"](session, {item.name}, item, limit).send(None)
            return done.exception.value

        with patch.object(asyncio, "wait_for", direct_wait):
            result = json.loads(finish(raw, 1000))
            self.assertEqual(result["data"]["total_affected_items"], 1)
            self.assertEqual(result["data"]["affected_items"], [{"id": "123", "message": "[REDACTED] next"}])
            self.assertIn("превышает", finish(raw, 5))
            self.assertIn("не вернул полный", finish(raw[:-25], 1000))

    def test_gateway_blocklist_without_credentials_and_invalid_state(self):
        import ast
        from types import SimpleNamespace
        module = runpy.run_path(str(INSTALL["TREE"]/"opt/wazuh-ai/active_response.py"))
        gateway = REPO/"tools/install-blocklist-gateway.py"
        nodes = ast.parse(gateway.read_bytes()).body
        embedded = next(ast.literal_eval(node.value) for node in nodes
                        if isinstance(node, ast.Assign) and node.targets[0].id == "GATEWAY_SOURCE")
        class Reply(dict):
            def __init__(self, data, status_code=200, **extra):
                super().__init__(data=data, code=status_code, **extra)
                self.body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()

        def raw_response(body, media_type, **kwargs):
            return Reply(json.loads(body), **kwargs)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root/"active.json"
            modules = {
                "starlette.responses": SimpleNamespace(JSONResponse=Reply, Response=raw_response),
                "active_response": SimpleNamespace(
                    publish_view=module["publish_view"], compact_json=module["compact_json"],
                    ROUTEROS_FETCH_BYTES=module["ROUTEROS_FETCH_BYTES"], STATE=state,
                ),
            }
            handler = {}
            with patch.dict(sys.modules, modules), patch.dict(os.environ, clear=True):
                exec(embedded, handler)

                now = datetime(2026, 12, 7, 12, tzinfo=timezone.utc)
                handler["datetime"] = SimpleNamespace(now=lambda zone: now)

                def fetch(route):
                    with self.assertRaises(StopIteration) as done:
                        handler[route](SimpleNamespace(headers={})).send(None)
                    return done.exception.value

                routes = ("blocklist", "mikrotik_blocklist")
                for route in routes:
                    accepted = fetch(route)
                    self.assertEqual((accepted["code"], accepted["data"]), (200, []))
                    self.assertEqual(accepted["headers"]["Cache-Control"], "no-store")

                example = {
                    "ip": "8.8.8.8", "agent_id": "008", "agent_name": "host",
                    "rule_id": "100001", "alert_id": "test-alert", "reason": "Тест",
                    "alert_ids": ["test-alert"], "created_at": (now - timedelta(seconds=7)).isoformat(),
                    "duration_seconds": 3600,
                }
                expired = dict(example, ip="8.8.4.4", created_at=(now - timedelta(hours=1)).isoformat())
                state.write_text(json.dumps([example, expired]))
                compact = {"ip": "8.8.8.8", "timeout": "3593s", "agent_id": "008"}
                self.assertEqual(fetch("mikrotik_blocklist")["data"], [compact])
                self.assertEqual(fetch("blocklist")["data"], [{
                    **compact, "created_at": example["created_at"], "agent_name": "host",
                    "rule_id": "100001", "alert_id": "test-alert", "reason": "Тест",
                }])

                large = [dict(example, agent_id="12345678", duration_seconds=86400,
                              ip=f"123.123.{100 + i // 100}.{100 + i % 100}") for i in range(1000)]
                state.write_text(json.dumps(large))
                self.assertEqual(fetch("mikrotik_blocklist")["code"], 503)
                self.assertEqual(len(fetch("blocklist")["data"]), 1000)
                state.write_text("invalid")
                for route in routes:
                    self.assertEqual(fetch(route)["code"], 503)

    def test_manager_syslog_attribution_and_counts(self):
        from types import SimpleNamespace
        def event(host, sender, rule, second, agent="000"):
            return {"timestamp": f"2026-12-07T08:26:{second:02}Z",
                    "agent": {"id": agent, "name": "wazuh"}, "predecoder": {"hostname": host},
                    "location": sender, "rule": {"id": rule, "level": 12},
                    "data": {"srcip": "172.29.254.1"}}
        events = [
            event("071-sw-05148","10.71.90.20","100006",10),
            event("071-sw-05148","10.71.90.20","100006",36),
            event("036-sw-05029","10.36.200.25","100006",42),
            event("052-gw-01128","10.52.211.1","100006",50),
        ]
        window_class = UPGRADE["Window"]
        env = window_class.evaluate.__globals__
        soc = SimpleNamespace(CFG={"special_rule_ids":[]}, ALERT_INDEX="alerts", time_filter=lambda *a:{})
        window = window_class(soc,None,UPGRADE["instant"]("2026-12-07T08:26:00Z"),
                             UPGRADE["instant"]("2026-12-07T08:27:00Z"),{}, {})
        with patch.dict(env, documents=lambda *a,**kw:dict(enumerate(events))):
            group = window.evaluate({"agent_id":"000","rule_id":"100006","count":4})
        self.assertEqual(group["count"],4)
        counts = {row["hostname"]:row["count"] for row in group["syslog_breakdown"]["sources"]}
        self.assertEqual(counts, {"071-sw-05148":2, "036-sw-05029":1, "052-gw-01128":1})
        card = UPGRADE["alert_card"](events[0],"test")
        self.assertEqual(card["syslog_source"],{"hostname":"071-sw-05148","sender_ip":"10.71.90.20"})
        self.assertEqual(card["data.srcip"],"172.29.254.1")
        self.assertIsNone(UPGRADE["syslog_origin"](dict(events[0], location="/var/log/messages")))
        self.assertIsNone(UPGRADE["syslog_origin"](dict(events[0], agent={"id":"237"})))
        self.assertIsNone(UPGRADE["syslog_origin"](events[0] | {"predecoder": {}})["hostname"])

    def test_install_settings(self):
        files = INSTALL["payload"]()
        cfgpath = INSTALL["CONF"]/"config.json"
        creds = dict.fromkeys(INSTALL["CREDENTIALS"],"test-secret")
        creds.update(telegram_chat=-123, mcp_url="http://custom")
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp)/"settings.json"
            config.write_text('{"telegram_chat":-321}')
            with patch.dict(INSTALL["configure"].__globals__, DATA=Path("/mnt/data/wazuh-ai").as_posix()):
                result = INSTALL["configure"](files,creds,config)
        self.assertEqual(set(json.loads(result)),set(INSTALL["CREDENTIALS"]))
        self.assertNotIn(b"test-secret", files[cfgpath])
        cfg = json.loads(files[cfgpath])
        self.assertEqual((cfg["telegram_chat"],cfg["mcp_url"]),(-321,"http://custom"))

    def test_windows_cards_and_daily_bounds(self):
        from types import SimpleNamespace
        card = UPGRADE["windows_card"]
        event = {"rule":{"id":"60104"}, "agent":{"id":"143"}, "data":{"win":{
            "system":{"channel":"Security","eventID":"6273","computer":"nps.example"},
            "eventdata":{"reasonCode":"16","clientName":"router","networkPolicyName":"staff",
                         "subjectUserName":"user","subjectDomainName":"EX","password":"ignore"}}}}
        nps = card(event)
        self.assertEqual(nps["Пользователь"], "EX\\user")
        self.assertEqual(nps["Причина"], "Несоответствие учётных данных")
        self.assertNotIn("ignore", str(nps))
        def search(client, index, body):
            filters = body["aggs"]["types"]["filters"]["filters"]
            self.assertEqual(filters["NPS 6273"], {"term":{"data.win.system.eventID":"6273"}})
            self.assertEqual(len(filters), 7)
            self.assertIn({"terms":{"agent.id":["000"]}},body["query"]["bool"]["must_not"])
            self.assertIn({"terms":{"rule.id":["31533"]}},body["query"]["bool"]["must_not"])
            self.assertEqual(body["aggs"]["types"]["aggs"]["examples"]["top_hits"]["size"], 2)
            return {"aggregations":{"types":{"buckets":{"NPS 6273":{"doc_count":95,
                    "examples":{"hits":{"hits":[{"_source":event}]}}}}}}}
        soc = SimpleNamespace(POLICY={"excluded_agent_ids":["000"],"excluded_rule_ids":[],
                              "excluded_agent_rule_pairs":[]}, ALERT_INDEX="alerts",search=search,
                              time_filter=lambda a,b:{"range":{}})
        daily = UPGRADE["daily_windows"]
        with patch.dict(daily.__globals__, profiles=lambda:{"test":{"action":"skip_ai","match":{"rule_ids":["31533"]}}}):
            result = daily(soc,None,None,None)
        self.assertIn("95",UPGRADE["windows_report"]({"windows_events":result}))
        briefs = UPGRADE["windows_briefings"]
        with tempfile.TemporaryDirectory() as tmp, patch.dict(briefs.__globals__, CONF=Path(tmp)):
            path = Path(tmp)/"prompts"
            path.mkdir()
            (path/"briefing-nps.txt").write_text("Local NPS guidance",encoding="utf-8")
            self.assertEqual(briefs({"windows_events":result}),"Local NPS guidance")
            self.assertEqual(briefs({}),"")
        event["data"]["win"]["system"]["eventID"] = "6272"
        self.assertIsNone(card(event))
        for rule,eid in (("60154","4732"),("60179","4733"),("60141","4728"),
                         ("60142","4729"),("60144","4732"),("60145","4733")):
            event["rule"]["id"] = rule
            event["data"]["win"]["system"]["eventID"] = eid
            event["data"]["win"]["eventdata"] = {"memberName":"-", "memberSid":"S-1-123",
                                                  "targetUserName":"Group", "subjectUserName":"Admin"}
            group = card(event)
            self.assertEqual(group["SID участника"], "S-1-123")
            self.assertNotIn("Участник",group)
            self.assertIn(group["Событие"], UPGRADE["windows_report"](
                {"candidates":[{"sample":{"windows_event":group}}]}))

    def test_validation_runs_with_patrol_identity(self):
        prefix = ["runuser", "-u", "wazuh-ai", "-g", "wazuh-ai", "-G", "wazuh-mcp-runtime",
                  "--", "/opt/wazuh-mcp/venv/bin/python", "-B"]
        for args in (("-c", "pass"), ("/opt/wazuh-ai/known_activity.py", "policies", "validate")):
            with patch.object(subprocess, "run") as run:
                UPGRADE["patrol_python"](*args)
                run.assert_called_once_with([*prefix, *args], check=True)

    def test_clean_install_layout_and_rollback(self):
        files = INSTALL["payload"]()
        deploy = INSTALL["deploy"]
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as platform:
            root = Path(tmp)
            def target(path):
                return root / path.relative_to("/")
            paths = {k:target(INSTALL[k]) for k in ("APP", "CONF", "CLI", "BIN", "DATA", "UNITS")}
            platform.enter_context(patch.dict(deploy.__globals__, paths))
            if os.name == "nt":
                platform.enter_context(patch.object(os, "chown", create=True))
                platform.enter_context(patch.object(Path, "symlink_to", lambda p, src: p.write_text(str(src))))
            for path in (paths["UNITS"], paths["DATA"].parent, paths["BIN"].parent, paths["APP"].parent):
                path.mkdir(parents=True, exist_ok=True)
            planned = {target(k):v for k,v in files.items()}
            uid = os.getuid() if hasattr(os,"getuid") else 0
            gid = os.getgid() if hasattr(os,"getgid") else 0
            # Deploy uses root ownership for system files. Map it for non-root POSIX tests.
            if os.name != "nt" and uid:
                platform.enter_context(patch.object(os, "chown"))
            with contextlib.ExitStack() as undo:
                deploy(planned, b'{}', uid, gid, undo)
                self.assertEqual({p:p.read_bytes() for p in planned}, planned)
                self.assertTrue((paths["DATA"] / "state/soc.lock").exists())
                self.assertEqual(set(UPGRADE["profiles"](paths["CONF"] / "known-activity")),
                                 {"sogo-activesync", "zabbix-dashboard-refresh", "zabbix-jsrpc", "cryptopto"})
                self.assertTrue(paths["BIN"].exists())
            self.assertFalse(any(p.exists() for p in planned))
            self.assertFalse(paths["DATA"].exists())
            self.assertFalse(paths["BIN"].exists())

    @unittest.skipUnless(SNAPSHOT, "supply the source archive via WAZUH_SOC_SOURCE_132")
    def test_upgrade_from_server_snapshot(self):
        stage = UPGRADE["stage"]
        files = INSTALL["payload"]()
        with tempfile.TemporaryDirectory() as tmp, tarfile.open(SNAPSHOT) as archive:
            root = Path(tmp)
            for path in files:
                name = path.relative_to("/").as_posix()
                if name in archive.getnames():
                    dest = root / name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(archive.extractfile(name).read())
            conf = root / "etc/wazuh-ai"
            app = root / "opt/wazuh-ai"
            cli = root / "opt/wazuh-scripts/wazuh-ai-soc"
            cfg = json.loads(files[INSTALL["CONF"] / "config.json"])
            cfg.update(version="1.3.2", patrol_interval_minutes=19, telegram_enabled=False)
            cfg.pop("final_max_output_tokens")
            (conf / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
            before = {p:p.read_bytes() for p in root.rglob("*") if p.is_file()}
            paths = dict(CONF=conf, APP=app, CLI=cli, RUNTIME=app / "known_activity.py",
                         PROFILES=conf / "known-activity")
            real_run = subprocess.run
            def check_shell(args, **kw):
                self.assertEqual(args, ["bash", "-n"])
                return real_run([os.environ.get("BASH_FOR_TESTS", "bash"), "-n"], **kw)
            with patch.dict(stage.__globals__, paths), patch.object(subprocess, "run", check_shell):
                changes = stage()
            self.assertEqual(before, {p:p.read_bytes() for p in root.rglob("*") if p.is_file()})
            for path, data in changes.items():
                if path == conf / "config.json":
                    self.assertEqual(json.loads(data), dict(cfg, version="1.4.0", final_max_output_tokens=16000))
                else:
                    if path == conf / "prompts/system.txt":
                        import re
                        data = re.sub(r'mail\.[a-z0-9.-]+ \(', 'mail.example.invalid (', data)
                    self.assertEqual(data.encode(), files[Path("/") / path.relative_to(root)])
            for p, data in before.items():
                if p not in changes:
                    # The stock prompt uses a reserved example domain in a fresh install.
                    if p == conf / "prompts/system.txt":
                        import re
                        data = re.sub(rb'mail\.[a-z0-9.-]+ \(', b'mail.example.invalid (', data)
                    self.assertEqual(data, files[Path("/") / p.relative_to(root)])
            self.assertIn("preview-format|test-format)", changes[cli])
            self.assertIn(app / "rich_reporting.py", changes)

    def test_card_indicators_rich_and_html(self):
        from unittest.mock import Mock
        folder = INSTALL["TREE"] / "opt/wazuh-ai"
        with patch.object(sys, "path", [str(folder), *sys.path]):
            import rich_reporting as rich
            import rich_preview
            headings = {"patrol":"🔎 Расследование событий", "daily":"📅 Ежедневный аудит безопасности",
                        "vulnerability":"🛡️ Аудит уязвимостей", "weekly":"📊 Еженедельный обзор безопасности"}
            self.assertEqual(rich.LABELS, headings)
            for mode, heading in headings.items():
                sample = dict(rich_preview.demo(mode), priority="high",compromise_status="undetermined")
                for level, scale in (("low","▰▱▱"),("medium","▰▰▱"),("high","▰▰▰"),("undetermined","▱▱▱")):
                    sample["confidence"] = level
                    rendered = rich.render_markdown(mode,sample)
                    if mode == "patrol":
                        self.assertIn("🟠 ВЫСОКИЙ\n\n**Уверенность AI:** " + scale, rendered)
                    self.assertIn("# "+("🔎 Повторные ошибки входа" if mode == "patrol" else heading)+"\n",rendered)
                    self.assertIn("🟠 ВЫСОКИЙ",rendered)
                    status = "Охват проверки" if mode == "vulnerability" else "⚪ НЕ УСТАНОВЛЕНА"
                    self.assertIn(status, rendered)
                    self.assertIn(scale,rendered)
                    sender = Mock(return_value={"message_id":123})
                    rich.deliver(mode,sample,{"telegram_rich_enabled":False},1,sender,Mock())
                    card = sender.call_args_list[0].args[1]["text"]
                    for label in (heading,scale,status,"🟠 ВЫСОКИЙ"):
                        self.assertIn(label,card)
                    self.assertIn(scale,sender.call_args_list[-1].args[1]["text"])

    def test_four_offline_rich_previews(self):
        folder = INSTALL["TREE"] / "opt/wazuh-ai"
        with patch.object(sys, "path", [str(folder), *sys.path]):
            import rich_preview
            instant = datetime(2026,1,1,tzinfo=timezone.utc)
            for mode in ("patrol", "daily", "weekly", "vulnerability"):
                message = rich_preview.render_markdown(mode, rich_preview.demo(mode), now=instant)
                self.assertIn("ZIMGUARD", message)
                self.assertIn("ТЕСТОВОЕ СООБЩЕНИЕ", message)
                front, details = message.split("<details>")
                if mode == "patrol":
                    self.assertIn("🔎 Повторные ошибки входа", front)
                    self.assertIn("17 ошибок входа", front)
                    self.assertNotIn("<table", front)
                    self.assertIn("НЕ ПОДТВЕРЖДЕНА\n\n<p>&nbsp;</p>", front)
                    self.assertIn("## Заключение\n\n> ", front)
                    self.assertIn("Хронология", details)
                elif mode == "vulnerability":
                    self.assertIn("Охват проверки", front)
                    self.assertIn("Приоритеты", front)
                    self.assertIn("mail.example.invalid", front)
                    self.assertNotIn("Компрометация", front)
                    self.assertNotIn("<table", front)
                else:
                    self.assertIn("<table bordered striped compact>", front)
                self.assertNotIn("Рекомендации", front)
                self.assertIn("<summary>Показать ещё</summary>", details)
                self.assertIn("Проверить отображение таблицы", details)
            daily = rich_preview.demo("daily")
            daily["summary"] = (
                "Заключение за сутки.\n\n| Показатель | Значение |\n| --- | ---: |\n"
                "| Всего | 3 |\nПроблемы для внимания: повторные сбои.\n\n"
                "**Случаев патруля в суточной сводке:** 1."
            )
            front, detail = rich_preview.render_markdown("daily", daily, now=instant).split("<details>")
            self.assertIn("> Заключение за сутки.\n\n<p>&nbsp;</p>\n\n<table", front)
            self.assertIn("</table>\n\n<p>&nbsp;</p>\n\nПроблемы для внимания:", front)
            self.assertIn("повторные сбои.\n\n<p>&nbsp;</p>\n\n**Случаев патруля", front)
            self.assertEqual(front.count("<p>&nbsp;</p>"), 3)
            self.assertNotIn("<p>&nbsp;</p>", detail)
            layout = rich_preview.demo("patrol")
            layout["summary"] = "Заключение.\nУзел: сервер (агент 198). Период: 18:13–19:28 МСК.\n- Наблюдение"
            visible = rich_preview.render_markdown("patrol",layout,now=instant).split("<details>")[0]
            self.assertIn(
                "## Заключение\n\n> Заключение.\n\n<p>&nbsp;</p>\n\n"
                "**Узел:** сервер (агент 198).\n\n**Период:** 18:13–19:28 МСК.",
                visible,
            )
            self.assertNotIn("Наблюдение", visible)
            layout["patrol_agents"] = {"198": "сервер", "158": "ts1.example.invalid"}
            front = rich_preview.render_markdown("patrol", layout, now=instant).split("<details>")[0]
            self.assertIn("**Другие кандидаты:** ts1.example.invalid (агент id 158)", front)
            layout["summary"] += "\n\nДругие кандидаты: ts1.example.invalid (агент id 158) — оценка не завершена."
            front = rich_preview.render_markdown("patrol", layout, now=instant).split("<details>")[0]
            self.assertIn("оценка не завершена", front)
            self.assertEqual(front.count("ts1.example.invalid"), 1)
            sample = rich_preview.demo("patrol")
            sample["summary"] = (
                "## Тема: Повторные сбои Apache\n\n"
                "Узел: app.example.invalid (агент id 201)\n\n"
                "Период: 08.12.2026, 13:13–13:58 МСК.\n\n"
                "Зафиксировано шесть ошибок сегментации."
            )
            sample["technical_report"] = (
                "## Доказательства\n\n- Шесть алертов.\n\n"
                "## Ограничения\n\nПроверено 18 из 37 событий.\n\n"
                "## Рекомендации\n\n1. Сверить журналы."
            )
            front, details = rich_preview.render_markdown("patrol", sample, now=instant).split("<details>")
            self.assertIn("**Узел:** app.example.invalid (агент id 201)", front)
            self.assertIn("## Заключение\n\n> Зафиксировано шесть ошибок сегментации.", front)
            self.assertLess(front.index("**Период:**"), front.index("## Заключение"))
            self.assertNotIn("Краткое заключение отсутствует", front)
            self.assertNotIn("app.example.invalid", details)
            self.assertNotIn("*Проверено 18 из 37 событий.*", details)
            self.assertIn("1. Сверить журналы.", details)
            sample = rich_preview.demo("patrol")
            sample.update(summary="Факт.\n\n| Сервер | Что проверить |\n|---|---|\n| SQL01 | Доступ к БД |\n\n1. Сверить журналы.",technical_report="")
            front, details = rich_preview.render_markdown("patrol",sample,now=instant).split("<details>")
            self.assertNotIn("SQL01", front)
            self.assertIn("SQL01", details)
            for action in ("Доступ к БД", "Сверить журналы"):
                self.assertNotIn(action, front)
                self.assertIn(action, details)


if __name__ == "__main__":
    unittest.main()
