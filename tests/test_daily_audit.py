"""Read-only checks for the 07:30 daily handover. No network or bot calls."""
import asyncio
import ast
from datetime import datetime, timedelta
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

RUNTIME = Path(__file__).resolve().parents[1] / "rootfs/opt/wazuh-ai"
with patch.object(sys, "path", [str(RUNTIME), *sys.path]):
    import daily_audit as daily
    import rich_reporting as rich
    import rich_preview
    import reporting
    import vulnerability_events
    import active_response
    import patrol_notifications


START = datetime.fromisoformat("2026-12-22T07:30:00+03:00")
END = START + daily.DAY


def summary(start, end, n):
    return {"start": start.isoformat(), "end": end.isoformat(), "total": {"relation": "eq", "value": n},
            "aggregations": {"levels": {"buckets": [{"key": 12, "doc_count": n}]}}}


def fake_soc(directory):
    def composite(client, index, query, keys, fields, limit):
        a, b = query["bool"]["filter"][0]
        for agent in ("005", "007"):
            yield {"key": {"agent": agent, "rule": "123"}, "level": {"value": 12},
                   "doc_count": 12 if b == END else 6,
                   "latest": {"value": (b.timestamp() - 3) * 1000},
                   "name": {"buckets": [{"key": "node.example.invalid"}]},
                   "categories": {"buckets": [{"key": "example"}]}}
    return SimpleNamespace(
        alert_summary=Mock(side_effect=lambda client, a, b: summary(a, b, 24 if b == END else 12)),
        time_filter=lambda a, b: (a, b), stamp=datetime.isoformat, excluded=lambda a, r: a == "007",
        composite=composite, LOG=Mock(), REPORTS=Path(directory), ALERT_INDEX="index",
        CFG={"max_patrol_buckets": 100})


class Daily(unittest.TestCase):
    def test_scheduled_run_writes_once_and_keeps_diagnostics_local(self):
        source = ast.parse((RUNTIME / "soc.py").read_text(encoding="utf-8"))
        methods = [n for n in source.body if isinstance(n, ast.FunctionDef)
                   and n.name in {"run_daily", "save_report"}]
        with tempfile.TemporaryDirectory() as tmp:
            soc = fake_soc(tmp)
            clock = Mock()
            clock.now.return_value = END + timedelta(seconds=17)
            state = {}
            soc.__dict__.update(
                datetime=clock, LOCAL_TZ=END.tzinfo, sys=sys, json=json, VERSION="testing",
                load_state=lambda key, default: state.get(key, default), save_state=state.__setitem__,
                notify=Mock(), daily_windows=Mock(return_value={}), clean_report=str, clean=lambda v: v,
                atomic_write=lambda path, value: path.write_text(value, encoding="utf-8"),
                save_json=lambda path, value: path.write_text(json.dumps(value), encoding="utf-8"),
                __name__="daily_test_runtime")
            (soc.REPORTS / "daily").mkdir()
            exec(compile(ast.Module(body=methods, type_ignores=[]), "soc.py", "exec"), vars(soc))
            def investigate(mode, context):
                result = reporting.parse_ai_report(json.dumps({
                    "summary": "Проверка.", "technical_report": "DIAGNOSTIC_ONLY",
                    "daily_actions": [{"ref": "G1", "title": "События", "action": "Проверить узел."}]}))
                return soc.save_report(mode, result, context, {})
            soc.investigate = investigate
            with patch.dict(sys.modules, {"daily_test_runtime": soc}):
                soc.run_daily(None)
                soc.run_daily(None)
            soc.notify.assert_called_once()
            soc.daily_windows.assert_called_once_with(soc, None, START, END)
            path = Path(state["daily"]["report"])
            self.assertIn("DIAGNOSTIC_ONLY", path.read_text(encoding="utf-8"))
            saved = json.loads(path.with_suffix(".json").read_bytes())
            text = rich.render_markdown("daily", saved["analysis"], now=END)
            self.assertIn("Проверить узел.", text)
            self.assertNotIn("DIAGNOSTIC_ONLY", text)
            self.assertIn("12 (+100,0%)", text)

    def test_adjacent_windows_and_exact_mcp_boundary(self):
        for delay in (0, 20, 600, 86399):
            self.assertEqual(daily.window(END + timedelta(seconds=delay)), (START, END))
        self.assertEqual(daily.window(START), (START-daily.DAY, START))
        ctx = summary(START, END, 0)
        args = daily.mcp_arguments({}, ctx)
        self.assertEqual(args, {"timestamp_start": "2026-12-22T04:30:00.000Z",
                                "timestamp_end": "2026-12-23T04:29:59.999Z"})
        self.assertEqual(daily.mcp_arguments(args, ctx), args)
        prev = daily.mcp_arguments(dict(timestamp_start=(START-daily.DAY).isoformat(),
                                        timestamp_end=START.isoformat()), ctx)
        self.assertEqual(prev["timestamp_end"], "2026-12-22T04:29:59.999Z")
        with self.assertRaises(ValueError):
            daily.mcp_arguments({"timestamp_start": (START-daily.DAY).isoformat()}, ctx)

    def test_deltas(self):
        for values, expected in (((0, 0), "0"), ((5, 0), "+5"), ((7, None), "—"),
                                 ((4307620, 4277510), "+0,7%"), ((0, 10), "−100,0%")):
            self.assertEqual(daily.change(*values), expected)
        s = summary(START, END, 3)
        s["aggregations"]["levels"]["buckets"] = [{"key": k, "doc_count": 1} for k in (3, 10, 15)]
        self.assertEqual(daily.metrics(s), dict(total=3, level10=2, level12=1, level15=1))
        s["total"]["relation"] = "gte"
        with self.assertRaises(ValueError):
            daily.metrics(s)

    def test_group_scope_bounds_and_whole_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            soc = fake_soc(tmp)
            ctx = daily.collect(soc, None, START, END)
            self.assertEqual([x.args[1:] for x in soc.alert_summary.call_args_list],
                             [(START, END), (START-daily.DAY, START)])
            d = ctx["daily"]
            self.assertEqual([(r["agent"], r["count"], r["previous"]) for r in d["groups"]], [("005", 12, 6)])
            d["groups"] *= 300
            encoded = daily.initial(ctx, lambda v: v, 1200)
            obj = json.loads(encoded)
            self.assertLessEqual(len(encoded), 1200)
            self.assertEqual(obj["group_count"], 300)
            self.assertTrue(0 < len(obj["groups"]) < 300)
            self.assertEqual(obj["groups"][-1], d["groups"][0])
            self.assertEqual(obj["previous"]["total"], 12)

    def test_missing_comparison_and_technical_details(self):
        with tempfile.TemporaryDirectory() as tmp:
            soc = fake_soc(tmp)
            soc.alert_summary.side_effect = [summary(START, END, 24), RuntimeError()]
            ctx = daily.collect(soc, None, START, END)
            self.assertIsNone(ctx["daily"]["previous"])
            self.assertIsNone(ctx["daily"]["groups"][0]["previous"])
            task = dict(ref="G1", title="Проверка узла", action="Сопоставить время отказов.")
            report = reporting.parse_ai_report(json.dumps({
                "summary": "Проверить изменения.", "technical_report": "DIAGNOSTIC_ONLY",
                "daily_actions": [dict(task, ref="G99", action="INCORRECT"), task, task]}))
            daily.prepare_card(report, ctx, {}, str)
            message = rich.render_markdown("daily", report, now=END)
            self.assertIn("DIAGNOSTIC_ONLY", report["technical_report"])
            self.assertNotIn("DIAGNOSTIC_ONLY", message)
            self.assertNotIn("INCORRECT", message)
            self.assertIn("недоступны для сравнения", message)
            self.assertIn("> Проверить изменения.", message)
            self.assertEqual(message.count("Сопоставить время отказов."), 1)
            self.assertNotIn("Уверенность AI", message)
            self.assertIn("агент id 005", message)

    def test_publications_use_half_open_windows(self):
        rows = [{"ip": ip, "created_at": (START+timedelta(hours=hours)).isoformat()}
                for hours, ip in [(-24, "a"), (-1, "b"), (0, "a"), (23, "a"), (24, "c")]]
        usage = {}
        with patch.object(active_response, "load_state", return_value=rows):
            active_response.period_summary({**summary(START, END, 0), "daily": {}},
                                           {"technical_report": ""}, usage, None)
        self.assertEqual(usage["active_response"], {"published": 2, "unique_ips": 1, "previous_unique_ips": 2})

    def test_telemetry_and_shared_budget(self):
        cfg = {"max_tool_calls": 6}
        usage = {"tool_calls": 0, "tool_errors": 0}
        def reply(n):
            return SimpleNamespace(isError=False, content=[SimpleNamespace(
                text="Agents:\n" + json.dumps({"data": {"total_affected_items": n}}))])
        session = SimpleNamespace(call_tool=AsyncMock(side_effect=[reply(20), reply(13)]))
        result = asyncio.run(daily.agent_snapshot(session, usage, cfg, Mock()))
        self.assertEqual(result, {"active": 13, "total": 20})
        self.assertEqual(usage["tool_calls"], 2)
        usage["tool_calls"] = 5
        self.assertIsNone(asyncio.run(daily.agent_snapshot(session, usage, cfg, Mock())))
        self.assertEqual(session.call_tool.await_count, 2)

    def test_rich_rejection_uses_compact_summary(self):
        analysis = rich_preview.demo("daily")
        analysis.update(priority="critical", technical_report="DIAGNOSTIC_ONLY")
        calls = []
        def request(name, body):
            calls.append(name)
            if name == "sendRichMessage":
                raise rich.TelegramRejected(400)
            self.assertNotIn("DIAGNOSTIC_ONLY", body["text"])
            self.assertNotIn("Уверенность AI", body["text"])
            return {"message_id": 1}
        self.assertEqual(rich.deliver("daily", analysis, {}, 1, request, Mock()), "html")
        self.assertEqual(calls, ["sendRichMessage", "sendMessage"])


if __name__ == "__main__":
    unittest.main()
