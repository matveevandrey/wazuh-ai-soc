"""MCP 5.3 contracts, no network or access to the live blocklist."""
import ast
import asyncio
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
APP = ROOT / "rootfs/opt/wazuh-ai"
TOOLS = ROOT / "tools"
CONF = ROOT / "rootfs/etc/wazuh-ai"
CFG = json.loads((CONF / "config.json").read_bytes())
with patch.object(sys, "path", [str(APP), str(TOOLS), *sys.path]):
    import known_activity as ka
    import active_response
    import mcp_context as ctx
    import mcp_results as results
    import telegram_local as local
    import telegram_batch as batch
    import daily_audit
    import rich_reporting

GW = runpy.run_path(str(TOOLS / "install-telegram-gateway.py"))
NOTICE = "\n\n[Result completeness: PARTIAL]\nParts of this result are missing:\n- Indexer: failed shards"
CUT = "\n\n[Truncated]" + NOTICE + "\n- response: cut at 250,000 characters; the data above is incomplete."
IP = "8.8.8.8"
DATA = {"data": {"affected_items": [{"id": "001"}], "total_affected_items": 1}}
TEXT = "Wazuh Alerts:\n" + json.dumps(DATA)
PIPE = {"data": {"verdict": "degraded", "coverage": {"agents_without_inventory": 2}}}
PRIO = {"data": {"distinct_cves": 3, "priority_counts": {"act": 1, "attend": 1, "unknown": 1, "track": 0},
                 "feeds": {"kev": {"available": True}, "epss": {"available": True}},
                 "act": [{"cve": "CVE-2025-1234", "affected_agents": 2, "epss": {"score": 0.19}}],
                 "attend": [{"cve": "CVE-2025-5555", "affected_agents": 5, "epss": {"score": 0.6}}]}}
EVENT = {"time": "2026-01-02T00:10:00Z", "matched_as": ["source"], "agent": {"id": "001"},
         "rule": {"id": "123", "description": "ignored"}, "alert_id": "untrusted"}
HISTORY = {"data": {"entity": {"type": "ip", "value": IP}, "total_events": 42,
                    "events": [EVENT, dict(EVENT, matched_as=["destination"]), dict(EVENT, agent={"id": "002"})]}}


def payload(text):
    return {"content": [{"type": "text", "text": text}]}


def reply(text, structured=None):
    return NS(isError=False, content=[NS(type="text", text=text)], structuredContent=structured,
              model_dump=lambda **kw: payload(text))


def connect(reader):
    @asynccontextmanager
    async def session(*args):
        yield reader
    return session


class Results(unittest.IsolatedAsyncioTestCase):
    async def test_markers_and_truncated_recovery(self):
        for suffix in ("", NOTICE):
            _, rows, _, _, status = await ka.read_structured("get_wazuh_alerts", payload(TEXT+suffix), {}, None, {})
            self.assertEqual(rows["events"], DATA["data"]["affected_items"])
            self.assertEqual(status, "partial_mcp" if suffix else None)
        with self.assertRaises(results.Truncated):
            results.decode_reply(reply(TEXT[:-10]+CUT))
        with self.assertRaises(ka.McpReadError) as err:
            ka.structured_document(payload(TEXT[:-10]+CUT))
        self.assertEqual(err.exception.diagnostic["server_char_limit"], 250000)
        retry = AsyncMock(return_value=reply(TEXT+NOTICE))
        out = await ka.read_structured("get_wazuh_alerts", payload(TEXT[:12]+CUT), {}, retry, {"limit": 50})
        self.assertEqual(out[-1], "partial_mcp")
        self.assertEqual(retry.await_args.kwargs["arguments"]["limit"], 10)
        value = {"log": NOTICE}
        self.assertEqual(results.unpack(json.dumps(value)), value)

    async def test_gateway_batch_and_structured(self):
        for structured in (None, DATA):
            response = reply(TEXT+NOTICE+" https://confidential.example", structured)
            clean = GW["batch_evidence"](response)
            self.assertTrue(clean["partial"])
            self.assertNotIn("confidential", str(clean))
            self.assertEqual(batch.project(clean, ["data.affected_items"])[0], "partial")
            store = local.LocalResults()
            name = "get_wazuh_agents"
            session = NS(call_tool=AsyncMock(return_value=response))
            out = await GW["read_result"](session, {name: NS()}, NS(name=name, arguments="{}"), 10000, store)
            self.assertTrue(json.loads(out)["partial"])
            self.assertFalse(store.summary()[0]["complete"])
            counts = await daily_audit.agent_snapshot(session, {"tool_calls": 0, "tool_errors": 0}, CFG, Mock())
            self.assertIsNone(counts)

    async def test_timeline_only_source_and_existing_candidates(self):
        soc = NS(CFG=CFG, CREDS={}, excluded=lambda agent, rule: agent == "002", LOG=Mock())
        reader = AsyncMock(return_value=dict(HISTORY, partial=True))
        for mode in ("fast", "patrol"):
            items = [{"ip": addr, "evidence": [dict(alert_id="live")]} for addr in [IP, "10.1.1.1", "127.0.0.1"]]
            with patch.object(ctx, "connect", connect(reader)):
                await ctx.enrich(soc, items, mode)
            self.assertNotIn("mcp_timeline", items[1])
            self.assertNotIn("mcp_timeline", items[2])
            info = items[0]["mcp_timeline"]
            self.assertEqual(len(info["source_sample"]), 1)
            self.assertEqual(info["status"], "partial")
            self.assertNotIn("untrusted", str(info))
            self.assertEqual(set(active_response.exposed_evidence(items)[IP]), {"live"})
        self.assertEqual(reader.await_count, 2)
        with patch.object(ctx, "connect", Mock(side_effect=RuntimeError)) as access:
            await ctx.enrich(soc, [], "fast")
            access.assert_not_called()
            await ctx.enrich(soc, items, "fast")
            self.assertEqual(items[0]["mcp_timeline"]["status"], "unavailable")

    async def test_audit_and_telegram(self):
        read = AsyncMock(side_effect=[PIPE, PRIO])
        with patch.object(ctx, "connect", connect(read)):
            info = await ctx.audit({}, ctx.settings(CFG), Mock())
        self.assertEqual(info["priorities"]["counts"]["unknown"], 1)
        card = {"structured": True, "confidence": "high", "priority": "informational",
                "confidence_reason": "", "technical_report": "Проверка.", "summary": "Снимок.",
                "vulnerability_coverage": "Снимки."}
        ctx.report(card, info)
        front, detail = rich_reporting.render_markdown("vulnerability", card).split("<details>")
        self.assertIn("В KEV — 1", front)
        self.assertIn("без оценки — 1", front)
        self.assertIn("CVE-2025-1234", detail)
        self.assertIn("19.00%", detail)
        self.assertEqual(card["confidence"], "medium")
        self.assertIn("инвентаризации", front)

    async def test_independent_failures(self):
        with patch.object(ctx, "connect", connect(AsyncMock(side_effect=[TimeoutError(), PRIO]))):
            info = await ctx.audit({}, ctx.settings(CFG), Mock())
        self.assertEqual(info["pipeline"]["status"], "unavailable")
        self.assertEqual(info["priorities"]["status"], "ok")
        self.assertEqual(ctx.priorities(dict(PRIO, partial=True), 2)["status"], "partial")
        missing = dict(data=dict(PRIO["data"], feeds={}))
        self.assertEqual(ctx.priorities(missing, 2)["unavailable_or_stale"], ["kev", "epss"])
        empty = dict(data=dict(missing["data"], distinct_cves=0, act=[], attend=[],
                               priority_counts=dict(act=0, attend=0, track=0, unknown=0)))
        card = {"vulnerability_coverage": "", "technical_report": "", "summary": ""}
        ctx.report(card, dict(info, priorities=ctx.priorities(empty, 2)))
        self.assertNotIn("В KEV — 0", card["vulnerability_coverage"])
        self.assertIn("В KEV — нет данных", card["vulnerability_coverage"])


class Integration(unittest.TestCase):
    def test_read_only(self):
        wanted = {"get_entity_timeline", "get_attack_chains", "check_index_schema",
                  "check_vulnerability_pipeline", "get_vulnerability_priorities"}
        allowed = GW["dialog_tools"]({k: NS() for k in wanted | {"lookup_threat_intel", "wazuh_block_ip"}})
        self.assertEqual(set(allowed), wanted)
        source = ast.parse((APP/"analyst.py").read_text(encoding="utf-8"))
        modes = ast.literal_eval(next(n.value for n in source.body if isinstance(n, ast.Assign)
                                      and n.targets[0].id == "TOOLS"))
        self.assertTrue({"get_entity_timeline", "get_attack_chains"} <= modes["patrol"])
        self.assertTrue({"check_vulnerability_pipeline", "get_vulnerability_priorities"} <= modes["vulnerability"])
        for mode in ("weekly", "daily"):
            self.assertIn("get_attack_chains", modes[mode])

    def test_no_new_findings_still_checks_once(self):
        tree = ast.parse((APP/"soc.py").read_text(encoding="utf-8"))
        func = next(f for f in tree.body if getattr(f, "name", "") == "run_vulnerability")
        saved = {"items": {}}
        ns = dict(STATE=APP, CONF=CONF, POLICY={"excluded_agent_ids": []}, VULN_INDEX="test", CFG=CFG,
                  CREDS={}, LOG=Mock(), composite=Mock(), save_report=Mock(return_value=("file", {})),
                  asyncio=asyncio, utcnow=lambda: "today", stamp=str, notify=Mock(return_value=True),
                  load_state=lambda *a: saved, save_state=lambda name, v: saved.update(v),
                  vulnerability_snapshot=lambda *a: {})
        exec(compile(ast.Module(body=[func], type_ignores=[]), "soc.py", "exec"), ns)
        windows = NS(compare=lambda *a: dict(matches=[], status="ok", checked=0, inventory=0),
                     finding_key=str, add_wazuh_status=Mock())
        with patch.dict(sys.modules, windows_msrc=windows), patch.object(ctx, "audit", return_value={"example": True}) as check:
            ns["run_vulnerability"](None)
            ns["run_vulnerability"](None)
            check.assert_awaited_once()
            ns["notify"].assert_called_once()
            args = ns["save_report"].call_args.args
            self.assertEqual(args[2]["mcp_audit"], {"example": True})
            self.assertEqual(args[3]["api_calls"], 0)

    def test_batch_payload_preserves_custom_settings(self):
        update = runpy.run_path(str(TOOLS/"update-mcp-context.py"))
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name).resolve()
            (folder/"prompts").mkdir()
            (folder/"VERSION").write_bytes(b"1.25.0-dev")
            prompt = folder/"prompts/telegram-dialog.txt"
            prompt.write_bytes(b"custom\\n")
            old = dict(CFG["telegram_dialog"])
            old.pop("max_local_size")
            old["max_local_chars"] = 8000000
            original = {**CFG, "telegram_dialog":old, "batch_mcp":{"requests_per_minute":225, "cache_chars":32000000,
                                          "review_reserve_seconds":20, "final_reserve_seconds":55}}
            (folder/"config.json").write_text(json.dumps(original))
            files = update["batch_payload"](folder, folder, original)
            new = json.loads(files[folder/"config.json"])
            self.assertEqual(new["telegram_dialog"],CFG["telegram_dialog"])
            self.assertEqual(new["batch_mcp"]["requests_per_minute"],225)
            self.assertEqual(new["batch_mcp"]["upstream_requests_per_minute"],90)
            self.assertEqual(new["batch_mcp"]["cache_size"],"64MB")
            self.assertNotIn("cache_chars",new["batch_mcp"])
            self.assertEqual(new["batch_mcp"]["review_reserve_seconds"],20)
            self.assertEqual(new["batch_mcp"]["final_reserve_seconds"],55)
            self.assertEqual(new["model"],original["model"])
            self.assertEqual(new["preparation_model"],original["preparation_model"])
            self.assertTrue(files[prompt].startswith(b"custom"))
            self.assertEqual(files[prompt],prompt.read_bytes())
            self.assertEqual(new["telegram_dialog"]["max_local_size"],"8MB")
            old_options = original["batch_mcp"]
            for count, expected in ((0,0),(1048577,2)):
                variant = dict(original, batch_mcp=dict(old_options, cache_chars=count))
                converted = update["batch_payload"](folder, folder, variant)
                self.assertEqual(json.loads(converted[folder/"config.json"])["batch_mcp"]["cache_size"],f"{expected}MB")
            with self.assertRaises(ValueError):
                update["batch_payload"](folder,folder,dict(original,batch_mcp=dict(old_options,cache_size_mb=1)))
            (folder/"VERSION").write_bytes(b"1.26.0-dev")
            intermediate = dict(new)
            intermediate["telegram_dialog"] = dict(new["telegram_dialog"])
            intermediate["telegram_dialog"].pop("max_local_size")
            intermediate["telegram_dialog"]["max_local_mb"] = 8
            intermediate["batch_mcp"] = dict(new["batch_mcp"])
            intermediate["batch_mcp"].pop("cache_size")
            intermediate["batch_mcp"]["cache_size_mb"] = 64
            self.assertEqual(json.loads(update["batch_payload"](folder, folder, intermediate)[folder/"config.json"]),new)
            (folder/"VERSION").write_bytes(files[folder/"VERSION"])
            prompt.write_bytes(files[prompt])
            self.assertEqual(files,update["batch_payload"](folder,folder,new))

    def test_merge_and_settings(self):
        update = runpy.run_path(str(TOOLS/"update-mcp-context.py"))
        template = (CONF/"prompts/telegram-dialog.txt").read_bytes()
        new = update["merge"](b"custom instructions", template)
        self.assertTrue(new.startswith(b"custom instructions"))
        self.assertEqual(new, update["merge"](new, template))
        with self.assertRaises(ValueError):
            ctx.settings({"mcp_context": {"max_ips": True}})
        with tempfile.TemporaryDirectory() as name:
            import shutil
            base = Path(name).resolve()
            shutil.copytree(CONF, base/"etc")
            shutil.copytree(APP, base/"app")
            (base/"app/VERSION").write_bytes(b"old")
            original = {k:v for k,v in CFG.items() if k != "mcp_context"}
            files = update["payload"](base/"app", base/"etc", original)
            self.assertEqual(json.loads(files[base/"etc/config.json"]), CFG)
            for path, data in files.items():
                if path.suffix == ".txt":
                    self.assertEqual(data, path.read_bytes())


if __name__ == "__main__":
    unittest.main()
