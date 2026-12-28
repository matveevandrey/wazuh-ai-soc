"""Offline checks for both scheduled response modes. No real API calls or state writes."""
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch
from contextlib import ExitStack, redirect_stdout
from io import StringIO


ROOT = Path(__file__).resolve().parents[1] / "rootfs"
CONF = ROOT / "etc/wazuh-ai"
APP = ROOT / "opt/wazuh-ai"
sys.path.insert(0, str(APP))


def load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ar = load("active_response")
NOW = datetime(2026, 12, 21, 12, tzinfo=timezone.utc)
IP, OTHER = "8.8.8.8", "1.1.1.1"


def entry(age, days=1, agent="011", rule="1234", ip=IP):
    return dict(ip=ip, agent_id=agent, rule_id=rule, agent_name="private",
                created_at=(NOW - age - timedelta(days=days)).isoformat(), duration_seconds=days*86400,
                reason="private", alert_ids=["old"], alert_id="old")


class BlockHistory(unittest.TestCase):
    def setUp(self):
        self.cfg, self.ttls, _ = ar.load_config(CONF / "active-response.json")
        self.cfg["enabled"] = True
        self.rows = [entry(timedelta(hours=18), 7), entry(timedelta(days=61), 1, "012", "9876")]
        self.fresh = dict(timestamp=(NOW - timedelta(minutes=3)).isoformat(), alert_id="new",
                          agent_id="011", rule_id="1234", agent_name="example")
        self.groups = {IP: {"new": self.fresh}}

    def test_scoped_history_and_expiry_boundary(self):
        self.assertEqual(self.ttls, {"1d": 86400, "7d": 604800, "30d": 2592000})
        self.assertEqual(self.cfg["history_retention_days"], 90)
        rows = self.rows + [self.rows[0], entry(timedelta(days=90), 30, "013"),
                            entry(timedelta(days=3), ip=OTHER)]
        result = ar.block_history(self.groups, rows, NOW, self.cfg)
        self.assertEqual(set(result), {IP})
        info = result[IP]
        self.assertEqual(info["previous_blocks"], 2)
        self.assertEqual(info["previous_agents"], ["011", "012"])
        self.assertEqual(info["previous_rules"], ["1234", "9876"])
        self.assertEqual(info["last_timeout"], "7d")
        self.assertEqual(info["last_blocked_at"], rows[0]["created_at"])
        self.assertEqual(info["last_expired_at"], (NOW - timedelta(hours=18)).isoformat())
        self.assertEqual(info["hours_since_expiration"], 18)
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn("old", json.dumps(result))
        self.assertEqual(ar.block_history(self.groups, rows, NOW, dict(self.cfg, history_retention_days=30))
                         [IP]["previous_blocks"], 1)
        self.assertEqual(len(ar.retained_entries(rows, NOW, ar.history_retention(self.cfg))), 4)

    def test_active_separate_and_no_extension(self):
        active = entry(-timedelta(days=20), 30)
        rows = self.rows + [active]
        history = ar.block_history([IP, OTHER], rows, NOW, self.cfg)
        self.assertEqual(history[OTHER]["previous_blocks"], 0)
        self.assertEqual(history[IP]["previous_blocks"], 2)
        self.assertEqual(history[IP]["active_until"], (NOW + timedelta(days=20)).isoformat())
        proposal = dict(ip=IP, timeout="1d", alert_ids=["new"], reason="test")
        saved, result, added = ar.apply_proposals([proposal], self.groups, self.ttls, rows, NOW, str)
        self.assertEqual((added, result[0]["status"], saved), (0, "already_active", rows))
        self.assertEqual(json.loads(ar.compact_json(ar.live_view(saved, NOW))),
                         [dict(ip=IP, timeout="1728000s", agent_id="011")])

    def test_decision_is_not_forced_by_history(self):
        for ttl in ("1d", "7d", "30d", "1h"):
            proposal = dict(ip=IP, timeout=ttl, alert_ids=["new"], reason="test")
            saved, results, added = ar.apply_proposals([proposal], self.groups, self.ttls, self.rows, NOW, str)
            if ttl == "1h":
                self.assertEqual(added, 0)
            else:
                self.assertEqual(added, 1)
                self.assertEqual(results[0]["timeout"], ttl)
                self.assertEqual(saved[-1]["duration_seconds"], self.ttls[ttl])
        self.assertEqual(ar.apply_proposals([], self.groups, self.ttls, self.rows, NOW, str)[2], 0)

    def test_prior_publication_never_supplies_fresh_evidence(self):
        proposal = dict(ip=IP, timeout="7d", alert_ids=["new"], reason="test")
        for age in (18, 19):
            self.fresh["timestamp"] = (NOW - timedelta(hours=age)).isoformat()
            self.assertEqual(ar.apply_proposals([proposal], self.groups, self.ttls, self.rows, NOW, str)[2], 0)
        self.fresh["timestamp"] = NOW.isoformat()
        reused = dict(proposal, alert_ids=["old"])
        self.assertEqual(ar.apply_proposals([reused], {IP: {"old": self.fresh}},
                                            self.ttls, self.rows, NOW, str)[2], 0)

    def test_both_modes_send_history_to_model(self):
        fake = AsyncMock()
        fake.__aenter__.return_value = fake
        no_action = SimpleNamespace(status="completed", output_text="[]")
        observe = dict(ip=IP, decision="observe", confidence="medium", timeout=None, alert_ids=[], reason="test")
        fake.responses.create.side_effect = [no_action, SimpleNamespace(
            status="completed", output_text=json.dumps([observe]))]
        modules = {"active_response": ar, "known_activity": SimpleNamespace(
            documents=lambda *a, **k: {"e": {}}, profiles=dict),
            "respond_event": SimpleNamespace(MAX_EVENT_AGE=timedelta(minutes=10),
                                             candidate=lambda *a, **k: ("eligible", self.groups)),
            "openai": SimpleNamespace(AsyncOpenAI=lambda **kwargs: fake)}
        previous = {IP: {"start": "a", "end_exclusive": "b", "status": "complete", "alert_count": 4}}
        with tempfile.TemporaryDirectory() as tmp, patch.dict(sys.modules, modules):
            fast = load("fast_response")
            state = Path(tmp) / "active.json"
            state.write_text(json.dumps(self.rows))
            soc = SimpleNamespace(CONF=CONF, CREDS={"openai_api_key": "test", "model": "test"},
                                  CFG={"api_timeout_seconds": 30, "indexing_delay_minutes": 2},
                                  ALERT_INDEX="test", time_filter=lambda *a: {}, LOG=Mock(),
                                  load_state=lambda *a: {}, save_state=Mock(), clean_report=str)
            with patch.object(ar, "STATE", state), patch.object(ar, "load_config", return_value=(self.cfg, self.ttls, [])), \
                    patch.object(ar, "collect", return_value=self.groups), \
                    patch.object(ar, "patrol_related", return_value={IP: {"status": "ok"}}), \
                    patch.object(ar, "collect_history", return_value=previous), \
                    patch.object(ar, "commit_proposals", return_value=([], 0)) as commit, \
                    patch.object(ar, "datetime", Mock(now=lambda tz: NOW, fromisoformat=datetime.fromisoformat)):
                fast.run(soc, None, NOW)
                usage = {}
                ar.review(soc, "patrol", {}, dict(structured=True, priority="medium", technical_report=""), usage)
                self.assertEqual(commit.call_count, 1)
                self.assertEqual(commit.call_args.args[0], [])
            calls = fake.responses.create.await_args_list
            self.assertEqual(len(calls), 2)
            payloads = [json.loads(c.kwargs["input"]) for c in calls]
            self.assertTrue(all(p["allowed_timeouts"] == ["1d", "7d", "30d"] for p in payloads))
            self.assertTrue(all("block_history" in c.kwargs["instructions"] for c in calls))
            first, second = [p["candidates"][0] for p in payloads]
            self.assertEqual(first["block_history"]["previous_blocks"], 2)
            self.assertEqual(first["block_history"], second["block_history"])
            self.assertNotIn("previous_alerts", first)
            self.assertEqual(second["previous_alerts"], previous[IP])
            self.assertEqual(usage["active_response"]["assessments"][0]["block_history"], second["block_history"])
            self.assertNotIn("private", json.dumps(payloads))


class Installer(unittest.TestCase):
    def test_preserve_settings_rollback_and_repeat(self):
        installer = runpy.run_path(str(ROOT.parent / "tools/install-active-response.py"))
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            dest = Path(tmp)
            app, conf = dest / "opt/wazuh-ai", dest / "etc/wazuh-ai"
            app.mkdir(parents=True)
            prompts = conf / "prompts"
            prompts.mkdir(parents=True)
            main = conf / "config.json"
            original = {"preparation_model":"fixture","local_setting":123}
            main.write_text(json.dumps(original))
            config = conf / "active-response.json"
            targets = tuple(dest / p.relative_to("/") for p in installer["FILES"])
            old = json.loads((CONF / config.name).read_bytes())
            old.pop("source_ip_fields")
            old.pop("evidence_max_events")
            old["evidence_history_minutes"] = 35
            old.update(enabled=True, history_retention_days=15, observation_history_hours=36,
                       trusted_sources={"017": ["1234"]}, allowed_timeouts=["30m"])
            config.write_text(json.dumps(old))
            for path in targets[:-1]:
                path.write_bytes(b"old")
            globals_ = installer["install"].__globals__
            stack.enter_context(patch.dict(globals_, APP=app, CONF=conf, PROMPTS=prompts,
                                           CONFIG=config, FILES=targets))
            if os.name == "nt":
                for method in ("fchown", "fchmod"):
                    stack.enter_context(patch.object(os, method, create=True))
            files = installer["payload"](dest)
            patched = json.loads(files[config])
            self.assertEqual(patched, dict(old, source_ip_fields=["data.srcip", "data.win.eventdata.ipAddress"],
                                           evidence_max_events=50))
            dirs = [dest / "backup", dest / "retry"]
            for folder in dirs:
                folder.mkdir()
            stack.enter_context(patch.object(tempfile, "mkdtemp", side_effect=dirs))
            stack.enter_context(redirect_stdout(StringIO()))
            with patch.dict(globals_, verify=Mock(side_effect=RuntimeError("test"))):
                with self.assertRaises(RuntimeError):
                    installer["install"](files)
            self.assertEqual(json.loads(config.read_bytes()), old)
            self.assertEqual(json.loads(main.read_bytes()), original)
            self.assertFalse(targets[-1].exists())
            self.assertTrue(all(p.read_bytes() == b"old" for p in targets[:-1]))
            with patch.dict(globals_, runpy=SimpleNamespace(run_path=lambda _: dict(vars(ar), STATE=dest/"state", validate=lambda cfg:None))):
                installer["install"](files)
                installer["install"](files)
            self.assertEqual(json.loads(config.read_bytes()), patched)
            merged = json.loads(main.read_bytes())
            self.assertEqual(merged.pop("notification_editor")["profiles"]["active_response"]["reason"],120)
            self.assertEqual(merged,original)
            self.assertEqual((dirs[-1]/config.name).read_text(), json.dumps(old))

            import hashlib
            custom = json.loads(main.read_bytes())
            editor = custom["notification_editor"]
            editor["instructions"] = "Example"
            editor["profiles"]["active_response"]["reason"] = 80
            main.write_text(json.dumps(custom))
            make = installer["payload"]
            self.assertEqual(make(dest, editor_prompt_sha256="0"*64)[main], main.read_bytes())
            digest = hashlib.sha256(b"Example").hexdigest()
            refreshed = json.loads(make(dest, editor_prompt_sha256=digest)[main])
            editor["instructions"] = json.loads((CONF/"config.json").read_bytes())["notification_editor"]["instructions"]
            self.assertEqual(refreshed, custom)


if __name__ == "__main__":
    unittest.main()
