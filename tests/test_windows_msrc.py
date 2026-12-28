import ast
from copy import deepcopy
from pathlib import Path
import runpy
import sys
import types
import unittest
from unittest.mock import Mock, patch

RUNTIME = Path(__file__).resolve().parents[1] / "rootfs/opt/wazuh-ai"
with patch.object(sys, "path", [str(RUNTIME), *sys.path]):
    import mcp_context
    try:
        import windows_msrc as msrc
    except ModuleNotFoundError as error:
        if error.name != "httpx":
            raise
        with patch.dict(sys.modules, {"httpx": types.SimpleNamespace(HTTPError=OSError)}):
            import windows_msrc as msrc
# Runtime imports windows_msrc by its installed module name.
sys.modules["windows_msrc"] = msrc


def host(agent, version, name="Microsoft Windows Server 2022 Standard"):
    return {"agent": {"id": agent, "name": f"host-{agent}"},
            "host": {"os": {"name": name, "build": "20348", "version": version}}}


def payload(core=True):
    ids = ["desktop", "core"] if core else ["desktop"]
    return {
        "products": {"desktop": {"Value": "Windows Server 2022"},
                     "core": {"Value": "Windows Server 2022 (Server Core installation)"},
                     "dotnet": {"Value": "Microsoft .NET Framework on Windows Server 2022"}},
        "vulnerability": {
            "CVE": "CVE-2026-1234", "ProductStatuses": [{"Type": 3, "ProductID": ids + ["dotnet"]}],
            "Remediations": [{"Type": 2, "SubType": "Security Update", "ProductID": ids + ["dotnet"],
                              "FixedBuild": "10.0.20348.6016", "Description": {"Value": "5133464"}}],
        },
    }


class WindowsMsrcTests(unittest.TestCase):
    def test_numeric_builds_and_scope(self):
        rows = [host("001", "10.0.20348.5870"), host("002", "20348.6016"), host("003", "20348.6017"),
                host("004", "20348"), host("005", "10.0.17763.5000"),
                host("006", "20348.5870", "Windows Server 2022 Datacenter: Azure Edition"),
                host("007", "20348.5870"), host("007", "20348.6016"), host("008", "20348.5800")]
        nodes, total = msrc.inventory_nodes(rows, {"008"})
        self.assertEqual((len(nodes), total), (3, 7))
        rules = msrc.msrc_rules([payload(), payload()])
        self.assertEqual(set(rules[2022, "CVE-2026-1234"]), {"standard", "core"})
        matches = msrc.findings(nodes, rules)
        self.assertEqual([(row["agent_id"], row["status"]) for row in matches], [("001", "below_fix")])
        self.assertEqual(msrc.findings(nodes, msrc.msrc_rules([payload(False)]))[0]["status"], "review")

    def test_external_match_sends_one_audit_without_openai_and_deduplicates(self):
        rule = msrc.msrc_rules([payload()])
        nodes, total = msrc.inventory_nodes([host("001", "20348.5870")], set())
        matches = msrc.findings(nodes, rule)
        saved = {}
        snapshot = {"existing": {"cve": "CVE-2025-1111", "severity": "high"}}
        saved["vulnerabilities"] = {"items": snapshot}
        save_report = Mock(return_value=("report.md", {}))
        notify = Mock(return_value=True)
        investigate = Mock(side_effect=AssertionError("External-only report must not call OpenAI"))
        ast_module = ast.parse((RUNTIME / "soc.py").read_text(encoding="utf-8"))
        function = next(x for x in ast_module.body if isinstance(x, ast.FunctionDef) and x.name == "run_vulnerability")
        namespace = dict(vulnerability_snapshot=lambda client: snapshot,
                         load_state=lambda name, default: saved.get(name, default),
                         save_state=lambda name, value: saved.update({name: value}),
                         save_report=save_report, investigate=investigate, notify=notify,
                         CFG={"max_vulnerability_buckets": 100, "telegram_enabled": True, "telegram_vulnerability": True},
                         CONF=RUNTIME, STATE=RUNTIME, POLICY={"excluded_agent_ids": []}, LOG=Mock(),
                         VULN_INDEX="test", composite=Mock(return_value=[]), stamp=str, utcnow=lambda: "now")
        exec(compile(ast.Module(body=[function], type_ignores=[]), "soc.py", "exec"), namespace)
        with patch.object(msrc, "compare", side_effect=lambda *args: {
            "status": "ok", "inventory": total, "checked": total, "matches": deepcopy(matches),
        }):
            namespace["run_vulnerability"](None)
            namespace["run_vulnerability"](None)
        save_report.assert_called_once()
        notify.assert_called_once()
        self.assertEqual(save_report.call_args.args[2]["windows_msrc"]["new_count"], 1)
        self.assertEqual(save_report.call_args.args[3]["api_calls"], 0)
        self.assertEqual(save_report.call_args.args[2]["windows_msrc"]["matches"][0]["wazuh"], "absent")
        with patch.object(sys, "path", [str(RUNTIME), *sys.path]):
            preview = runpy.run_path(str(RUNTIME / "rich_preview.py"))
        item = preview["demo"]("vulnerability")
        summary, details = msrc.report_parts(save_report.call_args.args[2]["windows_msrc"])
        item.update(windows_msrc_summary=summary, windows_msrc_details=details)
        front, detail = preview["render_markdown"]("vulnerability", item).split("<details>")
        self.assertIn("Сверка MSRC", front)
        self.assertIn("CVE-2026-1234", detail)
        self.assertIn("host-001", detail)
        self.assertNotIn("host-001", front)
