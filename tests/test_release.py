"""Offline packaging checks. Set WAZUH_SOC_SOURCE_132 to exercise a real source archive."""
import contextlib
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import runpy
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
                                 {"sogo-activesync", "zabbix-dashboard-refresh"})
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
                    self.assertEqual(json.loads(data), dict(cfg, version="1.4.0"))
                else:
                    self.assertEqual(data.encode(), files[Path("/") / path.relative_to(root)])
            for p, data in before.items():
                if p not in changes:
                    # The stock prompt uses a reserved example domain in a fresh install.
                    if p == conf / "prompts/system.txt":
                        import re
                        data = re.sub(rb'mail\.[a-z0-9.-]+ \(', b'mail.example.invalid (', data)
                    self.assertEqual(data, files[Path("/") / p.relative_to(root)])
            self.assertIn("preview-format|test-format)", changes[cli])
            self.assertNotIn(app / "rich_reporting.py", changes)

    def test_four_offline_rich_previews(self):
        folder = INSTALL["TREE"] / "opt/wazuh-ai"
        with patch.object(sys, "path", [str(folder), *sys.path]):
            import rich_preview
            instant = datetime(2026,1,1,tzinfo=timezone.utc)
            for mode in ("patrol", "daily", "weekly", "vulnerability"):
                message = rich_preview.render_markdown(mode, rich_preview.demo(mode), now=instant)
                self.assertIn("ZIMGUARD", message)
                self.assertIn("ТЕСТОВОЕ СООБЩЕНИЕ", message)


if __name__ == "__main__":
    unittest.main()
