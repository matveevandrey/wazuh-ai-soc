#!/usr/bin/env python3
"""Install the patrol and daily code on a configured SOC host. No API calls."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
APP = Path("/opt/wazuh-ai")
CONF = Path("/etc/wazuh-ai")
MODULES = ("notification_editor", "mcp_results", "mcp_context", "active_response", "analyst", "daily_audit", "fast_response", "known_activity",
           "patrol_notifications", "reporting", "rich_preview", "rich_reporting", "soc",
           "patrol_evidence", "respond_event", "vulnerability_events")


def payload(app, conf):
    files = {}
    for name in MODULES:
        path = app / (name + ".py")
        data = (ROOT / "rootfs/opt/wazuh-ai" / path.name).read_bytes()
        compile(data, str(path), "exec")
        files[path] = data
    for name in ("daily.txt", "patrol.txt"):
        data = (ROOT / "rootfs/etc/wazuh-ai/prompts" / name).read_bytes()
        if not data.decode("utf-8").strip():
            raise ValueError(f"Empty prompt: {name}")
        files[conf / "prompts" / name] = data
    files[app / "VERSION"] = (ROOT / "VERSION").read_bytes()
    for path in files:
        if path.is_symlink() or path.parent.resolve() != path.parent:
            raise ValueError(f"Unexpected link: {path}")
        if not path.is_file() and (path.exists() or path not in (app / "notification_editor.py", app / "mcp_context.py", app / "mcp_results.py", app / "daily_audit.py", app / "vulnerability_events.py", app / "VERSION")):
            raise ValueError(f"Unexpected installation path: {path}")
    return files


def replace(path, data, info):
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with tmp:
            tmp.write(data)
            tmp.flush()
            os.fchown(tmp.fileno(), info.st_uid, info.st_gid)
            os.fchmod(tmp.fileno(), stat.S_IMODE(info.st_mode))
            os.fsync(tmp.fileno())
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def apply(files, verify, app=APP, parent="/root", new_metadata=None):
    changed = [p for p, data in files.items() if not p.exists() or p.read_bytes() != data]
    if not changed:
        verify(files)
        return
    backup = Path(tempfile.mkdtemp(prefix="soc-patrol-daily-backup.", dir=parent))
    print("Резервная копия", backup, flush=True)
    metadata = {}
    for path in changed:
        if path.exists():
            info = path.stat()
            metadata[path] = info
            (backup / path.name).write_bytes(path.read_bytes())
    (backup / "manifest.json").write_text(json.dumps({
        str(p): [metadata[p].st_uid, metadata[p].st_gid, stat.S_IMODE(metadata[p].st_mode)]
        if p in metadata else None for p in changed}, indent=2), encoding="utf-8")
    with ExitStack() as rollback:
        for path in changed:
            if path in metadata:
                info = metadata[path]
                rollback.callback(replace, path, (backup / path.name).read_bytes(), info)
            else:
                info = (new_metadata or {}).get(path) or (app / "soc.py").stat()
                rollback.callback(path.unlink, missing_ok=True)
            replace(path, files[path], info)
        verify(files)
        rollback.pop_all()


def verify(files):
    for path, data in files.items():
        if path.read_bytes() != data:
            raise ValueError(f"Mismatch: {path}")
    # Separate interpreter, only installed modules. Do not initialize live soc.py.
    subprocess.run([sys.executable, "-B", "-c", """
from pathlib import Path
import json
import active_response, analyst, daily_audit, fast_response, known_activity
import patrol_evidence, patrol_notifications, rich_preview, rich_reporting, vulnerability_events
assert "get_wazuh_vulnerabilities" in analyst.TOOLS["patrol"]
cfg = json.loads(Path('/etc/wazuh-ai/config.json').read_bytes())
print("Разделение событий", vulnerability_events.STATE, "| доставка", cfg.get("telegram_vulnerability"))
print("Окно объединения, ч", vulnerability_events.merge_window(cfg).total_seconds() / 3600)
profiles = known_activity.profiles()
print("SOC", Path("VERSION").read_text().strip(), "| профилей", len(profiles))
print("Пороги уровней 10 и 12", cfg["level10_threshold"], cfg["level12_threshold"])
print("Telegram", cfg["telegram_enabled"], "| патруль", cfg.get("telegram_patrol"),
      "| ежедневный аудит", cfg.get("telegram_daily"))
card = rich_preview.demo("patrol")
row = dict(agent_id="001", rule_id="123", ip="192.0.2.5", timeout="1d",
           expires_at="2026-03-16T04:01:01+00:00", status="published")
patrol_notifications.add_patrol_observations(card, {"active_response":{"decisions":[row]}})
patrol = rich_reporting.render_markdown("patrol", card, cfg)
daily = rich_reporting.render_markdown("daily", rich_preview.demo("daily"), cfg)
if patrol.count(row["ip"]) != 1 or "16.03.2026 07:01:01 МСК" not in patrol:
    raise ValueError("Patrol rendering")
if "Динамика за 24 часа" not in daily or "07:30" not in daily:
    raise ValueError("Daily rendering")
print("OK — один IP с фактическим сроком в карточке, суточная динамика и граница 07:30 МСК")
"""], cwd=APP, check=True, env={k:v for k,v in os.environ.items() if not k.startswith("PYTHON")})


def main():
    import fcntl
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Verify without changes")
    parser.add_argument("--vulnerability-only", action="store_true", help="Update only inventory and patrol integration")
    args = parser.parse_args()
    os.umask(0o077)
    config = json.loads((CONF / "config.json").read_bytes())
    lock = Path(config["data_directory"]) / "state/soc.lock"
    with lock.open("rb") as stream:
        print("Ожидание свободного интервала SOC, до 300 секунд", flush=True)
        deadline = time.monotonic() + 300
        while True:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise SystemExit("SOC занят. Файлы не изменены.")
                time.sleep(1)
        current = json.loads((CONF / "config.json").read_bytes())
        if current != config:
            raise ValueError("Configuration changed while waiting for the SOC lock")
        files = payload(APP, CONF)
        if args.vulnerability_only:
            keep = {"mcp_context.py", "mcp_results.py", "soc.py", "vulnerability_events.py", "VERSION"}
            files = {path: data for path, data in files.items() if path.name in keep}
            if set(path.name for path in files) != keep:
                raise ValueError("Incomplete vulnerability update")
        path = CONF / "config.json"
        if path.is_symlink() or path.parent.resolve() != path.parent:
            raise ValueError(f"Unexpected link: {path}")
        field = "vulnerability_merge_hours"
        if field not in config:
            if args.check:
                raise ValueError("Missing " + field)
            config[field] = json.loads((ROOT / "rootfs/etc/wazuh-ai/config.json").read_bytes())[field]
            files[path] = (json.dumps(config, ensure_ascii=False, indent=2) + "\n").encode()
        if type(config[field]) is not int or not 1 <= config[field] <= 24 * config["report_retention_days"]:
            raise ValueError("Invalid " + field)
        if args.check:
            verify(files)
        else:
            apply(files, verify)
        print("OK — сверены все файлы", len(files))


if __name__ == "__main__":
    main()
