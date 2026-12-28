#!/usr/bin/env python3
"""Apply SOC + gateway and MCP context settings together on the configured stand."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
soc = runpy.run_path(str(TOOLS / "install-patrol-daily.py"))
gateway = runpy.run_path(str(TOOLS / "update-telegram-mcp.py"))
APP, CONF = soc["APP"], soc["CONF"]
CONFIG = CONF / "config.json"
TEMPLATES = ROOT / "rootfs/etc/wazuh-ai"


def merge(current, template):
    text = current.decode("utf-8").replace("\r\n", "\n").rstrip()
    base, marker, guidance = template.decode("utf-8").replace("\r\n", "\n").partition("\n\nMCP 5.3\n")
    if not text or not marker or not guidance.strip():
        raise ValueError("Missing instructions")
    if marker in text:
        return current
    return (text + marker + guidance).encode("utf-8")


def payload(app, conf, config):
    paths = {}
    for name in ("active_response", "analyst", "daily_audit", "known_activity",
                 "mcp_context", "mcp_results", "soc"):
        target = app / (name + ".py")
        data = (ROOT / "rootfs/opt/wazuh-ai" / target.name).read_bytes()
        compile(data, str(target), "exec")
        paths[target] = data
    paths[app / "VERSION"] = (ROOT / "VERSION").read_bytes()
    for name in ("system", "daily", "weekly", "vulnerability", "patrol", "block-history", "telegram-dialog"):
        target = conf / "prompts" / (name + ".txt")
        paths[target] = merge(target.read_bytes(), (TEMPLATES / "prompts" / target.name).read_bytes())
    target = conf / "prompts/patrol-active-response.txt"
    paths[target] = target.read_bytes().replace("и историю публикаций данного IP.".encode(),
                                               "и историю публикаций данного IP, включая дополнительный контекст mcp_timeline.".encode())
    defaults = json.loads((TEMPLATES / "config.json").read_bytes())["mcp_context"]
    new = {**config, "mcp_context": {**defaults, **config.get("mcp_context", {})}}
    # Complete the local gateway transport settings before deploy. Never rebuild model budgets.
    new["batch_mcp"] = gateway["gw"]["batch_settings"](config.get("batch_mcp", {}))
    if gateway["gw"]["dialog_limits"](config["telegram_dialog"]) != config["telegram_dialog"]:
        raise ValueError("Incomplete telegram_dialog settings. Refusing to change model limits.")
    paths[conf / "config.json"] = (json.dumps(new, ensure_ascii=False, indent=2) + "\n").encode()
    for path in paths:
        if path.resolve() != path or (not path.is_file() and
                (path.exists() or path.name not in ("mcp_results.py", "mcp_context.py"))):
            raise ValueError(f"Unexpected installation path: {path}")
    return paths


def batch_payload(app, conf, config):
    prompt = conf / "prompts/telegram-dialog.txt"
    version = app / "VERSION"
    for path in (prompt, version, conf / "config.json"):
        if not path.is_file() or path.resolve() != path:
            raise ValueError(f"Unexpected installation path: {path}")
    if version.read_text().strip() not in ("1.25.0-dev", "1.26.0-dev", (ROOT / "VERSION").read_text().strip()):
        raise RuntimeError("Verify the installed SOC release before updating only the gateway")
    merged = prompt.read_bytes()
    options = dict(config["batch_mcp"])
    limits = dict(config["telegram_dialog"])
    # Convert only the two local storage budgets. Keep all model limits verbatim.
    for section, old, new in ((options, "cache_chars", "cache_size"),
                              (limits, "max_local_chars", "max_local_size"),
                              (options, "cache_size_mb", "cache_size"),
                              (limits, "max_local_mb", "max_local_size")):
        if old not in section:
            continue
        count = section.pop(old)
        if new in section or type(count) is not int or count < 0:
            raise ValueError(f"Invalid or ambiguous storage setting: {old}")
        if old.endswith("_chars"):
            count = 64 if old == "cache_chars" and count == 32000000 else (count + 1048575) // 1048576
        section[new] = f"{count}MB"
    options = gateway["gw"]["batch_settings"](options)
    if gateway["gw"]["dialog_limits"](limits) != limits:
        raise ValueError("Incomplete dialog limits")
    updated = {**config, "batch_mcp": options, "telegram_dialog": limits}
    return {prompt:merged, version:(ROOT / "VERSION").read_bytes(),
            conf / "config.json":(json.dumps(updated, ensure_ascii=False, indent=2)+"\n").encode()}


def apply(*, batch_only=False):
    import fcntl
    if os.geteuid() != 0:
        raise SystemExit("Run in the existing administrator shell")
    os.umask(0o077)
    with ExitStack() as stack:
        for filename in ("/run/wazuh-mcp-upgrade.lock", "/run/wazuh-ai-blocklist-install.lock"):
            handle = stack.enter_context(open(filename, "a"))
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        original = json.loads(CONFIG.read_bytes())
        lock = Path(original["data_directory"]) / "state/soc.lock"
        handle = stack.enter_context(lock.open("rb"))
        print("Ожидание свободного интервала SOC, до 300 секунд", flush=True)
        subprocess.run(["flock", "-x", "-w", "300", str(handle.fileno())],
                       pass_fds=(handle.fileno(),), check=True)
        if json.loads(CONFIG.read_bytes()) != original:
            raise RuntimeError("Configuration changed while waiting for lock")
        gateway["ready"]("5.3.0")
        gateway["check_services"]()
        if batch_only:
            files = batch_payload(APP, CONF, original)
            gateway["apply"]({}, staged=files)
            print("Готово. Версия SOC", (APP / "VERSION").read_text().strip())
            return
        files = payload(APP, CONF, original)
        settings = runpy.run_path(str(ROOT / "rootfs/opt/wazuh-ai/mcp_context.py"))["settings"]
        opts = settings(json.loads(files[CONFIG]))
        print("Параметры контекста", opts, flush=True)
        for key in ("response_timeline", "morning_audit"):
            if not opts[key]:
                print("Учитывается локальное отключение", key, flush=True)

        def verify(paths):
            if any(path.read_bytes() != content for path, content in paths.items()):
                raise RuntimeError("SOC file verification failed")
            subprocess.run([gateway["PY"], "-B", "-c",
                            "import soc, analyst, active_response, mcp_context, known_activity; "
                            "print('SOC', soc.VERSION, 'профилей', len(known_activity.profiles()))"],
                           cwd=APP, check=True)
            gateway["apply"]({"WAZUH_VULN_INTEL": "true"}, check_context=True)

        soc["apply"](files, verify)
        print("Готово. Версия SOC", (APP / "VERSION").read_text().strip())


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "rootfs/opt/wazuh-ai"))
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch-only", action="store_true", help="Update the dialog without changing MCP or patrol")
    apply(batch_only=parser.parse_args().batch_only)
