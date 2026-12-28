#!/usr/bin/env python3
"""Apply a bounded MCP server configuration and verify the existing Telegram gateway."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tempfile
import time
from urllib.request import build_opener, ProxyHandler

TOOLS = Path(__file__).resolve().parent
SERVER = "wazuh-mcp.service"
ENV = Path("/etc/wazuh-mcp/server.env")
CONFIG = Path("/etc/wazuh-ai/config.json")
PY = "/opt/wazuh-mcp/venv/bin/python"
gw = runpy.run_path(str(TOOLS / "install-telegram-gateway.py"))
UNIT = gw["UNIT"]


def edit(data, updates):
    lines = data.decode("utf-8").splitlines()
    for key, value in updates.items():
        indices = [i for i, line in enumerate(lines) if re.match(r"^\s*" + key + r"\s*=", line)]
        if len(indices) > 1:
            raise ValueError(f"Duplicate {key} in server.env")
        line = f'{key}="{value}"'
        if indices:
            lines[indices[0]] = line
        else:
            lines.append(line)
    return ("\n".join(lines)+"\n").encode()


def run(*cmd):
    subprocess.run(cmd, check=True, timeout=240)


def ready(version=None):
    opener = build_opener(ProxyHandler({}))
    for _ in range(45):
        try:
            with opener.open("http://127.0.0.1:3000/health",timeout=2) as r:
                actual = json.load(r)["version"]
            if version is not None and version != actual:
                raise RuntimeError("Unexpected MCP version")
            with opener.open("http://127.0.0.1:3000/ready",timeout=3):
                print("MCP /health и /ready OK", actual, flush=True)
                return actual
        except (OSError, ValueError, KeyError):
            time.sleep(1)
    raise RuntimeError("MCP health check failed")


def verify_settings(values):
    pid = int(subprocess.check_output(["systemctl","show",SERVER,"-p","MainPID","--value"]))
    entries = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
    for key, value in values.items():
        if f"{key}={value}".encode() not in entries:
            raise RuntimeError(f"MCP setting not applied: {key}")
        print(key, value, flush=True)


def check_services():
    # systemctl is-active with multiple units succeeds if ANY one is active.
    for service in (SERVER, UNIT):
        run("systemctl", "is-active", "--quiet", service)
    gw["ready"]()


def apply(values, *, check_context=False, staged=None, verify_extra=None):
    staged = staged or {}
    run("systemctl", "is-active", "--quiet", SERVER)
    version = ready()
    if version not in ("5.2.0","5.2.2","5.3.0"):
        raise RuntimeError("Check MCP server version before changing its settings")
    config = json.loads(CONFIG.read_bytes())
    target = json.loads(staged[CONFIG]) if CONFIG in staged else config

    def protected(settings):
        dialog = {key: value for key, value in settings["telegram_dialog"].items()
                  if key not in {"max_local_chars", "max_local_mb", "max_local_size"}}
        batch = {key: value for key, value in settings.get("batch_mcp", {}).items()
                 if key not in {"cache_chars", "cache_size_mb", "cache_size"}}
        return {**settings, "telegram_dialog": dialog, "batch_mcp": gw["batch_settings"](batch)}

    if protected(target) != protected(config):
        raise RuntimeError("Unexpected change outside local storage sizes")
    if check_context and version != "5.3.0":
        raise RuntimeError("MCP context deployment requires 5.3.0")
    batch = gw["batch_settings"](target.get("batch_mcp", {}))
    if "RATE_LIMIT_WINDOW" in values and batch["requests_per_minute"] * values["RATE_LIMIT_WINDOW"] >= values["RATE_LIMIT_REQUESTS"] * 60:
        raise ValueError("Leave headroom for other clients when setting requests_per_minute")
    backups = Path(tempfile.mkdtemp(prefix="soc-telegram-mcp-",dir="/root"))
    print("Резервная копия",backups,flush=True)
    old = {}
    folder = gw["GATEWAY"].parent
    for path in (*staged, ENV, CONFIG, gw["GATEWAY"], gw["SECRET"], gw["DIALOG_PROMPT"], gw["DROPIN"],
                 *(folder / (name+".py") for name in
                   ("mcp_results","telegram_commands","telegram_local","telegram_batch","telegram_transport","external_context"))):
        if path in old:
            continue
        if path.resolve() != path or (path.exists() and not path.is_file()):
            raise ValueError(f"Unexpected path {path}")
        if path.exists():
            copy = backups / path.name
            copy.write_bytes(path.read_bytes())
            old[path] = (copy, path.stat())
        else:
            old[path] = None

    def replace(path, data):
        info = old[path][1]
        gw["atomic"](path, data, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid)

    updated = edit(ENV.read_bytes(), values) if values else ENV.read_bytes()
    restart = updated != ENV.read_bytes()
    deploy_started = False
    try:
        if restart:
            # Requires= can stop the gateway when the upstream restarts.
            # Do not let the gateway request its token before MCP is ready.
            print("Останавливаю шлюз на время перезапуска MCP", flush=True)
            run("systemctl", "stop", UNIT)
            replace(ENV, updated)
            run("systemctl", "restart", SERVER)
            ready(version)
        else:
            run("systemctl", "start", UNIT)
        verify_settings(values)
        deploy_started = True
        # Include the prompt and version in this transaction. Restore them BEFORE
        # restarting the previous unit so systemd reloads its original credentials.
        for path, content in staged.items():
            if path.read_bytes() != content:
                replace(path, content)
        gw["deploy"](gateway_stopped=restart)
        if any(path.read_bytes() != content for path, content in staged.items()):
            raise RuntimeError("Deployment file verification failed")
        applied = json.loads(CONFIG.read_bytes())
        if applied != target:
            raise RuntimeError("Deployed configuration differs from the verified settings")
        run(PY, "-B", str(TOOLS/"check-telegram-dialog.py"), "--batch-only",
            *(["--context"] if check_context else []))
        check_services()
        if verify_extra:
            verify_extra()
        if check_context:
            run(PY, "-B", str(TOOLS / "check-mcp-context.py"))
        print("OK. Telegram готов, лимиты LLM сохранены. Версия MCP",version)
    except BaseException:
        print("Проверка не прошла, восстанавливаю резервную копию",backups,file=sys.stderr)
        for path, state in old.items():
            if path != ENV and not deploy_started:
                continue
            if state is None:
                path.unlink(missing_ok=True)
            elif not path.exists() or path.read_bytes() != state[0].read_bytes() or (
                    stat.S_IMODE(path.stat().st_mode) != stat.S_IMODE(state[1].st_mode)):
                replace(path,state[0].read_bytes())
        if deploy_started:
            run("systemctl", "daemon-reload")
        if restart:
            run("systemctl", "restart", SERVER)
            ready(version)
        # An upstream failure before deploy() can already have stopped UNIT.
        run("systemctl", "restart" if deploy_started else "start", UNIT)
        check_services()
        print("Откат проверен. MCP, шлюз и приём команд Telegram работают.", flush=True)
        raise


if __name__ == "__main__":
    import fcntl
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("MAX_TOOL_RESPONSE_CHARS","RATE_LIMIT_REQUESTS","RATE_LIMIT_WINDOW"):
        parser.add_argument("--"+key.lower().replace("_","-"), dest=key, required=True,type=int)
    args = vars(parser.parse_args())
    if min(args.values()) < 1 or args["RATE_LIMIT_WINDOW"] > 86400:
        parser.error("Expected positive settings and a window <= 86400 seconds")
    if os.geteuid() != 0:
        parser.error("Run from an administrator shell")
    with Path("/run/wazuh-ai-blocklist-install.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        apply(args)
