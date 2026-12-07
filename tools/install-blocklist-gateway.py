#!/usr/bin/env python3
"""Install the deny-list routes on the existing Wazuh MCP HTTPS gateway."""
import contextlib
import fcntl
import grp
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile

GATEWAY = Path("/opt/wazuh-mcp-gateway/gateway.py")
SOC_MODULE = Path("/opt/wazuh-ai/active_response.py")
DATA = Path("/mnt/data/wazuh-ai-blocklist")
UNIT_DIR = Path("/etc/systemd/system")
GATEWAY_UNIT = "wazuh-mcp-gateway.service"
PATROL_UNIT = "wazuh-ai-patrol.service"
MAINTENANCE_UNIT = "wazuh-ai-maintenance.service"
GROUP = "wazuh-ai-blocklist"
GATEWAY_SOURCE = """\
from datetime import datetime, timezone

from starlette.responses import JSONResponse, Response

from active_response import ROUTEROS_FETCH_BYTES, STATE, compact_json, publish_view


def blocklist_response(compact=False):
    headers = {"Cache-Control": "no-store"}
    try:
        if not STATE.parent.is_dir():
            raise OSError("Blocklist directory unavailable")
        rows = publish_view(STATE, datetime.now(timezone.utc))
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return JSONResponse({"error": "Blocklist unavailable"}, status_code=503, headers=headers)

    if not compact:
        return JSONResponse(rows, headers=headers)
    body = compact_json(rows)
    if len(body) >= ROUTEROS_FETCH_BYTES:
        return JSONResponse({"error": "Blocklist exceeds RouterOS fetch limit"},
                            status_code=503, headers=headers)
    return Response(body, media_type="application/json", headers=headers)


async def blocklist(_request):
    return blocklist_response()


async def mikrotik_blocklist(_request):
    return blocklist_response(compact=True)
"""
HOOK = """

# SOC blocklist, read-only on the existing HTTPS listener.
from soc_blocklist import blocklist as soc_blocklist
app.add_route("/soc/blocklist", soc_blocklist, methods=["GET"])
"""
MIKROTIK_HOOK = """\
from soc_blocklist import mikrotik_blocklist
app.add_route("/soc/blocklist/mikrotik", mikrotik_blocklist, methods=["GET"])
"""


def run(*args):
    subprocess.run(args, check=True)


def atomic(path, content, mode, uid=0, gid=0):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        staged = Path(stream.name)
        try:
            stream.write(content)
            os.fchown(stream.fileno(), uid, gid)
            os.fchmod(stream.fileno(), mode)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(staged, path)
        finally:
            staged.unlink(missing_ok=True)


def safe(path):
    if path.resolve() != path or (path.exists() and not path.is_file()):
        raise ValueError(f"Unexpected file: {path}")


def install():
    if os.geteuid() != 0:
        raise ValueError("Run as root")
    with Path("/run/wazuh-ai-blocklist-install.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        deploy()


def deploy():
    safe(GATEWAY)
    safe(SOC_MODULE)
    source = GATEWAY.read_text(encoding="utf-8")
    hooks = HOOK + MIKROTIK_HOOK
    if hooks not in source:
        if '"/soc/blocklist/mikrotik"' in source:
            raise ValueError("Conflicting MikroTik blocklist route")
        if HOOK in source:
            source = source.replace(HOOK, hooks, 1)
        else:
            if "app = Starlette(" not in source or '"/mcp"' not in source or '"/soc/blocklist"' in source:
                raise ValueError("Unrecognized gateway source or conflicting route")
            source = source.rstrip() + hooks
    compile(source, str(GATEWAY), "exec")
    compile(GATEWAY_SOURCE, "soc_blocklist.py", "exec")
    if not SOC_MODULE.is_file():
        raise ValueError("Run the SOC update before installing the gateway route")
    runtime = SOC_MODULE.read_bytes()
    runtime_code = compile(runtime, str(SOC_MODULE), "exec")
    if not {"compact_json", "ROUTEROS_FETCH_BYTES"}.issubset(runtime_code.co_names):
        raise ValueError("Update SOC before installing this gateway version")
    run("systemctl", "is-active", "--quiet", GATEWAY_UNIT)
    user = pwd.getpwnam("wazuh-ai")
    try:
        group = grp.getgrnam(GROUP)
    except KeyError:
        run("groupadd", "--system", GROUP)
        group = grp.getgrnam(GROUP)

    gateway_dropin = UNIT_DIR / (GATEWAY_UNIT + ".d") / "60-soc-blocklist.conf"
    writer_units = (PATROL_UNIT, MAINTENANCE_UNIT)
    writable = f"[Service]\nReadWritePaths={DATA}\n".encode()
    edits = {
        GATEWAY.parent / "soc_blocklist.py": GATEWAY_SOURCE.encode(),
        GATEWAY.parent / "active_response.py": runtime,
        gateway_dropin: (
            f"[Service]\nSupplementaryGroups={GROUP}\n"
            f"ReadOnlyPaths={DATA}\n"
        ).encode(),
        **{UNIT_DIR / (unit + ".d") / "60-soc-blocklist.conf": writable for unit in writer_units},
        GATEWAY: source.encode(),
    }
    for path in edits:
        safe(path)
    if DATA.is_symlink() or (DATA.exists() and not DATA.is_dir()):
        raise ValueError(f"Unexpected directory: {DATA}")
    if DATA.exists():
        info = DATA.stat()
        if info.st_uid != user.pw_uid or info.st_gid != group.gr_gid or stat.S_IMODE(info.st_mode) != 0o2750:
            raise ValueError(f"Unexpected permissions on {DATA}")
    else:
        DATA.mkdir(mode=0o750)
        os.chown(DATA, user.pw_uid, group.gr_gid)
        DATA.chmod(0o2750)

    changes = {p: data for p, data in edits.items() if not p.exists() or p.read_bytes() != data}
    if not changes:
        print("GET /soc/blocklist and /soc/blocklist/mikrotik are already installed")
        return
    backup = Path(tempfile.mkdtemp(prefix="wazuh-blocklist-gateway-", dir="/root"))
    print(f"Backup: {backup}", flush=True)

    def rollback(path, old, mode, uid, gid):
        if old is None:
            path.unlink(missing_ok=True)
        else:
            atomic(path, old.read_bytes(), mode, uid, gid)

    def reload_previous():
        run("systemctl", "daemon-reload")
        if restart_started:
            run("systemctl", "restart", GATEWAY_UNIT)

    restart_started = False
    with contextlib.ExitStack() as undo:
        undo.callback(reload_previous)
        for i, (path, data) in enumerate(changes.items()):
            path.parent.mkdir(mode=0o755, exist_ok=True)
            st = path.stat() if path.exists() else None
            mode, uid, gid = (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid) if st else (0o644, 0, 0)
            old = backup / f"{i}-{path.parent.name}-{path.name}" if st else None
            if old:
                old.write_bytes(path.read_bytes())
            undo.callback(rollback, path, old, mode, uid, gid)
            atomic(path, data, mode, uid, gid)
        run("systemd-analyze", "verify", GATEWAY_UNIT, *writer_units)
        run("systemctl", "daemon-reload")
        restart_started = True
        run("systemctl", "restart", GATEWAY_UNIT)
        run("systemctl", "is-active", "--quiet", GATEWAY_UNIT)
        undo.pop_all()
    print("GET /soc/blocklist and /soc/blocklist/mikrotik installed (no token required)")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        install()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"ERROR: {error}")
