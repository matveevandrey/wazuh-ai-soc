#!/usr/bin/env python3
"""Add the deny-list route to the existing Wazuh MCP HTTPS gateway."""
import contextlib
import fcntl
import grp
import os
from pathlib import Path
import pwd
import secrets
import stat
import subprocess
import sys
import tempfile

GATEWAY = Path("/opt/wazuh-mcp-gateway/gateway.py")
SOC_MODULE = Path("/opt/wazuh-ai/active_response.py")
DATA = Path("/mnt/data/wazuh-ai-blocklist")
TOKEN = Path("/etc/wazuh-mcp/blocklist-token")
UNIT_DIR = Path("/etc/systemd/system")
GATEWAY_UNIT = "wazuh-mcp-gateway.service"
PATROL_UNIT = "wazuh-ai-patrol.service"
GROUP = "wazuh-ai-blocklist"
GATEWAY_SOURCE = 'from datetime import datetime, timezone\nfrom pathlib import Path\nimport hmac\nimport os\n\nfrom starlette.responses import JSONResponse\n\nfrom active_response import publish_view, STATE\n\n\nasync def blocklist(request):\n    headers = {"Cache-Control": "no-store"}\n    token = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "blocklist-token").read_text().strip()\n    provided = request.headers.get("authorization", "")\n    if not token or not hmac.compare_digest(provided.encode(), ("Bearer " + token).encode()):\n        return JSONResponse({"error": "Unauthorized"}, status_code=401, headers=headers)\n    try:\n        if not STATE.parent.is_dir():\n            raise OSError("Blocklist directory unavailable")\n        rows = publish_view(STATE, datetime.now(timezone.utc))\n    except (OSError, ValueError, TypeError, KeyError, AttributeError):\n        return JSONResponse({"error": "Blocklist unavailable"}, status_code=503, headers=headers)\n    return JSONResponse(rows, headers=headers)\n'
HOOK = """

# SOC blocklist, read-only on the existing HTTPS listener.
from soc_blocklist import blocklist as soc_blocklist
app.add_route("/soc/blocklist", soc_blocklist, methods=["GET"])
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
    safe(TOKEN)
    source = GATEWAY.read_text(encoding="utf-8")
    if HOOK not in source:
        if "app = Starlette(" not in source or '"/mcp"' not in source or '"/soc/blocklist"' in source:
            raise ValueError("Unrecognized gateway source or conflicting route")
        source = source.rstrip() + HOOK
    compile(source, str(GATEWAY), "exec")
    compile(GATEWAY_SOURCE, "soc_blocklist.py", "exec")
    if not SOC_MODULE.is_file():
        raise ValueError("Run the SOC update before installing the gateway route")
    compile(SOC_MODULE.read_bytes(), str(SOC_MODULE), "exec")
    run("systemctl", "is-active", "--quiet", GATEWAY_UNIT)
    user = pwd.getpwnam("wazuh-ai")
    try:
        group = grp.getgrnam(GROUP)
    except KeyError:
        run("groupadd", "--system", GROUP)
        group = grp.getgrnam(GROUP)

    gateway_dropin = UNIT_DIR / (GATEWAY_UNIT + ".d") / "60-soc-blocklist.conf"
    patrol_dropin = UNIT_DIR / (PATROL_UNIT + ".d") / "60-soc-blocklist.conf"
    edits = {
        GATEWAY.parent / "soc_blocklist.py": GATEWAY_SOURCE.encode(),
        GATEWAY.parent / "active_response.py": SOC_MODULE.read_bytes(),
        gateway_dropin: (
            f"[Service]\nSupplementaryGroups={GROUP}\n"
            f"LoadCredential=blocklist-token:{TOKEN}\nReadOnlyPaths={DATA}\n"
        ).encode(),
        patrol_dropin: f"[Service]\nReadWritePaths={DATA}\n".encode(),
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

    if TOKEN.exists():
        info = TOKEN.stat()
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077:
            raise ValueError("Blocklist token must be root-only")
    created_token = not TOKEN.exists()
    changes = {p: data for p, data in edits.items() if not p.exists() or p.read_bytes() != data}
    if not changes and not created_token:
        print(f"Gateway route already installed. Router credential file: {TOKEN}")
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
        if created_token:
            atomic(TOKEN, (secrets.token_urlsafe(32) + "\n").encode(), 0o600)
            undo.callback(TOKEN.unlink, missing_ok=True)
        for i, (path, data) in enumerate(changes.items()):
            path.parent.mkdir(mode=0o755, exist_ok=True)
            st = path.stat() if path.exists() else None
            mode, uid, gid = (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid) if st else (0o644, 0, 0)
            old = backup / f"{i}-{path.parent.name}-{path.name}" if st else None
            if old:
                old.write_bytes(path.read_bytes())
            undo.callback(rollback, path, old, mode, uid, gid)
            atomic(path, data, mode, uid, gid)
        run("systemd-analyze", "verify", GATEWAY_UNIT, PATROL_UNIT)
        run("systemctl", "daemon-reload")
        restart_started = True
        run("systemctl", "restart", GATEWAY_UNIT)
        run("systemctl", "is-active", "--quiet", GATEWAY_UNIT)
        undo.pop_all()
    print(f"GET /soc/blocklist installed. Router credential file: {TOKEN}")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        install()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"ERROR: {error}")
