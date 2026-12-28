#!/usr/bin/env python3
"""Install the current SOC checkout on a prepared Linux host with Wazuh and MCP."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

REPO = Path(__file__).resolve().parent
TREE = REPO / "rootfs"
APP = Path("/opt/wazuh-ai")
CONF = Path("/etc/wazuh-ai")
CLI = Path("/opt/wazuh-scripts/wazuh-ai-soc")
BIN = Path("/usr/local/bin/wazuh-ai-soc")
DATA = Path("/mnt/data/wazuh-ai")
UNITS = Path("/etc/systemd/system")
PYTHON = "/opt/wazuh-mcp/venv/bin/python"
TIMED = ("patrol", "daily", "weekly", "vulnerability", "maintenance")
MODES = (*TIMED, "check", "vulnerability-feeds")
CREDENTIALS = ("indexer_user", "indexer_password", "mcp_api_key", "openai_api_key", "telegram_token")
CONNECTION_SETTINGS = ("indexer_url", "mcp_url", "mcp_auth_url", "telegram_chat")


def payload():
    files = [APP / (n + ".py") for n in
             ("soc", "analyst", "external_context", "mcp_results", "mcp_context", "daily_audit", "reporting", "rich_reporting", "rich_preview", "telegram_format",
              "known_activity", "notification_editor", "active_response", "respond_event", "fast_response", "auth_correlation",
              "patrol_notifications", "patrol_evidence", "vulnerability_events", "vulnerability_feeds", "windows_msrc", "package_advisories")]
    files.extend([CLI, CONF / "external-context.json", CONF / "external-context-mapping.json",
                  CONF / "config.json", CONF / "CONFIG.md", CONF / "policies.json", CONF / "active-response.json",
                  CONF / "vulnerability-feeds.json", CONF / "feed-ca/bdu.pem"])
    files.extend(CONF / "prompts" / (n + ".txt") for n in
                 ("system", *TIMED[:4], "briefing-nps", "briefing-groups", "active-response",
                  "fast-response", "patrol-active-response", "block-history"))
    files.extend(CONF / "known-activity" / n for n in
                 ("activesync.json", "zabbix-dashboard-refresh.json", "zabbix-jsrpc.json", "cryptopto.json",
                  "README.md", "examples.json.example", "template.json.example", "temporary-smartcard.json.example"))
    files.extend(UNITS / ("wazuh-ai-" + n + ".service") for n in MODES)
    files.extend(UNITS / ("wazuh-ai-" + n + ".timer") for n in (*TIMED, "vulnerability-feeds"))
    result = {p: (TREE / p.relative_to("/")).read_bytes() for p in files}
    version = (REPO / "VERSION").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", version):
        raise ValueError("Invalid project VERSION")
    result[APP / "VERSION"] = (version + "\n").encode("ascii")
    for path, data in result.items():
        if path.suffix == ".py":
            compile(data, str(path), "exec")
        elif path.suffix in (".json", ".example"):
            json.loads(data)
    return result


def load_credentials(path):
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ValueError("Credentials must be a root-owned regular file with mode 0600 or 0400")
        data = stream.read()
    obj = json.loads(data)
    for name in CREDENTIALS:
        value = obj.get(name)
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Configure credential field " + name)
    return obj


def configure(files, credentials, config_path):
    path = CONF / "config.json"
    cfg = json.loads(files[path])
    if config_path:
        overrides = json.loads(config_path.read_bytes())
        if not isinstance(overrides, dict) or set(overrides) - cfg.keys():
            raise ValueError("Unexpected installation config fields")
        cfg.update(overrides)
    if cfg["credentials_file"] != "credentials.json" or cfg["data_directory"] != str(DATA):
        raise ValueError("Fresh installer requires standard credential and data locations")
    for key in CONNECTION_SETTINGS:
        value = cfg[key]
        if not (isinstance(value, str) and value.strip() or key == "telegram_chat" and type(value) is int):
            raise ValueError("Configure " + key + " in config.json")
    files[path] = (json.dumps(cfg, ensure_ascii=False, indent=2) + "\n").encode()
    secrets = {key: credentials[key] for key in CREDENTIALS}
    if credentials.get("external_context_token"):
        secrets["external_context_token"] = credentials["external_context_token"]
    return json.dumps(secrets, indent=2).encode()


def preflight(files):
    for path in (APP, CONF, DATA, CLI, BIN, *files):
        if path.is_symlink() or path.exists():
            raise ValueError(f"Existing SOC path: {path}. Use a clean target for installation.")
        if path.parent.resolve() != path.parent:
            raise ValueError(f"Unexpected symlink in {path.parent}")
    if not DATA.parent.is_dir():
        raise ValueError("Prepare /mnt/data before installation")
    for unit in (p.name for p in files if p.parent == UNITS):
        result = subprocess.run(["systemctl", "show", unit, "-p", "LoadState", "--value"],
                                stdout=subprocess.PIPE, text=True)
        if result.returncode not in (0, 4) or result.stdout.strip() != "not-found":
            raise ValueError("Conflicting systemd unit: " + unit)
    subprocess.run([PYTHON, "-B", "-c",
                    "from openai import AsyncOpenAI; from mcp.client.streamable_http import streamablehttp_client; "
                    "import httpx; from zoneinfo import ZoneInfo; ZoneInfo('Europe/Moscow')"], check=True)
    subprocess.run(["bash", "-n"], input=files[CLI], check=True)
    subprocess.run(["/usr/bin/python3", "-B", str(TREE / APP.relative_to("/") / "vulnerability_feeds.py"),
                    "validate", "--config", str(TREE / CONF.relative_to("/") / "vulnerability-feeds.json")],
                   check=True)
    subprocess.run(["/usr/bin/python3", "-B", "-c",
                    "import ssl,sys; ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cafile=sys.argv[1])",
                    str(TREE / CONF.relative_to("/") / "feed-ca/bdu.pem")], check=True)
    subprocess.run([PYTHON, "-B", str(TREE / APP.relative_to("/") / "known_activity.py"), "self-test"], check=True)


def deploy(files, creds, uid, gid, undo):
    def directory(path, mode, owner, group):
        if path.is_dir():
            return
        path.mkdir(mode=mode)
        undo.callback(path.rmdir)
        os.chown(path, owner, group)
        path.chmod(mode)

    directory(CLI.parent, 0o755, 0, 0)
    directory(BIN.parent, 0o755, 0, 0)
    directory(APP, 0o755, 0, 0)
    directory(CONF, 0o750, 0, gid)
    for path in (CONF / "prompts", CONF / "known-activity", CONF / "feed-ca"):
        directory(path, 0o750, 0, gid)
    for path in (DATA, DATA / "state", DATA / "reports",
                 *(DATA / "reports" / m for m in TIMED[:4])):
        directory(path, 0o700, uid, gid)
    for path, data in {**files, CONF / "credentials.json": creds, DATA / "state/soc.lock": b""}.items():
        mode, owner, group = 0o644, 0, 0
        if path == CLI:
            mode = 0o755
        elif path == CONF / "credentials.json":
            mode = 0o600
        elif CONF in path.parents:
            mode, group = 0o640, gid
        elif DATA in path.parents:
            mode, owner, group = 0o600, uid, gid
        with path.open("xb") as stream:
            undo.callback(path.unlink)
            stream.write(data)
        os.chown(path, owner, group)
        path.chmod(mode)
    BIN.symlink_to(CLI)
    undo.callback(BIN.unlink)


def main():
    import fcntl
    import grp
    import pwd
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credentials", required=True, type=Path)
    parser.add_argument("--config", type=Path, help="Local config.json template or overrides")
    parser.add_argument("--check", action="store_true", help="Preflight only")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise ValueError("Run as root")
    os.umask(0o077)
    with open("/run/wazuh-ai-soc-install.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        grp.getgrnam("wazuh-mcp-runtime")
        creds = load_credentials(args.credentials)
        files = payload()
        creds = configure(files, creds, args.config)
        preflight(files)
        if args.check:
            print("Fresh-install preflight OK")
            return
        try:
            user = pwd.getpwnam("wazuh-ai")
        except KeyError:
            subprocess.run(["useradd", "--system", "--user-group", "--no-create-home",
                            "--home-dir", str(DATA), "--shell", "/usr/sbin/nologin", "wazuh-ai"], check=True)
            user = pwd.getpwnam("wazuh-ai")
        gid = grp.getgrnam("wazuh-ai").gr_gid
        if not user.pw_uid or not gid or user.pw_gid != gid:
            raise ValueError("Expected dedicated wazuh-ai user and primary group")
        with contextlib.ExitStack() as undo:
            undo.callback(subprocess.run, ["systemctl", "daemon-reload"], check=True)
            deploy(files, creds, user.pw_uid, gid, undo)
            subprocess.run(["systemctl", "daemon-reload"], check=True)
            subprocess.run(["systemd-run", "--quiet", "--wait", "--pipe", "--collect",
                            "-p", "User=wazuh-ai", "-p", "Group=wazuh-ai",
                            "-p", "SupplementaryGroups=wazuh-mcp-runtime",
                            "-p", "WorkingDirectory=" + str(APP),
                            "-p", "LoadCredential=credentials.json:" + str(CONF / "credentials.json"),
                            PYTHON, "-B", "-c",  "import soc, known_activity, package_advisories; known_activity.profiles(); "
                            f"assert soc.VERSION == {files[APP / 'VERSION'].decode().strip()!r}; "
                            "assert soc.STATE.is_dir()"], check=True)
            subprocess.run([str(BIN), "version"], check=True)
            undo.pop_all()
    version = files[APP / "VERSION"].decode().strip()
    print(f"SOC {version} installed. Enable the supplied schedules with: wazuh-ai-soc enable")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"ERROR: {error}")
