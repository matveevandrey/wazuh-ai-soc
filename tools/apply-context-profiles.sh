#!/bin/bash
# Apply the selected profiles to an existing SOC and audit their coverage.
set -euo pipefail
umask 077
[[ $(id -u) == 0 ]] || { echo "Run as root" >&2; exit 1; }
case "${1:-}" in
    "") selection=default ;;
    --jsrpc-only) selection=zabbix-jsrpc ;;
    *) echo "Usage: $0 [--jsrpc-only]" >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || { echo "Usage: $0 [--jsrpc-only]" >&2; exit 2; }
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
python=/opt/wazuh-mcp/venv/bin/python
cli=/opt/wazuh-scripts/wazuh-ai-soc
[[ $("$cli" version) == "Wazuh AI SOC 1.4.0" ]] || { echo "Expected SOC 1.4.0" >&2; exit 1; }

"$python" -B - "$repo/rootfs/etc/wazuh-ai/known-activity" "$selection" <<'PY'
import fcntl
import grp
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
sys.path.insert(0, "/opt/wazuh-ai")
import known_activity as ka

source = Path(sys.argv[1])
dest = ka.PROFILES
cfg = json.loads((ka.CONF / "config.json").read_bytes())
names = {"activesync.json":"sogo-activesync", "zabbix-dashboard-refresh.json":"zabbix-dashboard-refresh"}
if sys.argv[2] == "zabbix-jsrpc":
    names = {"zabbix-jsrpc.json":"zabbix-jsrpc"}
with (Path(cfg["data_directory"]) / "state/soc.lock").open("r+") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        for path in dest.glob("*.json"):
            shutil.copyfile(path, stage / path.name)
        changed = []
        for name, pid in names.items():
            path = dest / name
            if path.is_symlink():
                sys.exit("Unexpected symlink: " + name)
            if path.exists() and json.loads(path.read_bytes()).get("id") != pid:
                sys.exit("Existing profile has a different id: " + name)
            shutil.copyfile(source / name, stage / name)
            if not path.exists() or path.read_bytes() != (stage / name).read_bytes():
                changed.append(name)
        validated = ka.profiles(stage)
        for pid in names.values():
            p = validated[pid]
            assert p["enabled"] is True and p["action"] == "context_only"
        if changed:
            backup = Path(tempfile.mkdtemp(prefix="wazuh-ai-profiles-", dir="/root"))
            previous = {}
            for name in changed:
                path = dest / name
                if path.exists():
                    st = path.stat()
                    shutil.copy2(path, backup / name)
                    previous[name] = (st.st_mode & 0o7777, st.st_uid, st.st_gid)
            print("Backup:", backup, flush=True)
            written = []
            try:
                for name in changed:
                    written.append(name)
                    ka.atomic(dest / name, (stage / name).read_bytes(), 0o640, 0,
                              grp.getgrnam("wazuh-ai").gr_gid)
                ka.profiles(dest)
            except BaseException:
                for name in reversed(written):
                    if name in previous:
                        ka.atomic(dest / name, (backup / name).read_bytes(), *previous[name])
                    else:
                        (dest / name).unlink(missing_ok=True)
                raise
        else:
            print("Selected profiles already current")
PY

"$cli" policies validate
"$cli" policies list
systemd-run --quiet --wait --pipe --collect \
    -p User=wazuh-ai -p Group=wazuh-ai -p SupplementaryGroups=wazuh-mcp-runtime \
    -p WorkingDirectory=/opt/wazuh-ai -p ProtectSystem=strict -p NoNewPrivileges=true \
    -p LoadCredential=credentials.json:/etc/wazuh-ai/credentials.json \
    "$python" -u -B - "$selection" <<'PY'
import sys
from collections import Counter
from datetime import timedelta
import soc
import known_activity as ka

loaded = ka.profiles()
keys = ("sogo-activesync", "zabbix-dashboard-refresh")
filters = [{"term":{"rule.id":"31533"}}]
if sys.argv[1] == "zabbix-jsrpc":
    keys = ("zabbix-jsrpc",)
    filters.append({"terms":{"agent.name":loaded[keys[0]]["match"]["agent_names"]}})
ps = {k:loaded[k] for k in keys}
special = set(map(str,soc.CFG["special_rule_ids"])) | {"40112"}
end = soc.utcnow()
start = end - timedelta(hours=24)
print(f"Rule 31533 | {soc.stamp(start)} — {soc.stamp(end)} (конец исключён)")
counts = Counter()
with soc.index_client() as client:
    left = start
    while left < end:
        right = min(end, left + timedelta(minutes=15))
        window = ka.Window(soc, client, left, right, ps, {})
        docs = ka.documents(client, soc.ALERT_INDEX, [
            soc.time_filter(left, right), *filters])
        for uid, event in docs.items():
            matches = tuple(k for k,p in ps.items() if ka.matches(p, event, special)
                            and window.within_limit(p, uid, ka.instant(event["timestamp"])))
            counts[matches] += 1
        left = right
total = sum(counts.values())
if sys.argv[1] == "zabbix-jsrpc":
    print("Агент Zabbix:", ", ".join(ps["zabbix-jsrpc"]["match"]["agent_names"]))
    print("Алертов Rule 31533 на агенте:", total)
    print("Совпало с zabbix-jsrpc (context_only):", total-counts[()])
    print("Вне профиля:", counts[()])
    sys.exit(0)
print("Всего алертов:", total)
for k in ps:
    print(k, "(context_only):", sum(n for group,n in counts.items() if k in group))
print("Совпало хотя бы с одним:", total-counts[()])
print("Совпало с обоими:", sum(n for group,n in counts.items() if len(group)==2))
print("Вне этих двух профилей:", counts[()])
PY
