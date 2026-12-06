#!/bin/bash
# Read-only diagnostics. Never print credentials or arbitrary service log lines.
set -eu
hours=${1:-48}
[[ $hours =~ ^[1-9][0-9]{0,2}$ ]] || { echo "Usage: $0 [hours: 1..999]"; exit 2; }
echo '=== Версия и настройки уведомлений ==='
/opt/wazuh-scripts/wazuh-ai-soc version
python3 - <<'PY'
import json
from pathlib import Path
cfg = json.loads(Path("/etc/wazuh-ai/config.json").read_text())
for name in ("critical_level", "level12_threshold", "level10_threshold", "special_rule_ids",
             "failed_auth_threshold", "patrol_interval_minutes", "patrol_overlap_minutes",
             "deduplication_minutes"):
    print(name, cfg.get(name))
policy = json.loads(Path("/etc/wazuh-ai/policies.json").read_text())
for key in ("excluded_agent_ids", "excluded_rule_ids", "excluded_agent_rule_pairs"):
    print(key, policy.get(key))
for name in ("enabled", "patrol", "daily", "weekly", "vulnerability", "rich_enabled"):
    print("telegram_" + name, cfg.get("telegram_" + name))
base = Path(cfg["data_directory"])
for mode in ("patrol", "daily", "weekly", "vulnerability"):
    files = sorted((base / "reports" / mode).glob("*.md"))
    print("Последний отчёт", mode, files[-1].name if files else "—")
PY
echo '=== Таймеры и последний результат служб ==='
for mode in patrol daily weekly vulnerability; do
    echo "--- $mode ---"
    systemctl show "wazuh-ai-$mode.timer" -p ActiveState -p UnitFileState -p LastTriggerUSec -p NextElapseUSecRealtime
    systemctl show "wazuh-ai-$mode.service" -p Result -p ExecMainStatus -p ExecMainExitTimestamp
done
echo "=== События SOC за $hours ч (не более 60 последних) ==="
journalctl -u wazuh-ai-patrol.service -u wazuh-ai-daily.service -u wazuh-ai-weekly.service \
    -u wazuh-ai-vulnerability.service --since "$hours hours ago" --no-pager -o short-iso |
    grep -E 'SOC mode started:|Waiting for SOC lock:|Patrol window:|Patrol candidates=|No new suspicious activity|Report saved:|Telegram disabled mode=|Telegram delivery (failed|complete) mode=|SOC failed:|Failed at step|Failed with result|Daily report already exists' |
    tail -n 60
