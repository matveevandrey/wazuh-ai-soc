"""Handle one local Wazuh Integrator alert on standard input."""

import argparse
import asyncio
import ipaddress
import json
import re
import sys
from datetime import datetime, timedelta, timezone

from active_response import (
    STATE, commit_proposals, expires, load_config, load_state, public_ipv4,
    request_decisions, utc,
)

MAX_ALERT_BYTES = 262144
MAX_EVENT_AGE = timedelta(minutes=10)


def candidate(soc, event, config, networks, now, *, known_profiles=None):
    from known_activity import field, matches, profiles

    if not isinstance(event, dict):
        raise ValueError("Expected one Wazuh alert object")
    from vulnerability_events import is_inventory
    if is_inventory(event):
        return "vulnerability_inventory", {}
    level = field(event, "rule.level")
    if level not in {"12", "13", "14", "15"}:
        return "outside_levels", {}
    agent = str(field(event, "agent.id"))
    rule = str(field(event, "rule.id"))
    alert_id = field(event, "id")
    timestamp = field(event, "timestamp")
    if (not re.fullmatch(r"[0-9]{3,8}", agent) or not re.fullmatch(r"[0-9]+", rule)
            or not isinstance(alert_id, str) or not re.fullmatch(r"[0-9]+\.[0-9]+", alert_id)
            or not isinstance(timestamp, str)):
        raise ValueError("Missing or invalid Wazuh alert identity")
    age = now - utc(timestamp)
    if not -timedelta(seconds=30) <= age <= MAX_EVENT_AGE:
        return "outside_event_age", {}
    ip = public_ipv4(field(event, "data.srcip"))
    if not ip or any(ipaddress.IPv4Address(ip) in network for network in networks):
        return "excluded_source", {}
    trusted = config["trusted_sources"]
    if trusted and rule not in trusted.get(agent, []):
        return "untrusted_source", {}
    special = set(map(str, soc.CFG["special_rule_ids"]))
    if known_profiles is None:
        known_profiles = profiles().values()
    if any(matches(profile, event, special) for profile in known_profiles):
        return "known_activity", {}

    def cleaned(path, limit, fallback=""):
        value = field(event, path)
        return soc.clean_report(value)[:limit] if isinstance(value, str) else fallback

    path = cleaned("data.url", 1000).split("?", 1)[0][:256]
    log = cleaned("full_log", 8192)
    log = re.sub(r"(?i)\b(?:authorization|cookie|set-cookie)\s*:[^\r\n]*",
                 "[REDACTED]", log)
    log = re.sub(r"\?[^\s\"']*", "?[REDACTED]", log)
    return "eligible", {ip: {alert_id: {
        "alert_id": alert_id,
        "timestamp": timestamp,
        "agent_id": agent,
        "rule_id": rule,
        "agent_name": cleaned("agent.name", 160, agent),
        "summary": cleaned("rule.description", 240),
        "request_path": path,
        "decoder": cleaned("decoder.name", 120),
        "http_method": cleaned("data.protocol", 24),
        "http_status": cleaned("data.id", 8),
        "wazuh_log_excerpt": log[:1200],
    }}}


def respond(soc, event, verify_only=False):
    now = datetime.now(timezone.utc)
    config, timeouts, networks = load_config(soc.CONF / "active-response.json")
    status, groups = candidate(soc, event, config, networks, now)
    if verify_only:
        return {"status": status, "verified_only": True, "published": 0}
    if not config["enabled"]:
        return {"status": "disabled", "published": 0}
    if not groups:
        return {"status": status, "published": 0}
    ip, alerts = next(iter(groups.items()))
    alert_id = next(iter(alerts))
    for row in load_state(STATE):
        if row["ip"] == ip and expires(row) > now:
            return {"status": "already_active", "published": 0}
        if alert_id in row["alert_ids"]:
            return {"status": "duplicate_alert", "published": 0}
    prompt = (soc.CONF / "prompts/active-response.txt").read_text(encoding="utf-8")
    prompt += (
        "\nРежим срочной проверки одного алерта Wazuh. Публикуй адрес только при убедительных "
        "признаках внешней попытки и достоверном источнике. Если на входе лишь название "
        "сигнатуры или недостаточно данных о запросе, верни []."
    )
    proposals, exposed = asyncio.run(request_decisions(soc, prompt, groups, timeouts))
    results, added = commit_proposals(proposals, exposed, timeouts, config, soc.clean_report)
    status = "published" if added else (results[0]["status"] if results else "no_action")
    return {"status": status, "published": added, "alert_id": alert_id, "rule_id": alerts[alert_id]["rule_id"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-only", action="store_true", help="Validate input without model calls or writes")
    args = parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(MAX_ALERT_BYTES + 1)
        if len(raw) > MAX_ALERT_BYTES:
            raise ValueError("Wazuh alert exceeds input limit")
        event = json.loads(raw)
        import soc

        result = respond(soc, event, verify_only=args.verify_only)
        alert_id = event.get("id")
        if isinstance(alert_id, str) and re.fullmatch(r"[0-9]+\.[0-9]+", alert_id):
            result.setdefault("alert_id", alert_id)
        soc.LOG.info("Respond event %s", json.dumps(result, sort_keys=True))
    except Exception as error:
        print("Respond event failed: " + type(error).__name__, file=sys.stderr)
        return 1
    print(json.dumps(result), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
