"""Temporary IPv4 deny-list decisions for the existing SOC patrol."""
import ipaddress
import json
import math
import os
import re
import tempfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

STATE = Path("/mnt/data/wazuh-ai-blocklist/active.json")
TIME = re.compile(r"([1-9]\d{0,4})([smh])", re.ASCII)


def public_ipv4(value):
    if not isinstance(value, str):
        return None
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return None
    return str(ip) if ip.is_global and not ip.is_multicast and not ip.is_reserved else None


def load_config(path):
    cfg = json.loads(path.read_bytes())
    if type(cfg["enabled"]) is not bool:
        raise ValueError("Invalid active-response enabled flag")
    timeouts = {}
    for value in cfg["allowed_timeouts"]:
        match = TIME.fullmatch(value)
        if not match:
            raise ValueError("Invalid timeout")
        secs = int(match[1]) * {"s": 1, "m": 60, "h": 3600}[match[2]]
        if secs > 86400:
            raise ValueError("Timeout exceeds 24 hours")
        timeouts[value] = secs
    if not timeouts or cfg["max_initial_timeout"] not in timeouts:
        raise ValueError("Set allowed_timeouts and max_initial_timeout")
    if cfg["enabled"] and not cfg["trusted_sources"]:
        raise ValueError("Active response requires trusted_sources")
    networks = []
    for item in cfg["allowlist"]:
        item = ipaddress.IPv4Network(item["address"], strict=True)
        if item.prefixlen < 1:
            raise ValueError("Allowlist prefix length must be 1–32")
        networks.append(item)
    for agent, rules in cfg["trusted_sources"].items():
        if not re.fullmatch(r"[0-9]{3,8}", agent) or not isinstance(rules, list) or not rules:
            raise ValueError("trusted_sources maps Wazuh agent IDs to rule IDs")
        if not all(isinstance(rule, str) and re.fullmatch(r"[0-9]+", rule) for rule in rules):
            raise ValueError("Invalid trusted rule ID")
    for field, cap in (("max_new_per_patrol", 20), ("max_active", 1000), ("max_alert_age_minutes", 120)):
        if type(cfg[field]) is not int or not 1 <= cfg[field] <= cap:
            raise ValueError(f"Invalid {field}")
    return cfg, timeouts, networks


def utc(value):
    value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("Timestamp must have a timezone")
    return value.astimezone(timezone.utc)


def expires(row):
    seconds = row["duration_seconds"]
    if type(seconds) is not int or not 1 <= seconds <= 86400:
        raise ValueError("Invalid stored duration")
    return utc(row["created_at"]) + timedelta(seconds=seconds)


def load_state(path):
    if not path.exists():
        return []
    entries = json.loads(path.read_bytes())
    if not isinstance(entries, list):
        raise ValueError("Invalid active-response state")
    for row in entries:
        if not public_ipv4(row["ip"]) or not isinstance(row["alert_ids"], list):
            raise ValueError("Invalid stored block")
        expires(row)
    return entries


def publish_view(path, now):
    result = []
    for row in load_state(path):
        remaining = math.floor((expires(row) - now).total_seconds())
        if remaining > 0:
            exposed = {key: row[key] for key in
                       ("ip", "created_at", "agent_id", "agent_name", "rule_id", "alert_id", "reason")}
            result.append(dict(exposed, timeout=f"{remaining}s"))
    return result


def write_state(path, entries):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        staging = Path(temp.name)
        try:
            temp.write((json.dumps(entries, ensure_ascii=False, indent=2) + "\n").encode())
            os.fchmod(temp.fileno(), 0o640)
            temp.flush()
            os.fsync(temp.fileno())
            os.replace(staging, path)
        finally:
            staging.unlink(missing_ok=True)


def collect(soc, context, cfg, networks, now):
    from known_activity import documents, field, matches, profiles
    lower = max(utc(context["start"]), now - timedelta(minutes=cfg["max_alert_age_minutes"]))
    upper = min(utc(context["end"]), now)
    if lower >= upper:
        return {}
    scopes = {
        (str(row["agent_id"]), str(row["rule_id"])) for row in context["candidates"]
        if str(row["rule_id"]) in cfg["trusted_sources"].get(str(row["agent_id"]), [])
    }
    groups = defaultdict(dict)
    if not scopes:
        return {}
    known_profiles = profiles().values()
    special = set(map(str, soc.CFG["special_rule_ids"]))
    with soc.index_client() as client:
        for agent, rule in sorted(scopes):
            docs = documents(client, soc.ALERT_INDEX, [
                soc.time_filter(lower, upper), {"term": {"agent.id": agent}},
                {"term": {"rule.id": rule}}, {"exists": {"field": "data.srcip"}}
            ])
            for row in docs.values():
                # Known activity is insufficient evidence for a shared firewall action.
                if any(matches(profile, row, special) for profile in known_profiles):
                    continue
                ip = public_ipv4(field(row, "data.srcip"))
                aid = field(row, "id")
                at = field(row, "timestamp")
                if not ip or not aid or not at or any(ipaddress.IPv4Address(ip) in net for net in networks):
                    continue
                groups[ip][aid] = dict(
                    alert_id=aid, timestamp=at, agent_id=agent, rule_id=rule,
                    agent_name=field(row, "agent.name") or agent,
                    summary=soc.clean_report(field(row, "rule.description") or "")[:160],
                    request_path=soc.clean_report((field(row, "data.url") or "").split("?", 1)[0])[:160]
                )
    return {ip: rows for ip, rows in groups.items()
            if len({utc(row["timestamp"]) for row in rows.values()}) >= 2}


def apply_proposals(proposals, groups, timeouts, cfg, entries, now, clean):
    if not isinstance(proposals, list):
        raise ValueError("Expected an array of reactions")
    recent = [row for row in entries if expires(row) > now - timedelta(days=1)]
    history = [row for row in entries if expires(row) > now - timedelta(days=15)]
    active = {row["ip"] for row in recent if expires(row) > now}
    seen = {alert for row in recent for alert in row["alert_ids"]}
    previous = {}
    for row in recent:
        ip = row["ip"]
        previous[ip] = max(previous.get(ip, expires(row)), expires(row))
    results = []
    added = 0
    for proposal in proposals[:20]:
        if not isinstance(proposal, dict) or set(proposal) != {"ip", "timeout", "alert_ids", "reason"}:
            continue
        ip = public_ipv4(proposal["ip"])
        timeout = proposal["timeout"]
        ids = proposal["alert_ids"]
        reason = proposal["reason"]
        if not ip or ip not in groups or not isinstance(timeout, str) or timeout not in timeouts:
            continue
        if not isinstance(ids, list) or not 2 <= len(ids) <= 5 or not all(isinstance(i, str) for i in ids):
            continue
        if not isinstance(reason, str) or not reason.strip() or len(set(ids)) != len(ids):
            continue
        rows = groups[ip]
        if not all(i in rows for i in ids) or len({utc(rows[i]["timestamp"]) for i in ids}) < 2:
            continue
        row = rows[ids[-1]]
        safe_reason = " ".join(clean(reason).split())[:240]
        if not safe_reason:
            continue
        result = dict(ip=ip, timeout=timeout, agent_id=row["agent_id"],
                      agent_name=row["agent_name"], rule_id=row["rule_id"],
                      alert_id=row["alert_id"], reason=safe_reason)
        if ip in active:
            results.append(dict(result, status="already_active"))
        elif ip in previous and any(utc(rows[i]["timestamp"]) <= previous[ip] for i in ids):
            continue
        elif ip not in previous and timeouts[timeout] > timeouts[cfg["max_initial_timeout"]]:
            continue
        elif set(ids) & seen:
            continue
        elif len(active) < cfg["max_active"] and added < cfg["max_new_per_patrol"]:
            history.append(dict(
                {k: v for k,v in result.items() if k != "timeout"},
                created_at=now.isoformat(), duration_seconds=timeouts[timeout], alert_ids=ids
            ))
            active.add(ip)
            seen.update(ids)
            added += 1
            results.append(dict(result, status="published"))
    return history, results, added


async def request_decisions(soc, prompt, groups, timeouts):
    from openai import AsyncOpenAI
    candidates = []
    for ip, rows in sorted(groups.items(), key=lambda entry: (-len(entry[1]), entry[0]))[:20]:
        candidates.append(dict(ip=ip, evidence=sorted(rows.values(), key=lambda row:utc(row["timestamp"]),
                                                    reverse=True)[:5]))
    async with AsyncOpenAI(api_key=soc.CREDS["openai_api_key"],
                           timeout=soc.CFG["api_timeout_seconds"], max_retries=0) as client:
        response = await client.responses.create(
            model=soc.CREDS["model"], instructions=prompt, store=False,
            input=json.dumps({"allowed_timeouts": list(timeouts), "candidates": candidates}, ensure_ascii=False),
            max_output_tokens=2000,
        )
    if response.status != "completed":
        raise ValueError("Incomplete active-response result")
    exposed = {item["ip"]: {row["alert_id"]: row for row in item["evidence"]} for item in candidates}
    return json.loads(response.output_text), exposed


def attach_section(analysis, details, published, period=False):
    heading = "## Активная реакция\n\n"
    if published and analysis.get("structured"):
        suffix = " за период" if period else ""
        analysis["summary"] += (
            f"\n\n**Активная реакция.** Публикаций в списке SOC{suffix} — {published}."
        )
    analysis["technical_report"] = heading + details + "\n\n" + analysis["technical_report"]


def period_summary(context, analysis, usage, path):
    start, end = utc(context["start"]), utc(context["end"])
    published = [row for row in load_state(path) if start <= utc(row["created_at"]) < end]
    count = len(published)
    unique = len({row["ip"] for row in published})
    usage["active_response"] = {"published": count, "unique_ips": unique}
    attach_section(analysis,
                   f"Публикаций за период — {count}. Уникальных адресов — {unique}.",
                   count, period=True)


def review(soc, mode, context, analysis, usage):
    config_path = soc.CONF / "active-response.json"
    if mode not in {"patrol", "daily", "weekly"} or not config_path.exists():
        return
    try:
        cfg, timeouts, networks = load_config(config_path)
        if mode in {"daily", "weekly"}:
            if cfg["enabled"] or STATE.exists():
                period_summary(context, analysis, usage, STATE)
            return
        if not cfg["enabled"] or not analysis.get("structured"):
            return
        if analysis["priority"] not in {"medium", "high", "critical"} or analysis["confidence"] != "high":
            return
        if not STATE.parent.is_dir():
            raise OSError("Blocklist directory is unavailable")
        now = datetime.now(timezone.utc)
        groups = collect(soc, context, cfg, networks, now)
        if not groups:
            return
        import asyncio
        prompt = (soc.CONF / "prompts/active-response.txt").read_text(encoding="utf-8")
        proposals, exposed = asyncio.run(request_decisions(soc, prompt, groups, timeouts))
        now = datetime.now(timezone.utc)
        rows, results, added = apply_proposals(proposals, exposed, timeouts, cfg, load_state(STATE),
                                               now, soc.clean_report)
        if added:
            write_state(STATE, rows)
        usage["active_response"] = {"published": added, "decisions": results}
        soc.LOG.info("Active response: eligible_ips=%d published=%d", len(groups), added)
        lines = []
        for row in results:
            if row["status"] == "published":
                status = "Опубликован в списке на " + row["timeout"]
            else:
                status = "Уже в списке, срок сохранён"
            lines.append(f"- {row['ip']} · {status}. Wazuh {row['agent_name']} "
                         f"(ID {row['agent_id']}), правило {row['rule_id']}, алерт {row['alert_id']}. {row['reason']}")
        details = "\n".join(lines) if lines else "Подходящих предложений для публикации не было."
        attach_section(analysis, details, added)
    except Exception as error:
        soc.LOG.warning("Active response unavailable (%s)", type(error).__name__)
        usage["active_response"] = {"status": "error"}
        attach_section(analysis, "Данные об активной реакции недоступны из-за ошибки.", 0)
