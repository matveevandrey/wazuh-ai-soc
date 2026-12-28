"""Temporary IPv4 deny-list decisions for the existing SOC patrol."""
import ipaddress
import json
import math
import os
import re
import tempfile
from collections import Counter, defaultdict
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

STATE = Path("/mnt/data/wazuh-ai-blocklist/active.json")
TIME = re.compile(r"([1-9]\d{0,7})([smhd])", re.ASCII)
ROUTEROS_TIMEOUT_SECONDS = 21_474_836
ROUTEROS_FETCH_BYTES = 64_512
COMPACT_FIELDS = ("ip", "timeout", "agent_id")
DECISION_BATCH_SIZE = 20
DEFAULT_HISTORY_RETENTION_DAYS = 90
DEFAULT_OBSERVATION_HISTORY_HOURS = 24
SPECIAL_IPV4 = (ipaddress.IPv4Network("192.0.0.0/24"), ipaddress.IPv4Network("192.88.99.0/24"))
HTTP_FIELDS = {
    "http_method": ("http.request.method", "data.http_method", "data.method", "data.protocol"),
    "http_status": ("http.response.status_code", "data.status", "data.status_code", "data.id"),
    "request_path": ("data.url", "url.original", "data.request_uri"),
}
HTTP_FIELDS_SOURCE = tuple(path for paths in HTTP_FIELDS.values() for path in paths)


def public_ipv4(value):
    if not isinstance(value, str):
        return None
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return None
    # Older Python releases can classify parts of the IETF protocol assignments
    # and the deprecated 6to4 relay prefix as public.
    if any(ip in net for net in SPECIAL_IPV4) and str(ip) not in ("192.0.0.9", "192.0.0.10"):
        return None
    return str(ip) if ip.is_global and not ip.is_multicast and not ip.is_reserved else None


SOURCE_FIELDS = ("data.srcip", "data.win.eventdata.ipAddress")
EVIDENCE_FIELDS = (
    "rule.frequency", "rule.groups", "rule.mitre.id", "data.username", "data.user", "data.srcuser",
    "data.dstuser", "data.win.eventdata.targetUserName", "data.win.eventdata.logonType",
    "data.win.system.eventID", "predecoder.hostname", "location", "decoder.name",
)


def source_fields(cfg):
    fields = cfg.get("source_ip_fields", list(SOURCE_FIELDS))
    if (not isinstance(fields, list) or not fields or
            not all(k in SOURCE_FIELDS for k in fields) or len(set(fields)) != len(fields)):
        raise ValueError("Invalid source_ip_fields")
    return fields


def evidence_fields():
    # Even a disabled native source field must veto a conflicting address.
    return (*SOURCE_FIELDS, *EVIDENCE_FIELDS, *HTTP_FIELDS_SOURCE,
            "full_log", "previous_output")


def source_query(cfg, ips=None):
    if ips is not None:
        variants = sorted({v for ip in ips for v in (ip, "::ffff:" + ip, "::FFFF:" + ip,
                            str(ipaddress.IPv6Address("::ffff:" + ip)))})
    return {"bool": {"minimum_should_match": 1, "should": [
        {"exists": {"field": key}} if ips is None else {"terms": {key: variants}}
        for key in source_fields(cfg)]}}


def raw_field(event, path):
    if path in event:
        return event[path]
    return nested_field(event, path)


def nested_field(event, path):
    for part in path.split("."):
        if not isinstance(event, dict):
            return None
        event = event.get(part)
    return event


def source_ip(event, cfg, networks, log=None):
    configured = source_fields(cfg)
    values = set()
    enabled = False
    for path in SOURCE_FIELDS:
        value = raw_field(event, path)
        if path in event and nested_field(event, path) not in (None, value):
            return None
        if value is None or value == "" or value == "-":
            continue
        if not isinstance(value, str) or "%" in value:
            return None
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError:
            return None
        if address.version == 6:
            address = address.ipv4_mapped
            if address is None:
                return None
        values.add(address)
        enabled |= path in configured
    if len(values) > 1 and log:
        log.warning("Active response skipped reason=source_ip_conflict")
    if not enabled or len(values) != 1:
        return None
    address = values.pop()
    if any(address in net for net in networks):
        return None
    return public_ipv4(str(address))


def clean_excerpt(soc, value, limit):
    if not isinstance(value, str) or not limit:
        return ""
    text = soc.clean_report(value[:8192])
    text = re.sub(r"(?im)^.*(?:authorization|cookie|password|passwd|secret|token|api[_-]?key)"
                  r"""["']?\s*[:=].*$""", "[REDACTED]", text)
    text = re.sub(r"(?<=://)[^/\s@]+@", "", text)
    return re.sub(r"\?[^\s\"']*", "?[REDACTED]", text)[:limit]


def policy_event(event, ip):
    # Profiles should see the canonical source even for IPv4-mapped aliases.
    data = event.get("data") or {}
    return dict(event, data=dict(data, srcip=ip)) if isinstance(data, dict) else event


def event_details(soc, event, cfg, *, excerpts=True):
    result = {}
    for path in EVIDENCE_FIELDS:
        value = raw_field(event, path)
        if isinstance(value, list):
            value = [soc.clean_report(str(x))[:80] for x in value[:16] if type(x) in (str, int)]
        elif type(value) in (str, int):
            value = soc.clean_report(str(value))[:160]
        else:
            continue
        if value and value != "-":
            result[path] = value
    if excerpts:
        for path, key in (("full_log", "wazuh_log_excerpt"), ("previous_output", "previous_output")):
            text = clean_excerpt(soc, raw_field(event, path), cfg.get("evidence_excerpt_chars", 1200))
            if text:
                result[key] = text
    return result


def load_config(path):
    cfg = json.loads(path.read_bytes())
    history_retention(cfg)
    source_fields(cfg)
    for key, default, upper in (("evidence_history_minutes", 60, 1440),
                                ("evidence_max_events", 50, 100),
                                ("evidence_excerpt_chars", 1200, 8192)):
        value = cfg.get(key, default)
        if type(value) is not int or not (0 if key == "evidence_excerpt_chars" else 1) <= value <= upper:
            raise ValueError("Invalid " + key)
    if type(cfg["enabled"]) is not bool:
        raise ValueError("Invalid active-response enabled flag")
    timeouts = {}
    if not isinstance(cfg["allowed_timeouts"], list) or not cfg["allowed_timeouts"]:
        raise ValueError("Set allowed_timeouts")
    for value in cfg["allowed_timeouts"]:
        match = TIME.fullmatch(value) if isinstance(value, str) else None
        if not match:
            raise ValueError("Invalid timeout")
        secs = int(match[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]]
        if secs > ROUTEROS_TIMEOUT_SECONDS:
            raise ValueError("Timeout exceeds RouterOS address-list limit")
        timeouts[value] = secs
    sources = cfg["trusted_sources"]
    if not isinstance(sources, dict):
        raise ValueError("trusted_sources must be an object")
    networks = []
    for item in cfg["allowlist"]:
        item = ipaddress.IPv4Network(item["address"], strict=True)
        if item.prefixlen < 1:
            raise ValueError("Allowlist prefix length must be 1–32")
        networks.append(item)
    for agent, rules in sources.items():
        if not re.fullmatch(r"[0-9]{3,8}", agent) or not isinstance(rules, list) or not rules:
            raise ValueError("trusted_sources maps Wazuh agent IDs to rule IDs")
        if not all(isinstance(rule, str) and re.fullmatch(r"[0-9]+", rule) for rule in rules):
            raise ValueError("Invalid trusted rule ID")
    return cfg, timeouts, networks


def utc(value):
    value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("Timestamp must have a timezone")
    return value.astimezone(timezone.utc)


def expires(row):
    seconds = row["duration_seconds"]
    if type(seconds) is not int or not 1 <= seconds <= ROUTEROS_TIMEOUT_SECONDS:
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
    return live_view(load_state(path), now)


def live_view(entries, now):
    result = []
    for row in entries:
        remaining = math.floor((expires(row) - now).total_seconds())
        if remaining > 0:
            exposed = {key: row[key] for key in
                       ("ip", "created_at", "agent_id", "agent_name", "rule_id", "alert_id", "reason")}
            result.append(dict(exposed, timeout=f"{remaining}s"))
    return result


def compact_json(rows):
    compact = [{key: row[key] for key in COMPACT_FIELDS} for row in rows]
    return json.dumps(compact, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def write_state(path, entries):
    if len(compact_json(live_view(entries, datetime.now(timezone.utc)))) >= ROUTEROS_FETCH_BYTES:
        raise ValueError("Blocklist exceeds RouterOS fetch limit")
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


def history_retention(config):
    days = config.get("history_retention_days", DEFAULT_HISTORY_RETENTION_DAYS)
    if type(days) is not int or not 1 <= days <= timedelta.max.days:
        raise ValueError("history_retention_days must be a positive number of days")
    return timedelta(days=days)


def retained_entries(entries, now, retention):
    return [row for row in entries if now - expires(row) < retention]


@contextmanager
def blocklist_lock(path):
    import fcntl

    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def prune_state(path, now, config_path):
    if not path.exists():
        return 0
    with blocklist_lock(path):
        entries = load_state(path)
        config = json.loads(config_path.read_bytes()) if config_path.exists() else {}
        retained = retained_entries(entries, now, history_retention(config))
        removed = len(entries) - len(retained)
        if removed:
            write_state(path, retained)
        return removed


def observation_history(config):
    hours = config.get("observation_history_hours", DEFAULT_OBSERVATION_HISTORY_HOURS)
    if type(hours) is not int or hours < 1:
        raise ValueError("observation_history_hours must be a positive number of hours")
    return timedelta(hours=hours)


def http_evidence(soc, field, event):
    def values(key):
        return (str(v) for path in HTTP_FIELDS[key] if (v := field(event, path)) is not None)

    methods = {"GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"}
    method = next((value.upper() for value in values("http_method") if value.upper() in methods), "")
    status = next((value for value in values("http_status") if re.fullmatch(r"[1-5][0-9]{2}", value)), "")
    target = next(values("request_path"), "").split("?", 1)[0].split("#", 1)[0]
    target = re.sub(r"(?<=://)[^/\s@]+@", "", target)
    return {"http_method": method, "http_status": status, "request_path": soc.clean_report(target)[:160]}


def collect(soc, context, cfg, networks, now, evidence=None):
    from vulnerability_events import INCIDENT
    from known_activity import documents, field, matches, profiles
    lower = utc(context["start"])
    upper = min(utc(context["end"]), now)
    if lower >= upper:
        return {}
    sources = cfg["trusted_sources"]
    scopes = {
        (str(row["agent_id"]), str(row["rule_id"])) for row in context["candidates"]
        if not sources or str(row["rule_id"]) in sources.get(str(row["agent_id"]), [])
    }
    groups = defaultdict(dict)
    if not scopes:
        return {}
    known_profiles = profiles().values()
    special = set(map(str, soc.CFG["special_rule_ids"]))
    with soc.index_client() as client:
        for agent, rule in sorted(scopes):
            docs = documents(client, soc.ALERT_INDEX, [
                soc.time_filter(lower, upper), {"term": {"agent.id": agent}}, INCIDENT,
                {"term": {"rule.id": rule}}, source_query(cfg)
            ], extra_source=evidence_fields(), include_windows_signatures=True)
            for uid, row in docs.items():
                if evidence is not None and uid not in evidence.kept_ids:
                    continue
                # Known activity is insufficient evidence for a shared firewall action.
                ip = source_ip(row, cfg, networks, getattr(soc, "LOG", None))
                if not ip or any(matches(profile, policy_event(row, ip), special) for profile in known_profiles):
                    continue
                aid = field(row, "id")
                at = field(row, "timestamp")
                if not aid or not at or (hasattr(soc, "excluded") and soc.excluded(agent, rule)):
                    continue
                groups[ip][aid] = dict(
                    alert_id=aid, timestamp=at, agent_id=agent, rule_id=rule,
                    agent_name=field(row, "agent.name") or agent,
                    summary=soc.clean_report(field(row, "rule.description") or "")[:160],
                    **event_details(soc, row, cfg), **http_evidence(soc, field, row),
                )
    return dict(groups)


def related_summary(soc, cfg, networks, ip, fresh, bucket, start, end, known_profiles):
    from known_activity import field, matches
    from vulnerability_events import is_inventory

    trusted = cfg["trusted_sources"]
    special = set(map(str, soc.CFG["special_rule_ids"]))
    hits = bucket["events"]["hits"]["hits"]
    items, seen = [], set(fresh)
    for hit in hits:
        event = hit["_source"]
        aid = field(event, "id")
        agent, rule = field(event, "agent.id"), field(event, "rule.id")
        if (not aid or aid in seen or not agent or not rule or is_inventory(event)
                or source_ip(event, cfg, networks) != ip
                or (trusted and rule not in trusted.get(agent, []))
                or soc.excluded(agent, rule)):
            continue
        at = field(event, "timestamp")
        if not at or not start <= utc(at) < end:
            continue
        canonical = policy_event(event, ip)
        if any(matches(profile, canonical, special) for profile in known_profiles):
            continue
        seen.add(aid)
        item = dict(timestamp=at, agent_id=agent, rule_id=rule, level=field(event, "rule.level"),
                    agent_name=soc.clean_report(field(event, "agent.name") or agent)[:160],
                    summary=soc.clean_report(field(event, "rule.description") or "")[:160],
                    **event_details(soc, event, cfg, excerpts=False))
        item.update({k:v for k,v in http_evidence(soc, field, event).items() if v})
        items.append(item)
    # Separate observations from the fresh evidence. Never expose a historical
    # ID as a candidate for publication or turn a correlation into N attempts.
    devices, users = set(), set()
    for item in items:
        device = item["agent_id"]
        if device == "000":
            device = item.get("predecoder.hostname") or item.get("location")
        if device and isinstance(device, str):
            devices.add(device)
        for key in ("data.username", "data.user", "data.srcuser", "data.dstuser", "data.win.eventdata.targetUserName"):
            if isinstance(item.get(key), str):
                users.add(item[key])
    return dict(status="limited" if bucket["doc_count"] > len(hits) else "ok",
                start=start.isoformat(), end_exclusive=end.isoformat(), inspected=len(hits),
                excluded_or_duplicate=len(hits)-len(items), alert_count=len(items),
                unique_devices=len(devices), unique_users=len(users), events=items)


def related_events(soc, client, cfg, networks, groups, mode):
    """Bounded timeline before the latest fresh alert per IP, across levels and devices."""
    import known_activity as ka
    from vulnerability_events import INCIDENT

    if not groups:
        return {}
    minutes = cfg.get("evidence_history_minutes", 60)
    limit = cfg.get("evidence_max_events", 50)
    output = {}
    addresses = sorted(groups)
    for offset in range(0, len(addresses), DECISION_BATCH_SIZE):
        batch = addresses[offset:offset + DECISION_BATCH_SIZE]
        try:
            fields = set(evidence_fields()) - {"full_log", "previous_output"}
            fields.update(("id", "timestamp", "agent.id", "agent.name", "rule.id", "rule.level",
                           "rule.description", *ka.WINDOWS_FIELDS, *ka.WINDOWS_MESSAGE_FIELDS))
            for paths in ka.FIELDS.values():
                fields.update(paths)
            known_profiles = tuple(ka.profiles().values())
            bounds, filters = {}, {}
            for ip in batch:
                end = max(utc(row["timestamp"]) for row in groups[ip].values())
                start = end - timedelta(minutes=minutes)
                bounds[ip] = start, end
                filters[ip] = {"bool": {"filter": [source_query(cfg, [ip]), soc.time_filter(start, end)]}}
            query = {"size": 0, "query": {"bool": {"filter": [
                INCIDENT, source_query(cfg, batch),
                soc.time_filter(min(a for a,b in bounds.values()), max(b for a,b in bounds.values()))]}},
                "aggs": {"sources": {"filters": {"filters": filters}, "aggs": {
                    "events": {"top_hits": {"size": limit, "sort": [{"timestamp": "desc"}],
                                              "_source": sorted(fields)}}}}}}
            result = soc.search(client, soc.ALERT_INDEX, query)
            buckets = result["aggregations"]["sources"]["buckets"]
            for ip in batch:
                output[ip] = related_summary(soc, cfg, networks, ip, groups[ip], buckets[ip],
                                             *bounds[ip], known_profiles)
        except Exception as error:
            soc.LOG.warning("Response evidence unavailable mode=%s (%s)", mode, type(error).__name__)
            for ip in batch:
                output.setdefault(ip, {"status": "unavailable"})
    counts = Counter(item["status"] for item in output.values())
    soc.LOG.info("Response evidence mode=%s ips=%d minutes=%d limit=%d related=%d limited=%d unavailable=%d",
                 mode, len(output), minutes, limit, sum(item.get("alert_count", 0) for item in output.values()),
                 counts["limited"], counts["unavailable"])
    return output


def patrol_related(soc, cfg, networks, groups):
    with soc.index_client() as client:
        return related_events(soc, client, cfg, networks, groups, "patrol")


def collect_history(soc, context, cfg, groups):
    """Read prior alert observations for the IPs and rules in the fresh evidence."""
    from known_activity import documents, field, matches, profiles

    from vulnerability_events import INCIDENT
    end = utc(context["start"])
    start = end - observation_history(cfg)
    bounds = {"start": start.isoformat(), "end_exclusive": end.isoformat()}
    sources = cfg["trusted_sources"]
    ip_rules = {ip: {row["rule_id"] for row in rows.values()} for ip, rows in groups.items()}
    known_profiles = tuple(profiles().values())
    special = set(map(str, soc.CFG["special_rule_ids"]))
    history = {}
    addresses = sorted(groups)
    with soc.index_client() as client:
        for offset in range(0, len(addresses), DECISION_BATCH_SIZE):
            batch = addresses[offset:offset + DECISION_BATCH_SIZE]
            try:
                docs = documents(client, soc.ALERT_INDEX, [
                    soc.time_filter(start, end), INCIDENT, source_query(cfg, batch),
                    {"terms": {"rule.id": sorted(set().union(*(ip_rules[ip] for ip in batch)))}},
                ], extra_source=(*HTTP_FIELDS_SOURCE, *SOURCE_FIELDS), include_windows_signatures=True)
            except Exception as error:
                soc.LOG.warning("Patrol response history unavailable (%s)", type(error).__name__)
                history.update((ip, dict(bounds, status="unavailable")) for ip in batch)
                continue
            observed = {ip: {} for ip in batch}
            for event in docs.values():
                ip = source_ip(event, cfg, ())
                rule = str(field(event, "rule.id") or "")
                agent = str(field(event, "agent.id") or "")
                alert_id = field(event, "id")
                if (not isinstance(ip, str) or ip not in observed or rule not in ip_rules[ip]
                        or not agent or not isinstance(alert_id, str) or not alert_id
                        or (sources and rule not in sources.get(agent, []))
                        or (hasattr(soc, "excluded") and soc.excluded(agent, rule))
                        or alert_id in groups[ip] or alert_id in observed[ip]
                        or any(matches(profile, policy_event(event, ip), special) for profile in known_profiles)):
                    continue
                try:
                    at = utc(field(event, "timestamp"))
                except (TypeError, ValueError, AttributeError):
                    continue
                if start <= at < end:
                    observed[ip][alert_id] = (at, agent, rule, http_evidence(soc, field, event))
            for ip, events in observed.items():
                counts = Counter((rule, http["http_method"], http["request_path"], http["http_status"])
                                 for _, _, rule, http in events.values())
                dates = [at for at, _, _, _ in events.values()]
                history[ip] = dict(bounds, status="complete", alert_count=len(events),
                                   first_seen=min(dates).isoformat() if dates else None,
                                   last_seen=max(dates).isoformat() if dates else None,
                                   agent_count=len({agent for _, agent, _, _ in events.values()}),
                                   omitted_series=max(0, len(counts) - 8), series=[
                    dict(rule_id=rule, http_method=method, request_path=target,
                         http_status=status, alert_count=count)
                    for (rule, method, target, status), count in counts.most_common(8)
                ])
    return history


def timeout_explanation(item, clean):
    value = item.get("timeout_reason")
    return " ".join(clean(value).split()) if isinstance(value, str) else ""


def apply_proposals(proposals, groups, timeouts, entries, now, clean, *,
                    retention=timedelta(days=DEFAULT_HISTORY_RETENTION_DAYS)):
    if not isinstance(proposals, list):
        raise ValueError("Expected an array of reactions")
    history = retained_entries(entries, now, retention)
    active = {row["ip"]: row for row in history if expires(row) > now}
    seen = {alert for row in history for alert in row["alert_ids"]}
    compact_bytes = len(compact_json(live_view(history, now)))
    previous = {}
    for row in history:
        ip = row["ip"]
        end = expires(row)
        previous[ip] = max(previous.get(ip, end), end)
    results = []
    added = 0
    for proposal in proposals:
        if not isinstance(proposal, dict) or set(proposal) - {"timeout_reason"} != {"ip", "timeout", "alert_ids", "reason"}:
            continue
        ip = public_ipv4(proposal["ip"])
        timeout = proposal["timeout"]
        ids = proposal["alert_ids"]
        reason = proposal["reason"]
        if not ip or ip not in groups or not isinstance(timeout, str) or timeout not in timeouts:
            continue
        if not isinstance(ids, list) or not 1 <= len(ids) <= 5 or not all(isinstance(i, str) for i in ids):
            continue
        if not isinstance(reason, str) or not reason.strip() or len(set(ids)) != len(ids):
            continue
        rows = groups[ip]
        if not all(i in rows for i in ids):
            continue
        row = rows[ids[-1]]
        safe_reason = " ".join(clean(reason).split())
        if not safe_reason:
            continue
        result = dict(ip=ip, timeout=timeout, agent_id=row["agent_id"],
                      agent_name=row["agent_name"], rule_id=row["rule_id"],
                      alert_id=row["alert_id"], reason=safe_reason)
        if ip in active:
            current = active[ip]
            results.append(dict(result, status="already_active",
                                timeout=duration_label(current["duration_seconds"]),
                                expires_at=expires(current).isoformat()))
            continue
        if ip in previous and any(utc(rows[i]["timestamp"]) <= previous[ip] for i in ids):
            continue
        if set(ids) & seen:
            continue
        explanation = timeout_explanation(proposal, clean)
        if explanation:
            result["timeout_reason"] = explanation
        record = dict(
            {key: value for key, value in result.items() if key != "timeout"},
            created_at=now.isoformat(), duration_seconds=timeouts[timeout], alert_ids=ids
        )
        # Account for the new object's bytes and the comma if the array is nonempty.
        next_size = compact_bytes + len(compact_json(live_view([record], now))) - 2 + int(compact_bytes > 2)
        if next_size >= ROUTEROS_FETCH_BYTES:
            results.append(dict(result, status="fetch_limit"))
            continue
        history.append(record)
        active[ip] = record
        seen.update(ids)
        compact_bytes = next_size
        added += 1
        results.append(dict(result, status="published", expires_at=expires(record).isoformat()))
    return history, results, added


def commit_proposals(proposals, groups, timeouts, config, clean):
    with blocklist_lock(STATE):
        now = datetime.now(timezone.utc)
        # Recheck the exclusion list at the publication boundary, including manual calls.
        if not config["enabled"]:
            return [], 0
        protected = [ipaddress.IPv4Network(item["address"]) for item in config["allowlist"]]
        groups = {ip: rows for ip, rows in groups.items()
                  if public_ipv4(ip) and not any(ipaddress.IPv4Address(ip) in net for net in protected)}
        rows, results, added = apply_proposals(
            proposals, groups, timeouts, load_state(STATE), now, clean,
            retention=history_retention(config),
        )
        if added:
            write_state(STATE, rows)
        return results, added


def decision_prompt(conf, name):
    directory = conf / "prompts"
    parts = [(directory / filename).read_text(encoding="utf-8").strip()
             for filename in ("block-history.txt", name)]
    if not all(parts):
        raise ValueError("Empty active response instructions")
    return "\n\n".join(parts)


def duration_label(seconds):
    for divisor, suffix in ((86400, "d"), (3600, "h"), (60, "m"), (1, "s")):
        if seconds % divisor == 0:
            return f"{seconds // divisor}{suffix}"


def block_history(groups, entries, now, config):
    """Summarize prior SOC publications for this batch. Never expose old evidence or free text."""
    retention = history_retention(config)
    past = defaultdict(dict)
    active = {}
    for row in entries:
        ip = row["ip"]
        if ip not in groups:
            continue
        end = expires(row)
        if end > now:
            active[ip] = max(active.get(ip, end), end)
        elif now - end < retention:
            past[ip][(end, utc(row["created_at"]))] = row

    def identifiers(rows, field):
        # Older records may lack the representative agent or rule.
        values = (str(row.get(field, "")) for row in rows)
        return list(dict.fromkeys(v for v in values if re.fullmatch(r"[0-9]{1,16}", v)))

    history = {}
    for ip in groups:
        records = past.get(ip, {})
        summary = {"retention_days": retention.days, "previous_blocks": len(records),
                   "active_until": active[ip].isoformat() if ip in active else None}
        if records:
            keys = sorted(records, reverse=True)
            end, start = keys[0]
            rows = [records[key] for key in keys]
            rules = identifiers(rows, "rule_id")
            agents = identifiers(rows, "agent_id")
            summary.update(
                last_timeout=duration_label(rows[0]["duration_seconds"]),
                last_blocked_at=start.isoformat(), last_expired_at=end.isoformat(),
                hours_since_expiration=round((now - end).total_seconds() / 3600, 3),
                previous_rules=rules[:16], previous_agents=agents[:16],
                rule_count=len(rules), agent_count=len(agents),
            )
        history[ip] = summary
    return history


def history_for_decision(soc, mode, groups, entries, now, config):
    history = block_history(groups, entries, now, config)
    counts = [item["previous_blocks"] for item in history.values()]
    soc.LOG.info("Block history mode=%s candidates=%d previous_ips=%d previous_blocks=%d retention_days=%d",
                 mode, len(history), sum(n > 0 for n in counts), sum(counts), history_retention(config).days)
    return history


def response_candidates(groups, blocks=None, related=None):
    candidates = []
    for ip, rows in sorted(groups.items(), key=lambda entry: (-len(entry[1]), entry[0])):
        item = {"ip": ip, "evidence": sorted(rows.values(),
                                           key=lambda row: utc(row["timestamp"]), reverse=True)[:5]}
        if blocks is not None:
            item["block_history"] = blocks[ip]
        if related is not None:
            item["related_events"] = related[ip]
        candidates.append(item)
    return candidates


def decision_batches(candidates):
    # Bound aggregate input even when many IPs each have a full timeline.
    batch, size = [], 0
    for item in candidates:
        length = len(json.dumps(item, ensure_ascii=False))
        if batch and (len(batch) == DECISION_BATCH_SIZE or size + length > 120000):
            yield batch
            batch, size = [], 0
        batch.append(item)
        size += length
    if batch:
        yield batch


async def response_batches(soc, prompt, candidates, timeouts):
    from openai import AsyncOpenAI

    async with AsyncOpenAI(api_key=soc.CREDS["openai_api_key"],
                           timeout=soc.CFG["api_timeout_seconds"], max_retries=0) as client:
        for batch in decision_batches(candidates):
            response = await client.responses.create(
                model=soc.CREDS["model"], instructions=prompt, store=False,
                input=json.dumps({"allowed_timeouts": list(timeouts), "candidates": batch}, ensure_ascii=False),
                max_output_tokens=soc.CFG.get("final_max_output_tokens", 16000),
            )
            if response.status != "completed":
                raise ValueError("Incomplete active-response result")
            decisions = json.loads(response.output_text)
            if not isinstance(decisions, list):
                raise ValueError("Expected an array of reactions")
            yield batch, decisions


def exposed_evidence(candidates):
    return {item["ip"]: {row["alert_id"]: row for row in item["evidence"]} for item in candidates}


async def request_decisions(soc, prompt, groups, timeouts, *, blocks=None, related=None):
    candidates = response_candidates(groups, blocks, related)
    if blocks is not None and soc.CFG.get("mcp_context"):
        from mcp_context import enrich
        await enrich(soc, candidates, "fast")
    proposals = []
    async for batch, decisions in response_batches(soc, prompt, candidates, timeouts):
        batch_ips = {item["ip"] for item in batch}
        proposals.extend(item for item in decisions if isinstance(item, dict)
                         and public_ipv4(item.get("ip")) in batch_ips)
    return proposals, exposed_evidence(candidates)


PATROL_DECISIONS = {"publish", "observe", "insufficient_evidence"}
PATROL_RESULT_FIELDS = {"ip", "decision", "confidence", "timeout", "alert_ids", "reason"}


def validate_patrol_decision(item, fresh, timeouts, clean):
    if not isinstance(item, dict) or set(item) - {"timeout_reason"} != PATROL_RESULT_FIELDS:
        return None
    decision, confidence = item["decision"], item["confidence"]
    if (not isinstance(decision, str) or decision not in PATROL_DECISIONS
            or confidence not in ("low", "medium", "high")):
        return None
    ids, timeout, reason = item["alert_ids"], item["timeout"], item["reason"]
    if (not isinstance(ids, list) or len(ids) > 5
            or not all(isinstance(alert, str) and alert in fresh for alert in ids)
            or len(set(ids)) != len(ids)
            or not isinstance(reason, str) or not reason.strip()):
        return None
    if decision == "publish":
        if not ids or not isinstance(timeout, str) or timeout not in timeouts:
            return None
    elif timeout is not None:
        return None
    reason = " ".join(clean(reason).split())
    validated = {key: item[key] for key in PATROL_RESULT_FIELDS}
    validated["reason"] = reason
    if decision == "publish" and (explanation := timeout_explanation(item, clean)):
        validated["timeout_reason"] = explanation
    return validated if reason else None


async def request_patrol_decisions(soc, prompt, groups, timeouts, history, blocks, related=None):
    candidates = response_candidates(groups, blocks, related)
    if soc.CFG.get("mcp_context"):
        from mcp_context import enrich
        await enrich(soc, candidates, "patrol")
    for candidate in candidates:
        ip = candidate["ip"]
        candidate["fresh_alert_count"] = len(groups[ip])
        candidate["previous_alerts"] = history[ip]
    exposed = exposed_evidence(candidates)
    proposals, assessments = [], []
    async for batch, decisions in response_batches(soc, prompt, candidates, timeouts):
        returned = defaultdict(list)
        for item in decisions:
            if isinstance(item, dict) and (ip := public_ipv4(item.get("ip"))):
                returned[ip].append(item)
        for candidate in batch:
            ip = candidate["ip"]
            options = returned[ip]
            row = validate_patrol_decision(options[0], exposed[ip], timeouts, soc.clean_report) if len(options) == 1 else None
            ids = row["alert_ids"] if row else []
            scope_rows = [exposed[ip][alert] for alert in ids] if ids else groups[ip].values()
            assessment = {
                "ip": ip, "status": row["decision"] if row else "assessment_unavailable",
                "confidence": row["confidence"] if row else None,
                "reason": row["reason"] if row else "Нет единственной корректной оценки источника.",
                "alert_ids": ids, "history_status": history[ip]["status"],
                "block_history": blocks[ip],
                "history_alert_count": history[ip].get("alert_count"),
                "history_window": {key: history[ip][key] for key in ("start", "end_exclusive")},
                "scopes": sorted({(event["agent_id"], event["rule_id"]) for event in scope_rows}),
            }
            assessments.append(assessment)
            if row and row["decision"] == "publish":
                proposal = {key: row[key] for key in ("ip", "timeout", "alert_ids", "reason")}
                if "timeout_reason" in row:
                    proposal["timeout_reason"] = assessment["timeout_reason"] = row["timeout_reason"]
                proposals.append(proposal)
    return proposals, exposed, assessments


PATROL_OUTCOMES = {
    "published": "опубликован в списке SOC",
    "already_active": "уже в списке SOC, срок сохранён",
    "fetch_limit": "пропущен по лимиту размера RouterOS Fetch",
    "not_published": "публикация не выполнена",
    "observe": "продолжить наблюдение",
    "insufficient_evidence": "данных недостаточно",
    "assessment_unavailable": "оценка недоступна",
}


def patrol_assessment_details(assessments):
    lines = []
    for row in assessments:
        state = PATROL_OUTCOMES[row["status"]]
        if row.get("timeout") and row["status"] == "published":
            state += " на " + row["timeout"]
        confidence = {"high": "высокая", "medium": "средняя", "low": "низкая"}.get(row.get("confidence"))
        count = row["history_alert_count"]
        history = f"алертов в предыдущем окне: {count}" if count is not None else "история недоступна"
        detail = f"{state} · {history}"
        if confidence:
            detail += f" · уверенность по IP: {confidence}"
        references = f" Алерты: {', '.join(row['alert_ids'])}." if row.get("alert_ids") else ""
        explanation = " " + row["timeout_reason"] if row.get("timeout_reason") and row["status"] == "published" else ""
        lines.append(f"- {row['ip']} · {detail}. {row['reason']}{explanation}{references}")
    return "\n".join(lines)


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
    entries = load_state(path)
    published = [row for row in entries if start <= utc(row["created_at"]) < end]
    count = len(published)
    unique = len({row["ip"] for row in published})
    usage["active_response"] = {"published": count, "unique_ips": unique}
    if "daily" in context:
        before = start - (end - start)
        usage["active_response"]["previous_unique_ips"] = len({
            row["ip"] for row in entries if before <= utc(row["created_at"]) < start
        })
        analysis["technical_report"] += (
            f"\n\n## Активная реакция\n\nПубликаций за 24 часа — {count}. Уникальных IP — {unique}."
        )
        return
    attach_section(analysis,
                   f"Публикаций за период — {count}. Уникальных адресов — {unique}.",
                   count, period=True)


def review(soc, mode, context, analysis, usage, *, evidence=None):
    config_path = soc.CONF / "active-response.json"
    if mode not in {"patrol", "daily", "weekly"} or not config_path.exists():
        if mode == "patrol":
            usage["active_response"] = {"status": "not_configured"}
        return
    try:
        cfg, timeouts, networks = load_config(config_path)
        if mode in {"daily", "weekly"}:
            if cfg["enabled"] or STATE.exists():
                period_summary(context, analysis, usage, STATE)
            return
        if not cfg["enabled"]:
            usage["active_response"] = {"status": "disabled"}
            return
        if not analysis.get("structured"):
            usage["active_response"] = {"status": "unstructured"}
            return
        if analysis["priority"] not in {"medium", "high", "critical"}:
            usage["active_response"] = {"status": "report_priority"}
            return
        if not STATE.parent.is_dir():
            raise OSError("Blocklist directory is unavailable")
        now = datetime.now(timezone.utc)
        groups = collect(soc, context, cfg, networks, now, evidence=evidence)
        if not groups:
            usage["active_response"] = {"status": "no_eligible_evidence"}
            return
        import asyncio
        prompt = decision_prompt(soc.CONF, "patrol-active-response.txt")
        history = collect_history(soc, context, cfg, groups)
        blocks = history_for_decision(soc, "patrol", groups, load_state(STATE), now, cfg)
        related = patrol_related(soc, cfg, networks, groups)
        proposals, exposed, assessments = asyncio.run(
            request_patrol_decisions(soc, prompt, groups, timeouts, history, blocks, related))
        results, added = commit_proposals(proposals, exposed, timeouts, cfg, soc.clean_report) if proposals else ([], 0)
        outcomes = {row["ip"]: row for row in results}
        for row in assessments:
            if row["status"] == "publish":
                outcome = outcomes.get(row["ip"], {"status": "not_published"})
                row.update(status=outcome["status"], timeout=outcome.get("timeout"))
        at_capacity = sum(row["status"] == "fetch_limit" for row in results)
        usage["active_response"] = {"status": "evaluated", "published": added, "fetch_limit": at_capacity,
                                    "decisions": results, "assessments": assessments}
        soc.LOG.info("Patrol active response: eligible_ips=%d assessed=%d history_complete=%d published=%d fetch_limit=%d",
                     len(groups), sum(row["status"] != "assessment_unavailable" for row in assessments),
                     sum(item["status"] == "complete" for item in history.values()), added, at_capacity)
        if added:
            from fast_response import log_publications

            log_publications(soc, results, "patrol")
        attach_section(analysis, patrol_assessment_details(assessments), 0)
    except Exception as error:
        soc.LOG.warning("Active response unavailable (%s)", type(error).__name__)
        usage.setdefault("active_response", {"status": "error"})
        attach_section(analysis, "Данные об активной реакции недоступны из-за ошибки.", 0)
