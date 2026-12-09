"""Correlate indexed SSH and RDP authentication events before analysis."""

import ipaddress
from collections import Counter, defaultdict, deque
from datetime import timedelta

from known_activity import documents, field, instant


SUCCESS = "authentication_success"
FAILURE = "authentication_failed"
SERVICES = ("ssh", "rdp")
BASE_FIELDS = ("rule.groups", "data.user", "data.win.eventdata.logonType",
               "data.win.eventdata.targetUserName", "data.win.eventdata.targetDomainName",
               "data.win.eventdata.ipAddress", "data.win.system.eventRecordID")


def settings(config):
    values = tuple(config.get(key, default) for key, default in (
        ("auth_correlation_min_failures", 5),
        ("auth_correlation_failure_minutes", 5),
        ("auth_correlation_success_minutes", 2),
    ))
    if any(type(value) is not int or not low <= value <= high
           for value, (low, high) in zip(values, ((2, 100), (1, 60), (1, 30)))):
        raise ValueError("Invalid authentication correlation settings")
    threshold, failure_minutes, success_minutes = values
    return threshold, timedelta(minutes=failure_minutes), timedelta(minutes=success_minutes)


def useful(value):
    value = value.strip() if isinstance(value, str) else ""
    return value if value and value not in {"-", "?", "0", "0x0"} and len(value) <= 256 else None


def client_address(value):
    if not useful(value) or "%" in value:
        return None
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    address = getattr(address, "ipv4_mapped", None) or address
    if address.is_unspecified or address.is_loopback or address.is_multicast:
        return None
    return address.compressed


def identity(event, service):
    if service == "ssh":
        rule = event.get("rule")
        groups = rule.get("groups", []) if isinstance(rule, dict) else []
        if not isinstance(groups, list) or "sshd" not in groups or (SUCCESS in groups) == (FAILURE in groups):
            return None
        outcome = "success" if SUCCESS in groups else "failure"
        users = {value for path in ("data.srcuser", "data.dstuser", "data.user")
                 if (value := useful(field(event, path)))}
        user = next(iter(users)) if len(users) == 1 else None
        source = client_address(field(event, "data.srcip"))
        record = None
    else:
        event_id = field(event, "data.win.system.eventID")
        if (event_id not in {"4624", "4625"} or field(event, "data.win.eventdata.logonType") != "10"
                or field(event, "data.win.system.channel") != "Security"):
            return None
        outcome = "success" if event_id == "4624" else "failure"
        name = useful(field(event, "data.win.eventdata.targetUserName"))
        domain = useful(field(event, "data.win.eventdata.targetDomainName"))
        user = (domain.casefold(), name.casefold()) if name and domain else None
        source = client_address(field(event, "data.win.eventdata.ipAddress"))
        record = useful(field(event, "data.win.system.eventRecordID"))
    agent = useful(field(event, "agent.id"))
    event_id = useful(field(event, "id"))
    timestamp = useful(field(event, "timestamp"))
    if not user or not source or not agent or agent == "000" or not event_id or not timestamp:
        return None
    # EventRecordID is local to the Windows source. Include agent and time in its identity.
    return (agent, service, user, source), outcome, event_id, instant(timestamp), record


def correlate(soc, events, service, start, end, lookback, thresholds):
    threshold, failure_window, success_window = thresholds
    groups = defaultdict(list)
    stats = Counter(received=len(events), usable=0, failures=0, successes=0,
                    matched=0, invalid=0, duplicate=0, excluded=0)
    unique = set()
    for event in events:
        try:
            row = identity(event, service)
        except ValueError:
            row = None
        if not row:
            stats["invalid"] += 1
            continue
        key, outcome, event_id, when, record = row
        agent = key[0]
        if not lookback <= when < end:
            raise ValueError("Unexpected event outside authentication query")
        if soc.excluded(agent, "auth_correlation") or soc.excluded(agent, field(event, "rule.id")):
            stats["excluded"] += 1
            continue
        identity_key = (agent, record, when) if record else (agent, event_id)
        if identity_key in unique:
            stats["duplicate"] += 1
            continue
        unique.add(identity_key)
        stats["usable"] += 1
        stats["failures" if outcome == "failure" else "successes"] += 1
        groups[key].append((when, outcome, event_id, record, event))

    def evidence(row):
        when, _, alert, _, event = row
        return {"timestamp": soc.stamp(when), "alert_id": alert,
                "rule_id": field(event, "rule.id"),
                "event_id": field(event, "data.win.system.eventID")}

    candidates = []
    for key, events in groups.items():
        failures = deque()
        agent, _, user, source = key
        for row in sorted(events, key=lambda item: (item[0], item[1], item[2])):
            when, outcome, alert, record, event = row
            if outcome == "failure":
                while failures and when - failures[0][0] > failure_window:
                    failures.popleft()
                failures.append(row)
                continue
            if (start <= when and len(failures) >= threshold
                    and timedelta(0) < when - failures[-1][0] <= success_window):
                account = "\\".join(user) if isinstance(user, tuple) else user
                examples = list(failures)
                if len(examples) > 5:
                    examples = examples[:1] + examples[-4:]
                candidates.append({
                    "key": soc.fingerprint(["auth_correlation", *key, record or alert, soc.stamp(when)]),
                    "agent_id": agent, "agent_name": field(event, "agent.name"),
                    "rule_id": "auth_correlation", "level": 0, "count": len(failures) + 1,
                    "failed": len(failures), "success": 1, "latest": soc.stamp(when),
                    "reason": "authentication_sequence",
                    "auth_sequence": {
                        "service": service, "user": soc.clean_report(account),
                        "source_ip": source, "first_failure": soc.stamp(failures[0][0]),
                        "last_failure": soc.stamp(failures[-1][0]),
                        "failure_examples": [evidence(item) for item in examples],
                        "success_event": evidence(row),
                    },
                })
            failures.clear()
    stats["matched"] = len(candidates)
    return candidates, dict(stats)


def filters_for(service):
    if service == "ssh":
        return [{"term": {"rule.groups": "sshd"}}, {"terms": {"rule.groups": [SUCCESS, FAILURE]}}]
    return [{"terms": {"data.win.system.eventID": ["4624", "4625"]}},
            {"term": {"data.win.eventdata.logonType": "10"}},
            {"term": {"data.win.system.channel": "Security"}}]


def fetch(soc, client, start, end, service):
    events = []
    while start < end:
        upper = min(start + timedelta(minutes=15), end)
        events.extend(documents(client, soc.ALERT_INDEX, [
            soc.time_filter(start, upper), *filters_for(service),
        ], extra_source=BASE_FIELDS).values())
        start = upper
    return events


def scan(soc, client, start, end):
    thresholds = settings(soc.CFG)
    lookback = start - thresholds[1] - thresholds[2]
    candidates, coverage = [], {}
    for service in SERVICES:
        try:
            events = fetch(soc, client, lookback, end, service)
            rows, stats = correlate(soc, events, service, start, end, lookback, thresholds)
        except Exception as error:
            coverage[service] = {"status": "incomplete", "error_type": type(error).__name__}
            continue
        candidates.extend(rows)
        coverage[service] = {"status": "ok", **stats}
    return candidates, coverage
