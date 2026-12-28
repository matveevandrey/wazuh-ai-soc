"""Two adjacent 24-hour windows for the scheduled morning handover."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import asyncio
import json
import re

DAY = timedelta(days=1)


def window(now):
    # Anchor to the scheduled slot even after a delayed start or a long SOC lock.
    end = now.replace(hour=7, minute=30, second=0, microsecond=0)
    if now < end:
        end -= DAY
    return end - DAY, end


def inclusive_end(end):
    return (end.astimezone(timezone.utc) - timedelta(milliseconds=1)).isoformat(
        timespec="milliseconds").replace("+00:00", "Z")


def mcp_arguments(args, context):
    """Keep read-only follow-ups within either reporting window."""
    args = dict(args)
    start, end = (datetime.fromisoformat(context[k]) for k in ("start", "end"))
    previous = start - DAY
    for key, default in (("timestamp_start", start), ("timestamp_end", end)):
        value = args.get(key)
        dt = datetime.fromisoformat(value.replace("Z", "+00:00")) if value else default
        if dt.tzinfo is None or not previous <= dt <= end:
            raise ValueError("Invalid daily MCP bounds")
        if key == "timestamp_end" and dt in (start, end):
            args[key] = inclusive_end(dt)
        else:
            args[key] = dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    first, last = (datetime.fromisoformat(args[k].replace("Z", "+00:00"))
                   for k in ("timestamp_start", "timestamp_end"))
    if first > last or first < start <= last:
        raise ValueError("Use one reporting window per query")
    return args


def metrics(summary):
    total = summary["total"]
    if isinstance(total, dict):
        if total.get("relation") != "eq":
            raise ValueError("Inexact daily count")
        total = total["value"]
    levels = summary["aggregations"]["levels"]
    values = {int(b["key"]): b["doc_count"] for b in levels["buckets"]}
    if (levels.get("sum_other_doc_count") or levels.get("doc_count_error_upper_bound")
            or type(total) is not int or sum(values.values()) != total):
        raise ValueError("Incomplete level distribution")
    return {"total": total, "level10": sum(n for k, n in values.items() if k >= 10),
            "level12": sum(n for k, n in values.items() if k >= 12),
            "level15": values.get(15, 0)}


def groups(soc, client, start, end):
    # Exact per-agent/rule counts. No sample event, user, path or log is sent here.
    from vulnerability_events import INCIDENT
    query = {"bool": {"filter": [soc.time_filter(start, end), INCIDENT, {"range": {"rule.level": {"gte": 10}}}]}}
    keys = [{"agent": {"terms": {"field": "agent.id"}}}, {"rule": {"terms": {"field": "rule.id"}}}]
    fields = {"level": {"max": {"field": "rule.level"}},
              "latest": {"max": {"field": "timestamp"}},
              "name": {"terms": {"field": "agent.name", "size": 1}},
              "categories": {"terms": {"field": "rule.groups", "size": 3}}}
    output = {}
    for bucket in soc.composite(client, soc.ALERT_INDEX, query, keys, fields, soc.CFG["max_patrol_buckets"]):
        agent, rule = (str(bucket["key"][k]) for k in ("agent", "rule"))
        if soc.excluded(agent, rule):
            continue
        names = bucket["name"]["buckets"]
        latest = datetime.fromtimestamp(bucket["latest"]["value"] / 1000, tz=start.tzinfo)
        output[agent, rule] = {
            "agent": agent, "rule": rule, "name": str(names[0]["key"])[:120] if names else "",
            "count": bucket["doc_count"], "max_level": int(bucket["level"]["value"]),
            "latest": latest.isoformat(timespec="seconds"),
            "groups": [str(b["key"])[:60] for b in bucket["categories"]["buckets"]],
        }
    return output


def ranked(current, previous):
    rows = []
    for key, row in (current or {}).items():
        old = previous.get(key) if previous is not None else None
        before = None if previous is None else old["count"] if old else 0
        if old and row["name"] != old["name"]:
            before = None
        rows.append(dict(row, previous=before))
    # Alternate severity, volume and growth so a high-volume rule cannot monopolize the view.
    ranks = [sorted(rows, key=key, reverse=True) for key in (
        lambda r: (r["max_level"], r["count"]),
        lambda r: r["count"] - (r["previous"] if r["previous"] is not None else r["count"]),
        lambda r: r["count"])]
    result = {}
    for triple in zip(*ranks):
        for row in triple:
            key = row["agent"], row["rule"]
            if key not in result:
                result[key] = dict(row, ref=f"G{len(result)+1}")
    return list(result.values())


def repeats(directory, start, end, log):
    """Count reports mentioning an agent and rule, never sum overlapping alert counts."""
    from patrol_notifications import DIGEST_REASONS
    counts = Counter()
    names, topics = {}, {}
    unreadable = 0
    for day in (start, end):
        for path in sorted(directory.glob(f"{day:%Y%m%d}-*-patrol.json")):
            try:
                entry = json.loads(path.read_bytes())
                if entry["mode"] != "patrol" or not start <= datetime.fromisoformat(entry["created"]) < end:
                    continue
                stored = entry["analysis"]
                refs = {ref: case for case in stored.get("telegram_cases", [])
                        if case.get("telegram_skip_reason") in DIGEST_REASONS
                        for ref in case.get("candidate_refs", [])}
                whole = stored.get("telegram_skip_reason") in DIGEST_REASONS
                in_report = set()
                for row in entry["context"]["candidates"]:
                    if not whole and row.get("case_ref") not in refs:
                        continue
                    key = str(row["agent_id"]), str(row["rule_id"])
                    if key[0] == "000":  # Multiple syslog devices can share the manager.
                        continue
                    name = row.get("agent_name") or row.get("sample", {}).get("agent", {}).get("name")
                    if name:
                        names[key] = str(name)[:120]
                    case = refs.get(row.get("case_ref"), {})
                    title = str(case.get("summary", "")).split("\n", 1)[0]
                    if title.startswith("## Тема: "):
                        topics[key] = title.removeprefix("## Тема: ")[:80]
                    in_report.add(key)
                counts.update(in_report)
            except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
                unreadable += 1
                log.warning("Daily patrol report unreadable %s (%s)", path.name, type(error).__name__)
    return [{"agent": k[0], "rule": k[1], "name": names.get(k, ""), "reports": n,
             **({"last_title": topics[k]} if k in topics else {})}
            for k, n in counts.most_common() if n > 1], unreadable


def collect(soc, client, start, end):
    def optional(label, fn, *args):
        try:
            return fn(*args)
        except Exception as exc:
            soc.LOG.warning("Daily source unavailable source=%s error=%s", label, type(exc).__name__)
            return None

    context = soc.alert_summary(client, start, end)
    today = metrics(context)
    def comparison():
        return metrics(soc.alert_summary(client, start - DAY, start))
    prior = optional("previous", comparison)
    current = optional("groups", groups, soc, client, start, end)
    old = optional("previous_groups", groups, soc, client, start - DAY, start) if prior else None
    deferred, unreadable = repeats(soc.REPORTS / "patrol", start, end, soc.LOG)
    context["daily"] = {
        "previous_start": soc.stamp(start - DAY), "current": today, "previous": prior,
        "groups_available": current is not None, "previous_groups_available": old is not None,
        "groups": ranked(current, old), "repeats": deferred, "unreadable_patrol": unreadable,
        "mcp_end": inclusive_end(end), "previous_mcp_end": inclusive_end(start),
    }
    soc.LOG.info("Daily comparison start=%s end=%s alerts=%s previous=%s groups=%s repeats=%d",
                 context["start"], context["end"], today["total"], prior and prior["total"],
                 len(current) if current is not None else None, len(deferred))
    return context


async def agent_snapshot(session, usage, cfg, log):
    """Read only totals in the existing authenticated session. Respect the shared tool budget."""
    if usage["tool_calls"] + 2 >= cfg["max_tool_calls"]:
        return None
    counts = []
    try:
        for arguments in ({"limit": 1}, {"status": "active", "limit": 1}):
            usage["tool_calls"] += 1
            reply = await asyncio.wait_for(session.call_tool("get_wazuh_agents", arguments=arguments), timeout=15)
            if reply.isError:
                raise ValueError("Agents query failed")
            from mcp_results import decode_reply
            body = decode_reply(reply)
            if body.get("partial"):
                raise ValueError("Partial agent count")
            data = body["data"]
            count = data["total_affected_items"]
            if body.get("error") or data.get("total_failed_items") or type(count) is not int or count < 0:
                raise ValueError("Incomplete agents")
            counts.append(count)
        if counts[1] > counts[0]:
            raise ValueError("Inconsistent agents")
        log.info("Daily MCP agents total=%d active=%d", *counts)
        return {"total": counts[0], "active": counts[1]}
    except Exception as error:
        usage["tool_errors"] += 1
        log.warning("Daily agents unavailable (%s)", type(error).__name__)
        return None


def initial(context, clean, limit):
    """Keep counters and complete rows, with an explicit scope for each list."""
    d = context["daily"]
    obj = {"start": context["start"], "end": context["end"],
           **{k: v for k, v in d.items() if k not in ("groups", "repeats")},
           "group_count": len(d["groups"]), "repeat_count": len(d["repeats"]),
           "groups": [], "repeats": [], "windows": {}}
    def dump():
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if len(dump()) > limit:
        raise ValueError("Daily counters exceed initial context limit")
    for key, value in context.get("windows_events", {}).items():
        obj["windows"][key] = clean(value)
        if len(dump()) > limit // 3:
            obj["windows"].pop(key)
    for key, rows in (("repeats", d["repeats"][:5]), ("groups", d["groups"])):
        for row in rows:
            obj[key].append(clean(row))
            if len(dump()) > limit:
                obj[key].pop()
                break
    return dump()


def number(value):
    return "—" if value is None else f"{value:,}".replace(",", " ")


def change(now, before):
    if before is None or now is None:
        return "—"
    if now == before:
        return "0"
    if before == 0:
        return "+" + number(now)
    diff = (now - before) * 100 / before
    return ("+" if diff > 0 else "−") + ("<0,1" if abs(diff) < 0.1 else
                                         f"{abs(diff):.1f}".replace(".", ",")) + "%"


def plain(text, clean, limit):
    from patrol_notifications import operator_text
    if not isinstance(text, str):
        return ""
    text = " ".join(operator_text(clean(text)).split())
    text = re.sub(r"[*#|<>\x60\[\]]", "", text).strip()
    return text if len(text) <= limit else text[:limit-1].rstrip() + "…"


def prepare_card(analysis, context, usage, clean):
    d = context["daily"]
    start, end = (datetime.fromisoformat(context[k]) for k in ("start", "end"))
    period = f"{start:%d.%m.%Y %H:%M} – {end:%d.%m.%Y %H:%M} МСК"
    summary = plain(analysis.get("summary"), clean, 320) if analysis.get("structured") else ""
    if not summary:
        summary = "Заключение недоступно. Проверьте зарегистрированные события."
    tasks = analysis.pop("daily_actions", None)
    sent = usage.get("daily_groups", {}).get("sent", len(d["groups"]))
    lookup = {row["ref"]: row for row in d["groups"][:sent]}
    actions = []
    used = set()

    def node(row):
        name = plain(row["name"], clean, 70)
        return f"{name} (агент id {row['agent']})" if name else f"Агент {row['agent']}"

    if not isinstance(tasks, list) or not analysis.get("structured"):
        tasks = []
    for task in tasks:
        if not isinstance(task, dict):
            continue
        ref = task.get("ref")
        title = plain(task.get("title"), clean, 75)
        action = plain(task.get("action"), clean, 170)
        if not title or not action or not isinstance(ref, str) or ref not in lookup or ref in used:
            continue
        row = lookup[ref]
        latest = datetime.fromisoformat(row["latest"])
        delta = change(row["count"], row["previous"])
        trend = f" ({delta})" if delta not in ("—", "0") else ""
        actions.append(f"**{title}**\n{node(row)} · правило {row['rule']}\n"
                       f"Срабатываний {number(row['count'])}{trend} · последнее {latest:%d.%m %H:%M}\n{action}")
        used.add(ref)
        if len(actions) == 3:
            break

    current = d["current"]
    previous = d["previous"] or {}
    reaction = usage.get("active_response", {})
    published = reaction.get("unique_ips")
    front = ["## Заключение\n\n> " + summary]
    if not d["groups_available"] or not current["total"]:
        front.append("**Внимание.** " + ("Нет алертов за период. Проверьте сбор данных."
                      if not current["total"] else "Недоступна разбивка по узлам и правилам."))
    if actions:
        front.append("## Требуют внимания\n\n" + "\n\n".join(actions))
    if published is not None:
        front.append(f"**Активная реакция** · уникальных IP за 24 часа в публикациях SOC — {published}.")
    elif reaction.get("status") == "error":
        front.append("Сведения о публикациях SOC недоступны.")

    rows = ["## Динамика за 24 часа", "", "| Показатель | Сейчас | Ранее | Изменение |",
            "| --- | ---: | ---: | ---: |"]
    for key, label in (("total", "Алерты"), ("level10", "Уровень 10+"), ("level12", "Уровень 12+"), ("level15", "Уровень 15")):
        n, old = current[key], previous.get(key)
        rows.append(f"| {label} | {number(n)} | {number(old)} | {change(n, old)} |")
    if published is not None:
        old = reaction.get("previous_unique_ips")
        rows.append(f"| Опубликовано IP | {published} | {number(old)} | {change(published, old)} |")
    details = ["\n".join(rows)]
    if not previous:
        details.append("Предыдущие 24 часа недоступны для сравнения.")
    details.append(f"**Предыдущие 24 часа** · {start-DAY:%d.%m %H:%M} – {start:%d.%m %H:%M} МСК")
    agents = d.get("agents")
    details.append("**Агенты на момент проверки** · " + (
        f"активны {agents['active']} из {agents['total']}." if agents else "состояние недоступно."))
    important = sorted(d["groups"], key=lambda r: (r["ref"] in used, r["max_level"], r["count"]),
                       reverse=True)[:6]
    if important:
        details.append("## Срабатывания по узлам · уровень 10+\n\n"
                       "| Узел | Правило | Сейчас | Ранее |\n| --- | --- | ---: | ---: |\n" +
                       "\n".join(f"| {node(r)} | {r['rule']} | {number(r['count'])} | {number(r['previous'])} |"
                                 for r in important))
    if d["repeats"]:
        details.append("## Повторные наблюдения патруля\n\n"
                       "| Узел | Правило | Последняя тема | Отчётов |\n| --- | --- | --- | ---: |\n" +
                       "\n".join(f"| {node(r)} | {r['rule']} | {plain(r.get('last_title'), clean, 60) or '—'} "
                                 f"| {r['reports']} |" for r in d["repeats"][:5]))
    analysis["daily_card"] = {"period": period, "front": front, "details": details}
    analysis["technical_report"] += "\n\n## Утренняя сводка\n\n" + period + "\n\n" + "\n\n".join(front[1:] + details)
