"""Telegram delivery threshold and the daily digest of deferred patrol reports."""

import json
import re
from datetime import datetime


MINIMUM_PRIORITY = "medium"
DEFERRED = "below_min_priority"
INCOMPLETE = "assessment_incomplete"
DIGEST_REASONS = {DEFERRED, INCOMPLETE}
PRIORITIES = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
EVENT_QUERIES = {"get_wazuh_alerts", "search_security_events"}
DIAGNOSTIC = re.compile(
    r"\b(?:MCP|МСР|recovered_mcp|partial_mcp|unreadable_mcp|mcp_\w+|max_(?:total_)?tool_\w+|"
    r"total_matches|selected_group_count|skipped_by_policy|high_event_rate|skip_ai|context_only|"
    r"get_wazuh_alerts|search_security_events|get_selected_events|case_ref|next_offset)\b"
    r"|(?:received|sent|limit|raw_chars|sent_chars)\s*[:=]|предел страницы|охват исходных событий"
    r"|выборка для AI|исключен[оы] профил|исключены политик|локальн\w+ анализатор", re.I
)


def operator_text(text):
    """Keep operational prose. Diagnostic details belong in saved reports."""
    return "\n".join(line for line in text.splitlines() if not DIAGNOSTIC.search(line)).strip()


def operator_details(item, conclusion, clean):
    seen = {conclusion.casefold()}
    blocks = []
    for key, title in (("timeline", "Хронология"), ("evidence", "Доказательства"),
                       ("impact_limit", "Что влияет на решение"), ("actions", "Рекомендации")):
        rows = item.get(key)
        if not isinstance(rows, list):
            continue
        lines = []
        for value in rows[:5]:
            if not isinstance(value, str):
                continue
            text = " ".join(operator_text(clean(value)).split())[:400]
            if text and text.casefold() not in seen:
                seen.add(text.casefold())
                lines.append((f"{len(lines)+1}. " if key == "actions" else "- ") + text)
        if lines:
            blocks.append("## " + title + "\n\n" + "\n".join(lines))
    return "\n\n".join(blocks)
REACTION_STATUS = {
    "not_configured": "Настройки реакции отсутствуют.",
    "disabled": "Активная реакция отключена.",
    "unstructured": "Этап пропущен: структурированная оценка отчёта недоступна.",
    "report_priority": "Этап пропущен по приоритету общего отчёта.",
    "report_confidence": "Этап пропущен по уверенности общего отчёта.",
    "no_eligible_evidence": "На этапе реакции не найдено подходящих доказательств.",
    "error": "Этап завершился ошибкой. Результат недоступен.",
}


def alert_scope(row):
    return str(row.get("agent_id", "")), str(row.get("rule_id", ""))


def response_observation(reaction, scopes):
    decisions = reaction.get("decisions", [])
    if scopes is not None:
        decisions = [row for row in decisions if alert_scope(row) in scopes]
    published = sum(row.get("status") == "published" for row in decisions)
    if published:
        return f"Опубликовано в списке SOC: {published}."
    if any(row.get("status") == "fetch_limit" for row in decisions):
        return "Публикация пропущена по лимиту размера RouterOS Fetch."
    if any(row.get("status") == "already_active" for row in decisions):
        return "Адрес уже в списке SOC. Срок сохранён."
    assessments = case_assessments(reaction, scopes)
    if len(assessments) == 1:
        status = assessments[0].get("status")
        message = {"observe": "Продолжить наблюдение.", "insufficient_evidence": "Данных для публикации недостаточно.",
                   "assessment_unavailable": "Оценка IP недоступна.", "not_published": "Публикация не выполнена."}
        if status in message:
            return message[status]
    if reaction.get("status") == "evaluated":
        return "Публикаций для этого случая нет." if scopes is not None else "Этап завершён. Публикаций нет."
    return REACTION_STATUS.get(reaction.get("status"), "Данные об этапе недоступны.")


def case_assessments(reaction, scopes):
    rows = reaction.get("assessments", [])
    if scopes is None:
        return rows
    return [row for row in rows if any(tuple(pair) in scopes for pair in row["scopes"])]


def query_counts(query):
    def display(value):
        if isinstance(value, dict):
            value = value.get("events")
        return str(value) if type(value) is int and value >= 0 else "—"

    return tuple(display(query.get(key)) for key in ("total_matches", "received", "sent"))


def add_patrol_observations(analysis, usage, candidates=None):
    scopes = {alert_scope(row) for row in candidates} if candidates is not None else None
    queries = [row for row in usage.get("mcp_coverage", [])
               if row.get("tool") in EVENT_QUERIES and (scopes is None or alert_scope(row) in scopes)]
    if len(queries) == 1:
        found, _, sent = query_counts(queries[0])
        if found == sent == "0":
            coverage = "Совпадений нет."
        elif found != "—" and sent != "—" and int(sent) <= int(found):
            coverage = f"{sent} из {found}."
        elif sent not in {"0", "—"}:
            coverage = f"{sent} · общий объём не установлен."
        else:
            coverage = "Выборка недоступна."
    elif queries:
        coverage = f"По {len(queries)} запросам · см. «Показать ещё»."
    else:
        coverage = "Отдельной выборки нет." if scopes is not None else "Выборка недоступна."
    analysis["investigation_coverage"] = coverage
    analysis["response_observation"] = response_observation(usage.get("active_response", {}), scopes)
    reaction = usage.get("active_response", {})
    notices = []
    for row in reaction.get("decisions", []):
        if scopes is not None and alert_scope(row) not in scopes:
            continue
        if row.get("status") == "published" and row.get("ip"):
            notices.append(f"{row['ip']} опубликован в списке SOC на {row.get('timeout', 'заданный срок')}.")
        elif row.get("status") == "fetch_limit":
            notices.append("Список SOC заполнен. Требуется проверка публикации.")
    if reaction.get("status") == "error":
        notices.append("Проверьте работу активной реакции.")
    analysis["operator_response"] = " ".join(dict.fromkeys(notices))
    details = []
    if queries:
        details = ["| Запрос | Найдено | MCP → AI | Ограничение |", "| --- | ---: | ---: | --- |"]
    for query in queries:
        agent, rule = alert_scope(query)
        name = "Алерты" if query["tool"] == "get_wazuh_alerts" else "Поиск"
        identifiers = [value for value in (f"ID {agent}" if agent else "", f"Rule {rule}" if rule else "") if value]
        if identifiers:
            name += " (" + ", ".join(identifiers) + ")"
        found, received, sent = query_counts(query)
        limits = [query[key] for key in ("status", "limit") if query.get(key) and query[key] != "none"]
        if "page_cap" in query:
            limits.append(f"предел страницы {query['page_cap']}")
        if "request_limit" in query:
            limits.append(f"повтор с limit={query['request_limit']}")
        if query.get("skipped_by_policy"):
            limits.append(f"исключено профилями: {query['skipped_by_policy']}")
        details.append(f"| {name} | {found} | {received} → {sent} | {', '.join(dict.fromkeys(limits)) or '—'} |")
    stop = usage.get("mcp_stop_reason")
    if scopes is None and stop in {"max_tool_calls", "max_total_tool_chars", "max_ai_rounds"}:
        details.extend(["", f"Дальнейшие запросы прекращены по лимиту `{stop}`."])
    if details:
        analysis["technical_report"] = "## Охват исходных событий\n\n" + "\n".join(details).strip() + "\n\n" + analysis["technical_report"]


def delivery_threshold(config, analysis, context, usage):
    """Return the applied threshold when a patrol card should only enter the digest."""
    if not (config.get("telegram_enabled") and config.get("telegram_patrol")):
        return None
    minimum = config.get("telegram_patrol_min_priority", MINIMUM_PRIORITY)
    priority = analysis.get("priority")
    if (analysis.get("structured") is not True
            or not isinstance(minimum, str) or minimum not in PRIORITIES
            or not isinstance(priority, str) or priority not in PRIORITIES
            or PRIORITIES[priority] >= PRIORITIES[minimum]):
        return None
    return None if requires_delivery(config, context, usage) else minimum


def requires_delivery(config, context, usage):
    if usage.get("active_response", {}).get("published", 0):
        return True
    candidates = context.get("candidates")
    if not candidates or context.get("candidate_count", len(candidates)) != len(candidates):
        return True
    special = {"40112", *map(str, config.get("special_rule_ids", []))}
    for candidate in candidates:
        level = candidate.get("level")
        if (type(level) is not int or level >= 13 or str(candidate.get("rule_id")) in special
                or candidate.get("reason") in {"critical", "special_rule"}):
            return True
    return False


def case_conclusion(summary):
    """Extract prose before rebuilding the card's heading and metadata."""
    for line in summary.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "|", "-")):
            continue
        plain = line.lstrip("> ").strip()
        if plain.startswith("**") and plain.endswith("**"):
            plain = plain[2:-2].strip()
        if re.match(r"^(?:\*\*)?(?:Тема|Узел|Период|События|Источник)\s*[:*]", plain, re.I):
            continue
        plain = re.sub(r"^(?:\*\*)?Вывод\s*:\**\s*", "", plain, flags=re.I)
        conclusion = re.split(r"\s+(?:\*\*)?(?:Узел|Период|События|Источник)\s*:", plain, maxsplit=1, flags=re.I)[0]
        if conclusion.strip():
            return " ".join(conclusion.split())[:600]
    return "Требуется ручная оценка события."


def prepare_cases(config, analysis, raw, context, usage, clean):
    """Split a complete, verified partition of the candidates into delivery cards."""
    candidates = context.get("candidates", [])
    by_ref = {row["case_ref"]: row for row in candidates if "case_ref" in row}
    if (analysis.get("structured") is not True or not isinstance(raw, list)
            or not by_ref or len(by_ref) != len(candidates)
            or context.get("candidate_count", len(candidates)) != len(candidates)):
        return []
    reaction = usage.get("active_response", {})
    published = [row for row in reaction.get("decisions", []) if row.get("status") == "published"]
    pair = alert_scope
    if (len(published) != reaction.get("published", 0)
            or any(pair(row) not in {pair(candidate) for candidate in candidates} for row in published)):
        return []
    used = set()
    cards = []
    for item in raw:
        if not isinstance(item, dict):
            return []
        refs = item.get("candidate_refs")
        if (not isinstance(refs, list) or not refs
                or any(not isinstance(ref, str) or ref not in by_ref for ref in refs)
                or len(refs) != len(set(refs)) or used.intersection(refs)):
            return []
        used.update(refs)
        priority = item.get("priority")
        if not isinstance(priority, str) or priority not in (*PRIORITIES, "undetermined"):
            return []
        fields = {}
        for field in ("title", "summary", "technical_report", "connection_reason"):
            value = item.get(field, "")
            if not isinstance(value, str):
                return []
            fields[field] = clean(value.strip()).strip()
        if (not all(fields[key] for key in ("title", "summary"))
                or (len(refs) > 1 and not fields["connection_reason"])):
            return []
        rows = [by_ref[ref] for ref in refs]
        hosts = {}
        for row in rows:
            agent = str(row["agent_id"])
            name = row.get("agent_name") or (row.get("sample", {}).get("agent") or {}).get("name")
            hosts[agent] = clean(str(name)) if name else hosts.get(agent, "unknow")
        node = ", ".join(f"{host} (агент id {agent})" for agent, host in hosts.items())
        title = " ".join(operator_text(fields["title"]).split()).lstrip("# ").removeprefix("Тема:").strip()[:100]
        title = title or "События безопасности"
        conclusion = case_conclusion(operator_text(fields["summary"]))
        header = [f"## Тема: {title}", f"Узел: {node}"]
        if context.get("start") and context.get("end"):
            start, end = [datetime.fromisoformat(context[key]) for key in ("start", "end")]
            last = f"{end:%H:%M:%S}" if start.date() == end.date() else f"{end:%d.%m.%Y %H:%M:%S}"
            header.append(f"Период: {start:%d.%m.%Y %H:%M:%S}–{last} МСК")
        summary = "\n\n".join((*header, conclusion))
        technical = fields["technical_report"]
        if fields["connection_reason"]:
            technical = "## Связь между событиями\n\n" + fields["connection_reason"] + "\n\n" + technical
        case_scopes = {pair(row) for row in rows}
        hits = [record for record in published if pair(record) in case_scopes]
        assessments = case_assessments(reaction, case_scopes)
        if assessments:
            from active_response import patrol_assessment_details

            technical = "## Активная реакция\n\n" + patrol_assessment_details(assessments) + "\n\n" + technical
        elif hits:
            lines = "\n".join(f"- {record['ip']} · {record['timeout']}" for record in hits)
            technical = "## Активная реакция\n\n" + lines + "\n\n" + technical
        confidence = item.get("confidence")
        compromise = item.get("compromise_status")
        case = {
            "candidate_refs": refs, "structured": True, "priority": priority,
            "confidence": confidence if confidence in ("low", "medium", "high") else "undetermined",
            "compromise_status": compromise if compromise in ("confirmed", "likely", "not_confirmed", "unlikely", "not_applicable") else "undetermined",
            "summary": summary, "technical_report": technical,
            "operator_details": operator_details(item, conclusion, clean),
            "digest_line": f"{node} — {title}. {conclusion}",
        }
        add_patrol_observations(case, usage, rows)
        case_context = {"candidates": rows}
        case_usage = {"active_response": {"published": len(hits)}}
        minimum = delivery_threshold(config, case, case_context, case_usage)
        if minimum:
            case.update(telegram_skip_reason=DEFERRED, telegram_min_priority=minimum)
        elif (priority == "undetermined" and config.get("telegram_enabled") and config.get("telegram_patrol")
              and not requires_delivery(config, case_context, case_usage)):
            case.update(telegram_skip_reason=INCOMPLETE, telegram_min_priority=config.get("telegram_patrol_min_priority", MINIMUM_PRIORITY))
        cards.append(case)
    return cards if used == by_ref.keys() else []


def summary_line(summary):
    parts = re.split(r"\n\s*\n", summary.strip()) if isinstance(summary, str) else []
    for part in parts:
        if part and not part.lstrip().startswith(("#", "|")):
            line = " ".join(part.lstrip("> ").split())
            if line:
                return line if len(line) <= 240 else line[:239].rstrip() + "…"
    return "Краткое заключение отсутствует."


def append_patrol_digest(analysis, context, report_directory, log):
    start = datetime.fromisoformat(context["start"])
    end = datetime.fromisoformat(context["end"])
    lines = []
    for path in sorted(report_directory.glob(f"{start:%Y%m%d}-*-patrol.json")):
        try:
            patrol = json.loads(path.read_bytes())
            if patrol.get("mode") != "patrol":
                continue
            created = datetime.fromisoformat(patrol["created"])
            if start <= created < end:
                time = created.astimezone(start.tzinfo).strftime("%H:%M")
                stored = patrol.get("analysis", {})
                if stored.get("telegram_skip_reason") == DEFERRED:
                    lines.append(f"- {time} {summary_line(patrol.get('summary'))}")
                for case in stored.get("telegram_cases", []):
                    reason = case.get("telegram_skip_reason")
                    if reason in DIGEST_REASONS:
                        status = " · оценка не завершена" if reason == INCOMPLETE else ""
                        lines.append(f"- {time} {summary_line(case.get('digest_line'))}{status}")
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
            log.warning("Patrol digest skipped unreadable report %s (%s)", path.name, type(error).__name__)
    if lines:
        analysis["summary"] += f"\n\n**Случаев патруля в суточной сводке:** {len(lines)}."
        details = "\n".join(lines)
        analysis["technical_report"] = (
            "## Случаи патруля без отдельного уведомления\n\n" + details + "\n\n" + analysis["technical_report"]
        )
