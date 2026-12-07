"""Telegram delivery threshold and the daily digest of deferred patrol reports."""

import json
import re
from datetime import datetime


MINIMUM_PRIORITY = "medium"
DEFERRED = "below_min_priority"
PRIORITIES = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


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
    if usage.get("active_response", {}).get("published", 0):
        return None
    candidates = context.get("candidates")
    if not candidates or context.get("candidate_count", len(candidates)) != len(candidates):
        return None
    special = {"40112", *map(str, config.get("special_rule_ids", []))}
    for candidate in candidates:
        level = candidate.get("level")
        if (type(level) is not int or level >= 13 or str(candidate.get("rule_id")) in special
                or candidate.get("reason") in {"critical", "special_rule"}):
            return None
    return minimum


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
            if patrol.get("mode") != "patrol" or patrol.get("analysis", {}).get("telegram_skip_reason") != DEFERRED:
                continue
            created = datetime.fromisoformat(patrol["created"])
            if start <= created < end:
                time = created.astimezone(start.tzinfo).strftime("%H:%M")
                lines.append(f"- {time} {summary_line(patrol.get('summary'))}")
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
            log.warning("Patrol digest skipped unreadable report %s (%s)", path.name, type(error).__name__)
    if lines:
        analysis["summary"] += f"\n\n**Отчётов патруля ниже порога Telegram:** {len(lines)}."
        details = "\n".join(lines)
        analysis["technical_report"] = (
            "## Отчёты патруля ниже порога Telegram\n\n" + details + "\n\n" + analysis["technical_report"]
        )
