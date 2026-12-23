import json
import re
from telegram_format import utf16_length

PRIORITIES = {
    "critical": ("🔴", "КРИТИЧЕСКИЙ"),
    "high": ("🟠", "ВЫСОКИЙ"),
    "medium": ("🟡", "СРЕДНИЙ"),
    "low": ("🔵", "НИЗКИЙ"),
    "informational": ("⚪", "ИНФОРМАЦИОННЫЙ"),
    "undetermined": ("⚪", "НЕ ОПРЕДЕЛЁН"),
}
CONFIDENCE = {
    "high": ("▰▰▰", "ВЫСОКАЯ"),
    "medium": ("▰▰▱", "СРЕДНЯЯ"),
    "low": ("▰▱▱", "НИЗКАЯ"),
    "undetermined": ("▱▱▱", "НЕ ОПРЕДЕЛЕНА"),
}
COMPROMISE = {
    "confirmed": ("🔴", "ПОДТВЕРЖДЕНА"),
    "likely": ("🟠", "ВЕРОЯТНА"),
    "not_confirmed": ("⚪", "НЕ ПОДТВЕРЖДЕНА"),
    "unlikely": ("🟢", "МАЛОВЕРОЯТНА"),
    "undetermined": ("⚪", "НЕ УСТАНОВЛЕНА"),
    "not_applicable": ("⚪", "НЕ ПРИМЕНИМО"),
}

def _first_json_object(text):
    decoder = json.JSONDecoder()
    for index, char in enumerate(text):
        if char != "{":
            continue
        try:
            value, _ = decoder.raw_decode(text[index:])
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(value, dict):
            return value
    return None

def _enum(value, allowed):
    value = str(value or "").strip().lower()
    aliases = {
        "moderate": "medium", "none": "informational", "info": "informational",
        "unknown": "undetermined", "not confirmed": "not_confirmed",
        "not-confirmed": "not_confirmed", "n/a": "not_applicable",
    }
    value = aliases.get(value, value)
    return value if value in allowed else "undetermined"

def _text(value, maximum=20000):
    if not isinstance(value, str):
        return ""
    return value.strip()[:maximum]

def parse_ai_report(raw):
    """Parse JSON envelope; malformed output is never promoted to high priority."""
    raw = str(raw or "").strip()
    obj = _first_json_object(raw)
    if obj is not None:
        summary = _text(obj.get("summary"), 16000)
        technical = _text(obj.get("technical_report"), 64000)
        if summary and technical:
            return {
                "priority": _enum(obj.get("priority"), set(PRIORITIES)),
                "confidence": _enum(obj.get("confidence"), set(CONFIDENCE)),
                "compromise_status": _enum(obj.get("compromise_status"), set(COMPROMISE)),
                "priority_reason": _text(obj.get("priority_reason"), 1000),
                "confidence_reason": _text(obj.get("confidence_reason"), 1000),
                "summary": summary,
                "technical_report": technical,
                "patrol_cases": obj.get("patrol_cases"),
                **({"daily_actions": obj["daily_actions"]} if "daily_actions" in obj else {}),
                "structured": True,
            }
    fallback = re.sub(r"^\s*```(?:json|markdown)?\s*", "", raw, flags=re.I)
    fallback = re.sub(r"\s*```\s*$", "", fallback)
    paragraphs = [line.strip() for line in fallback.splitlines() if line.strip()]
    summary = " ".join(paragraphs[:4])[:900]
    if not summary:
        summary = "AI не вернул корректное структурированное заключение. Требуется ручная проверка."
    return {
        "priority": "undetermined",
        "confidence": "undetermined",
        "compromise_status": "undetermined",
        "priority_reason": "Структурированный ответ модели не прошёл проверку.",
        "confidence_reason": "Автоматическая оценка не может быть подтверждена.",
        "summary": summary,
        "technical_report": fallback or "Пустой ответ AI.",
        "structured": False,
    }

def _truncate_utf16(text, maximum):
    text = str(text or "").strip()
    if utf16_length(text) <= maximum:
        return text
    suffix = "…"
    budget = maximum - utf16_length(suffix)
    out = []
    used = 0
    for word in text.split():
        add = (" " if out else "") + word
        size = utf16_length(add)
        if used + size > budget:
            break
        out.append(word)
        used += size
    return (" ".join(out) + suffix) if out else suffix

def telegram_summary_text(analysis, summary_limit=950):
    priority = PRIORITIES.get(analysis.get("priority"), PRIORITIES["undetermined"])
    confidence = CONFIDENCE.get(analysis.get("confidence"), CONFIDENCE["undetermined"])
    compromise = COMPROMISE.get(analysis.get("compromise_status"), COMPROMISE["undetermined"])
    summary = _truncate_utf16(analysis.get("summary", ""), summary_limit)
    status = telegram_status_line(analysis, compromise)
    return (
        f"**Приоритет:** **{priority[0]} {priority[1]}**\n"
        f"**Уверенность AI:** **{confidence[0]} {confidence[1]}**\n"
        f"{status}\n\n"
        f"**ВЫВОД**\n{summary}"
    )

def telegram_status_line(analysis, compromise):
    if analysis.get("hide_compromise"):
        return ""
    if "vulnerability_coverage" in analysis:
        return f"**Охват проверки:** {analysis['vulnerability_coverage']}"
    return f"**Компрометация:** **{compromise[0]} {compromise[1]}**"


def telegram_technical_preamble(analysis):
    priority = PRIORITIES.get(analysis.get("priority"), PRIORITIES["undetermined"])
    confidence = CONFIDENCE.get(analysis.get("confidence"), CONFIDENCE["undetermined"])
    compromise = COMPROMISE.get(analysis.get("compromise_status"), COMPROMISE["undetermined"])
    return (
        f"**Приоритет:** **{priority[0]} {priority[1]}**\n"
        f"**Уверенность AI:** **{confidence[0]} {confidence[1]}**\n"
        f"{telegram_status_line(analysis, compromise)}\n\n"
        f"**Основание приоритета:** {analysis.get('priority_reason') or 'Не указано'}\n\n"
        f"**Основание уверенности:** {analysis.get('confidence_reason') or 'Не указано'}\n\n"
        + analysis.get("technical_report", "")
    )
