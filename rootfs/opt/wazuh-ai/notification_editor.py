"""Edit selected text on delivery copies. Never give the editor a decision object or tools."""
import asyncio
from collections import Counter
import json
import re


def validate(settings):
    if not isinstance(settings, dict) or type(settings.get("enabled")) is not bool:
        raise ValueError("Invalid notification_editor.enabled")
    if not settings["enabled"]:
        return
    if settings.get("mode") != "on_overflow":
        raise ValueError("Invalid notification_editor.mode")
    for key in ("timeout_seconds", "max_fields", "max_input_chars", "max_output_tokens"):
        if type(settings.get(key)) is not int or settings[key] <= 0:
            raise ValueError("Invalid notification_editor." + key)
    if not isinstance(settings.get("instructions"), str) or not settings["instructions"].strip():
        raise ValueError("Missing notification_editor.instructions")
    profiles = settings.get("profiles")
    if not isinstance(profiles, dict):
        raise ValueError("Missing notification_editor.profiles")
    for limits in profiles.values():
        if not isinstance(limits, dict) or any(type(v) is not int or v < 1 for v in limits.values()):
            raise ValueError("Invalid field limit")


def _unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("Duplicate response key")
    return dict(pairs)


def _numbers(text):
    return Counter(re.findall(r"\d+(?:[.,:/-]\d+)*[a-zA-Z]*", text))


def _valid(text, source, limit):
    if not isinstance(text, str) or not text.strip() or len(text) > limit:
        return False
    if not text.isprintable() or text.endswith(("…", "...")) or text[-1] not in ".!?":
        return False
    if re.search(r"[<>@#*|\[\]{}~]|://|\x60", text):
        return False
    if _numbers(text) != _numbers(source):
        return False
    # Reject obvious changes to polarity. This is a conservative guard, not a semantic proof.
    negation = r"\b(?:не|нет|без|никогда|отсутств\w*)\b"
    return bool(re.search(negation, source, re.I)) == bool(re.search(negation, text, re.I))


async def _request(soc, settings, payload):
    from openai import AsyncOpenAI
    async with AsyncOpenAI(api_key=soc.CREDS["openai_api_key"], max_retries=0,
                           timeout=settings["timeout_seconds"]) as client:
        response = await client.responses.create(
            model=soc.CFG["preparation_model"], store=False, instructions=settings["instructions"],
            input=payload, max_output_tokens=settings["max_output_tokens"])
    if response.status != "completed":
        raise ValueError("Incomplete response")
    return json.loads(response.output_text, object_pairs_hook=_unique)


async def _bounded(soc, settings, payload):
    return await asyncio.wait_for(_request(soc, settings, payload), timeout=settings["timeout_seconds"])


def edit(soc, profile, records, text_fields):
    """At most one bounded request. The caller, not configuration, defines writable fields."""
    copies = [dict(row) for row in records]
    try:
        settings = soc.CFG.get("notification_editor")
        if not settings or not settings.get("enabled") or not soc.CFG.get("preparation_model"):
            return copies
        validate(settings)
        limits = settings["profiles"].get(profile, {})
        jobs, targets = {}, {}
        overflow = 0
        size = 2
        for row in copies:
            for field in text_fields:
                limit, value = limits.get(field), row.get(field)
                if limit is None or not isinstance(value, str) or len(value) <= limit:
                    continue
                overflow += 1
                if len(jobs) >= settings["max_fields"] or len(value) > settings["max_input_chars"]:
                    continue
                key = "f" + str(len(jobs))
                job = {"field": field, "max_chars": limit, "text": value}
                cost = len(json.dumps({key: job}, ensure_ascii=False)) - 2 + (2 if jobs else 0)
                if size + cost > settings["max_input_chars"]:
                    continue
                size += cost
                jobs[key], targets[key] = job, (row, field)
        if not overflow:
            return copies
        changed = 0
        if jobs:
            answers = asyncio.run(_bounded(soc, settings, json.dumps(jobs, ensure_ascii=False)))
            if not isinstance(answers, dict) or answers.keys() != jobs.keys():
                raise ValueError("Unexpected editor keys")
            for key, job in jobs.items():
                answer = answers[key]
                if not _valid(answer, job["text"], job["max_chars"]):
                    continue
                cleaned = soc.clean_report(answer)
                if cleaned != answer:
                    continue
                row, field = targets[key]
                row[field] = cleaned
                changed += 1
        soc.LOG.info("Notification editor profile=%s overflow=%d submitted=%d edited=%d originals=%d",
                     profile, overflow, len(jobs), changed, overflow - changed)
        return copies
    except Exception as exc:
        soc.LOG.warning("Notification editor fallback profile=%s error=%s", profile, type(exc).__name__)
        return [dict(row) for row in records]
