"""Short response checks on the existing patrol timer."""

import asyncio
from datetime import timedelta
from html import escape

import active_response
from known_activity import documents, profiles
from respond_event import MAX_EVENT_AGE, candidate

FULL_PERIOD_SECONDS = 30 * 60
FIRST_TICK_SECONDS = 5 * 60
DECISION_TIMEOUT_SECONDS = 60


def full_patrol_due(now, previous_slot):
    slot, second = divmod(int(now.timestamp()), FULL_PERIOD_SECONDS)
    if previous_slot is None:
        return slot, second < FIRST_TICK_SECONDS
    return slot, slot > previous_slot


TEXT_FIELDS = ("reason", "timeout_reason")


def edited_publications(soc, rows):
    if not soc.CFG.get("notification_editor"):
        return rows
    from notification_editor import edit
    return edit(soc, "active_response", rows, TEXT_FIELDS)


def patrol_details(rows):
    """Use only the publications already scoped to this card."""
    lines = []
    for row in rows:
        if len(rows) > 1:
            lines.append("### " + row["ip"])
        if row.get("reason"):
            lines.append("**Причина** — " + row["reason"])
        if row.get("timeout_reason"):
            lines.append("**Выбор срока** — " + row["timeout_reason"])
    return "## Обоснование блокировки\n\n" + "\n\n".join(lines) if lines else ""


def _size(text):
    return len(text.encode("utf-16-le")) // 2


def _chunks(text, room):
    """Split plain text before escaping. Keep all characters, including non-BMP ones."""
    start = used = 0
    boundary = None
    for i, char in enumerate(text):
        width = 2 if ord(char) > 65535 else 1
        if used + width > room:
            end = boundary if boundary and boundary > start else i
            yield text[start:end]
            start = end
            used = _size(text[start:i])
        used += width
        if char.isspace():
            boundary = i + 1
    if start < len(text):
        yield text[start:]


def notifications(rows, local_tz, max_chars):
    if not rows:
        return
    head = "SOC добавил IP в список блокировки" if len(rows) == 1 else "SOC добавил адреса в список блокировки"
    head = f"🛡 <b>{head}</b>\n\n"
    foot = "\n\n" + ("Запись доступна MikroTik для загрузки." if len(rows) == 1
                     else "Записи доступны MikroTik для загрузки.")
    # Telegram counts visible text. Reserve space for headings and repeated identifiers.
    room = max(600, min(int(max_chars), 4096)) - _size(head + foot)
    current = ""
    for row in rows:
        host = " ".join(str(row["agent_name"]).split())[:100]
        timeout = row["timeout"]
        end = active_response.utc(row["expires_at"]).astimezone(local_tz)
        unit = {"s": "сек", "m": "мин", "h": "ч", "d": "дн"}[timeout[-1]]
        identity = (f'<code>{escape(row["ip"])}</code> · <b>{timeout[:-1]} {unit}</b>'
                    f' · до {end:%d.%m %H:%M:%S} МСК\n')
        origin = (f'Обнаружено на {escape(host)} · агент <code>{escape(str(row["agent_id"]))}</code>'
                  f' · Rule <code>{escape(str(row["rule_id"]))}</code>\n')
        details = f'Причина — {row["reason"]}'
        if row.get("timeout_reason"):
            details += "\nВыбор срока — " + row["timeout_reason"]
        # Count host characters before escaping. Do not cut an HTML entity.
        available = room - _size(identity + origin) + _size(escape(host)) - _size(host)
        for part, chunk in enumerate(_chunks(details, max(1, available))):
            block = identity + (origin if not part else "") + escape(chunk)
            if current and _size(current + "\n\n" + block) > room:
                yield head + current + foot
                current = ""
            current = (current + "\n\n" if current else "") + block
    if current:
        yield head + current + foot


def log_publications(soc, results, mode):
    published = [row for row in results if row["status"] == "published"]
    for row in published:
        soc.LOG.info("Active response published mode=%s ip=%s timeout=%s agent=%s rule=%s alert=%s",
                     mode, row["ip"], row["timeout"], row["agent_id"], row["rule_id"], row["alert_id"])
    return published


def announce(soc, results):
    send_publications(soc, log_publications(soc, results, "fast"), "fast")


def send_publications(soc, published, mode, *, prepared=False):
    if not published or not soc.CFG.get("telegram_enabled") or not soc.CFG.get("telegram_active_response", True):
        return
    try:
        rows = published if prepared else edited_publications(soc, published)
        for text in notifications(rows, soc.LOCAL_TZ, soc.CFG.get("telegram_max_chars", 4096)):
            message = soc.telegram_request("sendMessage", {
                "chat_id": soc.CREDS["telegram_chat"],
                "text": text,
                "parse_mode": "HTML", "disable_web_page_preview": True,
            })
            message_id = message.get("message_id")
            if type(message_id) is not int:
                raise ValueError("Missing Telegram message ID")
            soc.LOG.info("Active response Telegram delivered mode=%s published=%d message_id=%d",
                         mode, len(published), message_id)
    except Exception as error:
        soc.LOG.warning("Active response Telegram unavailable mode=%s (%s)", mode, type(error).__name__)


async def decide(soc, prompt, groups, timeouts, blocks, related):
    return await asyncio.wait_for(
        active_response.request_decisions(soc, prompt, groups, timeouts, blocks=blocks, related=related),
        timeout=DECISION_TIMEOUT_SECONDS,
    )


def run(soc, client, now):
    path = soc.CONF / "active-response.json"
    if not path.exists():
        return
    config, timeouts, networks = active_response.load_config(path)
    if not config["enabled"]:
        soc.LOG.info("Fast response disabled")
        return
    start = now - MAX_EVENT_AGE
    end = now - timedelta(minutes=soc.CFG["indexing_delay_minutes"])
    if end <= start:
        soc.LOG.info("Fast response: no interval after indexing delay")
        return
    from vulnerability_events import INCIDENT
    docs = documents(client, soc.ALERT_INDEX, [
        soc.time_filter(start, end), INCIDENT,
        {"range": {"rule.level": {"gte": 12, "lte": 15}}},
        active_response.source_query(config),
    ], extra_source=active_response.evidence_fields(), include_windows_signatures=True)
    if not docs:
        soc.LOG.info("Fast response: alerts=0 candidates=0 llm=false")
        return
    seen = {key: value for key, value in soc.load_state("fast_response", {}).items()
            if active_response.utc(value) >= start}
    old_entries = active_response.load_state(active_response.STATE)
    active_ips = {row["ip"] for row in old_entries if active_response.expires(row) > now}
    published_ids = {aid for row in old_entries for aid in row["alert_ids"]}
    known_profiles = tuple(profiles().values())
    groups = {}
    for event in docs.values():
        try:
            _, eligible = candidate(soc, event, config, networks, now, known_profiles=known_profiles)
        except ValueError:
            continue
        for ip, alerts in eligible.items():
            if ip in active_ips:
                continue
            for aid, row in alerts.items():
                if aid not in seen and aid not in published_ids:
                    groups.setdefault(ip, {})[aid] = row
    soc.LOG.info("Fast response: alerts=%d candidates=%d llm=%s",
                 len(docs), len(groups), str(bool(groups)).lower())
    if not groups:
        return
    prompt = active_response.decision_prompt(soc.CONF, "fast-response.txt")
    blocks = active_response.history_for_decision(soc, "fast", groups, old_entries, now, config)
    related = active_response.related_events(soc, client, config, networks, groups, "fast")
    proposals, exposed = asyncio.run(decide(soc, prompt, groups, timeouts, blocks, related))
    results, _ = active_response.commit_proposals(proposals, exposed, timeouts, config, soc.clean_report)
    for alerts in exposed.values():
        seen.update((aid, row["timestamp"]) for aid, row in alerts.items())
    announce(soc, results)
    soc.save_state("fast_response", seen)


def dispatch(soc, client):
    now = soc.utcnow()
    state = soc.load_state("fast_dispatch", {})
    slot, full_due = full_patrol_due(now, state.get("full_slot"))
    try:
        run(soc, client, now)
    except Exception as error:
        soc.LOG.warning("Fast response unavailable (%s)", type(error).__name__)
    if full_due:
        soc.run_patrol(client)
    if state.get("full_slot") is None or slot > state["full_slot"]:
        soc.save_state("fast_dispatch", {"full_slot": slot})
