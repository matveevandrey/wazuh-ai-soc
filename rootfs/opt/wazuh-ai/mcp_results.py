"""MCP 5.3 completeness trailer. Never interpret text inside an encoded field as a notice."""
import json
import re

MARKER = "\n\n[Result completeness: PARTIAL]"
CUT = re.compile(r"(?m)^- response: cut at ([0-9,]+) characters\b")
OLD = re.compile(r"\n\n\[Truncated: the result exceeded ([0-9,]+) characters\.")


class Truncated(ValueError):
    truncated = True


def split(text):
    """Return document, bounded issue codes, and the optional response cut size."""
    body, sep, note = text.replace("\r\n", "\n").partition(MARKER)
    cut = CUT.search(note) if sep else OLD.search(body)
    if cut or body.rstrip().endswith("\n\n[Truncated]"):
        body = body.split("\n\n[Truncated]", 1)[0].split("\n\n[Truncated:", 1)[0]
        return body, ["response_cut"], int(cut[1].replace(",", "")) if cut else 0
    if not sep:
        return body, [], None
    # Diagnostics can contain URLs, query text and credentials. Only pass known categories.
    issues = [key for key, pattern in (
        ("timeout", "timed out|timeout"), ("shards", "shard"),
        ("mapping", "mapped|mapping|indices match"), ("manager", "manager|failed_items"),
        ("feed", "epss|kev|feed"), ("indexer", "indexer"),
    ) if re.search(pattern, note, re.I)]
    return body, issues or ["missing_data"], None


def inspect_payload(payload):
    parts = payload.get("content") or []
    text = "\n".join(p.get("text", "") for p in parts if isinstance(p, dict) and p.get("type") == "text")
    return split(text)


def unpack(text, structured=None):
    raw, issues, cut = split(text)
    if cut is not None:
        raise Truncated("MCP truncated the result")
    value = structured
    if value is None:
        raw = raw.strip().lstrip("\ufeff")
        if not raw.startswith(("{", "[")):
            label, newline, body = raw.partition("\n")
            if newline and label.rstrip().endswith(":"):
                raw = body.strip()
        if raw.startswith("GCF profile=generic"):
            from gcf import decode_generic
            value = decode_generic(raw)
        else:
            value = json.loads(raw)
    if issues:
        if not isinstance(value, dict):
            value = {"data": value}
        value = dict(value, partial=True, mcp_issues=issues)
    return value


def decode_reply(reply):
    if getattr(reply, "isError", False):
        raise ValueError("MCP tool error")
    text = "\n".join(p.text for p in getattr(reply, "content", ()) or () if getattr(p, "type", "text") == "text")
    return unpack(text, getattr(reply, "structuredContent", None))


# Shared by the SOC and the gateway. Discovery never grants access to arbitrary tools.
INVENTORY = {
    "search_installed_software": "поиск установленных пакетов и версий",
    "search_service_inventory": "поиск служб, их состояния и типа запуска",
    "search_process_inventory": "поиск процессов на момент сбора",
    "get_agent_services": "службы отдельного узла",
    "get_agent_hotfixes": "зарегистрированные исправления узла",
    "get_agent_os": "ОС, версия и сборка узла",
}


def inventory_guidance(allowed):
    lines = []
    for name, purpose in INVENTORY.items():
        if name not in allowed:
            continue
        props = (getattr(allowed[name], "inputSchema", None) or {}).get("properties", {})
        if "service_id" in props:
            purpose += ", service_id для точного системного идентификатора службы"
        lines.append(f"{name} — {purpose}.")
    if not lines:
        return ""
    return "\n" + "\n".join(lines) + (
        "\nИспользуй инвентаризацию по необходимости, только с параметрами из схемы. "
        "Для нескольких узлов сначала используй доступный массовый поиск с фильтрами и группировкой по агенту. "
        "Уточняй детали адресно. Сопоставляй по ID агента. "
        "Различай системное и отображаемое имя службы, установку, состояние службы и снимок процессов. "
        "Учитывай время сбора, полную сборку ОС и применимость исправлений. "
        "Отсутствие процесса или отдельной записи об исправлении не доказывает отсутствие ПО или защиты. "
        "Различай total_matches (записи), total_groups (группы), affected_agents (узлы) и coverage (охват). "
        "Проверь has_more, offset, next_offset, partial и неполные списки внутри групп. Если охват неизвестен, укажи это. "
        "Продолжай выборку в пределах бюджета. Узлы без инвентаризации и непроверенные страницы "
        "не считай отрицательными результатами. Покажи подтверждённые совпадения и границы проверки."
    )


def redact_inventory(value):
    """Process arguments and service command lines can contain credentials."""
    if isinstance(value, dict):
        return {k: redact_inventory(v) for k, v in value.items()
                if re.sub("[^a-z]", "", k.lower()) not in
                {"commandline", "processcommandline", "argv", "argvs", "args", "cmd", "cmdline"}}
    if isinstance(value, list):
        return [redact_inventory(v) for v in value]
    return value


def inventory_summary(doc):
    """Keep counters separate from inventory rows, even for empty matches."""
    if not isinstance(doc, dict):
        return {}
    data = doc.get("data", doc)
    if not isinstance(data, dict):
        return {}
    page = doc.get("page") or {}
    meta = {}
    for source in (data, page):
        if isinstance(source, dict):
            for k in ("total_matches", "total_groups", "affected_agents", "total_affected_items",
                      "total_failed_items", "matches_without_version", "returned", "offset", "next_offset", "has_more"):
                if type(source.get(k)) in (int, bool):
                    meta[k] = source[k]
    coverage = data.get("coverage")
    if isinstance(coverage, dict):
        meta["coverage"] = {k: v for k, v in coverage.items() if type(v) is int}
    if doc.get("partial") or data.get("partial") or meta.get("total_failed_items") or data.get("failed_items"):
        meta["partial"] = True
    if meta.get("coverage", {}).get("agents_without_inventory") or meta.get("matches_without_version"):
        meta["partial"] = True
    if meta.get("has_more") and "next_offset" not in meta and meta.get("returned"):
        meta["next_offset"] = meta.get("offset", 0) + meta["returned"]
    return meta


def fit_inventory(doc, budget):
    """Preserve whole rows. Only advance a cursor by rows actually sent."""
    meta = inventory_summary(doc)
    meta.update(partial=True, sent=0)
    if isinstance(doc, dict) and doc.get("mcp_issues"):
        meta["mcp_issues"] = doc["mcp_issues"]
    meta.pop("next_offset", None)
    data = doc.get("data", doc) if isinstance(doc, dict) else {}
    field = next((k for k in ("groups", "packages", "processes", "services", "affected_items")
                  if isinstance(data, dict) and isinstance(data.get(k), list)), None)

    def encode(value):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    if field and data[field]:
        rows = data[field]
        offset = meta.get("offset", 0)
        total = meta.get({"groups": "total_groups", "affected_items": "total_affected_items"}.get(field, "total_matches"))
        low, high, best = 1, len(rows), None
        while low <= high:
            n = (low + high) // 2
            more = n < len(rows) or meta.get("has_more", False) or (total is not None and offset + n < total)
            page = dict(meta, sent=n, has_more=more, **{field: rows[:n]})
            if more:
                page["next_offset"] = offset + n
            result = encode(page)
            if len(result) <= budget:
                low, best = n + 1, result
            else:
                high = n - 1
        if best:
            return best
    for value in (dict(meta, retry_with_smaller_query=True), {"partial": True}, {}):
        result = encode(value)
        if len(result) <= budget:
            return result
    return ""
