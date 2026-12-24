"""One bounded read-only fan-out on a local table in a Telegram dialog."""
import asyncio
from collections import Counter
import time

from telegram_local import FIELDS, QueryError, TOOL as QUERY, dump, get, tables

NAME = "batch_mcp_call"
TOOL = {
    "type": "function", "name": NAME, "strict": False,
    "description": (
        "Run one permitted read-only MCP tool for each matching local table row, using ONE dialog call. "
        "Use for the full selection, not just a sample. Reuse the original table and filters. "
        "bind maps MCP argument names to source field paths. arguments holds constant parameters. "
        "keep lists source fields to retain. select lists paths in each cleaned MCP response from its root "
        "(omit to keep full response). Returns local table with source_ref, source, state and result. "
        "Continue with next_offset. Inspect result via query_mcp_result. State ok means a readable reply, "
        "not proof of a match or absence."
    ),
    "parameters": {
        "type": "object", "additionalProperties": False, "required": ["tool", "table", "bind"],
        "properties": {
            "tool": {"type": "string"},
            "bind": {"type": "object", "additionalProperties": {"type": "string"}},
            "arguments": {"type": "object", "additionalProperties": True},
            "keep": FIELDS, "select": FIELDS,
            **{k: QUERY["parameters"]["properties"][k] for k in ("table","filters","refs","offset")},
            "limit": {"type": "integer", "minimum": 1},
        },
    },
}


def compatible(value, spec):
    """Reject obvious input mistakes locally. MCP validates the full advertised schema."""
    if "enum" in spec and value not in spec["enum"]:
        return False
    if "anyOf" in spec and not any(compatible(value, part) for part in spec["anyOf"]):
        return False
    types = spec.get("type")
    if types is None:
        return True
    if isinstance(types, str):
        types = [types]
    actual = {bool:"boolean", str:"string", int:"integer", float:"number",
              list:"array", dict:"object", type(None):"null"}.get(type(value))
    if actual not in types and not (actual == "integer" and "number" in types):
        return False
    if actual in ("number","integer"):
        return spec.get("minimum",value) <= value <= spec.get("maximum",value)
    if actual == "string":
        return spec.get("minLength",0) <= len(value) <= spec.get("maxLength",len(value))
    return True


def plan(q, permitted, store, cfg):
    if (not cfg["enabled"] or not isinstance(q, dict)
            or q.keys() - TOOL["parameters"]["properties"].keys()
            or not isinstance(q.get("tool"), str) or q["tool"] not in permitted
            or q["tool"] in (NAME, QUERY["name"])):
        raise QueryError("Выбери доступный инструмент MCP для чтения и проверь параметры серии.")
    schema = permitted[q["tool"]].inputSchema
    props = schema.get("properties", {})
    bind, fixed = q.get("bind"), q.get("arguments", {})
    if (not isinstance(bind, dict) or not bind or not isinstance(fixed, dict)
            or bind.keys() & fixed.keys() or (bind.keys() | fixed.keys()) - props.keys()
            or set(schema.get("required", [])) - bind.keys() - fixed.keys()):
        raise QueryError("Проверь названия и обязательные параметры MCP в bind и arguments.")
    if any(not compatible(value, props[key]) for key, value in fixed.items()):
        raise QueryError("Проверь типы и допустимые значения постоянных параметров MCP.")
    keep, select = q.get("keep", list(bind.values())), q.get("select", [])
    if not all(isinstance(v, list) and len(v) <= 16 and all(
            isinstance(k, str) and 0 < len(k) <= 480 for k in v)
            for v in (keep, select, list(bind.values()))):
        raise QueryError("Проверь пути полей bind, keep и select.")
    query = {k: q[k] for k in ("table","filters","refs","offset") if k in q}
    meta, matched, missing = store.matching(query)
    if (set(bind.values()) | set(keep)) - store.saved[meta["table"]][2]:
        raise QueryError("Неизвестное поле исходной таблицы в bind или keep.")
    offset, limit = q.get("offset", 0), q.get("limit", cfg["max_requests_per_batch"])
    if type(limit) is not int or not 1 <= limit <= cfg["max_requests_per_batch"] or offset > len(matched):
        raise QueryError("Проверь offset и максимальный размер серии.")
    if len(store.saved) >= store.max_tables or store.rows >= store.max_rows:
        raise QueryError("Нет места для новой таблицы.")
    limit = min(limit, store.max_rows - store.rows)
    rows, jobs = [], {}
    size = 64
    for ref, row in matched[offset:offset+limit]:
        args = {**fixed, **{k: get(row, path) for k, path in bind.items()}}
        entry = {"source_ref": ref, "source": {k: get(row, k) for k in keep}, "state": "not_started"}
        if any(type(args[k]) not in (str, int, float, bool) or args[k] == ""
               or args[k] == "[REDACTED]" for k in bind):
            entry["state"] = "missing_input"
        elif any(not compatible(args[k], props[k]) for k in bind):
            entry["state"] = "invalid_input"
        size += len(dump(entry)) + 8
        if store.chars + size > store.max_chars:
            raise QueryError("Недостаточно места для серии. Уменьши limit или keep.")
        rows.append(entry)
        if entry["state"] == "not_started":
            # Never coerce identifiers. Each source row keeps its own reference even on cache hits.
            key = dump({k: args[k] for k in bind})
            jobs.setdefault(key, (args, []))[1].append(entry)
    return meta, len(matched), missing, rows, jobs, store.max_chars - store.chars - size


def project(data, select):
    if not isinstance(data, (dict, list)):
        return "unreadable", None
    if isinstance(data, dict) and (data.get("error") or data.get("isError")):
        return "mcp_error", None
    partial = any(failed or (type(total) is int and total != len(records))
                  for _, records, total, failed in tables(data))
    for obj in (data, get(data, "data")):
        if not isinstance(obj, dict):
            continue
        if obj.get("status") in ("error", "failed"):
            return "mcp_error", None
        if any(obj.get(k) for k in ("partial", "truncated", "total_failed_items", "failed_items", "error")):
            partial = True
        if obj.get("total_matches") and any(obj.get(k) == [] for k in ("items","events","alerts","results")):
            partial = True
    if select:
        data = {field: get(data,field) for field in select}
        if all(v is None for v in data.values()):
            return "missing_fields", None
    return ("partial" if partial else "ok"), data


async def execute(session, permitted, q, store, cfg, budget, decode, deadline, log, dialog_id, phase, number):
    """No model calls here. Share one initialized MCP session, with bounded workers."""
    started = time.monotonic()
    if budget < 512:
        raise QueryError("Недостаточно места для сводки массового запроса.")
    meta, matched, missing, rows, jobs, free = plan(q, permitted, store, cfg)
    name = q["tool"]
    offset = q.get("offset", 0)
    iterator = iter(jobs.values())
    attempts = started_jobs = 0

    async def request(args):
        nonlocal attempts
        for retry in range(cfg["max_retries"] + 1):
            attempts += 1
            try:
                reply = await asyncio.wait_for(session.call_tool(name, arguments=args),
                                               timeout=cfg["request_timeout_seconds"])
            except (asyncio.TimeoutError, OSError) as exc:
                if retry < cfg["max_retries"]:
                    await asyncio.sleep(0.2 * (retry + 1))
                    continue
                return ("timeout" if isinstance(exc, asyncio.TimeoutError) else "transport_error"), None
            except Exception:
                return "request_error", None
            if reply.isError:
                return "mcp_error", None
            try:
                return project(decode(reply), q.get("select"))
            except (ValueError, KeyError, TypeError, RecursionError, ImportError, AttributeError):
                return "unreadable", None

    async def worker():
        nonlocal free, started_jobs
        for args, entries in iterator:
            if time.monotonic() >= deadline:
                return
            started_jobs += 1
            for entry in entries:
                entry["state"] = "deadline"
            state, data = await request(args)
            if data is not None:
                cost = (len(dump(data)) + 16) * len(entries)
                if cost > free:
                    state, data = "storage_limit", None
                else:
                    free -= cost
            for entry in entries:
                entry["state"] = state
                if data is not None:
                    entry["result"] = data

    if jobs:
        workers = [asyncio.create_task(worker()) for _ in range(min(len(jobs), cfg["max_concurrent_requests"]))]
        try:
            done, _ = await asyncio.wait(workers, timeout=max(0, deadline - time.monotonic()))
            for task in done:
                task.result()
        finally:
            for task in workers:
                task.cancel()
            await asyncio.gather(*workers, return_exceptions=True)

    states = Counter(row["state"] for row in rows)
    partial = bool(missing or offset or len(rows) < matched or states["ok"] < len(rows))
    complete = False if partial else meta["complete"]
    next_offset = offset + len(rows) if offset + len(rows) < matched else None
    summary = dict(tool=name, source_table=meta["table"], source_complete=meta["complete"],
                   matched=matched, missing_filter_fields=missing, offset=offset, processed=len(rows),
                   unique_requests=len(jobs), started=started_jobs, attempts=attempts, states=dict(states),
                   next_offset=next_offset, complete=complete)
    log.info("Telegram batch dialog=%s phase=%s round=%s tool=%s table=%s matched=%d processed=%d "
             "unique=%d started=%d attempts=%d states=%s complete=%s next_offset=%s duration=%.2fs",
             dialog_id, phase, number, name, meta["table"], matched, len(rows), len(jobs),
             started_jobs, attempts, dump(states), complete, next_offset, time.monotonic()-started)
    if not rows:
        return dump(summary)
    payload = {"items": rows, "total": matched if complete is not None else None, "partial": complete is False}
    index = store.add(NAME, payload, len(dump(payload)))
    if not index:
        raise QueryError("Результат не помещается в хранилище диалога. Сократи select или limit.")
    summary["table"] = index[0]["table"]
    summary["fields"] = index[0]["fields"]
    if len(dump(summary)) > budget:
        summary.pop("fields")
    if len(dump(summary)) > budget:
        return dump({k: summary[k] for k in ("table","processed","states","complete","next_offset")})
    # Send only whole rows. Bigger results remain available through query_mcp_result.
    if len(dump(summary)) + len(dump(rows)) + 10 <= budget:
        summary["rows"] = rows
    return dump(summary)
