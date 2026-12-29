"""One bounded read-only fan-out on a local table in a Telegram dialog."""
import asyncio
import hashlib
import json
import math
import re
from collections import Counter
import time

from telegram_transport import AdmissionDeadline, LimitedSession, Throttled, read_rate
from telegram_local import FIELDS, QueryError, TOOL as QUERY, compare, dump, fields, get, json_size, tables, validate

NAME = "batch_mcp_call"
TOOL = {
    "type": "function", "name": NAME, "strict": False,
    "description": (
        "Run one permitted read-only MCP tool for each matching local table row, using ONE dialog call. "
        "estimate_only=true previews duration and reachable coverage without reads. cache_only=true "
        "re-filters saved replies without network I/O. If a batch cannot fit, use cache_only or explicitly "
        "allow_partial=true to use the available slots. "
        "Use for the full selection, not just a sample. Reuse the original table and filters. "
        "bind maps MCP argument names to source field paths. arguments holds constant parameters. "
        "keep lists source fields to retain. select lists paths in each cleaned MCP response from its root "
        "(omit to keep full response). Returns local table with source_ref, source, state and result. "
        "select supports parent.items[].field. array_path + item_filters filter objects within each "
        "response array before select, with paths relative to one element. Correct missing_fields using "
        "available_paths. Repeat identical parameters with resume_table to retry only unfinished rows. "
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
            "estimate_only": {"type":"boolean"}, "cache_only": {"type":"boolean"},
            "allow_partial": {"type":"boolean"},
            "resume_table": {"type": "string"}, "array_path": {"type": "string"},
            "item_filters": QUERY["parameters"]["properties"]["filters"],
            **{k: QUERY["parameters"]["properties"][k] for k in ("table","filters","refs","offset")},
            "limit": {"type": "integer", "minimum": 1},
        },
    },
}


async def call(session, name, args, timeout, deadline):
    if isinstance(session, LimitedSession):
        return await session.read(name, args, timeout, deadline)
    return await asyncio.wait_for(session.call_tool(name, args), timeout=timeout)


async def recover(session, name, args, schema, cfg, timeout, deadline, decode, store, log, dialog_id):
    """Retry a cut JSON reply using declared read parameters, never JSON fragments."""
    props = schema.get("properties", {})
    limit_spec = props.get("limit", {})
    size = args.get("limit", limit_spec.get("default", limit_spec.get("maximum")))
    if "limit" not in props or type(size) is not int or size < 2:
        return None
    minimum = max(1, limit_spec.get("minimum", 1))
    start = args.get("offset", 0)
    if type(start) is not int or start < 0:
        return None
    remaining = cfg["max_recovery_requests"]
    free = store.max_bytes - store.used_bytes
    capacity = min(size, store.max_rows - store.rows)
    if not remaining or capacity < 1:
        return None

    async def page(params, *, initial=False):
        nonlocal remaining
        while remaining and time.monotonic() < deadline:
            remaining -= 1
            reply = await call(session, name, params, timeout, deadline)
            if reply.isError:
                return None
            try:
                obj = decode(reply)
            except ValueError as exc:
                if not getattr(exc, "truncated", False) or params["limit"] <= minimum:
                    return None
                params = dict(params, limit=max(minimum, params["limit"] // 2))
                continue
            # A smaller, intact inventory page retains scope, pagination and failures.
            # Rebuilding only the row array would silently lose those guarantees.
            data = obj.get("data") if isinstance(obj, dict) else None
            if initial and isinstance(data, dict) and (
                    "coverage" in data or "page" in obj or "affected_agents" in data):
                return obj
            found = list(tables(obj))
            if len(found) != 1 or found[0][3]:
                return None
            path, rows, total, _ = found[0]
            if type(total) is not int or not 0 <= len(rows) <= total or len(rows) > params["limit"]:
                return None
            return path, rows, total
        return None

    probe = await page(dict(args, limit=max(minimum, min(capacity, size // 2))), initial=True)
    if not probe or isinstance(probe, dict):
        return probe
    path, rows, total = probe
    parts = path.split(".")[1:]
    if not parts or not all(k.isidentifier() for k in parts):
        return None
    target = min(capacity, max(0, total - start))
    strategy = "smaller_limit"
    valid = True
    # Only join record arrays with a stable unique key. Group counts or
    # summaries cannot safely be added across independent subqueries.
    def key(row):
        value = row.get("id")
        return (type(value), value) if type(value) in (str, int) and value != "" else None

    by_id = {key(r): r for r in rows}
    if rows and None not in by_id and len(by_id) != len(rows):
        valid = False
    full_size = json_size(rows)
    if (len(rows) < target and rows and None not in by_id and len(by_id) == len(rows)
            and full_size < free and "group_by" not in args):
        try:
            if "offset" in props:
                strategy = "offset"
                while len(rows) < target and remaining:
                    offset = start + len(rows)
                    n = min(len(probe[1]), target-len(rows))
                    if n < minimum or not compatible(offset, props["offset"]):
                        break
                    part = await page(dict(args, offset=offset, limit=n))
                    if not part or part[0] != path or part[2] != total or not part[1]:
                        break
                    incoming = {key(r): r for r in part[1]}
                    full_size += json_size(part[1])
                    if (None in incoming or len(incoming) != len(part[1])
                            or by_id.keys() & incoming.keys() or full_size > free):
                        break
                    by_id.update(incoming)
                    rows = list(by_id.values())
            elif not start and capacity >= total:
                # A finite enum is safe only when it actually partitions a
                # field of the returned rows. Never override caller filters.
                for field, spec in props.items():
                    choices = spec.get("enum", [])
                    if (field in args or field == "limit" or not 1 < len(choices) <= remaining
                            or not all(isinstance(v, str) for v in choices)
                            or not all(r.get(field) in choices for r in rows)):
                        continue
                    strategy = "enum"
                    union = {}
                    valid = False
                    size_used = 0
                    for value in choices:
                        part = await page({**args, field:value, "limit":size})
                        if (not part or part[0] != path or len(part[1]) != part[2]
                                or not all(r.get(field) == value for r in part[1])):
                            break
                        ids = {key(r):r for r in part[1]}
                        size_used += json_size(part[1])
                        if (None in ids or len(ids) != len(part[1]) or union.keys() & ids.keys()
                                or size_used > free or len(union) + len(ids) > target):
                            break
                        union.update(ids)
                    else:
                        valid = len(union) == total and by_id.keys() <= union.keys()
                        if valid:
                            rows = list(union.values())
                    break
        except (Throttled, AdmissionDeadline, TimeoutError, OSError, ValueError):
            valid = False
    complete = valid and not start and len(rows) == total
    log.info("Telegram MCP recovery dialog=%s tool=%s strategy=%s requests=%s rows=%s total=%s complete=%s",
             dialog_id, name, strategy, cfg["max_recovery_requests"]-remaining, len(rows), total, complete)
    field = parts.pop()
    counter = {"affected_items":"total_affected_items", "groups":"total_groups"}.get(field, "total")
    obj = {field:rows, counter:total, "partial":not complete, "recovered_table_only":True}
    for parent in reversed(parts):
        obj = {parent:obj}
    return obj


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


def fingerprint(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, allow_nan=False).encode()).digest()


def page_id(q):
    return fingerprint({k: v for k, v in q.items() if k not in ("resume_table", "estimate_only", "cache_only", "allow_partial")})


def plan(q, permitted, store, cfg):
    if (not cfg["enabled"] or not isinstance(q, dict)
            or q.keys() - TOOL["parameters"]["properties"].keys()
            or not isinstance(q.get("tool"), str) or q["tool"] not in permitted
            or q["tool"] in (NAME, QUERY["name"])):
        raise QueryError("Выбери доступный инструмент MCP для чтения и проверь параметры серии.")
    if any(type(q.get(k, False)) is not bool for k in ("estimate_only", "cache_only", "allow_partial")):
        raise QueryError("Параметры режима серии должны быть логическими.")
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
    if "item_filters" in q or "array_path" in q:
        path, conditions = q.get("array_path"), q.get("item_filters")
        if (not isinstance(path, str) or not path or len(path) > 480 or not conditions
                or not isinstance(conditions, list)):
            raise QueryError("Укажи array_path и непустые item_filters.")
        names = {c["field"] for c in conditions if isinstance(c, dict)
                 and isinstance(c.get("field"), str) and 0 < len(c["field"]) <= 480}
        validate({"filters":conditions}, names)
    previous = {}
    if "resume_table" in q:
        handle = q["resume_table"]
        if not isinstance(handle, str) or store.batch_pages.get(handle) != page_id(q):
            raise QueryError("Для resume_table повтори параметры исходной страницы без изменений.")
        previous = {r["source_ref"]: r for r in store.saved[handle][1] if r["state"] not in RETRY}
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
        if ref in previous:
            entry = dict(previous[ref])
        elif any(type(args[k]) not in (str, int, float, bool) or args[k] == ""
               or args[k] == "[REDACTED]" for k in bind):
            entry["state"] = "missing_input"
        elif any(not compatible(args[k], props[k]) for k in bind):
            entry["state"] = "invalid_input"
        size += json_size(entry) + 8
        if store.used_bytes + size > store.max_bytes:
            raise QueryError("Недостаточно места для серии. Уменьши limit или keep.")
        rows.append(entry)
        if entry["state"] == "not_started":
            # Never coerce identifiers. Each source row keeps its own reference even on cache hits.
            key = fingerprint([q["tool"], args])
            jobs.setdefault(key, (args, []))[1].append(entry)
    return meta, len(matched), missing, rows, jobs, store.max_bytes - store.used_bytes - size


RETRY = {"cache_miss", "not_started", "deadline", "timeout", "transport_error", "rate_limited", "request_error"}


def filter_array(data, path, conditions):
    """Copy only containers on the path. All predicates must match the SAME element."""
    counts = Counter()
    def visit(obj, rest):
        if not rest:
            if not isinstance(obj, list):
                counts["absent"] += 1
                return obj
            kept = []
            for item in obj:
                counts["received"] += 1
                values = [(get(item, c["field"]), c) for c in conditions]
                if any(v is None and c["op"] != "exists" for v, c in values):
                    counts["unknown"] += 1
                if all(compare(v, c["op"], c["value"]) for v, c in values):
                    kept.append(item)
                    counts["matched"] += 1
            return kept
        if isinstance(obj, list):
            return [visit(item, rest) for item in obj]
        key, _, tail = rest.partition(".")
        if isinstance(obj, dict) and key in obj:
            return {**obj, key:visit(obj[key], tail)}
        counts["absent"] += 1
        return obj
    clean = visit(data, path.removeprefix("$.").replace("[]", "").strip(".").removeprefix("$"))
    return clean, {k:counts[k] for k in ("received","matched","unknown","absent")}


def project(data, select, array_path=None, item_filters=None, stats=None):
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
    if array_path:
        filtered, counts = filter_array(data, array_path, item_filters)
        if stats is not None:
            stats.update(counts)
        if ((counts["absent"] and not counts["received"])
                or (counts["unknown"] and counts["unknown"] == counts["received"])):
            return "missing_fields", None
        partial |= bool(counts["unknown"] or counts["absent"])
        data = filtered
    if select:
        def gaps(value):
            return value is None or (isinstance(value, list) and any(gaps(v) for v in value))

        data = {field: get(data, field) for field in select}
        partial |= any(gaps(value) for value in data.values())
        if any(v is None for v in data.values()):
            return "missing_fields", data if any(v is not None for v in data.values()) else None
    return ("partial" if partial else "ok"), data


def estimate(session, jobs, store, cfg, deadline):
    now = time.monotonic()
    gate = session.gate if isinstance(session, LimitedSession) else None
    start = max(now, gate.next_start, gate.resume) if gate else now
    interval = 60 / read_rate(cfg)
    missing = [key for key in jobs if key not in store.cache]
    slots = max(0, math.ceil((deadline - start) / interval))
    reachable = set(missing[:slots])
    return dict(cached=len(jobs)-len(missing), network_reads=len(missing),
                estimated_seconds=round(start-now + len(missing)*interval, 2) if missing else 0,
                available_seconds=round(max(0,deadline-now), 2),
                reachable_rows=sum(len(entries) for key, (_, entries) in jobs.items()
                                   if key in store.cache or key in reachable),
                fits=len(missing) <= slots)


def preview(summary, rows, cfg, budget):
    """Bound unsolicited rows separately from explicit local queries."""
    header = dump(summary)
    if len(header) > budget or not cfg["inline_chars"]:
        return header
    space = min(cfg["inline_chars"], budget - len(header) - 16)
    page = []
    for row in rows:
        cost = len(dump(row)) + 1
        if cost > space:
            break
        page.append(row)
        space -= cost
    if len(page) == len(rows):
        return dump(dict(summary, rows=page))
    if page and cfg["preview_rows"]:
        sample = page[:cfg["preview_rows"]]
        while sample and len(dump(sample)) > cfg["preview_chars"]:
            sample.pop()
        if sample:
            return dump(dict(summary, preview=sample))
    return header


async def execute(session, permitted, q, store, cfg, budget, decode, deadline, log, dialog_id, phase, number):
    """No model calls here. Share one initialized MCP session, with bounded workers."""
    started = time.monotonic()
    if budget < 512:
        raise QueryError("Недостаточно места для сводки массового запроса.")
    meta, matched, missing, rows, jobs, free = plan(q, permitted, store, cfg)
    name = q["tool"]
    offset = q.get("offset", 0)
    cost = estimate(session, jobs, store, cfg, deadline)
    log.info("Telegram batch estimate dialog=%s tool=%s plan=%s", dialog_id, name, dump(cost))
    if q.get("estimate_only") or (not cost["fits"] and isinstance(session, LimitedSession)
            and not q.get("allow_partial") and not q.get("cache_only")):
        return dump(dict(estimate=cost, matched=matched, page_rows=len(rows), executed=False,
                         hint="Use cache_only, reduce limit, or allow_partial for a bounded run."))
    # Drain hits before admitting new responses. Otherwise a sequential scan can evict
    # every later hit. Keep source order in rows, independent of execution order.
    cached_keys = [key for key in jobs if key in store.cache]
    misses = [key for key in jobs if key not in store.cache]
    iterator = iter((key, jobs[key]) for key in cached_keys + misses)
    evicted, skipped = store.evictions, store.cache_skips
    paths = set()
    hits = 0
    stopped = False

    def safe(path):
        return path if re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.\[\]-]{0,99}", path) and not re.search(
            r"secret|token|key|auth|passwd|password|[a-zA-Z0-9_-]{32,}", path, re.I) else "[redacted]"

    log.info("Telegram batch plan dialog=%s tool=%s select=%s array_path=%s predicates=%s rpm=%d",
             dialog_id, name, dump([safe(k) for k in q.get("select", [])]),
             safe(q["array_path"]) if "array_path" in q else "-",
             dump([(safe(c["field"]), c["op"]) for c in q.get("item_filters", [])]), read_rate(cfg))
    attempts = started_jobs = 0
    before = session.attempts if isinstance(session, LimitedSession) else None

    async def request(args):
        nonlocal attempts
        for retry in range(cfg["max_retries"] + 1):
            attempts += 1
            try:
                if isinstance(session, LimitedSession):
                    reply = await session.read(name, args, cfg["request_timeout_seconds"], deadline)
                else:
                    reply = await asyncio.wait_for(session.call_tool(name, arguments=args),
                                                   timeout=cfg["request_timeout_seconds"])
            except AdmissionDeadline:
                return "deadline", None
            except Throttled:
                return "rate_limited", None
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
                try:
                    data = decode(reply)
                except ValueError as exc:
                    if not getattr(exc, "truncated", False):
                        raise
                    try:
                        data = await recover(session, name, args, permitted[name].inputSchema, cfg,
                                             cfg["request_timeout_seconds"], deadline, decode, store, log, dialog_id)
                    except AdmissionDeadline:
                        return "deadline", None
                    except Throttled:
                        return "rate_limited", None
                    except TimeoutError:
                        return "timeout", None
                    except OSError:
                        return "transport_error", None
                    if data is None:
                        return "truncated", None
                return "decoded", data
            except (ValueError, KeyError, TypeError, RecursionError, ImportError, AttributeError):
                return "unreadable", None

    async def run_one(key, args, entries):
        nonlocal free, started_jobs, hits
        reuse = key in store.cache
        if reuse:
            hits += 1
            state, data = "decoded", store.recall(key)
        elif q.get("cache_only"):
            state, data = "cache_miss", None
        else:
            started_jobs += 1
            for entry in entries:
                entry["state"] = "deadline"
            state, data = await request(args)
        counts = {}
        if state == "decoded":
            raw = data
            try:
                state, data = project(raw, q.get("select"), q.get("array_path"), q.get("item_filters"), counts)
                dump(data)
            except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
                state, data = "unreadable", None
            if state in ("ok", "missing_fields", "partial") and not reuse:
                try:
                    store.remember(key, raw, cfg)
                except (ValueError, RecursionError, TypeError):
                    state, data = "unreadable", None
            if state == "missing_fields":
                for path in fields(raw):
                    if len(paths) >= 40:
                        break
                    paths.add(path)
        if data is not None or counts:
            cost = (json_size(data) + json_size(counts) + 36) * len(entries)
            if cost > free:
                state, data, counts = "storage_limit", None, {}
            else:
                free -= cost
        for entry in entries:
            entry["state"] = state
            if data is not None:
                entry["result"] = data
            if counts:
                entry["item_counts"] = counts
        return state

    async def worker():
        for key, (args, entries) in iterator:
            await asyncio.sleep(0)
            if time.monotonic() >= deadline:
                return
            await run_one(key, args, entries)

    async def dispatch():
        nonlocal stopped
        if q.get("select") or q.get("array_path"):
            # Consume the very same iterator, never submit probe rows twice.
            probe = Counter()
            for _ in range(min(len(jobs), cfg["preflight_rows"])):
                key, (args, entries) = next(iterator)
                probe[await run_one(key, args, entries)] += 1
            stopped = bool(probe["missing_fields"] and not (probe["ok"] or probe["partial"]))
            log.info("Telegram batch preflight dialog=%s tool=%s states=%s stopped=%s",
                     dialog_id, name, dump(probe), stopped)
            if stopped:
                return
        workers = [asyncio.create_task(worker()) for _ in range(min(len(jobs), cfg["max_concurrent_requests"]))]
        try:
            done, _ = await asyncio.wait(workers, timeout=max(0, deadline - time.monotonic()))
            for task in done:
                task.result()
        finally:
            for task in workers:
                task.cancel()
            await asyncio.gather(*workers, return_exceptions=True)

    if jobs:
        try:
            await asyncio.wait_for(dispatch(), max(0, deadline - time.monotonic()))
        except asyncio.TimeoutError:
            pass
    if before is not None:
        attempts = session.attempts - before
    states = Counter(row["state"] for row in rows)
    partial = bool(missing or offset or len(rows) < matched or states["ok"] < len(rows))
    complete = False if partial else meta["complete"]
    next_offset = offset + len(rows) if offset + len(rows) < matched else None
    unfinished = sum(states[k] for k in RETRY)
    processed = len(rows) - unfinished
    summary = dict(tool=name, source_table=meta["table"], source_complete=meta["complete"],
                   matched=matched, missing_filter_fields=missing, offset=offset, processed=processed, pending=unfinished, cache_hits=hits,
                   unique_requests=len(jobs), started=started_jobs, attempts=attempts, states=dict(states),
                   next_offset=next_offset, complete=complete)
    positives = [row for row in rows if row.get("item_counts", {}).get("matched", 0) > 0]
    if q.get("item_filters"):
        summary.update(rows_with_matches=len(positives))
    if states["missing_fields"]:
        summary.update(available_paths=sorted(paths), preflight_stopped=stopped,
                       hint="Correct select or array_path/item_filters and retry this page without resume_table.")
    log.info("Telegram batch dialog=%s phase=%s round=%s tool=%s table=%s matched=%d processed=%d "
             "unique=%d started=%d attempts=%d states=%s complete=%s next_offset=%s duration=%.2fs pending=%d cache_hits=%d",
             dialog_id, phase, number, name, meta["table"], matched, processed, len(jobs),
             started_jobs, attempts, dump(states), complete, next_offset, time.monotonic()-started, unfinished, hits)
    log.info("Telegram batch cache dialog=%s hits=%d evictions=%d skipped=%d rows=%d "
             "deadline=%d upstream_limited=%d cache_miss=%d",
             dialog_id, hits, store.evictions-evicted, store.cache_skips-skipped,
             store.cache_rows, states["deadline"], states["rate_limited"], states["cache_miss"])
    if not rows:
        store.log_storage(log, dialog_id, cfg)
        return dump(summary)
    payload = {"items": rows, "total": matched if complete is not None else None, "partial": complete is False}
    index = store.add(NAME, payload)
    store.log_storage(log, dialog_id, cfg)
    if not index:
        raise QueryError("Результат не помещается в хранилище диалога. Сократи select или limit.")
    summary["table"] = index[0]["table"]
    if states["ok"] or states["partial"]:
        store.save_progress(summary, len(positives) if q.get("item_filters") else None)
    if unfinished and not stopped:
        summary["resume_table"] = summary["table"]
        store.batch_pages[summary["table"]] = page_id(q)
    summary["fields"] = index[0]["fields"]
    if len(dump(summary)) > budget:
        summary.pop("fields")
    if len(dump(summary)) > budget:
        summary.pop("hint", None)
        while summary.get("available_paths") and len(dump(summary)) > budget:
            summary["available_paths"].pop()
        if len(dump(summary)) > budget:
            return dump({k: summary[k] for k in ("table","processed","states","complete","next_offset",
                                                 "pending","resume_table","preflight_stopped") if k in summary})
    if len(rows) > cfg["preview_rows"] and cfg["preview_rows"] and positives:
        # Keep small filtered findings accessible even if a later phase runs out of time.
        sample = [{"source_ref":r["source_ref"], "source":r["source"],
                   "state":r["state"], "matches":r["item_counts"]["matched"]}
                  for r in positives[:cfg["preview_rows"]]]
        if (len(dump(sample)) <= min(cfg["inline_chars"], cfg["preview_chars"])
                and len(dump(dict(summary, match_preview=sample))) <= budget):
            return dump(dict(summary, match_preview=sample))
    return preview(summary, rows, cfg, budget)
