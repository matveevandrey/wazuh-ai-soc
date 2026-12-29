"""Bounded read-only queries on sanitized MCP record arrays, scoped to one answer."""
import json
from collections import OrderedDict
import math
import zlib
import re

NAME = "query_mcp_result"
MB = 1024 * 1024
MAX_BYTES = 8 * MB
MAX_ROWS = 25_000
MAX_TABLES = 32


class QueryError(ValueError):
    """A fixed diagnostic safe to return to the model."""


OPS = ["eq", "ne", "contains", "prefix", "gt", "gte", "lt", "lte", "exists"]
FIELDS = {"type": "array", "items": {"type": "string"}, "maxItems": 16}
TOOL = {
    "type": "function", "name": NAME, "strict": False,
    "description": (
        "Запрос к очищенным строкам local_tables текущего диалога. table — идентификатор таблицы. "
        "filters через И, строки без учёта регистра, exists с true/false. "
        "select — поля через точку. group_by возвращает группы с count. distinct — уникальные "
        "комбинации полей. count_only — только итог. sort по одному полю или count. "
        "Для деталей передай refs из строк и не указывай select. Для продолжения повтори запрос с offset=next_offset."
    ),
    "parameters": {
        "type": "object", "additionalProperties": False, "required": ["table"],
        "properties": {
            "table": {"type": "string"},
            "filters": {"type": "array", "maxItems": 12, "items": {
                "type": "object", "additionalProperties": False, "required": ["field", "op", "value"],
                "properties": {"field": {"type": "string"}, "op": {"type": "string", "enum": OPS},
                               "value": {"type": ["string", "number", "boolean"]}}}},
            "select": FIELDS, "group_by": FIELDS, "distinct": FIELDS,
            "count_only": {"type": "boolean"}, "refs": FIELDS,
            "sort": {"type": "string"}, "descending": {"type": "boolean"},
            "offset": {"type": "integer", "minimum": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 500},
        },
    },
}


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def storage_limit(value, *, allow_zero=False):
    """Parse an explicit whole-MB size. Return bytes for all accounting."""
    match = re.fullmatch(r"([0-9]{1,4})(?:MB|МБ)", value, re.I) if isinstance(value, str) else None
    if not match or not (0 if allow_zero else 1) <= int(match[1]) <= 1024:
        raise ValueError(f"Expected a storage size like 64MB ({0 if allow_zero else 1}..1024MB)")
    return int(match[1]) * MB


def json_size(obj):
    """Count compact UTF-8 bytes before compression, independently of LLM character limits."""
    return len(dump(obj).encode("utf-8"))


def tables(obj, path="$", depth=0, incomplete=False):
    if isinstance(obj, list):
        if obj and all(isinstance(row, dict) for row in obj):
            yield path, obj, None, incomplete
        return
    if not isinstance(obj, dict) or depth >= 6:
        return
    incomplete = incomplete or any(obj.get(k) for k in ("truncated", "partial", "cves_truncated", "error", "total_failed_items", "failed_items"))
    coverage = obj.get("coverage")
    if obj.get("matches_without_version") or (isinstance(coverage, dict) and coverage.get("agents_without_inventory")):
        incomplete = True
    page = obj.get("page")
    if isinstance(page, dict) and page.get("has_more"):
        incomplete = True
    for key, value in obj.items():
        if (isinstance(value, list) and (value or key == "affected_items" or
                (key in ("services", "processes", "packages") and "total_matches" in obj) or
                (key == "groups" and ("total_groups" in obj or "group_by" in obj))) and all(isinstance(r, dict) for r in value)):
            total = None
            if key == "affected_items":
                total = obj.get("total_affected_items")
            elif key == "groups":
                total = obj.get("total_groups")
            elif key in ("act", "attend") and isinstance(obj.get("priority_counts"), dict):
                total = obj["priority_counts"].get(key)
            elif key == "events" and "total_events" in obj:
                total = obj["total_events"]
            elif key == "entities" and "entities_found" in obj:
                total = obj["entities_found"]
            elif key in ("items", "results", "events", "alerts", "agents", "vulnerabilities", "packages", "services", "processes", "data"):
                total = obj.get("total_matches", obj.get("total"))
            more = key in ("services", "processes", "packages", "groups") and obj.get("has_more")
            yield f"{path}.{key}", value, total, incomplete or bool(more)
        elif isinstance(value, dict):
            yield from tables(value, f"{path}.{key}", depth + 1, incomplete)


def fields(row, prefix="", depth=0):
    """Report selectable paths, including arrays nested inside objects or arrays."""
    if depth >= 32:
        return
    if isinstance(row, list):
        for item in row:
            yield from fields(item, prefix, depth + 1)
    elif isinstance(row, dict):
        for key, value in row.items():
            name = prefix + key
            if len(name) > 480 or not re.fullmatch(r"[\w.-]+(?:\[\][\w.-]*)*", key):
                continue
            if not isinstance(value, dict):
                yield name
            if isinstance(value, (dict, list)):
                yield from fields(value, name + ".", depth + 1)


def get(row, path):
    """Prefer literal dotted keys. Preserve array nesting and positional nulls."""
    if isinstance(row, dict):
        if path in row:
            return row[path]
        if path.replace("[]", "") in row:
            return row[path.replace("[]", "")]
    path = path.removeprefix("$.").removeprefix("[].")
    if path in ("", "$", "[]"):
        return row
    if isinstance(row, list):
        values = [get(item, path) for item in row]
        return values if not values or any(v is not None for v in values) else None
    if not isinstance(row, dict):
        return None
    if path in row:
        return row[path]
    part, dot, rest = path.partition(".")
    value = row.get(part.replace("[]", ""))
    return get(value, rest) if dot else value


def compare(value, op, expected):
    if op == "exists":
        return (value is not None) == expected
    if value is None or isinstance(value, dict):
        return False
    if isinstance(value, list):
        checks = (compare(v, op, expected) for v in value)
        return all(checks) if op == "ne" else any(checks)
    left, right = str(value).casefold(), str(expected).casefold()
    if op == "contains":
        return right in left
    if op == "prefix":
        return left.startswith(right)
    if op in ("eq", "ne"):
        return (left == right) == (op == "eq")
    try:
        a, b = float(left), float(right)
    except ValueError:
        a, b = left, right
    return {"lt": a < b, "lte": a <= b, "gt": a > b, "gte": a >= b}[op]


def sort_key(value):
    try:
        return 0, float(value)
    except (ValueError, TypeError):
        return 1, str(value).casefold()


class Paths(set):
    def __contains__(self, path):
        return (super().__contains__(path) or (isinstance(path, str)
                and super().__contains__(path.replace("[]", ""))))


def validate(q, available, max_rows=MAX_ROWS):
    available = Paths(available)
    if not isinstance(q, dict) or q.keys() - TOOL["parameters"]["properties"].keys():
        raise QueryError("Недопустимые параметры")
    for key in ("offset", "limit"):
        n = q.get(key, 1)
        if type(n) is not int or not (1 <= n <= 500 if key == "limit" else 0 <= n <= max_rows):
            raise QueryError("Проверь offset и limit (1–500)")
    for key in ("descending", "count_only"):
        if key in q and type(q[key]) is not bool:
            raise QueryError("Ожидается логическое значение")
    for key in ("select", "distinct", "group_by", "refs"):
        names = q.get(key, [])
        if not isinstance(names, list) or len(names) > 16 or not all(isinstance(s, str) for s in names):
            raise QueryError("Ожидается список до 16 полей или ссылок")
        if key != "refs" and any(n not in available for n in names):
            raise QueryError("Неизвестное поле. Проверь fields")
    if sum(bool(q.get(k)) for k in ("select", "distinct", "group_by")) > 1:
        raise QueryError("Выбери одно из select, distinct или group_by")
    group = q.get("group_by") or q.get("distinct")
    if q.get("group_by") and "count" in group:
        raise QueryError("Имя count зарезервировано для размера группы")
    sortable = set(group) if group else available
    if q.get("group_by"):
        sortable.add("count")
    if "sort" in q and (not isinstance(q["sort"], str) or q["sort"] not in sortable):
        raise QueryError("Недоступное поле сортировки")
    filters = q.get("filters", [])
    if not isinstance(filters, list) or len(filters) > 12:
        raise QueryError("Допустимо до 12 условий")
    for cond in filters:
        if (not isinstance(cond, dict) or set(cond) != {"field", "op", "value"}
                or not isinstance(cond["field"], str) or cond["field"] not in available
                or cond["op"] not in OPS or not isinstance(cond["value"], (str, bool, int, float))
                or (cond["op"] == "exists" and type(cond["value"]) is not bool)
                or (isinstance(cond["value"], float) and not math.isfinite(cond["value"]))):
            raise QueryError("Проверь фильтры, имена полей и типы значений")


class LocalResults:
    def __init__(self, *, max_bytes=MAX_BYTES, max_rows=MAX_ROWS, max_tables=MAX_TABLES):
        self.max_bytes, self.max_rows, self.max_tables = max_bytes, max_rows, max_tables
        self.saved = {}
        self.batch_pages = {}
        self.cache = OrderedDict()
        self.cache_bytes = self.compressed_bytes = self.cache_rows = 0
        self.evictions = self.cache_skips = 0
        self.checkpoint = None
        self.table_progress = None
        self.used_bytes = self.rows = 0

    def _remove_cached(self, key):
        blob, size, count = self.cache.pop(key)
        self.compressed_bytes -= len(blob)
        self.cache_bytes -= size
        self.cache_rows -= count

    def remember(self, key, data, cfg):
        # Independent of the tables visible to the model. Compress only sanitized JSON.
        cap, rows = storage_limit(cfg["cache_size"], allow_zero=True), cfg["cache_rows"]
        if not cap or not rows:
            return
        raw = dump(data).encode("utf-8")
        size = len(raw)
        count = max(1, sum(len(records) for _, records, _, _ in tables(data)))
        if size > cap or count > rows:
            self.cache_skips += 1
            return
        if key in self.cache:
            self._remove_cached(key)
        while self.cache and (self.cache_bytes + size > cap or self.cache_rows + count > rows):
            self._remove_cached(next(iter(self.cache)))
            self.evictions += 1
        blob = zlib.compress(raw, 1)
        self.cache[key] = (blob, size, count)
        self.compressed_bytes += len(blob)
        self.cache_bytes += size
        self.cache_rows += count

    def log_storage(self, log, dialog_id, cfg):
        cap = storage_limit(cfg["cache_size"], allow_zero=True)
        log.info("Telegram storage dialog=%s cache_used=%.4fMB cache_limit=%dMB cache_usage=%.2f%% "
                 "compressed=%.4fMB cache_rows=%d tables_used=%.4fMB tables_limit=%gMB "
                 "tables_usage=%.2f%% table_rows=%d",
                 dialog_id, self.cache_bytes / MB, cap // MB, 100 * self.cache_bytes / cap if cap else 0,
                 self.compressed_bytes / MB, self.cache_rows, self.used_bytes / MB, self.max_bytes / MB,
                 100 * self.used_bytes / self.max_bytes if self.max_bytes else 0, self.rows)

    def recall(self, key):
        self.cache.move_to_end(key)
        return json.loads(zlib.decompress(self.cache[key][0]))

    def save_progress(self, summary, matches):
        # Store only gateway-derived counters for emergency output, never a draft or raw rows.
        info = dict(table=summary["table"], selected=summary["matched"],
                    readable=sum(summary["states"].get(k, 0) for k in ("ok", "partial")),
                    partial=summary["states"].get("partial", 0), positive=matches)
        if self.checkpoint is None or matches or not self.checkpoint["positive"]:
            self.checkpoint = info

    def fallback(self, checked=False):
        check = "Самопроверка завершена." if checked else "Самопроверка не завершена."
        if not self.checkpoint:
            if not self.table_progress:
                return None
            return (f"**Предварительные данные.** {check}\n"
                    f"В одной из таблиц MCP получено строк — {self.table_progress}. "
                    "Отбор по исходному вопросу не подтверждён.")
        info = self.checkpoint
        matches = (f"Строк с совпадениями по фильтру элементов — {info['positive']}. "
                   if info['positive'] is not None else "")
        return (f"**Предварительные данные.** {check}\n"
                f"В одной из проверок получены данные по {info['readable']} из {info['selected']} "
                f"строк, из них частично по {info['partial']}. "
                f"{matches}"
                "Итог по исходному вопросу сформировать не удалось.")

    def summary(self):
        # Only gateway-generated handles, allowed tool names and counters in instructions.
        return [{k: meta[k] for k in ("table", "tool", "received", "total", "complete")}
                for meta, _, _ in self.saved.values()]

    def add(self, tool, cleaned):
        size = json_size(cleaned)
        if size + self.used_bytes > self.max_bytes:
            return []
        pending = []
        count = self.rows
        for path, rows, total, failed in tables(cleaned):
            count += len(rows)
            if count > self.max_rows or len(self.saved) + len(pending) >= self.max_tables:
                return []
            name = f"t{len(self.saved) + len(pending) + 1}"
            names = {field for row in rows for field in fields(row)}
            total = total if type(total) is int and total >= 0 else None
            complete = total == len(rows) if total is not None else None
            if failed:
                complete = False
            meta = dict(table=name, tool=tool, path=path[:160], received=len(rows),
                        total=total, complete=complete)
            pending.append((meta, rows, names))
        if pending:
            self.used_bytes += size
            self.rows = count
        index = []
        for meta, rows, names in pending:
            self.saved[meta["table"]] = (meta, rows, names)
            if tool != "batch_mcp_call" and rows:
                self.table_progress = len(rows)
            index.append(dict(meta, fields=sorted(names)[:100], field_count=len(names)))
        return index

    def matching(self, q):
        if not isinstance(q, dict) or not isinstance(q.get("table"), str) or q["table"] not in self.saved:
            raise QueryError("Укажи table из local_tables этого вопроса")
        meta, rows, names = self.saved[q["table"]]
        validate(q, names, self.max_rows)
        refs = set(q.get("refs", []))
        matches = []
        for i, row in enumerate(rows):
            ref = f"{meta['table']}:{i}"
            if refs and ref not in refs:
                continue
            if all(compare(get(row, c["field"]), c["op"], c["value"]) for c in q.get("filters", [])):
                matches.append((ref, row))
        if any(not re.fullmatch(re.escape(meta["table"]) + r":(0|[1-9]\d{0,5})", ref)
               or int(ref.split(":")[1]) >= len(rows) for ref in refs):
            raise QueryError("Ссылка отсутствует в таблице")
        checked = {c["field"] for c in q.get("filters", []) if c["op"] != "exists"}
        missing = sum(any(get(row, k) is None for k in checked) for row in rows) if checked else 0
        return meta, matches, missing

    def query(self, q, budget):
        meta, matches, missing = self.matching(q)
        matched = len(matches)
        group = q.get("group_by") or q.get("distinct")
        if group:
            grouped = {}
            for _, row in matches:
                values = {k: get(row, k) for k in group}
                key = dump(values)
                entry = grouped.setdefault(key, values)
                if q.get("group_by"):
                    entry["count"] = entry.get("count", 0) + 1
            matches = [(None, row) for row in grouped.values()]
        sort = q.get("sort")
        if sort:
            def key(pair):
                return pair[1].get(sort) if group else get(pair[1], sort)
            present = [pair for pair in matches if key(pair) is not None]
            present.sort(key=lambda pair: sort_key(key(pair)), reverse=q.get("descending", False))
            matches = present + [pair for pair in matches if key(pair) is None]
        offset = q.get("offset", 0)
        info = dict(meta, matched=matched, result_count=len(matches), offset=offset,
                    missing_filter_fields=missing)
        page = []
        if not q.get("count_only"):
            space = budget - len(dump(info)) - 80
            for ref, row in matches[offset:offset + q.get("limit", 100)]:
                if q.get("select"):
                    row = {k: get(row, k) for k in q["select"]}
                record = dump({"ref": ref, "data": row} if ref else row)
                if len(record) + 1 > space:
                    if not page:
                        raise QueryError("Строка не помещается. Сократи select или запроси count_only")
                    break
                page.append(record)
                space -= len(record) + 1
        end = offset + len(page)
        info.update(returned=len(page), next_offset=end if page and end < len(matches) else None)
        result = dump(info)[:-1] + ',"rows":[' + ",".join(page) + "]}"
        if len(result) > budget:
            raise QueryError("Лимит ответа исчерпан")
        return result
