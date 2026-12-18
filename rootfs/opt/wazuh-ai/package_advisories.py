"""Match newly published CVE/BDU records against Syscollector packages."""
from collections import defaultdict
from contextlib import contextmanager
import html
import json
from pathlib import Path
import re

from vulnerability_feeds import BDU_ID, CVE_ID, json_text, now

INDEX = "wazuh-states-inventory-packages-*"
FIELDS = ["agent.id", "agent.name", "package.name", "package.source", "package.vendor",
          "package.type", "package.version"]
HEADLINE = "ZIMGUARD | Новый бюллетень"
DETAILS = "\n\nПодробнее\n"
MESSAGE_LIMIT = 3500
NO_CVSS = "CVSS отсутствует в данных источника"
SCHEMA = """
CREATE TABLE IF NOT EXISTS package_advisory_sources (
    source TEXT PRIMARY KEY, publication_floor INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS package_advisory_seen (
    source TEXT NOT NULL, record_id TEXT NOT NULL, PRIMARY KEY(source, record_id)
);
CREATE TABLE IF NOT EXISTS package_advisory_matches (match_key TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS package_advisory_outbox (
    id INTEGER PRIMARY KEY, created_at INTEGER NOT NULL, body TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending', message_id INTEGER
);
"""


def normalized(value):
    return " ".join(value.casefold().split()) if isinstance(value, str) else ""


def named(value):
    value = normalized(value)
    return value if value not in {"n/a", "na", "unknown", "*", "-", "unspecified", "not applicable"} else ""


def get_text(node, key):
    entries = node.get(key, [])
    return entries[0].get("text", "") if entries else ""


def cv(name):
    return CVE_ID.fullmatch(name) if isinstance(name, str) else None


def specs(kind, record):
    if kind == "bdu":
        for wrapper in record["bdu"].get("vulnerable_software", []):
            for item in wrapper.get("soft", []):
                name = named(get_text(item, "name"))
                if name:
                    yield name, named(get_text(item, "vendor")), "bdu", get_text(item, "version")
        return
    cna = record["containers"].get("cna", {})
    for item in cna.get("affected", []):
        names = {named(item.get("product")), named(item.get("packageName"))} - {""}
        for name in sorted(names):
            yield name, named(item.get("vendor")), "cve", item


def numeric(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,9}){1,5}", value):
        return tuple(map(int, value.split(".")))


def cve_version(installed, affected):
    if not installed:
        return "review"
    statuses = set()
    unresolved = False
    for row in affected.get("versions", []):
        start = row.get("version")
        end = row.get("lessThan") or row.get("lessThanOrEqual")
        status = row.get("status", "unknown")
        if row.get("changes"):
            unresolved = True
            continue
        if not end:
            if start == installed or start == "*":
                statuses.add(status)
            elif not isinstance(start, str) or re.search(r"[<>=*,]|\s", start):
                unresolved = True
            continue
        # Plain three-component SemVer. Distribution revisions and prereleases
        # need their own comparator and cannot be inferred from these bounds.
        current, initial, upper = [numeric(value) for value in (installed, start, end)]
        if (row.get("versionType") != "semver" or not current or len(current) != 3
                or start not in {"0", "*"} and (not initial or len(initial) != 3)
                or end != "*" and (not upper or len(upper) != 3)):
            unresolved = True
            continue
        if (initial is None or initial <= current) and (
            upper is None or current < upper or ("lessThanOrEqual" in row and current == upper)
        ):
            statuses.add(status)
    if len(statuses) > 1 or "unknown" in statuses:
        return "review"
    if statuses == {"unaffected"}:
        return None if not unresolved else "review"
    if statuses == {"affected"}:
        return "affected" if not unresolved else "review"
    if not unresolved and affected.get("defaultStatus") == "unaffected":
        return None
    return "review"


def bdu_version(installed, published):
    wanted, actual = numeric(published.strip()), numeric(installed)
    if wanted is not None and actual is not None:
        return "affected" if installed == published.strip() else (
            "review" if wanted == actual or len(wanted) != len(actual) else None)
    return "review"


def load_package_inventory(client, wanted, excluded):
    matches = defaultdict(set)
    cursor = None
    received = 0
    expected = None
    try:
        response = client.post(f"/{INDEX}/_search",
                               params={"scroll": "2m", "allow_partial_search_results": "false"},
                               json={"size": 1000, "sort": ["_doc"], "_source": FIELDS, "track_total_hits": True})
        while True:
            response.raise_for_status()
            page = response.json()
            cursor = page.get("_scroll_id") or cursor
            shards = page["_shards"]
            total = page["hits"]["total"]
            if (page.get("timed_out") is not False or page.get("terminated_early")
                    or shards["failed"] or shards["successful"] != shards["total"]
                    or not shards["total"] or total["relation"] != "eq"):
                raise ValueError("Incomplete package inventory")
            if expected is None:
                expected = total["value"]
            hits = page["hits"]["hits"]
            received += len(hits)
            if total["value"] != expected or received > expected:
                raise ValueError("Inconsistent package inventory count")
            for hit in hits:
                row = hit["_source"]
                agent = row.get("agent") or {}
                package = row.get("package") or {}
                agent_id = str(agent.get("id", ""))
                if not agent_id.isdecimal() or agent_id in excluded:
                    continue
                name = named(package.get("name"))
                source = named(package.get("source"))
                version = str(package.get("version") or "")
                entry = (agent_id, str(agent.get("name") or agent_id), name, version,
                         named(package.get("vendor")), normalized(package.get("type")))
                for key in {name, source} & wanted:
                    if name:
                        matches[key].add(entry)
            if received == expected:
                return matches, received
            if not hits or not page.get("_scroll_id"):
                raise ValueError("Package inventory scroll ended early")
            response = client.post("/_search/scroll", json={"scroll": "2m", "scroll_id": cursor})
    finally:
        if cursor:
            try:
                client.request("DELETE", "/_search/scroll", json={"scroll_id": [cursor]})
            except Exception:
                pass


def applicable(specifications, inventory):
    results = {}
    for name, vendor, kind, condition in specifications:
        for agent, host, package, installed, inventoried_vendor, package_type in inventory.get(name, ()):
            downstream = package_type in {"deb", "rpm", "pacman", "apk"}
            vendor_agrees = bool(vendor and inventoried_vendor and vendor == inventoried_vendor)
            if vendor and inventoried_vendor and not vendor_agrees and not downstream:
                continue
            verdict = cve_version(installed, condition) if kind == "cve" else bdu_version(installed, condition)
            # Downstream packages may carry backported fixes. A distributor's
            # advisory adapter can establish applicability in a later revision.
            if downstream:
                verdict = "review" if verdict is not None or not numeric(installed) else None
            if verdict is None:
                continue
            extra_conditions = kind == "cve" and any(condition.get(key) for key in
                                                     ("platforms", "modules", "programFiles", "programRoutines"))
            if not vendor_agrees or name != package or extra_conditions:
                verdict = "review"
            key = agent, package
            item = (agent, host, package, installed, verdict)
            previous = results.get(key)
            if previous is None or (verdict != "affected", installed, host) < (
                previous[-1] != "affected", previous[3], previous[1]
            ):
                results[key] = item
    return results.values()


def select_records(db, sources, current):
    pending = []
    for source in sources:
        identifier, kind = source["id"], source["type"]
        loaded = db.execute("SELECT detail FROM source_state WHERE source=?", (identifier,)).fetchone()
        if not loaded or not json.loads(loaded[0]).get("last_import_at"):
            continue
        baseline = db.execute("SELECT publication_floor FROM package_advisory_sources WHERE source=?",
                              (identifier,)).fetchone()
        if baseline is None:
            # Bootstrap existing records quietly. Day precision is common in BDU.
            floor = current - current % 86400
            with db:
                db.execute("INSERT INTO package_advisory_sources VALUES (?,?)", (identifier, floor))
                db.execute("INSERT OR IGNORE INTO package_advisory_seen "
                           "SELECT source,record_id FROM records WHERE source=?", (identifier,))
            print(f"{identifier}: package advisory baseline registered", flush=True)
            continue
        for key, raw in db.execute(
            "SELECT record_id,payload FROM records AS r WHERE source=? AND published_at>=? "
            "AND NOT EXISTS (SELECT 1 FROM package_advisory_seen AS s "
            "WHERE s.source=r.source AND s.record_id=r.record_id) ORDER BY record_id", (identifier, baseline[0])
        ):
            item = json.loads(raw)
            aliases = ([key] if kind == "cve_list_v5" else
                       sorted({value for value in item.get("cve_ids", []) if cv(value)}) or [key])
            if not (cv(key) or BDU_ID.fullmatch(key)):
                raise ValueError("Invalid publication identifier")
            pending.append((identifier, key, aliases, tuple(specs(kind, item)), cvss_label(kind, item)))
    return pending


def plain(value, limit=253):
    cleaned = " ".join(str(value).split())
    return cleaned if len(cleaned) <= limit else cleaned[:limit - 1] + "…"


def cvss_label(kind, record):
    if kind == "bdu":
        entry = {
            version: [vector.get("attributes", {}) for section in record["bdu"].get(field, [])
                      for vector in section.get("vector", [])]
            for version, field in (("4.0", "cvss4"), ("3", "cvss3"), ("2.0", "cvss"))
        }
        source = "БДУ ФСТЭК"
    else:
        cna = record["containers"].get("cna", {})
        entry = {
            version: [metric[field] for metric in cna.get("metrics", [])
                      if isinstance(metric.get(field), dict)]
            for version, field in (("4.0", "cvssV4_0"), ("3.1", "cvssV3_1"),
                                   ("3.0", "cvssV3_0"), ("2.0", "cvssV2_0"))
        }
        provider = cna.get("providerMetadata", {})
        source = plain(provider.get("shortName") or "CVE List V5", 60)
    for version, metrics in entry.items():
        scores = []
        for metric in metrics:
            value = metric.get("baseScore", metric.get("score"))
            if re.fullmatch(r"(?:[0-9](?:\.[0-9])?|10(?:\.0)?)", str(value)):
                scores.append(float(value))
        if scores:
            score = f"{max(scores):.1f}".replace(".", ",")
            return f"CVSS {version} · {score}/10 · {source}"
    return NO_CVSS


def utf16_length(value):
    return len(value.encode("utf-16-le")) // 2


def format_advisory(key, aliases, rows, cvss=NO_CVSS):
    labels = {"affected": "Версия совпадает", "review": "Требует проверки"}
    packages = {row[2] for row in rows}
    verdicts = {row[4] for row in rows}
    agents = {row[0] for row in rows}
    software = plain(next(iter(packages)), 100) if len(packages) == 1 else f"{len(packages)} пакетов"
    status = labels[next(iter(verdicts))] if len(verdicts) == 1 else "Результат указан для каждого пакета"
    identifier = key + (f" · {', '.join(aliases[:4])}" if aliases != [key] else "")
    link = "https://www.cve.org/CVERecord?id=" + key if cv(key) else "https://bdu.fstec.ru/vul"
    header = "\n".join((HEADLINE, "", identifier, cvss, f"ПО: {software}",
                        f"Узлов с совпадениями: {len(agents)}", status, link))
    available = MESSAGE_LIMIT - utf16_length(header + DETAILS) - 60
    pages, lines, used = [], [], 0
    for agent, host, package, version, verdict in sorted(rows, key=lambda row: (row[1], row[0], row[2])):
        detail = f"• {plain(host)} ({plain(agent, 24)}) — {plain(version or 'версия неизвестна', 160)}"
        if len(packages) > 1:
            detail += f" · {plain(package, 100)}"
        if len(verdicts) > 1:
            detail += f" · {labels[verdict]}"
        size = utf16_length(detail) + 1
        if lines and used + size > available:
            pages.append("\n".join(lines))
            lines, used = [], 0
        lines.append(detail)
        used += size
    pages.append("\n".join(lines))
    for index, page in enumerate(pages, 1):
        part = f"\nСписок узлов · часть {index} из {len(pages)}" if len(pages) > 1 else ""
        yield header + part + DETAILS + page


def enqueue(db, pending, inventory, current):
    # Give explicit version matches precedence over review-only aliases.
    matched = [(source, key, aliases, list(applicable(rules, inventory)), score)
               for source, key, aliases, rules, score in pending]
    matched.sort(key=lambda item: (-sum(row[-1] == "affected" for row in item[3]), item[1]))
    scores_by_cve = {key: score for _, key, _, _, score in matched if cv(key) and score != NO_CVSS}
    cards = []
    with db:
        for source, key, aliases, rows, score in matched:
            if not db.execute("INSERT OR IGNORE INTO package_advisory_seen VALUES (?,?)",
                              (source, key)).rowcount:
                continue
            fresh = []
            for row in rows:
                keys = [json_text([alias, row[0], row[2]]) for alias in aliases]
                inserted = sum(db.execute("INSERT OR IGNORE INTO package_advisory_matches VALUES (?)", (k,)).rowcount
                               for k in keys)
                if inserted:
                    fresh.append(row)
            if fresh:
                if score == NO_CVSS and len(aliases) == 1:
                    score = scores_by_cve.get(aliases[0], score)
                cards.extend(format_advisory(key, aliases, fresh, score))
        db.executemany("INSERT INTO package_advisory_outbox(created_at,body) VALUES (?,?)",
                       ((current, card) for card in cards))
    return len(cards)


def deliver_pending(db, send, rejection):
    while True:
        row = db.execute("SELECT id,body FROM package_advisory_outbox WHERE status='pending' ORDER BY id LIMIT 1").fetchone()
        if row is None:
            return
        identifier, body = row
        with db:
            db.execute("UPDATE package_advisory_outbox SET status='sending' WHERE id=?", (identifier,))
        try:
            message = send(body)
            if type(message) is not int:
                raise ValueError("Telegram did not return a message ID")
        except rejection:
            with db:
                db.execute("UPDATE package_advisory_outbox SET status='pending' WHERE id=?", (identifier,))
            raise
        except Exception:
            with db:
                db.execute("UPDATE package_advisory_outbox SET status='uncertain' WHERE id=?", (identifier,))
            raise
        with db:
            db.execute("UPDATE package_advisory_outbox SET status='sent',message_id=? WHERE id=?",
                       (message, identifier))
        print(f"Package advisory Telegram delivered: outbox={identifier}, message={message}", flush=True)


@contextmanager
def process_lock(path):
    import fcntl

    with path.open("a") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def send_advisory(request, chat_id, body, rich_enabled):
    from rich_reporting import FALLBACK_CODES, TelegramRejected

    summary, separator, details = body.partition(DETAILS)
    payload = {"chat_id": chat_id, "text": body, "link_preview_options": {"is_disabled": True}}
    if separator and summary.startswith(HEADLINE + "\n"):
        if rich_enabled:
            def markdown(value):
                return re.sub(r"([\\`*_{}\[\]<>|~])", r"\\\1", value)

            title, _, rest = summary.partition("\n\n")
            identifier, _, rest = rest.partition("\n")
            metadata = [
                f"[Открыть бюллетень]({line})" if line.startswith("https://") else markdown(line)
                for line in rest.splitlines()
            ]
            rich = (f"**{markdown(title)}**\n\n## {markdown(identifier)}\n\n"
                    + "\n\n".join(metadata)
                    + "\n\n<details>\n<summary>Подробнее</summary>\n\n"
                    + "\n".join("- " + markdown(line.removeprefix("• ")) for line in details.splitlines())
                    + "\n\n</details>")
            try:
                return request("sendRichMessage", {"chat_id": chat_id, "rich_message": {
                    "markdown": rich, "skip_entity_detection": True,
                }}).get("message_id")
            except TelegramRejected as exc:
                if exc.code not in FALLBACK_CODES:
                    raise
        payload.update(parse_mode="HTML", text=html.escape(summary, quote=False)
                       + "\n\n<b>Подробнее</b>\n<blockquote expandable>"
                       + html.escape(details, quote=False) + "</blockquote>")
    return request("sendMessage", payload).get("message_id")


def notify_after_import(db, config, database):
    import soc
    from rich_reporting import TelegramRejected

    if not soc.CFG.get("telegram_package_advisories", False):
        print("Package advisories: disabled (telegram_package_advisories=false)", flush=True)
        return
    if not soc.CFG.get("telegram_enabled"):
        return
    sources = [entry for entry in config["sources"] if entry.get("enabled", True)
               and entry["type"] in {"bdu", "cve_list_v5"}]
    with process_lock(Path(database).with_name("package-advisories.lock")):
        db.executescript(SCHEMA)
        pending = select_records(db, sources, now())
        wanted = {rule[0] for _, _, _, rules, _ in pending for rule in rules}
        packages, count = {}, 0
        if wanted:
            with soc.index_client() as client:
                packages, count = load_package_inventory(client, wanted, set(soc.POLICY["excluded_agent_ids"]))
        cards = enqueue(db, pending, packages, now())
        print(f"Package advisories: publications={len(pending)} inventory_rows={count} new_cards={cards}", flush=True)
        uncertain = db.execute("SELECT COUNT(*) FROM package_advisory_outbox WHERE status IN ('sending','uncertain')").fetchone()[0]
        if uncertain:
            print(f"Package advisories: delivery uncertain for {uncertain} messages; inspect outbox", flush=True)

        def send(body):
            return send_advisory(soc.telegram_request, soc.CREDS["telegram_chat"], body,
                                 soc.CFG.get("telegram_rich_enabled", True))

        deliver_pending(db, send, TelegramRejected)
