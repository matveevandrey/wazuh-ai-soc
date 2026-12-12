"""Read-only comparison of Windows Server inventory with Microsoft fix builds."""
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import re
import sqlite3

import httpx

from known_activity import documents, field
from vulnerability_feeds import CVE_ID, timestamp

INVENTORY_INDEX = "wazuh-states-inventory-system-*"
BRANCHES = {2016: 14393, 2019: 17763, 2022: 20348, 2025: 26100}
WINDOWS_SERVER = re.compile(r"\bWindows Server\s+(2016|2019|2022|2025)\b", re.I)
PRODUCT = re.compile(r"Windows Server (2016|2019|2022|2025)( \(Server Core installation\))?", re.I)


def build_parts(value, branch):
    """Accept an explicit UBR, never infer revision zero from a bare build."""
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"(?:10\.0\.)?(\d{5})\.(\d{1,8})", value.strip())
    if not match or int(match[1]) != branch:
        return None
    return branch, int(match[2])


def inventory_nodes(rows, excluded):
    seen = defaultdict(set)
    for row in rows:
        agent = str(field(row, "agent.id") or "")
        if not re.fullmatch(r"[0-9]+", agent) or agent in excluded:
            continue
        name = str(field(row, "agent.name") or field(row, "host.hostname") or agent)
        os_name = str(field(row, "host.os.name") or "")
        family = WINDOWS_SERVER.search(os_name)
        if not family:
            continue
        year = int(family[1])
        branch = BRANCHES[year]
        variant = "unknown"
        if re.search(r"\bServer Core\b", os_name, re.I):
            variant = "core"
        elif re.search(r"\bDesktop Experience\b", os_name, re.I):
            variant = "standard"
        if re.search(r"\b(?:Azure Edition|Azure Stack HCI|Turbine|IoT|Annual Channel)\b", os_name, re.I):
            variant = "unsupported"
        versions = [field(row, name) for name in ("host.os.version", "host.os.build")]
        full = {build_parts(value, branch) for value in versions} - {None}
        branches = set()
        for value in versions:
            hint = re.fullmatch(r"(?:10\.0\.)?(\d{5})(?:\.\d{1,8})?", str(value).strip())
            if hint:
                branches.add(int(hint[1]))
        complete = next(iter(full)) if len(full) == 1 and branches == {branch} else None
        seen[agent].add((name, year, variant, complete))

    nodes = []
    for agent, rows in sorted(seen.items()):
        if len(rows) == 1:
            name, year, variant, build = next(iter(rows))
            if build and variant != "unsupported":
                nodes.append((agent, name, year, variant, build))
    return nodes, len(seen)


def msrc_rules(payloads):
    """Only direct OS product IDs marked Known Affected with a vendor fix."""
    rules = defaultdict(lambda: defaultdict(set))
    for payload in payloads:
        item = payload["vulnerability"]
        cve = item["CVE"]
        if not CVE_ID.fullmatch(cve):
            continue
        affected = {str(pid) for status in item.get("ProductStatuses", [])
                    if status.get("Type") == 3 for pid in status.get("ProductID", [])}
        products = payload["products"]
        for fix in item.get("Remediations", []):
            if fix.get("Type") != 2 or fix.get("SubType") not in {"Security Update", "Security Only"}:
                continue
            description = (fix.get("Description") or {}).get("Value", "")
            kb = re.fullmatch(r"(?:KB)?([0-9]{6,8})", str(description), re.I)
            for raw_id in fix.get("ProductID", []):
                pid = str(raw_id)
                if pid not in affected:
                    continue
                product = PRODUCT.fullmatch(str((products.get(pid) or {}).get("Value", "")))
                if not product:
                    continue
                year = int(product[1])
                target = build_parts(fix.get("FixedBuild"), BRANCHES[year])
                if target:
                    variant = "core" if product[2] else "standard"
                    rules[year, cve][variant].add((target, "KB" + kb[1] if kb else ""))
    return rules


def build_label(parts):
    return f"{parts[0]}.{parts[1]}"


def findings(nodes, rules):
    by_year = defaultdict(list)
    for (year, cve), variants in sorted(rules.items()):
        by_year[year].append((cve, variants))

    result = []
    for agent, name, year, variant, installed in nodes:
        for cve, variants in by_year[year]:
            options = variants.get(variant, set()) if variant != "unknown" else (
                variants.get("standard", set()) | variants.get("core", set()))
            if not any(installed < fixed for fixed, _ in options):
                continue
            same_fix = len({build for build, kb in options}) == 1
            applicable = variant != "unknown" or (variants.get("core") and variants.get("standard"))
            status = "below_fix" if same_fix and applicable else "review"
            builds = sorted({build for build, kb in options})
            result.append({
                "agent_id": agent, "agent_name": name, "product": f"Windows Server {year}",
                "cve": cve, "installed": build_label(installed),
                "fixed": " / ".join(map(build_label, builds)),
                "kb": " / ".join(sorted({kb for _, kb in options if kb})),
                "status": status, "wazuh": "unknown",
                "bulletin": "https://msrc.microsoft.com/update-guide/vulnerability/" + cve,
            })
    return result


def read_msrc(config_path, database):
    config = json.loads(config_path.read_bytes())
    sources = [row["id"] for row in config["sources"] if row["type"] == "msrc" and row.get("enabled", True)]
    if not sources or not database.is_file():
        return {}, "unavailable"
    cutoff = int(datetime.now(timezone.utc).timestamp()) - int(config["retention_days"]) * 86400
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.execute("BEGIN")
        placeholders = ",".join("?" for _ in sources)
        states = [json.loads(row[0]) for row in db.execute(
            "SELECT detail FROM source_state WHERE source IN (" + placeholders + ")", sources)]
        rows = db.execute(
            "SELECT payload FROM records WHERE source IN (" + placeholders + ") AND updated_at >= ?",
            (*sources, cutoff))
        rules = msrc_rules(json.loads(row[0]) for row in rows)
    partial = len(states) != len(sources) or any(
        item.get("status") not in {"updated", "unchanged"}
        or not item.get("last_import_at")
        or timestamp(item["last_import_at"]) < cutoff for item in states
    )
    return rules, ("partial" if rules and partial else "ok" if rules else "unavailable")


def compare(client, config_path, database, excluded, log):
    summary = {"status": "unavailable", "inventory": None, "checked": 0, "matches": []}
    try:
        rules, status = read_msrc(config_path, database)
        summary["status"] = status
        if not rules:
            return summary
        rows = documents(client, INVENTORY_INDEX, [], extra_source=(
            "host.hostname", "host.os.name", "host.os.version", "host.os.build"))
        nodes, total = inventory_nodes(rows.values(), set(excluded))
        summary.update(inventory=total, checked=len(nodes), matches=findings(nodes, rules))
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error, httpx.HTTPError) as error:
        log.warning("Windows/MSRC comparison unavailable (%s)", type(error).__name__)
        summary["status"] = "unavailable"
    return summary


def add_wazuh_status(client, rows, index, aggregate, maximum, log):
    if not rows:
        return
    agents = sorted({row["agent_id"] for row in rows})
    cves = sorted({row["cve"] for row in rows})
    query = {"bool": {"filter": [{"terms": {"agent.id": agents}}, {"terms": {"vulnerability.id": cves}}]}}
    sources = [{"agent": {"terms": {"field": "agent.id"}}},
               {"cve": {"terms": {"field": "vulnerability.id"}}}]
    try:
        found = {(item["key"]["agent"], item["key"]["cve"])
                 for item in aggregate(client, index, query, sources, {}, maximum)}
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, httpx.HTTPError) as error:
        log.warning("Windows/MSRC Wazuh lookup unavailable (%s)", type(error).__name__)
        return
    for row in rows:
        row["wazuh"] = "found" if (row["agent_id"], row["cve"]) in found else "absent"


def finding_key(row):
    fields = ("agent_id", "product", "cve", "status", "fixed", "kb")
    return hashlib.sha256(json.dumps([row[key] for key in fields]).encode()).hexdigest()


def report_parts(summary):
    status = summary["status"]
    if status == "unavailable":
        return "Проверка сборок Windows Server недоступна.", ""
    rows = summary["matches"]
    below = sum(row["status"] == "below_fix" for row in rows)
    covered = (f"Проверены сборки {summary['checked']} из {summary['inventory']} "
               f"узлов Windows Server в инвентаризации. "
               f"Ниже исправления {below} пар узел–CVE. Требуют проверки {len(rows) - below}.")
    if status == "partial":
        covered += " Использованы частично обновлённые данные MSRC."
    groups = defaultdict(list)
    for row in rows:
        groups[row["product"], row["fixed"], row["kb"], row["status"]].append(row)
    lines = ["## Сверка Windows Server с Microsoft MSRC", "",
             "Дата сканирования в этом индексе не доступна. Сборка ниже исправления показывает "
             "потребность в проверке обновления. Наличие отдельных ролей и компонентов не проверялось."]
    if groups:
        lines.extend(["", "| Продукт и исправление | Узлов | CVE | Записи Wazuh |",
                      "| --- | ---: | ---: | --- |"])
        for (product, fixed, kb, verdict), items in sorted(groups.items(), key=lambda item: (
                item[0][3] != "below_fix", -len(item[1]), item[0]))[:10]:
            fixed_label = fixed if len(fixed) <= 55 else "несколько вариантов"
            kb_label = kb if len(kb) <= 40 else "несколько KB"
            review = " · проверить" if verdict == "review" else ""
            counts = {state: sum(row["wazuh"] == state for row in items) for state in ("found", "absent", "unknown")}
            wazuh = f"Есть {counts['found']} · нет {counts['absent']} · неизвестно {counts['unknown']}"
            lines.append(f"| {product} · {fixed_label} {kb_label}{review} | "
                         f"{len({row['agent_id'] for row in items})} | "
                         f"{len({row['cve'] for row in items})} | {wazuh} |")
        lines.extend(["", "Записи Wazuh посчитаны по парам узел–CVE без фильтра по уровню.",
                      f"В карточке показано {min(len(groups), 10)} из {len(groups)} групп.", "",
                      "### Примеры по узлам", "",
                      "| Узел | Сборка | CVE | Wazuh |", "| --- | --- | --- | --- |"])
        labels = {"found": "Есть", "absent": "Записи нет", "unknown": "Не проверено"}
        examples = sorted(rows, key=lambda row: (
            row["status"] != "below_fix", row["wazuh"] != "absent", row["agent_id"], row["cve"]))
        unique_agents = {row["agent_id"]: row for row in reversed(examples)}
        for row in sorted(unique_agents.values(), key=lambda row: (
                row["status"] != "below_fix", row["wazuh"] != "absent", row["agent_id"]))[:6]:
            name = re.sub(r"[^\w .-]", " ", row["agent_name"])[:48]
            lines.append(f"| {name} ({row['agent_id']}) | {row['installed']} | "
                         f"{row['cve']} | {labels[row['wazuh']]} |")
        lines.extend(["", "Полный список узлов, сборок и ссылок сохранён в JSON отчёта."])
    return covered, "\n".join(lines)
