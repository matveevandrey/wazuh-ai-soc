"""Read-only, bounded enrichment. No direct Indexer or model access."""
import asyncio
import re
from contextlib import asynccontextmanager

from mcp_results import decode_reply


def settings(cfg):
    values = cfg.get("mcp_context", {})
    defaults = {"response_timeline": False, "morning_audit": False, "time_range": "24h",
                "max_ips": 12, "events_per_ip": 5, "timeline_timeout_seconds": 10,
                "audit_timeout_seconds": 90, "cves_per_band": 5}
    if not isinstance(values, dict) or values.keys() - defaults.keys():
        raise ValueError("Invalid mcp_context")
    opts = {**defaults, **values}
    for key in ("response_timeline", "morning_audit"):
        if type(opts[key]) is not bool:
            raise ValueError(key)
    for key, high in (("max_ips", 100), ("events_per_ip", 20), ("timeline_timeout_seconds", 30),
                      ("audit_timeout_seconds", 180), ("cves_per_band", 20)):
        if type(opts[key]) is not int or not 1 <= opts[key] <= high:
            raise ValueError(key)
    if opts["time_range"] not in ("1h", "6h", "12h", "24h", "7d", "30d"):
        raise ValueError("Invalid timeline time_range")
    return opts


@asynccontextmanager
async def connect(creds, timeout):
    from analyst import get_token, streamablehttp_client, ClientSession, list_tools
    token = await get_token(creds)
    async with streamablehttp_client(creds["mcp_url"], headers={"Authorization": "Bearer " + token},
                                     timeout=timeout) as streams:
        async with ClientSession(*streams[:2]) as session:
            await session.initialize()
            catalog = {tool.name: tool for tool in await list_tools(session)}

            async def read(name, args):
                hints = getattr(catalog[name], "annotations", None)
                if (name not in {"get_entity_timeline", "get_attack_chains", "check_index_schema",
                                 "get_vulnerability_priorities", "check_vulnerability_pipeline"}
                        or getattr(hints, "readOnlyHint", None) is False
                        or getattr(hints, "destructiveHint", False) or getattr(hints, "openWorldHint", False)):
                    raise ValueError("Unsafe tool")
                doc = decode_reply(await session.call_tool(name, arguments=args))
                if not isinstance(doc, dict) or doc.get("error") or not isinstance(doc.get("data"), dict):
                    raise ValueError("MCP data unavailable")
                return doc
            yield read


def num(v):
    if type(v) is not int or v < 0:
        raise ValueError("Invalid count")
    return v


def timeline(doc, ip, opts, excluded):
    data = doc["data"]
    if data["entity"] != {"type": "ip", "value": ip}:
        raise ValueError("Unexpected entity")
    events = []
    # An occurrence may be a destination, a local address or an unrelated role.
    # No alert IDs, raw descriptions, user names or additional IPs enter decision evidence.
    for event in data["events"][-opts["events_per_ip"]:]:
        if "source" not in event.get("matched_as", []):
            continue
        agent, rule = str(event["agent"]["id"]), str(event["rule"]["id"])
        if not all(re.fullmatch(r"[0-9]{1,16}", k) for k in (agent, rule)) or excluded(agent, rule):
            continue
        when = event.get("time")
        if isinstance(when, str) and re.fullmatch(r"[0-9:.TZ+ -]{10,40}", when):
            events.append({"time": when, "agent_id": agent, "rule_id": rule})
    return {"status": "partial" if doc.get("partial") else "ok", "time_range": opts["time_range"],
            "all_roles_total": num(data["total_events"]), "newest_examined": len(data["events"]),
            "source_sample": events}


async def enrich(soc, candidates, mode):
    from active_response import public_ipv4
    opts = settings(soc.CFG)
    if not opts["response_timeline"] or not candidates:
        return
    selected = []
    for item in candidates:
        if not public_ipv4(item["ip"]) or not item["evidence"]:
            continue
        if len(selected) >= opts["max_ips"]:
            item["mcp_timeline"] = {"status": "not_requested"}
            continue
        item["mcp_timeline"] = {"status": "unavailable"}
        selected.append(item)
    if not selected:
        return
    timeout = opts["timeline_timeout_seconds"]

    async def fetch():
        async with connect(soc.CREDS, timeout) as read:
            for item in selected:
                ip = item["ip"]
                try:
                    doc = await read("get_entity_timeline", {"entity_type": "ip", "value": ip,
                                     "time_range": opts["time_range"], "limit": opts["events_per_ip"]})
                    item["mcp_timeline"] = timeline(doc, ip, opts, soc.excluded)
                except Exception as exc:
                    soc.LOG.warning("MCP timeline unavailable mode=%s (%s)", mode, type(exc).__name__)

    try:
        await asyncio.wait_for(fetch(), timeout)
    except Exception as exc:
        soc.LOG.warning("MCP timeline interrupted mode=%s (%s)", mode, type(exc).__name__)
    states = [item["mcp_timeline"]["status"] for item in selected]
    soc.LOG.info("MCP timeline mode=%s candidates=%d selected=%d ok=%d partial=%d unavailable=%d",
                 mode, len(candidates), len(selected), states.count("ok"), states.count("partial"),
                 states.count("unavailable"))


def pipeline(doc):
    data = doc["data"]
    verdict = data["verdict"]
    if verdict not in {"healthy", "degraded", "broken", "unknown"}:
        raise ValueError("Unknown verdict")
    result = {"status": "partial" if doc.get("partial") else "ok", "verdict": verdict}
    coverage = data.get("coverage") or {}
    for key in ("active_agents", "agents_without_findings", "agents_without_inventory"):
        if coverage.get(key) is not None:
            result[key] = num(coverage[key])
    result["issues"] = [c["check"] for c in data.get("checks", []) if c.get("status") != "ok"
                        and re.fullmatch(r"[\w .-]{1,48}", c.get("check", ""))][:10]
    return result


def priorities(doc, limit):
    data = doc["data"]
    counts = {k: num(data["priority_counts"][k]) for k in ("act", "attend", "track", "unknown")}
    total = num(data["distinct_cves"])
    if sum(counts.values()) != total:
        raise ValueError("Inconsistent totals")
    feeds = data.get("feeds", {})
    unavailable = [k for k in ("kev", "epss") if feeds.get(k, {}).get("available") is not True
                   or feeds[k].get("stale")]
    partial = doc.get("partial") or data.get("cves_truncated") or unavailable
    threshold = feeds.get("epss_threshold")
    if type(threshold) not in (int, float) or not 0 < threshold <= 1:
        threshold = None
    rows = []
    for band in ("act", "attend"):
        for row in data[band][:limit]:
            if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", row["cve"]):
                raise ValueError("Invalid CVE")
            score = (row.get("epss") or {}).get("score")
            if score is not None and (type(score) not in (int, float) or not 0 <= score <= 1):
                raise ValueError("Invalid score")
            rows.append(dict(cve=row["cve"], band=band, epss=score, agents=num(row["affected_agents"])))
    return {"status": "partial" if partial else "ok", "unavailable_or_stale": unavailable,
            "epss_threshold": threshold, "all_indexed_cves": total, "counts": counts, "examples": rows}


async def audit(creds, opts, log):
    """Preserve each completed check even if the other call or session fails."""
    result = {"pipeline": {"status": "unavailable"}, "priorities": {"status": "unavailable"}}
    timeout = opts["audit_timeout_seconds"]
    limit = opts["cves_per_band"]

    async def fetch():
        async with connect(creds, timeout) as read:
            for key, name, args in (("pipeline", "check_vulnerability_pipeline", {}),
                                    ("priorities", "get_vulnerability_priorities", {"limit": limit})):
                try:
                    doc = await asyncio.wait_for(read(name, args), timeout * 0.6)
                    result[key] = pipeline(doc) if key == "pipeline" else priorities(doc, limit)
                except Exception as exc:
                    log.warning("MCP audit tool=%s unavailable (%s)", name, type(exc).__name__)
    try:
        await asyncio.wait_for(fetch(), timeout)
    except Exception as exc:
        log.warning("MCP audit interrupted (%s)", type(exc).__name__)
    log.info("MCP audit pipeline=%s verdict=%s priorities=%s", result["pipeline"]["status"],
             result["pipeline"].get("verdict"), result["priorities"]["status"])
    return result


def report(analysis, info):
    p, v = info["pipeline"], info["priorities"]
    verdict = {"healthy": "проверки пройдены", "degraded": "есть ограничения",
               "broken": "нарушена работа", "unknown": "состояние неизвестно"}.get(p.get("verdict"), "нет данных")
    if p["status"] == "partial":
        verdict += " (проверка неполная)"
    head = "Сканер — " + verdict + "."
    if p["status"] == "ok" and p.get("agents_without_inventory") is not None:
        head += f" Без инвентаризации среди проверенных — {p['agents_without_inventory']}."
    if v["status"] == "unavailable":
        head += " KEV и EPSS недоступны."
    else:
        c = v["counts"]
        limited = v["status"] == "partial"
        def display(key):
            return "нет данных" if limited and not c[key] else str(c[key])
        threshold = f" ≥ {v['epss_threshold']:.2%}" if v["epss_threshold"] else ""
        if limited:
            head += " Данные неполные."
        else:
            head += f" В индексе {v['all_indexed_cves']} CVE всех уровней."
        head += (f" В KEV — {display('act')}, по порогу EPSS{threshold} — {display('attend')}, "
                 f"без оценки — {display('unknown')}.")
        if v["unavailable_or_stale"]:
            head += " Недоступны или устарели " + ", ".join(v["unavailable_or_stale"]).upper() + "."
    analysis["vulnerability_coverage"] += " " + head
    if p.get("verdict") != "healthy" or p["status"] != "ok" or v["status"] != "ok":
        if analysis.get("confidence") == "high":
            analysis["confidence"] = "medium"
        if p.get("verdict") != "healthy" or p["status"] != "ok":
            analysis["summary"] += " Полнота сканирования не подтверждена."
        analysis["confidence_reason"] = analysis.get("confidence_reason", "") + " Проверка сканера или приоритизация CVE ограничена."
    lines = []
    if p.get("issues"):
        lines.append("Проверить компоненты сканирования — " + ", ".join(p["issues"]) + ".")
    if v.get("examples"):
        lines += ["Примеры открытых CVE по всему индексу Wazuh. KEV отражает эксплуатацию в мире. "
                  "EPSS оценивает вероятность эксплуатации за 30 дней.", "",
                  "| CVE | Основание | EPSS | Узлов |", "| --- | --- | --- | --- |"]
        for row in v["examples"]:
            score = "—" if row["epss"] is None else f"{row['epss']:.2%}"
            band = "KEV" if row["band"] == "act" else "EPSS"
            lines.append(f"| {row['cve']} | {band} | {score} | {row['agents']} |")
    if lines:
        analysis["technical_report"] += "\n\n## Сканирование и приоритеты CVE\n\n" + "\n".join(lines)
