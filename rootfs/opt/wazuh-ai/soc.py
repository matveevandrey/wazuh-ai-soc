import os
import sys
import json
import fcntl
import time
import asyncio
import hashlib
import logging
import argparse

from pathlib import Path
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import re
import httpx

from analyst import analyze, check, clean
from telegram_format import telegram_messages
from rich_reporting import TelegramRejected, deliver, vulnerability_feed_table
from reporting import (
    parse_ai_report,
    telegram_summary_text,
    telegram_technical_preamble,
)

from known_activity import live_plan, daily_windows, windows_report, windows_briefings

VERSION = Path(__file__).with_name("VERSION").read_text(encoding="ascii").strip()
CONF = Path("/etc/wazuh-ai")

CFG = json.loads(
    (CONF / "config.json").read_text()
)

POLICY = json.loads(
    (CONF / "policies.json").read_text()
)

CREDENTIALS = Path(
    os.environ.get(
        "CREDENTIALS_DIRECTORY",
        str(CONF)
    )
) / "credentials.json"

from known_activity import runtime_settings
CREDS = runtime_settings(CFG, CREDENTIALS.parent)

DATA = Path(CFG["data_directory"])
STATE = DATA / "state"
REPORTS = DATA / "reports"

ALERT_INDEX = "wazuh-alerts-*"
VULN_INDEX = "wazuh-states-vulnerabilities-*"

# Explicit corporate SOC timezone.
LOCAL_TZ = ZoneInfo("Europe/Moscow")

os.umask(0o077)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)

logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

LOG = logging.getLogger("wazuh-ai-soc")

def utcnow():
    return datetime.now(timezone.utc)

def parse_time(value):
    return datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

def stamp(value):
    # All SOC timestamps are represented in Moscow time.
    return value.astimezone(LOCAL_TZ).isoformat()

def atomic_write(path, text):

    tmp = path.with_name(
        path.name + ".tmp"
    )

    with tmp.open("w", encoding="utf-8") as f:

        f.write(text)
        f.flush()
        os.fsync(f.fileno())

    os.replace(tmp, path)

    fd = os.open(path.parent, os.O_DIRECTORY)

    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def save_json(path, value):

    atomic_write(
        path,
        json.dumps(
            value,
            ensure_ascii=False,
            indent=2
        ) + "\n"
    )

def load_state(name, default):

    path = STATE / (name + ".json")

    if not path.exists():
        return default

    return json.loads(
        path.read_text()
    )

def save_state(name, value):

    save_json(
        STATE / (name + ".json"),
        value
    )

def fingerprint(value):

    return hashlib.sha256(
        json.dumps(
            value,
            sort_keys=True,
            ensure_ascii=False
        ).encode()
    ).hexdigest()

def time_filter(start, end):

    return {
        "range": {
            "timestamp": {
                "gte": stamp(start),
                "lt": stamp(end)
            }
        }
    }

def index_client():

    return httpx.Client(
        base_url=CREDS["indexer_url"],
        auth=(
            CREDS["indexer_user"],
            CREDS["indexer_password"]
        ),
        verify=False,
        timeout=45,
        trust_env=False
    )

def search(client, index, body):

    body = dict(body)
    body.setdefault("timeout", "30s")

    response = client.post(
        f"/{index}/_search",
        json=body
    )

    if response.status_code != 200:

        raise RuntimeError(
            "Indexer search HTTP "
            + str(response.status_code)
        )

    result = response.json()

    if result.get("timed_out"):
        raise RuntimeError("Indexer search timed out")

    if result.get("_shards", {}).get("failed", 0):
        raise RuntimeError("Indexer shard failure")

    return result

def composite(
    client, index, query,
    sources, subaggs, maximum
):

    after = None
    total = 0

    while True:

        definition = {
            "size": 500,
            "sources": sources
        }

        if after is not None:
            definition["after"] = after

        result = search(
            client,
            index,
            {
                "size": 0,
                "track_total_hits": False,
                "query": query,
                "aggs": {
                    "items": {
                        "composite": definition,
                        "aggs": subaggs
                    }
                }
            }
        )

        data = result["aggregations"]["items"]
        buckets = data["buckets"]

        if not buckets:
            break

        for bucket in buckets:

            total += 1

            if total > maximum:
                raise RuntimeError(
                    "Composite bucket safety limit exceeded"
                )

            yield bucket

        new_after = data.get("after_key")

        if not new_after or new_after == after:
            break

        after = new_after

def excluded(agent, rule):

    return (
        rule in POLICY["excluded_rule_ids"]
        or agent in POLICY["excluded_agent_ids"]
        or [agent, rule]
        in POLICY["excluded_agent_rule_pairs"]
    )

def alert_summary(client, start, end):

    result = search(
        client,
        ALERT_INDEX,
        {
            "size": 0,
            "track_total_hits": True,
            "query": {
                "bool": {
                    "filter": [
                        time_filter(start, end)
                    ]
                }
            },
            "aggs": {
                "levels": {
                    "terms": {
                        "field": "rule.level",
                        "size": 20
                    }
                },
                "important": {
                    "filter": {
                        "range": {
                            "rule.level": {"gte": 10}
                        }
                    },
                    "aggs": {
                        "rules": {
                            "terms": {
                                "field": "rule.id",
                                "size": 30
                            }
                        },
                        "agents": {
                            "terms": {
                                "field": "agent.id",
                                "size": 30
                            }
                        }
                    }
                },
                "critical": {
                    "filter": {
                        "range": {
                            "rule.level": {"gte": 13}
                        }
                    }
                }
            }
        }
    )

    return {
        "start": stamp(start),
        "end": stamp(end),
        "total": result["hits"]["total"],
        "aggregations": result["aggregations"]
    }

def patrol_candidates(client, start, end):
    from vulnerability_events import INCIDENT

    query = {
        "bool": {
            "filter": [
                time_filter(start, end), INCIDENT
            ],
            "should": [
                {
                    "range": {
                        "rule.level": {"gte": 10}
                    }
                },
                {
                    "terms": {
                        "rule.id": CFG["special_rule_ids"]
                    }
                }
            ],
            "minimum_should_match": 1
        }
    }

    sources = [
        {"agent": {"terms": {"field": "agent.id"}}},
        {"rule": {"terms": {"field": "rule.id"}}}
    ]

    subaggs = {
        "max_level": {
            "max": {"field": "rule.level"}
        },
        "latest": {
            "max": {"field": "timestamp"}
        },
        "sample": {
            "top_hits": {
                "size": 1,
                "sort": [
                    {"timestamp": {"order": "desc"}}
                ],
                "_source": [
                    "timestamp",
                    "agent.id",
                    "agent.name",
                    "rule.id",
                    "rule.level",
                    "rule.description",
                    "data.srcip",
                    "data.dstip",
                    "location",
                    "predecoder.hostname",
                    "decoder.name"
                ]
            }
        }
    }

    candidates = []

    for bucket in composite(
        client,
        ALERT_INDEX,
        query,
        sources,
        subaggs,
        CFG["max_patrol_buckets"]
    ):

        agent = str(bucket["key"]["agent"])
        rule = str(bucket["key"]["rule"])

        if excluded(agent, rule):
            continue

        level = int(
            bucket["max_level"]["value"] or 0
        )

        count = bucket["doc_count"]

        reason = None

        if rule in CFG["special_rule_ids"]:
            reason = "special_rule"

        elif level >= CFG["critical_level"]:
            reason = "critical"

        elif (
            level == 12
            and count >= CFG["level12_threshold"]
        ):
            reason = "repeated_level12"

        elif (
            level >= 10
            and count >= CFG["level10_threshold"]
        ):
            reason = "high_event_rate"

        if not reason:
            continue

        latest = datetime.fromtimestamp(
            bucket["latest"]["value"] / 1000,
            tz=timezone.utc
        )

        hits = bucket["sample"]["hits"]["hits"]

        sample = (
            hits[0]["_source"]
            if hits else {}
        )

        from known_activity import syslog_origin
        origin = syslog_origin(sample)
        if origin:
            sample["syslog_source"] = origin
        candidates.append({
            "key": fingerprint([agent, rule]),
            "agent_id": agent,
            "rule_id": rule,
            "level": level,
            "count": count,
            "reason": reason,
            "latest": stamp(latest),
            "sample": sample
        })

    if CFG.get("auth_correlation_enabled") is True:
        from auth_correlation import scan

        try:
            sequences, coverage = scan(sys.modules[__name__], client, start, end)
            LOG.info("Auth correlation coverage %s", json.dumps(coverage, sort_keys=True))
            candidates.extend(sequences)
        except ValueError as error:
            LOG.warning("Auth correlation unavailable (%s)", type(error).__name__)

    return candidates


def vulnerability_snapshot(client):

    query = {
        "terms": {
            "vulnerability.severity": [
                "Critical", "High",
                "critical", "high",
                "CRITICAL", "HIGH"
            ]
        }
    }

    sources = [
        {
            "agent": {
                "terms": {"field": "agent.id"}
            }
        },
        {
            "cve": {
                "terms": {
                    "field": "vulnerability.id"
                }
            }
        },
        {
            "severity": {
                "terms": {
                    "field": "vulnerability.severity"
                }
            }
        }
    ]

    snapshot = {}

    for bucket in composite(
        client,
        VULN_INDEX,
        query,
        sources,
        {},
        CFG["max_vulnerability_buckets"]
    ):

        key = bucket["key"]

        agent = str(key["agent"])

        if agent in POLICY["excluded_agent_ids"]:
            continue

        record = {
            "agent_id": agent,
            "cve": key["cve"],
            "severity": str(
                key["severity"]
            ).lower()
        }

        snapshot[
            fingerprint(record)
        ] = record

    return snapshot

def vulnerability_agent_names(client, ids):
    """Resolve names by agent ID without relying on the MCP inventory response."""
    names = {}
    for index in (VULN_INDEX, ALERT_INDEX):
        pending = sorted(set(ids) - names.keys())
        for offset in range(0, len(pending), 100):
            batch = pending[offset:offset + 100]
            filters = [{"terms": {"agent.id": batch}}, {"exists": {"field": "agent.name"}}]
            by_name = {"terms": {"field": "agent.name", "size": 2, "exclude": ["", "unknow", "unknown"]}}
            if index == ALERT_INDEX:
                filters.append({"range": {"timestamp": {"gte": "now-30d"}}})
                by_name["terms"]["order"] = {"latest": "desc"}
                by_name["aggs"] = {"latest": {"max": {"field": "timestamp"}}}
            try:
                result = search(client, index, {
                    "size": 0, "query": {"bool": {"filter": filters}},
                    "aggs": {"agents": {"terms": {"field": "agent.id", "size": len(batch)},
                                        "aggs": {"names": by_name}}},
                })
            except (RuntimeError, httpx.HTTPError, ValueError) as error:
                LOG.warning("Vulnerability name lookup index=%s error=%s", index, type(error).__name__)
                break
            for bucket in result["aggregations"]["agents"]["buckets"]:
                found = bucket["names"]["buckets"]
                if found and (len(found) == 1 or (index == ALERT_INDEX
                              and found[0]["latest"]["value"] > found[1]["latest"]["value"])):
                    names[str(bucket["key"])] = found[0]["key"]
    return names


def telegram_request(method, payload=None):
    # Never expose the Telegram token or response body in logs/exceptions.
    url = "https://api.telegram.org/bot" + CREDS["telegram_token"] + "/" + method
    try:
        with httpx.Client(timeout=30, trust_env=False) as client:
            response = client.post(url, json=payload or {})
    except httpx.HTTPError:
        raise RuntimeError("Telegram transport error; delivery uncertain") from None
    try:
        data = response.json()
    except ValueError:
        raise RuntimeError("Telegram non-JSON response HTTP " + str(response.status_code)) from None
    if not isinstance(data, dict):
        raise RuntimeError("Telegram invalid response")
    if data.get("ok") is False:
        code = data.get("error_code")
        if type(code) is int and response.status_code in (code, 200):
            raise TelegramRejected(code)
        raise RuntimeError("Telegram unclassified rejection")
    if response.status_code != 200 or data.get("ok") is not True:
        raise RuntimeError("Telegram HTTP " + str(response.status_code))
    result = data.get("result")
    if not isinstance(result, dict):
        raise RuntimeError("Telegram result unavailable; delivery uncertain")
    return result

def notify(mode, analysis, path):
    publications = analysis.get("patrol_publications") if mode == "patrol" else None
    prepared = None
    def short_notice(cause):
        if publications and CFG.get("telegram_enabled") and CFG.get("telegram_active_response", True):
            from fast_response import send_publications
            LOG.info("Patrol publication notice reason=%s count=%d", cause, len(publications))
            send_publications(sys.modules[__name__], prepared or publications, "patrol",
                              prepared=prepared is not None)

    if not CFG["telegram_enabled"] or not CFG.get("telegram_" + mode, False):
        LOG.info("Telegram disabled mode=%s", mode)
        short_notice("patrol_disabled")
        return False
    from patrol_notifications import DIGEST_REASONS
    reason = analysis.get("telegram_skip_reason")
    if mode == "patrol" and not publications and reason in DIGEST_REASONS:
        LOG.info("Telegram skipped mode=patrol reason=%s priority=%s min_priority=%s report=%s",
                 reason, analysis["priority"], analysis["telegram_min_priority"], path)
        return False
    delivered = False
    def send(method, payload):
        nonlocal delivered
        result = telegram_request(method, payload)
        delivered = True
        return result

    try:
        safe = dict(analysis)
        for field in ("summary", "technical_report", "priority_reason", "confidence_reason"):
            safe[field] = clean_report(str(safe.get(field, "")))
        if publications and CFG.get("telegram_active_response", True) and safe.get("structured"):
            from fast_response import edited_publications, patrol_details
            prepared = edited_publications(sys.modules[__name__], publications)
            safe["publication_details"] = patrol_details(prepared)
        transport = deliver(mode, safe, CFG, CREDS["telegram_chat"], send, LOG)
        if publications:
            LOG.info("Patrol publications included in card count=%d report=%s", len(publications), path)
        LOG.info("Telegram delivery complete mode=%s transport=%s", mode, transport)
        return True
    except Exception as exc:
        # Do not log request URLs, headers, raw reports or arbitrary exception content.
        LOG.error("Telegram delivery failed mode=%s error=%s", mode, type(exc).__name__)
        # Never retry uncertain transport failures or a rejected follow-up after the summary.
        if not delivered and isinstance(exc, TelegramRejected):
            short_notice("card_rejected")
        return False


def read_vulnerability_feed_status(config_path, database, log):
    import sqlite3
    from contextlib import closing

    labels = {"bdu": "БДУ ФСТЭК", "cve-list-v5": "CVE List V5",
              "msrc": "Microsoft MSRC", "cisa-kev": "CISA KEV"}
    try:
        config = json.loads(config_path.read_bytes())
        sources = config["sources"]
        if not isinstance(sources, list) or not all(isinstance(s["id"], str) for s in sources):
            raise ValueError("Invalid source list")
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError) as error:
        log.warning("Vulnerability feed config unavailable (%s)", type(error).__name__)
        return []
    state = {}
    unavailable = False
    try:
        if database.exists():
            uri = database.resolve().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
                state = dict(db.execute("SELECT source, detail FROM source_state"))
    except (sqlite3.Error, OSError) as error:
        log.warning("Vulnerability feed state unavailable (%s)", type(error).__name__)
        unavailable = True
    rows = []
    for source in sources:
        identifier = source["id"]
        try:
            detail = json.loads(state.get(identifier, "{}"))
            if not isinstance(detail, dict):
                raise ValueError("Invalid source state")
        except (ValueError, TypeError):
            detail = {"status": "unavailable"}
        status = "disabled" if source.get("enabled", True) is False else (
            "unavailable" if unavailable else detail.get("status", "never_checked")
        )
        rows.append({
            "source": labels.get(identifier, identifier),
            "version": detail.get("version"),
            "last_import_at": detail.get("last_import_at"),
            "status": status,
        })
    return rows


def save_report(mode, analysis, context, usage):

    now = datetime.now(LOCAL_TZ)
    name = now.strftime("%Y%m%d-%H%M%S-%f") + "-" + mode
    directory = REPORTS / mode
    md = directory / (name + ".md")
    js = directory / (name + ".json")

    analysis = dict(analysis)
    analysis["summary"] = clean_report(str(analysis.get("summary", "")))
    analysis["technical_report"] = clean_report(str(analysis.get("technical_report", "")))
    for field in ("priority_reason", "confidence_reason"):
        analysis[field] = clean_report(str(analysis.get(field, "")))
    analysis["priority"] = str(analysis.get("priority", "undetermined"))
    analysis["confidence"] = str(analysis.get("confidence", "undetermined"))
    analysis["compromise_status"] = str(analysis.get("compromise_status", "undetermined"))
    if mode == "patrol":
        agents = {}
        for candidate in context.get("candidates", []):
            agent = str(candidate.get("agent_id", ""))
            if not agent.isdecimal():
                continue
            name = candidate.get("agent_name") or (candidate.get("sample", {}).get("agent") or {}).get("name")
            agents[agent] = clean_report(str(name)) if name else agents.get(agent)
        if len(agents) > 1:
            analysis["patrol_agents"] = agents
    from patrol_notifications import DEFERRED, add_patrol_observations, delivery_threshold, prepare_cases
    raw_cases = analysis.pop("patrol_cases", None)
    if mode != "daily":
        analysis.pop("daily_actions", None)
    if mode == "patrol":
        add_patrol_observations(analysis, usage)
        cases = prepare_cases(CFG, analysis, raw_cases, context, usage, clean_report)
        if cases:
            analysis["telegram_cases"] = cases
        else:
            minimum = delivery_threshold(CFG, analysis, context, usage)
            if minimum:
                analysis.update(telegram_skip_reason=DEFERRED, telegram_min_priority=minimum)
    elif mode == "daily":
        from daily_audit import prepare_card
        prepare_card(analysis, context, usage, clean_report)
    elif mode == "vulnerability":
        analysis["vulnerability_feed_status"] = read_vulnerability_feed_status(
            CONF / "vulnerability-feeds.json", STATE / "vulnerability-feeds.sqlite3", LOG
        )
        analysis["vulnerability_coverage"] = (
            f"Снимки: {context['previous_total']} → {context['total']} записей. "
            f"Выборка изменений: +{len(context['added_sample'])}/{context['added_count']}, "
            f"−{len(context['removed_sample'])}/{context['removed_count']}."
        )
        if context["initial_snapshot"]:
            analysis["vulnerability_coverage"] = (
                f"Первичный снимок: {context['total']} записей. "
                f"Выборка: {len(context['added_sample'])} записей."
            )
        if "critical_count" in context:
            analysis["vulnerability_coverage"] += (
                f" Текущие записи по уровням: Critical {context['critical_count']},"
                f" High {context['high_count']}."
            )
        if context.get("mcp_audit"):
            from mcp_context import report as add_mcp_report
            add_mcp_report(analysis, context["mcp_audit"])
        closed = context.get("scanner_closures")
        if closed is not None:
            analysis["vulnerability_coverage"] += (
                f" За 24 ч Wazuh закрыл находок High/Critical: {closed['findings']}"
                f" (узлов {closed['agents']}, уникальных CVE {closed['cves']})."
            )
            if closed["findings"]:
                analysis["technical_report"] += (
                    "\n\n### Закрытия сканера\n\n"
                    f"{closed['start']} — {closed['end']}. Учитываются явные статусы Solved "
                    "по каждой установке и CVE. Установка исправления требует отдельной проверки."
                )
        windows = context.get("windows_msrc")
        if windows is not None:
            from windows_msrc import report_parts
            analysis["windows_msrc_summary"], analysis["windows_msrc_details"] = report_parts(windows)
            if any(row["status"] == "below_fix" for row in windows["matches"]):
                if analysis["priority"] not in {"critical", "high", "medium"}:
                    analysis["priority"] = "medium"
                analysis["priority_reason"] = (
                    "MSRC выявил сборки ниже указанных исправлений. "
                    + analysis["priority_reason"]
                )
        names = context.get("agent_names", {})
        for field in ("summary", "technical_report"):
            analysis[field] = re.sub(
                r"\bunknow(?:n)?(?=\s+\(агент\s+id\s+([0-9]+)\))",
                lambda match: clean_report(names.get(match[1], match[0])),
                analysis[field], flags=re.I,
            )
    report = analysis["technical_report"]

    text = (
        "# ZIMGUARD | SOC\n\n"
        + "Режим: " + mode + "\n\n"
        + "Дата: " + now.isoformat() + "\n\n"
        + "Приоритет: " + analysis["priority"] + "\n"
        + "Уверенность AI: " + analysis["confidence"] + "\n"
        + "Статус компрометации: " + analysis["compromise_status"] + "\n\n"
        + (("Выборка для AI: " + analysis["investigation_coverage"] + "\n\n"
            "Активная реакция: " + analysis["response_observation"] + "\n\n") if mode == "patrol" else "")
        + "## Краткое заключение\n\n"
        + analysis["summary"] + "\n\n"
        + "## Полный технический отчёт\n\n"
        + report
        + (("\n\n" + analysis["windows_msrc_details"]) if analysis.get("windows_msrc_details") else "")
        + (("\n\n" + vulnerability_feed_table(analysis))
           if mode == "vulnerability" and analysis.get("vulnerability_feed_status") is not None else "")
        + "\n\n## Usage\n\n"
        + "```json\n"
        + json.dumps(usage, ensure_ascii=False, indent=2)
        + "\n```\n"
    )

    atomic_write(md, text)
    save_json(js, {
        "version": VERSION,
        "mode": mode,
        "created": now.isoformat(),
        "priority": analysis["priority"],
        "confidence": analysis["confidence"],
        "compromise_status": analysis["compromise_status"],
        "summary": analysis["summary"],
        "report": report,
        "analysis": analysis,
        "context": clean(context),
        "usage": usage
    })

    LOG.info("Report saved: %s", md)
    LOG.info("Usage: %s", json.dumps(usage))
    return md, analysis


def clean_report(text):

    from analyst import SECRET_TEXT, SENSITIVE_LOG

    text = SECRET_TEXT.sub(
        "[REDACTED]", text
    )

    return SENSITIVE_LOG.sub(
        "[REDACTED]", text
    )

def investigate(mode, context, *, report_context=None, evidence=None):

    instructions = (
        (CONF / "prompts/system.txt").read_text()
        + "\n\n"
        + (CONF / "prompts" / (mode + ".txt")).read_text()
    )
    cards = windows_report(context)
    if cards:
        instructions += "\n\n" + windows_briefings(context)
    from known_activity import McpEventPolicy
    event_policy = McpEventPolicy(sys.modules[__name__])
    raw_report, usage = asyncio.run(
        analyze(mode, context, instructions, CFG, CREDS, event_policy=event_policy, evidence=evidence)
    )
    analysis = parse_ai_report(raw_report)
    if not analysis.get("structured"):
        LOG.warning(
            "AI structured report parsing failed; priority/confidence set to undetermined"
        )
    if cards:
        analysis["technical_report"] += "\n\n" + cards
    from active_response import review
    review(sys.modules[__name__], mode, context, analysis, usage, evidence=evidence)
    return save_report(mode, analysis, {**context, **(report_context or {})}, usage)


def run_patrol(client):
    from patrol_evidence import SelectedEvents
    from vulnerability_events import process
    process(sys.modules[__name__], client)
    with SelectedEvents(clean) as evidence:
        return _run_patrol(client, evidence)


def _run_patrol(client, evidence):

    now = utcnow()

    end = now - timedelta(
        minutes=CFG["indexing_delay_minutes"]
    )

    state = load_state("patrol", {
        "checkpoint": stamp(
            end - timedelta(
                minutes=CFG["patrol_interval_minutes"]
            )
        ),
        "seen": {}
    })

    checkpoint = parse_time(
        state["checkpoint"]
    )

    if checkpoint >= end:
        LOG.info("No new patrol interval")
        return

    # Process large gaps gradually after downtime.
    end = min(
        end,
        checkpoint + timedelta(hours=1)
    )

    if state.get("policy_batch_end"):
        end = min(end, parse_time(state["policy_batch_end"]))

    start = checkpoint - timedelta(
        minutes=CFG["patrol_overlap_minutes"]
    )

    LOG.info(
        "Patrol window: %s - %s",
        stamp(start), stamp(end)
    )

    candidates = patrol_candidates(
        client, start, end
    )

    seen = state.get("seen", {})

    cutoff = now - timedelta(hours=48)

    seen = {
        key: value
        for key, value in seen.items()
        if parse_time(value["reported"]) > cutoff
    }

    selected, more, policy_state = live_plan(
        sys.modules[__name__], client, start, end, now, candidates, seen, state, evidence=evidence
    )

    LOG.info(
        "Patrol candidates=%d selected=%d",
        len(candidates),
        len(selected)
    )

    if not selected:

        save_state("patrol", {
            "checkpoint": stamp(checkpoint if more else end),
            "seen": seen, **policy_state
        })

        LOG.info(
            "No new suspicious activity. "
            "OpenAI not called."
        )

        return

    context = {
        "start": stamp(start),
        "end": stamp(end),
        "candidate_count": len(selected),
        "candidates": [dict(row, case_ref=f"C{i}") for i, row in enumerate(selected[:100], 1)],
        "candidate_sample_truncated": (
            more
        )
    }

    path, report = investigate(
        "patrol",
        context, evidence=evidence
    )

    new_checkpoint = checkpoint if more else end

    save_state("patrol", {
        "checkpoint": stamp(new_checkpoint),
        "seen": seen, **policy_state
    })

    if "telegram_cases" in report:
        for case in report["telegram_cases"]:
            LOG.info("Patrol Telegram case refs=%s priority=%s report=%s", ",".join(case["candidate_refs"]),
                     case["priority"], path)
            notify("patrol", case, path)
    else:
        notify("patrol", report, path)

def run_daily(client):

    from daily_audit import window, collect
    start, end = window(datetime.now(LOCAL_TZ))

    period = start.date().isoformat()

    state = load_state("daily", {})

    if state.get("completed_period") == period:

        LOG.info(
            "Daily report already exists: %s",
            period
        )

        return

    context = collect(sys.modules[__name__], client, start, end)

    try:
        windows = daily_windows(sys.modules[__name__], client, start, end)
        if windows:
            context = {"windows_events": windows, **context}
    except Exception as error:
        LOG.warning("Windows evidence unavailable (%s)", type(error).__name__)
        context["windows_evidence_status"] = "Данные Windows для карточек недоступны"

    path, report = investigate(
        "daily", context
    )

    save_state("daily", {
        "completed_period": period,
        "report": str(path)
    })

    notify("daily", report, path)

def run_weekly(client):

    now = datetime.now(LOCAL_TZ)

    today = now.replace(
        hour=0,
        minute=0,
        second=0,
        microsecond=0
    )

    end = today - timedelta(
        days=today.weekday()
    )

    start = end - timedelta(days=7)
    previous = start - timedelta(days=7)

    period = start.date().isoformat()

    state = load_state("weekly", {})

    if state.get("completed_period") == period:

        LOG.info(
            "Weekly report already exists: %s",
            period
        )

        return

    context = {
        "current_week": alert_summary(
            client, start, end
        ),
        "previous_week": alert_summary(
            client, previous, start
        )
    }

    path, report = investigate(
        "weekly", context
    )

    save_state("weekly", {
        "completed_period": period,
        "report": str(path)
    })

    notify("weekly", report, path)

def run_vulnerability(client, closures=None):

    snapshot = vulnerability_snapshot(
        client
    )

    old = load_state(
        "vulnerabilities", None
    )

    previous = (
        old.get("items", {})
        if old is not None else {}
    )

    added = [
        value
        for key, value in snapshot.items()
        if key not in previous
    ]

    removed = [
        value
        for key, value in previous.items()
        if key not in snapshot
    ]

    added.sort(
        key=lambda item: (
            item["severity"] != "critical",
            item["cve"]
        )
    )

    critical = sum(item["severity"] == "critical" for item in snapshot.values())
    context = {
        "scanner_closures": closures,
        "critical_count": critical,
        "high_count": len(snapshot) - critical,
        "initial_snapshot": old is None,
        "total": len(snapshot),
        "previous_total": len(previous),
        "added_count": len(added),
        "removed_count": len(removed),
        "added_sample": added[:100],
        "removed_sample": removed[:30],
        "sample_limited": (
            len(added) > 100
            or len(removed) > 30
        ),
        "note": (
            "Removed records do not necessarily "
            "prove successful patching."
        )
    }

    from windows_msrc import add_wazuh_status, compare, finding_key

    windows = compare(client, CONF / "vulnerability-feeds.json",
                      STATE / "vulnerability-feeds.sqlite3", POLICY["excluded_agent_ids"], LOG)
    old_keys = set((old or {}).get("windows_msrc_keys", []))
    current_keys = {finding_key(row) for row in windows["matches"]}
    new_keys = current_keys - old_keys
    windows["new_count"] = len(new_keys)
    today = stamp(utcnow())[:10]
    from mcp_context import settings, audit
    opts = settings(CFG)
    if (old is not None and not added and not removed and not new_keys
            and (old.get("audit_day") == today or (not opts["morning_audit"] and not snapshot and not (closures or {}).get("findings")))):
        if windows["status"] == "ok" and old_keys != current_keys and 0 < windows["checked"] == windows["inventory"]:
            save_state("vulnerabilities", {**old, "windows_msrc_keys": sorted(current_keys)})

        LOG.info(
            "No vulnerability changes. "
            "OpenAI not called."
        )

        return

    if opts["morning_audit"]:
        info = asyncio.run(audit(CREDS, opts, LOG))
        context = {"mcp_audit": info, **context}

    add_wazuh_status(client, windows["matches"], VULN_INDEX, composite,
                     CFG["max_vulnerability_buckets"], LOG)

    if added:
        agents = {item["agent_id"] for sample in ("added_sample", "removed_sample") for item in context[sample]}
        try:
            names = vulnerability_agent_names(client, agents)
        except (RuntimeError, httpx.HTTPError, KeyError, TypeError, ValueError) as error:
            LOG.warning("Vulnerability agent names unavailable (%s)", type(error).__name__)
            names = {}
        context = {"agent_names": names, **context}
        LOG.info("Vulnerability agent names resolved=%d total=%d", len(names), len(agents))

        path, report = investigate(
            "vulnerability", context, report_context={"windows_msrc": windows}
        )

    else:

        report = (
            "Новых высоких и критических "
            "уязвимостей не выявлено.\n\n"
            f"Текущих записей: {len(snapshot)}.\n"
            f"Исчезнувших записей: {len(removed)}.\n"
            "Исчезновение записи не доказывает "
            "установку исправления."
        )
        analysis = {
            "priority": "informational",
            "confidence": "medium" if new_keys else "high",
            "compromise_status": "not_applicable",
            "priority_reason": "В сравнении снимков нет новых высоких или критических уязвимостей.",
            "confidence_reason": (
                "Сборки сопоставлены с MSRC по данным Syscollector. Давность инвентаризации и наличие ролей неизвестны."
                if new_keys else
                "Сравнение выполнено по доступным записям Indexer. Исчезновение записи не доказывает устранение."
            ),
            "summary": ("В снимке Wazuh новых находок High и Critical нет. "
                        f"По MSRC появились пары узел–CVE для проверки: {len(new_keys)}."
                        if new_keys else
                        "Новых находок High и Critical в текущем сравнении Wazuh нет."),
            "technical_report": report,
            "structured": True
        }
        path, report = save_report(
            "vulnerability", analysis, {**context, "windows_msrc": windows}, {"api_calls": 0}
        )

    delivered = notify("vulnerability", report, path)
    if delivered or not (CFG["telegram_enabled"] and CFG.get("telegram_vulnerability", False)):
        if windows["status"] == "ok" and 0 < windows["checked"] == windows["inventory"]:
            old_keys = current_keys
        else:
            old_keys |= current_keys
    save_state("vulnerabilities", {
        "updated": stamp(utcnow()), "items": snapshot, "windows_msrc_keys": sorted(old_keys),
        "audit_day": today if delivered else (old or {}).get("audit_day"),
    })

def maintenance():

    cutoff = (
        time.time()
        - CFG["report_retention_days"] * 86400
    )

    removed = 0

    for path in REPORTS.glob("*/*"):

        if path.is_symlink():
            continue

        if (
            path.is_file()
            and path.suffix in {".md", ".json"}
            and path.stat().st_mtime < cutoff
        ):

            path.unlink()
            removed += 1

    LOG.info(
        "Maintenance removed=%d",
        removed
    )
    from active_response import STATE as BLOCKLIST_STATE, prune_state
    try:
        removed = prune_state(BLOCKLIST_STATE, utcnow(), CONF / "active-response.json")
        LOG.info("Active response maintenance removed=%d", removed)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        LOG.warning("Active response maintenance unavailable (%s)", type(error).__name__)

def check_all():

    print("========== INDEXER ==========")

    with index_client() as client:

        end = utcnow()
        start = end - timedelta(minutes=5)

        summary = alert_summary(
            client, start, end
        )

        print(
            "Alert query:",
            summary["total"]
        )

        candidates = patrol_candidates(
            client, start, end
        )

        print(
            "Patrol query: OK, candidates:",
            len(candidates)
        )

        result = search(
            client,
            VULN_INDEX,
            {
                "size": 1,
                "track_total_hits": False,
                "query": {
                    "terms": {
                        "vulnerability.severity": [
                            "Critical", "High",
                            "critical", "high",
                            "CRITICAL", "HIGH"
                        ]
                    }
                },
                "_source": [
                    "agent.id",
                    "vulnerability.id",
                    "vulnerability.severity"
                ]
            }
        )

        hits = result["hits"]["hits"]

        print(
            "Vulnerability query: OK, sample:",
            len(hits)
        )

        if hits:

            sample = hits[0]["_source"]

            if not sample.get(
                "vulnerability", {}
            ).get("id"):

                raise RuntimeError(
                    "Unexpected vulnerability field mapping"
                )

    print("========== MCP AND OPENAI ==========")

    asyncio.run(check(CREDS))

    print("========== TELEGRAM ==========")

    bot = telegram_request("getMe")

    print(
        "Telegram bot:",
        bot.get("username")
    )

    chat = telegram_request(
        "getChat",
        {
            "chat_id": CREDS["telegram_chat"]
        }
    )

    print(
        "Telegram chat access: OK",
        chat.get("type")
    )

    print("========== FILE ACCESS ==========")

    probe = STATE / ".write-test"

    atomic_write(probe, "OK")
    probe.unlink()

    print("State directory: writable")
    print("All checks: OK")
    print("No paid AI investigation performed.")

def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "mode",
        choices=[
            "check",
            "patrol",
            "scheduled-patrol",
            "auth-preview",
            "vulnerability-preview",
            "daily",
            "vulnerability",
            "weekly",
            "maintenance"
        ]
    )

    parser.add_argument("--hours", type=int, choices=range(1, 25), default=1)
    args = parser.parse_args()

    if args.mode == "vulnerability-preview":
        from vulnerability_events import preview
        with index_client() as client:
            preview(sys.modules[__name__], client, args.hours)
        return

    if args.mode == "auth-preview":
        from auth_correlation import scan

        end = utcnow() - timedelta(minutes=CFG["indexing_delay_minutes"])
        start = end - timedelta(hours=args.hours)
        with index_client() as client:
            _, coverage = scan(sys.modules[__name__], client, start, end)
        print(json.dumps({"start": stamp(start), "end": stamp(end), "coverage": coverage},
                         ensure_ascii=False, indent=2))
        return

    with (STATE / "soc.lock").open("a") as lock:

        LOG.info(
            "Waiting for SOC lock: %s",
            args.mode
        )

        fcntl.flock(
            lock,
            fcntl.LOCK_EX
        )

        LOG.info(
            "SOC mode started: %s",
            args.mode
        )

        if args.mode == "check":
            check_all()

        elif args.mode == "maintenance":
            maintenance()

        else:

            with index_client() as client:

                handlers = {
                    "patrol": run_patrol,
                    "daily": run_daily,
                    "weekly": run_weekly
                }

                if args.mode == "vulnerability":
                    from vulnerability_events import process, morning_closures
                    process(sys.modules[__name__], client, reconcile=True)
                    run_vulnerability(client, morning_closures(sys.modules[__name__], client))
                elif args.mode == "scheduled-patrol":
                    from fast_response import dispatch

                    dispatch(sys.modules[__name__], client)
                else:
                    handlers[args.mode](client)

        LOG.info(
            "SOC mode completed: %s",
            args.mode
        )

if __name__ == "__main__":

    try:
        main()

    except Exception as exc:

        # Do not print exception URLs or request headers.
        LOG.error(
            "SOC failed: %s",
            type(exc).__name__
        )

        if isinstance(exc, RuntimeError):
            LOG.error("%s", str(exc))

        sys.exit(1)
