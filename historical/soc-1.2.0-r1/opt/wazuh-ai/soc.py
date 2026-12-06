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

import httpx

from analyst import analyze, check, clean
from telegram_format import telegram_messages
from reporting import (
    parse_ai_report,
    telegram_summary_text,
    telegram_technical_preamble,
)

VERSION = "1.2.0"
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

CREDS = json.loads(
    CREDENTIALS.read_text()
)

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

    query = {
        "bool": {
            "filter": [
                time_filter(start, end)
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
                    "data.dstip"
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

    # Preliminary authentication correlation.
    # This is only an agent-level heuristic.

    auth_query = {
        "bool": {
            "filter": [
                time_filter(start, end),
                {
                    "terms": {
                        "rule.groups": [
                            "authentication_failed",
                            "authentication_success"
                        ]
                    }
                }
            ]
        }
    }

    auth_sources = [
        {"agent": {"terms": {"field": "agent.id"}}}
    ]

    auth_aggs = {
        "failed": {
            "filter": {
                "term": {
                    "rule.groups": "authentication_failed"
                }
            }
        },
        "success": {
            "filter": {
                "term": {
                    "rule.groups": "authentication_success"
                }
            }
        },
        "latest": {
            "max": {"field": "timestamp"}
        }
    }

    for bucket in composite(
        client,
        ALERT_INDEX,
        auth_query,
        auth_sources,
        auth_aggs,
        CFG["max_patrol_buckets"]
    ):

        agent = str(bucket["key"]["agent"])

        if excluded(agent, "auth_correlation"):
            continue

        failed = bucket["failed"]["doc_count"]
        success = bucket["success"]["doc_count"]

        if (
            failed < CFG["failed_auth_threshold"]
            or success < 1
        ):
            continue

        latest = datetime.fromtimestamp(
            bucket["latest"]["value"] / 1000,
            tz=timezone.utc
        )

        candidates.append({
            "key": fingerprint(
                [agent, "auth_correlation"]
            ),
            "agent_id": agent,
            "rule_id": "auth_correlation",
            "level": 0,
            "count": failed + success,
            "failed": failed,
            "success": success,
            "latest": stamp(latest),
            "reason": "authentication_heuristic"
        })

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

def telegram_request(method, payload=None):

    # Avoid logging URLs because they contain the bot token.

    url = (
        "https://api.telegram.org/bot"
        + CREDS["telegram_token"]
        + "/" + method
    )

    try:

        with httpx.Client(
            timeout=30,
            trust_env=False
        ) as client:

            result = client.post(
                url,
                json=payload or {}
            )

            if result.status_code != 200:
                raise RuntimeError(
                    "Telegram HTTP "
                    + str(result.status_code)
                )

            data = result.json()

            if not data.get("ok"):
                raise RuntimeError(
                    "Telegram rejected request"
                )

            return data["result"]

    except httpx.HTTPError:

        raise RuntimeError(
            "Telegram transport error"
        ) from None

def notify(mode, analysis, path):

    if not CFG["telegram_enabled"]:
        return
    if not CFG.get("telegram_" + mode, False):
        return

    labels = {
        "patrol": "РАССЛЕДОВАНИЕ ИНЦИДЕНТА",
        "daily": "ЕЖЕДНЕВНЫЙ АУДИТ БЕЗОПАСНОСТИ",
        "vulnerability": "АНАЛИЗ УЯЗВИМОСТЕЙ",
        "weekly": "ЕЖЕНЕДЕЛЬНЫЙ ОБЗОР БЕЗОПАСНОСТИ"
    }

    summary_text = telegram_summary_text(
        analysis,
        int(CFG.get("telegram_summary_chars", 950))
    )
    messages = telegram_messages(
        summary_text,
        labels[mode],
        int(CFG.get("telegram_max_chars", 1800))
    )
    if len(messages) != 1:
        raise RuntimeError("Telegram summary exceeded one-message limit")

    try:
        summary_result = telegram_request(
            "sendMessage",
            {
                "chat_id": CREDS["telegram_chat"],
                "text": messages[0],
                "parse_mode": "HTML",
                "disable_web_page_preview": True
            }
        )
        summary_message_id = summary_result.get("message_id")
        LOG.info(
            "Telegram summary delivered mode=%s message_id=%s",
            mode, summary_message_id
        )
    except Exception as exc:
        LOG.error("Telegram summary delivery failed: %s", type(exc).__name__)
        return

    if not isinstance(summary_message_id, int):
        LOG.error("Telegram summary response has no message_id; full report not sent")
        return

    serious_priorities = CFG.get(
        "telegram_full_report_priorities", ["critical", "high"]
    )
    if (
        analysis.get("priority") not in serious_priorities
        or not analysis.get("technical_report")
    ):
        LOG.info(
            "Telegram full report skipped mode=%s priority=%s",
            mode, analysis.get("priority")
        )
        return

    technical = telegram_technical_preamble(analysis)
    detail_messages = telegram_messages(
        technical,
        "ПОЛНЫЙ ТЕХНИЧЕСКИЙ ОТЧЁТ",
        int(CFG.get("telegram_full_report_max_chars", 3800))
    )
    try:
        for index, message in enumerate(detail_messages, 1):
            result = telegram_request(
                "sendMessage",
                {
                    "chat_id": CREDS["telegram_chat"],
                    "text": message,
                    "parse_mode": "HTML",
                    "disable_web_page_preview": True,
                    "reply_parameters": {
                        "message_id": summary_message_id,
                        "allow_sending_without_reply": True
                    }
                }
            )
            LOG.info(
                "Telegram technical report delivered mode=%s part=%d/%d message_id=%s reply_to=%s",
                mode, index, len(detail_messages),
                result.get("message_id"), summary_message_id
            )
    except Exception as exc:
        LOG.error("Telegram technical report delivery failed: %s", type(exc).__name__)


def save_report(mode, analysis, context, usage):

    now = datetime.now(LOCAL_TZ)
    name = now.strftime("%Y%m%d-%H%M%S-%f") + "-" + mode
    directory = REPORTS / mode
    md = directory / (name + ".md")
    js = directory / (name + ".json")

    analysis = dict(analysis)
    analysis["summary"] = clean_report(str(analysis.get("summary", "")))
    analysis["technical_report"] = clean_report(str(analysis.get("technical_report", "")))
    analysis["priority"] = str(analysis.get("priority", "undetermined"))
    analysis["confidence"] = str(analysis.get("confidence", "undetermined"))
    analysis["compromise_status"] = str(analysis.get("compromise_status", "undetermined"))
    report = analysis["technical_report"]

    text = (
        "# ZIMGUARD | SOC\n\n"
        + "Режим: " + mode + "\n\n"
        + "Дата: " + now.isoformat() + "\n\n"
        + "Приоритет: " + analysis["priority"] + "\n"
        + "Уверенность AI: " + analysis["confidence"] + "\n"
        + "Статус компрометации: " + analysis["compromise_status"] + "\n\n"
        + "## Краткое заключение\n\n"
        + analysis["summary"] + "\n\n"
        + "## Полный технический отчёт\n\n"
        + report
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

def investigate(mode, context):

    instructions = (
        (CONF / "prompts/system.txt").read_text()
        + "\n\n"
        + (CONF / "prompts" / (mode + ".txt")).read_text()
    )
    raw_report, usage = asyncio.run(
        analyze(mode, context, instructions, CFG, CREDS)
    )
    analysis = parse_ai_report(raw_report)
    if not analysis.get("structured"):
        LOG.warning(
            "AI structured report parsing failed; priority/confidence set to undetermined"
        )
    return save_report(mode, analysis, context, usage)


def run_patrol(client):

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

    selected = []

    for candidate in candidates:

        previous = seen.get(
            candidate["key"]
        )

        if previous:

            if (
                parse_time(candidate["latest"])
                <= parse_time(previous["latest"])
            ):
                continue

            if (
                now - parse_time(previous["reported"])
                < timedelta(
                    minutes=CFG[
                        "deduplication_minutes"
                    ]
                )
            ):
                continue

        selected.append(candidate)

    selected.sort(
        key=lambda item: (
            item["level"],
            item["count"]
        ),
        reverse=True
    )

    LOG.info(
        "Patrol candidates=%d selected=%d",
        len(candidates),
        len(selected)
    )

    if not selected:

        save_state("patrol", {
            "checkpoint": stamp(end),
            "seen": seen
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
        "candidates": selected[:100],
        "candidate_sample_truncated": (
            len(selected) > 100
        )
    }

    path, report = investigate(
        "patrol",
        context
    )

    for candidate in selected[:100]:

        seen[candidate["key"]] = {
            "reported": stamp(now),
            "latest": candidate["latest"]
        }

    # Do not advance the checkpoint if the candidate
    # list was limited. Remaining groups will be
    # reconsidered on the next invocation.

    new_checkpoint = (
        end if len(selected) <= 100
        else checkpoint
    )

    save_state("patrol", {
        "checkpoint": stamp(new_checkpoint),
        "seen": seen
    })

    notify("patrol", report, path)

def run_daily(client):

    now = datetime.now(LOCAL_TZ)

    end = now.replace(
        hour=0,
        minute=0,
        second=0,
        microsecond=0
    )

    start = end - timedelta(days=1)

    period = start.date().isoformat()

    state = load_state("daily", {})

    if state.get("completed_period") == period:

        LOG.info(
            "Daily report already exists: %s",
            period
        )

        return

    context = alert_summary(
        client, start, end
    )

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

def run_vulnerability(client):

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

    context = {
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

    if old is not None and not added and not removed:

        LOG.info(
            "No vulnerability changes. "
            "OpenAI not called."
        )

        return

    if added:

        path, report = investigate(
            "vulnerability",
            context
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
            "confidence": "high",
            "compromise_status": "not_applicable",
            "priority_reason": "В сравнении снимков нет новых высоких или критических уязвимостей.",
            "confidence_reason": "Сравнение выполнено по доступным записям Indexer; исчезновение записи не доказывает устранение.",
            "summary": "Новых высоких и критических уязвимостей в текущем сравнении не обнаружено.",
            "technical_report": report,
            "structured": True
        }
        path, report = save_report(
            "vulnerability", analysis, context, {"api_calls": 0}
        )

    save_state("vulnerabilities", {
        "updated": stamp(utcnow()),
        "items": snapshot
    })

    notify("vulnerability", report, path)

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
            "daily",
            "vulnerability",
            "weekly",
            "maintenance"
        ]
    )

    args = parser.parse_args()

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
                    "vulnerability": run_vulnerability,
                    "weekly": run_weekly
                }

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
