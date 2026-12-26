#!/usr/bin/env python3
"""Read-only check. --llm sends one synthetic example only. Never publish or notify."""
import argparse
import asyncio
from collections import Counter
from datetime import timedelta
from pathlib import Path
import sys


def check_index(soc, ar, cfg, networks, rules):
    end = soc.utcnow()
    # Check the real aggregation even on a quiet day, using a documentation-only address.
    anchor = {"192.0.2.1": {"sample": {"timestamp": end.isoformat()}}}
    with soc.index_client() as client:
        if rules:
            filters = {rule: {"term":{"rule.id":rule}} for rule in rules}
            query = {"size":0, "query":{"bool":{"filter":[soc.time_filter(end-timedelta(days=1), end),
                     {"terms":{"rule.id":rules}}]}}, "aggs":{"rules":{"filters":{"filters":filters},
                     "aggs":{"examples":{"top_hits":{"size":20, "sort":[{"timestamp":"desc"}],
                     "_source":list(ar.SOURCE_FIELDS) + ["id","timestamp","rule.level"]}}}}}}
            result = soc.search(client, soc.ALERT_INDEX, query)
            for rule, bucket in result["aggregations"]["rules"]["buckets"].items():
                stats = Counter()
                for hit in bucket["examples"]["hits"]["hits"]:
                    event = hit["_source"]
                    ip = ar.source_ip(event,cfg,networks)
                    if ip:
                        stats["public"] += 1
                        anchor = {ip: {event["id"]: {"timestamp":event["timestamp"]}}}
                    else:
                        stats["excluded"] += 1
                print(f"Rule {rule} за сутки — {bucket['doc_count']}, проверено {sum(stats.values())}, "
                      f"внешних {stats['public']}, исключено по адресу {stats['excluded']}")
        timeline = ar.related_events(soc, client, cfg, networks, anchor, "check")
        row = next(iter(timeline.values()))
        if row["status"] == "unavailable":
            raise RuntimeError("Indexer aggregation unavailable")
        print("Запрос истории в Indexer выполнен. Статус",row["status"],"| алертов",row["alert_count"])


async def check_llm(soc, ar, cfg, ttls):
    # Call only the model transport. No SOC state, real events or commit functions.
    now = soc.utcnow()
    ip = "192.0.2.1"
    groups = {ip: {"1.1": dict(alert_id="1.1", timestamp=now.isoformat(),
                               agent_name="synthetic", agent_id="001", rule_id="999001",
                               summary="Synthetic test, no evidence of an attack")}}
    context = {ip: dict(status="ok", alert_count=0, events=[], unique_users=0, unique_devices=0)}
    candidates = ar.response_candidates(groups, ar.block_history(groups, [], now, cfg), context)
    prompt = ar.decision_prompt(soc.CONF, "fast-response.txt")
    async for batch, decisions in ar.response_batches(soc, prompt, candidates, ttls):
        if decisions:
            raise ValueError("Unexpected action for a synthetic event without evidence")
        print("LLM",soc.CREDS["model"],"— тест без признаков атаки, результат []")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules", nargs="+", default=[])
    parser.add_argument("--llm",action="store_true")
    args = parser.parse_args()
    if any(not rule.isdecimal() for rule in args.rules):
        parser.error("Use numeric rule IDs")
    sys.path.insert(0, "/opt/wazuh-ai")
    import active_response as ar
    import soc
    cfg, ttls, networks = ar.load_config(Path("/etc/wazuh-ai/active-response.json"))
    print("SOC",soc.VERSION,"| активная реакция",cfg["enabled"],"| список не изменяется")
    check_index(soc, ar, cfg, networks, args.rules)
    if args.llm:
        asyncio.run(check_llm(soc, ar, cfg, ttls))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit("Проверка не пройдена — " + type(error).__name__) from None
