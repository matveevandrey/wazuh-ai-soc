#!/usr/bin/env python3
"""Read-only live checks with SOC credentials, no model, notification or publication."""
import asyncio
from pathlib import Path
import sys


async def check():
    sys.path[:0] = ["/opt/wazuh-ai", "/opt/wazuh-mcp-gateway"]
    import analyst
    import mcp_context as context
    import soc
    import telegram_commands as gateway

    opts = context.settings(soc.CFG)
    calls = {
        "get_entity_timeline": {"entity_type": "ip", "value": "192.0.2.1", "time_range": "1h", "limit": 1},
        "get_attack_chains": {"limit": 1, "time_range": "1h"},
        "check_index_schema": {},
        "check_vulnerability_pipeline": {},
        "get_vulnerability_priorities": {"limit": opts["cves_per_band"]},
    }
    version = Path("/opt/wazuh-ai/VERSION").read_text().strip()
    print("SOC", version, "| параметры контекста", opts, flush=True)
    async with context.connect(soc.CREDS, 150) as read:
        for name, args in calls.items():
            modes = [mode for mode, tools in analyst.TOOLS.items() if name in tools]
            if not modes or name not in gateway.READ_TOOLS:
                raise RuntimeError(f"Missing tool {name}")
            print(name, "→ Telegram,", ", ".join(modes), flush=True)
            doc = await read(name, args)
            print("  MCP", "PARTIAL" if doc.get("partial") else "OK", flush=True)
            if name == "get_entity_timeline":
                context.timeline(doc, args["value"], opts, soc.excluded)
            elif name == "check_vulnerability_pipeline":
                pipeline = context.pipeline(doc)
                print("  Сканер", pipeline, flush=True)
            elif name == "check_index_schema":
                print("  Схема", doc["data"]["verdict"], flush=True)
            elif name == "get_vulnerability_priorities":
                priorities = context.priorities(doc, opts["cves_per_band"])
                print("  CVE", priorities["counts"], flush=True)
                bad = priorities["unavailable_or_stale"]
                if bad:
                    print("ВНИМАНИЕ. Недоступны или устарели базы MCP", ", ".join(bad), flush=True)
            else:
                print("  Объектов в рейтинге", doc["data"]["entities_found"], flush=True)
    print("OK. Пять вызовов MCP проверены. LLM, отправка и блокировка не запускались.")


if __name__ == "__main__":
    try:
        asyncio.run(asyncio.wait_for(check(), timeout=210))
    except Exception as exc:
        # Never dump raw responses, auth URLs or session credentials.
        def leaves(error):
            return [k for child in error.exceptions for k in leaves(child)] if hasattr(error, "exceptions") else [type(error).__name__]
        sys.exit("Проверка MCP прервана (" + ", ".join(leaves(exc)) + ")")
