#!/usr/bin/env python3
"""Verify deployed dialog settings and MCP coverage. No OpenAI calls or Telegram messages."""
import asyncio
import json
from pathlib import Path
import sys
from types import SimpleNamespace


async def check():
    sys.path[:0] = ["/opt/wazuh-mcp-gateway", "/opt/wazuh-ai"]
    import telegram_commands as gateway
    import telegram_local
    from analyst import ClientSession, get_token, streamablehttp_client
    from soc import CFG, CREDS

    tools = Path(__file__).resolve().parent
    for source, module in (("install-telegram-gateway.py", gateway), ("telegram_local.py", telegram_local)):
        if (tools / source).read_bytes() != Path(module.__file__).read_bytes():
            raise SystemExit(f"Установленная версия отличается от проверяемой ({source})")
    limits = gateway.dialog_limits(CFG["telegram_dialog"])
    if json.loads(gateway.SECRET.read_bytes())["dialog"]["limits"] != limits:
        raise SystemExit("Лимиты шлюза отличаются от telegram_dialog")
    print("Лимиты шлюза совпадают с config.json")
    print(json.dumps(limits, indent=2))
    template = tools.parent / "rootfs/etc/wazuh-ai/prompts/telegram-dialog.txt"
    if gateway.decode_prompt(template.read_bytes()) != gateway.decode_prompt(gateway.DIALOG_PROMPT.read_bytes()):
        raise SystemExit("Сохранён локальный промпт. Сравните его с шаблоном перед проверкой диалога.")
    print("Промпт и оба модуля шлюза проверены")
    token = await get_token(CREDS)
    timeout = limits["mcp_timeout_seconds"]
    fixtures = [
        ("get_wazuh_agents", {"limit": 1000}, ".affected_items"),
        ("get_wazuh_critical_vulnerabilities", {"group_by": "agent", "limit": 500}, ".groups"),
    ]
    async with streamablehttp_client(CREDS["mcp_url"], headers={"Authorization": "Bearer " + token},
                                     timeout=timeout) as streams:
        async with ClientSession(streams[0], streams[1]) as session:
            await session.initialize()
            permitted = gateway.dialog_tools(await gateway.catalog(session))
            store = telegram_local.LocalResults(max_rows=limits["max_local_rows"],
                                                max_chars=limits["max_local_chars"],
                                                max_tables=limits["max_local_tables"])
            remaining = limits["max_total_tool_chars"]
            for name, args, suffix in fixtures:
                item = SimpleNamespace(name=name, arguments=json.dumps(args))
                budget = min(limits["max_tool_result_chars"], remaining)
                result = await gateway.read_result(session, permitted, item, budget, store, timeout=timeout)
                remaining -= len(result)
                matches = [meta for meta, _, _ in store.saved.values()
                           if meta["tool"] == name and meta["path"].endswith(suffix)]
                if not matches:
                    raise SystemExit(f"{name} не вернул ожидаемую таблицу. Проверьте права, формат и лимиты MCP.")
                page = json.loads(store.query({"table": matches[0]["table"], "count_only": True},
                                              min(limits["max_tool_result_chars"], remaining)))
                print(f"{name}  received={page['received']} total={page['total']} complete={page['complete']}")
                if page["complete"] is not True:
                    raise SystemExit(f"{name} — полный охват не подтверждён")
    print("OK. Проверка MCP выполнена без вызовов LLM и отправки сообщений.")


if __name__ == "__main__":
    try:
        asyncio.run(check())
    except Exception as error:
        sys.exit(f"Проверка не завершена ({type(error).__name__}). Проверьте доступ SOC к MCP и конфигурацию.")
