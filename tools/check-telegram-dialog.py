#!/usr/bin/env python3
"""Verify deployed dialog settings and MCP coverage. No OpenAI calls or Telegram messages."""
import asyncio
import json
from pathlib import Path
import sys
import time
from types import SimpleNamespace


async def check_batch(gateway, session, permitted, store, table, settings, limits):
    """Verify real ID mapping, response decoding and local readback without an LLM."""
    import telegram_batch
    import telegram_local
    if not settings["enabled"]:
        print("batch_mcp отключён в конфигурации")
        return
    n = min(3, settings["max_requests_per_batch"])
    args = {"tool": "get_wazuh_agents", "table": table,
            "filters": [{"field": "id", "op": "ne", "value": "000"}],
            "bind": {"agent_id": "id"}, "keep": ["id"], "limit": n}
    item = SimpleNamespace(name=telegram_batch.NAME, arguments=json.dumps(args))
    budget = min(limits["max_total_tool_chars"], limits["max_tool_result_chars"])
    plan_item = SimpleNamespace(name=item.name, arguments=json.dumps(dict(args, estimate_only=True)))
    plan = json.loads(await gateway.dialog_tool(
        session, permitted, plan_item, budget, store, telegram_local, limits, "selftest", "work", 1,
        batch=settings, deadline=time.monotonic() + min(60, limits["timeout_seconds"])))
    if plan.get("executed") is not False or not plan["estimate"]["network_reads"]:
        raise RuntimeError("Unexpected batch estimate")
    print("Оценка серии без чтения MCP", plan["estimate"])
    result = await gateway.dialog_tool(session, permitted, item, budget, store, telegram_local, limits,
                                       "selftest", "work", 1, batch=settings,
                                       deadline=time.monotonic() + min(60, limits["timeout_seconds"]))
    try:
        stats = json.loads(result)
    except ValueError:
        raise RuntimeError("batch_mcp_call unavailable") from None
    print("batch_mcp_call — проверено строк", stats.get("processed"), "| попыток MCP",
          stats.get("attempts"), "| состояния", stats.get("states"))
    if not stats.get("table") or not stats["processed"] or stats["states"] != {"ok": stats["processed"]}:
        raise RuntimeError("Batch test incomplete")
    _, rows, _ = store.saved[stats["table"]]
    for row in rows:
        actual = row["result"]["data"]["affected_items"]
        if len(actual) != 1 or actual[0]["id"] != row["source"]["id"]:
            raise RuntimeError("Unexpected agent ID")
    # Re-project the same sanitized inputs. A small or disabled cache may cause fresh reads.
    cached = len(store.cache) == len(rows)
    args.update(cache_only=cached, select=["data.affected_items[].id"], array_path="data.affected_items",
                item_filters=[dict(field="id", op="exists", value=True)])
    item.arguments = json.dumps(args)
    check = json.loads(await gateway.dialog_tool(
        session, permitted, item, budget, store, telegram_local, limits, "selftest", "work", 2,
        batch=settings, deadline=time.monotonic() + min(60, limits["timeout_seconds"])))
    if cached and (check["cache_hits"] != len(rows) or check["attempts"]):
        raise RuntimeError("Cache-only pass repeated network reads")
    projected = store.saved[check["table"]][1]
    if (len(projected) != len(rows) or not all(
            row["state"] == "ok" and row["result"]["data.affected_items[].id"] == [row["source"]["id"]]
            and row["item_counts"]["matched"] == 1 for row in projected)):
        raise RuntimeError("Nested projection or filter failed")
    print("OK — проверка вложенных массивов и фильтра, из кэша", check["cache_hits"],
          "дополнительных запросов", check["attempts"])
    print(f"Хранилище таблиц {store.used_bytes / telegram_local.MB:.5f}MB из {limits['max_local_size']}"
          f" | кэш {store.cache_bytes / telegram_local.MB:.5f}MB из {settings['cache_size']}"
          f" | после сжатия {store.compressed_bytes / telegram_local.MB:.5f}MB")
    print("OK — ответы MCP сопоставлены с исходными ID. Проверена только контрольная выборка.")


async def check():
    sys.path[:0] = ["/opt/wazuh-mcp-gateway", "/opt/wazuh-ai"]
    import telegram_commands as gateway
    import telegram_local
    import telegram_batch
    import telegram_transport
    from analyst import get_token
    from soc import CFG, CREDS

    tools = Path(__file__).resolve().parent
    for source, module in (("install-telegram-gateway.py", gateway), ("telegram_local.py", telegram_local),
                           ("telegram_batch.py", telegram_batch), ("telegram_transport.py", telegram_transport)):
        if (tools / source).read_bytes() != Path(module.__file__).read_bytes():
            raise SystemExit(f"Установленная версия отличается от проверяемой ({source})")
    if (tools.parent / "rootfs/opt/wazuh-ai/mcp_results.py").read_bytes() != (
            Path(gateway.__file__).parent / "mcp_results.py").read_bytes():
        raise SystemExit("Версия декодера MCP отличается")
    limits = gateway.dialog_limits(CFG["telegram_dialog"])
    runtime = json.loads(gateway.SECRET.read_bytes())
    deployed = runtime["dialog"]
    expected = gateway.access_settings(CFG["telegram_access"])
    if runtime["chat_id"] != int(CFG["telegram_chat"]) or deployed.get("telegram_access") != expected:
        raise SystemExit("Группа или правила доступа шлюза отличаются от config.json")
    print(gateway.access_label(expected))
    if "--access-only" in sys.argv:
        if expected["mode"] == "all_members":
            from unittest.mock import AsyncMock
            chat = runtime["chat_id"]
            send = AsyncMock(return_value={"message_id": 8})
            model = AsyncMock(return_value="OK")
            event = {"message_id": 7, "from": {"id": 123}, "chat": {"type": "group", "id": chat},
                     "text": "@bot hello"}
            async def simulate(msg):
                await gateway.handle({"message":msg}, send, chat, "bot", None, model, expected)
            await simulate(event)
            model.assert_awaited_once_with("hello", "")
            model.reset_mock()
            send.reset_mock()
            await simulate(dict(event, text="/whoami@bot"))
            send.assert_awaited_once()
            if "all_members" not in send.await_args.args[1]["text"]:
                raise RuntimeError("Unexpected /whoami result")
            send.reset_mock()
            await simulate(dict(event, chat={"id":chat-1}))
            await simulate(dict(event, **{"from":{"id":123,"is_bot":True}}))
            await simulate(dict(event, sender_chat={"id":chat}))
            model.assert_not_awaited()
            send.assert_not_awaited()
            print("OK. Имитация обращения участника и /whoami. Чужой чат, бот и sender_chat исключены.")
        return
    if deployed["model"] != CFG["model"]:
        raise SystemExit("Модель шлюза отличается от модели SOC")
    print("Модель Telegram", deployed["model"])
    if deployed["limits"] != limits:
        raise SystemExit("Лимиты шлюза отличаются от telegram_dialog")
    batch = gateway.batch_settings(CFG["batch_mcp"])
    if deployed.get("batch_mcp") != batch:
        raise SystemExit("Массовые запросы шлюза отличаются от batch_mcp")
    print("batch_mcp", json.dumps(batch))
    print("Лимиты шлюза совпадают с config.json")
    print(json.dumps(limits, indent=2))
    template = tools.parent / "rootfs/etc/wazuh-ai/prompts/telegram-dialog.txt"
    if gateway.decode_prompt(template.read_bytes()) != gateway.decode_prompt(gateway.DIALOG_PROMPT.read_bytes()):
        print("Внимание! Сохранён локальный промпт. Сравните инструкции batch_mcp_call с шаблоном.")
    else:
        print("Промпт и пять модулей шлюза проверены")
    token = await get_token(CREDS)
    timeout = limits["mcp_timeout_seconds"]
    fixtures = [
        ("get_wazuh_agents", {"limit": 1000}, ".affected_items"),
        ("get_wazuh_critical_vulnerabilities", {"group_by": "agent", "limit": 500}, ".groups"),
    ]
    async def provider():
        return token
    upstream = CREDS["mcp_url"].rstrip("/")
    if not upstream.endswith("/mcp"):
        raise ValueError("Unexpected upstream MCP URL")
    deadline = time.monotonic() + 90
    async with gateway.open_mcp(upstream[:-4], provider, timeout, batch, "selftest", deadline) as (session, _):
        permitted = gateway.dialog_tools(await gateway.catalog(session))
        if "--context" in sys.argv:
            missing = {"get_entity_timeline", "get_attack_chains", "check_index_schema",
                       "check_vulnerability_pipeline", "get_vulnerability_priorities"} - permitted.keys()
            if missing:
                raise SystemExit("Недоступны Telegram " + ", ".join(sorted(missing)))
            print("Telegram — доступны все пять функций MCP 5.3")
        store = telegram_local.LocalResults(max_rows=limits["max_local_rows"],
                                            max_bytes=telegram_local.storage_limit(limits["max_local_size"]),
                                            max_tables=limits["max_local_tables"])
        remaining = limits["max_total_tool_chars"]
        for name, args, suffix in (fixtures[:1] if "--batch-only" in sys.argv else fixtures):
            item = SimpleNamespace(name=name, arguments=json.dumps(args))
            budget = min(limits["max_tool_result_chars"], remaining)
            result = await gateway.read_result(session, permitted, item, budget, store, timeout=timeout,
                                               batch=batch, deadline=deadline, dialog_id="selftest")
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
            if name == "get_wazuh_agents":
                await check_batch(gateway, session, permitted, store, page["table"], batch, limits)
    print("OK. Проверка MCP выполнена без вызовов LLM и отправки сообщений.")


if __name__ == "__main__":
    try:
        asyncio.run(check())
    except Exception as error:
        from telegram_commands import exception_types
        sys.exit(f"Проверка не завершена ({exception_types(error)}). Проверьте доступ SOC к MCP и конфигурацию.")
