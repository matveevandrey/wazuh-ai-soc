#!/usr/bin/env python3
"""Read inventory once via the SOC MCP token. No OpenAI calls or Telegram messages."""
import asyncio
import json
from pathlib import Path
import sys
from types import SimpleNamespace


async def main():
    sys.path[:0] = ["/opt/wazuh-mcp-gateway", "/opt/wazuh-ai"]
    import telegram_commands as gateway
    from telegram_local import LocalResults
    from analyst import ClientSession, get_token, streamablehttp_client
    from soc import CREDS

    for filename in ("telegram_local.py", "install-telegram-gateway.py"):
        target = "telegram_commands.py" if filename.startswith("install") else filename
        if Path(__file__).with_name(filename).read_bytes() != Path("/opt/wazuh-mcp-gateway", target).read_bytes():
            raise SystemExit(f"Установленный файл отличается: {target}")
    token = await get_token(CREDS)
    item = SimpleNamespace(name="get_wazuh_agents", arguments='{"limit":1000}')
    store = LocalResults()
    async with streamablehttp_client(CREDS["mcp_url"], headers={"Authorization": "Bearer " + token},
                                     timeout=30) as streams:
        async with ClientSession(streams[0], streams[1]) as session:
            await session.initialize()
            permitted = gateway.dialog_tools(await gateway.catalog(session))
            response = await gateway.read_result(session, permitted, item, 60000, store)
    if not store.saved:
        raise SystemExit("Нет таблицы агентов. Проверьте доступ и размер ответа MCP в журнале проверки.")
    tables = json.loads(response)["local_tables"]
    info = next((t for t in tables if t["path"].endswith(".affected_items")), None)
    if info is None:
        raise SystemExit("MCP вернул неизвестную структуру списка агентов")
    print(f"Получено агентов: {info['received']} из {info['total']}. Ответ для модели: {len(response)} симв.")
    if not info["complete"] or not info["received"]:
        raise SystemExit("Полный список не получен. Проверьте total, ошибки и предел выдачи MCP.")
    args = {"table": info["table"], "filters": [
        {"field": "os.platform", "op": "eq", "value": "debian"},
        {"field": "os.major", "op": "eq", "value": "11"}],
        "select": ["id", "name", "ip", "status"], "sort": "id"}
    ids = set()
    while True:
        page = json.loads(store.query(args, 60000))
        if not args.get("offset"):
            print(f"Debian 11: {page['matched']}. Без полей фильтра: {page['missing_filter_fields']}.")
        for record in page["rows"]:
            row = record["data"]
            ids.add(row["id"])
            print(json.dumps(row, ensure_ascii=True))
        if page["next_offset"] is None:
            break
        args["offset"] = page["next_offset"]
    if len(ids) != page["matched"]:
        raise SystemExit("Проверьте дубликаты в инвентаризации")
    print("OK: локальный отбор в установленном модуле шлюза. OpenAI и Telegram не вызывались.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as exc:
        sys.exit(f"Проверка не завершена ({type(exc).__name__}). Проверьте доступ SOC к MCP и поля инвентаря.")
