#!/usr/bin/env python3
"""Read installed settings and preview synthetic texts. Never commit or deliver a publication."""
import argparse
from datetime import datetime, timedelta, timezone
from html import unescape
import json
import logging
from pathlib import Path
import re
import sys
from types import SimpleNamespace
from unittest.mock import patch

APP = Path("/opt/wazuh-ai")
CONF = Path("/etc/wazuh-ai")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Use preparation_model once with synthetic text")
    args = parser.parse_args()
    sys.path.insert(0, str(APP))
    import fast_response
    import notification_editor
    from known_activity import credential_data

    logging.basicConfig(level=logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    cfg = json.loads((CONF/"config.json").read_bytes())
    settings = cfg["notification_editor"]
    notification_editor.validate(settings)
    model = cfg.get("preparation_model")
    print("SOC", (APP/"VERSION").read_text().strip(), "| preparation_model", model)
    limits = settings.get("profiles", {}).get("active_response", {})
    print("Редактор", settings["enabled"], "| пороги", limits)
    if not settings["enabled"] or not model or not limits:
        print("Редактирование выключено. Новых запросов нет.")
        return
    local = timezone(timedelta(hours=3))
    row = dict(ip="192.0.2.1", agent_name="demo.example", agent_id="001", rule_id="123",
               expires_at=(datetime.now(local)+timedelta(days=1)).isoformat(),
               timeout="1d", reason="Повторные отказы.", timeout_reason="Первая серия.")
    soc = SimpleNamespace(CFG=cfg, LOG=logging.getLogger("preview"), CREDS={}, clean_report=str)
    if min(limits.get(k, 1000) for k in fast_response.TEXT_FIELDS) >= 20:
        with patch.object(notification_editor, "_request") as call:
            assert fast_response.edited_publications(soc, [row]) == [row]
            call.assert_not_called()
        print("OK. Короткие поля оставлены без вызова модели.")
    row.update(
        reason="В течение наблюдаемого периода один источник вызвал 36 отказов авторизации на 4 узлах. "
               "Согласованность действий на нескольких устройствах указывает на вероятный автоматический подбор.",
        timeout_reason="Предыдущих блокировок для этого адреса в сохранённой истории нет. "
                       "Выбран минимальный срок, поскольку наблюдалась только одна короткая серия попыток входа.")
    if args.live:
        from soc import clean_report
        soc.clean_report = clean_report
        soc.CREDS["openai_api_key"] = credential_data(cfg["credentials_file"], CONF)["openai_api_key"]
        print("Тестируем сокращение синтетического примера через API.", flush=True)
        result, = fast_response.edited_publications(soc, [row])
    else:
        with patch.object(notification_editor, "_request", side_effect=TimeoutError()):
            result, = fast_response.edited_publications(soc, [row])
            assert result == row
        print("OK. Проверен возврат оригинала при имитации таймаута.")
    for key, value in row.items():
        if key not in fast_response.TEXT_FIELDS:
            assert result[key] == value
            continue
        if result[key] != value:
            assert len(value) > limits[key] >= len(result[key])
        print(key, len(value), "→", len(result[key]),
              "исходный текст" if result[key] == value else "сокращено")
    print("\nПредпросмотр без отправки в Telegram и записи IP")
    for part in fast_response.notifications([result], local, cfg["telegram_max_chars"]):
        print(unescape(re.sub(r"</?(?:code|b)>", "", part)))
    if args.live:
        over = [k for k in fast_response.TEXT_FIELDS if k in limits and len(row[k]) > limits[k]]
        if not over:
            print("Пример укладывается в локальные пороги. Вызов модели не нужен.")
        elif any(result[k] == row[k] for k in over):
            raise SystemExit("Проверка не пройдена. Для части полей оставлен оригинал. См. записи Notification editor.")
        else:
            print("OK. Модель сократила все длинные поля. IP и срок сохранены.")


if __name__ == "__main__":
    main()
