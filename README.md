# wazuh-ai-soc
AI-assisted SOC for Wazuh with automated alert investigation, context-aware policies and Telegram reports

## Обновление действующего SOC с 1.3.2 до 1.4.0

[Установщик 1.4.0](wazuh-ai-soc-upgrade.py). Для установки нужен Linux с действующими службами SOC, Python из окружения MCP и права root. На новом сервере этот скрипт не разворачивает базовый SOC.

Из каталога с загруженным файлом выполните проверку:

```bash
/opt/wazuh-mcp/venv/bin/python -B ./wazuh-ai-soc-upgrade.py check
```

После строки `Compatible anchors and staged checks OK` можно запустить установку:

```bash
/opt/wazuh-mcp/venv/bin/python -B ./wazuh-ai-soc-upgrade.py install
wazuh-ai-soc policies validate
wazuh-ai-soc policies list
```

Установщик выводит путь к резервной копии. Для отката передайте этот путь команде `/opt/wazuh-mcp/venv/bin/python -B ./wazuh-ai-soc-upgrade.py rollback /root/ИМЯ-КОПИИ`.

Профили находятся в `/etc/wazuh-ai/known-activity/`. Профиль SOGo ActiveSync изначально передаёт аналитику контекст. Для исключения совпавших событий требуется явное действие `skip_ai`. Исторические проверки `wazuh-ai-soc policies test 24h` и `wazuh-ai-soc policies test 7d` только читают данные.

## Исходники и дополнительные материалы

- [Исходники SOC 1.2.0 R1](historical/soc-1.2.0-r1/) восстановлены из архива 1.1.1 и исторического установщика R1. Здесь находятся аналитик, патруль, форматирование Telegram, промпты, CLI и файлы systemd.
- [Исторический установщик 1.2.0 R1](historical/wazuh-ai-soc-1.2.0-upgrade-r1.sh) предназначен для версии 1.1.1.
- В исходной установке SOC использовался **GenSecAI Wazuh MCP Server**. [Проверка действующей установки и развёртывание GenSecAI на новом узле](docs/additional/mcp-installation.md)

## Статус проверки

Для локального теста политик достаточно выполнить `python3 -B wazuh-ai-soc-upgrade.py self-test`. Проверка использует искусственные события. Полный исходный снимок 1.3.2 отсутствует. Успешная установка 1.4.0 на рабочей системе пока не подтверждена.

Для автоматического обновления команда `update` ожидает тег вида `vX.Y.Z`, установщик и его подпись `.sig` в корне этого тега. Параметры доступны через `python3 wazuh-ai-soc-upgrade.py update --help`. Файл в ветке main можно использовать для ручной проверки.
