# GenSecAI Wazuh MCP Server для Wazuh AI SOC

В исходной установке Wazuh AI SOC использовался **GenSecAI Wazuh MCP Server**. [Репозиторий GenSecAI](https://github.com/gensecaihq/Wazuh-MCP-Server)

## Действующая установка

В чате «Настройка сервера Wazuh» зафиксирована установка GenSecAI 5.1.1 в Python venv на Debian 12. Служба `wazuh-mcp.service` обслуживала локальный HTTP на `127.0.0.1:3000`. Внешний клиент подключался по HTTPS к `/mcp` на порту 8443. Отдельная служба `wazuh-mcp-gateway.service` проверяла постоянный Bearer-токен и получала JWT у локального MCP.

- [Команды установки пакета GenSecAI в venv](mcp-venv-history.md)
- [Скрипт установки HTTPS-шлюза MCP и последующее исправление прав](mcp-gateway-history.md)

В присланном выводе после исправления шлюз вернул 401 для неверного токена, 404 для внешнего `/auth/token` и перечислил 35 инструментов при успешной авторизации. Для проверки служб и доступа SOC к Python используйте:

```bash
systemctl is-active wazuh-mcp.service wazuh-mcp-gateway.service
systemctl show wazuh-ai-patrol.service -p User -p Group -p SupplementaryGroups
/opt/wazuh-mcp/venv/bin/python -c 'from mcp import ClientSession; from mcp.client.streamable_http import streamablehttp_client'
```

Клиент SOC читает три поля из локального файла учётных данных, переданного через systemd. Поле `mcp_auth_url` указывает адрес обмена API-ключа на токен, `mcp_api_key` содержит ключ, а `mcp_url` указывает конечную точку Streamable HTTP. Клиент отправляет POST с JSON-полем `api_key`, читает `access_token` и использует Bearer-аутентификацию.

При подключении должны быть доступны `get_wazuh_alerts`, `get_wazuh_agents` и `get_wazuh_vulnerability_summary`. Команда `wazuh-ai-soc check` также обращается к OpenAI. Для отдельной проверки MCP используйте перечисление инструментов в вашем MCP-клиенте. [Код подключения](../../rootfs/opt/wazuh-ai/analyst.py)

## Диалог и команды Telegram для SOC

`tools/install-telegram-gateway.py` добавляет приём адресованных команд в
существующий `wazuh-mcp-gateway.service`. Установщик использует настроенную группу
SOC и передаёт шлюзу закрытые настройки Telegram и отдельную копию параметров
OpenAI для диалога через systemd LoadCredential. После смены ключа или модели
SOC повторите запуск установщика шлюза.
Старая фоновая копия `/root/wazuh-ai-telegram-listener/listen.py`, если она
запущена известной командой, останавливается при переключении.

`/ping@<бот>` проверяет связь. `/status@<бот>` открывает сессию с Wazuh MCP
учётной записью шлюза и возвращает режим доступа и весь доступный каталог
`tools/list` и отдельно показывает функции, передаваемые модели в диалоге.
Команды из других чатов и сообщения других ботов пропускаются.
Чтение каталога не запускает перечисленные инструменты.

Для запроса в свободной форме начните сообщение с `@ZIMAISOCBot` или ответьте
на сообщение бота. Для доставки обычных упоминаний отключите Group Privacy
в BotFather и заново добавьте бота в группу.
[Документация Telegram](https://core.telegram.org/bots/features#privacy-mode)

Задайте [правила доступа](../../rootfs/etc/wazuh-ai/CONFIG.md#доступ-к-аналитику) в `telegram_access` файла `/etc/wazuh-ai/config.json`. Для закрытой группы шаблон задаёт `all_members`. Можно выбрать `admins`, `allowlist` или `admins_and_allowlist`. После редактирования повторите запуск установщика шлюза. В группе проверьте `/whoami@ZIMAISOCBot` и `/status@ZIMAISOCBot`.

LLM получает текст обращения и цитату при ответе боту. Через MCP ей доступны
разрешённые функции чтения событий, сводок, инвентаризации, уязвимостей,
диагностики Wazuh и результатов проверок SCA/ISO. Шлюз очищает структурированные
ответы от полей с секретами и сырых журналов. В журнале указываются инструмент,
длительность и объём полученных и переданных данных.

Ответы диалога используют Rich Messages с нативными таблицами и списками
Telegram, заголовками, жирным и курсивным начертанием и моноширинным текстом.
Установщик читает `telegram_rich_enabled` из `/etc/wazuh-ai/config.json`
(по умолчанию `true`). Чтобы применить изменение параметра к диалогу, повторите
запуск установщика. Если Telegram отклонит rich-сообщение из-за формата
или неподдерживаемого метода, шлюз отправит читаемый текст.
Промпт диалога находится в `/etc/wazuh-ai/prompts/telegram-dialog.txt`.
При скачивании установщика отдельно положите рядом с ним
[`telegram-dialog.txt`](../../rootfs/etc/wazuh-ai/prompts/telegram-dialog.txt).
Локально отредактированный промпт установщик сохраняет. Прежний штатный шаблон
заменяется новым при совпадении контрольной суммы. Шлюз получает копию этого
файла через systemd LoadCredential. Чтобы применить правки промпта, выполните
`systemctl restart wazuh-mcp-gateway.service`.

## Новый узел с Docker Compose (v5.1.1)

Для нового узла ниже приведён вариант Docker Compose той же версии. Выше описана фактически применённая установка через venv и systemd.

Ниже приведён отдельный вариант установки сервера gensecaihq для нового узла. Он предоставляет нужные интерфейсы MCP. Создание исторического шлюза, служб systemd SOC и среды Python клиента в эти шаги не входит. На узле потребуются Git, Docker Compose v2 и доступ по сети к Wazuh Manager и Indexer. [Инструкция проекта MCP](https://github.com/gensecaihq/Wazuh-MCP-Server/tree/v5.1.1)

1. Получите выбранную версию и создайте локальную конфигурацию:

   ```bash
   git clone --branch v5.1.1 --depth 1 https://github.com/gensecaihq/Wazuh-MCP-Server.git
   cd Wazuh-MCP-Server
   umask 077
   cp .env.example .env
   chmod 600 .env
   ```

2. В `.env` задайте адрес и учётную запись Manager через `WAZUH_HOST`, `WAZUH_USER`, `WAZUH_PASS`. Для выборки событий и уязвимостей заполните `WAZUH_INDEXER_HOST`, `WAZUH_INDEXER_USER`, `WAZUH_INDEXER_PASS`. Обеим учётным записям дайте права на чтение необходимых данных. Для внутреннего центра сертификации смонтируйте его сертификат в контейнер в режиме чтения и укажите путь внутри контейнера в `WAZUH_CA_BUNDLE`. Имена узлов должны соответствовать сертификатам. [Параметры конфигурации](https://github.com/gensecaihq/Wazuh-MCP-Server/blob/v5.1.1/.env.example)

3. При первоначальном создании `.env` добавьте ключи один раз. Сохраните область доступа `wazuh:read` и привязку порта к loopback.

   ```bash
   python3 - <<'PY' >> .env
   import secrets
   print("AUTH_SECRET_KEY=" + secrets.token_hex(32))
   print("MCP_API_KEY=wazuh_" + secrets.token_urlsafe(32))
   print("MCP_API_KEY_SCOPES=wazuh:read")
   PY
   ```

4. Запустите сервис и проверьте готовность:

   ```bash
   docker compose up -d
   curl -fsS http://127.0.0.1:3000/health
   curl -fsS http://127.0.0.1:3000/ready
   ```

5. Для клиента на этом же узле задайте `mcp_auth_url=http://127.0.0.1:3000/auth/token`, `mcp_url=http://127.0.0.1:3000/mcp` и передайте значение `MCP_API_KEY` через локальное хранилище учётных данных SOC. Для клиента на другом узле используйте HTTPS-шлюз с доверенным сертификатом. Проверьте аутентификацию и наличие трёх инструментов, перечисленных выше. [Эксплуатация MCP](https://github.com/gensecaihq/Wazuh-MCP-Server/blob/v5.1.1/docs/OPERATIONS.md)
