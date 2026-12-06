# wazuh-ai-soc
AI-assisted SOC for Wazuh with automated alert investigation, context-aware policies and Telegram reports

## Wazuh AI SOC 1.4.0

[Актуальные исходники и дерево установки](rootfs/) включают аналитик, патруль, Rich Messages, CLI, промпты, конфигурацию и службы systemd. Код [модуля политик](rootfs/opt/wazuh-ai/known_activity.py) также поставляется в [автономном обновляторе](wazuh-ai-soc-upgrade.py). Чистый установщик проверяет идентичность этих файлов.

## Установка SOC на новый узел

### Обновление карточек Windows на установленной 1.4.0

Из каталога этой версии репозитория под root выполните:

```bash
bash tools/notification-status.sh 48
/opt/wazuh-mcp/venv/bin/python -B wazuh-ai-soc-upgrade.py windows-check
/opt/wazuh-mcp/venv/bin/python -B wazuh-ai-soc-upgrade.py windows-install
```

Это совместимое обновление кода 1.4.0. Установщик сохраняет резервную копию и исходное состояние таймеров. Для возврата используйте тот же скрипт с командой `rollback` и выведенным каталогом резервной копии. Установщик проверяет версию, исходный модуль и точки изменения в локальном SOC. При занятом патруле повторите после окончания службы. Установка с нуля и переход с 1.3.2 также включают карточки.

Суточный отчёт читает индекс алертов и показывает число отказов Windows Security 6273 и изменений групп по правилам 60141, 60142, 60144, 60145, 60154, 60179. На каждую категорию выводится до двух последних примеров. RADIUS-клиент обозначает устройство, обратившееся к NPS. Патруль дополняет Windows-карточкой образец уже отобранной группы. При отсутствии имени участника сохраняется его SID из события. Аналитик получает те же данные, что и технический раздел отчёта. Параметры отбора, конфигурация Wazuh и список профилей остаются прежними. Суточная выборка учитывает исключения SOC и консервативно пропускает Rule ID включённых профилей skip_ai. При ошибке дополнительного запроса служба продолжает формировать обычный отчёт.

Диагностика показывает фактические критерии патруля, разрешённые режимы Telegram, результаты служб, последние отчёты и исходы доставки. Для отдельной проверки отправки команда `wazuh-ai-soc test-format patrol` отправляет тестовое сообщение в настроенный чат без обращения к OpenAI.

### Чистая установка

[Установщик SOC](wazuh-ai-soc-install.py) запускается из полной копии этого репозитория на Linux с systemd. Требуются работающие Wazuh Manager, Indexer и MCP, группа `wazuh-mcp-runtime`, каталог `/mnt/data` и окружение `/opt/wazuh-mcp/venv` с библиотеками `httpx`, `openai`, `mcp`. Подготовка MCP описана в [руководстве](docs/additional/mcp-installation.md). Проверьте, что процесс под учётной записью SOC с дополнительной группой может запускать Python из этого окружения.

Из каталога репозитория под root один раз создайте локальный файл из [шаблона учётных данных](credentials.json.example). Укажите доступ к Indexer, локальному MCP, OpenAI и Telegram. Поле `mcp_api_key` содержит ключ внутреннего MCP для обмена на JWT.

```bash
(set -C; umask 077; cat credentials.json.example > /root/soc-credentials.json)
${EDITOR:-vi} /root/soc-credentials.json
python3 wazuh-ai-soc-install.py --credentials /root/soc-credentials.json --check
python3 wazuh-ai-soc-install.py --credentials /root/soc-credentials.json
wazuh-ai-soc version
wazuh-ai-soc policies validate
wazuh-ai-soc preview-format all
```

Чистая установка создаёт служебную учётную запись при необходимости и устанавливает конфигурацию по умолчанию с пустым списком исключений. Секреты доступны root и передаются службам через systemd. Для запуска расписаний выполните `wazuh-ai-soc enable`. При ошибке установщик откатывает созданные файлы и каталоги; созданная системная учётная запись сохраняется для повторной установки.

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

## Профили известной активности

Оба штатных профиля включены с действием `context_only`. [SOGo ActiveSync](rootfs/etc/wazuh-ai/known-activity/activesync.json) учитывает POST с HTTP 200 к пути ActiveSync независимо от команды. [Zabbix](rootfs/etc/wazuh-ai/known-activity/zabbix-dashboard-refresh.json) учитывает девять операций обновления панели на агенте `zabbix.zim-service.ru`. Для обоих требуется Rule ID 31533 и уровень до 10 включительно.

Чтобы применить эту редакцию на установленном SOC 1.4.0, выполните под root из каталога репозитория `bash tools/apply-context-profiles.sh`. Скрипт обновит два одноимённых JSON в `/etc/wazuh-ai/known-activity/`, проверит весь каталог и выведет охват каждого профиля среди всех алертов 31533 за скользящие 24 часа. Повторный запуск с теми же файлами повторяет проверку. Для моделирования штатного отбора патруля доступны отдельные команды `wazuh-ai-soc policies test 24h` и `wazuh-ai-soc policies test 7d`.

## Дополнительные материалы

[Установка и проверка GenSecAI Wazuh MCP Server](docs/additional/mcp-installation.md)

## Статус проверки

Для локального теста политик выполните `python3 -B wazuh-ai-soc-upgrade.py self-test`. Команда `python3 -B tests/test_release.py -v` проверяет состав чистой установки, очистку файлов при откате и четыре формата Rich Messages. Для сравнения с исходным снимком укажите путь к архиву в переменной `WAZUH_SOC_SOURCE_132`.

Основой релиза служит серверный снимок 1.3.2. При чистой установке используются конфигурация из репозитория и демонстрационное DNS-имя в примере системного промпта. Обновление сохраняет настройки, промпты, учётные данные и расписания действующего SOC. Полная установка на рабочем Linux-сервере пока не подтверждена.

Для автоматического обновления команда `update` ожидает тег вида `vX.Y.Z`, установщик и его подпись `.sig` в корне этого тега. Параметры доступны через `python3 wazuh-ai-soc-upgrade.py update --help`. Файл в ветке main можно использовать для ручной проверки.
