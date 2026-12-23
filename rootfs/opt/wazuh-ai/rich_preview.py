"""Synthetic preview; no Indexer/MCP/OpenAI requests or SOC state updates."""
import argparse
import json
from pathlib import Path
from rich_reporting import LABELS, render_markdown


def demo(mode):
    base = {
        'structured': True, 'priority': 'medium', 'confidence': 'medium',
        'compromise_status': 'not_confirmed',
        'priority_reason': 'Демонстрационная оценка, не реальный инцидент.',
        'confidence_reason': 'Данные условны, реального расследования не проводилось.',
    }
    rows = {
        'patrol': (
            'Обнаружены повторные ошибки входа. ==Успешная атака не подтверждена.==',
            'Затронутые серверы',
            '| Сервер | Событий | Rule ID |\n|---|---:|---|\n| mail.example.invalid (агент id 008) | 17 | 61071 |\n| unknow (агент id 251) | 5 | 40101 |',
            '## Хронология\n\n| Время МСК | Событие |\n|---|---|\n| 10:15:01 | Отказ входа |\n| 10:15:30 | Служебный вход |\n\n## Доказательства\n\nСвязь событий не установлена.\n\n## Ограничения\n\nДемонстрация формата, не реальные журналы.'
        ),
        'vulnerability': (
            'Демонстрация: одна критическая и одна высокая уязвимость. Эксплуатация не подтверждена.',
            'Приоритетные уязвимости',
            '| CVE | Сервер | CVSS | Что сделать |\n|---|---|---:|---|\n| CVE-DEMO-001 | web.example.invalid (агент id 222) | 9.8 | Проверить исправление |\n| CVE-DEMO-002 | unknow (агент id 251) | 8.1 | Проверить компонент |',
            '## Подробности\n\nУказанные CVE-DEMO — вымышленные идентификаторы для проверки отображения.\n\n## Ограничения\n\nНе является бюллетенем безопасности.'
        ),
        'weekly': (
            'Демонстрация сравнения двух недель. Изменение числа алертов не равно изменению угрозы.',
            'Динамика',
            '| Показатель | Пред. неделя | Текущая | Изменение |\n|---|---:|---:|---:|\n| Level 13–15 | 20 | 15 | −25% |\n| Level 10–12 | 1000 | 1100 | +10% |',
            '## Приоритетные работы\n\n- Проверить web.example.invalid (агент id 222).\n- Уточнить имя unknow (агент id 251).\n\n## Ограничения\n\nВсе числа демонстрационные.'
        ),
    }
    if mode == "daily":
        from daily_audit import prepare_card
        base.update(summary="ТЕСТОВОЕ СООБЩЕНИЕ. Участились отказы доступа к сервису.",
                    technical_report="Техническая информация для локального архива.",
                    daily_actions=[{"ref": "G1", "title": "Отказы доступа",
                                    "action": "Проверить настройки службы и обращения пользователей."}])
        context = {"start": "2026-12-22T07:30:00+03:00", "end": "2026-12-23T07:30:00+03:00",
                   "daily": {"current": {"total": 12000, "level10": 113, "level12": 8, "level15": 2},
                             "previous": {"total": 10000, "level10": 96, "level12": 10, "level15": 0},
                             "agents": {"total": 12, "active": 11}, "groups_available": True,
                             "groups": [{"agent": "012", "name": "srv.example.invalid", "rule": "12345",
                                         "ref": "G1", "count": 80, "previous": 51, "max_level": 10,
                                         "latest": "2026-12-23T07:28:00+03:00"}],
                             "repeats": []}}
        prepare_card(base, context, {"active_response": {"unique_ips": 2, "previous_unique_ips": 1}}, str)
        return base
    summary, heading, table, technical = rows[mode]
    base.update(summary=('**ТЕСТОВОЕ СООБЩЕНИЕ — демонстрационные данные.**\n\n' + summary + '\n\n## ' + heading + '\n\n' + table + '\n\n## Рекомендации\n\n1. Проверить отображение таблицы.\n2. Раскрыть технический раздел.'), technical_report=technical)
    if mode == 'patrol':
        base['operator_details'] = ("## Хронология\n\n- 10:15:01 — отказ входа.\n- 10:15:30 — служебный вход."
                                    "\n\n## Рекомендации\n\n1. Сверить время входа с заявкой пользователя.")
        base['summary'] = ('**ТЕСТОВОЕ СООБЩЕНИЕ — демонстрационные данные.**\n\n'
                           '## Тема: Повторные ошибки входа\n\n' + summary +
                           '\n\nУзел: mail.example.invalid (агент id 008)\n\nСобытия: 17 ошибок входа.'
                           '\n\nПериод: 10:00–10:30 МСК.')
        base['technical_report'] += '\n\n## Рекомендации\n\n1. Проверить отображение таблицы.'
    if mode == 'vulnerability':
        base.update(priority='high', compromise_status='not_applicable',
                    vulnerability_coverage='Снимки: 200 → 220 записей. Выборка изменений: +30/35, −10/15.')
        base['summary'] = ('**ТЕСТОВОЕ СООБЩЕНИЕ — демонстрационные данные.**\n\n'
                           'Почтовый сервер и ядра Linux требуют проверки.\n\n'
                           '**Приоритетное направление:** mail.example.invalid (агент id 008) — критические находки в пакетах.\n\n'
                           '**Приоритетное направление:** ядра Linux — повторяющиеся находки на нескольких узлах.')
        base['technical_report'] += '\n\n## Рекомендации\n\n1. Проверить отображение таблицы.'
    return base


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=[*LABELS, 'all'], default='patrol', nargs='?')
    parser.add_argument('--send', action='store_true', help='Send to the configured Telegram SOC group')
    args = parser.parse_args()
    modes = list(LABELS) if args.mode == 'all' else [args.mode]
    cfg = json.loads(Path('/etc/wazuh-ai/config.json').read_text())
    if args.send:
        from soc import notify
        for mode in modes:
            if not notify(mode, demo(mode), None):
                raise SystemExit('Test was not delivered for mode: ' + mode)
            print('Telegram test sent: ' + mode)
    else:
        for mode in modes:
            print(render_markdown(mode, demo(mode), cfg))
            print('\n' + '=' * 50 + '\n')
    print('No OpenAI investigation or state changes.')

if __name__ == '__main__':
    main()
