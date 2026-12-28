"""Telegram Rich Markdown delivery, with a conservative legacy fallback."""
import html
import re
from datetime import datetime
from zoneinfo import ZoneInfo

from reporting import (
    PRIORITIES, CONFIDENCE, COMPROMISE,
    telegram_summary_text, telegram_technical_preamble,
)
from telegram_format import telegram_messages, utf16_length

LABELS = {
    'patrol': '🔎 Расследование событий',
    'daily': '📅 Ежедневный аудит безопасности',
    'vulnerability': '🛡️ Аудит уязвимостей',
    'weekly': '📊 Еженедельный обзор безопасности',
}
MSK = ZoneInfo('Europe/Moscow')
FALLBACK_CODES = {400, 404, 405, 415, 422}

class TelegramRejected(RuntimeError):
    """An explicit Bot API rejection, not an ambiguous transport failure."""
    def __init__(self, code):
        self.code = int(code)
        super().__init__('Telegram API rejected request: HTTP ' + str(code))

# Model data is not allowed to introduce active links, media, or HTML blocks.
MD_LINK = re.compile(r'!?\[([^\]\n]*)\]\((?:[^()\n]|\([^()\n]*\))*\)')
REF_LINK = re.compile(r'!?\[([^\]\n]*)\]\[[^\]\n]*\]')
URL = re.compile(r'(?i)\b(?:https?://|tg://|ftp://|mailto:|tel:|data:)[^\s<>\])]+')
FOOTER = re.compile(r'(?i)^\s*(?:[#>*_\-• ]*)?(?:полный\s+(?:технический\s+)?отч[её]т\s+(?:на\s+сервере|по\s+ссылке|доступен\s+по\s+ссылке)|(?:открыть|скачать)\s+(?:полный\s+)?отч[её]т|ссылка\s+на\s+отч[её]т)\s*[:.]?\s*(?:/.*|\S+\.md|\S+\.json)?\s*$')
REF_DEF = re.compile(r'^\s*\[[^\]\n]+\]:\s*.*$')
CONTROL = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
CUT = '… Часть текста сокращена.'


def remove_links(value):
    out = []
    value = CONTROL.sub('', str(value or '')).encode('utf-8', 'replace').decode('utf-8')
    for original in value.splitlines():
        line = original.strip()
        if REF_DEF.match(line) or FOOTER.match(line):
            continue
        def label(match):
            text = match.group(1).strip()
            if match.group(0).startswith('!') or re.search(r'(?i)(?:открыть|скачать|показать|ссылка|отч[её]т)', text):
                return ''
            return text
        line = URL.sub('', REF_LINK.sub(label, MD_LINK.sub(label, line)))
        if not FOOTER.match(line):
            out.append(line)
    return re.sub(r'\n{3,}', '\n\n', '\n'.join(out)).strip()


def clean_markdown(value):
    """Retain ordinary headings, lists and tables; never trust model HTML."""
    value = remove_links(value)
    out = []
    fence = False
    for original in value.splitlines():
        line = original.strip()
        if re.match(r'^\s*(?:`{3,}|~{3,})', line):
            fence = not fence
            continue
        # Prevent remaining reference/image link syntax. Escape HTML in all model text.
        line = html.escape(line, quote=False)
        line = line.replace('\\', '\\\\').replace('[', r'\[').replace(']', r'\]')
        # Untrusted code fences cannot swallow the generated closing details block.
        line = re.sub(r'`{2,}', "'", line)
        if fence:
            line = re.sub(r'([#*~_|=])', r'\\\1', line)
        else:
            # Very wide malformed tables are rendered as ordinary text.
            if line.startswith('|') and line.count('|') > 5:
                line = line.replace('|', ' · ')
            # Close accidental lone inline code delimiters by treating them as text.
            if line.count('`') % 2:
                line = line.replace('`', "'")
        out.append(line)
    return re.sub(r'\n{3,}', '\n\n', '\n'.join(out)).strip()


def _clip(value, limit):
    """Clip plain text by UTF-16 units, without bisecting a code point."""
    out, used = [], 0
    for char in str(value):
        size = 2 if ord(char) > 0xffff else 1
        if used + size > limit:
            break
        out.append(char)
        used += size
    return ''.join(out)


def _bounded(value, limit, max_lines):
    """Preserve complete lines; indicate truncation rather than splitting markup."""
    lines = value.splitlines()
    if utf16_length(value) <= limit and len(lines) <= max_lines:
        return value
    room = limit - utf16_length(CUT) - 2
    if room < 1:
        return ''
    out, used = [], 0
    for line in lines:
        cost = utf16_length(line) + (1 if out else 0)
        if len(out) >= max_lines - 1 or used + cost > room:
            break
        out.append(line)
        used += cost
    if not any(s.strip() for s in out) and lines:
        # Oversized single paragraph: convert a prefix to escaped plain Markdown.
        plain = html.unescape(lines[0]).replace('`', "'")
        plain = re.sub(r'[*_#~|=\\\[\]<>]', ' ', plain)
        out = [_clip(html.escape(plain, quote=False), max(1, room // 2))]
        # Avoid leaving a partial HTML entity at the boundary.
        out[0] = re.sub(r'&[^;\s]*$', '', out[0])
    body = '\n'.join(out).strip()
    return (body + '\n\n' if body else '') + CUT


# Trusted presentation helpers. Input has already passed clean_markdown().
def _table_cells(line):
    return [cell.strip() for cell in re.split(r'(?<!\\)\|', line.strip().strip('|'))]


def split_summary_actions(value):
    """Partition recommendations in legacy summaries, keeping the rest visible."""
    visible, actions = [], []
    section = False
    for line in value.splitlines():
        label = line.strip().strip("#* :").casefold()
        if label in ("рекомендации", "что проверить", "что сделать", "приоритетные действия",
                     "первоочередные задачи", "следующие шаги"):
            section = True
            continue
        if line.startswith("#"):
            section = False
        task = re.match(r"^\s*(?:\d+[.)]|[-*•])\s+(?:не\s+)?(?:проверить|проверьте|"
                        r"сопоставить|сверить|уточнить|закрывать|закрыть|ограничить|"
                        r"обновить|проанализировать|отдельно\s+сопоставить)\b", line, re.I)
        (actions if section or task else visible).append(line)
    # Older prompts put an action column in the visible table.
    result = []
    columns = []
    for line in visible:
        if not line.startswith("|"):
            columns = []
        else:
            cells = _table_cells(line)
            if not columns:
                columns = [i for i,c in enumerate(cells)
                           if c.strip("* ").casefold() in ("что проверить","что сделать","рекомендации")]
            if columns:
                keep = [c for i,c in enumerate(cells) if i not in columns]
                tasks = [c for i,c in enumerate(cells) if i in columns]
                if tasks and not all(re.fullmatch(r":?-{3,}:?",c) or
                                     c.strip("* ").casefold() in ("что проверить","что сделать","рекомендации")
                                     for c in tasks):
                    actions.append("- " + " — ".join(keep[:1] + tasks))
                line = "| " + " | ".join(keep) + " |" if keep else ""
        result.append(line)
    return "\n".join(result).strip(), "\n".join(actions).strip()


def _inline_table(value):
    # Only a small inline subset is converted. Never pass model HTML through.
    value = html.unescape(value).replace(r'\|', '|').replace(r'\[', '[').replace(r'\]', ']')
    parts = re.split(r'(`[^`\n]+`|\*\*[^*\n]+\*\*|==[^=\n]+==|\*[^*\n]+\*)', value)
    out = []
    for item in parts:
        if item.startswith('`') and item.endswith('`') and len(item)>2:
            out.append('<code>'+html.escape(item[1:-1], quote=False)+'</code>')
        elif item.startswith('**') and item.endswith('**') and len(item)>4:
            out.append('<b>'+html.escape(item[2:-2], quote=False)+'</b>')
        elif item.startswith('==') and item.endswith('==') and len(item)>4:
            out.append('<mark>'+html.escape(item[2:-2], quote=False)+'</mark>')
        elif item.startswith('*') and item.endswith('*') and len(item)>2:
            out.append('<i>'+html.escape(item[1:-1], quote=False)+'</i>')
        else:
            out.append(html.escape(item, quote=False))
    return ''.join(out)


def _styled_sections(value, technical=False, italic_limitations=True):
    lines = value.splitlines()
    out, i, limitations = [], 0, False
    while i < len(lines):
        line = lines[i]
        if line.startswith('|') and i+1 < len(lines) and lines[i+1].startswith('|'):
            headers = _table_cells(line)
            separator = _table_cells(lines[i+1])
            if 1 <= len(headers) <= 4 and len(separator)==len(headers) and all(re.fullmatch(r':?-{3,}:?', c) for c in separator):
                j = i+2
                rows = []
                while j < len(lines) and lines[j].startswith('|'):
                    row = _table_cells(lines[j])
                    if len(row) != len(headers):
                        break
                    rows.append(row); j += 1
                if rows:
                    def align(s):
                        return 'center' if s.startswith(':') and s.endswith(':') else 'right' if s.endswith(':') else 'left'
                    table = ['<table bordered striped compact>', '<tr>'+''.join('<th>'+_inline_table(c)+'</th>' for c in headers)+'</tr>']
                    def cell_text(k, value):
                        text = _inline_table(value)
                        heading = re.sub(r'[*`_]', '', html.unescape(headers[k])).lower()
                        if heading.strip() in {'rule id', 'cve', 'cve id', 'event id'} and re.fullmatch(r'[A-Za-z0-9._-]+', value):
                            return '<code>'+html.escape(value, quote=False)+'</code>'
                        if not technical and re.fullmatch(r'[+−-]?[0-9][0-9 .,%/]*', value) and re.search(r'событ|количество|значение|cvss|изменение|недел|текущая', heading):
                            return '<b>'+text+'</b>'
                        return text
                    for row in rows:
                        table.append('<tr>'+''.join('<td align="'+align(separator[k])+'">'+cell_text(k,c)+'</td>' for k,c in enumerate(row))+'</tr>')
                    table.append('</table>')
                    out.extend(['', '\n'.join(table), '']); i=j; continue
        heading = re.fullmatch(r'(#{1,6})\s+(.+)', line)
        if heading:
            depth=len(heading.group(1))
            label=heading.group(2).strip()
            plain_label=re.sub(r'[*_`]', '', label)
            limitations=bool(re.match(r'(?i)^(?:\d+[.)]\s*)?ограничения', plain_label))
            if not technical and any(x.strip() for x in out) and next((x.strip() for x in reversed(out) if x.strip()), '') != '---':
                out.extend(['','---',''])
            out.extend(['', ('#' * ((3 if technical else 2) + int(depth >= 3)))+' '+label, ''])
        elif technical and italic_limitations and limitations and line.strip() and not re.match(r'^[-*+|>]|^\d+[.)]\s', line) and line != '---':
            out.append('*'+line+'*' if not any(x in line for x in ('*','_','`','==')) else line)
        else:
            out.append(line)
        i+=1
    return re.sub(r'\n{3,}', '\n\n', '\n'.join(out)).strip()


def _summary_layout(value):
    """Render labelled context as separate paragraphs before the observations."""
    out = []
    for line in value.splitlines():
        # Restrict splitting to labelled metadata so prose and table rows stay intact.
        if re.match(r'^Узел:\s*\S', line, re.I):
            parts = re.split(r'\s+(?=Период:\s*\S)', line, maxsplit=1, flags=re.I)
        else:
            parts = [line]
        for part in parts:
            label = re.match(r'^(Узел|Период):\s*(.+)$', part, re.I)
            if label:
                out.extend(['', '**' + label[1] + ':** ' + label[2], ''])
            else:
                out.append(part)
    return '\n'.join(out).strip()


def _conclusion(value):
    # Quote the first actual conclusion paragraph; preserve demo notice, if present.
    chunks = re.split(r'\n\s*\n', value.strip()) if value.strip() else []
    if chunks and re.fullmatch(r'(?i)#{1,6}\s+краткое заключение', chunks[0].strip()):
        chunks.pop(0)
    prefix=[]
    if chunks and chunks[0].startswith('**ТЕСТОВОЕ СООБЩЕНИЕ'):
        prefix.append(chunks.pop(0))
    if chunks and not chunks[0].startswith(('**Узел:**','**Период:**')) and not re.match(r'^(?:#|\||[-*+]\s|\d+[.)]\s|>)', chunks[0]):
        first=chunks.pop(0)
        prefix.append('\n'.join('> '+line for line in first.splitlines()))
    return '\n\n'.join(prefix+chunks)


def _card_spacing(mode, value):
    if not value or mode != 'patrol':
        return value
    blocks = value.split('\n\n')
    spacer = '<p>&nbsp;</p>'
    metadata = ('**Узел:**', '**Период:**', '**События:**', '**Источник:**',
                '**Другие кандидаты:**', '**Кандидаты патруля:**')
    out = [spacer]
    for index, block in enumerate(blocks):
        if index:
            previous = blocks[index - 1]
            separate = previous.startswith(metadata) != block.startswith(metadata)
            if separate and previous != '---' and block != '---':
                out.append(spacer)
        out.append(block)
    return '\n\n'.join(out)


def _patrol_summary(summary, technical, agents=None):
    visible, extra = [], []
    title = None
    has_conclusion = False
    is_detail = False
    labels = re.compile(r'^(?:\*\*)?(Узел|Период|События|Источник|Другие кандидаты):(?:\*\*)?\s+', re.I)
    for block in re.split(r'\n\s*\n', _summary_layout(summary)):
        if not block:
            continue
        if block.startswith('**ТЕСТОВОЕ СООБЩЕНИЕ'):
            visible.append(block)
        elif block.startswith('**Активная реакция.**'):
            visible.append(block)
        elif block.startswith('## Тема: ') and not title and not has_conclusion:
            title = block.splitlines()[0][len('## Тема: '):].strip()[:100]
            remaining = block.splitlines()[1:]
            if remaining:
                extra.append('\n'.join(remaining))
        elif labels.match(block) and (not is_detail or labels.match(block)[1].casefold() in {'другие кандидаты', 'узел'}):
            line = block.splitlines()[0]
            visible.append(labels.sub(r'**\1:** ', line, count=1))
            if len(block.splitlines()) > 1:
                extra.append('\n'.join(block.splitlines()[1:]))
        elif not is_detail and not has_conclusion and not block.startswith(('#', '|', '-')):
            line = block.splitlines()[0]
            visible.extend(('## Заключение', line if line.startswith('> ') else '> ' + line))
            has_conclusion = True
            if len(block.splitlines()) > 1:
                extra.append('\n'.join(block.splitlines()[1:]))
        else:
            extra.append(block)
            is_detail = True
    if extra:
        technical = '\n\n'.join(filter(None, (technical, '## Дополнительные наблюдения\n\n' + '\n\n'.join(extra))))
    if agents and len(agents) > 1 and not any(line.casefold().startswith('**другие кандидаты:**') for line in visible):
        primary = next((re.search(r'\(агент\s+(?:id\s+)?([0-9]+)\)', line, re.I)
                        for line in visible if line.startswith('**Узел:**')), None)
        remaining = [(agent, name) for agent, name in agents.items() if not primary or agent != primary[1]]
        names = [f'{name} (агент id {agent})' if name else f'агент {agent}' for agent, name in remaining[:2]]
        if len(remaining) > 2:
            names.append(f'ещё {len(remaining) - 2}')
        label = 'Другие кандидаты' if primary else 'Кандидаты патруля'
        visible.append(f'**{label}:** {clean_markdown(", ".join(names))}')
    return title, '\n\n'.join(visible), technical


def _vulnerability_summary(summary, technical):
    visible, extra = [], []
    got_conclusion = False
    details_started = False
    for block in re.split(r'\n\s*\n', summary.strip()):
        if not block:
            continue
        if block.startswith('**ТЕСТОВОЕ СООБЩЕНИЕ'):
            visible.append(block)
        elif not details_started and block.startswith(('Приоритетное направление:', '**Приоритетное направление:**')):
            visible.append(block.splitlines()[0])
            extra.extend(block.splitlines()[1:])
        elif not details_started and not got_conclusion and not block.startswith(('#', '|', '-')):
            visible.append(block.splitlines()[0])
            extra.extend(block.splitlines()[1:])
            got_conclusion = True
        else:
            extra.append(block)
            details_started = True
    if extra:
        technical = '\n\n'.join(filter(None, (technical, '## Дополнительные данные\n\n' + '\n\n'.join(extra))))
    return '\n\n'.join(visible), technical


def patrol_observation_text(analysis, budget=1500):
    value = clean_markdown(analysis.get("operator_response"))
    if not value:
        return ''
    label = '**Активная реакция:** '
    if utf16_length(label + value) > budget:
        lines = [line for line in value.splitlines() if line]
        kept = []
        size = utf16_length(label) + 60
        for line in lines:
            size += utf16_length(line) + 2
            if size > budget:
                break
            kept.append(line)
        kept.append(f'Ещё записей в локальном отчёте — {len(lines)-len(kept)}.')
        value = '\n\n'.join(kept)
    return label + value + '\n\n'


def patrol_view(analysis):
    from patrol_notifications import operator_text
    return dict(analysis, summary=operator_text(analysis.get("summary") or ""),
                technical_report=operator_text(analysis.get("operator_details") or ""),
                priority_reason="", confidence_reason="")


def vulnerability_feed_table(analysis):
    rows = analysis.get("vulnerability_feed_status")
    if rows is None:
        return ""
    heading = "## Источники бюллетеней"
    if not rows:
        return heading + "\n\nНет доступных данных о состоянии источников."
    statuses = {
        "updated": "Обновлено", "unchanged": "Без изменений", "partial": "Частичный импорт",
        "error": "Ошибка обновления", "disabled": "Отключён", "never_checked": "Ожидает импорта",
        "unavailable": "Статус недоступен",
    }

    def cell(value):
        if not isinstance(value, str) or not value.strip():
            return "—"
        return re.sub(r"[^\w .:/+—…-]", " ", value, flags=re.UNICODE).replace("_", " ")[:64]

    def last_import(value):
        if not isinstance(value, str):
            return "—"
        try:
            instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if instant.tzinfo is not None:
                return f"{instant.astimezone(MSK):%d.%m.%Y %H:%M} МСК"
        except (OverflowError, ValueError):
            pass
        return "—"

    lines = [heading, "", "| База | Редакция | Последний импорт | Статус |",
             "| --- | --- | --- | --- |"]
    for row in rows:
        version = row.get("version")
        if isinstance(version, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", version):
            version = version[:19] + "…"
        status = row.get("status")
        status_label = statuses.get(status, "Статус недоступен") if isinstance(status, str) else "Статус недоступен"
        lines.append(f"| {cell(row.get('source'))} | {cell(version)} | "
                     f"{last_import(row.get('last_import_at'))} | {status_label} |")
    return "\n".join(lines)


def daily_message(analysis, now, max_visible, max_total, *, rich=True):
    card = analysis["daily_card"]
    priority = " ".join(PRIORITIES.get(analysis.get("priority"), PRIORITIES["undetermined"]))
    status = " ".join(COMPROMISE.get(analysis.get("compromise_status"), COMPROMISE["undetermined"]))
    if not rich:
        return (f"**Приоритет:** {priority}\n**Компрометация:** {status}\n{card['period']}\n\n"
                + "\n\n".join(card["front"]).replace("## ", "").replace("> ", "")
                + "\n\n" + card["details"][0])
    front = (f'*ZIMGUARD | SOC · {now:%d.%m.%Y %H:%M} МСК*\n\n# {LABELS["daily"]}\n\n'
             f'**Приоритет:** {priority}\n\n**Компрометация:** {status}\n\n'
             f'**Период:** {card["period"]}\n\n---\n\n')
    more = []
    for block in card["front"]:
        part = _styled_sections(clean_markdown(block))
        if block == card["front"][0]:
            part = part.replace("\n&gt; ", "\n> ", 1)
        if utf16_length(front + part) <= max_visible or block == card["front"][0]:
            front += part + "\n\n<p>&nbsp;</p>\n\n"
        else:
            more.append(block)
    result = front.removesuffix("<p>&nbsp;</p>\n\n") + "---\n\n<details>\n<summary>Показать ещё</summary>"
    for block in more + card["details"]:
        part = _styled_sections(clean_markdown(block), technical=True)
        if utf16_length(result + part) + 32 <= max_total:
            result += "\n\n" + part
    return result + "\n\n</details>"


def render_markdown(mode, analysis, cfg=None, now=None):
    if mode == "patrol":
        analysis = patrol_view(analysis)
    cfg=cfg or {}
    max_total=max(8000,min(30000,int(cfg.get('telegram_rich_max_chars',30000))))
    max_visible=max(1000,min(6000,int(cfg.get('telegram_rich_visible_chars',5000))))
    structured=bool(analysis.get('structured',False))
    priority=PRIORITIES.get(analysis.get('priority') if structured else 'undetermined', PRIORITIES['undetermined'])
    confidence=CONFIDENCE.get(analysis.get('confidence') if structured else 'undetermined', CONFIDENCE['undetermined'])
    compromise=COMPROMISE.get(analysis.get('compromise_status') if structured else 'undetermined', COMPROMISE['undetermined'])
    now=(now or datetime.now(MSK)).astimezone(MSK)
    if mode == "daily" and analysis.get("daily_card"):
        return daily_message(analysis, now, max_visible, max_total)
    head=(f'*ZIMGUARD | SOC*\n\n# {LABELS[mode]}\n\n'
          f'**Приоритет:** **{priority[0]} {priority[1]}**\n\n'
          f'**Уверенность AI:** **{confidence[0]} {confidence[1]}**\n\n'
          f'**Компрометация:** **{compromise[0]} {compromise[1]}**\n\n'
          f'*Время отчёта: {now:%d.%m.%Y %H:%M:%S} МСК*\n\n---\n\n'
          '## Заключение\n\n')
    if mode == 'vulnerability':
        coverage = clean_markdown(analysis.get('vulnerability_coverage')) or 'Данные об охвате недоступны.'
        windows_summary = clean_markdown(analysis.get('windows_msrc_summary'))
        windows_header = f'**Сверка MSRC:** {windows_summary}\n\n' if windows_summary else ''
        head = (f'*ZIMGUARD | SOC · {now:%d.%m.%Y %H:%M} МСК*\n\n# {LABELS["vulnerability"]}\n\n'
                f'**Приоритет:** {priority[0]} {priority[1]} · **Уверенность AI:** {confidence[0]} {confidence[1]}\n\n'
                f'**Охват Wazuh:** {coverage}\n\n{windows_header}## Заключение\n\n')
    feed_table = vulnerability_feed_table(analysis) if mode == 'vulnerability' else ''
    if mode == 'vulnerability':
        windows_details = clean_markdown(analysis.get('windows_msrc_details'))
        feed_table = '\n\n'.join(filter(None, (windows_details, feed_table)))
    if not structured:
        result = (head + (patrol_observation_text(analysis) if mode == 'patrol' else '')
                  + '> Не удалось получить корректное структурированное заключение AI. Требуется ручная проверка.')
        if feed_table:
            details = _styled_sections(feed_table, technical=True)
            addition = '\n\n<details>\n<summary>Показать ещё</summary>\n\n' + details + '\n\n</details>'
            if utf16_length(result + addition) <= max_total:
                result += addition
        return result
    summary=clean_markdown(analysis.get('summary')) or 'Краткое заключение отсутствует.'
    technical=clean_markdown(analysis.get('technical_report'))
    summary, actions = split_summary_actions(summary)
    if actions:
        technical = "## Рекомендации\n\n" + actions + "\n\n" + technical
    if mode == 'patrol':
        title, summary, _ = _patrol_summary(summary, "", analysis.get('patrol_agents'))
        head = (f'*ZIMGUARD | SOC · {now:%d.%m.%Y %H:%M} МСК*\n\n'
                f"# {('🔎 ' + title) if title else LABELS[mode]}\n\n"
                f'**Приоритет:** {priority[0]} {priority[1]}\n\n'
                f'**Уверенность AI:** {confidence[0]} {confidence[1]}\n\n')
        if analysis.get("compromise_status") != "not_applicable":
            head += f'**Компрометация:** {compromise[0]} {compromise[1]}\n\n'
        head += patrol_observation_text(analysis)
        technical = "\n\n".join(filter(None, (clean_markdown(analysis.get("publication_details")), technical)))
        summary = summary or 'Краткое заключение отсутствует.'
        max_visible = min(max_visible, 1200)
    elif mode == 'vulnerability':
        summary, technical = _vulnerability_summary(summary, technical)
        max_visible = min(max_visible, 1200)
    p=clean_markdown(analysis.get('priority_reason'))
    c=clean_markdown(analysis.get('confidence_reason'))
    reason='\n\n'.join(x for x in ('### Обоснование приоритета\n\n'+p if p else '', '### Обоснование уверенности\n\n'+c if c else '') if x)
    detail=(reason+'\n\n' if reason else '')+technical
    opening='\n\n---\n\n<details>\n<summary>Показать ещё</summary>\n\n'
    if feed_table:
        opening += _styled_sections(feed_table, technical=True) + '\n\n'
    closing='\n\n</details>'
    # Bound after decoration as HTML table markup adds overhead. Never cut generated tags.
    visible_budget=max_visible
    for _ in range(12):
        visible = _bounded(summary,visible_budget,60)
        body = _styled_sections(visible if mode in {'patrol', 'vulnerability'} else _conclusion(_summary_layout(visible)))
        result = head + _card_spacing(mode, body)
        if utf16_length(result)<=min(max_total-200,max_visible+utf16_length(head)+1500): break
        visible_budget=max(100,visible_budget*2//3)
    if utf16_length(result)>max_total-200:
        result=head+_bounded(summary, min(1000,max_total//3),20)
    if feed_table and not technical and not reason:
        return result + opening.rstrip() + closing if utf16_length(result + opening + closing) <= max_total else result
    if not technical and not feed_table:
        return result
    room=max_total-utf16_length(result+opening+closing)
    if room<100: return result
    budget=room
    for _ in range(16):
        styled=_styled_sections(_bounded(detail,budget,150),technical=True,italic_limitations=mode != 'patrol')
        candidate=result+opening+styled+closing
        if utf16_length(candidate)<=max_total:
            return candidate
        budget=max(100,budget*2//3)
    fallback = result+opening+CUT+closing
    return fallback if utf16_length(fallback) <= max_total else result



def _safe_fallback_messages(report, title, limit):
    """Existing HTML renderer first, then an escaped plain-text fallback."""
    try:
        result = telegram_messages(report, title, limit)
        if result and all(utf16_length(x) <= limit for x in result):
            return result
    except (ValueError, TypeError):
        pass
    header = '<b>ZIMGUARD | SOC</b>\n<b>' + html.escape(title, quote=False) + '</b>\n\n'
    room = limit - utf16_length(header)
    if room < 100:
        raise ValueError('Legacy message limit too small')
    out, current, used = [], [], 0
    # Count escaped units conservatively, split without breaking entities or Unicode.
    for char in str(report):
        escaped = html.escape(char, quote=False)
        size = utf16_length(escaped)
        if current and used + size > room:
            out.append(header + ''.join(current))
            current, used = [], 0
        current.append(escaped)
        used += size
    if current or not out:
        out.append(header + ''.join(current))
    return out


def deliver(mode, analysis, cfg, chat_id, request, log, now=None):
    """Send one Rich Message; fallback only after a definite supported rejection."""
    if cfg.get('telegram_rich_enabled', True):
        markdown = render_markdown(mode, analysis, cfg, now=now)
        try:
            sent = request('sendRichMessage', {
                'chat_id': chat_id,
                'rich_message': {'markdown': markdown, 'skip_entity_detection': True},
            })
        except TelegramRejected as exc:
            if exc.code not in FALLBACK_CODES:
                raise
            log.warning('Telegram rich rejected mode=%s code=%s; HTML fallback', mode, exc.code)
        else:
            log.info('Telegram rich delivered mode=%s message_id=%s', mode, sent.get('message_id'))
            return 'rich'
    if mode == "daily" and analysis.get("daily_card"):
        text = daily_message(analysis, now, None, None, rich=False)
        limit = max(500, min(1800, int(cfg.get("telegram_max_chars", 1800))))
        for part in _safe_fallback_messages(remove_links(text), LABELS[mode], limit):
            sent = request("sendMessage", {"chat_id": chat_id, "text": part, "parse_mode": "HTML",
                                           "disable_web_page_preview": True})
            log.info("Telegram HTML summary delivered mode=daily message_id=%s", sent.get("message_id"))
        return "html"
    # Preserve 1.2's fallback behavior: summary and serious technical report only.
    safe = patrol_view(analysis) if mode == "patrol" else dict(analysis)
    if not safe.get('structured'):
        safe['summary'] = 'Не удалось получить корректное структурированное заключение AI. Требуется ручная проверка.'
        safe['technical_report'] = ''
        safe['priority'] = 'undetermined'
        safe['confidence'] = 'undetermined'
        safe['compromise_status'] = 'undetermined'
    for field in ('summary', 'technical_report', 'priority_reason', 'confidence_reason'):
        safe[field] = remove_links(safe.get(field, ''))
    safe["summary"], actions = split_summary_actions(safe["summary"])
    if actions:
        safe["technical_report"] = actions + "\n\n" + safe["technical_report"]
    if mode == 'patrol' and safe.get('structured'):
        title, safe["summary"], _ = _patrol_summary(safe["summary"], "", safe.get("patrol_agents"))
        if title:
            safe["summary"] = title + "\n\n" + safe["summary"]
    if mode == 'patrol':
        budget = min(450, int(cfg.get('telegram_summary_chars', 950)),
                     max(210, int(cfg.get('telegram_max_chars', 1800)) - 300))
        safe["summary"] = patrol_observation_text(safe, budget) + safe["summary"]
        safe["hide_compromise"] = safe.get("compromise_status") == "not_applicable"
    if mode == 'vulnerability':
        safe.setdefault("vulnerability_coverage", "Данные об охвате недоступны.")
        safe["vulnerability_coverage"] = remove_links(safe["vulnerability_coverage"])
        safe["summary"], safe["technical_report"] = _vulnerability_summary(safe["summary"], safe["technical_report"])
    limit = max(500, min(1800, int(cfg.get('telegram_max_chars', 1800))))
    text = telegram_summary_text(safe, min(950, int(cfg.get('telegram_summary_chars', 950))))
    details = remove_links(analysis.get("publication_details")) if mode == "patrol" else ""
    if details:
        text += "\n\n" + details
    parts = _safe_fallback_messages(text, LABELS[mode], limit)
    first = parts[0]
    if len(parts) > 1 and not details:
        priority = '<b>' + ' '.join(PRIORITIES.get(safe.get('priority'), PRIORITIES['undetermined'])) + '</b>'
        confidence = '<b>' + ' '.join(CONFIDENCE.get(safe.get('confidence'), CONFIDENCE['undetermined'])) + '</b>'
        compromise = '<b>' + ' '.join(COMPROMISE.get(safe.get('compromise_status'), COMPROMISE['undetermined'])) + '</b>'
        status = ('<b>Охват проверки:</b> ' + html.escape(safe["vulnerability_coverage"])
                  if mode == 'vulnerability' else '<b>Компрометация:</b> ' + compromise)
        base = ('<b>ZIMGUARD | SOC</b>\n<b>' + html.escape(LABELS[mode]) + '</b>\n\n'
                + '<b>Приоритет:</b> ' + priority + '\n<b>Уверенность AI:</b> ' + confidence
                + ('' if safe.get('hide_compromise') else '\n' + status) + '\n\n')
        suffix = '\n\n<i>Резюме сокращено.</i>'
        room = limit - utf16_length(base + suffix)
        escaped, used = [], 0
        for char in str(safe['summary']):
            part = html.escape(char, quote=False)
            if used + utf16_length(part) > room:
                break
            escaped.append(part)
            used += utf16_length(part)
        first = base + ''.join(escaped) + suffix
    sent = request('sendMessage', {'chat_id': chat_id, 'text': first, 'parse_mode': 'HTML', 'disable_web_page_preview': True})
    message_id = sent.get('message_id')
    log.info('Telegram HTML summary delivered mode=%s message_id=%s', mode, message_id)
    if details and isinstance(message_id, int):
        for part in parts[1:]:
            request('sendMessage', {'chat_id': chat_id, 'text': part, 'parse_mode': 'HTML',
                                    'disable_web_page_preview': True,
                                    'reply_parameters': {'message_id': message_id, 'allow_sending_without_reply': False}})
    if (isinstance(message_id, int) and safe.get('priority') in cfg.get('telegram_full_report_priorities', ['critical', 'high']) and safe.get('technical_report')):
        technical = safe["technical_report"] if mode == "patrol" else telegram_technical_preamble(safe)
        detail_limit = max(500, min(3800, int(cfg.get('telegram_full_report_max_chars', 3800))))
        for part in _safe_fallback_messages(technical, 'ПОЛНЫЙ ТЕХНИЧЕСКИЙ ОТЧЁТ', detail_limit):
            reply = request('sendMessage', {'chat_id': chat_id, 'text': part, 'parse_mode': 'HTML', 'disable_web_page_preview': True,
                                           'reply_parameters': {'message_id': message_id, 'allow_sending_without_reply': False}})
            log.info('Telegram HTML detail delivered mode=%s message_id=%s reply_to=%s', mode, reply.get('message_id'), message_id)
    return 'html'
