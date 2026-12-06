import re
import html

LINK_RE = re.compile(
    r'\[[^\]]+\]\([^)]*\)'
)

URL_RE = re.compile(
    r'https?://\S+',
    re.IGNORECASE
)

TOKEN_RE = re.compile(
    r'(`[^`\n]*`|\*\*[^*\n]+?\*\*|(?<!\*)\*[^*\n]+\*(?!\*))'
)

def utf16_length(value):
    return len(value.encode("utf-16-le")) // 2

def inline(text):

    # Remove complete Markdown links.
    text = LINK_RE.sub("", text)

    # Remove bare URLs.
    text = URL_RE.sub("", text)

    parts = TOKEN_RE.split(text)
    result = []

    for part in parts:

        if not part:
            continue

        if part.startswith("`") and part.endswith("`"):

            result.append(
                "<code>"
                + html.escape(part[1:-1], quote=False)
                + "</code>"
            )

        elif part.startswith("**") and part.endswith("**"):

            result.append(
                "<b>"
                + html.escape(part[2:-2], quote=False)
                + "</b>"
            )

        elif (
            part.startswith("*")
            and part.endswith("*")
            and not part.startswith("**")
        ):

            result.append(
                "<i>"
                + html.escape(part[1:-1], quote=False)
                + "</i>"
            )

        else:

            result.append(
                html.escape(part, quote=False)
            )

    return "".join(result)

def cells(line):

    return [
        item.strip()
        for item in line.strip().strip("|").split("|")
    ]

def is_separator(line):

    values = cells(line)

    return (
        bool(values)
        and all(
            bool(re.fullmatch(r":?-{3,}:?", value))
            for value in values
        )
    )

def markdown_blocks(text):

    lines = text.splitlines()
    blocks = []
    i = 0

    while i < len(lines):

        stripped = lines[i].strip()

        if not stripped:
            i += 1
            continue

        # Fenced code blocks.
        if stripped.startswith("```"):

            code = []
            i += 1

            while i < len(lines):

                if lines[i].strip().startswith("```"):
                    break

                code.append(lines[i])
                i += 1

            if i < len(lines):
                i += 1

            if code:

                blocks.append(
                    "<pre>"
                    + html.escape(
                        "\n".join(code)[:2500],
                        quote=False
                    )
                    + "</pre>"
                )

            continue

        # Markdown tables.
        if stripped.startswith("|"):

            rows = []

            while (
                i < len(lines)
                and lines[i].strip().startswith("|")
            ):

                if not is_separator(lines[i]):
                    rows.append(cells(lines[i]))

                i += 1

            if len(rows) >= 2:

                headers = rows[0]

                for row in rows[1:]:

                    fields = []

                    for index, value in enumerate(row):

                        if not value:
                            continue

                        header = (
                            headers[index]
                            if index < len(headers)
                            else "Значение"
                        )

                        fields.append(
                            "<b>"
                            + inline(header)
                            + ":</b> "
                            + inline(value)
                        )

                    if fields:
                        blocks.append(
                            "• " + " · ".join(fields)
                        )

            elif rows:

                blocks.append(
                    inline(" ".join(rows[0]))
                )

            continue

        # Horizontal separators.
        if re.fullmatch(r"[-*_]{3,}", stripped):

            i += 1
            continue

        # Headings.
        heading = re.match(
            r"^#{1,6}\s+(.+)$",
            stripped
        )

        if heading:

            blocks.append(
                "<b>"
                + inline(heading.group(1))
                + "</b>"
            )

            i += 1
            continue

        # Bullets.
        bullet = re.match(
            r"^(?:[-*+]|\u2022)\s+(.+)$",
            stripped
        )

        if bullet:

            blocks.append(
                "• " + inline(bullet.group(1))
            )

            i += 1
            continue

        # Numbered lists.
        numbered = re.match(
            r"^(\d+)[.)]\s+(.+)$",
            stripped
        )

        if numbered:

            blocks.append(
                numbered.group(1)
                + ". "
                + inline(numbered.group(2))
            )

            i += 1
            continue

        # Quotes.
        quote = re.match(
            r"^>\s?(.*)$",
            stripped
        )

        if quote:

            blocks.append(
                "<i>"
                + inline(quote.group(1))
                + "</i>"
            )

            i += 1
            continue

        # Paragraphs.
        paragraph = [stripped]
        i += 1

        while i < len(lines):

            current = lines[i].strip()

            if not current:
                break

            if (
                current.startswith("#")
                or current.startswith("|")
                or current.startswith("```")
                or current.startswith("> ")
                or re.match(r"^[-*+]\s+", current)
                or re.match(r"^\d+[.)]\s+", current)
            ):
                break

            paragraph.append(current)
            i += 1

        blocks.append(
            inline("\n".join(paragraph))
        )

    return blocks

def plain_text(block):

    value = re.sub(r"<[^>]*>", "", block)

    return html.unescape(value)

def split_long_block(block, limit):

    value = plain_text(block)

    words = value.split()
    chunks = []
    current = ""

    for word in words:

        candidate = (
            current + " " + word
        ).strip()

        if (
            current
            and utf16_length(candidate) > limit
        ):

            chunks.append(
                html.escape(current, quote=False)
            )

            current = word

        else:

            current = candidate

    if current:
        chunks.append(
            html.escape(current, quote=False)
        )

    return chunks

def telegram_messages(
    report,
    title,
    max_chars=3500
):

    limit = min(int(max_chars), 3800)

    header = (
        "<b>ZIMGUARD | SOC</b>\n"
        "<b>"
        + html.escape(title, quote=False)
        + "</b>"
    )

    continuation = (
        "\n<i>Продолжение отчёта</i>"
    )

    available = (
        limit
        - utf16_length(header)
        - utf16_length(continuation)
        - 8
    )

    if available < 300:
        raise ValueError(
            "Telegram message limit too small"
        )

    blocks = markdown_blocks(report)

    if not blocks:

        blocks = [
            "Заключение отсутствует."
        ]

    normalized = []

    for block in blocks:

        if utf16_length(block) <= available:

            normalized.append(block)

        else:

            normalized.extend(
                split_long_block(
                    block,
                    available - 100
                )
            )

    messages = []
    current = header

    for block in normalized:

        candidate = (
            current + "\n\n" + block
        )

        if utf16_length(candidate) <= limit:

            current = candidate
            continue

        if current != header:
            messages.append(current)

        current = (
            header
            + continuation
            + "\n\n"
            + block
        )

        if utf16_length(current) > limit:

            raise ValueError(
                "Telegram message exceeds limit"
            )

    if current:
        messages.append(current)

    return messages
