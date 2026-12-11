#!/usr/bin/env python3
"""Build the Russian administrator guide from docs/guide.ru.md using ReportLab."""
import argparse
from html import escape
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import PageBreak, Paragraph, Preformatted, SimpleDocTemplate, Spacer


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--font-dir", type=Path, help="directory with regular and bold TTF fonts")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    version = (root / "VERSION").read_text().strip()
    candidates = [
        (args.font_dir or Path("/usr/share/fonts/truetype/dejavu"), "DejaVuSans.ttf", "DejaVuSans-Bold.ttf"),
        (args.font_dir or Path("C:/Windows/Fonts"), "arial.ttf", "arialbd.ttf"),
    ]
    for directory, normal, bold in candidates:
        if (directory / normal).is_file() and (directory / bold).is_file():
            pdfmetrics.registerFont(TTFont("Guide", str(directory / normal)))
            pdfmetrics.registerFont(TTFont("GuideBold", str(directory / bold)))
            break
    else:
        parser.error("install DejaVu Sans or provide --font-dir with DejaVu Sans or Arial")
    blue = colors.HexColor("#134468")
    ink = colors.HexColor("#182b3d")
    light = colors.HexColor("#eef4fa")
    styles = {
        "title": ParagraphStyle("title", fontName="GuideBold", fontSize=25, leading=31, textColor=blue,
                                spaceBefore=13, spaceAfter=15),
        "heading": ParagraphStyle("heading", fontName="GuideBold", fontSize=14, leading=20,
                                  textColor=blue, spaceBefore=13, spaceAfter=5),
        "body": ParagraphStyle("body", fontName="Guide", fontSize=11, leading=16, textColor=ink, spaceAfter=9),
        "bullet": ParagraphStyle("bullet", fontName="Guide", fontSize=11, leading=16, leftIndent=13,
                                firstLineIndent=-10, textColor=ink, spaceAfter=7),
        "code": ParagraphStyle("code", fontName="Courier", fontSize=8.5, leading=12,
                              textColor=ink, backColor=light, borderPadding=8, spaceBefore=5, spaceAfter=14),
    }
    source = (root / "docs" / "guide.ru.md").read_text(encoding="utf-8-sig")
    story = []
    code = None
    for line in source.splitlines():
        if line.startswith("```"):
            if code is None:
                code = []
            else:
                story.append(Preformatted("\n".join(code), styles["code"]))
                code = None
        elif code is not None:
            code.append(line)
        elif line == "<!-- page -->":
            story.append(PageBreak())
        elif line.startswith("# "):
            story.append(Paragraph(escape(line[2:]), styles["title"]))
        elif line.startswith(("## ", "### ")):
            story.append(Paragraph(escape(line.split(" ", 1)[1]), styles["heading"]))
        elif line.startswith("- "):
            story.append(Paragraph("• " + escape(line[2:]), styles["bullet"]))
        elif line.strip():
            story.append(Paragraph(escape(line), styles["body"]))
        else:
            story.append(Spacer(1, 3))
    if code is not None:
        parser.error("unclosed code block in docs/guide.ru.md")

    def frame(canvas, doc):
        width, height = A4
        canvas.setStrokeColor(colors.HexColor("#c6d6e5"))
        canvas.line(48, height - 46, width - 48, height - 46)
        canvas.line(48, 47, width - 48, 47)
        canvas.setFont("Guide", 9)
        canvas.setFillColor(blue)
        canvas.drawString(48, height - 37, "ZIMGUARD AI SOC  /  РУКОВОДСТВО")
        canvas.drawString(48, 32, f"Версия проекта {version}")
        canvas.drawRightString(width - 48, 32, f"{doc.page:02d}")

    document = SimpleDocTemplate(str(root / "docs" / "ZIMGuard-AI-SOC.pdf"), pagesize=A4,
                                 leftMargin=48, rightMargin=48, topMargin=59, bottomMargin=60,
                                 title=f"ZIMGuard AI SOC · Руководство администратора · {version}",
                                 author="ZIMGuard", invariant=1)
    document.build(story, onFirstPage=frame, onLaterPages=frame)


if __name__ == "__main__":
    main()
