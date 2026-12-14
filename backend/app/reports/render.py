"""ReportDoc -> CSV / XLSX / PDF. All local libraries; no fonts or assets fetched."""
from __future__ import annotations

import csv
from pathlib import Path

from app.reports.templates import ReportDoc

FORMATS = ("pdf", "csv", "xlsx")


def _csv(doc: ReportDoc, path: Path) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow([doc.title])
        w.writerow([doc.subtitle])
        w.writerow(["Generated (UTC)", doc.generated_at.strftime("%Y-%m-%d %H:%M")])
        for k, v in doc.summary:
            w.writerow([k, v])
        for sec in doc.sections:
            w.writerow([])
            w.writerow([sec.title])
            if sec.note:
                w.writerow([sec.note])
            w.writerow(sec.columns)
            w.writerows(sec.rows)


def _xlsx(doc: ReportDoc, path: Path) -> None:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill
    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    ws.append([doc.title])
    ws["A1"].font = Font(bold=True, size=14)
    ws.append([doc.subtitle])
    ws.append(["Generated (UTC)", doc.generated_at.strftime("%Y-%m-%d %H:%M")])
    for k, v in doc.summary:
        ws.append([k, v])
    ws.column_dimensions["A"].width = 42
    ws.column_dimensions["B"].width = 50
    head = PatternFill("solid", fgColor="0B2F57")
    for i, sec in enumerate(doc.sections, 1):
        sh = wb.create_sheet(f"{i} {sec.title}"[:31].replace("/", "-"))
        if sec.note:
            sh.append([sec.note])
        sh.append(sec.columns)
        row = sh.max_row
        for cell in sh[row]:
            cell.font, cell.fill = Font(bold=True, color="FFFFFF"), head
        for r in sec.rows:
            sh.append(list(r))
        for col, name in enumerate(sec.columns, 1):
            sh.column_dimensions[sh.cell(row=row, column=col).column_letter].width = max(12, min(48, len(name) + 6))
    wb.save(path)


def _pdf(doc: ReportDoc, path: Path) -> None:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    styles = getSampleStyleSheet()
    small = styles["BodyText"].clone("small", fontSize=7, leading=8.5)
    navy = colors.HexColor("#0F3B2E")
    story = [Paragraph(doc.title, styles["Title"]), Paragraph(doc.subtitle, styles["Normal"]),
             Paragraph(f"Generated {doc.generated_at:%Y-%m-%d %H:%M} UTC - Aegis Vulnerability Intelligence",
                       styles["Italic"]), Spacer(1, 4 * mm)]
    if doc.summary:
        t = Table([[k, v] for k, v in doc.summary], colWidths=[70 * mm, 120 * mm])
        t.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 8), ("TEXTCOLOR", (0, 0), (0, -1), navy),
                               ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#DDE2E5"))]))
        story += [t, Spacer(1, 5 * mm)]
    for sec in doc.sections:
        story.append(Paragraph(sec.title, styles["Heading2"]))
        if sec.note:
            story.append(Paragraph(sec.note, styles["Italic"]))
        data = [[Paragraph(f"<b>{c}</b>", small) for c in sec.columns]]
        data += [[Paragraph(str(c)[:300].replace("&", "&amp;").replace("<", "&lt;"), small) for c in r]
                 for r in sec.rows[:3000]] or [[Paragraph("No rows.", small)] + [""] * (len(sec.columns) - 1)]
        t = Table(data, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8F0FB")),
                               ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#DDE2E5")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story += [t, Spacer(1, 4 * mm)]
    SimpleDocTemplate(str(path), pagesize=landscape(A4), leftMargin=12 * mm, rightMargin=12 * mm,
                      topMargin=12 * mm, bottomMargin=12 * mm, title=doc.title).build(story)


def render(doc: ReportDoc, fmt: str, path: Path) -> Path:
    if fmt not in FORMATS:
        raise ValueError(f"format must be one of {FORMATS}")
    path.parent.mkdir(parents=True, exist_ok=True)
    {"csv": _csv, "xlsx": _xlsx, "pdf": _pdf}[fmt](doc, path)
    return path
