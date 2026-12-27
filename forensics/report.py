"""The incident report as a PDF. Every number in it comes from the records."""

from __future__ import annotations

import io
from datetime import UTC, datetime
from typing import Any
from xml.sax.saxutils import escape

from reportlab.graphics.charts.legends import Legend
from reportlab.graphics.charts.lineplots import LinePlot
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Flowable, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

GREY, LINE = colors.HexColor("#5b6168"), colors.HexColor("#d5d8dc")
REPORTED, ESTIMATED = colors.HexColor("#257de0"), colors.HexColor("#f47230")  # the same as in the web app
BASE = getSampleStyleSheet()
TEXT = ParagraphStyle("text", parent=BASE["BodyText"], fontSize=9, leading=12.5)
SMALL = ParagraphStyle("small", parent=TEXT, fontSize=7.5, leading=10)
CODE = ParagraphStyle("code", parent=SMALL, fontName="Courier", fontSize=6.6, leading=8.5, wordWrap="CJK")
HEADING = ParagraphStyle("heading", parent=BASE["Heading2"], fontSize=12, spaceBefore=10, spaceAfter=4, keepWithNext=1)
TITLE = ParagraphStyle("title", parent=BASE["Title"], fontSize=18, alignment=0, spaceAfter=4)
ACTIONS = {"blocked": "Blocked", "would_block": "Only reported (monitor mode)", "contained": "Contained",
           "warned": "Warning", "logged": "Recorded"}


def clock(ms: int, date: bool = False) -> str:
    return datetime.fromtimestamp(ms / 1000, UTC).strftime("%Y-%m-%d %H:%M:%S" if date else "%H:%M:%S.%f")[
        :19 if date else 10]


def p(text: object, style: ParagraphStyle = TEXT) -> Paragraph:
    """Text from people goes in here, so it is escaped. The built-in fonts know Latin letters only."""
    return Paragraph(escape(str(text)).encode("latin-1", "replace").decode("latin-1").replace("\n", "<br/>"), style)


def table(rows: list[list[Any]], widths: list[float], head: bool = True) -> Table:
    t = Table(rows, colWidths=[w * mm for w in widths], repeatRows=int(head), splitInRow=1)  # a long note may need two pages
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
             ("LEFTPADDING", (0, 0), (-1, -1), 2), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
             ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if head:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef0f2"))]
    t.setStyle(TableStyle(style))
    return t


def level_chart(samples: dict[str, list[Any]], opened_ms: int) -> Flowable | None:
    """Reported and estimated level around the incident. The gap between them is the lie."""
    rows = [(round((ms - opened_ms) / 1000, 1), level, estimate) for ms, level, estimate in
            zip(samples["ms"], samples["level"], samples["estimate"], strict=True) if level is not None]
    if len(rows) < 2:
        return None
    plot = LinePlot()
    plot.x, plot.y, plot.width, plot.height = 28, 30, 430, 120
    plot.data = [[(t, level) for t, level, _ in rows], [(t, e) for t, _, e in rows if e is not None]]
    for i, color in enumerate((REPORTED, ESTIMATED)):
        plot.lines[i].strokeColor, plot.lines[i].strokeWidth = color, 1.6
    plot.yValueAxis.valueMin, plot.yValueAxis.valueMax, plot.yValueAxis.valueStep = 0, 100, 25
    for axis in (plot.xValueAxis, plot.yValueAxis):
        axis.labels.fontName, axis.labels.fontSize, axis.strokeColor = "Helvetica", 7, LINE
    plot.yValueAxis.visibleGrid, plot.yValueAxis.gridStrokeColor = 1, LINE
    legend = Legend()
    legend.fontName, legend.dx, legend.dy, legend.deltax = "Helvetica", 10, 3, 190
    legend.strokeColor = None
    legend.x, legend.y, legend.fontSize, legend.columnMaximum, legend.alignment = 30, 170, 7.5, 1, "right"
    legend.colorNamePairs = [(REPORTED, "Level reported by the sensor (%)"), (ESTIMATED, "Level estimated by Faultline (%)")]
    drawing = Drawing(480, 180)
    drawing.add(plot)
    drawing.add(legend)
    drawing.add(String(28, 6, "Seconds since the first alert", fontName="Helvetica", fontSize=7, fillColor=GREY))
    return drawing


def build_report(facts: dict[str, Any]) -> bytes:
    """`facts` holds the incident, timeline, samples, captures, custody, checks and names."""
    i, entries = facts["incident"], facts["timeline"]
    alerts = [e for e in entries if e["type"] in ("alert", "response")]
    first = alerts[0] if alerts else entries[0]
    verdict = {"real": "real incident", "false": "false alarm", "test": "test", "": "not decided yet"}[i["verdict"]]
    affected = facts["labels"].get(i["asset"], i["asset"]) or "Unknown"
    story: list[Flowable] = [
        Paragraph(f"Incident {i['id']}: {escape(i['title'])}", TITLE),
        p("Recorded by Faultline on a simulated boiler. All times are in UTC.", SMALL), Spacer(1, 6),
        table([[p("Severity"), p(i["severity"].capitalize()), p("Status"), p(f"{i['status'].capitalize()}, {verdict}")],
               [p("First alert"), p(clock(first["time_ms"], True)), p("Affected"), p(affected)],
               [p("Protection mode"), p(first.get("mode") or "Unknown"), p("Policy (hash)"), p(first.get("policy") or "")],
               [p("Report by"), p(facts["author"]), p("Created"), p(clock(facts["created_ms"], True))]],
              [28, 60, 28, 60], head=False)]

    s = facts["samples"]
    story.append(Paragraph("Impact", HEADING))
    levels, pressures = [x for x in s["level"] if x is not None], [x for x in s["pressure"] if x is not None]
    tripped = any(e["title"] == "The PLC stopped the burner" for e in entries)
    stopped = any(e["title"] == "Burner stopped for safety" for e in entries)
    blocked = sum(e["repeat"] for e in entries if e["action"] == "blocked")
    commands = {0: "No command had to be blocked.", 1: "One command was blocked."}.get(
        blocked, f"{blocked} commands were blocked.")
    story.append(p(f"{commands} " + (
        "The PLC tripped the boiler." if tripped else "The PLC did not trip the boiler.") + (
        " Faultline stopped the burner." if stopped else "")))
    if levels:
        story.append(p(f"Reported level between {min(levels):.1f} and {max(levels):.1f} %. Reported pressure between "
                       f"{min(pressures):.1f} and {max(pressures):.1f} bar. Reported values can be false."))
    if chart := level_chart(s, i["opened_ms"]):
        story.append(chart)

    story.append(Paragraph("Timeline", HEADING))
    rows = [[p("Time", SMALL), p("Who or what", SMALL), p("What happened", SMALL), p("Result", SMALL)]]
    for e in entries[:200]:
        who = e.get("user") or facts["labels"].get(e.get("device", "")) or "Faultline"
        times = f" (x{e['repeat']})" if e["repeat"] > 1 else ""
        rows.append([p(clock(e["time_ms"]), SMALL), p(who, SMALL), p(f"{e['title']}{times}. {e['message']}", SMALL),
                     p(f"{ACTIONS[e['action']]} {e.get('rule', '')}", SMALL)])
    story.append(table(rows, [20, 26, 100, 30]))
    if len(entries) > 200:
        story.append(p(f"{len(entries) - 200} more entries are in incident.json."))

    story.append(Paragraph("MITRE ATT&amp;CK for ICS", HEADING))
    story.append(p(", ".join(f"{t['id']} {t['name']}" for t in facts["techniques"]) or "No technique was assigned."))

    story.append(Paragraph("Evidence", HEADING))
    chains = [[p("Chain", SMALL), p("Records", SMALL), p("Check at report time", SMALL), p("Key", SMALL),
               p("Newest hash", SMALL)]]
    for c in facts["check"]["chains"]:
        chains.append([p(c["stream"], SMALL), p(c["records"], SMALL), p("Adds up" if c["ok"] else c["problem"], SMALL),
                       p(c["key"], CODE), p(c["head"], CODE)])
    story.append(table(chains, [16, 16, 44, 32, 68]))
    if facts["captures"]:
        rows = [[p("Capture", SMALL), p("Packets", SMALL), p("State", SMALL), p("SHA-256", SMALL)]]
        rows += [[p(c["file"], SMALL), p(c["packets"], SMALL), p(c["state"], SMALL), p(c["sha256"], CODE)]
                 for c in facts["captures"]]
        story += [Spacer(1, 6), table(rows, [38, 16, 18, 104])]
    key_records = [[p("Record", SMALL), p("Title", SMALL), p("SHA-256", SMALL)]]
    key_records += [[p(f"{e['stream']} {e['seq']}", SMALL), p(e["title"], SMALL), p(e["hash"], CODE)]
                    for e in alerts[:40]]
    story += [Spacer(1, 6), table(key_records, [20, 52, 104])]

    story.append(Paragraph("Who viewed or exported evidence", HEADING))
    rows = [[p("Time", SMALL), p("Person", SMALL), p("What", SMALL)]]
    rows += [[p(clock(e["time_ms"], True), SMALL), p(e.get("user", ""), SMALL), p(e["message"], SMALL)]
             for e in facts["custody"]]
    story.append(table(rows, [34, 26, 116]) if len(rows) > 1 else p("Nobody before this report."))

    cause = [Paragraph("Root cause", HEADING), p(i["root_cause"] or "Not filled in yet.")]
    if not i["root_cause"]:
        cause += [table([[""], [""], [""]], [176], head=False)]
    story += [KeepTogether(cause), Paragraph("How to check this report", HEADING),
              p("Export the evidence package and run verify.py inside it. The chains are tamper-evident: a later change "
                "shows. They are not tamper-proof: someone who controls the whole computer also controls the signing "
                "keys.")]

    def footer(canvas: Any, doc: Any) -> None:
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(GREY)
        canvas.drawString(17 * mm, 10 * mm, f"Faultline incident {i['id']}. Simulation only.")
        canvas.drawRightString(193 * mm, 10 * mm, f"Page {doc.page}")

    out = io.BytesIO()
    side = 17 * mm - 6  # the page frame adds 6 points, so text and tables line up
    SimpleDocTemplate(out, pagesize=A4, leftMargin=side, rightMargin=side, topMargin=15 * mm, bottomMargin=17 * mm,
                      title=f"Incident {i['id']}", author="Faultline").build(story, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue()
