"""Render a portable snapshot of the evidence shown in the workspace."""

from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    LongTable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    TableStyle,
)


def generate_pdf_report(apk_record, analysis_data, privacy_data):
    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        title="Android APK analysis",
        leftMargin=42,
        rightMargin=42,
        topMargin=55,
        bottomMargin=45,
    )
    styles = getSampleStyleSheet()
    ink = colors.HexColor("#132f33")
    green = colors.HexColor("#116754")
    styles["Title"].alignment = 0
    styles["Title"].textColor = ink
    styles["Title"].fontSize = 20
    styles["Title"].leading = 23
    styles["Heading2"].textColor = green
    styles["Heading2"].fontSize = 13
    styles["Heading2"].spaceBefore = 15
    styles["BodyText"].textColor = ink
    styles["BodyText"].spaceBefore = 2
    story = []

    def paragraph(value, style="BodyText"):
        return Paragraph(escape(str(value if value is not None else "Unavailable")), styles[style])

    def evidence(title, values):
        story.append(paragraph(f"{title} ({len(values)})", "Heading2"))
        for value in values[:50] or ["None recorded."]:
            story.append(paragraph(value))
        if len(values) > 50:
            story.append(paragraph("First 50 shown. The workspace contains the full list."))

    def section(title, rows):
        if not rows:
            return
        story.append(paragraph(title, "Heading2"))
        cells = [[paragraph(key), paragraph(value)] for key, value in rows]
        table = LongTable(cells, colWidths=[135, document.width - 135], hAlign="LEFT", splitInRow=1)
        table.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    (
                        "ROWBACKGROUNDS",
                        (0, 0),
                        (-1, -1),
                        [colors.HexColor("#edf2ec"), colors.white],
                    ),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.extend([table, Spacer(1, 8)])

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(green)
        canvas.rect(0, letter[1] - 5, letter[0], 5, fill=1, stroke=0)
        canvas.setFont("Helvetica-Bold", 10)
        canvas.drawString(42, letter[1] - 33, "APK OBSERVATORY")
        canvas.drawRightString(letter[0] - 42, letter[1] - 33, f"SCAN  /  {apk_record.id}")
        canvas.setFillColor(ink)
        canvas.setFont("Helvetica", 9)
        canvas.drawString(42, 24, "APK Observatory  /  Static analysis")
        canvas.drawRightString(letter[0] - 42, 24, f"Page {doc.page}")
        canvas.restoreState()

    story.append(paragraph(apk_record.filename, "Title"))
    info = analysis_data["file_info"]
    assessment = apk_record.assessment
    verdict = LongTable(
        [[paragraph(apk_record.scan_type), paragraph(apk_record.label, "Heading2")]],
        colWidths=[160, document.width - 160],
    )
    verdict.setStyle(
        TableStyle(
            [
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, -1),
                    colors.HexColor("#fff0dd" if apk_record.prediction_value == 1 else "#edf2ef"),
                ),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 10),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    story.extend([verdict, Spacer(1, 8)])
    if apk_record.note:
        story.append(paragraph(apk_record.note))
    if assessment and assessment.get("context"):
        story.append(paragraph(assessment["context"]))
    if assessment and assessment.get("reasons"):
        section(
            "What influenced the result",
            [
                (
                    r["description"],
                    r["name"] + (" (" + ", ".join(r["origins"]) + ")" if r.get("origins") else ""),
                )
                for r in assessment["reasons"]
            ],
        )
    notes = analysis_data.get("review_findings", []) + analysis_data.get("inspection_notes", [])
    if notes:
        story.append(paragraph("Separate review findings", "Heading2"))
        story.extend(paragraph(note) for note in notes)
    cert = analysis_data.get("certificate") or {}
    section(
        "Analysis record",
        [
            ("Package", analysis_data["app_info"].get("package_name")),
            ("Version", analysis_data["app_info"].get("version_name")),
            ("Format", analysis_data.get("package_format", "APK")),
            ("Modules", ", ".join(analysis_data.get("modules", ["base"]))),
            ("Archive integrity", analysis_data.get("archive_integrity")),
            ("Signature", cert.get("verification")),
            ("SHA-256", info["sha256"]),
            ("File size", info["file_size"]),
            ("Analyzed (UTC)", info["analysis_time"]),
            ("Model", apk_record.model_name),
        ],
    )
    story.append(PageBreak())
    section(
        "Application",
        [(key.replace("_", " ").title(), value) for key, value in analysis_data["app_info"].items()]
        or [("Application metadata", "Unavailable")],
    )
    certificate = analysis_data.get("certificate") or {}
    section(
        "Signing certificate",
        [
            (key.replace("_", " ").title(), ", ".join(value) if isinstance(value, list) else value)
            for key, value in certificate.items()
        ]
        or [("Metadata", "Unavailable")],
    )
    coverage = analysis_data.get("coverage")
    if coverage:
        section(
            "Analysis coverage",
            [
                (
                    "DEX files",
                    f"{coverage['read']} of {coverage['total']} read in full"
                    if coverage["total"]
                    else "Manifest only",
                ),
                ("Classes", coverage["classes"]),
                ("Methods inspected", coverage["methods"]),
                ("Methods skipped", coverage["skipped"]),
                (
                    "Native libraries",
                    ", ".join(f"{abi} ({count})" for abi, count in coverage["native_abis"].items())
                    or "None recorded",
                ),
            ],
        )
    if privacy_data:
        story.extend([PageBreak(), paragraph("Privacy review", "Title")])
        story.append(paragraph(privacy_data["privacy_level"], "Heading2"))
        story.append(paragraph(privacy_data["summary"]))
        if not privacy_data["findings"]:
            story.append(
                paragraph("No sensitive permissions or API references matched the current rules.")
            )
        for finding in privacy_data["findings"]:
            rows = [("Evidence", finding["evidence"]), ("What it means", finding["explanation"])]
            for permission in finding["permissions"]:
                scope = permission["scope"]
                rows.append(("Permission", permission["name"] + (f" ({scope})" if scope else "")))
            rows.extend(("API reference", api + "()") for api in finding["apis"])
            if finding["origins"]:
                rows.append(("Caller namespaces", ", ".join(finding["origins"])))
            for site in finding["call_sites"][:5]:
                rows.append(
                    (
                        site["origin"],
                        f"{site['class_name']}.{site['method']} ({site['dex']}) calls {site['api']}",
                    )
                )
            if len(finding["call_sites"]) > 5:
                rows.append(("More callers", "See Explore for additional call sites."))
            for flow in finding["flows"]:
                rows.append(
                    (
                        flow["use"],
                        " to ".join(
                            [
                                flow["api"],
                                flow["class_name"] + "." + flow["method"],
                                *flow.get("via", []),
                                flow["destination"],
                            ]
                        ),
                    )
                )
            if finding["flows"]:
                rows.append(("Scope", privacy_data["flow_scope"]))
            rows.extend(("Review note", note) for note in finding["notes"])
            rows.append(("Review", finding["recommendation"]))
            section(f"{finding['title']} ({finding['sensitivity']})", rows)
        if privacy_data["patterns"]:
            section(
                "Behavioral observations",
                [
                    (item["title"], item["description"] + " " + ", ".join(item["evidence"]))
                    for item in privacy_data["patterns"]
                    if not item.get("path")
                ],
            )
        section(
            "SDK context", [(sdk["purpose"], sdk["name"]) for sdk in privacy_data["sdk_findings"]]
        )
        if privacy_data["sdk_findings"]:
            story.append(
                paragraph(
                    "Bundled SDKs may be inactive. The scan cannot determine whether they sent events."
                )
            )
        story.append(paragraph(privacy_data["network"]["description"]))
        if privacy_data["limitations"]:
            story.append(paragraph("Coverage limits", "Heading2"))
            story.extend(paragraph(note) for note in privacy_data["limitations"])
        story.append(PageBreak())
    if "url_origins" in analysis_data:
        story.append(paragraph("Static inventory", "Heading2"))
        story.append(
            paragraph(
                "Network references come from embedded strings. No connections were made to these addresses."
            )
        )
        for key, title in (
            ("url_origins", "URL origins"),
            ("domains", "Domains"),
            ("ip_addresses", "IP addresses"),
            ("sdks", "SDK signatures"),
            ("native_libraries", "Native libraries"),
        ):
            if analysis_data.get(key):
                evidence(title, analysis_data[key])
    if assessment:
        evidence("API calls", assessment["api_references"])
    for key, title in (
        ("permissions", "Declared permissions"),
        ("activities", "Activities"),
        ("services", "Services"),
        ("receivers", "Receivers"),
        ("providers", "Providers"),
        ("intents", "Intent actions"),
        ("hardware", "Declared hardware features"),
    ):
        evidence(title, analysis_data.get(key) or [])
    document.build(story, onFirstPage=footer, onLaterPages=footer)
    buffer.seek(0)
    return buffer
