"""Pure-Python PDF 1.4 forensic report generator (no external dependencies)."""

from __future__ import annotations

import textwrap


PAGE_WIDTH = 612
PAGE_HEIGHT = 792
MARGIN_LEFT = 48
MARGIN_TOP = 54
MARGIN_BOTTOM = 48
LINE_HEIGHT = 13


def _pdf_escape(text: str) -> str:
    ascii_text = text.encode("latin-1", "replace").decode("latin-1")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_line(text: str, max_chars: int, indent: str = "") -> list[str]:
    clean = " ".join(str(text).splitlines()).strip()
    if not clean:
        return [""]
    wrapped = textwrap.wrap(
        clean,
        width=max_chars,
        break_long_words=True,
        break_on_hyphens=False,
    )
    if not wrapped:
        return [""]
    return [wrapped[0]] + [f"{indent}{part}" for part in wrapped[1:]]


def _build_report_lines(
    record: dict,
    events: list[dict],
    findings: list[dict],
    incidents: list[dict],
    validation_errors: list[str] | None = None,
) -> list[tuple[str, str]]:
    """Return a list of (style, text) tuples where style is 'title', 'h2', 'bold', or 'body'."""
    lines: list[tuple[str, str]] = []
    case_id = f"IR-{record['id']:04d}"

    lines.append(("title", f"Tracepoint Forensic Investigation Report - {case_id}"))
    lines.append(("body", f"Source file: {record['filename']}  |  Analyzed: {record['created_at']}"))
    lines.append(("body", f"Evidence SHA-256: {record.get('evidence_sha256') or 'unavailable'}"))
    lines.append(("body", ""))

    lines.append(("h2", "1. Executive Summary"))
    lines.append(
        (
            "body",
            f"Normalized events: {len(events)}  |  Rule findings: {len(findings)}  |  "
            f"Potential incidents: {len(incidents)}",
        )
    )
    if validation_errors:
        lines.append(("body", f"Skipped input rows: {len(validation_errors)}"))
    for chunk in _wrap_line(
        "Notice: Detection results are explainable rule-based indicators. Correlated incidents "
        "are inferred from matching username and source IP within 30 minutes of the group start "
        "and do not establish that a confirmed attack occurred.",
        92,
    ):
        lines.append(("body", chunk))
    lines.append(("body", ""))

    lines.append(("h2", "2. Reconstructed Incident Timelines"))
    if not incidents:
        lines.append(("body", "No events matched the current detection rules."))
    else:
        for incident in incidents:
            lines.append(
                (
                    "bold",
                    f"{incident.get('id', 'INC')} - {incident.get('severity', 'Low')} "
                    f"(Risk {incident.get('score', 0)}/100) | "
                    f"User: {incident.get('username', 'unknown')} | "
                    f"IP: {incident.get('source_ip', 'unknown')}",
                )
            )
            lines.append(
                ("body", f"Window: {incident.get('start', '')} to {incident.get('end', '')}")
            )
            score_explanation = incident.get("score_explanation", "")
            if score_explanation:
                for chunk in _wrap_line(f"Scoring: {score_explanation}", 90, "  "):
                    lines.append(("body", chunk))
            for chunk in _wrap_line(incident.get("inference", ""), 90, "  "):
                lines.append(("body", chunk))
            for event in incident.get("events", []):
                summary = f"- {event.get('timestamp', '')} [{event.get('source_ref', '')}] {event.get('event_type') or 'Event'}: {event.get('description') or event.get('status') or ''}"
                for chunk in _wrap_line(summary, 88, "    "):
                    lines.append(("body", chunk))
            recs = incident.get("recommendations") or []
            if recs:
                lines.append(("bold", "  Recommended actions:"))
                for rec in recs:
                    for chunk in _wrap_line(f"  * {rec}", 88, "    "):
                        lines.append(("body", chunk))
            lines.append(("body", ""))

    lines.append(("h2", "3. Detection Details"))
    if not findings:
        lines.append(("body", "No rule findings recorded."))
    else:
        for finding in findings:
            header = (
                f"[{finding.get('severity', 'Low')}] {str(finding.get('rule', '')).replace('_', ' ')} "
                f"({finding.get('source_ref', '')}, +{finding.get('score', 0)} pts)"
            )
            lines.append(("bold", header))
            for chunk in _wrap_line(f"  {finding.get('explanation', '')}", 90, "  "):
                lines.append(("body", chunk))
    lines.append(("body", ""))

    if validation_errors:
        lines.append(("h2", "4. Skipped Input Rows"))
        for err in validation_errors[:30]:
            for chunk in _wrap_line(f"- {err}", 90, "  "):
                lines.append(("body", chunk))
        if len(validation_errors) > 30:
            lines.append(("body", f"... and {len(validation_errors) - 30} additional skipped row(s)."))
        lines.append(("body", ""))

    lines.append(("h2", "Recommended Review Steps"))
    for step in (
        "1. Verify flagged entries against the original source system logs and timezone.",
        "2. Confirm whether the observed accounts and source IP addresses are authorized.",
        "3. Preserve original evidence files and validate SHA-256 digests before escalation.",
        "4. Document confirmed findings separately from inferred timeline relationships.",
    ):
        for chunk in _wrap_line(step, 92, "   "):
            lines.append(("body", chunk))

    return lines


def _paginate(lines: list[tuple[str, str]]) -> list[list[tuple[str, str, float]]]:
    pages: list[list[tuple[str, str, float]]] = []
    current: list[tuple[str, str, float]] = []
    y = PAGE_HEIGHT - MARGIN_TOP

    for style, text in lines:
        step = 20 if style == "title" else 17 if style == "h2" else LINE_HEIGHT
        if y - step < MARGIN_BOTTOM:
            pages.append(current)
            current = []
            y = PAGE_HEIGHT - MARGIN_TOP
        current.append((style, text, y))
        y -= step
    if current:
        pages.append(current)
    return pages


def generate_pdf_report(
    record: dict,
    events: list[dict],
    findings: list[dict],
    incidents: list[dict],
    validation_errors: list[str] | None = None,
) -> bytes:
    """Generate a valid multi-page PDF 1.4 byte stream for an investigation."""
    lines = _build_report_lines(record, events, findings, incidents, validation_errors)
    pages = _paginate(lines)

    # Object numbering:
    # 1 = Catalog, 2 = Pages, 3 = Font F1 (Helvetica), 4 = Font F2 (Helvetica-Bold)
    # Each page uses 2 objects: Page dict and Content stream.
    objects: list[bytes] = []
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")

    page_obj_ids = [5 + (idx * 2) for idx in range(len(pages))]
    kids = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(
        f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>\nendobj\n".encode("latin-1")
    )
    objects.append(
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
    )
    objects.append(
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n"
    )

    total_pages = len(pages)
    for idx, page_lines in enumerate(pages, start=1):
        commands = ["BT"]
        for style, text, y in page_lines:
            if style == "title":
                font, size = "/F2", 15
            elif style == "h2":
                font, size = "/F2", 12
            elif style == "bold":
                font, size = "/F2", 9.5
            else:
                font, size = "/F1", 9.5
            escaped = _pdf_escape(text)
            commands.append(f"{font} {size} Tf")
            commands.append(f"1 0 0 1 {MARGIN_LEFT} {y:.1f} Tm")
            commands.append(f"({escaped}) Tj")
        # Footer page number
        footer = _pdf_escape(f"Tracepoint Forensic Report  |  Page {idx} of {total_pages}")
        commands.append("/F1 8 Tf")
        commands.append(f"1 0 0 1 {MARGIN_LEFT} 26 Tm")
        commands.append(f"({footer}) Tj")
        commands.append("ET")

        stream_data = "\n".join(commands).encode("latin-1")
        page_id = 5 + ((idx - 1) * 2)
        content_id = page_id + 1
        objects.append(
            f"{page_id} 0 obj\n"
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
            f"/Contents {content_id} 0 R >>\nendobj\n".encode("latin-1")
        )
        objects.append(
            f"{content_id} 0 obj\n<< /Length {len(stream_data)} >>\nstream\n".encode("latin-1")
            + stream_data
            + b"\nendstream\nendobj\n"
        )

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)

    xref_start = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("latin-1"))
    out.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        out.extend(f"{offset:010d} 00000 n \n".encode("latin-1"))

    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_start}\n%%EOF\n".encode("latin-1")
    )
    return bytes(out)
