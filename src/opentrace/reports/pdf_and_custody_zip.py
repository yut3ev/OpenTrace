"""Official TLP-marked PDF Executive Dossier and Chain-of-Custody Evidence ZIP Exporter."""

from __future__ import annotations

import hashlib
import hmac
import html
import io
import json
import os
import zipfile
from datetime import UTC, datetime
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from reportlab.lib import colors  # type: ignore[import-untyped]
from reportlab.lib.pagesizes import A4  # type: ignore[import-untyped]
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet  # type: ignore[import-untyped]
from reportlab.lib.units import mm  # type: ignore[import-untyped]
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle  # type: ignore[import-untyped]

from opentrace.config import get_settings
from opentrace.core.correlation import (
    build_edges,
    export_graph_json,
    export_graphml,
    extract_entities,
)
from opentrace.reports.csv_report import export_csv
from opentrace.reports.html_report import export_html

TLP_LEVELS: dict[str, dict[str, Any]] = {
    "WHITE": {
        "label": "TLP:WHITE",
        "bg_hex": "#e2e8f0",
        "fg_hex": "#0f172a",
        "color": colors.HexColor("#e2e8f0"),
        "text_color": colors.HexColor("#0f172a"),
        "notice": "Disclosure is not limited, subject to standard copyright and attribution.",
    },
    "CLEAR": {
        "label": "TLP:CLEAR",
        "bg_hex": "#e2e8f0",
        "fg_hex": "#0f172a",
        "color": colors.HexColor("#e2e8f0"),
        "text_color": colors.HexColor("#0f172a"),
        "notice": "Disclosure is not limited, subject to standard copyright and attribution.",
    },
    "GREEN": {
        "label": "TLP:GREEN",
        "bg_hex": "#15803d",
        "fg_hex": "#ffffff",
        "color": colors.HexColor("#15803d"),
        "text_color": colors.white,
        "notice": "Limited disclosure: recipients may share within their peer community/organization.",
    },
    "AMBER": {
        "label": "TLP:AMBER",
        "bg_hex": "#d97706",
        "fg_hex": "#ffffff",
        "color": colors.HexColor("#d97706"),
        "text_color": colors.white,
        "notice": "Limited disclosure: restricted to investigation participants on a need-to-know basis.",
    },
    "RED": {
        "label": "TLP:RED",
        "bg_hex": "#dc2626",
        "fg_hex": "#ffffff",
        "color": colors.HexColor("#dc2626"),
        "text_color": colors.white,
        "notice": "Personal / restricted eyes only: NOT for disclosure outside direct authorized recipients.",
    },
}


def normalize_tlp(tlp: str | None) -> str:
    """Normalize Traffic Light Protocol (TLP) marking safely."""
    cleaned = (tlp or "AMBER").strip().upper().replace("TLP:", "")
    return cleaned if cleaned in TLP_LEVELS else "AMBER"


def _p(text: Any, style: ParagraphStyle) -> Paragraph:
    return Paragraph(xml_escape(str(text or "—")), style)


def _extract_target_label(record: dict[str, Any]) -> str:
    req = record.get("request") or {}
    for k in ("username", "email", "phone", "name", "web", "ip", "query"):
        if req.get(k):
            return f"{k.upper()}: {req[k]}"
    return str(record.get("id") or "Investigation")


def export_pdf(record: dict[str, Any], *, tlp: str = "AMBER") -> bytes:
    """Render an executive TLP-classified PDF OSINT dossier from an investigation record."""
    tlp_key = normalize_tlp(tlp)
    tlp_spec = TLP_LEVELS[tlp_key]
    inv_id = str(record.get("id") or "unknown")
    target_label = _extract_target_label(record)
    exported_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=22 * mm,
        bottomMargin=18 * mm,
        title=f"OpenTrace Executive Dossier — {inv_id} ({tlp_spec['label']})",
        author="OpenTrace OSINT Platform",
    )

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle(
        "OT_H1",
        parent=styles["Heading1"],
        fontSize=17,
        leading=21,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    h2 = ParagraphStyle(
        "OT_H2",
        parent=styles["Heading2"],
        fontSize=12,
        leading=16,
        textColor=colors.HexColor("#1e3a8a"),
        spaceBefore=12,
        spaceAfter=5,
    )
    body = ParagraphStyle(
        "OT_Body",
        parent=styles["BodyText"],
        fontSize=9,
        leading=12.5,
        textColor=colors.HexColor("#1e293b"),
    )
    cell_style = ParagraphStyle(
        "OT_Cell",
        parent=styles["BodyText"],
        fontSize=8,
        leading=10.5,
        textColor=colors.HexColor("#0f172a"),
    )
    muted = ParagraphStyle(
        "OT_Muted",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#475569"),
    )

    story: list[Any] = []
    story.append(Paragraph("OpenTrace OSINT Executive Dossier", h1))
    story.append(
        Paragraph(
            f"<b>Target:</b> {xml_escape(target_label)} &nbsp;|&nbsp; "
            f"<b>Investigation ID:</b> {xml_escape(inv_id)} &nbsp;|&nbsp; "
            f"<b>Status:</b> {xml_escape(str(record.get('status') or 'unknown').upper())}",
            body,
        )
    )
    story.append(
        Paragraph(
            f"<b>Classification:</b> {tlp_spec['label']} — {xml_escape(tlp_spec['notice'])}<br/>"
            f"<b>Created:</b> {xml_escape(str(record.get('created_at') or '—'))} &nbsp;|&nbsp; "
            f"<b>Exported:</b> {exported_at}",
            muted,
        )
    )
    story.append(Spacer(1, 8))

    # 1. Source Accounting Summary
    summary = record.get("summary") or {}
    metrics = summary.get("metrics") or {}
    by_status = summary.get("by_status") or {}
    story.append(Paragraph("1. Execution &amp; Evidence Accounting", h2))
    acct_rows = [
        [
            _p("Registered Modules", cell_style),
            _p("Eligible", cell_style),
            _p("Attempted", cell_style),
            _p("Findings (Found / Candidate)", cell_style),
            _p("Blocked / Errors", cell_style),
            _p("Duration", cell_style),
        ],
        [
            _p(metrics.get("registered", "—"), cell_style),
            _p(metrics.get("eligible", "—"), cell_style),
            _p(metrics.get("attempted", "—"), cell_style),
            _p(
                f"{by_status.get('found', 0)} found / {by_status.get('unknown', 0)} candidate",
                cell_style,
            ),
            _p(
                int(metrics.get("blocked", 0) or 0)
                + int(metrics.get("rate_limited", 0) or 0)
                + int(metrics.get("error", 0) or 0),
                cell_style,
            ),
            _p(f"{summary.get('duration_seconds', '—')}s", cell_style),
        ],
    ]
    acct_tbl = Table(acct_rows, colWidths=[28 * mm, 20 * mm, 22 * mm, 50 * mm, 32 * mm, 24 * mm])
    acct_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(acct_tbl)

    # Engine-specific rows if Sherlock / Maigret / Email Registration ran
    eng_lines: list[str] = []
    for key, label in (
        ("sherlock_execution", "Sherlock Engine"),
        ("maigret_execution", "Maigret Engine"),
        ("email_registration_execution", "Email Registration Engine"),
    ):
        rep = record.get(key)
        if isinstance(rep, dict):
            eng_lines.append(
                f"<b>{label}:</b> attempted={rep.get('attempted', 0)}, "
                f"found/registered={rep.get('found', rep.get('registered', 0))}, "
                f"inconclusive={rep.get('inconclusive', 0)}, "
                f"no_match/unregistered={rep.get('not_found', rep.get('unregistered', 0))}, "
                f"blocked/rate_limited={int(rep.get('blocked', 0) or rep.get('captcha_blocked', 0) or 0) + int(rep.get('rate_limited', 0) or 0)}"
            )
    if eng_lines:
        story.append(Spacer(1, 5))
        story.append(Paragraph("<br/>".join(eng_lines), muted))

    # 2. Unified Intelligence Profile & Behavioral Analytics
    up = record.get("unified_profile") or {}
    if isinstance(up, dict) and up:
        story.append(Paragraph("2. Unified Profile &amp; Behavioral Intelligence", h2))
        profile_facts: list[str] = []
        if up.get("primary_display_name"):
            profile_facts.append(
                f"<b>Primary Name:</b> {xml_escape(str(up['primary_display_name']))}"
            )
        if up.get("external_user_ids"):
            uids = ", ".join(
                f"{x.get('value')} ({x.get('source_platform')})"
                for x in up["external_user_ids"][:8]
            )
            profile_facts.append(f"<b>External User IDs:</b> {xml_escape(uids)}")
        if up.get("languages"):
            langs = ", ".join(
                f"{x.get('value')} ({x.get('source_platform')})" for x in up["languages"][:8]
            )
            profile_facts.append(f"<b>Observed Languages:</b> {xml_escape(langs)}")
        if up.get("countries"):
            ctrs = ", ".join(
                f"{x.get('value')} ({x.get('source_platform')})" for x in up["countries"][:8]
            )
            profile_facts.append(f"<b>Observed Countries:</b> {xml_escape(ctrs)}")
        if up.get("websites_and_social"):
            ws = ", ".join(str(x.get("value")) for x in up["websites_and_social"][:10])
            profile_facts.append(f"<b>Bio / Website Links:</b> {xml_escape(ws)}")
        beh = up.get("behavioral_analytics") or {}
        if isinstance(beh, dict) and beh.get("has_sufficient_data"):
            tz = beh.get("timezone_estimation") or {}
            profile_facts.append(
                f"<b>Behavioral Activity (UTC):</b> {beh.get('total_events', 0)} events · "
                f"Peak Hour={beh.get('peak_hour_utc')}:00 UTC · "
                f"Inferred Window={xml_escape(str(tz.get('utc_offset_label', '—')))} "
                f"(Sleep trough: {xml_escape(str(tz.get('sleep_trough_utc', '—')))}, confidence={xml_escape(str(tz.get('confidence', 'low')))})"
            )
        story.append(
            Paragraph(
                "<br/>".join(profile_facts) or "No enriched profile attributes recorded.", body
            )
        )

    # 3. Verified Findings & Accounts Table
    findings = [
        f
        for f in (record.get("findings") or [])
        if isinstance(f, dict) and f.get("status") in ("found", "info", "unknown")
    ]
    story.append(
        Paragraph(f"3. Actionable Findings &amp; Candidates ({len(findings)} shown up to 60)", h2)
    )
    if findings:
        f_rows = [
            [
                _p("Source / Platform", cell_style),
                _p("Status", cell_style),
                _p("Conf.", cell_style),
                _p("Title &amp; Evidence", cell_style),
                _p("URL", cell_style),
            ]
        ]
        for f in findings[:60]:
            url = f.get("profile_url") or f.get("public_evidence_url") or f.get("source_url") or "—"
            f_rows.append(
                [
                    _p(f.get("source_name") or f.get("module_id"), cell_style),
                    _p(f"{f.get('status')} ({f.get('verification_status', '—')})", cell_style),
                    _p(f.get("confidence", "—"), cell_style),
                    _p(f"{f.get('title', '')} — {str(f.get('evidence', ''))[:160]}", cell_style),
                    _p(str(url)[:95], cell_style),
                ]
            )
        f_tbl = Table(f_rows, colWidths=[32 * mm, 28 * mm, 16 * mm, 64 * mm, 36 * mm], repeatRows=1)
        f_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(f_tbl)
    else:
        story.append(
            Paragraph("No confirmed or candidate findings recorded in this investigation.", muted)
        )

    story.append(Spacer(1, 10))
    story.append(
        Paragraph(
            "<b>Analyst Note:</b> Automated OSINT hits represent public evidence collected at a point in time. "
            "Inferred attributes (such as circadian timezone estimation, domain classifications, and historical "
            "origin-IP hypotheses) are explicitly flagged as candidates requiring human corroboration.",
            muted,
        )
    )

    def _draw_tlp_chrome(canvas: Any, _doc: Any) -> None:
        canvas.saveState()
        w, h = A4
        # Top TLP classification bar
        canvas.setFillColor(tlp_spec["color"])
        canvas.rect(0, h - 11 * mm, w, 11 * mm, fill=1, stroke=0)
        canvas.setFillColor(tlp_spec["text_color"])
        canvas.setFont("Helvetica-Bold", 9)
        canvas.drawCentredString(
            w / 2.0, h - 7.3 * mm, f"{tlp_spec['label']}  |  OPENTRACE OFFICIAL OSINT DOSSIER"
        )

        # Bottom TLP + Chain-of-Custody page footer
        canvas.setFillColor(colors.HexColor("#f1f5f9"))
        canvas.rect(0, 0, w, 10 * mm, fill=1, stroke=0)
        canvas.setFillColor(colors.HexColor("#334155"))
        canvas.setFont("Helvetica", 7.5)
        canvas.drawString(
            16 * mm,
            3.5 * mm,
            f"{tlp_spec['label']} · Inv {inv_id[:16]} · Exported {exported_at}",
        )
        canvas.drawRightString(w - 16 * mm, 3.5 * mm, f"Page {canvas.getPageNumber()}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_draw_tlp_chrome, onLaterPages=_draw_tlp_chrome)
    return buf.getvalue()


def _sign_manifest_hmac(manifest_bytes: bytes) -> str:
    try:
        settings_obj = get_settings()
        secret = str(getattr(settings_obj, "secret_key", "") or "") or os.environ.get(
            "OPENTRACE_SECRET_KEY", ""
        )
    except Exception:
        secret = ""
    key = (secret or "opentrace-chain-of-custody-key").encode("utf-8")
    return hmac.new(key, manifest_bytes, hashlib.sha256).hexdigest()


def export_evidence_zip(
    record: dict[str, Any],
    *,
    tlp: str = "AMBER",
    warc_bytes: bytes = b"",
    custody_cert: dict[str, Any] | None = None,
) -> bytes:
    """Create a tamper-evident Chain-of-Custody Evidence ZIP package with MANIFEST.sha256."""
    tlp_key = normalize_tlp(tlp)
    tlp_spec = TLP_LEVELS[tlp_key]
    inv_id = str(record.get("id") or "unknown")
    exported_at = datetime.now(UTC).isoformat()

    pdf_bytes = export_pdf(record, tlp=tlp_key)

    html_raw = export_html(record)
    tlp_banner = (
        f'<div style="background:{tlp_spec["bg_hex"]};color:{tlp_spec["fg_hex"]};'
        f'padding:8px 16px;text-align:center;font-weight:700;font-family:monospace;letter-spacing:.08em;">'
        f"{html.escape(tlp_spec['label'])} — {html.escape(tlp_spec['notice'])}</div>"
    )
    html_tlp = (
        html_raw.replace("<body>", f"<body>\n{tlp_banner}", 1)
        if "<body>" in html_raw
        else f"{tlp_banner}\n{html_raw}"
    ).encode("utf-8")

    json_wrapped = json.dumps(
        {
            "classification": tlp_spec["label"],
            "exported_at_utc": exported_at,
            "investigation": record,
        },
        indent=2,
        default=str,
    ).encode("utf-8")

    csv_bytes = export_csv(record).encode("utf-8")

    findings = [f for f in (record.get("findings") or []) if isinstance(f, dict)]
    entities = extract_entities(findings)
    edges = build_edges(entities, findings)
    graph_json_bytes = export_graph_json(entities, edges).encode("utf-8")
    graphml_bytes = export_graphml(entities, edges).encode("utf-8")

    cert_payload = custody_cert or {
        "investigation_id": inv_id,
        "classification": tlp_spec["label"],
        "generated_at_utc": exported_at,
        "target": _extract_target_label(record),
        "evidence_hashes_count": sum(1 for f in findings if f.get("evidence_hash")),
        "evidence_hashes": [
            {
                "finding_id": f.get("id"),
                "source_name": f.get("source_name"),
                "evidence_hash": f.get("evidence_hash"),
                "observed_at": f.get("observed_at"),
            }
            for f in findings
            if f.get("evidence_hash")
        ],
    }
    cert_bytes = json.dumps(cert_payload, indent=2, default=str).encode("utf-8")

    bundle_files: list[tuple[str, bytes]] = [
        ("01_executive_dossier.pdf", pdf_bytes),
        ("02_executive_report.html", html_tlp),
        ("03_investigation_data.json", json_wrapped),
        ("04_findings_table.csv", csv_bytes),
        ("05_graph_entities.json", graph_json_bytes),
        ("05_graph_entities.graphml", graphml_bytes),
        ("06_custody_certificate.json", cert_bytes),
    ]
    if warc_bytes:
        bundle_files.append(("07_raw_capture.warc", warc_bytes))

    sha_lines: list[str] = []
    manifest_entries: list[dict[str, Any]] = []
    for fname, content in bundle_files:
        digest = hashlib.sha256(content).hexdigest()
        sha_lines.append(f"{digest}  {fname}")
        manifest_entries.append(
            {
                "filename": fname,
                "sha256": digest,
                "size_bytes": len(content),
                "captured_at_utc": exported_at,
            }
        )

    manifest_sha_bytes = ("\n".join(sha_lines) + "\n").encode("utf-8")
    hmac_hex = _sign_manifest_hmac(manifest_sha_bytes)
    manifest_json_bytes = json.dumps(
        {
            "investigation_id": inv_id,
            "tlp_classification": tlp_spec["label"],
            "exported_at_utc": exported_at,
            "files": manifest_entries,
            "manifest_sha256_hmac": hmac_hex,
        },
        indent=2,
    ).encode("utf-8")
    sig_bytes = f"HMAC-SHA256(MANIFEST.sha256)={hmac_hex}\nTLP={tlp_spec['label']}\nEXPORTED_AT={exported_at}\n".encode()

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname, content in bundle_files:
            zf.writestr(fname, content)
        zf.writestr("MANIFEST.sha256", manifest_sha_bytes)
        zf.writestr("MANIFEST.json", manifest_json_bytes)
        zf.writestr("MANIFEST.sig.hmac-sha256", sig_bytes)

    return zip_buf.getvalue()
