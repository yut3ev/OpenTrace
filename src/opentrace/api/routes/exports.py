"""Investigation report export endpoints with user ownership isolation."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Response

from opentrace.api.dependencies import get_export_user, get_storage
from opentrace.core.errors import ExportError, InvestigationNotFoundError
from opentrace.reports.csv_report import export_csv
from opentrace.reports.html_report import export_html
from opentrace.reports.json_report import export_json
from opentrace.storage.interface import StorageBackend

router = APIRouter(prefix="/investigations", tags=["exports"])


@router.get("/{investigation_id}/export")
async def export_investigation(
    investigation_id: str,
    storage: Annotated[StorageBackend, Depends(get_storage)],
    format: Annotated[
        str,
        Query(
            pattern="^(json|csv|html|pdf|evidence_zip|warc|custody|stix|misp|graphml|graph_json)$"
        ),
    ] = "json",
    tlp: Annotated[
        str,
        Query(pattern="^(WHITE|CLEAR|GREEN|AMBER|RED|white|clear|green|amber|red)$"),
    ] = "AMBER",
    lang: Annotated[
        str,
        Query(pattern="^(en|ar)$"),
    ] = "en",
    user: Annotated[dict[str, Any] | None, Depends(get_export_user)] = None,
) -> Response:
    """Export investigation findings as JSON, CSV, HTML, WARC, Custody, STIX 2.1, or MISP."""
    user_id = user["id"] if user else None
    record = await storage.get_investigation(investigation_id, user_id=user_id)
    if not record:
        raise InvestigationNotFoundError(investigation_id)

    fmt = format.lower()
    if fmt == "json":
        content = export_json(record)
        media_type = "application/json"
        filename = f"opentrace-{investigation_id}.json"
    elif fmt == "csv":
        content = export_csv(record)
        media_type = "text/csv; charset=utf-8"
        filename = f"opentrace-{investigation_id}.csv"
    elif fmt == "html":
        content = export_html(record, lang=lang)
        media_type = "text/html; charset=utf-8"
        filename = f"opentrace-{investigation_id}.html"
    elif fmt == "pdf":
        from opentrace.reports.pdf_and_custody_zip import export_pdf, normalize_tlp

        tlp_norm = normalize_tlp(tlp)
        pdf_bytes = export_pdf(record, tlp=tlp_norm)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="opentrace-{investigation_id}-TLP-{tlp_norm}.pdf"'
            },
        )
    elif fmt == "evidence_zip":
        from opentrace.core.evidence_vault import get_evidence_vault
        from opentrace.reports.pdf_and_custody_zip import export_evidence_zip, normalize_tlp

        tlp_norm = normalize_tlp(tlp)
        vault = get_evidence_vault()
        warc_bytes = b""
        custody_cert = None
        try:
            warc_bytes = vault.export_warc(investigation_id)
        except Exception:
            warc_bytes = b""
        try:
            custody_cert = vault.export_custody_certificate(investigation_id)
        except Exception:
            custody_cert = None
        zip_bytes = export_evidence_zip(
            record,
            tlp=tlp_norm,
            warc_bytes=warc_bytes,
            custody_cert=custody_cert,
        )
        return Response(
            content=zip_bytes,
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="opentrace-{investigation_id}-evidence-TLP-{tlp_norm}.zip"'
            },
        )
    elif fmt == "warc":
        from opentrace.core.evidence_vault import get_evidence_vault

        vault = get_evidence_vault()
        warc_bytes = vault.export_warc(investigation_id)
        return Response(
            content=warc_bytes,
            media_type="application/warc",
            headers={
                "Content-Disposition": f'attachment; filename="opentrace-{investigation_id}.warc"'
            },
        )
    elif fmt == "custody":
        import json

        from opentrace.core.evidence_vault import get_evidence_vault

        vault = get_evidence_vault()
        cert = vault.export_custody_certificate(investigation_id)
        return Response(
            content=json.dumps(cert, indent=2),
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="opentrace-{investigation_id}-custody.json"'
            },
        )
    elif fmt == "stix":
        import json

        from opentrace.core.cti import ThreatIntelEngine

        engine = ThreatIntelEngine()
        target_val = (
            record.get("request", {}).get("username")
            or record.get("request", {}).get("query")
            or "target"
        )
        bundle = engine.export_stix21_bundle(
            investigation_id, target_val, record.get("findings", [])
        )
        return Response(
            content=json.dumps(bundle, indent=2),
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="opentrace-{investigation_id}.stix.json"'
            },
        )
    elif fmt == "misp":
        import json

        from opentrace.core.cti import ThreatIntelEngine

        engine = ThreatIntelEngine()
        target_val = (
            record.get("request", {}).get("username")
            or record.get("request", {}).get("query")
            or "target"
        )
        misp_obj = engine.export_misp_event(
            investigation_id, target_val, record.get("findings", [])
        )
        return Response(
            content=json.dumps(misp_obj, indent=2),
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="opentrace-{investigation_id}.misp.json"'
            },
        )
    elif fmt == "graphml":
        from opentrace.core.correlation import build_edges, export_graphml, extract_entities

        findings = record.get("findings", [])
        entities = extract_entities(findings)
        edges = build_edges(entities, findings)
        graphml_content = export_graphml(entities, edges)
        return Response(
            content=graphml_content,
            media_type="application/xml; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="opentrace-{investigation_id}.graphml"'
            },
        )
    elif fmt == "graph_json":
        from opentrace.core.correlation import build_edges, export_graph_json, extract_entities

        findings = record.get("findings", [])
        entities = extract_entities(findings)
        edges = build_edges(entities, findings)
        graph_json_content = export_graph_json(entities, edges)
        return Response(
            content=graph_json_content,
            media_type="application/json; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="opentrace-{investigation_id}.graph.json"'
            },
        )
    else:
        raise ExportError(f"Unsupported export format '{format}'")

    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
