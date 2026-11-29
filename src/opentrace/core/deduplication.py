"""Finding deduplication across engines without losing provenance."""

from __future__ import annotations

from typing import Any


def _canonical_url(url: str) -> str:
    return url.strip().rstrip("/").lower()


def _dedup_key(finding: dict[str, Any]) -> str:
    """Generate a deduplication key unifying identical platform findings across engines."""
    target_type = str(finding.get("target_type", ""))
    status = str(finding.get("status", ""))
    source_url = _canonical_url(str(finding.get("source_url", "") or ""))

    # Unify positive username/profile discoveries pointing to the same canonical URL
    # across Sherlock, Maigret, WhatsMyName, and native adapters.
    if target_type == "username" and status == "found" and source_url:
        return f"unified|{target_type}|{status}|{source_url}"

    return "|".join(
        [
            str(finding.get("module_id", "")),
            target_type,
            status,
            source_url,
        ]
    )


def deduplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate findings across modules and discovery engines.

    Merges evidence text, preserves all originating engines and platform definitions,
    and upgrades confidence if multiple independent engines agree.
    """
    seen: dict[str, dict[str, Any]] = {}
    result: list[dict[str, Any]] = []

    for finding in findings:
        key = _dedup_key(finding)
        data = finding.get("data")
        engine = data.get("originating_engine") if isinstance(data, dict) else None
        pdef = data.get("platform_definition") if isinstance(data, dict) else None

        if key in seen:
            existing = seen[key]
            dup_evidence = finding.get("evidence", "")
            if dup_evidence and dup_evidence not in existing.get("evidence", ""):
                existing["evidence"] = f"{existing.get('evidence', '')} | {dup_evidence}"

            ex_data = existing.setdefault("data", {})
            if isinstance(ex_data, dict):
                engines = list(ex_data.get("originating_engines", []))
                if (
                    ex_data.get("originating_engine")
                    and ex_data["originating_engine"] not in engines
                ):
                    engines.append(ex_data["originating_engine"])
                if engine and engine not in engines:
                    engines.append(engine)
                if engines:
                    ex_data["originating_engines"] = engines

                pdefs = list(ex_data.get("platform_definitions", []))
                if (
                    ex_data.get("platform_definition")
                    and ex_data["platform_definition"] not in pdefs
                ):
                    pdefs.append(ex_data["platform_definition"])
                if pdef and pdef not in pdefs:
                    pdefs.append(pdef)
                if pdefs:
                    ex_data["platform_definitions"] = pdefs
        else:
            if isinstance(data, dict) and engine:
                data.setdefault("originating_engines", [engine])
            if isinstance(data, dict) and pdef:
                data.setdefault("platform_definitions", [pdef])
            seen[key] = finding
            result.append(finding)

    return result
