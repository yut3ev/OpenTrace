"""Executive-grade interactive standalone HTML dossier exporter with XSS protection, tabbed navigation & live search."""

from __future__ import annotations

import html
import json
from datetime import datetime
from typing import Any


def _safe_str(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, datetime):
        return html.escape(val.isoformat())
    return html.escape(str(val))


def _safe_href(raw: Any) -> str:
    s = str(raw or "").strip()
    if s.startswith(("http://", "https://")):
        return html.escape(s, quote=True)
    return ""


def _fmt_date(raw: Any) -> str:
    if not raw:
        return "—"
    if isinstance(raw, datetime):
        return html.escape(raw.strftime("%Y-%m-%d %H:%M UTC"))
    s = str(raw).strip()
    if "T" in s and len(s) >= 16:
        return html.escape(s[:16].replace("T", " ") + " UTC")
    return html.escape(s[:32])


def _extract_target_label(request_data: dict[str, Any], inv_id: str) -> str:
    for key in ("username", "email", "phone", "name", "web", "ip", "query"):
        val = request_data.get(key)
        if val:
            return str(val)
    return inv_id


def _render_compact_data_chips(data_payload: Any) -> str:
    """Render concise key-value chips for scalar fields so analysts don't have to read raw JSON walls."""
    if not isinstance(data_payload, dict):
        return ""
    chips: list[str] = []
    skip_keys = {"raw", "html", "headers", "body", "avatar_url", "profile_url"}
    for key, val in data_payload.items():
        if key in skip_keys or val is None or val == "" or isinstance(val, (dict, list)):
            continue
        s_val = str(val).strip()
        if not s_val or len(s_val) > 90:
            continue
        chips.append(
            f'<span class="kv-chip"><span class="k">{_safe_str(key)}</span>'
            f'<span class="v">{_safe_str(s_val)}</span></span>'
        )
        if len(chips) >= 5:
            break
    if not chips:
        return ""
    return f'<div class="chip-row">{"".join(chips)}</div>'


def export_html(investigation: dict[str, Any], *, lang: str = "en") -> str:
    """Generate a secure, self-contained, interactive executive HTML dossier of an investigation."""
    html_lang = "ar" if str(lang).lower() == "ar" else "en"
    html_dir = "rtl" if html_lang == "ar" else "ltr"
    inv_id = _safe_str(investigation.get("id"))
    status = _safe_str(investigation.get("status"))
    created_at = _fmt_date(investigation.get("created_at"))
    completed_at = (
        _fmt_date(investigation.get("completed_at"))
        if investigation.get("completed_at")
        else "In progress"
    )
    request_data = investigation.get("request") or {}
    target_label = _safe_str(
        _extract_target_label(request_data, str(investigation.get("id") or ""))
    )
    findings: list[dict[str, Any]] = investigation.get("findings") or []
    entities: list[dict[str, Any]] = investigation.get("entities") or []
    edges: list[dict[str, Any]] = investigation.get("edges") or []
    profiles: list[dict[str, Any]] = investigation.get("profiles") or []
    warnings: list[str] = investigation.get("warnings") or []
    summary: dict[str, Any] = investigation.get("summary") or {}
    unified: dict[str, Any] = investigation.get("unified_profile") or {}

    found_findings = [f for f in findings if str(f.get("status")) in ("found", "info")]
    review_findings = [f for f in findings if str(f.get("status")) == "unknown"]
    error_findings = [f for f in findings if str(f.get("status")) == "error"]
    not_found_findings = [f for f in findings if str(f.get("status")) == "not_found"]

    # Aggregate extracted intelligence (only real historical timeline events, never scan-time first_observed noise)
    accounts: list[dict[str, Any]] = list(unified.get("accounts") or [])
    timeline: list[dict[str, Any]] = [
        ev
        for ev in (unified.get("timeline") or [])
        if isinstance(ev, dict)
        and str(ev.get("event_type") or "") != "first_observed"
        and not str(ev.get("description") or "").startswith("Profile discovered on ")
    ]
    media_items: list[dict[str, Any]] = list(unified.get("media") or [])
    correlations: list[dict[str, Any]] = list(unified.get("cross_platform_correlations") or [])

    discovered_emails: list[dict[str, str]] = []
    seen_emails: set[str] = set()
    discovered_phones: list[dict[str, str]] = []
    seen_phones: set[str] = set()
    discovered_keys: list[dict[str, str]] = []
    seen_keys: set[str] = set()
    breach_hits: list[dict[str, str]] = []

    def _add_email(val: Any, src: str) -> None:
        if not val or not isinstance(val, str) or "@" not in val:
            return
        k = val.strip().lower()
        if k not in seen_emails:
            seen_emails.add(k)
            discovered_emails.append({"email": val.strip(), "source": src})

    for acc in accounts:
        for em in acc.get("public_emails") or []:
            if isinstance(em, dict):
                _add_email(em.get("email"), str(acc.get("platform") or "Account"))
            elif isinstance(em, str):
                _add_email(em, str(acc.get("platform") or "Account"))
        for k in acc.get("cryptographic_keys") or []:
            k_str = json.dumps(k) if isinstance(k, dict) else str(k)
            if k_str and k_str not in seen_keys:
                seen_keys.add(k_str)
                discovered_keys.append(
                    {
                        "key": k_str[:120],
                        "source": str(acc.get("platform") or "Account"),
                    }
                )

    seen_media_urls: set[str] = {str(m.get("url") or "") for m in media_items if m.get("url")}
    for f in found_findings:
        src = str(f.get("source_name") or "Source")
        raw_d = f.get("data")
        d: dict[str, Any] = raw_d if isinstance(raw_d, dict) else {}
        _add_email(d.get("email"), src)
        _add_email(d.get("proton_email"), src)
        for em in d.get("commit_emails") or []:
            if isinstance(em, dict):
                _add_email(em.get("email"), src)
            elif isinstance(em, str):
                _add_email(em, src)
        for ph_key in ("phone", "e164", "international"):
            pv = d.get(ph_key)
            if pv and isinstance(pv, str) and pv not in seen_phones:
                seen_phones.add(pv)
                discovered_phones.append({"phone": pv, "source": src})
        if d.get("fingerprint"):
            fp = str(d["fingerprint"])
            if fp not in seen_keys:
                seen_keys.add(fp)
                discovered_keys.append({"key": f"PGP {fp}", "source": src})
        if d.get("avatar_url") and str(d["avatar_url"]) not in seen_media_urls:
            seen_media_urls.add(str(d["avatar_url"]))
            media_items.append(
                {
                    "url": str(d["avatar_url"]),
                    "source_platform": src,
                    "source_url": f.get("source_url") or "",
                }
            )
        if "breach" in str(f.get("module_id") or "").lower() or "leak" in src.lower():
            breach_hits.append(
                {
                    "source": src,
                    "title": str(f.get("title") or ""),
                    "evidence": str(f.get("evidence") or ""),
                }
            )

    # Fallback account cards from found_findings when unified_profile.accounts is empty
    if not accounts:
        for f in found_findings:
            raw_d = f.get("data")
            d = raw_d if isinstance(raw_d, dict) else {}
            accounts.append(
                {
                    "platform": f.get("source_name") or "Unknown",
                    "username": d.get("username") or f.get("matched_identifier") or "",
                    "display_name": d.get("display_name") or d.get("name") or "",
                    "profile_url": f.get("profile_url") or f.get("source_url") or "",
                    "avatar_url": d.get("avatar_url") or "",
                    "bio": d.get("bio") or "",
                    "location": d.get("location") or "",
                    "created_at": d.get("created_at") or d.get("created_utc") or "",
                    "first_observed_at": f.get("observed_at") or "",
                    "followers_count": d.get("followers") or d.get("followers_count"),
                    "public_repos_count": d.get("public_repos") or d.get("public_repos_count"),
                }
            )

    primary_name = _safe_str(unified.get("primary_display_name") or target_label)
    canonical_avatar = _safe_href(
        unified.get("canonical_avatar_url") or (media_items[0]["url"] if media_items else "")
    )
    bios = unified.get("biographies") or []
    locations = unified.get("locations") or []
    websites = unified.get("websites_and_social") or []

    status_colors = {
        "found": "#4ade80",
        "info": "#38bdf8",
        "unknown": "#f5a524",
        "error": "#f87171",
        "not_found": "#64748b",
    }

    def _render_finding_row(f: dict[str, Any]) -> str:
        f_status = str(f.get("status", "unknown")).lower()
        f_conf = str(f.get("confidence") or "none").lower()
        color = status_colors.get(f_status, "#64748b")
        href = _safe_href(f.get("profile_url") or f.get("source_url"))
        url_link = (
            f'<a href="{href}" target="_blank" rel="noopener noreferrer">Open source ↗</a>'
            if href
            else '<span class="muted">—</span>'
        )
        data_payload = f.get("data")
        chips_html = _render_compact_data_chips(data_payload)
        data_preview = ""
        if data_payload:
            json_str = html.escape(json.dumps(data_payload, indent=2, default=str))
            data_preview = f"<details><summary>Raw JSON</summary><pre>{json_str}</pre></details>"
        return f"""
        <tr class="searchable-item finding-row" data-status="{html.escape(f_status)}" data-confidence="{html.escape(f_conf)}">
            <td><span class="badge" style="border-color:{color};color:{color};">{html.escape(f_status.upper())}</span></td>
            <td><strong>{_safe_str(f.get("title") or f.get("source_name"))}</strong><br><small class="muted mono">{_safe_str(f.get("module_id"))}</small></td>
            <td><div class="ev-text">{_safe_str(f.get("evidence") or f.get("summary"))}</div>{chips_html}{data_preview}</td>
            <td><strong>{_safe_str(f.get("source_name"))}</strong><br><small>{url_link}</small></td>
            <td><span class="badge conf-{html.escape(f_conf)}">{_safe_str(f.get("confidence") or "—")}</span></td>
            <td><small class="mono muted">{_fmt_date(f.get("observed_at"))}</small></td>
        </tr>
        """

    found_rows_html = "".join(_render_finding_row(f) for f in found_findings)
    other_rows_html = "".join(_render_finding_row(f) for f in (review_findings + error_findings))

    accounts_cards = []
    for acc in accounts:
        av = _safe_href(acc.get("avatar_url"))
        av_html = (
            f'<img class="av" src="{av}" alt="" onerror="this.style.display=\'none\'">'
            if av
            else '<div class="av av-ph">ID</div>'
        )
        p_href = _safe_href(acc.get("profile_url"))
        p_link = (
            f'<a href="{p_href}" target="_blank" rel="noopener noreferrer">{_safe_str(acc.get("profile_url"))}</a>'
            if p_href
            else '<span class="muted">No public URL</span>'
        )
        stats_bits = []
        if acc.get("followers_count") is not None:
            stats_bits.append(f"{_safe_str(acc.get('followers_count'))} followers")
        if acc.get("public_repos_count") is not None:
            stats_bits.append(f"{_safe_str(acc.get('public_repos_count'))} repos")
        stats_line = (
            f'<div class="muted small">{" · ".join(stats_bits)}</div>' if stats_bits else ""
        )
        bio_line = f'<div class="bio">{_safe_str(acc.get("bio"))}</div>' if acc.get("bio") else ""
        accounts_cards.append(f"""
        <div class="acc-card searchable-item">
            <div class="acc-top">
                {av_html}
                <div class="acc-meta">
                    <div class="acc-head">
                        <span class="badge ac">{_safe_str(acc.get("platform"))}</span>
                        <strong>{_safe_str(acc.get("display_name") or acc.get("username") or target_label)}</strong>
                    </div>
                    <div class="mono small muted">@{_safe_str(acc.get("username") or "—")}</div>
                </div>
            </div>
            {bio_line}
            {stats_line}
            <div class="acc-dates mono small">
                <span>Created: <b>{_fmt_date(acc.get("created_at"))}</b></span>
                <span>Observed: <b>{_fmt_date(acc.get("first_observed_at"))}</b></span>
            </div>
            <div class="acc-link small">{p_link}</div>
        </div>
        """)

    media_cards = []
    for m in media_items[:24]:
        m_url = _safe_href(m.get("url"))
        if not m_url:
            continue
        m_src = _safe_href(m.get("source_url")) or m_url
        enc_u = html.escape(str(m.get("url") or ""), quote=True)
        media_cards.append(f"""
        <div class="media-card searchable-item">
            <a href="{m_src}" target="_blank" rel="noopener noreferrer">
                <img src="{m_url}" alt="{_safe_str(m.get("source_platform") or "media")}" onerror="this.parentElement.parentElement.style.display='none'">
            </a>
            <span>{_safe_str(m.get("source_platform") or "Profile Photo")}</span>
            <div class="media-links">
                <a class="badge" href="https://lens.google.com/uploadbyurl?url={enc_u}" target="_blank" rel="noopener noreferrer">Lens</a>
                <a class="badge" href="https://yandex.com/images/search?rpt=imageview&amp;url={enc_u}" target="_blank" rel="noopener noreferrer">Yandex</a>
                <a class="badge" href="https://tineye.com/search?url={enc_u}" target="_blank" rel="noopener noreferrer">TinEye</a>
            </div>
        </div>
        """)

    timeline_rows = []
    for ev in sorted(timeline, key=lambda x: str(x.get("timestamp") or "")):
        kind = str(ev.get("timestamp_kind") or "first_observed")
        is_real = kind in ("actual_creation", "source_timestamp")
        tag_cls = "ok" if is_real else "muted-tag"
        timeline_rows.append(f"""
        <div class="tl-item searchable-item">
            <div class="tl-dot {"real" if is_real else ""}"></div>
            <div class="tl-body">
                <div class="tl-meta">
                    <span class="mono">{_fmt_date(ev.get("timestamp"))}</span>
                    <span class="badge {tag_cls}">{_safe_str(ev.get("event_type") or kind)}</span>
                    <span class="badge">{_safe_str(ev.get("platform"))}</span>
                </div>
                <div>{_safe_str(ev.get("description"))}</div>
            </div>
        </div>
        """)

    entities_rows = "".join(
        f"<tr class='searchable-item'><td><code>{_safe_str(e.get('id'))}</code></td><td><span class='badge'>{_safe_str(e.get('type'))}</span></td><td>{_safe_str(e.get('value'))}</td><td>{_safe_str(e.get('display_label'))}</td></tr>"
        for e in entities
    )
    edges_rows = "".join(
        f"<tr class='searchable-item'><td><code>{_safe_str(edge.get('source_entity_id'))}</code></td><td><strong>{_safe_str(edge.get('relation'))}</strong> ({_safe_str(edge.get('label'))})</td><td><code>{_safe_str(edge.get('dest_entity_id'))}</code></td><td>{_safe_str(edge.get('basis'))}</td><td><span class='badge'>{_safe_str(edge.get('confidence'))}</span></td></tr>"
        for edge in edges
    )
    profiles_rows = "".join(
        f"<tr class='searchable-item'><td><code>{_safe_str(p.get('profile_id'))}</code></td><td><span class='badge ac'>{_safe_str(p.get('platform') or 'Unknown')}</span></td><td>{_safe_str(p.get('username') or 'Not exposed')}</td><td>{_safe_str(p.get('display_name') or 'Not exposed')}</td><td>{_safe_str(p.get('profile_url') or 'Not exposed')}</td><td><small>{', '.join(_safe_str(c) for c in p.get('capabilities_declared', [])) or 'None'}</small></td></tr>"
        for p in profiles
    )

    warnings_html = ""
    if warnings:
        items = "".join(f"<li>{_safe_str(w)}</li>" for w in warnings)
        warnings_html = f'<section class="card warn-card"><h2>Operational Warnings &amp; Limitations</h2><ul>{items}</ul></section>'

    email_pills = "".join(
        f'<div class="kv-pill searchable-item" data-copy="{_safe_str(e["email"])}"><span class="badge ac">Email</span><b class="mono">{_safe_str(e["email"])}</b><span class="muted small">{_safe_str(e["source"])}</span></div>'
        for e in discovered_emails
    )
    phone_pills = "".join(
        f'<div class="kv-pill searchable-item" data-copy="{_safe_str(p["phone"])}"><span class="badge ok">Phone</span><b class="mono">{_safe_str(p["phone"])}</b><span class="muted small">{_safe_str(p["source"])}</span></div>'
        for p in discovered_phones
    )
    key_pills = "".join(
        f'<div class="kv-pill searchable-item" data-copy="{_safe_str(k["key"])}"><span class="badge vi">Key</span><b class="mono">{_safe_str(k["key"])}</b><span class="muted small">{_safe_str(k["source"])}</span></div>'
        for k in discovered_keys
    )
    breach_pills = "".join(
        f'<div class="kv-pill warn searchable-item"><span class="badge" style="border-color:var(--warn);color:var(--warn)">Exposure</span><b class="mono">{_safe_str(b["source"])}: {_safe_str(b["title"])}</b><span class="muted small">{_safe_str(b["evidence"])}</span></div>'
        for b in breach_hits
    )

    corr_rows = "".join(
        f'<div class="corr-item searchable-item"><span class="badge vi">{_safe_str(c.get("relationship_type") or c.get("type") or "correlation")}</span> <strong>{_safe_str(c.get("source_a") or c.get("platform_a"))}</strong> &harr; <strong>{_safe_str(c.get("source_b") or c.get("platform_b"))}</strong> <span class="muted small">({_safe_str(c.get("basis") or "shared attribute")})</span></div>'
        for c in correlations
    )

    raw_ge = investigation.get("graph_edits")
    graph_edits: dict[str, Any] = raw_ge if isinstance(raw_ge, dict) else {}
    custom_nodes = graph_edits.get("customNodes") or []
    custom_links = graph_edits.get("customLinks") or []
    custom_node_rows = "".join(
        f"<tr class='searchable-item'><td><span class='badge ac'>{_safe_str(cn.get('kind') or 'Custom')}</span></td><td><strong>{_safe_str(cn.get('label'))}</strong></td><td>{_safe_str(cn.get('notes') or '—')}</td></tr>"
        for cn in custom_nodes
    )
    custom_link_rows = "".join(
        f"<tr class='searchable-item'><td><code>{_safe_str(cl.get('sourceId'))}</code></td><td><strong>{_safe_str(cl.get('relation') or 'linked_to')}</strong></td><td><code>{_safe_str(cl.get('targetId'))}</code></td></tr>"
        for cl in custom_links
    )

    raw_metrics = summary.get("metrics")
    metrics: dict[str, Any] = raw_metrics if isinstance(raw_metrics, dict) else {}
    total_checked = metrics.get("attempted", len(findings))

    hero_av = (
        f'<img class="hero-av" src="{canonical_avatar}" alt="" onerror="this.style.display=\'none\'">'
        if canonical_avatar
        else '<div class="hero-av hero-av-ph">OT</div>'
    )

    bio_summary = " · ".join(_safe_str(b.get("value")) for b in bios[:3]) if bios else "—"
    loc_summary = (
        ", ".join(_safe_str(loc.get("value")) for loc in locations[:3]) if locations else "—"
    )
    web_summary = ", ".join(_safe_str(w.get("value")) for w in websites[:4]) if websites else "—"

    artifacts_total = (
        len(discovered_emails) + len(discovered_phones) + len(discovered_keys) + len(breach_hits)
    )
    corr_total = len(correlations) + len(edges) + len(entities) + len(profiles)

    return f"""<!DOCTYPE html>
<html lang="{html_lang}" dir="{html_dir}" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>OpenTrace OSINT Dossier — {target_label}</title>
<style>
  :root {{
    --bg: #070b10;
    --bg-grad: radial-gradient(ellipse 80% 50% at 50% 0%, rgba(45, 212, 191, 0.08), transparent 60%);
    --panel: #0e141d;
    --panel2: #121a26;
    --line: rgba(148, 163, 184, 0.16);
    --ink: #eef2f7;
    --muted: #94a3b8;
    --ac: #2dd4bf;
    --ok: #4ade80;
    --warn: #f5a524;
    --bad: #f87171;
    --vi: #a78bfa;
    --code-bg: #06090e;
  }}
  [data-theme="light"] {{
    --bg: #f1f5f9;
    --bg-grad: none;
    --panel: #ffffff;
    --panel2: #f8fafc;
    --line: rgba(15, 23, 42, 0.12);
    --ink: #0f172a;
    --muted: #475569;
    --ac: #0d9488;
    --ok: #16a34a;
    --warn: #d97706;
    --bad: #dc2626;
    --vi: #7c3aed;
    --code-bg: #f1f5f9;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg-grad), var(--bg);
    color: var(--ink);
    font: 14px/1.55 Inter, "Segoe UI", system-ui, -apple-system, sans-serif;
  }}
  .mono {{ font-family: "JetBrains Mono", Consolas, monospace; }}
  .small {{ font-size: 12px; }}
  .muted {{ color: var(--muted); }}
  a {{ color: var(--ac); text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}

  .shell {{
    display: grid;
    grid-template-columns: 250px minmax(0, 1fr);
    min-height: 100vh;
  }}
  .sidebar {{
    position: sticky;
    top: 0;
    height: 100vh;
    overflow-y: auto;
    background: var(--panel);
    border-right: 1px solid var(--line);
    padding: 20px 14px;
    display: flex;
    flex-direction: column;
    gap: 18px;
  }}
  .sb-brand {{
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 0 6px 14px;
    border-bottom: 1px solid var(--line);
  }}
  .sb-brand b {{ display: block; font-size: 14px; letter-spacing: 0.02em; }}
  .sb-brand small {{ font-size: 10px; letter-spacing: 0.14em; text-transform: uppercase; color: var(--ac); font-weight: 700; }}
  .nav-list {{ display: grid; gap: 4px; }}
  .nav-btn {{
    width: 100%;
    text-align: left;
    background: transparent;
    border: 1px solid transparent;
    color: var(--muted);
    padding: 10px 12px;
    border-radius: 9px;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font: 600 13px/1.2 inherit;
    transition: all 0.15s ease;
  }}
  .nav-btn:hover {{ background: var(--panel2); color: var(--ink); }}
  .nav-btn.active {{
    background: rgba(45, 212, 191, 0.12);
    border-color: rgba(45, 212, 191, 0.35);
    color: var(--ink);
  }}
  .nav-count {{
    font: 600 11px/1 "JetBrains Mono", monospace;
    padding: 3px 7px;
    border-radius: 99px;
    background: var(--panel2);
    border: 1px solid var(--line);
    color: var(--muted);
  }}
  .nav-btn.active .nav-count {{ color: var(--ac); border-color: rgba(45, 212, 191, 0.4); }}
  .sb-meta {{
    margin-top: auto;
    padding-top: 14px;
    border-top: 1px solid var(--line);
    font-size: 11px;
    color: var(--muted);
    display: grid;
    gap: 4px;
  }}

  .main {{
    display: flex;
    flex-direction: column;
    min-width: 0;
  }}
  .topbar {{
    position: sticky;
    top: 0;
    z-index: 30;
    background: var(--panel);
    border-bottom: 1px solid var(--line);
    padding: 12px 24px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
  }}
  .search-wrap {{
    flex: 1;
    min-width: 240px;
    position: relative;
    display: flex;
    align-items: center;
  }}
  .search-in {{
    width: 100%;
    background: var(--panel2);
    border: 1px solid var(--line);
    color: var(--ink);
    border-radius: 9px;
    padding: 9px 95px 9px 14px;
    font: 13px/1.3 inherit;
    outline: none;
  }}
  .search-in:focus {{ border-color: var(--ac); }}
  .search-stat {{
    position: absolute;
    right: 10px;
    font: 600 11px/1 "JetBrains Mono", monospace;
    color: var(--ac);
    pointer-events: none;
  }}
  .tb-btn {{
    background: var(--panel2);
    border: 1px solid var(--line);
    color: var(--ink);
    padding: 8px 12px;
    border-radius: 8px;
    cursor: pointer;
    font: 600 12px/1.2 inherit;
  }}
  .tb-btn:hover {{ border-color: var(--ac); color: var(--ac); }}
  .tb-btn.pri {{ background: var(--ac); color: #041014; border-color: var(--ac); }}

  .content {{
    padding: 22px 26px 42px;
    max-width: 1240px;
    width: 100%;
    margin: 0 auto;
    display: grid;
    gap: 18px;
  }}

  .header {{
    background: var(--panel);
    border: 1px solid rgba(45, 212, 191, 0.25);
    border-radius: 14px;
    padding: 20px 24px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
  }}
  .brand {{ display: flex; align-items: center; gap: 14px; }}
  .brand-title {{ font-size: 10.5px; letter-spacing: 0.16em; text-transform: uppercase; color: var(--ac); font-weight: 700; }}
  .header h1 {{ margin: 2px 0 4px; font-size: 22px; letter-spacing: -0.02em; }}
  .hero-av {{ width: 52px; height: 52px; border-radius: 50%; object-fit: cover; border: 2px solid var(--ac); flex: none; }}
  .hero-av-ph {{ display: grid; place-items: center; background: var(--panel2); color: var(--ac); font: 700 15px monospace; }}

  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
    gap: 10px;
  }}
  .kpi {{
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 13px 15px;
  }}
  .kpi b {{ display: block; font-size: 22px; line-height: 1.1; margin-bottom: 3px; }}
  .kpi span {{ font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}

  .tab-panel {{ display: none; gap: 18px; }}
  .tab-panel.active {{ display: grid; }}
  body.show-all .tab-panel {{ display: grid !important; }}

  .card {{
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 18px 20px;
  }}
  .card h2 {{
    margin: 0 0 14px;
    font-size: 12px;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--ac);
    border-bottom: 1px solid var(--line);
    padding-bottom: 8px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}
  .warn-card {{ border-color: rgba(245, 165, 36, 0.4); background: rgba(245, 165, 36, 0.06); }}

  .filter-bar {{
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-bottom: 12px;
  }}
  .f-pill {{
    background: var(--panel2);
    border: 1px solid var(--line);
    color: var(--muted);
    padding: 5px 10px;
    border-radius: 99px;
    cursor: pointer;
    font: 600 11.5px/1.2 inherit;
  }}
  .f-pill.active, .f-pill:hover {{ border-color: var(--ac); color: var(--ac); }}

  .kv {{ display: grid; grid-template-columns: 150px minmax(0, 1fr); gap: 8px 14px; margin: 0; }}
  .kv dt {{ color: var(--muted); font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.06em; }}
  .kv dd {{ margin: 0; min-width: 0; overflow-wrap: anywhere; word-break: break-word; }}

  .pill-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 12px; }}
  .kv-pill {{
    background: var(--panel2);
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 5px;
    cursor: pointer;
    min-width: 0;
    overflow: hidden;
    overflow-wrap: anywhere;
    word-break: break-word;
  }}
  .kv-pill > * {{ min-width: 0; overflow-wrap: anywhere; word-break: break-word; }}
  .kv-pill:hover {{ border-color: var(--ac); }}
  .kv-pill.warn {{ border-color: rgba(245, 165, 36, 0.45); }}

  .acc-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 12px; }}
  .acc-card {{
    background: var(--panel2);
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 13px;
    display: grid;
    gap: 8px;
    min-width: 0;
    overflow: hidden;
    overflow-wrap: anywhere;
    word-break: break-word;
  }}
  .acc-top {{ display: flex; gap: 10px; align-items: center; min-width: 0; }}
  .pg-bar {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 14px;
    padding-top: 12px;
    border-top: 1px solid var(--line);
    font-size: 12px;
    color: var(--muted);
  }}
  .pg-btns {{ display: flex; gap: 6px; align-items: center; }}
  .pg-btn {{
    background: var(--panel2);
    border: 1px solid var(--line);
    color: var(--ink);
    padding: 5px 10px;
    border-radius: 6px;
    cursor: pointer;
    font: 600 11.5px/1.2 inherit;
  }}
  .pg-btn:hover:not(:disabled) {{ border-color: var(--ac); color: var(--ac); }}
  .pg-btn.active {{ background: rgba(45, 212, 191, 0.14); border-color: var(--ac); color: var(--ac); }}
  .pg-btn:disabled {{ opacity: 0.38; cursor: not-allowed; }}
  .pg-hidden {{ display: none !important; }}
  @media print {{ .pg-bar {{ display: none !important; }} .pg-hidden {{ display: revert !important; }} }}
  .av {{ width: 40px; height: 40px; border-radius: 50%; object-fit: cover; border: 1px solid rgba(45, 212, 191, 0.4); flex: none; }}
  .av-ph {{ display: grid; place-items: center; background: var(--panel); color: var(--ac); font: 700 11px monospace; }}
  .acc-head {{ display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }}
  .bio {{ font-size: 12.5px; color: var(--muted); }}
  .acc-dates {{ display: flex; gap: 12px; flex-wrap: wrap; color: var(--muted); }}
  .acc-dates b {{ color: var(--ink); }}
  .acc-link {{ word-break: break-all; }}

  .media-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(125px, 1fr)); gap: 10px; }}
  .media-card {{
    background: var(--panel2);
    border: 1px solid var(--line);
    border-radius: 9px;
    padding: 9px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 6px;
    text-align: center;
    font-size: 11px;
    color: var(--muted);
  }}
  .media-card img {{ width: 68px; height: 68px; border-radius: 50%; object-fit: cover; }}
  .media-links {{ display: flex; gap: 4px; flex-wrap: wrap; justify-content: center; }}

  .tl {{ display: grid; gap: 10px; border-left: 2px solid var(--line); margin-left: 8px; padding-left: 16px; }}
  .tl-item {{ position: relative; }}
  .tl-dot {{ position: absolute; left: -22px; top: 6px; width: 10px; height: 10px; border-radius: 50%; background: var(--muted); border: 2px solid var(--bg); }}
  .tl-dot.real {{ background: var(--ok); box-shadow: 0 0 8px rgba(74, 222, 128, 0.5); }}
  .tl-meta {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 3px; font-size: 12px; }}

  .corr-item {{ padding: 8px 0; border-bottom: 1px solid var(--line); }}
  .corr-item:last-child {{ border-bottom: 0; }}

  .badge {{
    display: inline-block;
    padding: 2px 7px;
    border-radius: 99px;
    font: 600 10px/1.3 "JetBrains Mono", monospace;
    text-transform: uppercase;
    border: 1px solid var(--line);
    color: var(--ink);
    width: fit-content;
  }}
  .badge.ac {{ border-color: rgba(45, 212, 191, 0.45); color: var(--ac); }}
  .badge.ok, .badge.conf-high {{ border-color: rgba(74, 222, 128, 0.45); color: var(--ok); }}
  .badge.conf-medium {{ border-color: rgba(245, 165, 36, 0.45); color: var(--warn); }}
  .badge.vi {{ border-color: rgba(167, 139, 250, 0.45); color: var(--vi); }}
  .badge.muted-tag {{ color: var(--muted); }}

  .chip-row {{ display: flex; flex-wrap: wrap; gap: 5px; margin-top: 6px; }}
  .kv-chip {{
    display: inline-flex;
    align-items: center;
    gap: 5px;
    background: var(--panel2);
    border: 1px solid var(--line);
    border-radius: 6px;
    padding: 2px 7px;
    font-size: 11px;
  }}
  .kv-chip .k {{ color: var(--muted); font-family: "JetBrains Mono", monospace; }}
  .kv-chip .v {{ color: var(--ink); font-weight: 600; }}

  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ padding: 9px 10px; text-align: left; border-bottom: 1px solid var(--line); vertical-align: top; }}
  th {{ font: 600 11px monospace; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); background: var(--panel2); }}
  pre {{
    background: var(--code-bg);
    border: 1px solid var(--line);
    padding: 10px;
    border-radius: 6px;
    overflow-x: auto;
    font-size: 11px;
    max-width: 520px;
  }}
  details summary {{ cursor: pointer; color: var(--ac); font-size: 12px; margin-top: 4px; }}
  .is-hidden {{ display: none !important; }}
  .toast {{
    position: fixed;
    right: 20px;
    bottom: 20px;
    background: var(--ac);
    color: #041014;
    padding: 8px 14px;
    border-radius: 8px;
    font: 600 12px/1.2 inherit;
    opacity: 0;
    pointer-events: none;
    transition: opacity 0.2s ease;
    z-index: 99;
  }}
  .toast.show {{ opacity: 1; }}
  footer {{ text-align: center; font-size: 12px; color: var(--muted); padding-top: 8px; }}

  @media (max-width: 880px) {{
    .shell {{ grid-template-columns: 1fr; }}
    .sidebar {{ position: static; height: auto; border-right: 0; border-bottom: 1px solid var(--line); }}
    .nav-list {{ grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); }}
  }}
  @media print {{
    .sidebar, .topbar, .filter-bar, .toast {{ display: none !important; }}
    .shell {{ grid-template-columns: 1fr; }}
    .tab-panel {{ display: grid !important; }}
    body {{ background: #fff !important; color: #111827 !important; }}
    .card, .header, .kpi, .acc-card, .kv-pill {{ background: #fff !important; border-color: #d1d5db !important; color: #111827 !important; break-inside: avoid; }}
    .muted, .kv dt, th {{ color: #4b5563 !important; }}
  }}
</style>
</head>
<body>
<div class="shell">
  <aside class="sidebar">
    <div class="sb-brand">
      <svg width="36" height="36" viewBox="90 90 332 332" fill="none" aria-hidden="true">
        <rect x="104" y="104" width="304" height="304" rx="14" fill="none" stroke="#2DD4BF" stroke-width="18"/>
        <path d="M150 340 V282 H208 V322 H338 V210" fill="none" stroke="currentColor" stroke-width="15" stroke-linecap="round" stroke-linejoin="round"/>
        <circle cx="150" cy="362" r="18" fill="none" stroke="currentColor" stroke-width="12"/>
        <path d="M338 178 L370 219 A52 52 0 1 0 306 219 Z" fill="#2DD4BF" stroke="#2DD4BF" stroke-width="8" stroke-linejoin="round"/>
        <circle cx="354" cy="158" r="7" fill="#041014"/>
      </svg>
      <div>
        <b>OpenTrace OSINT</b>
        <small>Intelligence Dossier</small>
      </div>
    </div>

    <nav class="nav-list" aria-label="Report Sections">
      <button type="button" class="nav-btn active" data-tab="overview">
        <span>01 · Overview</span>
        <span class="nav-count" data-count-for="overview">{artifacts_total}</span>
      </button>
      <button type="button" class="nav-btn" data-tab="accounts">
        <span>02 · Accounts &amp; Media</span>
        <span class="nav-count" data-count-for="accounts">{len(accounts)}</span>
      </button>
      <button type="button" class="nav-btn" data-tab="evidence">
        <span>03 · Evidence</span>
        <span class="nav-count" data-count-for="evidence">{len(found_findings)}</span>
      </button>
      <button type="button" class="nav-btn" data-tab="timeline">
        <span>04 · Timeline</span>
        <span class="nav-count" data-count-for="timeline">{len(timeline_rows)}</span>
      </button>
      <button type="button" class="nav-btn" data-tab="graph">
        <span>05 · Correlations</span>
        <span class="nav-count" data-count-for="graph">{corr_total}</span>
      </button>
      <button type="button" class="nav-btn" data-tab="all">
        <span>06 · Full View</span>
        <span class="nav-count">{len(findings)}</span>
      </button>
    </nav>

    <div class="sb-meta">
      <div><strong>Target:</strong> <span class="mono">{target_label}</span></div>
      <div><strong>Status:</strong> {status}</div>
      <div><strong>Created:</strong> {created_at}</div>
      <div><strong>Completed:</strong> {completed_at}</div>
      <div><strong>ID:</strong> <span class="mono">{inv_id}</span></div>
    </div>
  </aside>

  <div class="main">
    <div class="topbar">
      <div class="search-wrap">
        <input id="globalSearch" class="search-in" type="search" placeholder="Search across evidence, accounts, emails, platforms, JSON... (Press /)" autocomplete="off">
        <span id="searchStat" class="search-stat"></span>
      </div>
      <button type="button" id="themeBtn" class="tb-btn">Light Mode</button>
      <button type="button" id="printBtn" class="tb-btn pri">Print / Save PDF</button>
    </div>

    <div class="content">
      <header class="header">
        <div class="brand">
          {hero_av}
          <div>
            <div class="brand-title">OPENTRACE OSINT · INTELLIGENCE DOSSIER</div>
            <h1>{primary_name}</h1>
            <div class="mono small muted">ID: {inv_id} · Status: {status} · Created: {
        created_at
    } · Completed: {completed_at}</div>
          </div>
        </div>
      </header>

      <div class="kpi-grid">
        <div class="kpi"><b style="color:var(--ok)">{
        len(found_findings)
    }</b><span>Found Leads</span></div>
        <div class="kpi"><b style="color:var(--ac)">{len(accounts)}</b><span>Accounts</span></div>
        <div class="kpi"><b style="color:var(--warn)">{
        len(review_findings)
    }</b><span>Needs Review</span></div>
        <div class="kpi"><b>{total_checked}</b><span>Sources Checked</span></div>
        <div class="kpi"><b style="color:var(--vi)">{
        len(correlations) + len(edges)
    }</b><span>Correlations</span></div>
        <div class="kpi"><b>{
        len(discovered_emails) + len(discovered_phones) + len(discovered_keys)
    }</b><span>Extracted Artifacts</span></div>
      </div>

      <div class="tab-panel active" data-panel="overview">
        {warnings_html}
        <section class="card">
          <h2>Identity &amp; Profile Summary</h2>
          <dl class="kv">
            <dt>Target Query</dt><dd class="mono">{target_label}</dd>
            <dt>Primary Name</dt><dd>{primary_name}</dd>
            <dt>Biographies</dt><dd>{bio_summary}</dd>
            <dt>Locations</dt><dd>{loc_summary}</dd>
            <dt>Websites</dt><dd>{web_summary}</dd>
          </dl>
        </section>

        {
        ""
        if not (discovered_emails or discovered_phones or discovered_keys or breach_hits)
        else f'''
        <section class="card">
          <h2>Extracted Artifacts &amp; Exposure Leads <span>{artifacts_total} · Click to copy</span></h2>
          <div class="pill-grid">
            {email_pills}{phone_pills}{key_pills}{breach_pills}
          </div>
        </section>
        '''
    }
      </div>

      <div class="tab-panel" data-panel="accounts">
        <section class="card">
          <h2>Discovered Accounts &amp; Registration Dates <span>{len(accounts)}</span></h2>
          {
        f'<div class="acc-grid">{"".join(accounts_cards)}</div>'
        if accounts_cards
        else '<p class="muted">No account profiles extracted.</p>'
    }
        </section>

        {
        ""
        if not media_cards
        else f'''
        <section class="card">
          <h2>Public Social Media &amp; Avatars <span>{len(media_cards)}</span></h2>
          <div class="media-grid">{"".join(media_cards)}</div>
        </section>
        '''
    }
      </div>

      <div class="tab-panel" data-panel="evidence">
        <section class="card">
          <h2>Verified &amp; Found Evidence <span>{len(found_findings)}</span></h2>
          <div class="filter-bar" id="evidenceFilters">
            <button type="button" class="f-pill active" data-filter="all">All ({
        len(found_findings)
    })</button>
            <button type="button" class="f-pill" data-filter="found">Found</button>
            <button type="button" class="f-pill" data-filter="info">Info</button>
            <button type="button" class="f-pill" data-filter="high">High Confidence</button>
          </div>
          {
        f'<div class="table-wrap"><table><thead><tr><th>Status</th><th>Title / Module</th><th>Evidence &amp; Extracted Fields</th><th>Source</th><th>Confidence</th><th>Timestamp</th></tr></thead><tbody>{found_rows_html}</tbody></table></div>'
        if found_rows_html
        else '<p class="muted">No found leads recorded.</p>'
    }
          {
        f'<details style="margin-top:14px"><summary>Show Needs Review &amp; Error Sources ({len(review_findings) + len(error_findings)})</summary><div class="table-wrap" style="margin-top:10px"><table><thead><tr><th>Status</th><th>Title / Module</th><th>Evidence</th><th>Source</th><th>Confidence</th><th>Timestamp</th></tr></thead><tbody>{other_rows_html}</tbody></table></div></details>'
        if other_rows_html
        else ""
    }
          <div class="muted small" style="margin-top:10px">Not found / non-matching sources checked: {
        len(not_found_findings)
    }</div>
        </section>
      </div>

      <div class="tab-panel" data-panel="timeline">
        <section class="card">
          <h2>Chronological Activity &amp; Registration Timeline <span>{
        len(timeline_rows)
    }</span></h2>
          {
        f'<div class="tl">{"".join(timeline_rows)}</div>'
        if timeline_rows
        else '<p class="muted">No timeline events recorded.</p>'
    }
        </section>
      </div>

      <div class="tab-panel" data-panel="graph">
        {
        ""
        if not (corr_rows or edges_rows)
        else f'''
        <section class="card">
          <h2>Cross-Platform Correlations &amp; Relationship Edges <span>{len(correlations) + len(edges)}</span></h2>
          {corr_rows}
          {f'<div class="table-wrap" style="margin-top:12px"><table><thead><tr><th>Source</th><th>Relation</th><th>Destination</th><th>Basis</th><th>Confidence</th></tr></thead><tbody>{edges_rows}</tbody></table></div>' if edges_rows else ''}
        </section>
        '''
    }

        {
        ""
        if not (custom_node_rows or custom_link_rows)
        else f'''
        <section class="card">
          <h2>Analyst Graph Annotations ({len(custom_nodes)} nodes · {len(custom_links)} links)</h2>
          {f'<div class="table-wrap"><table><thead><tr><th>Type</th><th>Label</th><th>Notes</th></tr></thead><tbody>{custom_node_rows}</tbody></table></div>' if custom_node_rows else ''}
          {f'<div class="table-wrap" style="margin-top:12px"><table><thead><tr><th>Source</th><th>Relation</th><th>Target</th></tr></thead><tbody>{custom_link_rows}</tbody></table></div>' if custom_link_rows else ''}
        </section>
        '''
    }

        <section class="card">
          <h2>Unified Profiles ({len(profiles)})</h2>
          {
        f'<div class="table-wrap"><table><thead><tr><th>Profile ID</th><th>Platform</th><th>Username</th><th>Display Name</th><th>Profile URL</th><th>Capabilities</th></tr></thead><tbody>{profiles_rows}</tbody></table></div>'
        if profiles_rows
        else '<p class="muted">No unified profile records stored separately.</p>'
    }
        </section>

        {
        ""
        if not entities_rows
        else f'''
        <section class="card">
          <h2>Extracted Entities ({len(entities)})</h2>
          <div class="table-wrap"><table><thead><tr><th>Entity ID</th><th>Type</th><th>Value</th><th>Label</th></tr></thead><tbody>{entities_rows}</tbody></table></div>
        </section>
        '''
    }
      </div>

      <footer>
        Generated by <strong>OpenTrace OSINT</strong> from public sources only. Findings represent public OSINT leads, not proof of identity. Passwords and private credentials are never collected or displayed.
      </footer>
    </div>
  </div>
</div>
<div id="toast" class="toast">Copied to clipboard</div>
<script>
(function() {{
  const navBtns = Array.from(document.querySelectorAll('.nav-btn'));
  const panels = Array.from(document.querySelectorAll('.tab-panel'));
  const searchIn = document.getElementById('globalSearch');
  const searchStat = document.getElementById('searchStat');
  const themeBtn = document.getElementById('themeBtn');
  const printBtn = document.getElementById('printBtn');
  const toastEl = document.getElementById('toast');
  let activeFilter = 'all';

  function showToast(msg) {{
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    window.clearTimeout(window.__otToast);
    window.__otToast = window.setTimeout(() => toastEl.classList.remove('show'), 1800);
  }}

  function setTab(tabId) {{
    navBtns.forEach((b) => b.classList.toggle('active', b.dataset.tab === tabId));
    if (tabId === 'all') {{
      document.body.classList.add('show-all');
      panels.forEach((p) => p.classList.add('active'));
    }} else {{
      document.body.classList.remove('show-all');
      panels.forEach((p) => p.classList.toggle('active', p.dataset.panel === tabId));
    }}
  }}

  navBtns.forEach((btn) => {{
    btn.addEventListener('click', () => setTab(btn.dataset.tab || 'overview'));
  }});

  const pageState = new Map();
  const showAllPanels = new Set();

  function paginatePanel(panel) {{
    const key = panel.dataset.panel || 'panel';
    const items = Array.from(panel.querySelectorAll('.searchable-item')).filter(
      (el) => !el.classList.contains('is-hidden')
    );
    const pageSize = panel.querySelector('.acc-grid') ? 12 : 15;
    let bar = panel.querySelector('.pg-bar');
    if (items.length <= pageSize) {{
      items.forEach((el) => el.classList.remove('pg-hidden'));
      if (bar) bar.remove();
      return;
    }}
    if (!bar) {{
      bar = document.createElement('div');
      bar.className = 'pg-bar';
      panel.appendChild(bar);
    }}
    const expanded = showAllPanels.has(key);
    const totalPages = Math.max(1, Math.ceil(items.length / pageSize));
    let cur = Math.min(pageState.get(key) || 1, totalPages);
    pageState.set(key, cur);

    const start = expanded ? 0 : (cur - 1) * pageSize;
    const end = expanded ? items.length : cur * pageSize;
    items.forEach((el, i) => {{
      el.classList.toggle('pg-hidden', !(i >= start && i < end));
    }});

    bar.innerHTML = '';
    const info = document.createElement('span');
    info.textContent = expanded
      ? ('Showing all ' + items.length + ' items')
      : ('Showing ' + (start + 1) + '–' + Math.min(end, items.length) + ' of ' + items.length);
    const btns = document.createElement('div');
    btns.className = 'pg-btns';

    if (!expanded) {{
      const prev = document.createElement('button');
      prev.type = 'button';
      prev.className = 'pg-btn';
      prev.textContent = 'Prev';
      prev.disabled = cur <= 1;
      prev.addEventListener('click', () => {{ pageState.set(key, Math.max(1, cur - 1)); paginatePanel(panel); }});

      const curBtn = document.createElement('button');
      curBtn.type = 'button';
      curBtn.className = 'pg-btn active';
      curBtn.textContent = cur + ' / ' + totalPages;

      const next = document.createElement('button');
      next.type = 'button';
      next.className = 'pg-btn';
      next.textContent = 'Next';
      next.disabled = cur >= totalPages;
      next.addEventListener('click', () => {{ pageState.set(key, Math.min(totalPages, cur + 1)); paginatePanel(panel); }});

      btns.appendChild(prev);
      btns.appendChild(curBtn);
      btns.appendChild(next);
    }}

    const toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.className = 'pg-btn';
    toggle.textContent = expanded ? 'Paginate' : 'Show All';
    toggle.addEventListener('click', () => {{
      if (expanded) showAllPanels.delete(key);
      else showAllPanels.add(key);
      paginatePanel(panel);
    }});
    btns.appendChild(toggle);
    bar.appendChild(info);
    bar.appendChild(btns);
  }}

  function applyFilters() {{
    const q = (searchIn && searchIn.value ? searchIn.value : '').trim().toLowerCase();
    let totalMatched = 0;
    panels.forEach((panel) => {{
      const items = Array.from(panel.querySelectorAll('.searchable-item'));
      let panelMatched = 0;
      items.forEach((el) => {{
        const text = (el.textContent || '').toLowerCase();
        let ok = !q || text.includes(q);
        if (ok && el.classList.contains('finding-row') && activeFilter !== 'all') {{
          const st = el.getAttribute('data-status') || '';
          const cf = el.getAttribute('data-confidence') || '';
          if (activeFilter === 'high') ok = cf === 'high';
          else ok = st === activeFilter;
        }}
        el.classList.toggle('is-hidden', !ok);
        if (ok) panelMatched++;
      }});
      totalMatched += panelMatched;
      const badge = document.querySelector('[data-count-for="' + panel.dataset.panel + '"]');
      if (badge && q) badge.textContent = String(panelMatched);
      pageState.set(panel.dataset.panel || 'panel', 1);
      paginatePanel(panel);
    }});
    if (searchStat) {{
      searchStat.textContent = q ? (totalMatched + ' match' + (totalMatched === 1 ? '' : 'es')) : '';
    }}
  }}

  // Initial pagination pass on load so no tab ever renders an endless vertical list
  panels.forEach((p) => paginatePanel(p));

  if (searchIn) {{
    searchIn.addEventListener('input', applyFilters);
    window.addEventListener('keydown', (e) => {{
      if (e.key === '/' && document.activeElement !== searchIn) {{
        e.preventDefault();
        searchIn.focus();
      }}
    }});
  }}

  document.querySelectorAll('#evidenceFilters .f-pill').forEach((pill) => {{
    pill.addEventListener('click', () => {{
      document.querySelectorAll('#evidenceFilters .f-pill').forEach((p) => p.classList.remove('active'));
      pill.classList.add('active');
      activeFilter = pill.getAttribute('data-filter') || 'all';
      applyFilters();
    }});
  }});

  document.querySelectorAll('[data-copy]').forEach((el) => {{
    el.addEventListener('click', () => {{
      const val = el.getAttribute('data-copy');
      if (val && navigator.clipboard) {{
        navigator.clipboard.writeText(val).then(() => showToast('Copied: ' + val));
      }}
    }});
  }});

  if (themeBtn) {{
    themeBtn.addEventListener('click', () => {{
      const cur = document.documentElement.getAttribute('data-theme') || 'dark';
      const next = cur === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      themeBtn.textContent = next === 'dark' ? 'Light Mode' : 'Dark Mode';
    }});
  }}

  if (printBtn) {{
    printBtn.addEventListener('click', () => window.print());
  }}
}})();
</script>
</body>
</html>
"""
