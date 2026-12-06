"""Executive-grade standalone HTML dossier exporter with XSS protection and OpenTrace OSINT branding."""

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


def export_html(investigation: dict[str, Any]) -> str:
    """Generate a secure, self-contained, executive-grade HTML report of an investigation."""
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

    # Aggregate extracted intelligence (emails, phones, keys, breaches, media, accounts, timeline)
    accounts: list[dict[str, Any]] = list(unified.get("accounts") or [])
    timeline: list[dict[str, Any]] = list(unified.get("timeline") or [])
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
        f_status = str(f.get("status", "unknown"))
        color = status_colors.get(f_status, "#64748b")
        href = _safe_href(f.get("profile_url") or f.get("source_url"))
        url_link = (
            f'<a href="{href}" target="_blank" rel="noopener noreferrer">Open source</a>'
            if href
            else '<span class="muted">—</span>'
        )
        data_payload = f.get("data")
        data_preview = ""
        if data_payload:
            json_str = html.escape(json.dumps(data_payload, indent=2, default=str))
            data_preview = (
                f"<details><summary>Evidence JSON</summary><pre>{json_str}</pre></details>"
            )
        return f"""
        <tr>
            <td><span class="badge" style="border-color:{color};color:{color};">{html.escape(f_status.upper())}</span></td>
            <td><strong>{_safe_str(f.get("title") or f.get("source_name"))}</strong><br><small class="muted">{_safe_str(f.get("module_id"))}</small></td>
            <td>{_safe_str(f.get("evidence") or f.get("summary"))}{data_preview}</td>
            <td>{_safe_str(f.get("source_name"))}<br><small>{url_link}</small></td>
            <td><span class="pill">{_safe_str(f.get("confidence") or "—")}</span></td>
            <td><small class="mono">{_fmt_date(f.get("observed_at"))}</small></td>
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
        <div class="acc-card">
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
        <div class="media-card">
            <a href="{m_src}" target="_blank" rel="noopener noreferrer">
                <img src="{m_url}" alt="{_safe_str(m.get("source_platform") or "media")}" onerror="this.parentElement.parentElement.style.display='none'">
            </a>
            <span>{_safe_str(m.get("source_platform") or "Profile Photo")}</span>
            <div style="display:flex;gap:4px;flex-wrap:wrap;justify-content:center">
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
        <div class="tl-item">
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
        f"<tr><td><code>{_safe_str(e.get('id'))}</code></td><td><span class='badge'>{_safe_str(e.get('type'))}</span></td><td>{_safe_str(e.get('value'))}</td><td>{_safe_str(e.get('display_label'))}</td></tr>"
        for e in entities
    )
    edges_rows = "".join(
        f"<tr><td><code>{_safe_str(edge.get('source_entity_id'))}</code></td><td><strong>{_safe_str(edge.get('relation'))}</strong> ({_safe_str(edge.get('label'))})</td><td><code>{_safe_str(edge.get('dest_entity_id'))}</code></td><td>{_safe_str(edge.get('basis'))}</td><td>{_safe_str(edge.get('confidence'))}</td></tr>"
        for edge in edges
    )
    profiles_rows = "".join(
        f"<tr><td><code>{_safe_str(p.get('profile_id'))}</code></td><td><span class='badge'>{_safe_str(p.get('platform') or 'Unknown')}</span></td><td>{_safe_str(p.get('username') or 'Not exposed')}</td><td>{_safe_str(p.get('display_name') or 'Not exposed')}</td><td>{_safe_str(p.get('profile_url') or 'Not exposed')}</td><td><small>{', '.join(_safe_str(c) for c in p.get('capabilities_declared', [])) or 'None'}</small></td></tr>"
        for p in profiles
    )

    warnings_html = ""
    if warnings:
        items = "".join(f"<li>{_safe_str(w)}</li>" for w in warnings)
        warnings_html = f'<section class="card warn-card"><h2>Operational Warnings &amp; Limitations</h2><ul>{items}</ul></section>'

    email_pills = "".join(
        f'<div class="kv-pill"><b class="mono">{_safe_str(e["email"])}</b><span>{_safe_str(e["source"])}</span></div>'
        for e in discovered_emails
    )
    phone_pills = "".join(
        f'<div class="kv-pill"><b class="mono">{_safe_str(p["phone"])}</b><span>{_safe_str(p["source"])}</span></div>'
        for p in discovered_phones
    )
    key_pills = "".join(
        f'<div class="kv-pill"><b class="mono">{_safe_str(k["key"])}</b><span>{_safe_str(k["source"])}</span></div>'
        for k in discovered_keys
    )
    breach_pills = "".join(
        f'<div class="kv-pill warn"><b class="mono">{_safe_str(b["source"])}: {_safe_str(b["title"])}</b><span>{_safe_str(b["evidence"])}</span></div>'
        for b in breach_hits
    )

    corr_rows = "".join(
        f'<div class="corr-item"><span class="badge vi">{_safe_str(c.get("relationship_type") or c.get("type") or "correlation")}</span> <strong>{_safe_str(c.get("source_a") or c.get("platform_a"))}</strong> &harr; <strong>{_safe_str(c.get("source_b") or c.get("platform_b"))}</strong> <span class="muted small">({_safe_str(c.get("basis") or "shared attribute")})</span></div>'
        for c in correlations
    )

    raw_ge = investigation.get("graph_edits")
    graph_edits: dict[str, Any] = raw_ge if isinstance(raw_ge, dict) else {}
    custom_nodes = graph_edits.get("customNodes") or []
    custom_links = graph_edits.get("customLinks") or []
    custom_node_rows = "".join(
        f"<tr><td><span class='badge ac'>{_safe_str(cn.get('kind') or 'Custom')}</span></td><td><strong>{_safe_str(cn.get('label'))}</strong></td><td>{_safe_str(cn.get('notes') or '—')}</td></tr>"
        for cn in custom_nodes
    )
    custom_link_rows = "".join(
        f"<tr><td><code>{_safe_str(cl.get('sourceId'))}</code></td><td><strong>{_safe_str(cl.get('relation') or 'linked_to')}</strong></td><td><code>{_safe_str(cl.get('targetId'))}</code></td></tr>"
        for cl in custom_links
    )

    raw_metrics = summary.get("metrics")
    metrics: dict[str, Any] = raw_metrics if isinstance(raw_metrics, dict) else {}
    total_checked = metrics.get("attempted", len(findings))

    hero_av = (
        f'<img class="hero-av" src="{canonical_avatar}" alt="" onerror="this.style.display=\'none\'">'
        if canonical_avatar
        else ""
    )

    bio_summary = " · ".join(_safe_str(b.get("value")) for b in bios[:3]) if bios else "—"
    loc_summary = (
        ", ".join(_safe_str(loc.get("value")) for loc in locations[:3]) if locations else "—"
    )
    web_summary = ", ".join(_safe_str(w.get("value")) for w in websites[:4]) if websites else "—"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>OpenTrace OSINT Dossier — {target_label}</title>
<style>
  :root {{
    --bg: #070b10;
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
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 28px 18px 48px;
    background: radial-gradient(ellipse 80% 50% at 50% 0%, rgba(45, 212, 191, 0.08), transparent 60%), var(--bg);
    color: var(--ink);
    font: 14px/1.58 Inter, "Segoe UI", system-ui, -apple-system, sans-serif;
  }}
  .wrap {{ max-width: 1180px; margin: 0 auto; display: grid; gap: 20px; }}
  .mono {{ font-family: "JetBrains Mono", Consolas, monospace; }}
  .small {{ font-size: 12px; }}
  .muted {{ color: var(--muted); }}
  a {{ color: var(--ac); text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}

  .header {{
    background: linear-gradient(135deg, rgba(14, 24, 34, 0.96), rgba(9, 14, 22, 0.98));
    border: 1px solid rgba(45, 212, 191, 0.25);
    border-radius: 14px;
    padding: 24px 28px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 20px;
  }}
  .brand {{ display: flex; align-items: center; gap: 16px; }}
  .brand-title {{ font-size: 11px; letter-spacing: 0.16em; text-transform: uppercase; color: var(--ac); font-weight: 700; }}
  .header h1 {{ margin: 2px 0 4px; font-size: 26px; letter-spacing: -0.02em; }}
  .hero-av {{ width: 58px; height: 58px; border-radius: 50%; object-fit: cover; border: 2px solid var(--ac); }}

  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
    gap: 12px;
  }}
  .kpi {{
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 14px 16px;
  }}
  .kpi b {{ display: block; font-size: 24px; line-height: 1.1; margin-bottom: 4px; }}
  .kpi span {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}

  .card {{
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 20px 24px;
  }}
  .card h2 {{
    margin: 0 0 14px;
    font-size: 13px;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--ac);
    border-bottom: 1px solid var(--line);
    padding-bottom: 8px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}
  .warn-card {{ border-color: rgba(245, 165, 36, 0.35); background: rgba(245, 165, 36, 0.05); }}

  .kv {{ display: grid; grid-template-columns: 160px 1fr; gap: 8px 14px; margin: 0; }}
  .kv dt {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; }}
  .kv dd {{ margin: 0; word-break: break-word; }}

  .pill-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 10px; }}
  .kv-pill {{
    background: var(--panel2);
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }}
  .kv-pill.warn {{ border-color: rgba(245, 165, 36, 0.4); }}
  .kv-pill span {{ font-size: 11px; color: var(--muted); }}

  .acc-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 12px; }}
  .acc-card {{
    background: var(--panel2);
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 14px;
    display: grid;
    gap: 8px;
  }}
  .acc-top {{ display: flex; gap: 12px; align-items: center; }}
  .av {{ width: 42px; height: 42px; border-radius: 50%; object-fit: cover; border: 1px solid rgba(45, 212, 191, 0.4); flex: none; }}
  .av-ph {{ display: grid; place-items: center; background: #1a2433; color: var(--ac); font: 700 12px monospace; }}
  .acc-head {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .bio {{ font-size: 12.5px; color: #cbd5e1; }}
  .acc-dates {{ display: flex; gap: 12px; flex-wrap: wrap; color: var(--muted); }}
  .acc-dates b {{ color: var(--ink); }}
  .acc-link {{ word-break: break-all; }}

  .media-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(120px, 1fr)); gap: 10px; }}
  .media-card {{
    background: var(--panel2);
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 8px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 6px;
    text-align: center;
    font-size: 11px;
    color: var(--muted);
  }}
  .media-card img {{ width: 72px; height: 72px; border-radius: 50%; object-fit: cover; }}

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
  }}
  .badge.ac {{ border-color: rgba(45, 212, 191, 0.45); color: var(--ac); }}
  .badge.ok {{ border-color: rgba(74, 222, 128, 0.45); color: var(--ok); }}
  .badge.vi {{ border-color: rgba(167, 139, 250, 0.45); color: var(--vi); }}
  .badge.muted-tag {{ color: var(--muted); }}
  .pill {{ font: 500 11px monospace; color: var(--muted); }}

  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ padding: 10px 10px; text-align: left; border-bottom: 1px solid var(--line); vertical-align: top; }}
  th {{ font: 600 11px monospace; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); background: rgba(255,255,255,0.02); }}
  pre {{
    background: #06090e;
    border: 1px solid var(--line);
    padding: 10px;
    border-radius: 6px;
    overflow-x: auto;
    font-size: 11px;
    max-width: 480px;
  }}
  details summary {{ cursor: pointer; color: var(--ac); font-size: 12px; margin-top: 4px; }}
  footer {{ text-align: center; font-size: 12px; color: var(--muted); padding-top: 8px; }}

  @media print {{
    body {{ background: #fff; color: #111827; padding: 0; }}
    .card, .header, .kpi, .acc-card, .kv-pill {{ background: #fff; border-color: #d1d5db; color: #111827; }}
    .muted, .kv dt, th {{ color: #4b5563; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <header class="header">
    <div class="brand">
      <svg width="46" height="48" viewBox="0 0 62 66" fill="none" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <path d="M62 3H3V63H62" stroke="#2dd4bf" stroke-width="3.6"/>
        <circle cx="14" cy="50" r="4.2" stroke="#eef2f7" stroke-width="2.8"/>
        <path d="M14 46V33H31V46H50V24" stroke="#eef2f7" stroke-width="2.8"/>
        <circle cx="50" cy="17" r="4.6" fill="#2dd4bf"/>
      </svg>
      <div>
        <div class="brand-title">OPENTRACE OSINT · INTELLIGENCE DOSSIER</div>
        <h1>{primary_name}</h1>
        <div class="mono small muted">ID: {inv_id} · Status: {status} · Created: {
        created_at
    } · Completed: {completed_at}</div>
      </div>
    </div>
    {hero_av}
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
    <h2>Extracted Artifacts &amp; Exposure Leads <span>{len(discovered_emails) + len(discovered_phones) + len(discovered_keys) + len(breach_hits)}</span></h2>
    <div class="pill-grid">
      {email_pills}{phone_pills}{key_pills}{breach_pills}
    </div>
  </section>
  '''
    }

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

  <section class="card">
    <h2>Chronological Activity &amp; Registration Timeline <span>{len(timeline_rows)}</span></h2>
    {
        f'<div class="tl">{"".join(timeline_rows)}</div>'
        if timeline_rows
        else '<p class="muted">No timeline events recorded.</p>'
    }
  </section>

  {
        ""
        if not (corr_rows or edges_rows)
        else f'''
  <section class="card">
    <h2>Cross-Platform Correlations &amp; Relationship Edges <span>{len(correlations) + len(edges)}</span></h2>
    {corr_rows}
    {f'<table style="margin-top:12px"><thead><tr><th>Source</th><th>Relation</th><th>Destination</th><th>Basis</th><th>Confidence</th></tr></thead><tbody>{edges_rows}</tbody></table>' if edges_rows else ''}
  </section>
  '''
    }

  {
        ""
        if not (custom_node_rows or custom_link_rows)
        else f'''
  <section class="card">
    <h2>Analyst Graph Annotations ({len(custom_nodes)} nodes · {len(custom_links)} links)</h2>
    {f'<table><thead><tr><th>Type</th><th>Label</th><th>Notes</th></tr></thead><tbody>{custom_node_rows}</tbody></table>' if custom_node_rows else ''}
    {f'<table style="margin-top:12px"><thead><tr><th>Source</th><th>Relation</th><th>Target</th></tr></thead><tbody>{custom_link_rows}</tbody></table>' if custom_link_rows else ''}
  </section>
  '''
    }

  <section class="card">
    <h2>Unified Profiles ({len(profiles)})</h2>
    {
        f"<table><thead><tr><th>Profile ID</th><th>Platform</th><th>Username</th><th>Display Name</th><th>Profile URL</th><th>Capabilities</th></tr></thead><tbody>{profiles_rows}</tbody></table>"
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
    <table><thead><tr><th>Entity ID</th><th>Type</th><th>Value</th><th>Label</th></tr></thead><tbody>{entities_rows}</tbody></table>
  </section>
  '''
    }

  <section class="card">
    <h2>Verified &amp; Found Evidence ({len(found_findings)})</h2>
    {
        f"<table><thead><tr><th>Status</th><th>Title / Module</th><th>Evidence &amp; Data</th><th>Source</th><th>Confidence</th><th>Timestamp</th></tr></thead><tbody>{found_rows_html}</tbody></table>"
        if found_rows_html
        else '<p class="muted">No found leads recorded.</p>'
    }
    {
        f'<details style="margin-top:14px"><summary>Show Needs Review &amp; Error Sources ({len(review_findings) + len(error_findings)})</summary><table style="margin-top:10px"><thead><tr><th>Status</th><th>Title / Module</th><th>Evidence</th><th>Source</th><th>Confidence</th><th>Timestamp</th></tr></thead><tbody>{other_rows_html}</tbody></table></details>'
        if other_rows_html
        else ""
    }
    <div class="muted small" style="margin-top:10px">Not found / non-matching sources checked: {
        len(not_found_findings)
    }</div>
  </section>

  <footer>
    Generated by <strong>OpenTrace OSINT</strong> from public sources only. Findings represent public OSINT leads, not proof of identity. Passwords and private credentials are never collected or displayed.
  </footer>
</div>
</body>
</html>
"""
