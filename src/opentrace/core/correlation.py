"""Conservative cross-source correlation.

All links are evidence-backed candidates unless explicit confirmation exists.
Similar usernames, display names, or avatars alone are weak signals and do NOT
create confirmed identity links.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Entity:
    """A typed entity extracted from findings."""

    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    type: str = ""  # username, email, phone, domain, platform, profile_url
    value: str = ""
    display_label: str = ""


@dataclass
class Edge:
    """An evidence-backed candidate or verified relationship between entities."""

    source_entity_id: str = ""
    dest_entity_id: str = ""
    relation: str = ""
    basis: str = ""
    confidence: str = "none"  # none, low, medium, high, confirmed
    evidence_ids: list[str] = field(default_factory=list)
    label: str = "candidate"  # candidate, probable, verified, confirmed
    provenance_source: str = ""  # which source discovered this relation
    timestamp: str = ""  # ISO timestamp of observation


def export_graph_json(entities: list[Entity], edges: list[Edge]) -> str:
    """Export the intelligence relationship graph to structured JSON."""
    import json

    return json.dumps(
        {
            "format": "OpenTrace Relationship Graph v1.0",
            "node_count": len(entities),
            "edge_count": len(edges),
            "nodes": [
                {
                    "id": e.id,
                    "type": e.type,
                    "value": e.value,
                    "label": e.display_label,
                }
                for e in entities
            ],
            "edges": [
                {
                    "source": ed.source_entity_id,
                    "target": ed.dest_entity_id,
                    "relation": ed.relation,
                    "basis": ed.basis,
                    "status": ed.label,
                    "confidence": ed.confidence,
                    "provenance": ed.provenance_source,
                    "timestamp": ed.timestamp,
                    "is_verified": ed.label in ("verified", "confirmed"),
                }
                for ed in edges
            ],
        },
        indent=2,
    )


def export_graphml(entities: list[Entity], edges: list[Edge]) -> str:
    """Export the intelligence relationship graph to standard GraphML (for Gephi/Maltego)."""
    import xml.sax.saxutils as saxutils

    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<graphml xmlns="http://graphml.graphdrawing.org/xmlns"',
        '         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"',
        '         xsi:schemaLocation="http://graphml.graphdrawing.org/xmlns http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd">',
        '  <key id="d_type" for="node" attr.name="type" attr.type="string"/>',
        '  <key id="d_label" for="node" attr.name="label" attr.type="string"/>',
        '  <key id="d_relation" for="edge" attr.name="relation" attr.type="string"/>',
        '  <key id="d_status" for="edge" attr.name="status" attr.type="string"/>',
        '  <key id="d_confidence" for="edge" attr.name="confidence" attr.type="string"/>',
        '  <key id="d_provenance" for="edge" attr.name="provenance" attr.type="string"/>',
        '  <key id="d_timestamp" for="edge" attr.name="timestamp" attr.type="string"/>',
        '  <graph id="OpenTrace_Graph" edgedefault="undirected">',
    ]

    for node in entities:
        nid = saxutils.quoteattr(node.id)
        ntype = saxutils.escape(node.type)
        nlabel = saxutils.escape(node.display_label)
        lines.append(f"    <node id={nid}>")
        lines.append(f'      <data key="d_type">{ntype}</data>')
        lines.append(f'      <data key="d_label">{nlabel}</data>')
        lines.append("    </node>")

    for idx, ed in enumerate(edges):
        eid = f"e{idx}"
        src = saxutils.quoteattr(ed.source_entity_id)
        tgt = saxutils.quoteattr(ed.dest_entity_id)
        rel = saxutils.escape(ed.relation)
        status = saxutils.escape(ed.label)
        conf = saxutils.escape(ed.confidence)
        prov = saxutils.escape(ed.provenance_source)
        ts = saxutils.escape(ed.timestamp)

        lines.append(f'    <edge id="{eid}" source={src} target={tgt}>')
        lines.append(f'      <data key="d_relation">{rel}</data>')
        lines.append(f'      <data key="d_status">{status}</data>')
        lines.append(f'      <data key="d_confidence">{conf}</data>')
        lines.append(f'      <data key="d_provenance">{prov}</data>')
        lines.append(f'      <data key="d_timestamp">{ts}</data>')
        lines.append("    </edge>")

    lines.append("  </graph>")
    lines.append("</graphml>")
    return "\n".join(lines)


def is_genuine_account_finding(finding: dict[str, Any]) -> bool:
    """Determine if a finding represents a confirmed or candidate personal/user account."""
    if finding.get("status") not in ("found", "info"):
        return False

    module_id = str(finding.get("module_id", "")).lower()
    source_name = str(finding.get("source_name", "")).lower()
    target_type = str(finding.get("target_type", "")).lower()
    finding_type = str(finding.get("finding_type", "")).lower()
    url_verification_status = str(finding.get("url_verification_status", "")).lower()

    # Explicit rejection by finding type
    if finding_type in (
        "infrastructure_record",
        "generic_reference",
        "blocked",
        "rate_limited",
        "not_found",
        "error",
        "unavailable",
    ):
        return False

    if url_verification_status in (
        "generic_page",
        "captcha_blocked",
        "login_required",
        "not_found",
        "verification_error",
    ):
        return False

    if finding_type in (
        "public_commit_email_candidate",
        "infrastructure_record",
        "syntax",
        "blocked",
        "generic_reference",
    ):
        return False

    # Infrastructure and technical standard module exclusions
    infrastructure_prefixes = (
        "email.syntax",
        "email.dns",
        "email.security",
        "email.security_txt",
        "email.disposable",
        "email.rdap",
        "web.dns",
        "web.dnssec",
        "web.crt_sh",
        "web.rdap",
        "web.security",
        "web.robots",
        "web.tls",
        "web.wayback",
        "web.commoncrawl",
        "web.hackertarget",
        "web.alienvault",
        "web.urlscan",
        "ip.",
        "phone.numbering",
        "phone.nanpa",
        "phone.special",
        "phone.itu",
        "phone.line_type",
        "phone.validation",
        "phone.carrier",
        "phone.timezone",
    )
    if any(module_id.startswith(p) for p in infrastructure_prefixes):
        return False

    # Source name indicators for standards and infrastructure
    infra_keywords = (
        "rfc ",
        "standards",
        "dns ",
        "rdap",
        "whois",
        "certificate transparency",
        "crt.sh",
        "security.txt",
        "robots.txt",
        "sitemap",
        "numbering plan",
        "nanpa",
        "itu-t",
        "reverse dns",
        "asn lookup",
        "tor exit",
        "shodan internetdb",
        "leakix public",
        "greynoise community",
    )
    if any(kw in source_name for kw in infra_keywords):
        return False

    # Reject if URL is a generic directory
    profile_url = (
        finding.get("profile_url")
        or (finding.get("data") or {}).get("profile_url")
        or finding.get("source_url")
    )
    if profile_url:
        p_clean = str(profile_url).lower().split("?")[0].rstrip("/")
        if p_clean.endswith(
            ("/users", "/user", "/profiles", "/profile", "/login", "/home", "/signin")
        ):
            return False

    # Account must be of target_type username, or explicit finding_type verified/candidate_account
    if target_type == "username" or finding_type in ("verified_account", "candidate_account"):
        return True

    # If target_type is email, it's only an account if finding explicitly discovered a user profile (e.g. gravatar)
    if target_type == "email" and module_id.startswith("email.gravatar"):
        return True

    return False


def extract_entities(findings: list[dict[str, Any]]) -> list[Entity]:
    """Extract typed entities from findings with strict false-positive and infrastructure guards."""
    entities: list[Entity] = []
    seen_values: set[str] = set()

    for finding in findings:
        target_type = finding.get("target_type", "")
        data = finding.get("data", {})
        module_id = str(finding.get("module_id", ""))
        is_account = is_genuine_account_finding(finding)

        # Extract matched target identifier as entity
        if finding.get("finding_type") != "public_commit_email_candidate":
            matched_id = (
                finding.get("matched_identifier") or data.get(target_type) or data.get("username")
            )
            if matched_id and target_type in ("username", "email", "phone", "name"):
                if target_type == "email" and "@" not in str(matched_id):
                    pass
                else:
                    id_key = f"{target_type}:{matched_id.lower() if target_type != 'phone' else matched_id}"
                    if id_key not in seen_values:
                        seen_values.add(id_key)
                        entities.append(
                            Entity(
                                type=target_type,
                                value=matched_id,
                                display_label=matched_id,
                            )
                        )

        # Extract discovered email references from data payload
        discovered_email = data.get("email") or data.get("author_email")
        if discovered_email and isinstance(discovered_email, str) and "@" in discovered_email:
            is_commit_candidate = (
                finding.get("finding_type") == "public_commit_email_candidate"
                or data.get("email_classification") == "public_commit_email_candidate"
            )
            ent_type = "commit_email" if is_commit_candidate else "email"
            disp_label = (
                f"{discovered_email.lower()} (commit author candidate)"
                if is_commit_candidate
                else discovered_email.lower()
            )
            email_key = f"{ent_type}:{discovered_email.lower()}"
            if email_key not in seen_values:
                seen_values.add(email_key)
                entities.append(
                    Entity(
                        type=ent_type,
                        value=discovered_email.lower(),
                        display_label=disp_label,
                    )
                )

        # Extract public SSH keys as public_key entities (never private keys)
        if module_id == "username.gitleak" or finding.get("source_name") == "GitLeak":
            for sk in data.get("ssh_keys", []):
                fp = sk.get("fingerprint_sha256")
                if fp:
                    k_key = f"public_key:{fp}"
                    if k_key not in seen_values:
                        seen_values.add(k_key)
                        entities.append(
                            Entity(
                                type="public_key",
                                value=fp,
                                display_label=f"SSH Key ({sk.get('key_type', 'ssh')}: {fp[:8]}...)",
                            )
                        )

        # Extract discovered username references ONLY from genuine user profile payloads
        # Never treat RDAP/WHOIS registrar entity handles or technical identifiers as usernames
        if is_account:
            discovered_user = data.get("username") or data.get("login")
            if discovered_user and isinstance(discovered_user, str) and target_type != "username":
                u_clean = discovered_user.strip().lower()
                if (
                    not any(c in u_clean for c in ["@", ".", "/", "\\", " "])
                    and not u_clean.startswith("_")
                    and "_domain_" not in u_clean
                    and "-vrsn" not in u_clean
                    and 3 <= len(u_clean) <= 35
                ):
                    user_key = f"username:{u_clean}"
                    if user_key not in seen_values:
                        seen_values.add(user_key)
                        entities.append(
                            Entity(
                                type="username",
                                value=u_clean,
                                display_label=u_clean,
                            )
                        )

        # Extract canonical email from Gmail dot-trick / +tag alias detector
        if module_id == "email.alias_relay_detector" and data.get("differs_from_canonical"):
            canon = str(data.get("canonical_email") or "").strip().lower()
            if canon and "@" in canon:
                c_key = f"email:{canon}"
                if c_key not in seen_values:
                    seen_values.add(c_key)
                    entities.append(Entity(type="email", value=canon, display_label=canon))

        if module_id == "username.immutable_id_pivot":
            for rec in data.get("immutable_ids") or []:
                if not isinstance(rec, dict):
                    continue
                plat = str(rec.get("platform") or "").strip().lower()
                uid = str(rec.get("immutable_id") or "").strip()
                if plat and uid:
                    key_val = f"{plat}:{uid}"
                    if f"external_id:{key_val}" not in seen_values:
                        seen_values.add(f"external_id:{key_val}")
                        entities.append(
                            Entity(
                                type="external_id",
                                value=key_val,
                                display_label=f"{plat.title()} ID: {uid}",
                            )
                        )

        # Extract entities from Link-in-Bio, Phone Exposure Timeline, Cert SAN Cluster & Verified Identity Tags
        if module_id == "username.link_in_bio_extractor":
            for em in data.get("discovered_emails") or []:
                em_c = str(em).strip().lower()
                if "@" in em_c and f"email:{em_c}" not in seen_values:
                    seen_values.add(f"email:{em_c}")
                    entities.append(Entity(type="email", value=em_c, display_label=em_c))
            for lnk in (data.get("outbound_links") or [])[:10]:
                lnk_c = str(lnk).strip()
                if lnk_c.startswith("http") and f"profile_url:{lnk_c}" not in seen_values:
                    seen_values.add(f"profile_url:{lnk_c}")
                    entities.append(Entity(type="profile_url", value=lnk_c, display_label=lnk_c))

        if module_id == "phone.exposure_timeline":
            for em in data.get("linked_emails") or []:
                em_c = str(em).strip().lower()
                if "@" in em_c and f"email:{em_c}" not in seen_values:
                    seen_values.add(f"email:{em_c}")
                    entities.append(Entity(type="email", value=em_c, display_label=em_c))
            for nm in data.get("linked_names") or []:
                nm_c = str(nm).strip()
                if len(nm_c) >= 2 and f"name:{nm_c.lower()}" not in seen_values:
                    seen_values.add(f"name:{nm_c.lower()}")
                    entities.append(Entity(type="name", value=nm_c, display_label=nm_c))

        if module_id == "web.infra_deep_fingerprint":
            for ip_s in (data.get("shodan_co_hosted_ips") or [])[:15]:
                ip_c = str(ip_s).strip()
                if ip_c and f"ip:{ip_c}" not in seen_values:
                    seen_values.add(f"ip:{ip_c}")
                    entities.append(Entity(type="ip", value=ip_c, display_label=ip_c))

        if module_id == "web.cert_san_cluster":
            for ext_dom in (data.get("co_hosted_external_domains") or [])[:15]:
                d_c = str(ext_dom).strip().lower()
                if d_c and f"domain:{d_c}" not in seen_values:
                    seen_values.add(f"domain:{d_c}")
                    entities.append(Entity(type="domain", value=d_c, display_label=d_c))

        if module_id == "web.verified_identity_tags":
            for em in data.get("emails") or []:
                em_c = str(em).strip().lower()
                if "@" in em_c and f"email:{em_c}" not in seen_values:
                    seen_values.add(f"email:{em_c}")
                    entities.append(Entity(type="email", value=em_c, display_label=em_c))
            for ph in data.get("phones") or []:
                ph_c = str(ph).strip()
                if ph_c and f"phone:{ph_c}" not in seen_values:
                    seen_values.add(f"phone:{ph_c}")
                    entities.append(Entity(type="phone", value=ph_c, display_label=ph_c))
            for lnk in (data.get("rel_me_links") or []) + (data.get("same_as_links") or []):
                lnk_c = str(lnk).strip()
                if lnk_c.startswith("http") and f"profile_url:{lnk_c}" not in seen_values:
                    seen_values.add(f"profile_url:{lnk_c}")
                    entities.append(Entity(type="profile_url", value=lnk_c, display_label=lnk_c))

        # Extract messaging/Caller-ID handles and names discovered from phone bridge
        if module_id == "phone.messaging_caller_id":
            tg_handle = data.get("telegram_username")
            if isinstance(tg_handle, str) and tg_handle.strip():
                h_clean = tg_handle.strip().lstrip("@").lower()
                h_key = f"username:{h_clean}"
                if h_key not in seen_values:
                    seen_values.add(h_key)
                    entities.append(
                        Entity(type="username", value=h_clean, display_label=f"@{h_clean}")
                    )
            disc_name = data.get("discovered_name")
            if isinstance(disc_name, str) and len(disc_name.strip()) >= 2:
                n_clean = disc_name.strip()
                n_key = f"name:{n_clean.lower()}"
                if n_key not in seen_values:
                    seen_values.add(n_key)
                    entities.append(Entity(type="name", value=n_clean, display_label=n_clean))

        # Extract platform entity from module only for genuine account findings
        if is_account and "." in module_id:
            platform = module_id.split(".", 1)[1]
            platform_key = f"platform:{platform}"
            if platform_key not in seen_values:
                seen_values.add(platform_key)
                entities.append(
                    Entity(
                        type="platform",
                        value=platform,
                        display_label=platform.title(),
                    )
                )

        # Extract source URL as profile entity ONLY if verified genuine profile
        source_url = finding.get("profile_url") or finding.get("source_url", "")
        if source_url and is_account:
            url_key = f"profile_url:{source_url}"
            if url_key not in seen_values:
                seen_values.add(url_key)
                entities.append(
                    Entity(
                        type="profile_url",
                        value=source_url,
                        display_label=source_url,
                    )
                )

        # Extract domain from email/web findings
        if data.get("domain") or (target_type == "web" and finding.get("matched_identifier")):
            domain = (
                str(data.get("domain") or finding.get("matched_identifier", "")).lower().strip()
            )
            if domain and "." in domain and "@" not in domain:
                domain_key = f"domain:{domain}"
                if domain_key not in seen_values:
                    seen_values.add(domain_key)
                    entities.append(
                        Entity(
                            type="domain",
                            value=domain,
                            display_label=domain,
                        )
                    )

    return entities


def build_edges(entities: list[Entity], findings: list[dict[str, Any]]) -> list[Edge]:
    """Build conservative evidence-backed edges between entities.

    Distinguishes verified/confirmed edges from candidate/probable edges,
    and attaches provenance sources and timestamps to each relation.
    """
    edges: list[Edge] = []

    # Map entities by type and value
    profile_entities = [e for e in entities if e.type == "profile_url"]
    platform_entities = {e.value: e for e in entities if e.type == "platform"}
    email_entities = {e.value: e for e in entities if e.type == "email"}
    commit_email_entities = {e.value: e for e in entities if e.type == "commit_email"}
    public_key_entities = {e.value: e for e in entities if e.type == "public_key"}
    username_entities = {e.value: e for e in entities if e.type == "username"}
    domain_entities = {e.value: e for e in entities if e.type == "domain"}
    phone_entities = {e.value: e for e in entities if e.type == "phone"}
    name_entities = {e.value.lower(): e for e in entities if e.type == "name"}

    for profile in profile_entities:
        matching_findings = [f for f in findings if f.get("source_url") == profile.value]
        finding = matching_findings[0] if matching_findings else {}
        ts = finding.get("timestamp") or ""
        source_name = finding.get("source_name") or "Public Search"

        # 1. Profile hosted on platform
        for platform_name, platform_entity in platform_entities.items():
            if platform_name in profile.value.lower():
                finding_ids = [f.get("id", "") for f in matching_findings]
                edges.append(
                    Edge(
                        source_entity_id=profile.id,
                        dest_entity_id=platform_entity.id,
                        relation="hosted_on",
                        basis=f"Public profile URL hosted on {platform_name}",
                        confidence="high",
                        evidence_ids=finding_ids,
                        label="confirmed",
                        provenance_source=source_name,
                        timestamp=ts,
                    )
                )

        # 2. Verified account / cross-profile links
        data = finding.get("data", {})
        if data.get("email") and data["email"] in email_entities:
            edges.append(
                Edge(
                    source_entity_id=profile.id,
                    dest_entity_id=email_entities[data["email"]].id,
                    relation="declared_email",
                    basis="Discovered email address in verified public profile payload",
                    confidence="high",
                    evidence_ids=[finding.get("id", "")],
                    label="verified",
                    provenance_source=f"{source_name} Payload",
                    timestamp=ts,
                )
            )

        # Only link domain if the profile explicitly declares a personal website/domain
        # Never link a user profile to an email provider's MX or RDAP domain
        declared_site = data.get("website") or data.get("blog")
        if declared_site and isinstance(declared_site, str):
            for dom_val, dom_entity in domain_entities.items():
                if dom_val in declared_site.lower():
                    edges.append(
                        Edge(
                            source_entity_id=profile.id,
                            dest_entity_id=dom_entity.id,
                            relation="declared_website",
                            basis=f"Public profile explicitly declares website link: {declared_site}",
                            confidence="high",
                            evidence_ids=[finding.get("id", "")],
                            label="verified",
                            provenance_source=f"{source_name} Payload",
                            timestamp=ts,
                        )
                    )

    # 3. Connect commit emails and public cryptographic keys to GitHub user entity
    for finding in findings:
        f_type = finding.get("finding_type")
        f_data = finding.get("data", {})
        if (
            f_type == "public_commit_email_candidate"
            or f_data.get("email_classification") == "public_commit_email_candidate"
        ):
            c_email = f_data.get("email", "").lower()
            gh_user = f_data.get("github_username", "").lower()
            if c_email in commit_email_entities and gh_user in username_entities:
                edges.append(
                    Edge(
                        source_entity_id=username_entities[gh_user].id,
                        dest_entity_id=commit_email_entities[c_email].id,
                        relation="authored_commits_with",
                        basis="GitLeak Public Git Commit History (Commit candidate, ownership unverified)",
                        confidence="medium",
                        evidence_ids=[finding.get("id", "")],
                        label="candidate",
                        provenance_source="GitLeak",
                        timestamp=str(finding.get("observed_at") or ""),
                    )
                )

        if (
            finding.get("source_name") == "GitLeak"
            or finding.get("module_id") == "username.gitleak"
        ):
            gh_user = (finding.get("username") or f_data.get("username") or "").lower()
            if gh_user in username_entities:
                for sk in f_data.get("ssh_keys", []):
                    fp = sk.get("fingerprint_sha256")
                    if fp and fp in public_key_entities:
                        edges.append(
                            Edge(
                                source_entity_id=username_entities[gh_user].id,
                                dest_entity_id=public_key_entities[fp].id,
                                relation="has_public_key",
                                basis=f"GitLeak Public {sk.get('key_type', 'SSH')} Key",
                                confidence="high",
                                evidence_ids=[finding.get("id", "")],
                                label="verified",
                                provenance_source="GitLeak",
                                timestamp=str(finding.get("observed_at") or ""),
                            )
                        )

    # Link email alias (+tag / Gmail dot-trick) to canonical email entity
    for finding in findings:
        if finding.get("module_id") != "email.alias_relay_detector":
            continue
        data = finding.get("data") or {}
        if not data.get("differs_from_canonical"):
            continue
        src_em = (
            str(data.get("input_email") or finding.get("matched_identifier") or "").strip().lower()
        )
        dst_em = str(data.get("canonical_email") or "").strip().lower()
        if src_em in email_entities and dst_em in email_entities and src_em != dst_em:
            edges.append(
                Edge(
                    source_entity_id=email_entities[src_em].id,
                    dest_entity_id=email_entities[dst_em].id,
                    relation="canonical_email_alias",
                    basis="Gmail dot-trick / +subaddress canonicalization",
                    confidence="high",
                    evidence_ids=[finding.get("id", "")],
                    label="confirmed",
                    provenance_source="Email Alias & Relay Detector",
                    timestamp=str(finding.get("observed_at") or ""),
                )
            )

    # Link Link-in-Bio, Phone Exposure Timeline, Cert SAN Cluster & Verified Identity Tags edges
    profile_url_entities = {e.value: e for e in entities if e.type == "profile_url"}
    domain_entities_all = {e.value.lower(): e for e in entities if e.type in ("domain", "web")}
    name_entities_all = {e.value.lower(): e for e in entities if e.type == "name"}
    external_id_entities = {e.value: e for e in entities if e.type == "external_id"}

    for finding in findings:
        mid = str(finding.get("module_id") or "")
        data = finding.get("data") or {}
        ts = str(finding.get("observed_at") or "")
        fid = str(finding.get("id") or "")

        if mid == "username.immutable_id_pivot":
            u_val = str(data.get("username") or finding.get("matched_identifier") or "").lower()
            u_ent = username_entities.get(u_val)
            if u_ent:
                for rec in data.get("immutable_ids") or []:
                    if not isinstance(rec, dict):
                        continue
                    plat = str(rec.get("platform") or "").strip().lower()
                    uid = str(rec.get("immutable_id") or "").strip()
                    ext_ent = external_id_entities.get(f"{plat}:{uid}")
                    if ext_ent:
                        edges.append(
                            Edge(
                                source_entity_id=u_ent.id,
                                dest_entity_id=ext_ent.id,
                                relation="has_immutable_id",
                                basis=f"Permanent {plat} {rec.get('id_type', 'id')} ({uid})",
                                confidence="high",
                                evidence_ids=[fid],
                                label="confirmed",
                                provenance_source="Immutable User-ID Pivot",
                                timestamp=ts,
                            )
                        )

        elif mid == "username.link_in_bio_extractor":
            u_val = str(data.get("username") or finding.get("matched_identifier") or "").lower()
            u_ent = username_entities.get(u_val)
            if u_ent:
                for em in data.get("discovered_emails") or []:
                    em_ent = email_entities.get(str(em).strip().lower())
                    if em_ent:
                        edges.append(
                            Edge(
                                source_entity_id=u_ent.id,
                                dest_entity_id=em_ent.id,
                                relation="link_in_bio_email",
                                basis="Email published on Link-in-Bio hub",
                                confidence="high",
                                evidence_ids=[fid],
                                label="verified",
                                provenance_source="Link-in-Bio Deep Extractor",
                                timestamp=ts,
                            )
                        )
                for lnk in (data.get("outbound_links") or [])[:10]:
                    p_ent = profile_url_entities.get(str(lnk).strip())
                    if p_ent:
                        edges.append(
                            Edge(
                                source_entity_id=u_ent.id,
                                dest_entity_id=p_ent.id,
                                relation="link_in_bio_link",
                                basis="Outbound link embedded on Link-in-Bio hub",
                                confidence="high",
                                evidence_ids=[fid],
                                label="verified",
                                provenance_source="Link-in-Bio Deep Extractor",
                                timestamp=ts,
                            )
                        )

        elif mid == "phone.exposure_timeline":
            ph_val = str(data.get("phone") or finding.get("matched_identifier") or "").strip()
            ph_ent = phone_entities.get(ph_val)
            if ph_ent:
                for em in data.get("linked_emails") or []:
                    em_ent = email_entities.get(str(em).strip().lower())
                    if em_ent:
                        edges.append(
                            Edge(
                                source_entity_id=ph_ent.id,
                                dest_entity_id=em_ent.id,
                                relation="co_exposed_email",
                                basis="Email co-occurring with phone in exposure record",
                                confidence="high",
                                evidence_ids=[fid],
                                label="verified",
                                provenance_source="Phone Exposure Timeline",
                                timestamp=ts,
                            )
                        )
                for nm in data.get("linked_names") or []:
                    nm_ent = name_entities_all.get(str(nm).strip().lower())
                    if nm_ent:
                        edges.append(
                            Edge(
                                source_entity_id=ph_ent.id,
                                dest_entity_id=nm_ent.id,
                                relation="co_exposed_name",
                                basis="Name co-occurring with phone in exposure record",
                                confidence="medium",
                                evidence_ids=[fid],
                                label="probable",
                                provenance_source="Phone Exposure Timeline",
                                timestamp=ts,
                            )
                        )

        elif mid == "web.infra_deep_fingerprint":
            d_val = str(data.get("domain") or finding.get("matched_identifier") or "").lower()
            d_ent = domain_entities_all.get(d_val)
            ip_entities_all = {e.value: e for e in entities if e.type == "ip"}
            if d_ent:
                for ip_s in (data.get("shodan_co_hosted_ips") or [])[:15]:
                    ip_ent = ip_entities_all.get(str(ip_s).strip())
                    if ip_ent:
                        edges.append(
                            Edge(
                                source_entity_id=d_ent.id,
                                dest_entity_id=ip_ent.id,
                                relation="shared_favicon_infrastructure",
                                basis="Co-hosted IP sharing identical Favicon MurmurHash3 on Shodan",
                                confidence="high",
                                evidence_ids=[fid],
                                label="verified",
                                provenance_source="Deep Infrastructure Fingerprint",
                                timestamp=ts,
                            )
                        )

        elif mid == "web.cert_san_cluster":
            d_val = str(data.get("domain") or finding.get("matched_identifier") or "").lower()
            d_ent = domain_entities_all.get(d_val)
            if d_ent:
                for ext_dom in (data.get("co_hosted_external_domains") or [])[:15]:
                    ext_ent = domain_entities_all.get(str(ext_dom).strip().lower())
                    if ext_ent and ext_ent.id != d_ent.id:
                        edges.append(
                            Edge(
                                source_entity_id=d_ent.id,
                                dest_entity_id=ext_ent.id,
                                relation="shared_tls_certificate",
                                basis="Co-listed in TLS certificate Subject Alternative Names (SANs)",
                                confidence="high",
                                evidence_ids=[fid],
                                label="verified",
                                provenance_source="Certificate SAN Cluster",
                                timestamp=ts,
                            )
                        )

        elif mid == "web.verified_identity_tags":
            d_val = str(data.get("domain") or finding.get("matched_identifier") or "").lower()
            d_ent = domain_entities_all.get(d_val)
            if d_ent:
                for em in data.get("emails") or []:
                    em_ent = email_entities.get(str(em).strip().lower())
                    if em_ent:
                        edges.append(
                            Edge(
                                source_entity_id=d_ent.id,
                                dest_entity_id=em_ent.id,
                                relation="verified_site_email",
                                basis="Official email extracted from domain HTML/JSON-LD",
                                confidence="high",
                                evidence_ids=[fid],
                                label="verified",
                                provenance_source="Verified Identity Tags",
                                timestamp=ts,
                            )
                        )
                for ph in data.get("phones") or []:
                    ph_ent = phone_entities.get(str(ph).strip())
                    if ph_ent:
                        edges.append(
                            Edge(
                                source_entity_id=d_ent.id,
                                dest_entity_id=ph_ent.id,
                                relation="verified_site_phone",
                                basis="Official telephone extracted from domain HTML/JSON-LD",
                                confidence="high",
                                evidence_ids=[fid],
                                label="verified",
                                provenance_source="Verified Identity Tags",
                                timestamp=ts,
                            )
                        )
                for lnk in (data.get("rel_me_links") or []) + (data.get("same_as_links") or []):
                    p_ent = profile_url_entities.get(str(lnk).strip())
                    if p_ent:
                        edges.append(
                            Edge(
                                source_entity_id=d_ent.id,
                                dest_entity_id=p_ent.id,
                                relation="verified_rel_me_identity",
                                basis="rel='me' or Schema.org sameAs identity proof on domain",
                                confidence="high",
                                evidence_ids=[fid],
                                label="confirmed",
                                provenance_source="Verified Identity Tags",
                                timestamp=ts,
                            )
                        )

    # Link phone entities directly to discovered Messaging accounts and Caller-ID names
    for finding in findings:
        if finding.get("module_id") != "phone.messaging_caller_id":
            continue
        data = finding.get("data") or {}
        phone_val = str(data.get("e164") or finding.get("matched_identifier") or "").strip()
        phone_ent = phone_entities.get(phone_val)
        if not phone_ent:
            continue
        ts = str(finding.get("observed_at") or "")
        tg_handle = data.get("telegram_username")
        if (
            isinstance(tg_handle, str)
            and tg_handle.strip().lstrip("@").lower() in username_entities
        ):
            u_ent = username_entities[tg_handle.strip().lstrip("@").lower()]
            edges.append(
                Edge(
                    source_entity_id=phone_ent.id,
                    dest_entity_id=u_ent.id,
                    relation="linked_messaging_account",
                    basis="Public Telegram handle linked to phone number",
                    confidence="high",
                    evidence_ids=[str(finding.get("id") or "")],
                    label="verified",
                    provenance_source="Messaging Apps & Caller ID Bridge",
                    timestamp=ts,
                )
            )
        disc_name = data.get("discovered_name")
        if isinstance(disc_name, str) and disc_name.strip().lower() in name_entities:
            n_ent = name_entities[disc_name.strip().lower()]
            edges.append(
                Edge(
                    source_entity_id=phone_ent.id,
                    dest_entity_id=n_ent.id,
                    relation="caller_id_registered_name",
                    basis="Public WhatsApp/Telegram/Caller-ID display name associated with phone",
                    confidence="medium",
                    evidence_ids=[str(finding.get("id") or "")],
                    label="candidate",
                    provenance_source="Messaging Apps & Caller ID Bridge",
                    timestamp=ts,
                )
            )

    return edges


def build_relationship_timeline(edges: list[Edge]) -> list[dict[str, Any]]:
    """Return chronological event list of relationship discoveries."""
    timeline_events: list[dict[str, Any]] = []
    for ed in edges:
        timeline_events.append(
            {
                "relation": ed.relation,
                "status": ed.label,
                "confidence": ed.confidence,
                "basis": ed.basis,
                "provenance": ed.provenance_source,
                "timestamp": ed.timestamp or "2026-01-01T00:00:00Z",
                "is_verified": ed.label in ("verified", "confirmed"),
            }
        )
    timeline_events.sort(key=lambda x: str(x.get("timestamp", "")))
    return timeline_events


def calculate_degree_centrality(entities: list[Entity], edges: list[Edge]) -> dict[str, int]:
    """Count active connections for each entity node in the intelligence graph."""
    counts: dict[str, int] = {e.id: 0 for e in entities}
    for ed in edges:
        if ed.source_entity_id in counts:
            counts[ed.source_entity_id] += 1
        if ed.dest_entity_id in counts:
            counts[ed.dest_entity_id] += 1
    return counts


def find_shortest_path(
    entities: list[Entity], edges: list[Edge], start_id: str, end_id: str
) -> list[str] | None:
    """Breadth-first search finding shortest hop connection between two entities."""
    if start_id == end_id:
        return [start_id]

    adj: dict[str, list[str]] = {e.id: [] for e in entities}
    for ed in edges:
        if ed.source_entity_id in adj and ed.dest_entity_id in adj:
            adj[ed.source_entity_id].append(ed.dest_entity_id)
            adj[ed.dest_entity_id].append(ed.source_entity_id)

    queue: list[list[str]] = [[start_id]]
    visited: set[str] = {start_id}

    while queue:
        path = queue.pop(0)
        node = path[-1]
        for neighbor in adj.get(node, []):
            if neighbor == end_id:
                return path + [neighbor]
            if neighbor not in visited:
                visited.add(neighbor)
                queue.append(path + [neighbor])

    return None


def build_profile_relationships(profiles: list[Any]) -> list[Any]:
    """Build conservative, evidence-backed relationships across UnifiedProfile instances.

    Supports SAME_USERNAME, OWNS_PUBLIC_WEBSITE, LINKS_TO, PUBLICLY_ASSOCIATED_WITH,
    POSSIBLE_MATCH, and CONFLICTS_WITH without automatically merging identities.
    """
    from datetime import UTC, datetime

    from opentrace.core.unified_profile import ProfileRelationship, VerificationState

    relationships: list[ProfileRelationship] = []
    now = datetime.now(UTC)

    for i, p_a in enumerate(profiles):
        for p_b in profiles[i + 1 :]:
            # 1. SAME_USERNAME across different platforms
            if (
                p_a.username
                and p_b.username
                and p_a.username.strip().lower() == p_b.username.strip().lower()
                and p_a.platform != p_b.platform
            ):
                evidence = list({*p_a.source_refs, *p_b.source_refs})
                relationships.append(
                    ProfileRelationship(
                        relationship_id=f"rel-{uuid.uuid4().hex[:8]}",
                        source_profile_id=p_a.profile_id,
                        target_profile_id=p_b.profile_id,
                        relation_type="SAME_USERNAME",
                        confidence="low",
                        evidence_ids=evidence,
                        created_at=now,
                        relationship_method="username_match",
                        verification_status=VerificationState.observed,
                        basis=f"Both profiles share username '{p_a.username}' across {p_a.platform} and {p_b.platform}",
                    )
                )

            # 2. CONFLICTS_WITH if same username & platform-independent location conflicts
            if (
                p_a.username
                and p_b.username
                and p_a.username.strip().lower() == p_b.username.strip().lower()
                and p_a.location
                and p_b.location
                and p_a.location.strip().lower() != p_b.location.strip().lower()
            ):
                relationships.append(
                    ProfileRelationship(
                        relationship_id=f"rel-{uuid.uuid4().hex[:8]}",
                        source_profile_id=p_a.profile_id,
                        target_profile_id=p_b.profile_id,
                        relation_type="CONFLICTS_WITH",
                        confidence="medium",
                        evidence_ids=list({*p_a.source_refs, *p_b.source_refs}),
                        created_at=now,
                        relationship_method="attribute_conflict_detection",
                        verification_status=VerificationState.conflicting,
                        basis=f"Conflicting declared locations: '{p_a.location}' vs '{p_b.location}'",
                    )
                )

            # 3. OWNS_PUBLIC_WEBSITE if one's website matches the other's profile_url
            if (
                p_a.website
                and p_b.profile_url
                and p_a.website.rstrip("/").lower() == p_b.profile_url.rstrip("/").lower()
            ):
                relationships.append(
                    ProfileRelationship(
                        relationship_id=f"rel-{uuid.uuid4().hex[:8]}",
                        source_profile_id=p_a.profile_id,
                        target_profile_id=p_b.profile_id,
                        relation_type="OWNS_PUBLIC_WEBSITE",
                        confidence="medium",
                        evidence_ids=list({*p_a.source_refs, *p_b.source_refs}),
                        created_at=now,
                        relationship_method="explicit_website_link",
                        verification_status=VerificationState.observed,
                        basis=f"Profile {p_a.profile_id} declares website {p_a.website}",
                    )
                )

    return relationships
