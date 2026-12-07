"""Email Forensics: Raw Header/.eml Analyzer, Gmail Dot/+Tag Canonicalizer, Relay & Corporate Pattern Engine."""

from __future__ import annotations

import hashlib
import re
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from typing import Any

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_AUTH_RESULT_RE = re.compile(
    r"\b(spf|dkim|dmarc)=(pass|fail|softfail|neutral|none|permerror|temperror|bestguesspass)\b",
    re.IGNORECASE,
)

_GMAIL_DOMAINS = frozenset({"gmail.com", "googlemail.com"})

_PRIVACY_RELAY_DOMAINS: dict[str, str] = {
    "duck.com": "DuckDuckGo Email Protection",
    "mozmail.com": "Firefox Relay",
    "privaterelay.appleid.com": "Apple Hide My Email",
    "simplelogin.co": "SimpleLogin",
    "simplelogin.com": "SimpleLogin",
    "slmail.me": "SimpleLogin",
    "aleeas.com": "SimpleLogin",
    "passmail.net": "Proton Pass / SimpleLogin",
    "passinbox.com": "Proton Pass / SimpleLogin",
    "anonaddy.com": "AnonAddy (addy.io)",
    "addy.io": "AnonAddy (addy.io)",
    "anonaddy.me": "AnonAddy (addy.io)",
    "33mail.com": "33Mail",
    "relay.firefox.com": "Firefox Relay",
}

_ZBASE32_ALPHABET = "ybndrfg8ejkmcpqxot1uwisza345h769"


def zbase32_encode(data: bytes) -> str:
    """Encode bytes using z-base-32 (RFC/OpenPGP WKD standard)."""
    bits = 0
    bit_count = 0
    out: list[str] = []
    for byte in data:
        bits = (bits << 8) | byte
        bit_count += 8
        while bit_count >= 5:
            bit_count -= 5
            out.append(_ZBASE32_ALPHABET[(bits >> bit_count) & 0x1F])
    if bit_count > 0:
        out.append(_ZBASE32_ALPHABET[(bits << (5 - bit_count)) & 0x1F])
    return "".join(out)


def compute_wkd_hash(local_part: str) -> str:
    """Compute OpenPGP Web Key Directory (WKD) z-base-32 SHA-1 hash of lowercase local-part."""
    digest = hashlib.sha1(local_part.strip().lower().encode("utf-8")).digest()
    return zbase32_encode(digest)


def analyze_email_alias_and_relay(email_addr: str) -> dict[str, Any]:
    """Detect +subaddress tags, Gmail dot-trick canonicalization, and privacy email relays."""
    raw = email_addr.strip().lower()
    if "@" not in raw:
        return {"valid": False, "input_email": email_addr}

    local, domain = raw.rsplit("@", 1)
    plus_tag: str | None = None
    base_local = local
    if "+" in local:
        base_local, plus_tag = local.split("+", 1)

    is_gmail = domain in _GMAIL_DOMAINS
    dot_trick_detected = is_gmail and "." in base_local
    canonical_local = base_local.replace(".", "") if is_gmail else base_local
    canonical_domain = "gmail.com" if is_gmail else domain
    canonical_email = f"{canonical_local}@{canonical_domain}"

    relay_provider: str | None = _PRIVACY_RELAY_DOMAINS.get(domain)
    if relay_provider is None:
        for rdom, rname in _PRIVACY_RELAY_DOMAINS.items():
            if domain.endswith(f".{rdom}"):
                relay_provider = rname
                break

    return {
        "valid": True,
        "input_email": raw,
        "local_part": local,
        "domain": domain,
        "plus_tag": plus_tag,
        "has_subaddress_tag": plus_tag is not None,
        "is_gmail_family": is_gmail,
        "dot_trick_detected": dot_trick_detected,
        "canonical_email": canonical_email,
        "differs_from_canonical": canonical_email != raw,
        "is_privacy_relay": relay_provider is not None,
        "relay_provider": relay_provider,
    }


def generate_corporate_email_patterns(
    domain: str, *, full_name: str | None = None
) -> list[dict[str, str]]:
    """Generate standard corporate email naming patterns for a domain (and optional full name)."""
    dom = domain.strip().lower().lstrip("@")
    if not dom or "." not in dom:
        return []

    first = "first"
    last = "last"
    if full_name:
        parts = [
            re.sub(r"[^a-z0-9]", "", p.lower()) for p in full_name.strip().split() if p.strip()
        ]
        parts = [p for p in parts if p]
        if len(parts) >= 2:
            first, last = parts[0], parts[-1]
        elif len(parts) == 1:
            first, last = parts[0], "lastname"

    f = first[0]
    l_init = last[0]
    return [
        {"pattern": "first.last", "example": f"{first}.{last}@{dom}"},
        {"pattern": "f.last", "example": f"{f}.{last}@{dom}"},
        {"pattern": "flast", "example": f"{f}{last}@{dom}"},
        {"pattern": "first", "example": f"{first}@{dom}"},
        {"pattern": "first_last", "example": f"{first}_{last}@{dom}"},
        {"pattern": "firstlast", "example": f"{first}{last}@{dom}"},
        {"pattern": "last.first", "example": f"{last}.{first}@{dom}"},
        {"pattern": "first.l", "example": f"{first}.{l_init}@{dom}"},
    ]


def parse_email_headers(raw_headers: str) -> dict[str, Any]:
    """Parse raw RFC 5322 headers or .eml content for hop tracing, auth alignment & spoofing signals."""
    msg = Parser(policy=policy.default).parsestr(raw_headers)

    _, from_addr = parseaddr(str(msg.get("From", "")))
    _, return_path = parseaddr(str(msg.get("Return-Path", "")))
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    _, to_addr = parseaddr(str(msg.get("To", "")))

    from_domain = from_addr.rsplit("@", 1)[-1].lower() if "@" in from_addr else ""
    rp_domain = return_path.rsplit("@", 1)[-1].lower() if "@" in return_path else ""
    rt_domain = reply_to.rsplit("@", 1)[-1].lower() if "@" in reply_to else ""

    message_id = str(msg.get("Message-ID", "")).strip()
    msgid_domain = ""
    if "@" in message_id:
        msgid_domain = message_id.rsplit("@", 1)[-1].strip(" >").lower()

    # Received headers are prepended top-down; reverse for chronological origin -> destination
    raw_received = [str(v) for v in (msg.get_all("Received") or [])]
    hops: list[dict[str, Any]] = []
    all_ips: list[str] = []
    for idx, rec in enumerate(reversed(raw_received), start=1):
        compact = re.sub(r"\s+", " ", rec).strip()
        ips = [ip for ip in _IPV4_RE.findall(compact) if not ip.startswith(("127.", "0."))]
        for ip in ips:
            if ip not in all_ips:
                all_ips.append(ip)
        m_from = re.search(r"\bfrom\s+([^\s;()]+)", compact, re.IGNORECASE)
        m_by = re.search(r"\bby\s+([^\s;()]+)", compact, re.IGNORECASE)
        ts_part = compact.rsplit(";", 1)[-1].strip() if ";" in compact else ""
        hops.append(
            {
                "hop": idx,
                "from_host": m_from.group(1) if m_from else None,
                "by_host": m_by.group(1) if m_by else None,
                "ips": ips,
                "timestamp_raw": ts_part,
            }
        )

    auth_headers = [
        str(v)
        for v in (
            (msg.get_all("Authentication-Results") or [])
            + (msg.get_all("ARC-Authentication-Results") or [])
        )
    ]
    auth_results: dict[str, str] = {}
    for ah in auth_headers:
        for proto, verdict in _AUTH_RESULT_RE.findall(ah):
            auth_results[proto.lower()] = verdict.lower()

    spoofing_signals: list[str] = []
    if (
        from_domain
        and rp_domain
        and from_domain != rp_domain
        and not rp_domain.endswith(f".{from_domain}")
    ):
        spoofing_signals.append(
            f"From domain ({from_domain}) differs from Return-Path domain ({rp_domain})"
        )
    if from_domain and rt_domain and from_domain != rt_domain:
        spoofing_signals.append(
            f"Reply-To domain ({rt_domain}) differs from From domain ({from_domain})"
        )
    for proto in ("spf", "dkim", "dmarc"):
        if auth_results.get(proto) in ("fail", "softfail"):
            spoofing_signals.append(
                f"{proto.upper()} authentication reported {auth_results[proto]}"
            )

    originating_ip = str(msg.get("X-Originating-IP", "")).strip(" []") or (
        all_ips[0] if all_ips else None
    )

    return {
        "from_address": from_addr or None,
        "from_domain": from_domain or None,
        "to_address": to_addr or None,
        "return_path": return_path or None,
        "reply_to": reply_to or None,
        "subject": str(msg.get("Subject", "")).strip() or None,
        "date": str(msg.get("Date", "")).strip() or None,
        "message_id": message_id or None,
        "message_id_domain": msgid_domain or None,
        "x_mailer": str(msg.get("X-Mailer") or msg.get("User-Agent") or "").strip() or None,
        "originating_ip": originating_ip,
        "hop_count": len(hops),
        "hops": hops,
        "authentication_results": auth_results,
        "spoofing_signals": spoofing_signals,
        "alignment_risk": "high"
        if len(spoofing_signals) >= 2
        else ("medium" if spoofing_signals else "low"),
    }
