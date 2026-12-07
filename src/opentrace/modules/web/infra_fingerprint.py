"""Deep Infrastructure Fingerprinting: Shodan-compatible Favicon MurmurHash3, TLS Stack & HTML/Header Hashes."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import re
import ssl
import struct
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urljoin, urlparse

import httpx

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule

_ICON_LINK_RE = re.compile(
    r"""<link[^>]+rel=["'][^"']*icon[^"']*["'][^>]+href=["']([^"']+)["']""",
    re.IGNORECASE,
)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def mmh3_32_signed(data: bytes, seed: int = 0) -> int:
    """Pure-Python 32-bit signed MurmurHash3 (exact match to mmh3.hash used by Shodan/FOFA)."""
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    nblocks = length // 4

    for block_start in range(0, nblocks * 4, 4):
        (k1,) = struct.unpack_from("<I", data, block_start)
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF

        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = ((h1 * 5) + 0xE6546B64) & 0xFFFFFFFF

    tail = data[nblocks * 4 :]
    k1 = 0
    if len(tail) == 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    if h1 >= 0x80000000:
        return h1 - 0x100000000
    return h1


def compute_shodan_favicon_hash(favicon_bytes: bytes) -> dict[str, Any]:
    """Compute Shodan/FOFA MurmurHash3 (over MIME-wrapped base64) and Censys MD5/SHA-256."""
    b64_lines = base64.encodebytes(favicon_bytes)
    mmh3_val = mmh3_32_signed(b64_lines)
    md5_val = hashlib.md5(favicon_bytes).hexdigest()
    sha256_val = hashlib.sha256(favicon_bytes).hexdigest()
    fofa_q = base64.b64encode(f'icon_hash="{mmh3_val}"'.encode()).decode("ascii")
    zoomeye_q = f'iconhash:"{mmh3_val}"'
    return {
        "mmh3": mmh3_val,
        "md5": md5_val,
        "sha256": sha256_val,
        "size_bytes": len(favicon_bytes),
        "pivot_links": {
            "shodan": f"https://www.shodan.io/search?query=http.favicon.hash:{mmh3_val}",
            "censys": f"https://search.censys.io/search?resource=hosts&q=services.http.response.favicons.md5_hash:{md5_val}",
            "fofa": f"https://en.fofa.info/result?qbase64={quote(fofa_q)}",
            "zoomeye": f"https://www.zoomeye.hk/searchResult?q={quote(zoomeye_q)}",
        },
    }


def compute_http_surface_fingerprint(html_bytes: bytes, headers: dict[str, str]) -> dict[str, Any]:
    """Compute HTML MurmurHash3/SHA-256, title hash, and normalized response header fingerprint."""
    html_sha256 = hashlib.sha256(html_bytes).hexdigest()
    html_mmh3 = mmh3_32_signed(html_bytes)
    text_sample = html_bytes[:65536].decode("utf-8", errors="ignore")
    m_title = _TITLE_RE.search(text_sample)
    title = re.sub(r"\s+", " ", m_title.group(1)).strip() if m_title else ""

    norm_keys = sorted(k.lower() for k in headers.keys())
    server_hdr = headers.get("server") or headers.get("Server") or ""
    powered_by = headers.get("x-powered-by") or headers.get("X-Powered-By") or ""
    hdr_sig_raw = f"{'|'.join(norm_keys)}::{server_hdr}::{powered_by}"
    header_fp = hashlib.sha256(hdr_sig_raw.encode("utf-8")).hexdigest()[:24]

    return {
        "html_mmh3": html_mmh3,
        "html_sha256": html_sha256,
        "title": title[:140],
        "server": server_hdr or None,
        "x_powered_by": powered_by or None,
        "header_fingerprint": header_fp,
        "shodan_html_pivot": f"https://www.shodan.io/search?query=http.html_hash:{html_mmh3}",
    }


async def probe_tls_stack_fingerprint(host: str, port: int = 443) -> dict[str, Any] | None:
    """Perform a safe TLS handshake to extract TLS version, cipher, ALPN, and cert SHA-256."""
    try:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.set_alpn_protocols(["h2", "http/1.1"])
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx, server_hostname=host),
            timeout=4.5,
        )
        try:
            ssl_obj = writer.get_extra_info("ssl_object")
            if ssl_obj is None:
                return None
            version = str(ssl_obj.version() or "")
            cipher_tuple = ssl_obj.cipher()
            cipher_name = str(cipher_tuple[0]) if cipher_tuple else ""
            alpn = str(ssl_obj.selected_alpn_protocol() or "")
            der_cert = ssl_obj.getpeercert(binary_form=True)
            cert_sha256 = hashlib.sha256(der_cert).hexdigest() if der_cert else None
            stack_sig = hashlib.sha256(f"{version}|{cipher_name}|{alpn}".encode()).hexdigest()[:32]
            return {
                "tls_version": version,
                "cipher_suite": cipher_name,
                "alpn": alpn or None,
                "cert_sha256": cert_sha256,
                "tls_stack_fingerprint": stack_sig,
            }
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    except Exception:
        return None


class WebInfraFingerprintModule(OSINTModule):
    """Computes Favicon MurmurHash3, HTML/Header hashes, TLS fingerprint & optional Shodan BYOK pivot."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="web.infra_deep_fingerprint",
            name="Deep Infrastructure Fingerprint (Favicon mmh3 / TLS / HTML)",
            version="1.0.0",
            supported_targets=[TargetType.web, TargetType.ip],
            source_name="Favicon mmh3 / TLS Stack / Shodan Pivot",
            source_url="https://www.shodan.io",
            description=(
                "Computes Shodan/FOFA-compatible Favicon MurmurHash3, HTML/Header fingerprints, "
                "and TLS stack fingerprints to uncover co-hosted or origin servers across the internet."
            ),
            category="domain",
            access_type="public_web",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=14.0,
            max_requests=4,
            limitations=[
                "Live Shodan host lookup by favicon hash requires an optional SHODAN_API_KEY in Settings; pivot links are always generated.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()

        raw = target.strip()
        if not raw:
            return []
        base_url = raw if raw.startswith(("http://", "https://")) else f"https://{raw}"
        host = (urlparse(base_url).hostname or "").lower()
        if not host:
            return []

        home_url = f"https://{host}/"
        default_fav_url = f"https://{host}/favicon.ico"
        await validate_safe_url_async(home_url)
        await validate_safe_url_async(default_fav_url)

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(6.0, connect=3.5),
            "follow_redirects": True,
            "headers": {"User-Agent": "OpenTrace-OSINT/1.0"},
        }
        if ctx.get("infra_fp_transport") is not None:
            client_kwargs["transport"] = ctx["infra_fp_transport"]

        http_fp: dict[str, Any] | None = None
        favicon_fp: dict[str, Any] | None = None
        tls_fp: dict[str, Any] | None = None
        shodan_matched_ips: list[str] = []

        async with create_safe_client(**client_kwargs) as client:
            fav_url = default_fav_url
            try:
                hr = await client.get(home_url)
                if hr.status_code == 200 and hr.content:
                    http_fp = compute_http_surface_fingerprint(hr.content, dict(hr.headers))
                    m_icon = _ICON_LINK_RE.search(hr.text[:32768])
                    if m_icon:
                        cand_fav = urljoin(home_url, m_icon.group(1).strip())
                        if cand_fav.startswith(("http://", "https://")):
                            fav_url = cand_fav
            except Exception:
                pass

            try:
                await validate_safe_url_async(fav_url)
                fr = await client.get(fav_url)
                if fr.status_code == 200 and fr.content and len(fr.content) <= 512 * 1024:
                    favicon_fp = compute_shodan_favicon_hash(fr.content)
            except Exception:
                pass

            # Optional BYOK Shodan lookup by favicon mmh3 hash
            shodan_key = os.environ.get("SHODAN_API_KEY", "").strip()
            if shodan_key and favicon_fp is not None:
                sh_url = (
                    f"https://api.shodan.io/shodan/host/search"
                    f"?key={quote(shodan_key)}&query=http.favicon.hash:{favicon_fp['mmh3']}"
                )
                await validate_safe_url_async(sh_url)
                try:
                    sr = await client.get(sh_url)
                    if sr.status_code == 200:
                        sd = sr.json()
                        matches = sd.get("matches") if isinstance(sd, dict) else None
                        if isinstance(matches, list):
                            for m in matches[:15]:
                                if isinstance(m, dict) and m.get("ip_str"):
                                    ip_s = str(m["ip_str"])
                                    if ip_s not in shodan_matched_ips:
                                        shodan_matched_ips.append(ip_s)
                except Exception:
                    pass

        if ctx.get("tls_probe_mock") is not None:
            tls_fp = ctx["tls_probe_mock"]
        else:
            tls_fp = await probe_tls_stack_fingerprint(host)

        found_any = bool(favicon_fp or http_fp or tls_fp)
        mmh3_str = str(favicon_fp["mmh3"]) if favicon_fp else "none"
        ev = (
            f"Deep infra fingerprint for {host}: favicon_mmh3={mmh3_str}, "
            f"html_mmh3={(http_fp or {}).get('html_mmh3')}, "
            f"tls_fp={(tls_fp or {}).get('tls_stack_fingerprint')}, "
            f"shodan_co_hosted_ips={len(shodan_matched_ips)}."
        )

        return [
            {
                "id": f"infra-fp-{host}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Deep Infrastructure Fingerprint",
                "source_url": home_url,
                "public_evidence_url": (
                    favicon_fp["pivot_links"]["shodan"] if favicon_fp else home_url
                ),
                "target_type": TargetType.web.value,
                "matched_identifier": host,
                "status": FindingStatus.found.value if found_any else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if found_any
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "infra_deep_fingerprint",
                "title": (
                    f"Infra Fingerprint (Favicon mmh3: {mmh3_str})"
                    if favicon_fp
                    else f"Infra Fingerprint ({host})"
                ),
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value if found_any else Confidence.low.value,
                "evidence_hash": compute_evidence_hash(home_url, 200, ev),
                "data": {
                    "host": host,
                    "domain": host,
                    "favicon": favicon_fp,
                    "http_surface": http_fp,
                    "tls_fingerprint": tls_fp,
                    "shodan_co_hosted_ips": shodan_matched_ips,
                },
            }
        ]
