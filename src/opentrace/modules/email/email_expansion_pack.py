"""Expanded Email OSINT Pack: 12 public, zero-paid-key intelligence modules for email investigations."""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.config import get_settings
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule

_FREEMAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "icloud.com",
        "me.com",
        "proton.me",
        "protonmail.com",
        "aol.com",
        "yandex.com",
        "yandex.ru",
        "mail.ru",
        "gmx.com",
        "zoho.com",
        "tutanota.com",
        "tuta.io",
        "fastmail.com",
    }
)

_TXT_SAAS_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("google-site-verification=", "Google Workspace / Search Console"),
    ("ms=ms", "Microsoft 365"),
    ("apple-domain-verification=", "Apple Business / iCloud+"),
    ("atlassian-domain-verification=", "Atlassian (Jira / Confluence)"),
    ("slack-domain-verification=", "Slack Enterprise"),
    ("stripe-verification=", "Stripe"),
    ("facebook-domain-verification=", "Meta / Facebook Business"),
    ("docusign=", "DocuSign"),
    ("dropbox-domain-verification=", "Dropbox Business"),
    ("miro-verification=", "Miro"),
    ("notion-domain-verification=", "Notion"),
    ("adobe-idp-site-verification=", "Adobe Enterprise"),
    ("figma-domain-verification=", "Figma"),
    ("openai-domain-verification=", "OpenAI Organization"),
    ("anthropic-domain-verification=", "Anthropic Organization"),
    ("zoom_verify", "Zoom"),
    ("zoho-verification=", "Zoho Workplace"),
    ("protonmail-verification=", "Proton Mail Custom Domain"),
    ("cloudflare-verify=", "Cloudflare"),
)


def _split_email(target: str) -> tuple[str, str, str]:
    clean = target.strip().lower()
    if "@" not in clean:
        return clean, "", ""
    local, domain = clean.split("@", 1)
    return clean, local.strip(), domain.strip()


def _base_finding(
    mod: OSINTModule,
    target: str,
    inv_id: str,
    source_url: str,
    status: FindingStatus,
    source_status: SourceStatus,
    title: str,
    evidence: str,
    confidence: Confidence,
    data: dict[str, Any],
    profile_url: str | None = None,
) -> dict[str, Any]:
    observed_at = datetime.now(UTC)
    finding: dict[str, Any] = {
        "id": str(uuid.uuid4()),
        "investigation_id": inv_id,
        "module_id": mod.metadata.id,
        "source_id": mod.metadata.id,
        "source_name": mod.metadata.source_name,
        "target_type": TargetType.email.value,
        "search_type": TargetType.email.value,
        "matched_identifier": target,
        "status": status.value,
        "source_status": source_status.value,
        "title": title,
        "evidence": evidence,
        "source_url": source_url,
        "profile_url": profile_url,
        "confidence": confidence.value,
        "verification_status": (
            VerificationStatus.verified.value
            if status == FindingStatus.found
            else VerificationStatus.unverified.value
        ),
        "observed_at": observed_at,
        "data": data,
        "limitations": mod.metadata.limitations,
    }
    finding["evidence_hash"] = compute_evidence_hash(
        source_url,
        200 if status in (FindingStatus.found, FindingStatus.info) else 404,
        evidence,
    )
    return finding


async def _doh_txt(domain: str, timeout: float = 5.0) -> list[str]:
    """Query DNS-over-HTTPS (Cloudflare) for TXT records of a domain."""
    url = f"https://cloudflare-dns.com/dns-query?name={quote(domain)}&type=TXT"
    await validate_safe_url_async(url)
    async with create_safe_client(
        timeout=httpx.Timeout(timeout, connect=3.0),
        headers={"Accept": "application/dns-json"},
    ) as client:
        resp = await client.get(url)
        if resp.status_code != 200:
            return []
        payload = resp.json()
        answers = payload.get("Answer") if isinstance(payload, dict) else None
        if not isinstance(answers, list):
            return []
        return [
            str(a.get("data", "")).strip('"').replace('" "', "")
            for a in answers
            if isinstance(a, dict) and a.get("data")
        ]


async def _doh_mx(domain: str, timeout: float = 5.0) -> list[str]:
    """Query DNS-over-HTTPS (Cloudflare) for MX records of a domain."""
    url = f"https://cloudflare-dns.com/dns-query?name={quote(domain)}&type=MX"
    await validate_safe_url_async(url)
    async with create_safe_client(
        timeout=httpx.Timeout(timeout, connect=3.0),
        headers={"Accept": "application/dns-json"},
    ) as client:
        resp = await client.get(url)
        if resp.status_code != 200:
            return []
        payload = resp.json()
        answers = payload.get("Answer") if isinstance(payload, dict) else None
        if not isinstance(answers, list):
            return []
        return [str(a.get("data", "")).lower() for a in answers if isinstance(a, dict)]


class EmailLibravatarModule(OSINTModule):
    """Checks Libravatar federated open-source avatar registry via SHA-256 email hash."""

    _metadata = ModuleMetadata(
        id="email.libravatar",
        name="Libravatar Federated Avatar Lookup",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="Libravatar",
        source_url="https://seccdn.libravatar.org/avatar/{sha256}?d=404",
        description="Queries the federated Libravatar service (Linux/Fedora/Debian/OSS ecosystem) by SHA-256 email hash.",
        category="email",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Only matches users who uploaded an avatar to Libravatar or a federated domain."
        ],
        timeout=6.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        clean, _, _ = _split_email(target)
        sha256_hash = hashlib.sha256(clean.encode("utf-8")).hexdigest()
        url = f"https://seccdn.libravatar.org/avatar/{sha256_hash}?d=404&s=256"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.0),
                headers={"User-Agent": get_settings().user_agent},
            ) as client:
                resp = await client.head(url)
            if resp.status_code == 200:
                return [
                    _base_finding(
                        self,
                        target,
                        inv_id,
                        url,
                        FindingStatus.found,
                        SourceStatus.succeeded,
                        f"Libravatar federated avatar found for {clean}",
                        "Active federated avatar returned HTTP 200 (usable for reverse-image & pHash pivoting).",
                        Confidence.high,
                        {"email": clean, "sha256": sha256_hash, "avatar_url": url},
                        profile_url=url,
                    )
                ]
            if resp.status_code == 404:
                return [
                    _base_finding(
                        self,
                        target,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        "No Libravatar avatar registered",
                        "Libravatar returned 404 for this email SHA-256 hash.",
                        Confidence.none,
                        {"sha256": sha256_hash},
                    )
                ]
        except Exception as exc:
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Libravatar lookup unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]
        return []


class EmailUbuntuKeyserverModule(OSINTModule):
    """Searches Ubuntu SKS PGP Keyserver for public keys, UIDs, and linked identities."""

    _metadata = ModuleMetadata(
        id="email.ubuntu_keyserver",
        name="Ubuntu PGP Keyserver Lookup",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="Ubuntu Keyserver",
        source_url="https://keyserver.ubuntu.com/pks/lookup",
        description="Queries keyserver.ubuntu.com machine-readable index for PGP keys, creation timestamps, and linked UIDs.",
        category="security",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=["Only surfaces PGP keys uploaded to public SKS/HKP keyservers."],
        timeout=7.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        clean, _, _ = _split_email(target)
        url = f"https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search={quote(clean)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": get_settings().user_agent},
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200 and "pub:" in resp.text:
                keys: list[str] = []
                uids: list[str] = []
                for line in resp.text.splitlines():
                    if line.startswith("pub:"):
                        parts = line.split(":")
                        if len(parts) > 1 and parts[1]:
                            keys.append(parts[1])
                    elif line.startswith("uid:"):
                        parts = line.split(":")
                        if len(parts) > 1 and parts[1]:
                            uids.append(parts[1])
                if keys:
                    return [
                        _base_finding(
                            self,
                            target,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Ubuntu Keyserver: {len(keys)} PGP key(s) found",
                            f"Fingerprints: {', '.join(keys[:3])}"
                            + (f" | UIDs: {', '.join(uids[:3])}" if uids else ""),
                            Confidence.high,
                            {
                                "email": clean,
                                "fingerprint": keys[0],
                                "key_count": len(keys),
                                "keys": keys[:10],
                                "uids": uids[:10],
                            },
                            profile_url=url,
                        )
                    ]
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.not_found,
                    SourceStatus.no_match,
                    "No PGP keys on Ubuntu Keyserver",
                    "No matching public keys indexed on keyserver.ubuntu.com.",
                    Confidence.none,
                    {},
                )
            ]
        except Exception as exc:
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Ubuntu Keyserver unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]


class EmailMailvelopeKeyserverModule(OSINTModule):
    """Queries Mailvelope public PGP key registry for verified webmail PGP keys."""

    _metadata = ModuleMetadata(
        id="email.mailvelope_keyserver",
        name="Mailvelope PGP Key Registry",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="Mailvelope Keys",
        source_url="https://keys.mailvelope.com/api/v1/key",
        description="Checks Mailvelope's public keyserver API for verified PGP keys linked to the email.",
        category="security",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=["Only lists users who published a key via Mailvelope."],
        timeout=6.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        clean, _, _ = _split_email(target)
        url = f"https://keys.mailvelope.com/api/v1/key?email={quote(clean)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.0),
                headers={"User-Agent": get_settings().user_agent, "Accept": "application/json"},
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                payload = resp.json()
                fp = payload.get("fingerprint") if isinstance(payload, dict) else None
                key_id = payload.get("keyId") if isinstance(payload, dict) else None
                if fp or key_id:
                    return [
                        _base_finding(
                            self,
                            target,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Mailvelope PGP key found ({key_id or fp})",
                            f"Verified Mailvelope key fingerprint: {fp or key_id}",
                            Confidence.high,
                            {
                                "email": clean,
                                "fingerprint": str(fp or key_id),
                                "key_id": key_id,
                                "algorithm": payload.get("algorithm"),
                            },
                            profile_url=url,
                        )
                    ]
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.not_found,
                    SourceStatus.no_match,
                    "No Mailvelope PGP key found",
                    "keys.mailvelope.com returned no public key for this email.",
                    Confidence.none,
                    {},
                )
            ]
        except Exception as exc:
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Mailvelope keyserver unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]


class EmailGitLabUserModule(OSINTModule):
    """Queries GitLab public Users API to discover developer accounts linked to an email."""

    _metadata = ModuleMetadata(
        id="email.gitlab_user",
        name="GitLab Public User Discovery",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="GitLab",
        source_url="https://gitlab.com/api/v4/users",
        description="Searches GitLab public users API by email to uncover linked username, real name, and avatar.",
        category="developer",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=["Only matches GitLab accounts whose email is searchable publicly."],
        timeout=7.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        clean, _, _ = _split_email(target)
        url = f"https://gitlab.com/api/v4/users?search={quote(clean)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": get_settings().user_agent, "Accept": "application/json"},
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                users = resp.json()
                if isinstance(users, list) and users:
                    u = users[0]
                    uname = str(u.get("username") or "")
                    name = str(u.get("name") or "")
                    web_url = str(u.get("web_url") or f"https://gitlab.com/{uname}")
                    avatar = u.get("avatar_url")
                    return [
                        _base_finding(
                            self,
                            target,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"GitLab profile matched: @{uname}",
                            f"Name: {name or '—'} | State: {u.get('state', 'active')} | URL: {web_url}",
                            Confidence.high,
                            {
                                "email": clean,
                                "username": uname,
                                "display_name": name,
                                "avatar_url": avatar,
                                "user_id": u.get("id"),
                            },
                            profile_url=web_url,
                        )
                    ]
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.not_found,
                    SourceStatus.no_match,
                    "No public GitLab user matched",
                    "GitLab public users API returned no match for this email.",
                    Confidence.none,
                    {},
                )
            ]
        except Exception as exc:
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "GitLab lookup unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]


class EmailNpmMaintainerModule(OSINTModule):
    """Searches the public npm registry for packages whose maintainer email matches the target."""

    _metadata = ModuleMetadata(
        id="email.npm_maintainer",
        name="npm Registry Maintainer Lookup",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="npm Registry",
        source_url="https://registry.npmjs.org/-/v1/search",
        description="Queries npm public package registry to find packages published or maintained by this email.",
        category="developer",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=["Matches packages where the email appears in public npm maintainer metadata."],
        timeout=7.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        clean, local, _ = _split_email(target)
        url = f"https://registry.npmjs.org/-/v1/search?text={quote(clean)}&size=10"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": get_settings().user_agent},
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                payload = resp.json()
                objects = payload.get("objects") if isinstance(payload, dict) else []
                matched_pkgs: list[str] = []
                matched_users: set[str] = set()
                for obj in objects or []:
                    pkg = obj.get("package") if isinstance(obj, dict) else {}
                    if not isinstance(pkg, dict):
                        continue
                    maintainers = pkg.get("maintainers") or []
                    pub = pkg.get("publisher") or {}
                    all_m = list(maintainers) + ([pub] if isinstance(pub, dict) else [])
                    for m in all_m:
                        if isinstance(m, dict) and str(m.get("email", "")).lower() == clean:
                            matched_pkgs.append(str(pkg.get("name") or ""))
                            if m.get("username"):
                                matched_users.add(str(m["username"]))
                            break
                if matched_pkgs:
                    uname = next(iter(matched_users), local)
                    prof = f"https://www.npmjs.com/~{quote(uname)}"
                    return [
                        _base_finding(
                            self,
                            target,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"npm maintainer matched ({len(matched_pkgs)} package(s))",
                            f"npm handle(s): {', '.join(sorted(matched_users)) or uname} | Packages: {', '.join(matched_pkgs[:5])}",
                            Confidence.high,
                            {
                                "email": clean,
                                "username": uname,
                                "packages": matched_pkgs[:10],
                                "npm_usernames": sorted(matched_users),
                            },
                            profile_url=prof,
                        )
                    ]
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.not_found,
                    SourceStatus.no_match,
                    "No npm packages matched email",
                    "No public npm package maintainer metadata matched this exact email.",
                    Confidence.none,
                    {},
                )
            ]
        except Exception as exc:
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "npm registry lookup unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]


class EmailPyPIAuthorModule(OSINTModule):
    """Checks PyPI public package search for Python packages referencing the target email."""

    _metadata = ModuleMetadata(
        id="email.pypi_author",
        name="PyPI Package Author Lookup",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="PyPI",
        source_url="https://pypi.org/search/",
        description="Queries PyPI public index for Python packages authored or maintained by this email.",
        category="developer",
        access_type="public_web",
        enabled=True,
        implementation_status="implemented",
        limitations=["PyPI may rate-limit automated HTML search requests."],
        timeout=7.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        clean, _, _ = _split_email(target)
        url = f"https://pypi.org/search/?q={quote(clean)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": get_settings().user_agent},
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                pkgs = re.findall(r'class="package-snippet__name">([^<]+)<', resp.text)
                if pkgs:
                    return [
                        _base_finding(
                            self,
                            target,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"PyPI: {len(pkgs)} package mention(s) found",
                            f"Matched Python packages: {', '.join(pkgs[:6])}",
                            Confidence.medium,
                            {"email": clean, "packages": pkgs[:10]},
                            profile_url=url,
                        )
                    ]
                return [
                    _base_finding(
                        self,
                        target,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        "No PyPI packages matched",
                        "No public PyPI package listings matched this email.",
                        Confidence.none,
                        {},
                    )
                ]
        except Exception as exc:
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "PyPI lookup unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]
        return []


class EmailBimiMtaStsModule(OSINTModule):
    """Inspects BIMI brand logo records, MTA-STS, and TLS-RPT posture on the email domain."""

    _metadata = ModuleMetadata(
        id="email.bimi_dkim_mta_sts",
        name="Email BIMI, MTA-STS & TLS-RPT Posture",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="DNS BIMI / MTA-STS",
        source_url="https://cloudflare-dns.com/dns-query",
        description="Inspects default._bimi, _mta-sts, and _smtp._tls DNS records to assess enterprise mail security and BIMI brand logos.",
        category="email",
        access_type="public_dns",
        enabled=True,
        implementation_status="implemented",
        limitations=["Evaluates domain-level mail security posture via public DNS."],
        timeout=6.0,
        max_requests=3,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        _, _, domain = _split_email(target)
        if not domain:
            return []
        try:
            bimi = await _doh_txt(f"default._bimi.{domain}")
            mta_sts = await _doh_txt(f"_mta-sts.{domain}")
            tls_rpt = await _doh_txt(f"_smtp._tls.{domain}")
            found_bits: list[str] = []
            bimi_logo = None
            for rec in bimi:
                if "v=bimi1" in rec.lower():
                    found_bits.append("BIMI")
                    m_l = re.search(r"l=(https?://[^\s;]+)", rec, re.IGNORECASE)
                    if m_l:
                        bimi_logo = m_l.group(1)
            if any("v=stsv1" in r.lower() for r in mta_sts):
                found_bits.append("MTA-STS")
            if any("v=tlsrptv1" in r.lower() for r in tls_rpt):
                found_bits.append("TLS-RPT")
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    f"https://cloudflare-dns.com/dns-query?name={quote(domain)}",
                    FindingStatus.info if found_bits else FindingStatus.not_found,
                    SourceStatus.succeeded if found_bits else SourceStatus.no_match,
                    f"Mail Transport Security ({domain}): {', '.join(found_bits) if found_bits else 'None'}",
                    f"Detected standards: {', '.join(found_bits) if found_bits else 'No BIMI/MTA-STS/TLS-RPT records'}."
                    + (f" BIMI Logo: {bimi_logo}" if bimi_logo else ""),
                    Confidence.high if found_bits else Confidence.low,
                    {
                        "domain": domain,
                        "bimi_records": bimi,
                        "bimi_logo_url": bimi_logo,
                        "mta_sts_records": mta_sts,
                        "tls_rpt_records": tls_rpt,
                    },
                )
            ]
        except Exception as exc:
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    "https://cloudflare-dns.com/dns-query",
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "BIMI/MTA-STS DNS check failed",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]


class EmailProviderSaaSFingerprintModule(OSINTModule):
    """Fingerprints the email domain's mail provider and corporate SaaS verification tokens via DNS MX/TXT."""

    _metadata = ModuleMetadata(
        id="email.google_workspace_check",
        name="Mail Provider & Corporate SaaS Stack Fingerprinter",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="DNS MX/TXT Stack Intel",
        source_url="https://cloudflare-dns.com/dns-query",
        description="Identifies exact mail provider (Google Workspace, M365, Proton, Proofpoint, Mimecast) and corporate SaaS tools via TXT verification tokens.",
        category="corporate",
        access_type="public_dns",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Reveals domain-level mail & SaaS infrastructure; freemail domains reflect the provider."
        ],
        timeout=6.0,
        max_requests=2,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        _, _, domain = _split_email(target)
        if not domain:
            return []
        try:
            mx_records = await _doh_mx(domain)
            txt_records = await _doh_txt(domain)
            mx_blob = " ".join(mx_records)
            provider = "Custom / Self-Hosted"
            if "google.com" in mx_blob or "googlemail.com" in mx_blob:
                provider = "Google Workspace / Gmail"
            elif "protection.outlook.com" in mx_blob:
                provider = "Microsoft 365 / Exchange Online"
            elif "protonmail.ch" in mx_blob:
                provider = "Proton Mail"
            elif "pphosted.com" in mx_blob:
                provider = "Proofpoint Enterprise Gateway"
            elif "mimecast.com" in mx_blob:
                provider = "Mimecast Enterprise Gateway"
            elif "messagingengine.com" in mx_blob:
                provider = "Fastmail"
            elif "zoho." in mx_blob:
                provider = "Zoho Mail"
            elif "cloudflare.net" in mx_blob:
                provider = "Cloudflare Email Routing"
            elif "amazonses.com" in mx_blob:
                provider = "Amazon SES"

            saas_stack: list[str] = []
            for rec in txt_records:
                low = rec.lower()
                for sig, label in _TXT_SAAS_SIGNATURES:
                    if sig in low and label not in saas_stack:
                        saas_stack.append(label)

            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    f"https://cloudflare-dns.com/dns-query?name={quote(domain)}",
                    FindingStatus.info,
                    SourceStatus.succeeded,
                    f"Mail Infrastructure ({domain}): {provider}",
                    f"Provider: {provider}"
                    + (
                        f" | Verified SaaS stack ({len(saas_stack)}): {', '.join(saas_stack[:8])}"
                        if saas_stack
                        else " | No corporate SaaS TXT tokens exposed."
                    ),
                    Confidence.high,
                    {
                        "domain": domain,
                        "mail_provider": provider,
                        "is_freemail": domain in _FREEMAIL_DOMAINS,
                        "mx_records": mx_records[:8],
                        "saas_stack": saas_stack,
                    },
                )
            ]
        except Exception as exc:
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    "https://cloudflare-dns.com/dns-query",
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Mail provider fingerprint unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]


class EmailWaybackDomainModule(OSINTModule):
    """Queries Wayback Machine CDX API for historical snapshots of custom email domains."""

    _metadata = ModuleMetadata(
        id="email.wayback_mentions",
        name="Wayback Machine Domain Archive Pivot",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="Wayback Machine",
        source_url="https://web.archive.org/cdx/search/cdx",
        description="Checks Internet Archive CDX index for historical snapshots and first-seen dates of custom email domains.",
        category="web",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Skips major freemail providers (gmail.com, outlook.com, etc.) to avoid noise."
        ],
        timeout=7.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        _, _, domain = _split_email(target)
        if not domain or domain in _FREEMAIL_DOMAINS:
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    "https://web.archive.org/",
                    FindingStatus.not_found,
                    SourceStatus.no_match,
                    "Wayback domain archive skipped (freemail provider)",
                    f"{domain} is a shared consumer email provider.",
                    Confidence.none,
                    {"domain": domain, "skipped_freemail": True},
                )
            ]
        url = (
            f"https://web.archive.org/cdx/search/cdx?url={quote(domain)}"
            "&output=json&limit=5&fl=timestamp,original,statuscode&collapse=timestamp:6"
        )
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": get_settings().user_agent},
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                rows = resp.json()
                if isinstance(rows, list) and len(rows) > 1:
                    snaps = rows[1:]
                    first_ts = str(snaps[0][0])[:8]
                    archive_url = f"https://web.archive.org/web/*/{domain}"
                    return [
                        _base_finding(
                            self,
                            target,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Wayback Machine: {len(snaps)}+ snapshot(s) for {domain}",
                            f"Earliest archived snapshot: {first_ts[:4]}-{first_ts[4:6]}-{first_ts[6:8]}",
                            Confidence.high,
                            {
                                "domain": domain,
                                "earliest_snapshot": first_ts,
                                "sample_count": len(snaps),
                            },
                            profile_url=archive_url,
                        )
                    ]
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.not_found,
                    SourceStatus.no_match,
                    f"No Wayback snapshots for {domain}",
                    "Internet Archive CDX returned no archived pages for this domain.",
                    Confidence.none,
                    {"domain": domain},
                )
            ]
        except Exception as exc:
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Wayback CDX unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]


class EmailOrcidResearcherModule(OSINTModule):
    """Queries ORCID public expanded-search API for academic researchers linked to the email."""

    _metadata = ModuleMetadata(
        id="email.orcid_researcher",
        name="ORCID Academic Researcher Lookup",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="ORCID",
        source_url="https://pub.orcid.org/v3.0/expanded-search/",
        description="Searches ORCID public registry for researcher IDs, full names, and university/institution affiliations linked to the email.",
        category="academic",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=["Only matches researchers who marked their email public in ORCID."],
        timeout=7.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        clean, _, _ = _split_email(target)
        q_expr = f'email:"{clean}"'
        url = f"https://pub.orcid.org/v3.0/expanded-search/?q={quote(q_expr)}&rows=5"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": get_settings().user_agent, "Accept": "application/json"},
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                payload = resp.json()
                results = payload.get("expanded-result") if isinstance(payload, dict) else []
                if isinstance(results, list) and results:
                    r0 = results[0]
                    oid = str(r0.get("orcid-id") or "")
                    given = str(r0.get("given-names") or "")
                    family = str(r0.get("family-names") or "")
                    full_name = f"{given} {family}".strip() or oid
                    insts = r0.get("institution-name") or []
                    prof_url = f"https://orcid.org/{oid}"
                    return [
                        _base_finding(
                            self,
                            target,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"ORCID Researcher: {full_name} ({oid})",
                            f"Affiliations: {', '.join(insts[:4]) if insts else 'Not listed'}",
                            Confidence.high,
                            {
                                "email": clean,
                                "orcid_id": oid,
                                "display_name": full_name,
                                "institutions": insts[:6],
                            },
                            profile_url=prof_url,
                        )
                    ]
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.not_found,
                    SourceStatus.no_match,
                    "No public ORCID researcher matched",
                    "ORCID public API returned 0 matches for this email.",
                    Confidence.none,
                    {},
                )
            ]
        except Exception as exc:
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "ORCID lookup unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]


class EmailHackerNewsMentionsModule(OSINTModule):
    """Searches Hacker News via Algolia public API for posts, resumes, and comments containing the email."""

    _metadata = ModuleMetadata(
        id="email.hackernews_mentions",
        name="Hacker News Public Mention Search",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="Hacker News (Algolia)",
        source_url="https://hn.algolia.com/api/v1/search",
        description="Queries Hacker News public Algolia API for exact email mentions in posts, Who's Hiring threads, and comments.",
        category="developer",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=["Only indexes public Hacker News stories and comments."],
        timeout=6.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        clean, _, _ = _split_email(target)
        q_exact = f'"{clean}"'
        url = f"https://hn.algolia.com/api/v1/search?query={quote(q_exact)}&hitsPerPage=5"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.0),
                headers={"User-Agent": get_settings().user_agent},
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                payload = resp.json()
                hits = payload.get("hits") if isinstance(payload, dict) else []
                if isinstance(hits, list) and hits:
                    authors = sorted({str(h.get("author") or "") for h in hits if h.get("author")})
                    first_id = str(hits[0].get("objectID") or "")
                    item_url = (
                        f"https://news.ycombinator.com/item?id={first_id}" if first_id else url
                    )
                    return [
                        _base_finding(
                            self,
                            target,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Hacker News: {len(hits)} public mention(s) found",
                            f"HN author(s): {', '.join(authors[:5]) or 'unknown'} | Top item: {item_url}",
                            Confidence.high,
                            {
                                "email": clean,
                                "mention_count": len(hits),
                                "hn_authors": authors[:10],
                                "username": authors[0] if authors else "",
                            },
                            profile_url=item_url,
                        )
                    ]
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.not_found,
                    SourceStatus.no_match,
                    "No Hacker News mentions found",
                    "HN Algolia API returned 0 hits for this exact email.",
                    Confidence.none,
                    {},
                )
            ]
        except Exception as exc:
            return [
                _base_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Hacker News search unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]


class EmailWebDorkPivotModule(OSINTModule):
    """Generates precision OSINT web-dork pivot URLs for exact email, document, and code mentions."""

    _metadata = ModuleMetadata(
        id="email.web_dork_pivots",
        name="Email Web Dork & Document Exposure Pivots",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="Email OSINT Dorks",
        source_url="https://duckduckgo.com/",
        description="Builds targeted public search pivots for exact email mentions, leaked PDF/DOCX metadata, GitHub code, and paste sites.",
        category="email",
        access_type="local_analysis",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Generates ready-to-open search dork URLs without triggering search-engine bot blocks."
        ],
        timeout=3.0,
        max_requests=0,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        clean, local, domain = _split_email(target)
        q_exact = f'"{clean}"'
        q_docs = f'"{clean}" (filetype:pdf OR filetype:docx OR filetype:xlsx)'
        q_code = f'"{clean}" (site:github.com OR site:gitlab.com OR site:pastebin.com)'
        dorks = {
            "google_exact": f"https://www.google.com/search?q={quote(q_exact)}",
            "duckduckgo_exact": f"https://duckduckgo.com/?q={quote(q_exact)}",
            "google_documents": f"https://www.google.com/search?q={quote(q_docs)}",
            "google_code_pastes": f"https://www.google.com/search?q={quote(q_code)}",
            "github_code": f"https://github.com/search?q={quote(q_exact)}&type=code",
            "epieos_lookup": f"https://epieos.com/?q={quote(clean)}&t=email",
            "intelx_search": f"https://intelx.io/?s={quote(clean)}",
        }
        return [
            _base_finding(
                self,
                target,
                inv_id,
                dorks["duckduckgo_exact"],
                FindingStatus.info,
                SourceStatus.succeeded,
                f"Email OSINT Dork Suite ({len(dorks)} pivots ready)",
                f"Prepared precision pivots for {clean} (exact web, PDF/DOCX exposure, GitHub/GitLab code, Epieos, IntelX).",
                Confidence.medium,
                {
                    "email": clean,
                    "local_part": local,
                    "domain": domain,
                    "pivot_urls": dorks,
                },
                profile_url=dorks["duckduckgo_exact"],
            )
        ]


def get_email_expansion_modules() -> list[OSINTModule]:
    """Return all 12 expanded Email OSINT modules for registry registration."""
    return [
        EmailLibravatarModule(),
        EmailUbuntuKeyserverModule(),
        EmailMailvelopeKeyserverModule(),
        EmailGitLabUserModule(),
        EmailNpmMaintainerModule(),
        EmailPyPIAuthorModule(),
        EmailBimiMtaStsModule(),
        EmailProviderSaaSFingerprintModule(),
        EmailWaybackDomainModule(),
        EmailOrcidResearcherModule(),
        EmailHackerNewsMentionsModule(),
        EmailWebDorkPivotModule(),
    ]
