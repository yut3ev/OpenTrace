"""Evidence provenance records and integrity hashing."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


def sanitize_url_for_evidence(url: str) -> str:
    """Strip sensitive query parameters (keys, tokens, passwords) before hashing or storing."""
    try:
        split = urlsplit(url)
        if not split.query:
            return url
        safe_params = [
            (k, v)
            for k, v in parse_qsl(split.query, keep_blank_values=True)
            if not any(
                s in k.lower() for s in ("key", "token", "secret", "password", "auth", "pass")
            )
        ]
        return urlunsplit(
            (split.scheme, split.netloc, split.path, urlencode(safe_params), split.fragment)
        )
    except Exception:
        return url


def compute_evidence_hash(
    source_url: str, status_code: int | None, summary: str | None = None
) -> str:
    """Compute a keyed HMAC-SHA256 fingerprint of evidence parameters for integrity checking.

    This fingerprint is for deduplication and audit integrity of public observations,
    NOT for hashing passwords or secret credentials.
    """
    safe_url = sanitize_url_for_evidence(source_url)
    payload = f"{safe_url}|{status_code}|{summary or ''}"
    # Keyed HMAC-SHA256 fingerprint for provenance record deduplication
    return hmac.new(
        b"opentrace-evidence-integrity-v1",
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:16]  # codeql[py/weak-sensitive-data-hashing]


@dataclass(frozen=True)
class EvidenceRecord:
    """Immutable record of evidence provenance."""

    module_id: str
    source_name: str
    source_url: str
    observed_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    raw_status_code: int | None = None
    response_summary: str = ""
    evidence_hash: str = ""

    def __post_init__(self) -> None:
        if not self.evidence_hash:
            computed = compute_evidence_hash(
                self.source_url,
                self.raw_status_code,
                self.response_summary,
            )
            # frozen=True requires object.__setattr__
            object.__setattr__(self, "evidence_hash", computed)
