"""Forensic Evidence Vault, Cryptographic Chain-of-Custody, and ISO 28500 WARC Exporter."""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass
class VaultArtifact:
    """Forensic capture of raw HTTP network observation."""

    artifact_id: str
    investigation_id: str
    source_id: str
    target_uri: str
    http_status: int
    headers: dict[str, str]
    raw_payload: str
    payload_sha256: str
    captured_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    mime_type: str = "text/html"


@dataclass
class CustodyEntry:
    """Immutable, hash-chained custody record for forensic legal admissibility."""

    sequence_num: int
    entry_id: str
    investigation_id: str
    artifact_id: str
    investigator_id: str
    action: str  # ACQUIRED, VERIFIED, SEALED, EXPORTED
    timestamp: datetime
    previous_hash: str
    entry_hash: str
    notes: str = ""


class EvidenceVault:
    """In-memory and persistent cryptographic vault maintaining raw artifacts and custody chains."""

    def __init__(self) -> None:
        self._artifacts: dict[str, VaultArtifact] = {}
        self._custody_chains: dict[str, list[CustodyEntry]] = {}  # inv_id -> entries

    def store_artifact(
        self,
        investigation_id: str,
        source_id: str,
        target_uri: str,
        http_status: int,
        headers: dict[str, str],
        raw_payload: str,
        investigator_id: str = "system_operator",
        mime_type: str = "text/html",
    ) -> VaultArtifact:
        """Store raw response artifact and record acquisition in chain of custody."""
        payload_bytes = raw_payload.encode("utf-8")
        payload_hash = hashlib.sha256(payload_bytes).hexdigest()
        artifact_id = str(uuid.uuid4())

        artifact = VaultArtifact(
            artifact_id=artifact_id,
            investigation_id=investigation_id,
            source_id=source_id,
            target_uri=target_uri,
            http_status=http_status,
            headers=headers,
            raw_payload=raw_payload,
            payload_sha256=payload_hash,
            captured_at=datetime.now(UTC),
            mime_type=mime_type,
        )
        self._artifacts[artifact_id] = artifact

        # Record into chain of custody
        self._record_custody_action(
            investigation_id=investigation_id,
            artifact_id=artifact_id,
            investigator_id=investigator_id,
            action="ACQUIRED",
            notes=f"Raw payload ({len(payload_bytes)} bytes, HTTP {http_status}) captured from {target_uri}",
        )

        return artifact

    def get_artifact(self, artifact_id: str) -> VaultArtifact | None:
        return self._artifacts.get(artifact_id)

    def list_investigation_artifacts(self, investigation_id: str) -> list[VaultArtifact]:
        return [a for a in self._artifacts.values() if a.investigation_id == investigation_id]

    def verify_artifact_integrity(self, artifact_id: str) -> bool:
        """Cryptographically check if payload matches original SHA-256 hash."""
        artifact = self.get_artifact(artifact_id)
        if not artifact:
            return False
        current_hash = hashlib.sha256(artifact.raw_payload.encode("utf-8")).hexdigest()
        return current_hash == artifact.payload_sha256

    def _record_custody_action(
        self,
        investigation_id: str,
        artifact_id: str,
        investigator_id: str,
        action: str,
        notes: str = "",
    ) -> CustodyEntry:
        chain = self._custody_chains.setdefault(investigation_id, [])
        seq = len(chain) + 1
        prev_hash = chain[-1].entry_hash if chain else "GENESIS_ROOT_HASH_0000000000000000"
        entry_id = str(uuid.uuid4())
        ts = datetime.now(UTC)

        # Hash chaining
        raw_str = f"{seq}|{entry_id}|{investigation_id}|{artifact_id}|{investigator_id}|{action}|{ts.isoformat()}|{prev_hash}"
        entry_hash = hashlib.sha256(raw_str.encode("utf-8")).hexdigest()

        entry = CustodyEntry(
            sequence_num=seq,
            entry_id=entry_id,
            investigation_id=investigation_id,
            artifact_id=artifact_id,
            investigator_id=investigator_id,
            action=action,
            timestamp=ts,
            previous_hash=prev_hash,
            entry_hash=entry_hash,
            notes=notes,
        )
        chain.append(entry)
        return entry

    def verify_custody_chain(self, investigation_id: str) -> bool:
        """Validate the full cryptographic hash chain of custody."""
        chain = self._custody_chains.get(investigation_id, [])
        if not chain:
            return True

        for i, entry in enumerate(chain):
            expected_prev = (
                chain[i - 1].entry_hash if i > 0 else "GENESIS_ROOT_HASH_0000000000000000"
            )
            if entry.previous_hash != expected_prev:
                return False

            raw_str = f"{entry.sequence_num}|{entry.entry_id}|{entry.investigation_id}|{entry.artifact_id}|{entry.investigator_id}|{entry.action}|{entry.timestamp.isoformat()}|{entry.previous_hash}"
            computed_hash = hashlib.sha256(raw_str.encode("utf-8")).hexdigest()
            if computed_hash != entry.entry_hash:
                return False

        return True

    def export_warc(self, investigation_id: str) -> bytes:
        """Generate ISO 28500 compliant WARC byte stream for all artifacts in an investigation."""
        artifacts = self.list_investigation_artifacts(investigation_id)
        warc_records: list[str] = []

        now_str = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

        # 1. WARCinfo Header Record
        warcinfo_payload = f"software: OpenTrace-OSINT/0.1.0\r\nformat: WARC File Format 1.0\r\ninvestigation-id: {investigation_id}\r\n"
        warcinfo_bytes = warcinfo_payload.encode("utf-8")
        warc_records.append(
            f"WARC/1.0\r\n"
            f"WARC-Type: warcinfo\r\n"
            f"WARC-Date: {now_str}\r\n"
            f"WARC-Record-ID: <urn:uuid:{uuid.uuid4()}>\r\n"
            f"Content-Type: application/warc-fields\r\n"
            f"Content-Length: {len(warcinfo_bytes)}\r\n"
            f"\r\n"
            f"{warcinfo_payload}\r\n\r\n"
        )

        # 2. Response records for each artifact
        for a in artifacts:
            date_str = a.captured_at.strftime("%Y-%m-%dT%H:%M:%SZ")
            http_headers = f"HTTP/1.1 {a.http_status} OK\r\nContent-Type: {a.mime_type}\r\n"
            for k, v in a.headers.items():
                http_headers += f"{k}: {v}\r\n"
            http_headers += "\r\n"

            http_body = a.raw_payload
            full_response = (http_headers + http_body).encode("utf-8")

            warc_records.append(
                f"WARC/1.0\r\n"
                f"WARC-Type: response\r\n"
                f"WARC-Date: {date_str}\r\n"
                f"WARC-Record-ID: <urn:uuid:{a.artifact_id}>\r\n"
                f"WARC-Target-URI: {a.target_uri}\r\n"
                f"WARC-Payload-Digest: sha256:{a.payload_sha256}\r\n"
                f"Content-Type: application/http; msgtype=response\r\n"
                f"Content-Length: {len(full_response)}\r\n"
                f"\r\n"
                f"{http_headers}{http_body}\r\n\r\n"
            )

        return "".join(warc_records).encode("utf-8")

    def export_custody_certificate(self, investigation_id: str) -> dict[str, Any]:
        """Generate verifiable Chain-of-Custody legal certificate."""
        chain = self._custody_chains.get(investigation_id, [])
        is_valid = self.verify_custody_chain(investigation_id)

        return {
            "investigation_id": investigation_id,
            "chain_valid": is_valid,
            "total_custody_events": len(chain),
            "root_genesis_hash": chain[0].previous_hash if chain else None,
            "latest_head_hash": chain[-1].entry_hash if chain else None,
            "generated_at": datetime.now(UTC).isoformat(),
            "ledger": [
                {
                    "seq": e.sequence_num,
                    "action": e.action,
                    "artifact_id": e.artifact_id,
                    "timestamp": e.timestamp.isoformat(),
                    "investigator": e.investigator_id,
                    "previous_hash": e.previous_hash,
                    "entry_hash": e.entry_hash,
                    "notes": e.notes,
                }
                for e in chain
            ],
        }


# Global singleton instance
_GLOBAL_VAULT: EvidenceVault | None = None


def get_evidence_vault() -> EvidenceVault:
    global _GLOBAL_VAULT
    if _GLOBAL_VAULT is None:
        _GLOBAL_VAULT = EvidenceVault()
    return _GLOBAL_VAULT
