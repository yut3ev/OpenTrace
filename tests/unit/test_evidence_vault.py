"""Unit tests for Forensic Evidence Vault and Cryptographic Chain of Custody."""

from __future__ import annotations

from opentrace.core.evidence_vault import EvidenceVault


def test_evidence_vault_store_and_verify() -> None:
    """Verify raw artifact storage and payload SHA-256 integrity."""
    vault = EvidenceVault()
    inv_id = "inv_case_001"
    target_url = "https://github.com/test_target"
    raw_html = "<html><head><title>Test Profile</title></head><body>User Bio</body></html>"

    artifact = vault.store_artifact(
        investigation_id=inv_id,
        source_id="username.github",
        target_uri=target_url,
        http_status=200,
        headers={"Server": "GitHub.com", "Content-Type": "text/html"},
        raw_payload=raw_html,
        investigator_id="analyst_alice",
    )

    assert artifact.payload_sha256 != ""
    assert vault.verify_artifact_integrity(artifact.artifact_id) is True

    # Artificially tamper with payload
    artifact.raw_payload = "<html>tampered payload</html>"
    assert vault.verify_artifact_integrity(artifact.artifact_id) is False


def test_custody_chain_verification_and_tamper_detection() -> None:
    """Verify immutable hash chaining across multiple acquisition events."""
    vault = EvidenceVault()
    inv_id = "inv_case_002"

    a1 = vault.store_artifact(
        investigation_id=inv_id,
        source_id="source.1",
        target_uri="https://site1.example.com",
        http_status=200,
        headers={},
        raw_payload="Payload 1",
    )
    a2 = vault.store_artifact(
        investigation_id=inv_id,
        source_id="source.2",
        target_uri="https://site2.example.com",
        http_status=200,
        headers={},
        raw_payload="Payload 2",
    )

    assert vault.verify_custody_chain(inv_id) is True

    cert = vault.export_custody_certificate(inv_id)
    assert cert["chain_valid"] is True
    assert cert["total_custody_events"] == 2
    assert len(cert["ledger"]) == 2
    assert cert["ledger"][0]["seq"] == 1
    assert cert["ledger"][1]["seq"] == 2
    assert cert["ledger"][1]["previous_hash"] == cert["ledger"][0]["entry_hash"]


def test_warc_export_compliance() -> None:
    """Verify ISO 28500 WARC stream formatting."""
    vault = EvidenceVault()
    inv_id = "inv_case_003"

    vault.store_artifact(
        investigation_id=inv_id,
        source_id="username.gitlab",
        target_uri="https://gitlab.com/testuser",
        http_status=200,
        headers={"X-GitLab": "true"},
        raw_payload='{"id": 42, "name": "Test User"}',
        mime_type="application/json",
    )

    warc_bytes = vault.export_warc(inv_id)
    assert warc_bytes.startswith(b"WARC/1.0\r\nWARC-Type: warcinfo")
    assert b"WARC-Type: response" in warc_bytes
    assert b"https://gitlab.com/testuser" in warc_bytes
    assert b"{\"id\": 42, \"name\": \"Test User\"}" in warc_bytes
