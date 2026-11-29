"""Unit tests for Case Management Engine."""

import pytest

from opentrace.core.case_management import CaseManager


@pytest.fixture
def case_mgr(tmp_path):
    db_file = tmp_path / "test_cases.db"
    return CaseManager(db_path=str(db_file))


def test_create_and_get_case(case_mgr):
    case = case_mgr.create_case(
        title="Operation CyberWatch",
        description="OSINT investigation into coordinated bot activity.",
        priority="high",
        classification="confidential",
        tags=["botnet", "recon"],
    )

    assert case.case_id.startswith("case-")
    assert case.title == "Operation CyberWatch"
    assert case.status == "open"
    assert len(case.timeline) == 1
    assert case.timeline[0].kind == "case_created"

    retrieved = case_mgr.get_case(case.case_id)
    assert retrieved is not None
    assert retrieved.title == case.title
    assert retrieved.priority == "high"


def test_add_target_and_evidence(case_mgr):
    case = case_mgr.create_case(title="Fraud Target Investigation", description="Test fraud case")

    target = case_mgr.add_target(
        case_id=case.case_id,
        target_type="username",
        target_value="suspicious_actor",
        notes="Primary threat actor handle",
    )
    assert target.target_id.startswith("tgt-")
    assert target.target_value == "suspicious_actor"

    evidence = case_mgr.pin_evidence(
        case_id=case.case_id,
        finding_id="find-123",
        source_name="github",
        title="Verified GitHub Account",
        raw_hash_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        url="https://github.com/suspicious_actor",
        custody_ref="custody-001",
    )
    assert evidence.evidence_id.startswith("ev-")

    # Add cross relationship
    rel = case_mgr.add_relationship(
        case_id=case.case_id,
        source_entity="suspicious_actor",
        destination_entity="actor@proton.me",
        relationship_type="shared_email",
        is_verified=True,
        confidence="confirmed",
        provenance="Found in commit log author field",
    )
    assert rel.relationship_id.startswith("rel-")

    # Add Note
    note = case_mgr.add_note(
        case_id=case.case_id,
        author="Senior Analyst",
        content="Commit author confirms email link to username.",
    )
    assert note.note_id.startswith("note-")

    # Fetch updated case
    updated = case_mgr.get_case(case.case_id)
    assert len(updated.targets) == 1
    assert len(updated.evidence_items) == 1
    assert len(updated.relationships) == 1
    assert len(updated.notes) == 1
    assert (
        len(updated.timeline) == 5
    )  # created, target_added, evidence_pinned, rel_created, note_added


def test_generate_case_report(case_mgr):
    case = case_mgr.create_case(
        title="Executive Intelligence Dossier",
        description="Detailed dossier of corporate impersonation campaign.",
    )
    case_mgr.add_target(case.case_id, "domain", "phishing-portal.com")
    case_mgr.pin_evidence(
        case.case_id,
        finding_id=None,
        source_name="whois",
        title="Registrant details",
        raw_hash_sha256="abcd1234efgh5678",
    )

    report_md = case_mgr.generate_case_report(case.case_id, fmt="markdown")
    assert "OPENTRACE INVESTIGATION CASE REPORT" in report_md
    assert any(
        line.startswith("| `domain` | **phishing-portal.com** |") for line in report_md.splitlines()
    )
    assert "abcd1234efgh5678" in report_md

    report_json = case_mgr.generate_case_report(case.case_id, fmt="json")
    assert '"title": "Executive Intelligence Dossier"' in report_json
