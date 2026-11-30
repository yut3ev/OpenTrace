"""Unit tests for GitLeak API integration and GitHub intelligence enrichment."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from opentrace.api.schemas.common import FindingStatus, SourceStatus, TargetType
from opentrace.core.correlation import build_edges, extract_entities, is_genuine_account_finding
from opentrace.core.profile_enricher import ProfileEnricher
from opentrace.modules.usernames.gitleak import (
    GitLeakUsernameModule,
    estimate_timezone_from_peak_hour,
)

MOCK_GITLEAK_OCTOCAT_PAYLOAD = {
    "emails": [
        {
            "email": "octocat@nowhere.com",
            "committer": "The Octocat",
            "commitUrl": "https://github.com/thecount1986/octocat.github.io/commit/c0e4a095428f36b81f0bd4239d353f71918cbef3",
        },
        {
            "email": "support+octocat@github.com",
            "committer": "The Octocat",
            "commitUrl": "https://github.com/patriciaramz/hello-world-reading-training/commit/b1b3f9723831141a31a1a7252a213e216ea76e56",
        },
    ],
    "metadata": {
        "totalCommitsProcessed": 15,
        "emailsFound": 3,
        "filteredEmails": 1,
        "filteredOutEmails": ["octocat@users.noreply.github.com"],
        "executionTimeMs": 1250,
        "discoveredUsernames": ["The Octocat", "octocat"],
        "activityHeatmap": {
            "heatmapData": [{"hour": 15, "count": 4, "exactTimes": [12, 14, 18, 20]}],
            "totalCommits": 15,
            "peakActivity": {"hour": 15, "count": 4},
            "averagePerHour": 1,
        },
        "gpgKeys": [],
        "sshKeys": [
            {
                "id": 1306333,
                "key": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCoQ9S7V+CufAgwoehnf2TqsJ9LTsu8pUA3FgpS2mdVwcMcTs++8P5sQcXHLtDmNLpWN4k7NQgxaY1oXy5e25x/4VhXaJXWEt3luSw+Phv/PB2+aGLvqCUirsLTAD2r7ieMhd/pcVf/HlhNUQgnO1mupdbDyqZoGD/uCcJiYav8i/V7nJWJouHA8yq31XS2yqXp9m3VC7UZZHzUsVJA9Us5YqF0hKYeaGruIHR2bwoDF9ZFMss5t6/pzxMljU/ccYwvvRDdI7WX4o4+zLuZ6RWvsU6LGbbb0pQdB72tlV41fSefwFsk4JRdKbyV3Xjf25pV4IXOTcqhy+4JTB/jXxrF",
                "created_at": "2014-03-04T00:00:00Z",
                "last_used": "2026-11-26T17:56:24Z",
            }
        ],
        "userProfile": {
            "login": "octocat",
            "name": "The Octocat",
            "bio": "GitHub Mascot & Developer",
            "company": "@github",
            "location": "San Francisco",
            "blog": "https://github.blog",
            "twitter_username": None,
            "avatar_url": "https://avatars.githubusercontent.com/u/583231?v=4",
            "public_repos": 8,
            "public_gists": 8,
            "followers": 25000,
            "following": 9,
            "created_at": "2011-01-25T18:44:36Z",
            "updated_at": "2026-11-22T12:47:20Z",
        },
    },
}


def test_timezone_estimation():
    """Verify timezone offset estimation from peak commit hours."""
    # Peak at 15:00 UTC -> 14 - 15 = -1 => UTC-01:00
    tz1 = estimate_timezone_from_peak_hour(15)
    assert tz1 is not None
    assert tz1["peak_commit_hour_utc"] == 15
    assert tz1["estimated_offset_hours"] == -1
    assert "UTC-01:00" in tz1["summary"]

    # Peak at 10:00 UTC -> 14 - 10 = +4 => UTC+04:00
    tz2 = estimate_timezone_from_peak_hour(10)
    assert tz2 is not None
    assert tz2["estimated_offset_hours"] == 4
    assert "UTC+04:00" in tz2["summary"]

    # Invalid hour
    assert estimate_timezone_from_peak_hour(None) is None
    assert estimate_timezone_from_peak_hour(25) is None


@pytest.mark.asyncio
async def test_gitleak_successful_extraction():
    """Verify full GitLeak extraction for a valid GitHub username."""
    mod = GitLeakUsernameModule()

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = MOCK_GITLEAK_OCTOCAT_PAYLOAD

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=mock_resp):
        findings = await mod.run("octocat", context={"investigation_id": "inv-gitleak"})

    # Should produce 1 primary finding + 2 commit email findings
    assert len(findings) == 3

    main_f = findings[0]
    assert main_f["status"] == FindingStatus.found.value
    assert main_f["finding_type"] == "account_enrichment"
    assert main_f["display_name"] == "The Octocat"
    assert main_f["username"] == "octocat"
    data = main_f["data"]
    assert data["total_commits_processed"] == 15
    assert len(data["commit_emails"]) == 2
    assert len(data["filtered_out_emails"]) == 1
    assert data["filtered_out_emails"][0]["email"] == "octocat@users.noreply.github.com"
    assert len(data["ssh_keys"]) == 1
    assert data["ssh_keys"][0]["key_type"] == "ssh-rsa"
    # Never private keys
    assert "PRIVATE KEY" not in data["ssh_keys"][0]["key_preview"]

    # Verify commit email candidate findings
    email_f1 = findings[1]
    assert email_f1["finding_type"] == "public_commit_email_candidate"
    assert email_f1["verification_status"] == "candidate"
    assert email_f1["status"] == FindingStatus.info.value
    assert email_f1["data"]["email"] == "octocat@nowhere.com"
    assert email_f1["data"]["is_verified_owner"] is False
    assert "thecount1986/octocat.github.io" in email_f1["data"]["commit_url"]

    email_f2 = findings[2]
    assert email_f2["finding_type"] == "public_commit_email_candidate"
    assert email_f2["data"]["email"] == "support+octocat@github.com"
    assert email_f2["data"]["committer_name"] == "The Octocat"


@pytest.mark.asyncio
async def test_gitleak_error_handling():
    """Verify robust handling of invalid usernames, 404, 429, and 500 responses."""
    mod = GitLeakUsernameModule()

    # 1. Invalid username characters
    res_inv = await mod.run("bad username!@", context={"investigation_id": "inv-err"})
    assert len(res_inv) == 1
    assert res_inv[0]["status"] == FindingStatus.error.value
    assert res_inv[0]["finding_type"] == "error"

    # 2. 404 Not Found
    resp_404 = MagicMock()
    resp_404.status_code = 404
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_404):
        res_404 = await mod.run("nonexistent-dev-12345", context={"investigation_id": "inv-err"})
        assert len(res_404) == 1
        assert res_404[0]["status"] == FindingStatus.not_found.value
        assert res_404[0]["source_status"] == SourceStatus.no_match.value

    # 3. 429 Rate Limited (must NOT be treated as not_found)
    resp_429 = MagicMock()
    resp_429.status_code = 429
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_429):
        res_429 = await mod.run("octocat", context={"investigation_id": "inv-err"})
        assert len(res_429) == 1
        assert res_429[0]["status"] == FindingStatus.unknown.value
        assert res_429[0]["source_status"] == SourceStatus.rate_limited.value
        assert res_429[0]["finding_type"] == "rate_limited"

    # 4. 503 Service Unavailable (must NOT be treated as not_found)
    resp_503 = MagicMock()
    resp_503.status_code = 503
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_503):
        res_503 = await mod.run("octocat", context={"investigation_id": "inv-err"})
        assert len(res_503) == 1
        assert res_503[0]["status"] == FindingStatus.unknown.value
        assert res_503[0]["source_status"] == SourceStatus.unavailable.value


def test_profile_enricher_merges_gitleak_without_duplicates():
    """Verify ProfileEnricher merges GitLeak intelligence into GitHub account without duplicate accounts."""
    gh_finding = {
        "id": "f-gh",
        "module_id": "username.github",
        "target_type": "username",
        "source_name": "GitHub",
        "status": "found",
        "finding_type": "verified_account",
        "profile_url": "https://github.com/octocat",
        "data": {
            "username": "octocat",
            "display_name": "The Octocat",
            "avatar_url": "https://avatars.githubusercontent.com/u/583231?v=4",
            "public_repos": 8,
            "followers": 25000,
        },
    }

    gitleak_finding = {
        "id": "f-gitleak",
        "module_id": "username.gitleak",
        "target_type": "username",
        "source_name": "GitLeak",
        "status": "found",
        "finding_type": "account_enrichment",
        "profile_url": "https://github.com/octocat",
        "data": {
            "username": "octocat",
            "user_profile": {
                "name": "The Octocat",
                "bio": "Mascot & Developer",
                "location": "San Francisco",
                "blog": "https://github.blog",
            },
            "total_commits_processed": 15,
            "emails_found": 2,
            "filtered_emails_count": 1,
            "commit_emails": [
                {
                    "email": "octocat@nowhere.com",
                    "committer": "The Octocat",
                    "commit_url": "https://github.com/octocat/repo/commit/123",
                    "classification": "public_commit_email_candidate",
                    "provider": "GitLeak",
                    "verification_status": "candidate",
                    "is_verified_owner": False,
                    "is_noreply": False,
                }
            ],
            "filtered_out_emails": [
                {
                    "email": "octocat@users.noreply.github.com",
                    "classification": "github_noreply_address",
                    "provider": "GitLeak",
                    "verification_status": "unverified",
                    "is_verified_owner": False,
                    "is_noreply": True,
                }
            ],
            "ssh_keys": [
                {
                    "id": 1234,
                    "key_type": "ssh-rsa",
                    "fingerprint_sha256": "abcd1234efgh5678",
                    "key_preview": "ssh-rsa AAAAB3NzaC1yc2E...",
                    "created_at": "2014-03-04T00:00:00Z",
                }
            ],
            "activity_heatmap": {"peakActivity": {"hour": 15, "count": 4}},
            "estimated_timezone": {"summary": "UTC-01:00", "peak_commit_hour_utc": 15},
        },
    }

    enricher = ProfileEnricher()
    profile = enricher.enrich(
        target_query="octocat",
        target_type=TargetType.username,
        findings=[gh_finding, gitleak_finding],
    )

    # Exactly ONE GitHub account card must exist (no duplicate GitLeak card)
    assert len(profile.accounts) == 1
    acc = profile.accounts[0]
    assert acc.platform == "GitHub"
    assert acc.username == "octocat"
    assert acc.bio == "Mascot & Developer"
    assert acc.location == "San Francisco"
    assert acc.website == "https://github.blog"

    # Enriched developer activity
    assert acc.developer_activity is not None
    assert acc.developer_activity["total_commits_processed"] == 15
    assert acc.developer_activity["estimated_timezone"]["summary"] == "UTC-01:00"

    # Public emails
    assert len(acc.public_emails) == 2
    assert acc.public_emails[0]["email"] == "octocat@nowhere.com"
    assert acc.public_emails[0]["classification"] == "public_commit_email_candidate"
    assert acc.public_emails[0]["is_verified_owner"] is False

    # Cryptographic keys
    assert len(acc.cryptographic_keys) == 1
    assert acc.cryptographic_keys[0]["fingerprint_sha256"] == "abcd1234efgh5678"


def test_commit_email_candidate_not_pivoted_as_account_entity():
    """Verify commit emails are extracted as commit_email entities, preventing unverified recursive pivoting."""
    findings = [
        {
            "id": "f-email-candidate",
            "module_id": "username.gitleak",
            "target_type": "email",
            "matched_identifier": "octocat",
            "status": "info",
            "finding_type": "public_commit_email_candidate",
            "data": {
                "email": "octocat@nowhere.com",
                "email_classification": "public_commit_email_candidate",
                "github_username": "octocat",
                "committer_name": "The Octocat",
                "commit_url": "https://github.com/octocat/repo/commit/123",
            },
        },
        {
            "id": "f-gitleak-main",
            "module_id": "username.gitleak",
            "target_type": "username",
            "matched_identifier": "octocat",
            "status": "found",
            "finding_type": "account_enrichment",
            "data": {
                "username": "octocat",
                "ssh_keys": [{"fingerprint_sha256": "fp123456", "key_type": "ssh-rsa"}],
            },
        },
    ]

    assert not is_genuine_account_finding(findings[0])

    entities = extract_entities(findings)
    # The commit email must have type 'commit_email', NOT 'email'
    commit_entities = [e for e in entities if e.type == "commit_email"]
    normal_email_entities = [e for e in entities if e.type == "email"]

    assert len(commit_entities) == 1
    assert commit_entities[0].value == "octocat@nowhere.com"
    assert "candidate" in commit_entities[0].display_label
    assert len(normal_email_entities) == 0

    # Public SSH key entity
    pubkey_entities = [e for e in entities if e.type == "public_key"]
    assert len(pubkey_entities) == 1
    assert pubkey_entities[0].value == "fp123456"

    # Edges
    edges = build_edges(entities, findings)
    email_edges = [ed for ed in edges if ed.relation == "authored_commits_with"]
    assert len(email_edges) == 1
    assert email_edges[0].label == "candidate"
    assert email_edges[0].provenance_source == "GitLeak"


def test_commit_email_findings_do_not_create_duplicate_github_accounts():
    """Verify that multiple commit email findings alongside GitLeak main finding create only 1 GitHub account."""
    findings = [
        {
            "id": "f-gitleak-main",
            "module_id": "username.gitleak",
            "source_name": "GitLeak",
            "target_type": "username",
            "matched_identifier": "octocat",
            "status": "found",
            "finding_type": "account_enrichment",
            "data": {
                "username": "octocat",
                "commit_emails": [{"email": "octocat@nowhere.com"}],
                "followers": 42,
            },
        },
        {
            "id": "f-email-1",
            "module_id": "username.gitleak",
            "source_name": "GitLeak",
            "target_type": "email",
            "matched_identifier": "octocat@nowhere.com",
            "status": "info",
            "finding_type": "public_commit_email_candidate",
            "data": {
                "email": "octocat@nowhere.com",
                "github_username": "octocat",
            },
        },
        {
            "id": "f-email-2",
            "module_id": "username.gitleak",
            "source_name": "GitLeak",
            "target_type": "email",
            "matched_identifier": "support+octocat@github.com",
            "status": "info",
            "finding_type": "public_commit_email_candidate",
            "data": {
                "email": "support+octocat@github.com",
                "github_username": "octocat",
            },
        },
    ]

    enricher = ProfileEnricher()
    profile = enricher.enrich("octocat", TargetType.username, findings)
    assert len(profile.accounts) == 1
    assert profile.accounts[0].username == "octocat"
    assert len(profile.accounts[0].public_emails) == 2


def test_wmn_adapter_url_formatting_with_account_placeholder():
    """Verify WhatsMyName adapter correctly formats {account} placeholders in URL patterns."""
    from opentrace.modules.usernames.whatsmyname import WhatsMyNameAdapter, WMNRule

    rule = WMNRule(
        name="247Sports",
        uri_check="https://247sports.com/User/{account}/",
        e_code=200,
        e_string="",
        m_string="User Not Found",
        category="sports",
        url_main="https://247sports.com/",
    )
    adapter = WhatsMyNameAdapter(rule)
    assert adapter.get_url("alice") == "https://247sports.com/User/alice/"
    assert adapter.get_profile_url("alice") == "https://247sports.com/User/alice/"
