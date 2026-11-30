"""Unit tests for the opentrace.audit self-verification engine."""

from __future__ import annotations

from opentrace.audit import ProjectAuditor


def test_project_auditor_run_all() -> None:
    """Verify that ProjectAuditor runs all checks and passes without failure."""
    auditor = ProjectAuditor(include_live=False)
    report = auditor.run_all()

    assert report.total_checks >= 12
    assert report.failed_checks == 0
    assert report.passed_checks == report.total_checks
    assert report.total_duration_ms > 0

    # Verify categories present
    categories = {c.category for c in report.checks}
    assert "security" in categories
    assert "backend_api" in categories
    assert "sources" in categories
    assert "database" in categories
    assert "frontend" in categories

    # Verify report formats
    report_dict = report.to_dict()
    assert report_dict["total_checks"] == report.total_checks

    markdown = report.to_markdown()
    assert "# OpenTrace-OSINT — Self-Verification & Audit Report" in markdown
    assert "## Summary Metrics" in markdown
