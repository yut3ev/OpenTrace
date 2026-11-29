"""Scheduled Surveillance Monitoring, Target Diff Detection, and Alerting Engine."""

from __future__ import annotations

import hashlib
import logging
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from opentrace.api.schemas.common import TargetType
from opentrace.core.ssrf import create_safe_client, validate_safe_url

logger = logging.getLogger("opentrace.core.monitoring")


@dataclass
class SourceRequestBudget:
    """Rate budget tracking for a specific OSINT source adapter."""

    source_name: str
    max_requests_per_window: int = 60  # e.g. 60 requests
    window_seconds: int = 3600  # 1 hour
    current_count: int = 0
    window_started_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def can_consume(self) -> bool:
        now = datetime.now(UTC)
        elapsed = (now - self.window_started_at).total_seconds()
        if elapsed > self.window_seconds:
            # Reset window
            self.current_count = 0
            self.window_started_at = now
            return True
        return self.current_count < self.max_requests_per_window

    def consume(self) -> bool:
        if self.can_consume():
            self.current_count += 1
            return True
        return False

    def remaining_quota(self) -> int:
        now = datetime.now(UTC)
        if (now - self.window_started_at).total_seconds() > self.window_seconds:
            return self.max_requests_per_window
        return max(0, self.max_requests_per_window - self.current_count)


@dataclass
class MonitoredTarget:
    """A target configured for recurring scheduled surveillance."""

    target_id: str
    target_query: str
    target_type: TargetType
    interval_seconds: int = 86400  # Default 24 hours
    last_run_at: datetime | None = None
    last_snapshot_hash: str | None = None
    alert_webhook_url: str | None = None
    enabled: bool = True
    seen_finding_hashes: set[str] = field(default_factory=set)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id,
            "target_query": self.target_query,
            "target_type": self.target_type.value,
            "interval_seconds": self.interval_seconds,
            "last_run_at": self.last_run_at.isoformat() if self.last_run_at else None,
            "last_snapshot_hash": self.last_snapshot_hash,
            "alert_webhook_url": self.alert_webhook_url,
            "enabled": self.enabled,
            "known_findings_count": len(self.seen_finding_hashes),
            "created_at": self.created_at.isoformat(),
        }


class ScheduledMonitoringEngine:
    """Manages scheduled target sweeps, detects new/changed findings, and dispatches alerts."""

    def __init__(self) -> None:
        self._targets: dict[str, MonitoredTarget] = {}
        self._snapshots: dict[str, list[dict[str, Any]]] = {}  # target_id -> last_findings
        self._budgets: dict[str, SourceRequestBudget] = {}  # source_name -> SourceRequestBudget

    def set_source_budget(
        self, source_name: str, max_requests: int = 60, window_seconds: int = 3600
    ) -> SourceRequestBudget:
        """Configure request budget limit for an individual source adapter."""
        budget = SourceRequestBudget(
            source_name=source_name,
            max_requests_per_window=max_requests,
            window_seconds=window_seconds,
        )
        self._budgets[source_name.lower()] = budget
        return budget

    def get_source_budget(self, source_name: str) -> SourceRequestBudget:
        s_lower = source_name.lower()
        if s_lower not in self._budgets:
            self._budgets[s_lower] = SourceRequestBudget(source_name=source_name)
        return self._budgets[s_lower]

    def list_budgets(self) -> list[dict[str, Any]]:
        return [
            {
                "source_name": b.source_name,
                "max_requests": b.max_requests_per_window,
                "window_seconds": b.window_seconds,
                "current_count": b.current_count,
                "remaining_quota": b.remaining_quota(),
            }
            for b in self._budgets.values()
        ]

    def register_target(
        self,
        target_query: str,
        target_type: TargetType = TargetType.username,
        interval_seconds: int = 86400,
        alert_webhook_url: str | None = None,
    ) -> MonitoredTarget:
        """Register a new recurring monitoring target."""
        tid = str(uuid.uuid4())
        target = MonitoredTarget(
            target_id=tid,
            target_query=target_query,
            target_type=target_type,
            interval_seconds=interval_seconds,
            alert_webhook_url=alert_webhook_url,
        )
        self._targets[tid] = target
        return target

    def get_target(self, target_id: str) -> MonitoredTarget | None:
        return self._targets.get(target_id)

    def list_targets(self) -> list[MonitoredTarget]:
        return list(self._targets.values())

    def compute_snapshot_hash(self, findings: list[dict[str, Any]]) -> str:
        """Compute deterministic hash of positive findings state."""
        found_keys = sorted(
            [
                f"{f.get('source_name')}:{f.get('matched_identifier')}"
                for f in findings
                if f.get("status") == "found"
            ]
        )
        raw_str = "|".join(found_keys)
        return hashlib.sha256(raw_str.encode("utf-8")).hexdigest()

    def compare_snapshots(
        self,
        target: MonitoredTarget,
        new_findings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Compute differential between previous baseline and new investigation findings."""
        old_findings = self._snapshots.get(target.target_id, [])

        old_found = {f.get("source_name"): f for f in old_findings if f.get("status") == "found"}
        new_found = {f.get("source_name"): f for f in new_findings if f.get("status") == "found"}

        added_sources = [s for s in new_found if s not in old_found]
        removed_sources = [s for s in old_found if s not in new_found]

        new_hash = self.compute_snapshot_hash(new_findings)
        has_changed = (target.last_snapshot_hash is not None) and (
            target.last_snapshot_hash != new_hash
        )

        # Detect deduplicated new findings
        unseen_new_findings: list[dict[str, Any]] = []
        for f in new_findings:
            if f.get("status") == "found":
                f_hash = (
                    f.get("evidence_hash")
                    or f.get("id")
                    or f"{f.get('source_name')}:{f.get('matched_identifier')}"
                )
                if f_hash not in target.seen_finding_hashes:
                    target.seen_finding_hashes.add(f_hash)
                    unseen_new_findings.append(f)

        # Update target state
        target.last_run_at = datetime.now(UTC)
        target.last_snapshot_hash = new_hash
        self._snapshots[target.target_id] = new_findings

        return {
            "target_id": target.target_id,
            "target_query": target.target_query,
            "has_changed": has_changed or bool(added_sources or removed_sources),
            "unseen_new_findings_count": len(unseen_new_findings),
            "added_sources_count": len(added_sources),
            "added_sources": added_sources,
            "removed_sources_count": len(removed_sources),
            "removed_sources": removed_sources,
            "total_active_profiles": len(new_found),
            "snapshot_hash": new_hash,
            "compared_at": datetime.now(UTC).isoformat(),
        }

    async def dispatch_webhook_alert(
        self,
        webhook_url: str,
        diff_report: dict[str, Any],
    ) -> bool:
        """Deliver change notification to configured webhook URL using safe client."""
        try:
            validate_safe_url(webhook_url)
            payload = {
                "event": "opentrace.monitoring.target_diff_alert",
                "timestamp": datetime.now(UTC).isoformat(),
                "report": diff_report,
            }

            async with create_safe_client(timeout=5.0) as client:
                res = await client.post(webhook_url, json=payload)
                return res.status_code in (200, 201, 202, 204)
        except Exception as e:
            logger.warning(f"Failed to deliver monitoring alert to {webhook_url}: {e}")
            return False


_GLOBAL_MONITORING_ENGINE: ScheduledMonitoringEngine | None = None


def get_monitoring_engine() -> ScheduledMonitoringEngine:
    global _GLOBAL_MONITORING_ENGINE
    if _GLOBAL_MONITORING_ENGINE is None:
        _GLOBAL_MONITORING_ENGINE = ScheduledMonitoringEngine()
    return _GLOBAL_MONITORING_ENGINE
