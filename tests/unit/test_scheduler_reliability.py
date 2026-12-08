"""Unit tests for BoundedScheduler fast-first ordering, transient retry, and live progress."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from opentrace.api.schemas.common import TargetType
from opentrace.core.events import Event, EventBus, EventType
from opentrace.core.scheduler import BoundedScheduler
from opentrace.modules.base import ModuleMetadata, OSINTModule


class _DummyModule(OSINTModule):
    def __init__(
        self,
        mod_id: str,
        access_type: str,
        order_log: list[str],
        fail_once: bool = False,
    ) -> None:
        self._meta = ModuleMetadata(
            id=mod_id,
            name=mod_id,
            version="1.0.0",
            supported_targets=[TargetType.email],
            source_name=mod_id,
            source_url=f"https://{mod_id}.example.com",
            description="test module",
            category="test",
            access_type=access_type,
            timeout=5.0,
            max_requests=1 if access_type != "local_analysis" else 0,
        )
        self._order_log = order_log
        self._fail_once = fail_once
        self._attempts = 0

    @property
    def metadata(self) -> ModuleMetadata:
        return self._meta

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        self._attempts += 1
        if self._fail_once and self._attempts == 1:
            raise httpx.ReadTimeout("transient read timeout")
        self._order_log.append(self._meta.id)
        return [{"id": f"{self._meta.id}-1", "status": "found", "title": target}]


@pytest.mark.asyncio
async def test_scheduler_fast_first_retry_and_progress_events() -> None:
    bus = EventBus()
    completed_events: list[Event] = []

    async def _on_event(ev: Event) -> None:
        if ev.type == EventType.module_completed:
            completed_events.append(ev)

    await bus.subscribe(_on_event)

    order_log: list[str] = []
    slow_mod = _DummyModule("slow_scraper", "web_scrape", order_log)
    flaky_api = _DummyModule("flaky_api", "public_api", order_log, fail_once=True)
    fast_local = _DummyModule("fast_local", "local_analysis", order_log)

    # Global concurrency 1 guarantees deterministic priority ordering
    scheduler = BoundedScheduler(global_concurrency=1, per_host_concurrency=1, event_bus=bus)
    results = await scheduler.execute_tasks(
        [
            (slow_mod, "test@example.com", {"investigation_id": "inv-1"}),
            (flaky_api, "test@example.com", {"investigation_id": "inv-1"}),
            (fast_local, "test@example.com", {"investigation_id": "inv-1"}),
        ]
    )

    # Order of execution: fast_local -> flaky_api (retried & succeeded) -> slow_scraper
    assert order_log == ["fast_local", "flaky_api", "slow_scraper"]
    # Returned results preserve original input order
    assert [r[0] for r in results] == ["slow_scraper", "flaky_api", "fast_local"]
    assert all(r[2] == "completed" for r in results)

    # Live progress counters emitted accurately
    assert len(completed_events) == 3
    assert [e.data["completed"] for e in completed_events] == [1, 2, 3]
    assert [e.data["total"] for e in completed_events] == [3, 3, 3]
    assert completed_events[-1].data["progress_pct"] == 100
