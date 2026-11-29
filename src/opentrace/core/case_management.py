"""
Case Management Engine for OpenTrace OSINT.
Provides structured multi-target investigation cases, evidence pinning,
collaborative analyst notes, unified case timeline, and intelligence reports.
"""

from __future__ import annotations

import datetime
import json
import os
import sqlite3
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

CaseStatus = Literal["open", "in_progress", "pending_review", "closed", "archived"]
CasePriority = Literal["low", "medium", "high", "critical"]
CaseClassification = Literal["unclassified", "confidential", "restricted", "secret"]


@dataclass
class CaseTarget:
    target_id: str
    target_type: str  # username, email, phone, domain, name
    target_value: str
    investigation_id: str | None = None
    added_at: str = field(default_factory=lambda: datetime.datetime.now(datetime.UTC).isoformat())
    notes: str = ""


@dataclass
class CaseEvidenceItem:
    evidence_id: str
    finding_id: str | None
    source_name: str
    title: str
    raw_hash_sha256: str
    url: str | None = None
    pinned_by: str = "analyst"
    pinned_at: str = field(default_factory=lambda: datetime.datetime.now(datetime.UTC).isoformat())
    custody_ref: str | None = None
    notes: str = ""


@dataclass
class CaseNote:
    note_id: str
    author: str
    content: str
    created_at: str = field(default_factory=lambda: datetime.datetime.now(datetime.UTC).isoformat())
    tags: list[str] = field(default_factory=list)


@dataclass
class CaseTimelineEvent:
    event_id: str
    kind: str  # target_added, evidence_pinned, note_added, status_change, relationship_created
    summary: str
    timestamp: str = field(default_factory=lambda: datetime.datetime.now(datetime.UTC).isoformat())
    actor: str = "analyst"
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseRelationship:
    relationship_id: str
    source_entity: str
    destination_entity: str
    relationship_type: str  # alias_of, shared_email, same_phone, registered_domain, colleague
    is_verified: bool = True
    confidence: str = "high"  # confirmed, high, probable, unverified
    provenance: str = ""
    created_at: str = field(default_factory=lambda: datetime.datetime.now(datetime.UTC).isoformat())


@dataclass
class InvestigationCase:
    case_id: str
    title: str
    description: str
    owner_id: str | None = None
    priority: CasePriority = "medium"
    status: CaseStatus = "open"
    classification: CaseClassification = "unclassified"
    tags: list[str] = field(default_factory=list)
    targets: list[CaseTarget] = field(default_factory=list)
    evidence_items: list[CaseEvidenceItem] = field(default_factory=list)
    notes: list[CaseNote] = field(default_factory=list)
    timeline: list[CaseTimelineEvent] = field(default_factory=list)
    relationships: list[CaseRelationship] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.datetime.now(datetime.UTC).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.datetime.now(datetime.UTC).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class CaseManager:
    """Manages full lifecycle of multi-target OSINT investigation cases."""

    def __init__(self, db_path: str | Path | None = None):
        if db_path is None:
            data_dir = Path("data")
            data_dir.mkdir(parents=True, exist_ok=True)
            self.db_path = str(data_dir / "cases.db")
        else:
            self.db_path = str(db_path)
            os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)

        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._get_connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    case_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    owner_id TEXT,
                    priority TEXT NOT NULL,
                    status TEXT NOT NULL,
                    classification TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    targets_json TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    notes_json TEXT NOT NULL,
                    timeline_json TEXT NOT NULL,
                    relationships_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _row_to_case(self, row: sqlite3.Row) -> InvestigationCase:
        raw_targets = json.loads(row["targets_json"])
        raw_evidence = json.loads(row["evidence_json"])
        raw_notes = json.loads(row["notes_json"])
        raw_timeline = json.loads(row["timeline_json"])
        raw_relations = json.loads(row["relationships_json"])

        targets = [CaseTarget(**t) for t in raw_targets]
        evidence = [CaseEvidenceItem(**e) for e in raw_evidence]
        notes = [CaseNote(**n) for n in raw_notes]
        timeline = [CaseTimelineEvent(**tl) for tl in raw_timeline]
        relationships = [CaseRelationship(**r) for r in raw_relations]

        return InvestigationCase(
            case_id=row["case_id"],
            title=row["title"],
            description=row["description"],
            owner_id=row["owner_id"],
            priority=row["priority"],
            status=row["status"],
            classification=row["classification"],
            tags=json.loads(row["tags_json"]),
            targets=targets,
            evidence_items=evidence,
            notes=notes,
            timeline=timeline,
            relationships=relationships,
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def create_case(
        self,
        title: str,
        description: str,
        owner_id: str | None = None,
        priority: CasePriority = "medium",
        classification: CaseClassification = "unclassified",
        tags: list[str] | None = None,
    ) -> InvestigationCase:
        case_id = f"case-{uuid.uuid4().hex[:12]}"
        now = datetime.datetime.now(datetime.UTC).isoformat()

        init_event = CaseTimelineEvent(
            event_id=f"evt-{uuid.uuid4().hex[:8]}",
            kind="case_created",
            summary=f"Case '{title}' initialized by lead investigator.",
            timestamp=now,
            actor=owner_id or "lead_analyst",
        )

        case = InvestigationCase(
            case_id=case_id,
            title=title,
            description=description,
            owner_id=owner_id,
            priority=priority,
            status="open",
            classification=classification,
            tags=tags or [],
            timeline=[init_event],
            created_at=now,
            updated_at=now,
        )

        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO cases (
                    case_id, title, description, owner_id, priority, status,
                    classification, tags_json, targets_json, evidence_json,
                    notes_json, timeline_json, relationships_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case.case_id,
                    case.title,
                    case.description,
                    case.owner_id,
                    case.priority,
                    case.status,
                    case.classification,
                    json.dumps(case.tags),
                    json.dumps([asdict(t) for t in case.targets]),
                    json.dumps([asdict(e) for e in case.evidence_items]),
                    json.dumps([asdict(n) for n in case.notes]),
                    json.dumps([asdict(tl) for tl in case.timeline]),
                    json.dumps([asdict(r) for r in case.relationships]),
                    case.created_at,
                    case.updated_at,
                ),
            )
            conn.commit()

        return case

    def get_case(self, case_id: str, owner_id: str | None = None) -> InvestigationCase | None:
        with self._get_connection() as conn:
            if owner_id:
                cursor = conn.execute(
                    "SELECT * FROM cases WHERE case_id = ? AND (owner_id = ? OR owner_id IS NULL)",
                    (case_id, owner_id),
                )
            else:
                cursor = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,))
            row = cursor.fetchone()
            if not row:
                return None
            return self._row_to_case(row)

    def list_cases(self, owner_id: str | None = None, limit: int = 50) -> list[InvestigationCase]:
        with self._get_connection() as conn:
            if owner_id:
                cursor = conn.execute(
                    "SELECT * FROM cases WHERE owner_id = ? OR owner_id IS NULL ORDER BY updated_at DESC LIMIT ?",
                    (owner_id, limit),
                )
            else:
                cursor = conn.execute(
                    "SELECT * FROM cases ORDER BY updated_at DESC LIMIT ?", (limit,)
                )
            return [self._row_to_case(r) for r in cursor.fetchall()]

    def update_case(self, case: InvestigationCase) -> None:
        case.updated_at = datetime.datetime.now(datetime.UTC).isoformat()
        with self._get_connection() as conn:
            conn.execute(
                """
                UPDATE cases SET
                    title = ?, description = ?, priority = ?, status = ?,
                    classification = ?, tags_json = ?, targets_json = ?,
                    evidence_json = ?, notes_json = ?, timeline_json = ?,
                    relationships_json = ?, updated_at = ?
                WHERE case_id = ?
                """,
                (
                    case.title,
                    case.description,
                    case.priority,
                    case.status,
                    case.classification,
                    json.dumps(case.tags),
                    json.dumps([asdict(t) for t in case.targets]),
                    json.dumps([asdict(e) for e in case.evidence_items]),
                    json.dumps([asdict(n) for n in case.notes]),
                    json.dumps([asdict(tl) for tl in case.timeline]),
                    json.dumps([asdict(r) for r in case.relationships]),
                    case.updated_at,
                    case.case_id,
                ),
            )
            conn.commit()

    def delete_case(self, case_id: str, owner_id: str | None = None) -> bool:
        with self._get_connection() as conn:
            if owner_id:
                res = conn.execute(
                    "DELETE FROM cases WHERE case_id = ? AND (owner_id = ? OR owner_id IS NULL)",
                    (case_id, owner_id),
                )
            else:
                res = conn.execute("DELETE FROM cases WHERE case_id = ?", (case_id,))
            conn.commit()
            return res.rowcount > 0

    def add_target(
        self,
        case_id: str,
        target_type: str,
        target_value: str,
        investigation_id: str | None = None,
        notes: str = "",
        actor: str = "analyst",
    ) -> CaseTarget:
        case = self.get_case(case_id)
        if not case:
            raise ValueError(f"Case {case_id} not found.")

        target = CaseTarget(
            target_id=f"tgt-{uuid.uuid4().hex[:8]}",
            target_type=target_type,
            target_value=target_value,
            investigation_id=investigation_id,
            notes=notes,
        )
        case.targets.append(target)
        case.timeline.append(
            CaseTimelineEvent(
                event_id=f"evt-{uuid.uuid4().hex[:8]}",
                kind="target_added",
                summary=f"Added target {target_type}: '{target_value}' to case.",
                actor=actor,
            )
        )
        self.update_case(case)
        return target

    def pin_evidence(
        self,
        case_id: str,
        finding_id: str | None,
        source_name: str,
        title: str,
        raw_hash_sha256: str,
        url: str | None = None,
        custody_ref: str | None = None,
        notes: str = "",
        actor: str = "analyst",
    ) -> CaseEvidenceItem:
        case = self.get_case(case_id)
        if not case:
            raise ValueError(f"Case {case_id} not found.")

        evidence = CaseEvidenceItem(
            evidence_id=f"ev-{uuid.uuid4().hex[:8]}",
            finding_id=finding_id,
            source_name=source_name,
            title=title,
            raw_hash_sha256=raw_hash_sha256,
            url=url,
            custody_ref=custody_ref,
            notes=notes,
            pinned_by=actor,
        )
        case.evidence_items.append(evidence)
        case.timeline.append(
            CaseTimelineEvent(
                event_id=f"evt-{uuid.uuid4().hex[:8]}",
                kind="evidence_pinned",
                summary=f"Pinned forensic artifact from {source_name} ('{title}').",
                actor=actor,
                details={"sha256": raw_hash_sha256},
            )
        )
        self.update_case(case)
        return evidence

    def add_note(
        self,
        case_id: str,
        author: str,
        content: str,
        tags: list[str] | None = None,
    ) -> CaseNote:
        case = self.get_case(case_id)
        if not case:
            raise ValueError(f"Case {case_id} not found.")

        note = CaseNote(
            note_id=f"note-{uuid.uuid4().hex[:8]}",
            author=author,
            content=content,
            tags=tags or [],
        )
        case.notes.append(note)
        case.timeline.append(
            CaseTimelineEvent(
                event_id=f"evt-{uuid.uuid4().hex[:8]}",
                kind="note_added",
                summary=f"Analyst {author} added an intelligence note.",
                actor=author,
            )
        )
        self.update_case(case)
        return note

    def add_relationship(
        self,
        case_id: str,
        source_entity: str,
        destination_entity: str,
        relationship_type: str,
        is_verified: bool = True,
        confidence: str = "high",
        provenance: str = "",
        actor: str = "analyst",
    ) -> CaseRelationship:
        case = self.get_case(case_id)
        if not case:
            raise ValueError(f"Case {case_id} not found.")

        relation = CaseRelationship(
            relationship_id=f"rel-{uuid.uuid4().hex[:8]}",
            source_entity=source_entity,
            destination_entity=destination_entity,
            relationship_type=relationship_type,
            is_verified=is_verified,
            confidence=confidence,
            provenance=provenance,
        )
        case.relationships.append(relation)
        case.timeline.append(
            CaseTimelineEvent(
                event_id=f"evt-{uuid.uuid4().hex[:8]}",
                kind="relationship_created",
                summary=f"Linked '{source_entity}' -> '{destination_entity}' as [{relationship_type}].",
                actor=actor,
                details={"confidence": confidence, "is_verified": is_verified},
            )
        )
        self.update_case(case)
        return relation

    def generate_case_report(self, case_id: str, fmt: str = "markdown") -> str:
        """Generate comprehensive investigation case report."""
        case = self.get_case(case_id)
        if not case:
            raise ValueError(f"Case {case_id} not found.")

        if fmt == "json":
            return json.dumps(case.to_dict(), indent=2)

        # Markdown format report
        lines = [
            "# OPENTRACE INVESTIGATION CASE REPORT",
            f"**Case Reference:** `{case.case_id}`  ",
            f"**Title:** {case.title}  ",
            f"**Classification:** `{case.classification.upper()}` | **Priority:** `{case.priority.upper()}` | **Status:** `{case.status.upper()}`  ",
            f"**Generated At:** {datetime.datetime.now(datetime.UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}  ",
            "",
            "---",
            "",
            "## 1. Executive Summary & Scope",
            case.description,
            "",
            f"- **Target Count:** {len(case.targets)}",
            f"- **Pinned Evidence Artifacts:** {len(case.evidence_items)}",
            f"- **Discovered Cross-Target Relationships:** {len(case.relationships)}",
            "",
            "## 2. Investigation Targets",
        ]

        if not case.targets:
            lines.append("*No targets recorded for this case.*")
        else:
            lines.append("| Type | Target Value | Linked Investigation | Added Date | Notes |")
            lines.append("|---|---|---|---|---|")
            for t in case.targets:
                inv_link = f"`{t.investigation_id[:8]}...`" if t.investigation_id else "None"
                lines.append(
                    f"| `{t.target_type}` | **{t.target_value}** | {inv_link} | {t.added_at[:10]} | {t.notes} |"
                )

        lines.extend(["", "## 3. Pinned Evidence Locker & Provenance"])
        if not case.evidence_items:
            lines.append("*No evidence pinned to this case.*")
        else:
            for idx, e in enumerate(case.evidence_items, 1):
                lines.extend(
                    [
                        f"### Evidence #{idx}: {e.title} ({e.source_name})",
                        f"- **Evidence ID:** `{e.evidence_id}`",
                        f"- **Cryptographic SHA-256:** `{e.raw_hash_sha256}`",
                        f"- **Canonical URL:** {e.url or 'N/A'}",
                        f"- **Custody Reference:** `{e.custody_ref or 'Tamper-Chained'}`",
                        f"- **Pinned By:** {e.pinned_by} at `{e.pinned_at}`",
                        f"- **Analyst Note:** {e.notes or 'None'}",
                        "",
                    ]
                )

        lines.extend(["## 4. Entity Relationships & Link Analysis"])
        if not case.relationships:
            lines.append("*No relationships mapped for this case.*")
        else:
            lines.append(
                "| Source Entity | Relation | Destination Entity | Status | Confidence | Provenance |"
            )
            lines.append("|---|---|---|---|---|---|")
            for r in case.relationships:
                status_str = "Verified" if r.is_verified else "Probable"
                lines.append(
                    f"| **{r.source_entity}** | `{r.relationship_type}` | **{r.destination_entity}** | {status_str} | {r.confidence} | {r.provenance} |"
                )

        lines.extend(["", "## 5. Analyst Notes & Observations"])
        if not case.notes:
            lines.append("*No notes recorded.*")
        else:
            for n in case.notes:
                lines.append(f"**[{n.created_at[:16]}] {n.author}:** {n.content}")

        lines.extend(["", "## 6. Chronological Case Timeline"])
        for evt in case.timeline:
            lines.append(
                f"- **`{evt.timestamp[:19]}`** `[{evt.kind}]` {evt.summary} *(by {evt.actor})*"
            )

        lines.extend(
            [
                "",
                "---",
                "*Report generated securely by OpenTrace OSINT Investigation Platform.*",
            ]
        )

        return "\n".join(lines)


_GLOBAL_CASE_MANAGER: CaseManager | None = None


def get_case_manager() -> CaseManager:
    global _GLOBAL_CASE_MANAGER
    if _GLOBAL_CASE_MANAGER is None:
        _GLOBAL_CASE_MANAGER = CaseManager()
    return _GLOBAL_CASE_MANAGER
