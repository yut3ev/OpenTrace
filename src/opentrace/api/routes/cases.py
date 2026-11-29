"""API routes for Investigation Case Management."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field

from opentrace.api.dependencies import get_investigation_user
from opentrace.core.case_management import (
    CaseClassification,
    CasePriority,
    CaseStatus,
    get_case_manager,
)

router = APIRouter(prefix="/cases", tags=["Case Management"])


class CreateCaseRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=150)
    description: str = Field(default="")
    priority: CasePriority = "medium"
    classification: CaseClassification = "unclassified"
    tags: list[str] = Field(default_factory=list)


class UpdateCaseRequest(BaseModel):
    title: str | None = None
    description: str | None = None
    priority: CasePriority | None = None
    status: CaseStatus | None = None
    classification: CaseClassification | None = None
    tags: list[str] | None = None


class AddTargetRequest(BaseModel):
    target_type: str = Field(..., description="username, email, phone, domain, name")
    target_value: str = Field(..., min_length=1)
    investigation_id: str | None = None
    notes: str = ""


class PinEvidenceRequest(BaseModel):
    finding_id: str | None = None
    source_name: str
    title: str
    raw_hash_sha256: str
    url: str | None = None
    custody_ref: str | None = None
    notes: str = ""


class AddNoteRequest(BaseModel):
    content: str = Field(..., min_length=1)
    tags: list[str] = Field(default_factory=list)


class AddRelationshipRequest(BaseModel):
    source_entity: str
    destination_entity: str
    relationship_type: str
    is_verified: bool = True
    confidence: str = "high"
    provenance: str = ""


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_case(
    req: CreateCaseRequest,
    current_user: dict[str, Any] | None = Depends(get_investigation_user),
) -> dict[str, Any]:
    manager = get_case_manager()
    owner_id = current_user.get("id") if current_user else None
    case = manager.create_case(
        title=req.title,
        description=req.description,
        owner_id=owner_id,
        priority=req.priority,
        classification=req.classification,
        tags=req.tags,
    )
    return case.to_dict()


@router.get("")
async def list_cases(
    current_user: dict[str, Any] | None = Depends(get_investigation_user),
    limit: int = Query(default=50, ge=1, le=100),
) -> list[dict[str, Any]]:
    manager = get_case_manager()
    owner_id = current_user.get("id") if current_user else None
    cases = manager.list_cases(owner_id=owner_id, limit=limit)
    return [c.to_dict() for c in cases]


@router.get("/{case_id}")
async def get_case(
    case_id: str,
    current_user: dict[str, Any] | None = Depends(get_investigation_user),
) -> dict[str, Any]:
    manager = get_case_manager()
    owner_id = current_user.get("id") if current_user else None
    case = manager.get_case(case_id, owner_id=owner_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found or access denied")
    return case.to_dict()


@router.patch("/{case_id}")
async def update_case(
    case_id: str,
    req: UpdateCaseRequest,
    current_user: dict[str, Any] | None = Depends(get_investigation_user),
) -> dict[str, Any]:
    manager = get_case_manager()
    owner_id = current_user.get("id") if current_user else None
    case = manager.get_case(case_id, owner_id=owner_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    if req.title is not None:
        case.title = req.title
    if req.description is not None:
        case.description = req.description
    if req.priority is not None:
        case.priority = req.priority
    if req.status is not None:
        case.status = req.status
    if req.classification is not None:
        case.classification = req.classification
    if req.tags is not None:
        case.tags = req.tags

    manager.update_case(case)
    return case.to_dict()


@router.delete("/{case_id}")
async def delete_case(
    case_id: str,
    current_user: dict[str, Any] | None = Depends(get_investigation_user),
) -> dict[str, Any]:
    manager = get_case_manager()
    owner_id = current_user.get("id") if current_user else None
    success = manager.delete_case(case_id, owner_id=owner_id)
    if not success:
        raise HTTPException(status_code=404, detail="Case not found or access denied")
    return {"status": "deleted", "case_id": case_id}


@router.post("/{case_id}/targets")
async def add_target(
    case_id: str,
    req: AddTargetRequest,
    current_user: dict[str, Any] | None = Depends(get_investigation_user),
) -> dict[str, Any]:
    manager = get_case_manager()
    owner_id = current_user.get("id") if current_user else None
    case = manager.get_case(case_id, owner_id=owner_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    actor = str(current_user.get("name") or "analyst") if current_user else "analyst"
    target = manager.add_target(
        case_id=case_id,
        target_type=req.target_type,
        target_value=req.target_value,
        investigation_id=req.investigation_id,
        notes=req.notes,
        actor=actor,
    )
    return {"status": "added", "target": target.__dict__}


@router.post("/{case_id}/evidence")
async def pin_evidence(
    case_id: str,
    req: PinEvidenceRequest,
    current_user: dict[str, Any] | None = Depends(get_investigation_user),
) -> dict[str, Any]:
    manager = get_case_manager()
    owner_id = current_user.get("id") if current_user else None
    case = manager.get_case(case_id, owner_id=owner_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    actor = str(current_user.get("name") or "analyst") if current_user else "analyst"
    evidence = manager.pin_evidence(
        case_id=case_id,
        finding_id=req.finding_id,
        source_name=req.source_name,
        title=req.title,
        raw_hash_sha256=req.raw_hash_sha256,
        url=req.url,
        custody_ref=req.custody_ref,
        notes=req.notes,
        actor=actor,
    )
    return {"status": "pinned", "evidence": evidence.__dict__}


@router.post("/{case_id}/notes")
async def add_note(
    case_id: str,
    req: AddNoteRequest,
    current_user: dict[str, Any] | None = Depends(get_investigation_user),
) -> dict[str, Any]:
    manager = get_case_manager()
    owner_id = current_user.get("id") if current_user else None
    case = manager.get_case(case_id, owner_id=owner_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    author = str(current_user.get("name") or "analyst") if current_user else "analyst"
    note = manager.add_note(
        case_id=case_id,
        author=author,
        content=req.content,
        tags=req.tags,
    )
    return {"status": "added", "note": note.__dict__}


@router.post("/{case_id}/relationships")
async def add_relationship(
    case_id: str,
    req: AddRelationshipRequest,
    current_user: dict[str, Any] | None = Depends(get_investigation_user),
) -> dict[str, Any]:
    manager = get_case_manager()
    owner_id = current_user.get("id") if current_user else None
    case = manager.get_case(case_id, owner_id=owner_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    actor = str(current_user.get("name") or "analyst") if current_user else "analyst"
    rel = manager.add_relationship(
        case_id=case_id,
        source_entity=req.source_entity,
        destination_entity=req.destination_entity,
        relationship_type=req.relationship_type,
        is_verified=req.is_verified,
        confidence=req.confidence,
        provenance=req.provenance,
        actor=actor,
    )
    return {"status": "added", "relationship": rel.__dict__}


@router.get("/{case_id}/report")
async def get_case_report(
    case_id: str,
    fmt: Literal["markdown", "json"] = Query(default="markdown"),
    current_user: dict[str, Any] | None = Depends(get_investigation_user),
) -> Response:
    manager = get_case_manager()
    owner_id = current_user.get("id") if current_user else None
    case = manager.get_case(case_id, owner_id=owner_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    report_content = manager.generate_case_report(case_id, fmt=fmt)
    media_type = "application/json" if fmt == "json" else "text/markdown; charset=utf-8"
    filename = f"{case_id}-report.{'json' if fmt == 'json' else 'md'}"

    return Response(
        content=report_content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
