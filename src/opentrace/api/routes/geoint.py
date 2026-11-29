"""API routes for GEOINT & EXIF analysis."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile

from opentrace.api.dependencies import get_investigation_user
from opentrace.core.exif_engine import ExifEngine, generate_satellite_urls
from opentrace.core.geoint import GeoPoint, detect_spatial_contradictions

router = APIRouter(prefix="/geoint", tags=["GEOINT"])


@router.post("/exif")
async def extract_image_exif(
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    file: Annotated[UploadFile, File(...)],
) -> dict[str, Any]:
    """Upload an image file to extract forensic EXIF metadata, GPS coordinates, and satellite links."""
    content = await file.read()
    if len(content) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File too large (max 25MB)")

    telemetry = ExifEngine.extract_from_bytes(content)
    return {
        "filename": file.filename,
        "content_type": file.content_type,
        "telemetry": telemetry.to_dict(),
    }


@router.get("/satellite")
async def get_satellite_links(
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    latitude: float = Query(..., ge=-90, le=90),
    longitude: float = Query(..., ge=-180, le=180),
    date: str | None = Query(default=None),
) -> dict[str, Any]:
    """Generate Copernicus Browser and NASA Worldview deep links for given coordinates."""
    copernicus, nasa = generate_satellite_urls(latitude, longitude, date)
    return {
        "latitude": latitude,
        "longitude": longitude,
        "copernicus_url": copernicus,
        "nasa_worldview_url": nasa,
    }


@router.post("/contradictions")
async def check_spatial_contradictions(
    points: list[dict[str, Any]],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    threshold_km: float = Query(default=500.0, ge=50),
) -> dict[str, Any]:
    """Evaluate a list of spatial coordinate points and report geographic contradictions."""
    geo_points: list[GeoPoint] = []
    for p in points:
        geo_points.append(
            GeoPoint(
                latitude=p["latitude"],
                longitude=p["longitude"],
                label=p.get("label", "Point"),
                country=p.get("country", ""),
                city=p.get("city", ""),
                source_platform=p.get("source_platform", ""),
            )
        )

    alerts = detect_spatial_contradictions(geo_points, threshold_km=threshold_km)
    return {
        "point_count": len(geo_points),
        "contradiction_count": len(alerts),
        "alerts": alerts,
    }
