"""API routes for GEOINT & EXIF analysis."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

import httpx
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile

from opentrace.api.dependencies import get_investigation_user
from opentrace.config import get_settings
from opentrace.core.ela import compute_ela, compute_sun_position
from opentrace.core.exif_engine import ExifEngine, generate_satellite_urls
from opentrace.core.geoint import GeoPoint, detect_spatial_contradictions
from opentrace.core.ssrf import create_safe_client, validate_safe_url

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
    ela = compute_ela(content)
    return {
        "filename": file.filename,
        "content_type": file.content_type,
        "telemetry": telemetry.to_dict(),
        "ela": ela,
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


@router.get("/suncalc")
async def get_suncalc_position(
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    latitude: float = Query(..., ge=-90, le=90),
    longitude: float = Query(..., ge=-180, le=180),
    iso_time: str | None = Query(default=None),
) -> dict[str, Any]:
    """Compute solar elevation, azimuth, and shadow ratio for shadow-angle chronolocation."""
    dt = None
    if iso_time:
        try:
            dt = datetime.fromisoformat(iso_time.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid iso_time format") from exc
    return compute_sun_position(latitude, longitude, dt)


@router.get("/overpass")
async def query_osm_overpass(
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    latitude: float = Query(..., ge=-90, le=90),
    longitude: float = Query(..., ge=-180, le=180),
    radius: int = Query(default=300, ge=50, le=1500),
) -> dict[str, Any]:
    """Query OpenStreetMap Overpass API for nearby landmarks, amenities, and buildings."""
    url = "https://overpass-api.de/api/interpreter"
    ql = (
        f"[out:json][timeout:6];"
        f"(node(around:{radius},{latitude},{longitude})[name];"
        f"way(around:{radius},{latitude},{longitude})[name];);"
        f"out center 20;"
    )
    try:
        validate_safe_url(url)
        async with create_safe_client(
            timeout=httpx.Timeout(8.0, connect=4.0),
            headers={"User-Agent": get_settings().user_agent},
        ) as client:
            res = await client.post(url, data={"data": ql})
        if res.status_code != 200:
            return {"status": "unavailable", "pois": [], "http_status": res.status_code}
        payload = res.json()
        elements = payload.get("elements") if isinstance(payload, dict) else []
        pois: list[dict[str, Any]] = []
        for el in (elements or [])[:20]:
            if not isinstance(el, dict):
                continue
            tags = el.get("tags") or {}
            name = tags.get("name")
            if not name:
                continue
            center = el.get("center") or {}
            lat = el.get("lat") or center.get("lat")
            lon = el.get("lon") or center.get("lon")
            kind = (
                tags.get("amenity")
                or tags.get("building")
                or tags.get("highway")
                or tags.get("shop")
                or "landmark"
            )
            pois.append({"name": name, "kind": kind, "latitude": lat, "longitude": lon})
        return {
            "status": "ok",
            "latitude": latitude,
            "longitude": longitude,
            "radius": radius,
            "pois": pois,
        }
    except Exception as exc:
        return {"status": "unavailable", "pois": [], "error": type(exc).__name__}
