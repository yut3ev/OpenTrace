"""Unit tests for Chronolocation (SunCalc Shadow Solver, Open-Meteo Weather, OSM Terrain)."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from opentrace.api.app import app
from opentrace.core.chronolocation import (
    angular_diff_deg,
    azimuth_to_compass,
    decode_wmo_weather_code,
    run_chronolocation_analysis,
    solve_solar_windows,
)


def test_solar_helpers_and_day_sweep() -> None:
    assert azimuth_to_compass(0.0) == "N"
    assert azimuth_to_compass(90.0) == "E"
    assert azimuth_to_compass(225.0) == "SW"
    assert angular_diff_deg(355.0, 5.0) == 10.0
    assert decode_wmo_weather_code(0) == {"label": "Clear sky", "category": "clear"}
    assert decode_wmo_weather_code(63)["category"] == "rain"

    # Sweep Cairo summer solstice
    res = solve_solar_windows(30.0444, 31.2357, "2025-06-21", observed_shadow_azimuth=280.0)
    assert res["sunrise_utc"] is not None
    assert res["sunset_utc"] is not None
    assert res["daylight_hours"] > 13.0
    assert res["candidate_count"] >= 1
    assert all(c["azimuth_error_deg"] <= 12.0 for c in res["candidates"])


@pytest.mark.asyncio
async def test_run_chronolocation_analysis_with_weather_and_osm(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _noop_validate(_url: str) -> None:
        return None

    monkeypatch.setattr(
        "opentrace.core.chronolocation.validate_safe_url_async",
        _noop_validate,
    )

    # Morning hours clear (0), afternoon hours rain (63)
    hourly_times = [f"2025-06-21T{h:02d}:00" for h in range(24)]
    hourly_codes = [0 if h < 12 else 63 for h in range(24)]
    hourly_temps = [24.0 + (h % 8) for h in range(24)]
    hourly_clouds = [5 if h < 12 else 90 for h in range(24)]
    hourly_precips = [0.0 if h < 12 else 4.2 for h in range(24)]
    hourly_winds = [12.0 for _ in range(24)]

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "archive-api.open-meteo.com" in url:
            return httpx.Response(
                200,
                json={
                    "hourly": {
                        "time": hourly_times,
                        "temperature_2m": hourly_temps,
                        "precipitation": hourly_precips,
                        "cloudcover": hourly_clouds,
                        "windspeed_10m": hourly_winds,
                        "weathercode": hourly_codes,
                    }
                },
            )
        if "api.open-meteo.com/v1/elevation" in url:
            return httpx.Response(200, json={"elevation": [23.0]})
        if "nominatim.openstreetmap.org" in url:
            return httpx.Response(200, json={"display_name": "Tahrir Square, Cairo, Egypt"})
        if "overpass-api.de" in url:
            return httpx.Response(
                200,
                json={
                    "elements": [
                        {"tags": {"building": "yes", "name": "Egyptian Museum"}},
                        {"tags": {"building": "commercial"}},
                    ]
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(_handler)
    # Shadow pointing ~275° occurs in the morning (sun in East)
    clear_res = await run_chronolocation_analysis(
        30.0444,
        31.2357,
        "2025-06-21",
        observed_shadow_azimuth=275.0,
        weather_filter="clear",
        include_osm=True,
        transport=transport,
    )
    assert clear_res["candidate_count"] >= 1
    assert all(c["weather"]["category"] == "clear" for c in clear_res["candidates"])
    assert clear_res["terrain_context"]["elevation_m"] == 23.0
    assert clear_res["terrain_context"]["address"] == "Tahrir Square, Cairo, Egypt"
    assert clear_res["terrain_context"]["nearby_buildings_sampled"] == 2

    # Filtering morning shadow by "rain" should exclude morning clear hours
    rain_res = await run_chronolocation_analysis(
        30.0444,
        31.2357,
        "2025-06-21",
        observed_shadow_azimuth=275.0,
        weather_filter="rain",
        include_osm=False,
        transport=transport,
    )
    assert rain_res["candidate_count"] == 0


def test_chronolocation_api_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _fake_solve(*args: object, **kwargs: object) -> dict[str, object]:
        return {
            "date": "2025-06-21",
            "latitude": 30.0444,
            "longitude": 31.2357,
            "solar_summary": {
                "sunrise_utc": "2025-06-21T02:55:00+00:00",
                "sunset_utc": "2025-06-21T16:59:00+00:00",
                "solar_noon_utc": "2025-06-21T09:57:00+00:00",
                "max_elevation_deg": 83.4,
                "daylight_hours": 14.0,
            },
            "candidate_count": 1,
            "candidates": [],
            "historical_weather": {"status": "ok", "hourly": []},
            "terrain_context": None,
        }

    async def _fake_weather(*args: object, **kwargs: object) -> dict[str, object]:
        return {"status": "ok", "date": "2025-06-21", "hourly": []}

    monkeypatch.setattr("opentrace.api.routes.geoint.run_chronolocation_analysis", _fake_solve)
    monkeypatch.setattr("opentrace.api.routes.geoint.fetch_historical_weather", _fake_weather)

    client = TestClient(app)
    resp = client.post(
        "/api/v1/geoint/chronolocation/solve",
        json={
            "latitude": 30.0444,
            "longitude": 31.2357,
            "date": "2025-06-21",
            "observed_shadow_azimuth": 275.0,
        },
    )
    assert resp.status_code == 200
    assert resp.json()["candidate_count"] == 1

    wresp = client.get(
        "/api/v1/geoint/chronolocation/weather?latitude=30.0444&longitude=31.2357&date=2025-06-21"
    )
    assert wresp.status_code == 200
    assert wresp.json()["status"] == "ok"
