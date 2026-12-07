"""Chronolocation Engine: Solar/Shadow Solver, Open-Meteo Historical Weather, and OSM Terrain Context."""

from __future__ import annotations

import asyncio
from datetime import UTC, date, datetime, timedelta
from typing import Any

import httpx

from opentrace.config import get_settings
from opentrace.core.ela import compute_sun_position
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async

_COMPASS_16 = (
    "N",
    "NNE",
    "NE",
    "ENE",
    "E",
    "ESE",
    "SE",
    "SSE",
    "S",
    "SSW",
    "SW",
    "WSW",
    "W",
    "WNW",
    "NW",
    "NNW",
)

_WMO_MAP: dict[int, tuple[str, str]] = {
    0: ("Clear sky", "clear"),
    1: ("Mainly clear", "clear"),
    2: ("Partly cloudy", "cloudy"),
    3: ("Overcast", "cloudy"),
    45: ("Fog", "fog"),
    48: ("Depositing rime fog", "fog"),
    51: ("Light drizzle", "rain"),
    53: ("Moderate drizzle", "rain"),
    55: ("Dense drizzle", "rain"),
    61: ("Slight rain", "rain"),
    63: ("Moderate rain", "rain"),
    65: ("Heavy rain", "rain"),
    71: ("Slight snowfall", "snow"),
    73: ("Moderate snowfall", "snow"),
    75: ("Heavy snowfall", "snow"),
    80: ("Slight rain showers", "rain"),
    81: ("Moderate rain showers", "rain"),
    82: ("Violent rain showers", "rain"),
    95: ("Thunderstorm", "storm"),
    96: ("Thunderstorm with hail", "storm"),
    99: ("Thunderstorm with heavy hail", "storm"),
}


def decode_wmo_weather_code(code: int | None) -> dict[str, str]:
    """Decode WMO weather interpretation code into human label and broad category."""
    if code is None:
        return {"label": "Unknown", "category": "unknown"}
    if code in _WMO_MAP:
        lbl, cat = _WMO_MAP[code]
        return {"label": lbl, "category": cat}
    if 50 <= code <= 69 or 80 <= code <= 84:
        return {"label": "Rain / Precipitation", "category": "rain"}
    if 70 <= code <= 79 or 85 <= code <= 86:
        return {"label": "Snowfall", "category": "snow"}
    if code >= 95:
        return {"label": "Thunderstorm", "category": "storm"}
    return {"label": f"WMO {code}", "category": "cloudy"}


def azimuth_to_compass(deg: float) -> str:
    """Convert bearing degrees [0, 360) to 16-point compass direction."""
    idx = int(((deg % 360.0) / 22.5) + 0.5) % 16
    return _COMPASS_16[idx]


def angular_diff_deg(a: float, b: float) -> float:
    """Smallest signed-less difference in degrees on a circle [0, 180]."""
    diff = abs((a % 360.0) - (b % 360.0))
    return min(diff, 360.0 - diff)


def solve_solar_windows(
    latitude: float,
    longitude: float,
    date_str: str,
    *,
    observed_shadow_azimuth: float | None = None,
    azimuth_tolerance_deg: float = 12.0,
    observed_shadow_ratio: float | None = None,
    ratio_tolerance: float = 0.45,
    step_minutes: int = 10,
) -> dict[str, Any]:
    """Sweep a UTC date to compute solar ephemeris and rank shadow-matching candidate times."""
    target_date = date.fromisoformat(date_str)
    start_dt = datetime(target_date.year, target_date.month, target_date.day, 0, 0, tzinfo=UTC)
    step = max(5, min(step_minutes, 60))

    samples: list[dict[str, Any]] = []
    daylight_samples: list[dict[str, Any]] = []
    for mins in range(0, 24 * 60, step):
        dt = start_dt + timedelta(minutes=mins)
        pos = compute_sun_position(latitude, longitude, dt)
        pos["hour_utc"] = dt.hour
        pos["sun_compass"] = azimuth_to_compass(pos["azimuth_deg"])
        pos["shadow_compass"] = azimuth_to_compass(pos["shadow_azimuth_deg"])
        samples.append(pos)
        if pos["daylight"]:
            daylight_samples.append(pos)

    sunrise_utc = daylight_samples[0]["timestamp_utc"] if daylight_samples else None
    sunset_utc = daylight_samples[-1]["timestamp_utc"] if daylight_samples else None
    noon_sample = (
        max(daylight_samples, key=lambda s: s["elevation_deg"]) if daylight_samples else None
    )

    candidates: list[dict[str, Any]] = []
    for pos in daylight_samples:
        score = 1.0
        az_err: float | None = None
        ratio_err: float | None = None

        if observed_shadow_azimuth is not None:
            az_err = round(angular_diff_deg(pos["shadow_azimuth_deg"], observed_shadow_azimuth), 2)
            if az_err > azimuth_tolerance_deg:
                continue
            score -= 0.6 * (az_err / max(1.0, azimuth_tolerance_deg))

        if observed_shadow_ratio is not None:
            sr = pos.get("shadow_to_height_ratio")
            if sr is None:
                continue
            ratio_err = round(abs(float(sr) - observed_shadow_ratio), 3)
            if ratio_err > ratio_tolerance:
                continue
            score -= 0.4 * (ratio_err / max(0.05, ratio_tolerance))

        if observed_shadow_azimuth is not None or observed_shadow_ratio is not None:
            candidates.append(
                {
                    **pos,
                    "azimuth_error_deg": az_err,
                    "ratio_error": ratio_err,
                    "solar_match_score": round(max(0.0, score), 4),
                }
            )

    candidates.sort(key=lambda c: c["solar_match_score"], reverse=True)
    return {
        "date": date_str,
        "latitude": latitude,
        "longitude": longitude,
        "sunrise_utc": sunrise_utc,
        "sunset_utc": sunset_utc,
        "solar_noon_utc": noon_sample["timestamp_utc"] if noon_sample else None,
        "max_elevation_deg": noon_sample["elevation_deg"] if noon_sample else None,
        "daylight_hours": round(len(daylight_samples) * step / 60.0, 2),
        "candidate_count": len(candidates),
        "candidates": candidates[:20],
    }


async def fetch_historical_weather(
    latitude: float,
    longitude: float,
    date_str: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Fetch hourly historical weather from Open-Meteo Archive API (free, no key)."""
    url = (
        f"https://archive-api.open-meteo.com/v1/archive"
        f"?latitude={latitude}&longitude={longitude}"
        f"&start_date={date_str}&end_date={date_str}"
        f"&hourly=temperature_2m,precipitation,rain,snowfall,cloudcover,windspeed_10m,weathercode"
        f"&timezone=UTC"
    )
    await validate_safe_url_async(url)
    client_kwargs: dict[str, Any] = {
        "timeout": httpx.Timeout(8.0, connect=4.0),
        "headers": {"User-Agent": get_settings().user_agent},
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    try:
        async with create_safe_client(**client_kwargs) as client:
            resp = await client.get(url)
        if resp.status_code != 200:
            return {"status": "unavailable", "http_status": resp.status_code, "hourly": []}
        data = resp.json()
        hourly = data.get("hourly") if isinstance(data, dict) else None
        if not isinstance(hourly, dict):
            return {"status": "unavailable", "hourly": []}

        times = hourly.get("time") or []
        temps = hourly.get("temperature_2m") or []
        precips = hourly.get("precipitation") or []
        clouds = hourly.get("cloudcover") or []
        winds = hourly.get("windspeed_10m") or []
        codes = hourly.get("weathercode") or []

        rows: list[dict[str, Any]] = []
        for idx, ts in enumerate(times[:24]):
            wcode = int(codes[idx]) if idx < len(codes) and codes[idx] is not None else None
            decoded = decode_wmo_weather_code(wcode)
            rows.append(
                {
                    "hour_utc": idx,
                    "time_utc": ts,
                    "temperature_c": temps[idx] if idx < len(temps) else None,
                    "precipitation_mm": precips[idx] if idx < len(precips) else None,
                    "cloudcover_pct": clouds[idx] if idx < len(clouds) else None,
                    "windspeed_kmh": winds[idx] if idx < len(winds) else None,
                    "weathercode": wcode,
                    "condition": decoded["label"],
                    "category": decoded["category"],
                }
            )
        return {
            "status": "ok",
            "source": "Open-Meteo Historical Archive",
            "date": date_str,
            "hourly": rows,
        }
    except Exception as exc:
        return {"status": "unavailable", "error": type(exc).__name__, "hourly": []}


async def fetch_osm_terrain_context(
    latitude: float,
    longitude: float,
    *,
    radius_m: int = 250,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Resolve elevation (Open-Meteo), address (OSM Nominatim), and nearby buildings (Overpass)."""
    elev_url = f"https://api.open-meteo.com/v1/elevation?latitude={latitude}&longitude={longitude}"
    nom_url = (
        f"https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat={latitude}&lon={longitude}"
    )
    overpass_url = "https://overpass-api.de/api/interpreter"
    for u in (elev_url, nom_url, overpass_url):
        await validate_safe_url_async(u)

    client_kwargs: dict[str, Any] = {
        "timeout": httpx.Timeout(7.0, connect=3.5),
        "headers": {"User-Agent": get_settings().user_agent},
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    ql = (
        f"[out:json][timeout:5];"
        f"(way(around:{radius_m},{latitude},{longitude})[building];"
        f"way(around:{radius_m},{latitude},{longitude})[landuse];"
        f"node(around:{radius_m},{latitude},{longitude})[name];);"
        f"out center 15;"
    )

    elevation_m: float | None = None
    address: str | None = None
    buildings_count = 0
    landmarks: list[dict[str, Any]] = []

    async with create_safe_client(**client_kwargs) as client:
        elev_res, nom_res, ovp_res = await asyncio.gather(
            client.get(elev_url),
            client.get(nom_url),
            client.post(overpass_url, data={"data": ql}),
            return_exceptions=True,
        )

        if not isinstance(elev_res, BaseException) and elev_res.status_code == 200:
            try:
                ed = elev_res.json()
                vals = ed.get("elevation") if isinstance(ed, dict) else None
                if isinstance(vals, list) and vals:
                    elevation_m = float(vals[0])
            except Exception:
                pass

        if not isinstance(nom_res, BaseException) and nom_res.status_code == 200:
            try:
                nd = nom_res.json()
                if isinstance(nd, dict):
                    address = nd.get("display_name")
            except Exception:
                pass

        if not isinstance(ovp_res, BaseException) and ovp_res.status_code == 200:
            try:
                od = ovp_res.json()
                elements = od.get("elements") if isinstance(od, dict) else []
                for el in (elements or [])[:20]:
                    if not isinstance(el, dict):
                        continue
                    tags = el.get("tags") or {}
                    if "building" in tags:
                        buildings_count += 1
                    name = tags.get("name")
                    if name:
                        landmarks.append(
                            {
                                "name": name,
                                "kind": tags.get("building")
                                or tags.get("amenity")
                                or tags.get("landuse")
                                or "feature",
                            }
                        )
            except Exception:
                pass

    return {
        "latitude": latitude,
        "longitude": longitude,
        "elevation_m": elevation_m,
        "address": address,
        "nearby_buildings_sampled": buildings_count,
        "landmarks": landmarks[:10],
    }


async def run_chronolocation_analysis(
    latitude: float,
    longitude: float,
    date_str: str,
    *,
    observed_shadow_azimuth: float | None = None,
    azimuth_tolerance_deg: float = 12.0,
    observed_shadow_ratio: float | None = None,
    ratio_tolerance: float = 0.45,
    weather_filter: str | None = None,
    include_osm: bool = True,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Correlate solar shadow geometry with Open-Meteo historical weather and OSM terrain."""
    solar = solve_solar_windows(
        latitude,
        longitude,
        date_str,
        observed_shadow_azimuth=observed_shadow_azimuth,
        azimuth_tolerance_deg=azimuth_tolerance_deg,
        observed_shadow_ratio=observed_shadow_ratio,
        ratio_tolerance=ratio_tolerance,
    )

    if include_osm:
        weather, terrain = await asyncio.gather(
            fetch_historical_weather(latitude, longitude, date_str, transport=transport),
            fetch_osm_terrain_context(latitude, longitude, transport=transport),
        )
    else:
        weather = await fetch_historical_weather(latitude, longitude, date_str, transport=transport)
        terrain = None

    hourly_map = {
        int(row["hour_utc"]): row for row in weather.get("hourly", []) if "hour_utc" in row
    }
    norm_filter = (weather_filter or "").strip().lower()

    enriched_candidates: list[dict[str, Any]] = []
    for cand in solar["candidates"]:
        hr = int(cand["hour_utc"])
        w = hourly_map.get(hr)
        weather_match = True
        if norm_filter and w:
            cat = str(w.get("category") or "").lower()
            cond = str(w.get("condition") or "").lower()
            weather_match = norm_filter in cat or norm_filter in cond
        if norm_filter and not weather_match:
            continue
        enriched_candidates.append(
            {
                **cand,
                "weather": w,
                "weather_matched": weather_match,
            }
        )

    return {
        "date": date_str,
        "latitude": latitude,
        "longitude": longitude,
        "solar_summary": {
            "sunrise_utc": solar["sunrise_utc"],
            "sunset_utc": solar["sunset_utc"],
            "solar_noon_utc": solar["solar_noon_utc"],
            "max_elevation_deg": solar["max_elevation_deg"],
            "daylight_hours": solar["daylight_hours"],
        },
        "weather_filter": weather_filter,
        "candidate_count": len(enriched_candidates),
        "candidates": enriched_candidates,
        "historical_weather": weather,
        "terrain_context": terrain,
    }
