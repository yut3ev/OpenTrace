"""
EXIF Metadata Extraction & Satellite Telemetry Engine.
Extracts GPS coordinates, camera hardware, and timestamps from imagery,
and generates deep satellite links for Copernicus Sentinel and NASA Worldview.
"""

from __future__ import annotations

import datetime
import hashlib
import io
import shutil
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from PIL import ExifTags, Image


@dataclass
class ExifTelemetryResult:
    has_exif: bool = False
    has_gps: bool = False
    latitude: float | None = None
    longitude: float | None = None
    altitude_meters: float | None = None
    timestamp: str | None = None
    camera_make: str | None = None
    camera_model: str | None = None
    lens_model: str | None = None
    software: str | None = None
    image_hash_sha256: str = ""
    copernicus_url: str | None = None
    nasa_worldview_url: str | None = None
    raw_tags: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _convert_to_degrees(value: Any) -> float | None:
    """Helper function to convert GPS coordinates stored in EXIF to decimal degrees."""
    try:
        # Expected tuple or list of 3 rationals/floats (degrees, minutes, seconds)
        d = float(value[0])
        m = float(value[1])
        s = float(value[2])
        return d + (m / 60.0) + (s / 3600.0)
    except Exception:
        return None


def generate_satellite_urls(lat: float, lon: float, date_str: str | None = None) -> tuple[str, str]:
    """Generate Copernicus Browser and NASA Worldview deep links for coordinates."""
    # Copernicus Browser
    copernicus = f"https://browser.dataprocess.copernicus.eu/?zoom=14&lat={lat:.5f}&lng={lon:.5f}&themeId=DEFAULT-THEME"

    # NASA Worldview
    delta = 0.08
    bbox = f"{lon - delta:.4f},{lat - delta:.4f},{lon + delta:.4f},{lat + delta:.4f}"
    date_param = (
        date_str[:10] if date_str and len(date_str) >= 10 else datetime.date.today().isoformat()
    )
    nasa = f"https://worldview.earthdata.nasa.gov/?v={bbox}&t={date_param}"

    return copernicus, nasa


class ExifEngine:
    """Extracts forensic metadata from imagery with GPS conversion and satellite integration."""

    @staticmethod
    def extract_from_bytes(image_data: bytes) -> ExifTelemetryResult:
        sha256 = hashlib.sha256(image_data).hexdigest()
        result = ExifTelemetryResult(image_hash_sha256=sha256)

        try:
            with Image.open(io.BytesIO(image_data)) as img:
                get_exif_fn = getattr(img, "_getexif", None)
                exif_data = get_exif_fn() if callable(get_exif_fn) else img.getexif()
                if not exif_data:
                    return result

                result.has_exif = True
                named_tags: dict[str, Any] = {}
                gps_info: dict[str, Any] = {}

                for tag_id, val in exif_data.items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    if tag_name == "GPSInfo":
                        for gps_id, gps_val in val.items():
                            gps_name = ExifTags.GPSTAGS.get(gps_id, str(gps_id))
                            gps_info[gps_name] = gps_val
                    else:
                        if isinstance(val, (str, int, float)):
                            named_tags[tag_name] = val
                        else:
                            named_tags[tag_name] = str(val)

                result.raw_tags = named_tags
                result.camera_make = named_tags.get("Make")
                result.camera_model = named_tags.get("Model")
                result.lens_model = named_tags.get("LensModel")
                result.software = named_tags.get("Software")
                result.timestamp = named_tags.get("DateTimeOriginal") or named_tags.get("DateTime")

                # Parse GPSInfo
                if gps_info:
                    lat_val = gps_info.get("GPSLatitude")
                    lat_ref = gps_info.get("GPSLatitudeRef", "N")
                    lon_val = gps_info.get("GPSLongitude")
                    lon_ref = gps_info.get("GPSLongitudeRef", "E")

                    if lat_val and lon_val:
                        lat = _convert_to_degrees(lat_val)
                        lon = _convert_to_degrees(lon_val)

                        if lat is not None and lon is not None:
                            if lat_ref == "S":
                                lat = -lat
                            if lon_ref == "W":
                                lon = -lon

                            result.has_gps = True
                            result.latitude = round(lat, 6)
                            result.longitude = round(lon, 6)

                            if "GPSAltitude" in gps_info:
                                try:
                                    result.altitude_meters = float(gps_info["GPSAltitude"])
                                except Exception:
                                    pass

                            cop, nasa = generate_satellite_urls(
                                result.latitude, result.longitude, result.timestamp
                            )
                            result.copernicus_url = cop
                            result.nasa_worldview_url = nasa

        except Exception:
            # Non-image or corrupted format
            pass

        return result

    @staticmethod
    def extract_from_file(file_path: str | Path) -> ExifTelemetryResult:
        with open(file_path, "rb") as f:
            return ExifEngine.extract_from_bytes(f.read())

    @staticmethod
    def check_exiftool_cli_available() -> bool:
        """Check if standalone exiftool binary is accessible in system PATH."""
        return shutil.which("exiftool") is not None
