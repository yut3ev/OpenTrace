"""Unit tests for EXIF Metadata Extraction and Satellite Telemetry."""

import io

from PIL import Image

from opentrace.core.exif_engine import ExifEngine, generate_satellite_urls


def test_generate_satellite_urls():
    from urllib.parse import urlparse

    lat = 30.0444
    lon = 31.2357
    copernicus, nasa = generate_satellite_urls(lat, lon, "2026-10-15")

    assert urlparse(copernicus).hostname == "browser.dataprocess.copernicus.eu"
    assert "lat=30.04440" in copernicus
    assert "lng=31.23570" in copernicus

    assert urlparse(nasa).hostname == "worldview.earthdata.nasa.gov"
    assert "t=2026-10-15" in nasa


def test_exif_extraction_no_exif():
    # Create simple image without EXIF
    im = Image.new("RGB", (100, 100), color="blue")
    buf = io.BytesIO()
    im.save(buf, format="JPEG")
    data = buf.getvalue()

    result = ExifEngine.extract_from_bytes(data)
    assert result.has_exif is False
    assert result.has_gps is False
    assert len(result.image_hash_sha256) == 64
