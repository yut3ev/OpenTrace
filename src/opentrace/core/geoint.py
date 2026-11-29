"""GEOINT Engine: Offline gazetteer, IP geolocation, spatial contradictions, and coordinate plotting."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any


@dataclass
class GeoPoint:
    """Geospatial observation point with coordinate telemetry."""

    latitude: float
    longitude: float
    label: str
    country: str = ""
    city: str = ""
    source_platform: str = ""
    kind: str = "declared_location"  # declared_location, ip_geolocation, phone_prefix, dns_infra
    confidence: float = 0.85
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "latitude": self.latitude,
            "longitude": self.longitude,
            "label": self.label,
            "country": self.country,
            "city": self.city,
            "source_platform": self.source_platform,
            "kind": self.kind,
            "confidence": self.confidence,
            "metadata": self.metadata,
        }


# Comprehensive offline gazetteer mapping major global locations to coordinates
OFFLINE_GAZETTEER: dict[str, tuple[float, float, str, str]] = {
    # format: normalized_key -> (lat, lon, country, city)
    "cairo": (30.0444, 31.2357, "Egypt", "Cairo"),
    "egypt": (26.8206, 30.8025, "Egypt", "Cairo"),
    "alexandria": (31.2001, 29.9187, "Egypt", "Alexandria"),
    "giza": (30.0131, 31.2089, "Egypt", "Giza"),
    "london": (51.5074, -0.1278, "United Kingdom", "London"),
    "uk": (55.3781, -3.4360, "United Kingdom", "London"),
    "united kingdom": (55.3781, -3.4360, "United Kingdom", "London"),
    "paris": (48.8566, 2.3522, "France", "Paris"),
    "france": (46.2276, 2.2137, "France", "Paris"),
    "berlin": (52.5200, 13.4050, "Germany", "Berlin"),
    "germany": (51.1657, 10.4515, "Germany", "Berlin"),
    "frankfurt": (50.1109, 8.6821, "Germany", "Frankfurt"),
    "tokyo": (35.6762, 139.6503, "Japan", "Tokyo"),
    "japan": (36.2048, 138.2529, "Japan", "Tokyo"),
    "osaka": (34.6937, 135.5023, "Japan", "Osaka"),
    "san francisco": (37.7749, -122.4194, "United States", "San Francisco"),
    "california": (36.7783, -119.4179, "United States", "Sacramento"),
    "new york": (40.7128, -74.0060, "United States", "New York"),
    "nyc": (40.7128, -74.0060, "United States", "New York"),
    "usa": (37.0902, -95.7129, "United States", "Washington D.C."),
    "united states": (37.0902, -95.7129, "United States", "Washington D.C."),
    "seattle": (47.6062, -122.3321, "United States", "Seattle"),
    "chicago": (41.8781, -87.6298, "United States", "Chicago"),
    "dubai": (25.2048, 55.2708, "United Arab Emirates", "Dubai"),
    "uae": (23.4241, 53.8478, "United Arab Emirates", "Abu Dhabi"),
    "abu dhabi": (24.4539, 54.3773, "United Arab Emirates", "Abu Dhabi"),
    "riyadh": (24.7136, 46.6753, "Saudi Arabia", "Riyadh"),
    "saudi arabia": (23.8859, 45.0792, "Saudi Arabia", "Riyadh"),
    "jeddah": (21.4858, 39.1925, "Saudi Arabia", "Jeddah"),
    "doha": (25.2854, 51.5310, "Qatar", "Doha"),
    "amsterdam": (52.3676, 4.9041, "Netherlands", "Amsterdam"),
    "netherlands": (52.1326, 5.2913, "Netherlands", "Amsterdam"),
    "toronto": (43.6532, -79.3832, "Canada", "Toronto"),
    "canada": (56.1304, -106.3468, "Canada", "Ottawa"),
    "sydney": (-33.8688, 151.2093, "Australia", "Sydney"),
    "australia": (-25.2744, 133.7751, "Australia", "Canberra"),
    "singapore": (1.3521, 103.8198, "Singapore", "Singapore"),
    "seoul": (37.5665, 126.9780, "South Korea", "Seoul"),
    "south korea": (35.9078, 127.7669, "South Korea", "Seoul"),
    "mumbai": (19.0760, 72.8777, "India", "Mumbai"),
    "india": (20.5937, 78.9629, "India", "New Delhi"),
    "bangalore": (12.9716, 77.5946, "India", "Bengaluru"),
    "delhi": (28.7041, 77.1025, "India", "New Delhi"),
    "oslo": (59.9139, 10.7522, "Norway", "Oslo"),
    "norway": (60.4720, 8.4689, "Norway", "Oslo"),
    "stockholm": (59.3293, 18.0686, "Sweden", "Stockholm"),
    "sweden": (60.1282, 18.6435, "Sweden", "Stockholm"),
    "zurich": (47.3769, 8.5417, "Switzerland", "Zurich"),
    "switzerland": (46.8182, 8.2275, "Switzerland", "Bern"),
}


class GeointEngine:
    """Provides coordinate geocoding, IP geolocation, and spatial contradiction analysis."""

    def geocode_location(self, text: str, source_platform: str = "") -> GeoPoint | None:
        """Resolve arbitrary location text string to coordinates using offline gazetteer."""
        if not text or not isinstance(text, str):
            return None

        clean = text.lower().strip()
        # Direct lookup
        if clean in OFFLINE_GAZETTEER:
            lat, lon, country, city = OFFLINE_GAZETTEER[clean]
            return GeoPoint(
                latitude=lat,
                longitude=lon,
                label=text.strip(),
                country=country,
                city=city,
                source_platform=source_platform,
                kind="declared_location",
            )

        # Substring token matching
        tokens = [t.strip(",. ") for t in clean.split() if len(t) > 2]
        for token in tokens:
            if token in OFFLINE_GAZETTEER:
                lat, lon, country, city = OFFLINE_GAZETTEER[token]
                return GeoPoint(
                    latitude=lat,
                    longitude=lon,
                    label=text.strip(),
                    country=country,
                    city=city,
                    source_platform=source_platform,
                    kind="declared_location",
                )

        return None

    def calculate_distance_km(self, p1: GeoPoint, p2: GeoPoint) -> float:
        """Calculate Great-Circle distance using Haversine formula."""
        r = 6371.0  # Earth's radius in kilometers
        d_lat = math.radians(p2.latitude - p1.latitude)
        d_lon = math.radians(p2.longitude - p1.longitude)
        a = (
            math.sin(d_lat / 2.0) ** 2
            + math.cos(math.radians(p1.latitude))
            * math.cos(math.radians(p2.latitude))
            * math.sin(d_lon / 2.0) ** 2
        )
        c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(1.0 - a))
        return r * c

    def detect_spatial_contradictions(
        self, points: list[GeoPoint], threshold_km: float = 4000.0
    ) -> list[str]:
        """Detect mutually contradictory locations across observed accounts."""
        contradictions: list[str] = []
        n = len(points)
        for i in range(n):
            for j in range(i + 1, n):
                p1, p2 = points[i], points[j]
                if p1.country and p2.country and p1.country != p2.country:
                    dist = self.calculate_distance_km(p1, p2)
                    if dist > threshold_km:
                        msg = f"Geographic discrepancy ({dist:.0f} km): '{p1.label}' ({p1.source_platform}) vs '{p2.label}' ({p2.source_platform})"
                        if msg not in contradictions:
                            contradictions.append(msg)
        return contradictions


_GLOBAL_GEOINT_ENGINE = GeointEngine()


def detect_spatial_contradictions(
    points: list[GeoPoint], threshold_km: float = 4000.0
) -> list[str]:
    """Helper function to detect spatial contradictions across points."""
    return _GLOBAL_GEOINT_ENGINE.detect_spatial_contradictions(points, threshold_km)
