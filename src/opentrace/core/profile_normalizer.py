"""Central normalization engine for profile attributes.

Responsibilities:
- Normalize field names, timestamps, URLs, platform identifiers, images, numerics.
- Preserve original source values alongside normalized forms.
- Detect duplicate observations.
- Handle missing, malformed, and unexpected fields safely.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from opentrace.core.unified_profile import AttributeObservation

PLATFORM_ALIASES: dict[str, str] = {
    "github": "GitHub",
    "gitlab": "GitLab",
    "twitter": "Twitter",
    "x": "Twitter",
    "reddit": "Reddit",
    "mastodon": "Mastodon",
    "bluesky": "Bluesky",
    "linkedin": "LinkedIn",
    "keybase": "Keybase",
    "hackernews": "Hacker News",
    "hacker_news": "Hacker News",
    "stackoverflow": "Stack Overflow",
    "stack_overflow": "Stack Overflow",
    "steam": "Steam",
    "twitch": "Twitch",
    "dockerhub": "Docker Hub",
    "docker_hub": "Docker Hub",
    "pypi": "PyPI",
    "npm": "npm",
    "bitbucket": "Bitbucket",
    "devto": "DEV.to",
    "dev_to": "DEV.to",
    "medium": "Medium",
    "gravatar": "Gravatar",
    "chess_com": "Chess.com",
    "lichess": "Lichess",
    "huggingface": "Hugging Face",
    "hugging_face": "Hugging Face",
}


class ProfileNormalizer:
    """Central normalization engine for profile attributes."""

    @staticmethod
    def normalize_platform(raw: str) -> str:
        """Normalize platform identifiers to canonical names."""
        key = raw.lower().strip().replace(" ", "_")
        return PLATFORM_ALIASES.get(key, raw.strip().replace("_", " ").title())

    @staticmethod
    def normalize_timestamp(raw: Any) -> datetime | None:
        """Normalize a timestamp to UTC datetime. Returns None for invalid input."""
        if raw is None:
            return None
        if isinstance(raw, datetime):
            if raw.tzinfo is None:
                return raw.replace(tzinfo=UTC)
            return raw.astimezone(UTC)
        if isinstance(raw, (int, float)):
            try:
                return datetime.fromtimestamp(raw, tz=UTC)
            except (ValueError, OSError, OverflowError):
                return None
        if isinstance(raw, str):
            raw = raw.strip()
            if not raw:
                return None
            raw = raw.replace("Z", "+00:00")
            try:
                dt = datetime.fromisoformat(raw)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=UTC)
                return dt.astimezone(UTC)
            except (ValueError, TypeError):
                return None
        return None

    @staticmethod
    def validate_url(raw: str | None) -> str | None:
        """Validate and normalize a URL. Returns None if invalid."""
        if not raw or not isinstance(raw, str):
            return None
        raw = raw.strip()
        if not raw:
            return None
        try:
            parsed = urlparse(raw)
            if parsed.scheme in ("http", "https") and parsed.netloc:
                return raw
        except Exception:
            pass
        # Try prepending https://
        if not raw.startswith(("http://", "https://")):
            candidate = f"https://{raw}"
            try:
                parsed = urlparse(candidate)
                if parsed.scheme == "https" and parsed.netloc and "." in parsed.netloc:
                    return candidate
            except Exception:
                pass
        return None

    @staticmethod
    def normalize_field_name(raw: str) -> str:
        """Normalize field names to snake_case."""
        result = re.sub(r"[^a-zA-Z0-9]+", "_", raw.strip().lower())
        return result.strip("_")

    @staticmethod
    def normalize_numeric(raw: Any) -> int | float | None:
        """Normalize numeric fields."""
        if raw is None:
            return None
        if isinstance(raw, (int, float)):
            return raw
        if isinstance(raw, str):
            raw = raw.strip().replace(",", "")
            try:
                if "." in raw:
                    return float(raw)
                return int(raw)
            except (ValueError, TypeError):
                return None
        return None

    @staticmethod
    def normalize_image_url(raw: str | None) -> str | None:
        """Normalize image URL references."""
        return ProfileNormalizer.validate_url(raw)

    @staticmethod
    def detect_duplicate_observation(
        existing: list[AttributeObservation], candidate: AttributeObservation
    ) -> bool:
        """Check if a candidate observation is a duplicate of existing ones."""
        for obs in existing:
            if (
                obs.field_name == candidate.field_name
                and obs.value.strip().lower() == candidate.value.strip().lower()
                and obs.source_id == candidate.source_id
            ):
                return True
        return False

    @staticmethod
    def preserve_original(normalized: str, original: str) -> dict[str, str]:
        """Return both normalized and original values."""
        return {"normalized": normalized, "original": original}
