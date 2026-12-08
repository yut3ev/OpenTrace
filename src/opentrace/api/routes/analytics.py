"""Analytics API routes for Username Permutations and Linguistic Stylometry comparison."""

from __future__ import annotations

import hashlib
from typing import Any

import httpx
from fastapi import APIRouter, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

from opentrace.core.email_forensics import (
    analyze_email_alias_and_relay,
    generate_corporate_email_patterns,
    parse_email_headers,
)
from opentrace.core.name_intel import generate_name_variants
from opentrace.core.social_intel import analyze_social_account
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.core.stylometry import compare_stylometry, generate_username_permutations
from opentrace.core.visual_osint import (
    build_reverse_image_links,
    cluster_remote_avatars,
    extract_visual_metadata_from_bytes,
    serpapi_reverse_image_search,
)
from opentrace.modules.usernames.immutable_id_pivot import resolve_immutable_user_id

router = APIRouter(prefix="/analytics", tags=["analytics"])


class PermutationRequest(BaseModel):
    """Request to generate smart username variations."""

    username: str = Field(..., min_length=2, max_length=80)
    max_variants: int = Field(default=24, ge=1, le=50)


class StylometryCompareRequest(BaseModel):
    """Request to compare writing style between two bios or text samples."""

    text_a: str = Field(..., min_length=1, max_length=10000)
    text_b: str = Field(..., min_length=1, max_length=10000)
    label_a: str = Field(default="Account A", max_length=100)
    label_b: str = Field(default="Account B", max_length=100)


@router.post("/username-permutations")
async def create_username_permutations(payload: PermutationRequest) -> dict[str, Any]:
    """Generate ranked smart OSINT username variants."""
    variants = generate_username_permutations(
        payload.username,
        max_variants=payload.max_variants,
    )
    return {
        "base_username": payload.username.strip().lstrip("@"),
        "count": len(variants),
        "variants": variants,
    }


@router.post("/stylometry")
async def compare_texts_stylometry(payload: StylometryCompareRequest) -> dict[str, Any]:
    """Compare stylometric markers (emojis, word/sentence cadence, trigrams, vocabulary)."""
    return compare_stylometry(
        payload.text_a,
        payload.text_b,
        label_a=payload.label_a,
        label_b=payload.label_b,
    )


class AvatarEntry(BaseModel):
    """Avatar URL paired with its discovered platform name."""

    platform: str = Field(..., min_length=1, max_length=100)
    url: str = Field(..., min_length=8, max_length=2048)


class VisualClusterRequest(BaseModel):
    """Request to download & cluster profile avatars by perceptual dHash similarity."""

    avatars: list[AvatarEntry] = Field(..., min_length=1, max_length=15)
    max_distance: int = Field(default=10, ge=0, le=32)


class ReverseImageRequest(BaseModel):
    """Request for reverse-image links and optional SerpAPI Google Lens lookup."""

    image_url: str = Field(..., min_length=8, max_length=2048)
    run_serpapi: bool = Field(default=False)


@router.post("/visual-cluster")
async def cluster_visual_avatars(payload: VisualClusterRequest) -> dict[str, Any]:
    """Fetch public avatars safely, compute dHash/aHash, and cluster matching identities."""
    entries = [{"platform": a.platform, "url": a.url} for a in payload.avatars]
    return await cluster_remote_avatars(entries, max_distance=payload.max_distance)


@router.post("/image-inspect")
async def inspect_uploaded_image(file: UploadFile = File(...)) -> dict[str, Any]:
    """Compute perceptual hashes (dHash/aHash), SHA-256, dimensions, and optional OCR text."""
    raw = await file.read()
    if not raw or len(raw) > 10 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Image must be non-empty and under 10 MB.")
    try:
        return extract_visual_metadata_from_bytes(raw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid image file: {exc}") from exc


@router.post("/reverse-image-search")
async def reverse_image_lookup(payload: ReverseImageRequest) -> dict[str, Any]:
    """Generate reverse-image search URLs and optionally query BYOK SerpAPI Google Lens."""
    links = build_reverse_image_links(payload.image_url)
    serpapi_res: dict[str, Any] | None = None
    if payload.run_serpapi:
        serpapi_res = await serpapi_reverse_image_search(payload.image_url)
    return {
        "image_url": payload.image_url,
        "reverse_search_links": links,
        "serpapi": serpapi_res,
    }


@router.post("/reverse-image-upload")
async def reverse_image_upload(file: UploadFile = File(...)) -> dict[str, Any]:
    """Analyze an uploaded image: EXIF/GPS/dHash forensics + live Wikimedia SHA-1 match + reverse search engines."""
    raw = await file.read()
    if not raw or len(raw) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Image must be non-empty and under 25MB.")
    try:
        meta = extract_visual_metadata_from_bytes(raw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid image file: {exc}") from exc

    sha1_hex = hashlib.sha1(raw).hexdigest()
    sha256_hex = hashlib.sha256(raw).hexdigest()
    md5_hex = hashlib.md5(raw).hexdigest()

    # Live Wikimedia Commons exact SHA-1 match lookup
    wikimedia_matches: list[dict[str, Any]] = []
    wm_url = (
        f"https://commons.wikimedia.org/w/api.php?action=query&list=allimages"
        f"&aisha1={sha1_hex}&ailimit=5&format=json"
    )
    try:
        await validate_safe_url_async(wm_url)
        async with create_safe_client(
            timeout=httpx.Timeout(6.0, connect=3.0),
            headers={
                "User-Agent": "OpenTrace-OSINT/1.0 (https://github.com/yut3ev/OpenTrace; public-osint)"
            },
        ) as client:
            r = await client.get(wm_url)
        if r.status_code == 200:
            items = ((r.json().get("query") or {}).get("allimages")) or []
            for it in items:
                if isinstance(it, dict):
                    wikimedia_matches.append(
                        {
                            "title": str(it.get("name") or ""),
                            "url": str(it.get("descriptionurl") or it.get("url") or ""),
                            "image_url": str(it.get("url") or ""),
                            "timestamp": str(it.get("timestamp") or ""),
                        }
                    )
    except Exception:
        pass

    return {
        "filename": file.filename or "uploaded_image",
        "size_bytes": len(raw),
        "hashes": {
            "sha256": sha256_hex,
            "sha1": sha1_hex,
            "md5": md5_hex,
            "dhash": meta.get("dhash"),
        },
        "metadata": meta,
        "wikimedia_matches": wikimedia_matches,
        "upload_engines": {
            "google_lens": "https://lens.google.com/",
            "yandex_images": "https://yandex.com/images/",
            "bing_visual": "https://www.bing.com/visualsearch",
            "tineye": "https://tineye.com/",
            "saucenao": "https://saucenao.com/",
            "baidu_image": "https://graph.baidu.com/",
        },
    }


class NameVariantsRequest(BaseModel):
    """Request to generate Arabic/English transliterations and phonetic keys."""

    name: str = Field(..., min_length=2, max_length=120)
    max_variants: int = Field(default=20, ge=1, le=40)


class EmailHeadersRequest(BaseModel):
    """Request to analyze raw RFC 5322 email headers or .eml content."""

    raw_headers: str = Field(..., min_length=10, max_length=200000)


class EmailPatternsRequest(BaseModel):
    """Request to generate corporate email patterns for a domain and optional full name."""

    domain: str = Field(..., min_length=3, max_length=120)
    full_name: str | None = Field(default=None, max_length=120)


class EmailAliasRequest(BaseModel):
    """Request to decompose +subaddress tags, Gmail dot-tricks, and privacy relays."""

    email: str = Field(..., min_length=3, max_length=254)


@router.post("/name-variants")
async def create_name_variants(payload: NameVariantsRequest) -> dict[str, Any]:
    """Generate phonetic Soundex/Metaphone keys and Arabic/English spelling variants."""
    return generate_name_variants(payload.name, max_variants=payload.max_variants)


@router.post("/email-headers")
async def analyze_raw_email_headers(payload: EmailHeadersRequest) -> dict[str, Any]:
    """Trace Received hops, SPF/DKIM/DMARC authentication, and spoofing alignment from headers."""
    return parse_email_headers(payload.raw_headers)


@router.post("/email-patterns")
async def build_corporate_email_patterns(payload: EmailPatternsRequest) -> dict[str, Any]:
    """Generate corporate email address patterns for a domain."""
    patterns = generate_corporate_email_patterns(payload.domain, full_name=payload.full_name)
    return {"domain": payload.domain.strip().lower(), "patterns": patterns}


@router.post("/email-alias")
async def inspect_email_alias(payload: EmailAliasRequest) -> dict[str, Any]:
    """Detect Gmail dot-tricks, +tag subaddresses, canonical email, and privacy relays."""
    return analyze_email_alias_and_relay(payload.email)


class ImmutableIdResolveRequest(BaseModel):
    """Request to resolve an immutable numeric/DID platform ID to the account's current handle."""

    platform: str = Field(..., min_length=2, max_length=32)
    user_id: str = Field(..., min_length=1, max_length=128)
    previous_handle: str | None = Field(default=None, max_length=100)


@router.post("/immutable-id-resolve")
async def resolve_immutable_id_endpoint(payload: ImmutableIdResolveRequest) -> dict[str, Any]:
    """Track renamed accounts by resolving permanent platform IDs back to current live handles."""
    return await resolve_immutable_user_id(
        payload.platform,
        payload.user_id,
        previous_handle=payload.previous_handle,
    )


class SocialAnalyzeRequest(BaseModel):
    """Request for public Facebook, Instagram, or Telegram authenticity & relationship intel."""

    platform: str = Field(..., pattern="^(facebook|instagram|telegram)$")
    handle_or_url: str = Field(..., min_length=2, max_length=300)
    input_type: str = Field(default="auto", pattern="^(auto|username|email|phone|name|url)$")
    followers: int | None = Field(default=None, ge=0)
    following: int | None = Field(default=None, ge=0)
    posts: int | None = Field(default=None, ge=0)
    avg_likes: int | None = Field(default=None, ge=0)
    account_age_days: int | None = Field(default=None, ge=0)
    bio_override: str | None = Field(default=None, max_length=2000)


@router.post("/social-analyze")
async def analyze_social_profile_endpoint(payload: SocialAnalyzeRequest) -> dict[str, Any]:
    """Analyze public Facebook, Instagram, or Telegram accounts for fake/clone signals & relationships."""
    try:
        return await analyze_social_account(
            payload.platform,
            payload.handle_or_url,
            input_type=payload.input_type,
            followers=payload.followers,
            following=payload.following,
            posts=payload.posts,
            avg_likes=payload.avg_likes,
            account_age_days=payload.account_age_days,
            bio_override=payload.bio_override,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
