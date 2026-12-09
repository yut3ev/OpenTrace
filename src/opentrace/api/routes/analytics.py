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


def _analyze_image_filename_provenance(filename: str) -> dict[str, Any]:
    """Identify originating social platform, photo ID, or capture timestamp from standard CDN/device filenames."""
    import re

    name = (filename or "").strip()
    if not name:
        return {}
    # Facebook / Instagram CDN pattern: 896292984_1862801528976662_7119948322834365621_n.jpg
    m_fb = re.match(r"^(\d{5,})_(\d{10,20})_(\d{5,})_[a-z]\.[a-z0-9]+$", name, re.IGNORECASE)
    if m_fb:
        fbid = m_fb.group(2)
        return {
            "platform": "Facebook / Meta CDN",
            "photo_id": fbid,
            "direct_url": f"https://www.facebook.com/photo.php?fbid={fbid}",
            "search_query": fbid,
            "detail": f"Standard Meta/Facebook CDN filename detected. Extracted Facebook Photo ID: {fbid}.",
        }
    # WhatsApp: IMG-20250412-WA0014.jpg
    m_wa = re.match(r"^(?:IMG|VID)-(\d{4})(\d{2})(\d{2})-WA(\d+)", name, re.IGNORECASE)
    if m_wa:
        dt = f"{m_wa.group(1)}-{m_wa.group(2)}-{m_wa.group(3)}"
        return {
            "platform": "WhatsApp",
            "captured_date": dt,
            "detail": f"WhatsApp media filename detected (sent/received on {dt}, sequence WA{m_wa.group(4)}).",
        }
    # Telegram: photo_2025-04-12_18-30-05.jpg
    m_tg = re.match(r"^photo_(\d{4}-\d{2}-\d{2})_(\d{2})-(\d{2})-(\d{2})", name, re.IGNORECASE)
    if m_tg:
        ts = f"{m_tg.group(1)} {m_tg.group(2)}:{m_tg.group(3)}:{m_tg.group(4)}"
        return {
            "platform": "Telegram",
            "captured_date": ts,
            "detail": f"Telegram export filename detected (timestamp {ts}).",
        }
    # Smartphone / Camera: IMG_20250412_183005.jpg or PXL_...
    m_cam = re.match(
        r"^(?:IMG|PXL|DSC|Screenshot)_(\d{4})(\d{2})(\d{2})[_-](\d{2})(\d{2})(\d{2})",
        name,
        re.IGNORECASE,
    )
    if m_cam:
        ts = f"{m_cam.group(1)}-{m_cam.group(2)}-{m_cam.group(3)} {m_cam.group(4)}:{m_cam.group(5)}:{m_cam.group(6)}"
        return {
            "platform": "Mobile / Camera Device",
            "captured_date": ts,
            "detail": f"Standard device capture filename detected (timestamp {ts}).",
        }
    return {}


def _build_expanded_visual_engines(public_url: str | None) -> dict[str, str]:
    """Build 16+ pre-filled reverse image search URLs when a public URL is available, or upload portals otherwise."""
    from urllib.parse import quote

    if public_url:
        q = quote(public_url, safe="")
        clean_no_scheme = public_url.replace("https://", "").replace("http://", "")
        return {
            "google_lens": f"https://lens.google.com/uploadbyurl?url={q}",
            "google_images": f"https://www.google.com/searchbyimage?image_url={q}&sbisrc=cr_1_5_2",
            "yandex_images": f"https://yandex.com/images/search?rpt=imageview&url={q}",
            "bing_visual": f"https://www.bing.com/images/search?view=detailv2&iss=sbi&form=SBIVSP&q=imgurl:{q}",
            "tineye": f"https://tineye.com/search?url={q}",
            "saucenao": f"https://saucenao.com/search.php?url={q}",
            "yahoo_images": f"https://images.search.yahoo.com/search/images?p={q}",
            "imgops_meta": f"https://imgops.com/{clean_no_scheme}",
            "iqdb": f"https://iqdb.org/?url={q}",
            "karmadecay_reddit": f"https://karmadecay.com/search?q={q}",
            "baidu_image": f"https://graph.baidu.com/details?isfromtusoupc=1&tn=pc&carousel=0&image={q}",
            "sogou_visual": f"https://pic.sogou.com/ris?query={q}&flag=1",
            "copyseeker": f"https://copyseeker.net/?imageUrl={q}",
            "lenso_ai": "https://lenso.ai/en",
            "pimeyes": "https://pimeyes.com/en",
            "facecheck_id": "https://facecheck.id/",
        }
    return {
        "google_lens": "https://lens.google.com/",
        "yandex_images": "https://yandex.com/images/",
        "bing_visual": "https://www.bing.com/visualsearch",
        "tineye": "https://tineye.com/",
        "saucenao": "https://saucenao.com/",
        "yahoo_images": "https://images.search.yahoo.com/",
        "imgops_meta": "https://imgops.com/",
        "iqdb": "https://iqdb.org/",
        "karmadecay_reddit": "https://karmadecay.com/",
        "baidu_image": "https://graph.baidu.com/",
        "copyseeker": "https://copyseeker.net/",
        "lenso_ai": "https://lenso.ai/en",
        "pimeyes": "https://pimeyes.com/en",
        "facecheck_id": "https://facecheck.id/",
    }


async def _run_bing_visual_search(
    *,
    image_bytes: bytes | None = None,
    image_url: str | None = None,
    filename: str = "upload.jpg",
    content_type: str = "image/jpeg",
) -> dict[str, Any]:
    """Query Bing Visual Search Knowledge API directly (free, no key) for exact & similar pages."""
    import json as json_lib
    from urllib.parse import urlparse

    endpoint = (
        "https://www.bing.com/images/api/custom/knowledge?skey=1&safeSearch=Moderate&mkt=en-US"
    )
    exact_matches: list[dict[str, Any]] = []
    similar_matches: list[dict[str, Any]] = []
    detected_subject: str | None = None

    if not image_bytes and not image_url:
        return {
            "exact_matches": exact_matches,
            "similar_matches": similar_matches,
            "detected_subject": detected_subject,
        }

    req_body: dict[str, Any] = {
        "knowledgeRequest": {
            "invokedSkills": [
                "PagesIncluding",
                "SimilarImages",
                "BestRepresentativeQuery",
                "Entities",
            ]
        }
    }
    if image_url and not image_bytes:
        req_body["imageInfo"] = {"url": image_url}

    files: dict[str, Any] = {
        "knowledgeRequest": (None, json_lib.dumps(req_body), "application/json")
    }
    if image_bytes:
        files["image"] = (filename or "upload.jpg", image_bytes, content_type or "image/jpeg")

    try:
        await validate_safe_url_async(endpoint)
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(12.0, connect=4.0),
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                ),
                "Accept": "application/json, text/plain, */*",
                "Accept-Language": "en-US,en;q=0.9",
                "Referer": "https://www.bing.com/images/search",
            },
            follow_redirects=True,
        ) as client:
            resp = await client.post(endpoint, files=files)

        if resp.status_code != 200:
            return {
                "exact_matches": exact_matches,
                "similar_matches": similar_matches,
                "detected_subject": detected_subject,
            }

        payload = resp.json()
        # Guard against Bing's canned 7-item demo fallback (flowers/dogs) when Bing cannot read the upload
        if not (payload.get("image") or {}).get("imageInsightsToken"):
            return {
                "exact_matches": exact_matches,
                "similar_matches": similar_matches,
                "detected_subject": detected_subject,
            }
        seen_urls: set[str] = set()

        def _parse_item(item: dict[str, Any], match_type: str) -> dict[str, Any] | None:
            page_url = str(item.get("hostPageUrl") or item.get("webSearchUrl") or "").strip()
            if not page_url.startswith(("http://", "https://")) or page_url in seen_urls:
                return None
            seen_urls.add(page_url)
            domain = str(item.get("hostPageDomainFriendlyName") or "").strip() or (
                urlparse(page_url).hostname or ""
            ).removeprefix("www.")
            title = str(item.get("name") or domain or "Matched Page").strip()
            return {
                "title": title[:160],
                "url": page_url,
                "domain": domain,
                "thumbnail": str(item.get("thumbnailUrl") or "").strip() or None,
                "image_url": str(item.get("contentUrl") or "").strip() or None,
                "width": item.get("width"),
                "height": item.get("height"),
                "date_published": str(item.get("datePublished") or "")[:10] or None,
                "source": "Bing Visual (Exact)"
                if match_type == "exact"
                else "Bing Visual (Similar)",
                "match_type": match_type,
            }

        for tag in payload.get("tags") or []:
            if not isinstance(tag, dict):
                continue
            tag_name = str(tag.get("displayName") or "").strip()
            if tag_name and not detected_subject:
                detected_subject = tag_name
            for act in tag.get("actions") or []:
                if not isinstance(act, dict):
                    continue
                atype = str(act.get("actionType") or "")
                adata = act.get("data")
                if atype == "BestRepresentativeQuery" and isinstance(act.get("displayName"), str):
                    cand = act["displayName"].strip()
                    if cand and not detected_subject:
                        detected_subject = cand
                elif atype == "PagesIncluding" and isinstance(adata, dict):
                    for item in (adata.get("value") or [])[:15]:
                        if isinstance(item, dict):
                            parsed = _parse_item(item, "exact")
                            if parsed:
                                exact_matches.append(parsed)
                elif atype == "VisualSearch" and isinstance(adata, dict):
                    for item in (adata.get("value") or [])[:18]:
                        if isinstance(item, dict):
                            parsed = _parse_item(item, "similar")
                            if parsed:
                                similar_matches.append(parsed)
    except Exception:
        pass

    return {
        "exact_matches": exact_matches,
        "similar_matches": similar_matches,
        "detected_subject": detected_subject,
    }


@router.post("/reverse-image-search")
async def reverse_image_lookup(payload: ReverseImageRequest) -> dict[str, Any]:
    """Generate 16+ reverse-image search URLs, run live Bing Visual Search, and optionally query BYOK SerpAPI Google Lens."""
    links = _build_expanded_visual_engines(payload.image_url)
    bing_visual = await _run_bing_visual_search(image_url=payload.image_url)
    serpapi_res: dict[str, Any] | None = None
    if payload.run_serpapi:
        serpapi_res = await serpapi_reverse_image_search(payload.image_url)
    return {
        "image_url": payload.image_url,
        "reverse_search_links": links,
        "visual_matches": bing_visual["exact_matches"] + bing_visual["similar_matches"],
        "exact_matches_count": len(bing_visual["exact_matches"]),
        "similar_matches_count": len(bing_visual["similar_matches"]),
        "detected_subject": bing_visual["detected_subject"],
        "serpapi": serpapi_res,
    }


@router.post("/reverse-image-upload")
async def reverse_image_upload(
    file: UploadFile = File(...),
    enable_public_relay: bool = True,
) -> dict[str, Any]:
    """Analyze an uploaded image: EXIF/GPS/dHash + CDN provenance + live Bing Visual Search + Wikimedia/SerpAPI + 16+ prefilled engines."""
    import asyncio

    raw = await file.read()
    if not raw or len(raw) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Image must be non-empty and under 25MB.")
    try:
        meta = extract_visual_metadata_from_bytes(raw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid image file: {exc}") from exc

    fname = file.filename or "uploaded_image.jpg"
    provenance = _analyze_image_filename_provenance(fname)
    sha1_hex = hashlib.sha1(raw).hexdigest()
    sha256_hex = hashlib.sha256(raw).hexdigest()
    md5_hex = hashlib.md5(raw).hexdigest()

    wikimedia_matches: list[dict[str, Any]] = []
    ephemeral_url: str | None = None
    serpapi_res: dict[str, Any] | None = None

    async def _query_wikimedia() -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        wm_url = (
            f"https://commons.wikimedia.org/w/api.php?action=query&list=allimages"
            f"&aisha1={sha1_hex}&ailimit=5&format=json"
        )
        try:
            await validate_safe_url_async(wm_url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0),
                headers={"User-Agent": "OpenTrace-OSINT/1.0 (public-osint)"},
            ) as client:
                r = await client.get(wm_url)
                if r.status_code == 200:
                    items = ((r.json().get("query") or {}).get("allimages")) or []
                    for it in items:
                        if isinstance(it, dict):
                            out.append(
                                {
                                    "title": str(it.get("name") or ""),
                                    "url": str(it.get("descriptionurl") or it.get("url") or ""),
                                    "image_url": str(it.get("url") or ""),
                                    "timestamp": str(it.get("timestamp") or ""),
                                }
                            )
        except Exception:
            pass
        return out

    async def _upload_relay() -> str | None:
        if not enable_public_relay:
            return None
        try:
            relay_url = "https://tmpfiles.org/api/v1/upload"
            await validate_safe_url_async(relay_url)
            async with create_safe_client(
                timeout=httpx.Timeout(8.0, connect=3.5),
                headers={"User-Agent": "OpenTrace-OSINT/1.0 (public-osint)"},
            ) as client:
                up_r = await client.post(
                    relay_url,
                    files={"file": (fname, raw, file.content_type or "image/jpeg")},
                )
                if up_r.status_code == 200:
                    raw_u = str(((up_r.json().get("data") or {}).get("url")) or "")
                    if raw_u.startswith("https://tmpfiles.org/"):
                        return raw_u.replace("https://tmpfiles.org/", "https://tmpfiles.org/dl/", 1)
        except Exception:
            return None
        return None

    # Run Bing Visual Search (direct image bytes), Wikimedia SHA-1, and optional ephemeral relay in parallel!
    bing_visual, wikimedia_matches, ephemeral_url = await asyncio.gather(
        _run_bing_visual_search(
            image_bytes=raw,
            filename=fname,
            content_type=file.content_type or "image/jpeg",
        ),
        _query_wikimedia(),
        _upload_relay(),
    )

    if ephemeral_url:
        serpapi_res = await serpapi_reverse_image_search(ephemeral_url)

    visual_matches = bing_visual["exact_matches"] + bing_visual["similar_matches"]
    ela_info = _generate_ela_heatmap(raw)

    return {
        "filename": fname,
        "size_bytes": len(raw),
        "provenance": provenance,
        "ephemeral_public_url": ephemeral_url,
        "detected_subject": bing_visual["detected_subject"],
        "hashes": {
            "sha256": sha256_hex,
            "sha1": sha1_hex,
            "md5": md5_hex,
            "dhash": meta.get("dhash"),
        },
        "metadata": meta,
        "ela_heatmap": ela_info,
        "visual_matches": visual_matches,
        "exact_matches_count": len(bing_visual["exact_matches"]),
        "similar_matches_count": len(bing_visual["similar_matches"]),
        "wikimedia_matches": wikimedia_matches,
        "web_matches": [],
        "serpapi": serpapi_res,
        "upload_engines": _build_expanded_visual_engines(ephemeral_url),
    }


def _generate_ela_heatmap(raw: bytes) -> dict[str, Any] | None:
    """Compute Error Level Analysis (ELA) heatmap via 90% JPEG re-compression diff."""
    import base64
    import io

    try:
        from PIL import Image, ImageChops, ImageEnhance, ImageStat

        orig = Image.open(io.BytesIO(raw)).convert("RGB")
        # Resize very large images so ELA stays fast & compact (<800px)
        max_dim = 720
        if orig.width > max_dim or orig.height > max_dim:
            orig.thumbnail((max_dim, max_dim))
        resaved_buf = io.BytesIO()
        orig.save(resaved_buf, "JPEG", quality=90)
        resaved_buf.seek(0)
        resaved = Image.open(resaved_buf).convert("RGB")

        diff = ImageChops.difference(orig, resaved)
        extrema = diff.getextrema()
        max_diff = max((e[1] if isinstance(e, tuple) else int(e)) for e in extrema) or 1
        mean_diff = round(sum(ImageStat.Stat(diff).mean) / 3.0, 2)
        scale = min(255.0 / max_diff, 22.0)
        ela_img = ImageEnhance.Brightness(diff).enhance(scale)

        out_buf = io.BytesIO()
        ela_img.save(out_buf, format="PNG", optimize=True)
        b64 = base64.b64encode(out_buf.getvalue()).decode("ascii")

        if max_diff >= 45 and mean_diff >= 6.0:
            verdict = "elevated_variance"
            note = "High localized compression variance detected — inspect bright regions for possible edits or splicing."
        elif max_diff >= 22:
            verdict = "moderate_variance"
            note = "Moderate compression variance typical of re-saved social media images or light adjustments."
        else:
            verdict = "uniform_compression"
            note = "Uniform compression error levels across the frame; no strong ELA splicing anomalies."

        return {
            "data_url": f"data:image/png;base64,{b64}",
            "mean_diff": mean_diff,
            "max_diff": int(max_diff),
            "verdict": verdict,
            "note": note,
        }
    except Exception:
        return None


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


class OrgReconRequest(BaseModel):
    """Request for Organization & Attack Surface OSINT Recon."""

    query: str = Field(..., min_length=2, max_length=160)


@router.post("/org-recon")
async def run_org_attack_surface_recon(payload: OrgReconRequest) -> dict[str, Any]:
    """Passive Organization & Domain Attack Surface Recon: GitHub org/members/repos, Subdomains, DNS/SPF/DMARC, Tech Stack, Security Headers & RDAP."""
    import asyncio
    from urllib.parse import urlparse

    raw = payload.query.strip().lower().replace(",", ".")
    if raw.startswith(("http://", "https://")):
        raw = (urlparse(raw).hostname or raw).removeprefix("www.")
    raw = raw.strip("/").removeprefix("www.")

    if "." in raw:
        domain = raw
        org_slug = raw.split(".")[0]
    else:
        org_slug = raw.replace(" ", "-")
        domain = f"{org_slug}.com"

    ua = {"User-Agent": "OpenTrace-OSINT/1.0 (+https://github.com/yut3ev/OpenTrace)"}

    async def _fetch_github_org() -> dict[str, Any]:
        out: dict[str, Any] = {"found": False, "org": None, "repos": [], "members": []}
        org_url = f"https://api.github.com/orgs/{org_slug}"
        try:
            await validate_safe_url_async(org_url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(7.0, connect=3.0),
                headers={**ua, "Accept": "application/json"},
            ) as c:
                r = await c.get(org_url)
                if r.status_code == 200:
                    o = r.json() or {}
                    out["found"] = True
                    out["org"] = {
                        "login": o.get("login"),
                        "name": o.get("name") or o.get("login"),
                        "description": o.get("description"),
                        "avatar_url": o.get("avatar_url"),
                        "blog": o.get("blog"),
                        "location": o.get("location"),
                        "email": o.get("email"),
                        "public_repos": o.get("public_repos"),
                        "followers": o.get("followers"),
                        "created_at": str(o.get("created_at") or "")[:10],
                        "html_url": o.get("html_url"),
                    }
                    rr, rm = await asyncio.gather(
                        c.get(
                            f"https://api.github.com/orgs/{org_slug}/repos?sort=updated&per_page=8"
                        ),
                        c.get(f"https://api.github.com/orgs/{org_slug}/public_members?per_page=12"),
                    )
                    if rr.status_code == 200 and isinstance(rr.json(), list):
                        out["repos"] = [
                            {
                                "name": rp.get("name"),
                                "description": (rp.get("description") or "")[:140],
                                "language": rp.get("language"),
                                "stars": rp.get("stargazers_count"),
                                "url": rp.get("html_url"),
                            }
                            for rp in rr.json()[:8]
                            if isinstance(rp, dict)
                        ]
                    if rm.status_code == 200 and isinstance(rm.json(), list):
                        out["members"] = [
                            {
                                "login": mb.get("login"),
                                "avatar_url": mb.get("avatar_url"),
                                "url": mb.get("html_url"),
                            }
                            for mb in rm.json()[:12]
                            if isinstance(mb, dict)
                        ]
        except Exception:
            pass
        return out

    async def _fetch_subdomains() -> list[dict[str, str]]:
        subs: list[dict[str, str]] = []
        u = f"https://api.hackertarget.com/hostsearch/?q={domain}"
        try:
            await validate_safe_url_async(u)
            async with httpx.AsyncClient(timeout=httpx.Timeout(7.0, connect=3.0), headers=ua) as c:
                r = await c.get(u)
                if r.status_code == 200 and "error" not in r.text[:40].lower():
                    for line in r.text.strip().splitlines()[:40]:
                        if "," in line:
                            host, ip = line.split(",", 1)
                            subs.append({"host": host.strip(), "ip": ip.strip()})
        except Exception:
            pass
        return subs

    async def _fetch_dns() -> dict[str, Any]:
        out: dict[str, Any] = {"a": [], "mx": [], "ns": [], "txt": [], "spf": None, "dmarc": None}
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(6.0, connect=3.0), headers=ua) as c:

                async def _q(name: str, rtype: str) -> list[str]:
                    r = await c.get(f"https://dns.google/resolve?name={name}&type={rtype}")
                    if r.status_code != 200:
                        return []
                    return [
                        str(a.get("data") or "").strip('"') for a in (r.json().get("Answer") or [])
                    ]

                a_rec, mx_rec, ns_rec, txt_rec, dmarc_rec = await asyncio.gather(
                    _q(domain, "A"),
                    _q(domain, "MX"),
                    _q(domain, "NS"),
                    _q(domain, "TXT"),
                    _q(f"_dmarc.{domain}", "TXT"),
                )
                out["a"] = a_rec[:8]
                out["mx"] = mx_rec[:8]
                out["ns"] = ns_rec[:8]
                out["txt"] = txt_rec[:10]
                out["spf"] = next((t for t in txt_rec if "v=spf1" in t.lower()), None)
                out["dmarc"] = next((t for t in dmarc_rec if "v=dmarc1" in t.lower()), None)
        except Exception:
            pass
        return out

    async def _fetch_http_surface() -> dict[str, Any]:
        out: dict[str, Any] = {
            "reachable": False,
            "status_code": None,
            "server": None,
            "cdn_or_platform": None,
            "tech_stack": [],
            "security_headers": {},
            "security_grade": "N/A",
            "security_txt": None,
        }
        url = f"https://{domain}"
        try:
            await validate_safe_url_async(url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(7.0, connect=3.5), headers=ua, follow_redirects=True
            ) as c:
                r = await c.get(url)
                out["reachable"] = True
                out["status_code"] = r.status_code
                hdrs = {k.lower(): v for k, v in r.headers.items()}
                out["server"] = hdrs.get("server")
                tech: list[str] = []
                if hdrs.get("server"):
                    tech.append(f"Server: {hdrs['server']}")
                if hdrs.get("x-powered-by"):
                    tech.append(f"Powered-By: {hdrs['x-powered-by']}")
                if "cf-ray" in hdrs or "cloudflare" in str(hdrs.get("server") or "").lower():
                    out["cdn_or_platform"] = "Cloudflare"
                    tech.append("Cloudflare CDN/WAF")
                elif "x-vercel-id" in hdrs:
                    out["cdn_or_platform"] = "Vercel"
                    tech.append("Vercel Edge")
                elif "x-nf-request-id" in hdrs:
                    out["cdn_or_platform"] = "Netlify"
                    tech.append("Netlify")
                elif "x-amz-cf-id" in hdrs:
                    out["cdn_or_platform"] = "AWS CloudFront"
                    tech.append("AWS CloudFront")
                elif "fastly" in str(hdrs.get("via") or "").lower() or "x-served-by" in hdrs:
                    out["cdn_or_platform"] = "Fastly"
                    tech.append("Fastly CDN")
                body_low = r.text[:50000].lower()
                for marker, label in (
                    ("__next_data__", "Next.js"),
                    ("wp-content", "WordPress"),
                    ("cdn.shopify.com", "Shopify"),
                    ("react", "React"),
                    ("gtag(", "Google Analytics"),
                ):
                    if marker in body_low and label not in tech:
                        tech.append(label)
                out["tech_stack"] = tech

                sec_keys = [
                    "strict-transport-security",
                    "content-security-policy",
                    "x-frame-options",
                    "x-content-type-options",
                    "referrer-policy",
                ]
                sec_map = {k: bool(hdrs.get(k)) for k in sec_keys}
                out["security_headers"] = sec_map
                score = sum(1 for v in sec_map.values() if v)
                out["security_grade"] = ["F", "D", "C", "B", "A", "A+"][score]

                r_sec = await c.get(f"https://{domain}/.well-known/security.txt")
                if r_sec.status_code == 200 and "contact:" in r_sec.text.lower():
                    out["security_txt"] = r_sec.text[:600].strip()
        except Exception:
            pass
        return out

    async def _fetch_rdap() -> dict[str, Any]:
        out: dict[str, Any] = {"registrar": None, "created": None, "expires": None, "status": []}
        u = f"https://rdap.org/domain/{domain}"
        try:
            await validate_safe_url_async(u)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(7.0, connect=3.5), headers=ua, follow_redirects=True
            ) as c:
                r = await c.get(u)
                if r.status_code == 200:
                    d = r.json() or {}
                    out["status"] = d.get("status") or []
                    for ev in d.get("events") or []:
                        if isinstance(ev, dict):
                            act = str(ev.get("eventAction") or "").lower()
                            dt = str(ev.get("eventDate") or "")[:10]
                            if act == "registration":
                                out["created"] = dt
                            elif act == "expiration":
                                out["expires"] = dt
                    for ent in d.get("entities") or []:
                        if isinstance(ent, dict) and "registrar" in (ent.get("roles") or []):
                            vcard = ent.get("vcardArray") or []
                            if len(vcard) > 1 and isinstance(vcard[1], list):
                                for item in vcard[1]:
                                    if (
                                        isinstance(item, list)
                                        and len(item) >= 4
                                        and item[0] == "fn"
                                    ):
                                        out["registrar"] = str(item[3])
        except Exception:
            pass
        return out

    import re as _re
    import socket as _socket
    import ssl as _ssl

    async def _fetch_ct_subdomains() -> list[str]:
        """Certificate Transparency (crt.sh) passive subdomain enumeration."""
        found: set[str] = set()
        u = f"https://crt.sh/?q=%25.{domain}&output=json"
        try:
            await validate_safe_url_async(u)
            async with httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=5.0), headers=ua) as c:
                r = await c.get(u)
                if r.status_code == 200:
                    for row in r.json() or []:
                        for name in str(row.get("name_value") or "").splitlines():
                            n = name.strip().lower().lstrip("*.")
                            if n.endswith(domain) and " " not in n:
                                found.add(n)
        except Exception:
            pass
        return sorted(found)[:400]

    async def _fetch_tls() -> dict[str, Any]:
        def _grab() -> dict[str, Any]:
            ctx = _ssl.create_default_context()
            with _socket.create_connection((domain, 443), timeout=6) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ss:
                    cert = ss.getpeercert() or {}
                    issuer: dict[str, str] = {}
                    for rdn in cert.get("issuer") or ():
                        if isinstance(rdn, tuple):
                            for pair in rdn:
                                if isinstance(pair, tuple) and len(pair) == 2:
                                    issuer[str(pair[0])] = str(pair[1])
                    subject: dict[str, str] = {}
                    for rdn in cert.get("subject") or ():
                        if isinstance(rdn, tuple):
                            for pair in rdn:
                                if isinstance(pair, tuple) and len(pair) == 2:
                                    subject[str(pair[0])] = str(pair[1])
                    sans: list[str] = [
                        str(item[1])
                        for item in (cert.get("subjectAltName") or ())
                        if isinstance(item, tuple) and len(item) == 2 and item[0] == "DNS"
                    ]
                    return {
                        "valid": True,
                        "protocol": ss.version(),
                        "cipher": (ss.cipher() or [None])[0],
                        "subject": subject.get("commonName"),
                        "issuer": issuer.get("organizationName") or issuer.get("commonName"),
                        "not_before": cert.get("notBefore"),
                        "not_after": cert.get("notAfter"),
                        "sans": sans[:60],
                    }

        try:
            return await asyncio.wait_for(asyncio.to_thread(_grab), timeout=8)
        except _ssl.SSLCertVerificationError as exc:
            return {
                "valid": False,
                "error": f"Certificate verification failed: {exc.verify_message}",
            }
        except Exception as exc:
            return {"valid": False, "error": str(exc)[:160]}

    async def _fetch_wayback() -> dict[str, Any]:
        out: dict[str, Any] = {"total_urls": 0, "interesting": {}, "sample": []}
        u = (
            f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json"
            f"&fl=original&collapse=urlkey&limit=3000"
        )
        buckets = {
            "admin_panels": _re.compile(
                r"/(admin|administrator|wp-admin|cpanel|dashboard|manage|panel)\b", _re.I
            ),
            "login_pages": _re.compile(r"(login|signin|auth|sso|account)", _re.I),
            "api_endpoints": _re.compile(r"/(api|rest|graphql|v1|v2|webservice|ws)/", _re.I),
            "file_uploads": _re.compile(r"(upload|filemanager|attachments)", _re.I),
            "documents": _re.compile(r"\.(pdf|docx?|xlsx?|pptx?|csv)(\?|$)", _re.I),
            "backups_configs": _re.compile(
                r"\.(sql|bak|zip|rar|tar|gz|7z|old|config|env|ini|log)(\?|$)", _re.I
            ),
            "parameterized_urls": _re.compile(r"\?[a-z_]+=\d+", _re.I),
        }
        try:
            await validate_safe_url_async(u)
            async with httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=5.0), headers=ua) as c:
                r = await c.get(u)
                if r.status_code == 200:
                    rows = r.json() or []
                    urls = [row[0] for row in rows[1:] if row]
                    out["total_urls"] = len(urls)
                    for key, rx in buckets.items():
                        hits = [x for x in urls if rx.search(x)]
                        if hits:
                            out["interesting"][key] = {"count": len(hits), "samples": hits[:12]}
                    out["sample"] = urls[:15]
        except Exception:
            pass
        return out

    async def _fetch_robots_sitemap() -> dict[str, Any]:
        out: dict[str, Any] = {"robots_found": False, "disallowed": [], "sitemaps": []}
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(6.0, connect=3.0),
                headers=ua,
                follow_redirects=True,
                verify=False,
            ) as c:
                r = await c.get(f"https://{domain}/robots.txt")
                if r.status_code == 200 and "user-agent" in r.text.lower():
                    out["robots_found"] = True
                    for line in r.text.splitlines():
                        ls = line.strip()
                        if ls.lower().startswith("disallow:"):
                            p = ls.split(":", 1)[1].strip()
                            if p and p not in out["disallowed"]:
                                out["disallowed"].append(p)
                        elif ls.lower().startswith("sitemap:"):
                            out["sitemaps"].append(ls.split(":", 1)[1].strip())
                    out["disallowed"] = out["disallowed"][:40]
        except Exception:
            pass
        return out

    async def _fetch_deep_http() -> dict[str, Any]:
        """Extended headers, cookies, CORS, redirects, version disclosure & tech fingerprinting."""
        out: dict[str, Any] = {
            "https_redirect": None,
            "extra_headers": {},
            "cookies": [],
            "cors": None,
            "version_disclosure": [],
            "tech": [],
            "title": None,
        }
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(7.0, connect=3.5),
                headers=ua,
                follow_redirects=False,
                verify=False,
            ) as c:
                try:
                    rh = await c.get(f"http://{domain}")
                    loc = rh.headers.get("location", "")
                    out["https_redirect"] = rh.status_code in (
                        301,
                        302,
                        307,
                        308,
                    ) and loc.startswith("https://")
                except Exception:
                    out["https_redirect"] = None

            async with httpx.AsyncClient(
                timeout=httpx.Timeout(8.0, connect=3.5),
                headers={**ua, "Origin": "https://evil-origin.example"},
                follow_redirects=True,
                verify=False,
            ) as c:
                r = await c.get(f"https://{domain}")
                hdrs = {k.lower(): v for k, v in r.headers.items()}
                for h in (
                    "permissions-policy",
                    "cross-origin-opener-policy",
                    "cross-origin-resource-policy",
                    "x-xss-protection",
                ):
                    out["extra_headers"][h] = bool(hdrs.get(h))
                acao = hdrs.get("access-control-allow-origin")
                if acao:
                    out["cors"] = {
                        "allow_origin": acao,
                        "allow_credentials": hdrs.get("access-control-allow-credentials"),
                        "reflects_origin": acao == "https://evil-origin.example",
                    }
                for raw_cookie in r.headers.get_list("set-cookie"):
                    name = raw_cookie.split("=", 1)[0].strip()
                    low = raw_cookie.lower()
                    out["cookies"].append(
                        {
                            "name": name,
                            "secure": "secure" in low,
                            "httponly": "httponly" in low,
                            "samesite": "samesite" in low,
                        }
                    )
                for h in (
                    "server",
                    "x-powered-by",
                    "x-aspnet-version",
                    "x-aspnetmvc-version",
                    "x-generator",
                ):
                    v = hdrs.get(h)
                    if v and _re.search(r"\d", v):
                        out["version_disclosure"].append(f"{h}: {v}")

                html = r.text[:200000]
                low = html.lower()
                tm = _re.search(r"<title[^>]*>(.*?)</title>", html, _re.I | _re.S)
                if tm:
                    out["title"] = " ".join(tm.group(1).split())[:160]
                gen = _re.search(
                    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html, _re.I
                )
                if gen:
                    out["tech"].append(f"Generator: {gen.group(1)}")
                jq = _re.search(r"jquery[.-]?(\d+\.\d+(?:\.\d+)?)", low)
                if jq:
                    out["tech"].append(f"jQuery {jq.group(1)}")
                bs = _re.search(r"bootstrap[.-]?(\d+\.\d+(?:\.\d+)?)", low)
                if bs:
                    out["tech"].append(f"Bootstrap {bs.group(1)}")
                for marker, label in (
                    ("__viewstate", "ASP.NET WebForms (ViewState)"),
                    ("/_next/", "Next.js"),
                    ("ng-version", "Angular"),
                    ("data-reactroot", "React"),
                    ("vue", "Vue.js"),
                    ("wp-content", "WordPress"),
                    ("joomla", "Joomla"),
                    ("drupal", "Drupal"),
                    ("moodle", "Moodle LMS"),
                    ("laravel", "Laravel"),
                    ("recaptcha", "Google reCAPTCHA"),
                    ("googletagmanager", "Google Tag Manager"),
                    ("gtag(", "Google Analytics"),
                    ("facebook.net", "Facebook Pixel"),
                    ("cloudflare", "Cloudflare"),
                    ("font-awesome", "Font Awesome"),
                ):
                    if marker in low and label not in out["tech"]:
                        out["tech"].append(label)
        except Exception:
            pass
        return out

    async def _fetch_ip_intel(ip: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(5.0, connect=3.0), headers=ua) as c:
                r = await c.get(
                    f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,org,as,hosting"
                )
                if r.status_code == 200:
                    ip_data = r.json()
                    if isinstance(ip_data, dict) and ip_data.get("status") == "success":
                        return ip_data
        except Exception:
            pass
        return {}

    async def _probe_hosts(hosts: list[str]) -> list[dict[str, Any]]:
        sem = asyncio.Semaphore(12)

        async def _one(h: str) -> dict[str, Any] | None:
            async with sem:
                for scheme in ("https", "http"):
                    try:
                        await validate_safe_url_async(f"{scheme}://{h}")
                        async with httpx.AsyncClient(
                            timeout=httpx.Timeout(5.0, connect=3.0),
                            headers=ua,
                            follow_redirects=True,
                            verify=False,
                        ) as c:
                            r = await c.get(f"{scheme}://{h}")
                            tm = _re.search(
                                r"<title[^>]*>(.*?)</title>", r.text[:30000], _re.I | _re.S
                            )
                            return {
                                "host": h,
                                "url": str(r.url),
                                "scheme": scheme,
                                "status": r.status_code,
                                "title": " ".join(tm.group(1).split())[:100] if tm else None,
                                "server": r.headers.get("server"),
                                "powered_by": r.headers.get("x-powered-by"),
                                "size": len(r.content),
                            }
                    except Exception:
                        continue
                return None

        res_list = await asyncio.gather(*[_one(h) for h in hosts[:60]])
        return [x for x in res_list if x]

    gather_res: list[Any] = await asyncio.gather(
        _fetch_github_org(),
        _fetch_subdomains(),
        _fetch_dns(),
        _fetch_http_surface(),
        _fetch_rdap(),
        _fetch_ct_subdomains(),
        _fetch_tls(),
        _fetch_wayback(),
        _fetch_robots_sitemap(),
        _fetch_deep_http(),
    )
    gh: dict[str, Any] = gather_res[0]
    subs: list[dict[str, str]] = gather_res[1]
    dns_info: dict[str, Any] = gather_res[2]
    http_info: dict[str, Any] = gather_res[3]
    rdap_info: dict[str, Any] = gather_res[4]
    ct_subs: list[str] = gather_res[5]
    tls_info: dict[str, Any] = gather_res[6]
    wayback_info: dict[str, Any] = gather_res[7]
    robots_info: dict[str, Any] = gather_res[8]
    deep_http: dict[str, Any] = gather_res[9]

    # Merge HackerTarget + Certificate Transparency subdomains
    known = {s["host"].lower() for s in subs}
    for h in ct_subs:
        if h not in known:
            subs.append({"host": h, "ip": ""})
            known.add(h)

    main_ip = (dns_info.get("a") or [""])[0]
    live_hosts, ip_intel = await asyncio.gather(
        _probe_hosts([s["host"] for s in subs]),
        _fetch_ip_intel(main_ip) if main_ip else asyncio.sleep(0, result={}),
    )

    # Merge tech fingerprints
    for t_item in deep_http.get("tech", []):
        if t_item not in http_info["tech_stack"]:
            http_info["tech_stack"].append(t_item)

    # ── Risk Findings Engine ──────────────────────────────────────
    findings: list[dict[str, str]] = []

    def _add(sev: str, title: str, detail: str) -> None:
        findings.append({"severity": sev, "title": title, "detail": detail})

    missing_hdrs = [k for k, v in (http_info.get("security_headers") or {}).items() if not v]
    if missing_hdrs:
        _add(
            "high" if len(missing_hdrs) >= 4 else "medium",
            f"{len(missing_hdrs)} critical security headers missing",
            ", ".join(missing_hdrs),
        )
    if deep_http.get("version_disclosure"):
        _add("medium", "Server version disclosure", " | ".join(deep_http["version_disclosure"]))
    if deep_http.get("https_redirect") is False:
        _add(
            "medium",
            "HTTP does not redirect to HTTPS",
            f"http://{domain} serves content without forcing TLS",
        )
    if not tls_info.get("valid", False):
        _add("high", "TLS certificate problem", str(tls_info.get("error") or "Invalid certificate"))
    cors = deep_http.get("cors") or {}
    if cors.get("reflects_origin") and str(cors.get("allow_credentials")).lower() == "true":
        _add(
            "critical",
            "CORS misconfiguration",
            "Arbitrary Origin reflected with credentials allowed",
        )
    elif cors.get("allow_origin") == "*":
        _add("low", "Wildcard CORS policy", "Access-Control-Allow-Origin: *")
    insecure_cookies = [
        ck["name"] for ck in deep_http.get("cookies", []) if not (ck["secure"] and ck["httponly"])
    ]
    if insecure_cookies:
        _add("medium", "Cookies without Secure/HttpOnly flags", ", ".join(insecure_cookies[:10]))
    if not dns_info.get("spf"):
        _add("medium", "No SPF record", "Domain is exposed to email spoofing")
    if not dns_info.get("dmarc"):
        _add("medium", "No DMARC policy", "Spoofed emails will not be rejected/quarantined")
    elif "p=none" in str(dns_info.get("dmarc")).lower():
        _add("low", "DMARC policy set to none", "Monitoring only — no enforcement")
    wb_int = wayback_info.get("interesting") or {}
    if wb_int.get("backups_configs"):
        _add(
            "high",
            "Archived backup / config files",
            f"{wb_int['backups_configs']['count']} archived URLs with sensitive extensions",
        )
    if wb_int.get("admin_panels"):
        _add(
            "medium",
            "Archived admin panel paths",
            f"{wb_int['admin_panels']['count']} admin-related URLs",
        )
    exposed_admin_hosts = [
        h["host"]
        for h in live_hosts
        if _re.search(
            r"(admin|dev|test|staging|backup|old|cpanel|webmail|vpn|portal)", h["host"], _re.I
        )
    ]
    if exposed_admin_hosts:
        _add("medium", "Sensitive subdomains reachable", ", ".join(exposed_admin_hosts[:12]))
    if robots_info.get("disallowed"):
        _add("info", "robots.txt discloses hidden paths", ", ".join(robots_info["disallowed"][:12]))

    sev_weight = {"critical": 30, "high": 18, "medium": 8, "low": 3, "info": 1}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 0) for f in findings))
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: sev_order.get(f["severity"], 9))

    return {
        "query": payload.query.strip(),
        "domain": domain,
        "org_slug": org_slug,
        "github": gh,
        "subdomains": subs,
        "dns": dns_info,
        "http_surface": http_info,
        "rdap": rdap_info,
        "extended": {
            "risk_score": risk_score,
            "findings": findings,
            "live_hosts": live_hosts,
            "tls": tls_info,
            "wayback": wayback_info,
            "robots": robots_info,
            "deep_http": deep_http,
            "ip_intel": ip_intel,
            "ct_subdomain_count": len(ct_subs),
        },
    }


class SnapshotArchiveRequest(BaseModel):
    """Request to archive a forensic SHA-256 snapshot of a public evidence URL."""

    url: str = Field(..., min_length=8, max_length=2000)
    source_name: str = Field(default="Public Evidence", max_length=120)
    investigation_id: str | None = Field(default=None, max_length=100)


@router.post("/snapshot-archive")
async def archive_evidence_snapshot(payload: SnapshotArchiveRequest) -> dict[str, Any]:
    """Capture and archive a timestamped SHA-256 forensic snapshot of a public evidence URL."""
    import json as json_lib
    from datetime import UTC, datetime
    from pathlib import Path

    url = payload.url.strip()
    if not url.startswith(("http://", "https://")):
        raise HTTPException(
            status_code=400, detail="Snapshot URL must start with http:// or https://"
        )

    await validate_safe_url_async(url)
    captured_at = datetime.now(UTC).isoformat()

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(12.0, connect=4.0),
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                )
            },
            follow_redirects=True,
        ) as client:
            resp = await client.get(url)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Could not fetch target URL: {exc}") from exc

    body_bytes = resp.content[: 5 * 1024 * 1024]
    content_sha256 = hashlib.sha256(body_bytes).hexdigest()
    receipt_payload = f"{url}|{resp.status_code}|{captured_at}|{content_sha256}"
    custody_sha256 = hashlib.sha256(receipt_payload.encode("utf-8")).hexdigest()
    snapshot_id = custody_sha256[:16]

    snap_dir = Path("data/evidence_snapshots")
    snap_dir.mkdir(parents=True, exist_ok=True)
    html_path = snap_dir / f"{snapshot_id}.html"
    meta_path = snap_dir / f"{snapshot_id}.meta.json"

    html_path.write_bytes(body_bytes)
    meta_record = {
        "snapshot_id": snapshot_id,
        "url": url,
        "final_url": str(resp.url),
        "source_name": payload.source_name,
        "investigation_id": payload.investigation_id,
        "http_status": resp.status_code,
        "content_type": resp.headers.get("content-type", ""),
        "size_bytes": len(body_bytes),
        "captured_at": captured_at,
        "content_sha256": content_sha256,
        "custody_sha256": custody_sha256,
        "download_url": f"/api/v1/analytics/snapshot-archive/{snapshot_id}",
    }
    meta_path.write_text(json_lib.dumps(meta_record, indent=2), encoding="utf-8")
    return meta_record


@router.get("/snapshot-archive/{snapshot_id}")
async def download_evidence_snapshot(snapshot_id: str) -> Any:
    """Download a previously archived forensic HTML evidence snapshot."""
    import re as re_lib
    from pathlib import Path

    from fastapi.responses import Response

    if not re_lib.fullmatch(r"[a-f0-9]{16}", snapshot_id):
        raise HTTPException(status_code=400, detail="Invalid snapshot ID.")
    html_path = Path("data/evidence_snapshots") / f"{snapshot_id}.html"
    if not html_path.exists():
        raise HTTPException(status_code=404, detail="Archived snapshot not found.")
    return Response(
        content=html_path.read_bytes(),
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="opentrace-snapshot-{snapshot_id}.html"'
        },
    )


@router.post("/document-metadata")
async def extract_document_metadata(file: UploadFile = File(...)) -> dict[str, Any]:
    """Extract forensic metadata (author, editor, software, timestamps, emails, URLs) from PDF, DOCX, XLSX, or PPTX."""
    import io
    import re as re_lib
    import xml.etree.ElementTree as ET
    import zipfile

    raw = await file.read()
    if not raw or len(raw) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Document must be non-empty and under 25MB.")

    fname = file.filename or "document"
    ext = fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
    hashes = {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sha1": hashlib.sha1(raw).hexdigest(),
        "md5": hashlib.md5(raw).hexdigest(),
    }

    fields: dict[str, Any] = {}
    raw_text_for_iocs = ""
    doc_kind = ext.upper() or "UNKNOWN"

    # 1. Office Open XML (DOCX / XLSX / PPTX)
    if ext in ("docx", "xlsx", "pptx") or raw[:4] == b"PK\x03\x04":
        doc_kind = ext.upper() if ext in ("docx", "xlsx", "pptx") else "OFFICE_ZIP"
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                names = zf.namelist()
                fields["archive_entries"] = len(names)
                if "docProps/core.xml" in names:
                    root = ET.fromstring(zf.read("docProps/core.xml"))
                    for elem in root:
                        tag = elem.tag.split("}")[-1]
                        if elem.text and elem.text.strip():
                            fields[tag] = elem.text.strip()
                if "docProps/app.xml" in names:
                    root = ET.fromstring(zf.read("docProps/app.xml"))
                    for elem in root:
                        tag = elem.tag.split("}")[-1]
                        if elem.text and elem.text.strip():
                            fields[tag] = elem.text.strip()
                # Scan XML text for embedded emails & URLs (capped safely)
                xml_parts = [n for n in names if n.endswith(".xml")][:25]
                chunks: list[str] = []
                for xp in xml_parts:
                    try:
                        chunks.append(zf.read(xp).decode("utf-8", errors="ignore")[:30000])
                    except Exception:
                        pass
                raw_text_for_iocs = "\n".join(chunks)
        except Exception as exc:
            fields["parse_warning"] = f"Office XML parse note: {exc}"

    # 2. PDF Forensic Metadata (/Info dictionary + XMP)
    elif ext == "pdf" or raw[:5] == b"%PDF-":
        doc_kind = "PDF"
        text_latin = raw[: 3 * 1024 * 1024].decode("latin-1", errors="ignore")
        ver_m = re_lib.match(r"%PDF-(\d+\.\d+)", text_latin[:20])
        if ver_m:
            fields["pdf_version"] = ver_m.group(1)
        pages = len(re_lib.findall(r"/Type\s*/Page\b", text_latin))
        if pages > 0:
            fields["pages"] = pages

        for key in (
            "Author",
            "Creator",
            "Producer",
            "Title",
            "Subject",
            "Keywords",
            "CreationDate",
            "ModDate",
        ):
            m = re_lib.search(rf"/{key}\s*\(([^)]{{1,220}})\)", text_latin)
            if m:
                val = m.group(1).strip()
                if val:
                    fields[key.lower()] = val

        # XMP tags fallback
        for xtag, out_key in (
            ("dc:creator", "author"),
            ("xmp:CreatorTool", "creator"),
            ("pdf:Producer", "producer"),
            ("xmp:CreateDate", "creationdate"),
            ("xmp:ModifyDate", "moddate"),
        ):
            if out_key not in fields:
                xm = re_lib.search(
                    rf"<{xtag}[^>]*>(.*?)</{xtag}>", text_latin, re_lib.IGNORECASE | re_lib.DOTALL
                )
                if xm:
                    cleaned = re_lib.sub(r"<[^>]+>", " ", xm.group(1)).strip()
                    cleaned = re_lib.sub(r"\s+", " ", cleaned)
                    if cleaned:
                        fields[out_key] = cleaned[:200]
        raw_text_for_iocs = text_latin[:300000]
    else:
        raise HTTPException(
            status_code=400,
            detail="Unsupported document format. Please upload PDF, DOCX, XLSX, or PPTX.",
        )

    emails = sorted(
        set(
            re_lib.findall(
                r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b",
                raw_text_for_iocs,
            )
        )
    )[:15]
    urls = sorted(
        {
            u.rstrip(").,;\"'<>")
            for u in re_lib.findall(r"https?://[^\s\"'<>]{6,140}", raw_text_for_iocs)
            if not any(
                ns in u.lower()
                for ns in (
                    "schemas.openxmlformats.org",
                    "schemas.microsoft.com",
                    "purl.org/dc/",
                    "www.w3.org/",
                    "ns.adobe.com/",
                )
            )
        }
    )[:15]

    return {
        "filename": fname,
        "document_type": doc_kind,
        "size_bytes": len(raw),
        "hashes": hashes,
        "metadata": fields,
        "extracted_emails": emails,
        "extracted_urls": urls,
    }
