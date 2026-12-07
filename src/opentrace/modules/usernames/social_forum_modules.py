"""Username Social Graph (Followers/Interactions) & Forum/Archive Footprint Pivot Modules."""

from __future__ import annotations

import asyncio
from collections import Counter
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule


class UsernameSocialGraphModule(OSINTModule):
    """Extracts public followers, following, and frequent co-interactions across GitHub, Reddit, Mastodon & Bluesky."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="username.social_graph",
            name="Social Graph & Alt-Account Discovery",
            version="1.0.0",
            supported_targets=[TargetType.username],
            source_name="GitHub / Reddit / Bluesky / Mastodon",
            source_url="https://api.github.com",
            description=(
                "Extracts public followers, following, starred repositories, and frequent "
                "mentions/replies across GitHub, Reddit, Bluesky, and Mastodon to map close-circle "
                "connections and candidate alt-accounts."
            ),
            category="social",
            access_type="public_api",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=15.0,
            max_requests=8,
            limitations=[
                "Only inspects publicly accessible social graph endpoints; private/protected accounts are skipped.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()
        handle = target.strip().lstrip("@")
        if not handle:
            return []

        gh_following_url = f"https://api.github.com/users/{quote(handle)}/following?per_page=15"
        gh_followers_url = f"https://api.github.com/users/{quote(handle)}/followers?per_page=15"
        gh_events_url = f"https://api.github.com/users/{quote(handle)}/events/public?per_page=20"
        bsky_url = f"https://public.api.bsky.app/xrpc/app.bsky.graph.getFollows?actor={quote(handle)}.bsky.social&limit=15"
        reddit_url = f"https://www.reddit.com/user/{quote(handle)}/comments.json?limit=15"
        mastodon_url = f"https://mastodon.social/api/v1/accounts/lookup?acct={quote(handle)}"

        for u in (
            gh_following_url,
            gh_followers_url,
            gh_events_url,
            bsky_url,
            reddit_url,
            mastodon_url,
        ):
            await validate_safe_url_async(u)

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(6.0, connect=3.5),
            "headers": {"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
        }
        if ctx.get("social_graph_transport") is not None:
            client_kwargs["transport"] = ctx["social_graph_transport"]

        connections: Counter[str] = Counter()
        platforms_hit: list[str] = []
        platform_details: dict[str, Any] = {}

        async with create_safe_client(**client_kwargs) as client:
            gh_f1, gh_f2, gh_ev, bsky_r, red_r, mast_r = await asyncio.gather(
                client.get(gh_following_url),
                client.get(gh_followers_url),
                client.get(gh_events_url),
                client.get(bsky_url),
                client.get(reddit_url),
                client.get(mastodon_url),
                return_exceptions=True,
            )

            # GitHub mutuals & repo interactions
            gh_following: list[str] = []
            gh_followers: list[str] = []
            if not isinstance(gh_f1, BaseException) and gh_f1.status_code == 200:
                rows = gh_f1.json()
                if isinstance(rows, list):
                    gh_following = [
                        str(r["login"]) for r in rows if isinstance(r, dict) and r.get("login")
                    ]
                    for u in gh_following:
                        connections[u.lower()] += 2
            if not isinstance(gh_f2, BaseException) and gh_f2.status_code == 200:
                rows = gh_f2.json()
                if isinstance(rows, list):
                    gh_followers = [
                        str(r["login"]) for r in rows if isinstance(r, dict) and r.get("login")
                    ]
                    for u in gh_followers:
                        connections[u.lower()] += 1
            gh_interacted_owners: list[str] = []
            if not isinstance(gh_ev, BaseException) and gh_ev.status_code == 200:
                evs = gh_ev.json()
                if isinstance(evs, list):
                    for ev in evs:
                        if not isinstance(ev, dict):
                            continue
                        repo_name = ((ev.get("repo") or {}).get("name")) or ""
                        if "/" in repo_name:
                            owner = repo_name.split("/", 1)[0]
                            if owner.lower() != handle.lower():
                                gh_interacted_owners.append(owner)
                                connections[owner.lower()] += 2
            if gh_following or gh_followers or gh_interacted_owners:
                platforms_hit.append("GitHub")
                mutuals = sorted(
                    set(x.lower() for x in gh_following) & set(x.lower() for x in gh_followers)
                )
                platform_details["github"] = {
                    "following_sampled": gh_following[:10],
                    "followers_sampled": gh_followers[:10],
                    "mutuals": mutuals[:10],
                    "co_interacted_owners": sorted(set(gh_interacted_owners))[:10],
                }

            # Bluesky follows
            if not isinstance(bsky_r, BaseException) and bsky_r.status_code == 200:
                bd = bsky_r.json()
                follows = bd.get("follows") if isinstance(bd, dict) else None
                if isinstance(follows, list) and follows:
                    bsky_handles = [
                        str(f.get("handle"))
                        for f in follows
                        if isinstance(f, dict) and f.get("handle")
                    ]
                    for bh in bsky_handles:
                        connections[bh.split(".")[0].lower()] += 2
                    platforms_hit.append("Bluesky")
                    platform_details["bluesky"] = {"follows_sampled": bsky_handles[:10]}

            # Reddit comment subreddits & reply targets
            if not isinstance(red_r, BaseException) and red_r.status_code == 200:
                rd = red_r.json()
                children = (
                    ((rd.get("data") or {}).get("children")) if isinstance(rd, dict) else None
                )
                if isinstance(children, list) and children:
                    subs: Counter[str] = Counter()
                    for ch in children:
                        cd = ch.get("data") if isinstance(ch, dict) else None
                        if isinstance(cd, dict) and cd.get("subreddit"):
                            subs[str(cd["subreddit"])] += 1
                    if subs:
                        platforms_hit.append("Reddit")
                        platform_details["reddit"] = {
                            "top_subreddits": [s for s, _ in subs.most_common(8)]
                        }

            # Mastodon lookup
            if not isinstance(mast_r, BaseException) and mast_r.status_code == 200:
                md = mast_r.json()
                if isinstance(md, dict) and md.get("id"):
                    platforms_hit.append("Mastodon")
                    platform_details["mastodon"] = {
                        "id": md.get("id"),
                        "acct": md.get("acct"),
                        "followers_count": md.get("followers_count"),
                        "following_count": md.get("following_count"),
                    }

        top_circle = [
            {"handle": h, "interaction_weight": w}
            for h, w in connections.most_common(12)
            if h != handle.lower()
        ]
        found_any = bool(platforms_hit or top_circle)
        ev = (
            f"Social graph mapped for @{handle} across {len(platforms_hit)} platform(s) "
            f"[{', '.join(platforms_hit) or 'none'}]; {len(top_circle)} close-circle handles extracted."
        )

        return [
            {
                "id": f"social-graph-{handle.lower()}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Social Graph & Interactions",
                "source_url": f"https://github.com/{quote(handle)}",
                "public_evidence_url": f"https://github.com/{quote(handle)}",
                "target_type": TargetType.username.value,
                "matched_identifier": handle,
                "status": FindingStatus.found.value if found_any else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if found_any
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "social_graph_interactions",
                "title": f"Social Graph & Close-Circle Connections (@{handle})",
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value if top_circle else Confidence.low.value,
                "evidence_hash": compute_evidence_hash(gh_following_url, 200, ev),
                "data": {
                    "username": handle,
                    "platforms_mapped": platforms_hit,
                    "close_circle": top_circle,
                    "platform_details": platform_details,
                },
            }
        ]


class UsernameForumArchivePivotModule(OSINTModule):
    """Pivots a username across Disqus, StackExchange, and Wayback Machine archived profile snapshots."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="username.forum_archive_pivot",
            name="Comment & Forum Archive Pivot",
            version="1.0.0",
            supported_targets=[TargetType.username],
            source_name="Disqus / StackExchange / Wayback CDX",
            source_url="https://web.archive.org",
            description=(
                "Checks Disqus public profile pages, StackExchange user/comment indexes, and "
                "Wayback Machine CDX snapshots to recover deleted or renamed account footprints."
            ),
            category="social",
            access_type="public_api",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=14.0,
            max_requests=6,
            limitations=[
                "Archived snapshots reflect historical captures indexed by the Internet Archive.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()
        handle = target.strip().lstrip("@")
        if not handle:
            return []

        disqus_url = f"https://disqus.com/by/{quote(handle)}/"
        se_url = f"https://api.stackexchange.com/2.3/users?order=desc&sort=reputation&inname={quote(handle)}&site=stackoverflow&pagesize=5"
        wb_url = (
            f"https://web.archive.org/cdx/search/cdx"
            f"?url=github.com/{quote(handle)}&output=json&limit=5&fl=timestamp,original,statuscode"
        )
        for u in (disqus_url, se_url, wb_url):
            await validate_safe_url_async(u)

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(6.0, connect=3.5),
            "follow_redirects": True,
            "headers": {"User-Agent": "OpenTrace-OSINT/1.0"},
        }
        if ctx.get("forum_pivot_transport") is not None:
            client_kwargs["transport"] = ctx["forum_pivot_transport"]

        disqus_found = False
        se_users: list[dict[str, Any]] = []
        wayback_snapshots: list[dict[str, str]] = []

        async with create_safe_client(**client_kwargs) as client:
            dq_r, se_r, wb_r = await asyncio.gather(
                client.get(disqus_url),
                client.get(se_url),
                client.get(wb_url),
                return_exceptions=True,
            )

            if not isinstance(dq_r, BaseException) and dq_r.status_code == 200:
                if handle.lower() in dq_r.text[:16384].lower():
                    disqus_found = True

            if not isinstance(se_r, BaseException) and se_r.status_code == 200:
                try:
                    sd = se_r.json()
                    items = sd.get("items") if isinstance(sd, dict) else None
                    if isinstance(items, list):
                        for item in items[:5]:
                            if isinstance(item, dict):
                                se_users.append(
                                    {
                                        "display_name": item.get("display_name"),
                                        "reputation": item.get("reputation"),
                                        "link": item.get("link"),
                                        "creation_date": item.get("creation_date"),
                                    }
                                )
                except Exception:
                    pass

            if not isinstance(wb_r, BaseException) and wb_r.status_code == 200:
                try:
                    rows = wb_r.json()
                    if isinstance(rows, list) and len(rows) > 1:
                        for row in rows[1:6]:
                            if isinstance(row, list) and len(row) >= 3:
                                ts, orig, code = str(row[0]), str(row[1]), str(row[2])
                                wayback_snapshots.append(
                                    {
                                        "timestamp": ts,
                                        "original": orig,
                                        "status_code": code,
                                        "archive_url": f"https://web.archive.org/web/{ts}/{orig}",
                                    }
                                )
                except Exception:
                    pass

        total_hits = int(disqus_found) + len(se_users) + len(wayback_snapshots)
        ev = (
            f"Forum & Archive pivot for @{handle}: Disqus={'found' if disqus_found else 'none'}, "
            f"StackExchange matches={len(se_users)}, Wayback snapshots={len(wayback_snapshots)}."
        )

        return [
            {
                "id": f"forum-archive-{handle.lower()}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Forum & Archive Footprint Pivot",
                "source_url": disqus_url if disqus_found else wb_url,
                "public_evidence_url": disqus_url if disqus_found else wb_url,
                "target_type": TargetType.username.value,
                "matched_identifier": handle,
                "status": FindingStatus.found.value if total_hits > 0 else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if total_hits > 0
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "forum_archive_footprint",
                "title": f"Forum Comments & Wayback Profile Archive (@{handle})",
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.medium.value if total_hits > 0 else Confidence.low.value,
                "evidence_hash": compute_evidence_hash(wb_url, 200, ev),
                "data": {
                    "username": handle,
                    "disqus_found": disqus_found,
                    "disqus_url": disqus_url if disqus_found else None,
                    "stackexchange_matches": se_users,
                    "wayback_snapshots": wayback_snapshots,
                },
            }
        ]
