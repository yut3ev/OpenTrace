"""Repeatable updater & validator for the vendored upstream Maigret site database.

Usage:
    py -3.13 scripts/update_maigret_dataset.py           # Fetch & update pinned dataset
    py -3.13 scripts/update_maigret_dataset.py --check   # Compare local vs upstream only
    py -3.13 scripts/update_maigret_dataset.py --ref <sha_or_branch>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

UPSTREAM_REPO = "soxoj/maigret"
UPSTREAM_REPO_URL = f"https://github.com/{UPSTREAM_REPO}"
UPSTREAM_DATA_PATH = "maigret/resources/data.json"
UPSTREAM_LICENSE_PATH = "LICENSE"
NSFW_TAGS = frozenset({"porn", "nsfw", "adult", "erotic", "fetish", "xxx"})

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCES_DIR = REPO_ROOT / "sources"
DATASET_PATH = SOURCES_DIR / "maigret_dataset.json"
META_PATH = SOURCES_DIR / "maigret_meta.json"
LICENSE_PATH = SOURCES_DIR / "MAIGRET_LICENSE"


def _norm_host(url: str) -> str:
    try:
        host = (urlparse(url).hostname or "").lower().removeprefix("www.")
        return host
    except Exception:
        return ""


def _load_existing_overlap_sets() -> tuple[set[str], set[str], set[str], set[str]]:
    """Load site names and normalized hosts already covered by Sherlock and WhatsMyName."""
    sh_names: set[str] = set()
    sh_hosts: set[str] = set()
    wmn_names: set[str] = set()
    wmn_hosts: set[str] = set()

    sh_path = SOURCES_DIR / "sherlock_dataset.json"
    if sh_path.exists():
        raw_sh = json.loads(sh_path.read_text(encoding="utf-8"))
        if isinstance(raw_sh, dict):
            for name, entry in raw_sh.items():
                if not name.startswith("$") and isinstance(entry, dict):
                    sh_names.add(name.strip().lower())
                    h = _norm_host(str(entry.get("urlMain") or entry.get("url") or ""))
                    if h:
                        sh_hosts.add(h)

    wmn_path = SOURCES_DIR / "whatsmyname_dataset.json"
    if wmn_path.exists():
        raw_wmn = json.loads(wmn_path.read_text(encoding="utf-8"))
        sites_list = raw_wmn.get("sites", []) if isinstance(raw_wmn, dict) else []
        for entry in sites_list:
            if isinstance(entry, dict) and entry.get("name"):
                wmn_names.add(str(entry["name"]).strip().lower())
                h = _norm_host(str(entry.get("uri_check") or ""))
                if h:
                    wmn_hosts.add(h)

    return sh_names, sh_hosts, wmn_names, wmn_hosts


def _fetch_upstream(ref: str) -> tuple[str, str, str, bytes, str]:
    headers = {
        "User-Agent": "OpenTrace-Maigret-Updater/1.0",
        "Accept": "application/vnd.github+json",
    }
    with httpx.Client(timeout=45.0, follow_redirects=True, headers=headers) as client:
        commit_resp = client.get(f"https://api.github.com/repos/{UPSTREAM_REPO}/commits/{ref}")
        commit_resp.raise_for_status()
        commit_data = commit_resp.json()
        commit_sha = str(commit_data["sha"])
        commit_date = str(commit_data.get("commit", {}).get("committer", {}).get("date") or "")

        dataset_version = f"commit-{commit_sha[:12]}"
        try:
            rel_resp = client.get(f"https://api.github.com/repos/{UPSTREAM_REPO}/releases/latest")
            if rel_resp.status_code == 200:
                tag = str(rel_resp.json().get("tag_name") or "").strip()
                if tag:
                    dataset_version = f"{tag}+{commit_sha[:7]}"
        except Exception:
            pass

        raw_url = (
            f"https://raw.githubusercontent.com/{UPSTREAM_REPO}/{commit_sha}/{UPSTREAM_DATA_PATH}"
        )
        data_resp = client.get(raw_url)
        data_resp.raise_for_status()

        lic_url = f"https://raw.githubusercontent.com/{UPSTREAM_REPO}/{commit_sha}/{UPSTREAM_LICENSE_PATH}"
        lic_resp = client.get(lic_url)
        lic_resp.raise_for_status()

    return commit_sha, commit_date, dataset_version, data_resp.content, lic_resp.text


def main() -> int:
    parser = argparse.ArgumentParser(description="Update vendored Maigret dataset")
    parser.add_argument("--ref", default="main", help="Git ref/branch/SHA on upstream repo")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Only compare vendored dataset with upstream without writing files",
    )
    args = parser.parse_args()

    commit_sha, commit_date, dataset_version, raw_bytes, license_text = _fetch_upstream(args.ref)
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    raw_json = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(raw_json, dict) or not isinstance(raw_json.get("sites"), dict):
        print("Upstream Maigret data.json missing top-level 'sites' object", file=sys.stderr)
        return 1

    sites: dict[str, dict[str, Any]] = {
        k: v for k, v in raw_json["sites"].items() if isinstance(v, dict)
    }
    engines: dict[str, Any] = (
        raw_json["engines"] if isinstance(raw_json.get("engines"), dict) else {}
    )
    tags_list: list[str] = list(raw_json["tags"]) if isinstance(raw_json.get("tags"), list) else []

    sh_names, sh_hosts, wmn_names, wmn_hosts = _load_existing_overlap_sets()

    enabled_count = 0
    disabled_count = 0
    direct_check_count = 0
    engine_based_count = 0
    nsfw_count = 0
    overlap_sherlock = 0
    overlap_whatsmyname = 0
    unique_enabled = 0
    check_type_counts: Counter[str] = Counter()

    for name, entry in sites.items():
        if entry.get("disabled"):
            disabled_count += 1
            continue
        enabled_count += 1
        ct = entry.get("checkType")
        if entry.get("engine"):
            engine_based_count += 1
        elif ct in ("status_code", "message", "response_url"):
            direct_check_count += 1
        check_type_counts[str(ct or f"engine:{entry.get('engine') or 'none'}")] += 1

        site_tags = {str(t).lower() for t in (entry.get("tags") or []) if isinstance(t, str)}
        is_nsfw = bool(site_tags & NSFW_TAGS)
        if is_nsfw:
            nsfw_count += 1

        host = _norm_host(str(entry.get("urlMain") or entry.get("url") or ""))
        lname = name.strip().lower()
        in_sh = lname in sh_names or (host and host in sh_hosts)
        in_wmn = lname in wmn_names or (host and host in wmn_hosts)
        if in_sh:
            overlap_sherlock += 1
        if in_wmn:
            overlap_whatsmyname += 1
        if not in_sh and not in_wmn and not is_nsfw:
            unique_enabled += 1

    old_sites: dict[str, Any] = {}
    old_sha256 = None
    if DATASET_PATH.exists():
        old_bytes = DATASET_PATH.read_bytes()
        old_sha256 = hashlib.sha256(old_bytes).hexdigest()
        old_json = json.loads(old_bytes.decode("utf-8"))
        if isinstance(old_json, dict) and isinstance(old_json.get("sites"), dict):
            old_sites = old_json["sites"]

    added = len(set(sites) - set(old_sites))
    removed = len(set(old_sites) - set(sites))
    modified = sum(1 for k in (set(sites) & set(old_sites)) if sites[k] != old_sites[k])

    print(f"Upstream commit : {commit_sha} ({commit_date})")
    print(f"Dataset version : {dataset_version}")
    print(f"SHA-256         : {sha256_hex}")
    print(
        f"Sites           : {len(sites)} total ({enabled_count} enabled, {disabled_count} disabled; "
        f"{direct_check_count} direct, {engine_based_count} engine-based; {nsfw_count} NSFW)"
    )
    print(
        f"Overlaps        : {overlap_sherlock} with Sherlock, {overlap_whatsmyname} with WhatsMyName; "
        f"{unique_enabled} unique non-NSFW enabled"
    )
    print(f"Diff vs local   : +{added} added, -{removed} removed, ~{modified} modified")

    if args.check:
        if old_sha256 == sha256_hex:
            print("Vendored Maigret dataset matches upstream.")
            return 0
        print("Vendored Maigret dataset differs from upstream.")
        return 2

    SOURCES_DIR.mkdir(parents=True, exist_ok=True)
    DATASET_PATH.write_bytes(raw_bytes)
    LICENSE_PATH.write_text(license_text, encoding="utf-8")

    meta = {
        "upstream_repo": UPSTREAM_REPO_URL,
        "upstream_path": UPSTREAM_DATA_PATH,
        "upstream_commit_sha": commit_sha,
        "upstream_commit_date": commit_date,
        "dataset_version": dataset_version,
        "imported_at": datetime.now(UTC).isoformat(),
        "license": "MIT",
        "license_notice": "Copyright (c) 2020-2026 Soxoj (https://github.com/soxoj/maigret)",
        "license_file": "sources/MAIGRET_LICENSE",
        "dataset_file": "sources/maigret_dataset.json",
        "sha256": sha256_hex,
        "total_sites": len(sites),
        "enabled_sites": enabled_count,
        "disabled_sites": disabled_count,
        "direct_check_sites": direct_check_count,
        "engine_based_sites": engine_based_count,
        "nsfw_sites": nsfw_count,
        "overlap_sherlock": overlap_sherlock,
        "overlap_whatsmyname": overlap_whatsmyname,
        "unique_non_nsfw_enabled": unique_enabled,
        "engines_count": len(engines),
        "tags_count": len(tags_list),
        "top_check_types": dict(check_type_counts.most_common(12)),
    }
    META_PATH.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {DATASET_PATH}, {META_PATH}, and {LICENSE_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
