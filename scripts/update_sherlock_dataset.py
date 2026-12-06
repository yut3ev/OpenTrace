"""Repeatable updater & validator for the vendored upstream Sherlock site database.

Usage:
    py -3.13 scripts/update_sherlock_dataset.py           # Fetch & update pinned dataset
    py -3.13 scripts/update_sherlock_dataset.py --check   # Compare local vs upstream only
    py -3.13 scripts/update_sherlock_dataset.py --ref <sha_or_branch>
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

import httpx

UPSTREAM_REPO = "sherlock-project/sherlock"
UPSTREAM_REPO_URL = f"https://github.com/{UPSTREAM_REPO}"
UPSTREAM_DATA_PATH = "sherlock_project/resources/data.json"
UPSTREAM_LICENSE_PATH = "LICENSE"
SUPPORTED_ERROR_TYPES = {"status_code", "message", "response_url"}

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCES_DIR = REPO_ROOT / "sources"
DATASET_PATH = SOURCES_DIR / "sherlock_dataset.json"
META_PATH = SOURCES_DIR / "sherlock_meta.json"
LICENSE_PATH = SOURCES_DIR / "SHERLOCK_LICENSE"


def _extract_sites(raw_data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Return site entries excluding JSON schema meta keys."""
    return {
        name: entry
        for name, entry in raw_data.items()
        if not name.startswith("$") and isinstance(entry, dict)
    }


def _payload_has_placeholder(payload: Any) -> bool:
    if isinstance(payload, str):
        return "{}" in payload
    if isinstance(payload, dict):
        return any(_payload_has_placeholder(v) for v in payload.values())
    if isinstance(payload, list):
        return any(_payload_has_placeholder(v) for v in payload)
    return False


def _validate_site_entry(name: str, entry: dict[str, Any]) -> list[str]:
    """Validate upstream Sherlock site definition requirements."""
    errors: list[str] = []
    url = entry.get("url")
    url_probe = entry.get("urlProbe")
    payload = entry.get("request_payload")
    if not isinstance(url, str) or not url.startswith("http"):
        errors.append(f"{name}: missing or invalid 'url'")
    elif (
        "{}" not in url
        and not (isinstance(url_probe, str) and "{}" in url_probe)
        and not _payload_has_placeholder(payload)
    ):
        errors.append(f"{name}: neither 'url', 'urlProbe', nor 'request_payload' contains '{{}}'")
    if not isinstance(entry.get("urlMain"), str) or not entry["urlMain"].startswith("http"):
        errors.append(f"{name}: missing or invalid 'urlMain'")
    error_type = entry.get("errorType")
    if not isinstance(error_type, str) or error_type not in SUPPORTED_ERROR_TYPES:
        errors.append(f"{name}: unsupported errorType {error_type!r}")
    if error_type == "message" and not entry.get("errorMsg"):
        errors.append(f"{name}: errorType='message' requires 'errorMsg'")
    if error_type == "response_url" and not entry.get("errorUrl"):
        errors.append(f"{name}: errorType='response_url' requires 'errorUrl'")
    return errors


def _diff_datasets(
    old_sites: dict[str, dict[str, Any]],
    new_sites: dict[str, dict[str, Any]],
) -> dict[str, list[str]]:
    old_keys = set(old_sites.keys())
    new_keys = set(new_sites.keys())
    added = sorted(new_keys - old_keys)
    removed = sorted(old_keys - new_keys)
    modified = sorted(key for key in (old_keys & new_keys) if old_sites[key] != new_sites[key])
    return {"added": added, "removed": removed, "modified": modified}


def _fetch_upstream(ref: str) -> tuple[str, str, str, bytes, str]:
    headers = {
        "User-Agent": "OpenTrace-Sherlock-Updater/1.0",
        "Accept": "application/vnd.github+json",
    }
    with httpx.Client(timeout=30.0, follow_redirects=True, headers=headers) as client:
        commit_resp = client.get(f"https://api.github.com/repos/{UPSTREAM_REPO}/commits/{ref}")
        commit_resp.raise_for_status()
        commit_data = commit_resp.json()
        commit_sha = str(commit_data["sha"])
        commit_date = str(commit_data.get("commit", {}).get("committer", {}).get("date") or "")

        # Best-effort latest tag / release name for dataset_version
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
    parser = argparse.ArgumentParser(description="Update vendored Sherlock dataset")
    parser.add_argument("--ref", default="master", help="Git ref/branch/SHA on upstream repo")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Only compare vendored dataset with upstream without writing files",
    )
    args = parser.parse_args()

    commit_sha, commit_date, dataset_version, raw_bytes, license_text = _fetch_upstream(args.ref)
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    raw_json = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(raw_json, dict):
        print("Upstream data.json root is not a JSON object", file=sys.stderr)
        return 1

    sites = _extract_sites(raw_json)
    validation_errors: list[str] = []
    error_type_counts: Counter[str] = Counter()
    method_counts: Counter[str] = Counter()
    nsfw_count = 0

    for name, entry in sites.items():
        validation_errors.extend(_validate_site_entry(name, entry))
        error_type_counts[str(entry.get("errorType") or "unknown")] += 1
        method_counts[str(entry.get("request_method") or "GET").upper()] += 1
        if entry.get("isNSFW"):
            nsfw_count += 1

    old_sites: dict[str, dict[str, Any]] = {}
    old_sha256 = None
    if DATASET_PATH.exists():
        old_bytes = DATASET_PATH.read_bytes()
        old_sha256 = hashlib.sha256(old_bytes).hexdigest()
        old_json = json.loads(old_bytes.decode("utf-8"))
        if isinstance(old_json, dict):
            old_sites = _extract_sites(old_json)

    diff = _diff_datasets(old_sites, sites)

    print(f"Upstream commit : {commit_sha} ({commit_date})")
    print(f"Dataset version : {dataset_version}")
    print(f"SHA-256         : {sha256_hex}")
    print(
        f"Sites           : {len(sites)} total "
        f"({len(sites) - nsfw_count} default-safe, {nsfw_count} NSFW, "
        f"{len(validation_errors)} schema warnings)"
    )
    print(f"Error types     : {dict(error_type_counts)}")
    print(f"Request methods : {dict(method_counts)}")
    print(
        f"Diff vs local   : +{len(diff['added'])} added, "
        f"-{len(diff['removed'])} removed, ~{len(diff['modified'])} modified"
    )
    if validation_errors:
        print("Validation warnings (first 10):")
        for err in validation_errors[:10]:
            print(f"  - {err}")

    if args.check:
        if old_sha256 == sha256_hex:
            print("Vendored Sherlock dataset matches upstream.")
            return 0
        print("Vendored Sherlock dataset differs from upstream.")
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
        "license_notice": "Copyright (c) 2019 Sherlock Project (https://github.com/sherlock-project/sherlock)",
        "license_file": "sources/SHERLOCK_LICENSE",
        "dataset_file": "sources/sherlock_dataset.json",
        "schema_url": raw_json.get("$schema"),
        "sha256": sha256_hex,
        "total_sites": len(sites),
        "default_safe_sites": len(sites) - nsfw_count,
        "nsfw_sites": nsfw_count,
        "schema_warnings_count": len(validation_errors),
        "schema_warnings": validation_errors[:25],
        "error_types": dict(error_type_counts),
        "request_methods": dict(method_counts),
    }
    META_PATH.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {DATASET_PATH}, {META_PATH}, and {LICENSE_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
