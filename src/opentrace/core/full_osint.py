"""Encrypted Full OSINT Bridge — Zero-Trust Bot-Activated Private Database Search.

Public source safety:
- Contains ZERO private server URLs, ZERO API keys, and ZERO database identifiers.
- Activation requires an opaque `OT-FULL-...` token issued exclusively by the owner's Telegram Bot.
- All requests and responses are encrypted end-to-end with AES-256-GCM using a key derived from
  the activation token, and validated server-side by the Bot API on every call.
- Activated tokens are persisted locally in `.opentrace_full_osint.vault` (AES-256-GCM encrypted
  and gitignored).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

import httpx
from Crypto.Cipher import AES

from opentrace.config import get_settings

TOKEN_PREFIX = "OT-FULL-"
KEY_DOMAIN_SEP = b"opentrace-full-osint-v1:"
_PROJECT_ROOT = Path(__file__).resolve().parents[3]
_VAULT_PATH = _PROJECT_ROOT / ".opentrace_full_osint.vault"
_HTTP_TIMEOUT = httpx.Timeout(30.0, connect=5.0)


class FullOsintError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _local_vault_key() -> bytes:
    s = get_settings()
    secret = (
        getattr(s, "secret_key", "")
        or os.environ.get("OPENTRACE_SECRET_KEY", "")
        or "opentrace-dev-vault-key"
    )
    return hashlib.sha256(b"opentrace-full-osint-vault:" + secret.encode("utf-8")).digest()


def _transport_aes_key(raw_key: str) -> bytes:
    return hashlib.sha256(KEY_DOMAIN_SEP + raw_key.encode("utf-8")).digest()


def encrypt_transport(data: dict[str, Any], raw_key: str) -> dict[str, str]:
    cipher = AES.new(_transport_aes_key(raw_key), AES.MODE_GCM)
    pt = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
    ct, tag = cipher.encrypt_and_digest(pt)
    return {
        "v": "1",
        "n": base64.b64encode(cipher.nonce).decode("ascii"),
        "t": base64.b64encode(tag).decode("ascii"),
        "c": base64.b64encode(ct).decode("ascii"),
    }


def decrypt_transport(envelope: dict[str, Any], raw_key: str) -> dict[str, Any]:
    try:
        nonce = base64.b64decode(envelope["n"])
        tag = base64.b64decode(envelope["t"])
        ct = base64.b64decode(envelope["c"])
        cipher = AES.new(_transport_aes_key(raw_key), AES.MODE_GCM, nonce=nonce)
        pt = cipher.decrypt_and_verify(ct, tag)
        obj = json.loads(pt.decode("utf-8"))
        if not isinstance(obj, dict):
            raise ValueError("Invalid decrypted object")
        return obj
    except Exception as exc:
        raise FullOsintError(f"Encrypted response verification failed: {exc}", status_code=502) from exc


def parse_activation_token(token: str) -> tuple[str, str]:
    clean = token.strip()
    if not clean.startswith(TOKEN_PREFIX):
        raise FullOsintError("Invalid activation key format (must start with OT-FULL-)", status_code=400)
    b64 = clean[len(TOKEN_PREFIX) :]
    padding = "=" * (-len(b64) % 4)
    try:
        raw = base64.urlsafe_b64decode(b64 + padding).decode("utf-8")
        obj = json.loads(raw)
        url = str(obj["u"]).strip().rstrip("/")
        key = str(obj["k"]).strip()
        if not url.startswith(("http://", "https://")) or not key:
            raise ValueError("Incomplete token")
        return url, key
    except Exception as exc:
        raise FullOsintError("Malformed or corrupted activation key", status_code=400) from exc


def _save_token_encrypted(token: str) -> None:
    cipher = AES.new(_local_vault_key(), AES.MODE_GCM)
    ct, tag = cipher.encrypt_and_digest(token.encode("utf-8"))
    blob = {
        "n": base64.b64encode(cipher.nonce).decode("ascii"),
        "t": base64.b64encode(tag).decode("ascii"),
        "c": base64.b64encode(ct).decode("ascii"),
    }
    _VAULT_PATH.write_text(json.dumps(blob), encoding="utf-8")
    try:
        os.chmod(_VAULT_PATH, 0o600)
    except OSError:
        pass


def _load_token_encrypted() -> str | None:
    if not _VAULT_PATH.exists():
        return None
    try:
        blob = json.loads(_VAULT_PATH.read_text(encoding="utf-8"))
        nonce = base64.b64decode(blob["n"])
        tag = base64.b64decode(blob["t"])
        ct = base64.b64decode(blob["c"])
        cipher = AES.new(_local_vault_key(), AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ct, tag).decode("utf-8")
    except Exception:
        return None


def _clear_token() -> None:
    if _VAULT_PATH.exists():
        try:
            _VAULT_PATH.unlink()
        except OSError:
            pass


async def _verify_remote(api_url: str, raw_key: str) -> dict[str, Any]:
    envelope = encrypt_transport({"action": "verify", "ts": int(time.time())}, raw_key)
    try:
        async with httpx.AsyncClient(timeout=_HTTP_TIMEOUT) as client:
            resp = await client.post(
                f"{api_url}/api/v1/full-osint/verify",
                headers={"X-API-Key": raw_key, "Content-Type": "application/json"},
                json=envelope,
            )
    except httpx.RequestError as exc:
        raise FullOsintError(
            "Unable to reach the Full OSINT bot server. Ensure the bot API is running.",
            status_code=503,
        ) from exc

    if resp.status_code in (401, 403):
        detail = ""
        try:
            detail = resp.json().get("detail", "")
        except Exception:
            pass
        raise FullOsintError(detail or "Activation key rejected or revoked by bot server", status_code=resp.status_code)
    if resp.status_code != 200:
        detail = ""
        try:
            detail = resp.json().get("detail", "")
        except Exception:
            pass
        raise FullOsintError(detail or f"Bot server error ({resp.status_code})", status_code=502)

    return decrypt_transport(resp.json(), raw_key)


async def activate_full_osint(activation_token: str) -> dict[str, Any]:
    """Verify an OT-FULL-... key live with the Bot API and persist it encrypted locally."""
    api_url, raw_key = parse_activation_token(activation_token)
    remote = await _verify_remote(api_url, raw_key)
    _save_token_encrypted(activation_token.strip())
    return {
        "unlocked": True,
        "key_label": remote.get("key_label", "Activated"),
        "expires_at": remote.get("expires_at"),
        "limits": remote.get("limits", {}),
        "databases": remote.get("databases", []),
    }


async def get_full_osint_status() -> dict[str, Any]:
    """Check whether Full OSINT is unlocked and verify key status live against the Bot API."""
    token = _load_token_encrypted()
    if not token:
        return {"unlocked": False, "databases": [], "limits": None}
    try:
        api_url, raw_key = parse_activation_token(token)
        remote = await _verify_remote(api_url, raw_key)
        return {
            "unlocked": True,
            "key_label": remote.get("key_label", "Activated"),
            "expires_at": remote.get("expires_at"),
            "limits": remote.get("limits", {}),
            "databases": remote.get("databases", []),
        }
    except FullOsintError as exc:
        if exc.status_code in (401, 403):
            # Key was revoked/expired on the bot — lock immediately
            _clear_token()
            return {"unlocked": False, "revoked": True, "error": exc.message, "databases": [], "limits": None}
        return {"unlocked": False, "offline": True, "error": exc.message, "databases": [], "limits": None}


def deactivate_full_osint() -> dict[str, Any]:
    """Remove the encrypted activation key from local storage."""
    _clear_token()
    return {"unlocked": False, "status": "deactivated"}


async def search_full_osint(
    query: str,
    databases: list[str] | None = None,
    field: str | None = None,
    exact: bool = False,
    limit: int = 50,
    offset: int = 0,
    after_id: int | None = None,
) -> dict[str, Any]:
    """Execute an AES-256-GCM encrypted search against the Bot's isolated databases."""
    token = _load_token_encrypted()
    if not token:
        raise FullOsintError("Full OSINT is locked. Activate with a key from the Telegram Bot.", status_code=403)

    api_url, raw_key = parse_activation_token(token)
    req_plain: dict[str, Any] = {
        "query": query.strip(),
        "databases": databases or None,
        "field": field or None,
        "exact": exact,
        "limit": limit,
        "offset": offset,
    }
    if after_id is not None:
        req_plain["after_id"] = after_id
    envelope = encrypt_transport(req_plain, raw_key)

    try:
        async with httpx.AsyncClient(timeout=_HTTP_TIMEOUT) as client:
            resp = await client.post(
                f"{api_url}/api/v1/full-osint/search",
                headers={"X-API-Key": raw_key, "Content-Type": "application/json"},
                json=envelope,
            )
    except httpx.RequestError as exc:
        raise FullOsintError("Unable to reach the Full OSINT bot server.", status_code=503) from exc

    if resp.status_code in (401, 403, 429):
        detail = ""
        try:
            detail = resp.json().get("detail", "")
        except Exception:
            pass
        if resp.status_code in (401, 403):
            _clear_token()
        raise FullOsintError(detail or "Access denied or rate limit reached", status_code=resp.status_code)

    if resp.status_code != 200:
        detail = ""
        try:
            detail = resp.json().get("detail", "")
        except Exception:
            pass
        raise FullOsintError(
            detail or f"Bot search failed ({resp.status_code})",
            status_code=resp.status_code if resp.status_code in (400, 504) else 502,
        )

    return decrypt_transport(resp.json(), raw_key)
