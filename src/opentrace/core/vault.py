"""Encrypted BYOK (Bring Your Own Key) Credentials Vault for optional OSINT APIs."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from Crypto.Cipher import AES

from opentrace.config import get_settings

SUPPORTED_BYOK_KEYS: list[dict[str, str]] = [
    {"name": "HIBP_API_KEY", "label": "Have I Been Pwned", "scope": "Breach & Email"},
    {"name": "EMAILREP_API_KEY", "label": "EmailRep.io", "scope": "Email Reputation"},
    {"name": "HUNTER_API_KEY", "label": "Hunter.io", "scope": "Domain Email Finder"},
    {"name": "SHODAN_API_KEY", "label": "Shodan", "scope": "IP & Port Intelligence"},
    {"name": "VIRUSTOTAL_API_KEY", "label": "VirusTotal", "scope": "Domain, IP & File Intel"},
    {"name": "SECURITYTRAILS_API_KEY", "label": "SecurityTrails", "scope": "Passive DNS History"},
    {"name": "CENSYS_API_TOKEN", "label": "Censys", "scope": "Host & Certificate Origin Intel"},
    {"name": "OPENSANCTIONS_API_KEY", "label": "OpenSanctions", "scope": "Sanctions & PEP Search"},
    {"name": "NUMVERIFY_API_KEY", "label": "Numverify", "scope": "Phone Carrier & Caller ID"},
    {
        "name": "ABSTRACT_PHONE_API_KEY",
        "label": "AbstractAPI Phone",
        "scope": "Phone Validation & Carrier",
    },
    {
        "name": "TRUECALLER_API_KEY",
        "label": "Truecaller Partner",
        "scope": "Caller ID & Spam Lookup",
    },
    {"name": "TELEGRAM_BOT_TOKEN", "label": "Telegram Bot API", "scope": "Authorized Telegram"},
    {"name": "LEAKCHECK_API_KEY", "label": "LeakCheck", "scope": "Breach & Stealer Intel"},
    {"name": "DEHASHED_API_KEY", "label": "DeHashed API Key", "scope": "Breach & Stealer Intel"},
    {"name": "DEHASHED_EMAIL", "label": "DeHashed Account Email", "scope": "DeHashed Basic Auth"},
    {"name": "INTELX_API_KEY", "label": "IntelligenceX", "scope": "Leaks & Darkweb Search"},
    {
        "name": "DARKEYE_API_KEY",
        "label": "Dark Eye Threat Intel",
        "scope": "Ransomware & Breach Directory",
    },
    {"name": "GITHUB_TOKEN", "label": "GitHub Personal Token", "scope": "Code Search Rate Limit"},
    {"name": "SERPAPI_API_KEY", "label": "SerpAPI Google Lens", "scope": "Reverse Image Search"},
    {"name": "TWILIO_ACCOUNT_SID", "label": "Twilio Account SID", "scope": "Phone HLR Lookup v2"},
    {"name": "TWILIO_AUTH_TOKEN", "label": "Twilio Auth Token", "scope": "Phone HLR Lookup v2"},
    {"name": "VONAGE_API_KEY", "label": "Vonage API Key", "scope": "Phone MNP Number Insight"},
    {
        "name": "VONAGE_API_SECRET",
        "label": "Vonage API Secret",
        "scope": "Phone MNP Number Insight",
    },
    {
        "name": "IPQS_API_KEY",
        "label": "IPQualityScore Phone",
        "scope": "Phone Fraud, VoIP & Carrier",
    },
]

_ALLOWED_KEY_NAMES = {item["name"] for item in SUPPORTED_BYOK_KEYS}
_DEFAULT_VAULT_PATH = Path(".opentrace_vault.json")


def _derive_aes_key() -> bytes:
    s = get_settings()
    secret = (
        getattr(s, "secret_key", "")
        or os.environ.get("OPENTRACE_SECRET_KEY", "")
        or "opentrace-dev-vault-key"
    )
    return hashlib.sha256(secret.encode("utf-8")).digest()


def _encrypt_value(plaintext: str) -> dict[str, str]:
    key = _derive_aes_key()
    cipher = AES.new(key, AES.MODE_GCM)
    ct, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
    return {
        "n": base64.b64encode(cipher.nonce).decode("ascii"),
        "t": base64.b64encode(tag).decode("ascii"),
        "c": base64.b64encode(ct).decode("ascii"),
    }


def _decrypt_value(blob: dict[str, str]) -> str | None:
    try:
        key = _derive_aes_key()
        nonce = base64.b64decode(blob["n"])
        tag = base64.b64decode(blob["t"])
        ct = base64.b64decode(blob["c"])
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ct, tag).decode("utf-8")
    except Exception:
        return None


def _mask(val: str) -> str:
    if len(val) <= 6:
        return "•" * len(val)
    return f"{val[:3]}{'•' * min(10, len(val) - 6)}{val[-3:]}"


def _read_vault(path: Path = _DEFAULT_VAULT_PATH) -> dict[str, dict[str, str]]:
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def _write_vault(data: dict[str, dict[str, str]], path: Path = _DEFAULT_VAULT_PATH) -> None:
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def list_credentials(path: Path = _DEFAULT_VAULT_PATH) -> list[dict[str, Any]]:
    """Return masked status of all supported BYOK credentials (vault + env)."""
    vault = _read_vault(path)
    out: list[dict[str, Any]] = []
    for item in SUPPORTED_BYOK_KEYS:
        name = item["name"]
        env_val = os.environ.get(name, "").strip()
        vault_val = _decrypt_value(vault[name]) if name in vault else None
        effective = vault_val or env_val
        out.append(
            {
                "name": name,
                "label": item["label"],
                "scope": item["scope"],
                "configured": bool(effective),
                "source": "vault" if vault_val else ("env" if env_val else "none"),
                "masked": _mask(effective) if effective else "",
            }
        )
    return out


def set_credential(key_name: str, value: str, path: Path = _DEFAULT_VAULT_PATH) -> dict[str, Any]:
    """Encrypt and store a BYOK API key and expose it in process env."""
    if key_name not in _ALLOWED_KEY_NAMES:
        raise ValueError(f"Unsupported credential key: {key_name}")
    clean = value.strip()
    if not clean:
        raise ValueError("Credential value cannot be empty")
    vault = _read_vault(path)
    vault[key_name] = _encrypt_value(clean)
    _write_vault(vault, path)
    os.environ[key_name] = clean
    return {"name": key_name, "configured": True, "masked": _mask(clean)}


def delete_credential(key_name: str, path: Path = _DEFAULT_VAULT_PATH) -> dict[str, Any]:
    """Remove a BYOK API key from the encrypted vault."""
    if key_name not in _ALLOWED_KEY_NAMES:
        raise ValueError(f"Unsupported credential key: {key_name}")
    vault = _read_vault(path)
    existed = key_name in vault
    if existed:
        del vault[key_name]
        _write_vault(vault, path)
    return {"name": key_name, "deleted": existed}


def load_vault_into_env(path: Path = _DEFAULT_VAULT_PATH) -> int:
    """Hydrate process environment with decrypted vault keys if not already set."""
    vault = _read_vault(path)
    loaded = 0
    for name, blob in vault.items():
        if name in _ALLOWED_KEY_NAMES and not os.environ.get(name):
            val = _decrypt_value(blob)
            if val:
                os.environ[name] = val
                loaded += 1
    return loaded
