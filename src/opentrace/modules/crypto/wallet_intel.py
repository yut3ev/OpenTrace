"""Crypto & Blockchain OSINT: auto-detect BTC, ETH, and TON addresses and query public explorers."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    VerificationStatus,
)
from opentrace.config import get_settings
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async

_BTC_RE = re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
_TON_RE = re.compile(r"\b(?:EQ|UQ)[A-Za-z0-9_-]{46}\b")


def extract_wallet_addresses(text: str) -> list[tuple[str, str]]:
    """Extract unique (chain, address) pairs for BTC, ETH, and TON from free text."""
    if not text:
        return []
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for chain, regex in (("BTC", _BTC_RE), ("ETH", _ETH_RE), ("TON", _TON_RE)):
        for match in regex.findall(text):
            key = f"{chain}:{match}"
            if key not in seen:
                seen.add(key)
                found.append((chain, match))
    return found


async def lookup_wallet_finding(
    chain: str,
    address: str,
    investigation_id: str = "",
    pivot_from: str = "",
) -> dict[str, Any] | None:
    """Query free public blockchain explorer APIs for BTC, ETH, or TON address activity."""
    headers = {"User-Agent": get_settings().user_agent}
    if chain == "BTC":
        api_url = f"https://blockstream.info/api/address/{address}"
        explorer_url = f"https://blockstream.info/address/{address}"
        src_name = "Blockstream (BTC)"
    elif chain == "ETH":
        api_url = f"https://eth.blockscout.com/api/v2/addresses/{address}"
        explorer_url = f"https://eth.blockscout.com/address/{address}"
        src_name = "Blockscout (ETH)"
    elif chain == "TON":
        api_url = f"https://tonapi.io/v2/accounts/{address}"
        explorer_url = f"https://tonviewer.com/{address}"
        src_name = "TONAPI (TON)"
    else:
        return None

    try:
        await validate_safe_url_async(api_url)
        async with create_safe_client(
            timeout=httpx.Timeout(6.0, connect=3.0),
            headers=headers,
        ) as client:
            res = await client.get(api_url)
        if res.status_code != 200:
            return None
        payload = res.json()
        if not isinstance(payload, dict):
            return None

        details: dict[str, Any] = {"chain": chain, "address": address, "pivot_from": pivot_from}
        if chain == "BTC":
            chain_stats = payload.get("chain_stats") or {}
            funded = int(chain_stats.get("funded_txo_sum") or 0)
            spent = int(chain_stats.get("spent_txo_sum") or 0)
            tx_count = int(chain_stats.get("tx_count") or 0)
            bal_btc = (funded - spent) / 1e8
            summary = f"BTC {address[:12]}... · {bal_btc:.6f} BTC · {tx_count} txs"
            details.update({"balance_btc": bal_btc, "tx_count": tx_count})
        elif chain == "ETH":
            wei = int(payload.get("coin_balance") or 0)
            bal_eth = wei / 1e18
            is_contract = bool(payload.get("is_contract"))
            summary = f"ETH {address[:12]}... · {bal_eth:.6f} ETH · contract={is_contract}"
            details.update({"balance_eth": bal_eth, "is_contract": is_contract})
        else:
            nano = int(payload.get("balance") or 0)
            bal_ton = nano / 1e9
            st = str(payload.get("status") or "unknown")
            summary = f"TON {address[:12]}... · {bal_ton:.4f} TON · {st}"
            details.update({"balance_ton": bal_ton, "account_status": st})

        return {
            "id": str(uuid.uuid4()),
            "investigation_id": investigation_id,
            "module_id": f"crypto.{chain.lower()}_explorer",
            "source_name": src_name,
            "source_url": explorer_url,
            "target_type": "query",
            "matched_identifier": address,
            "status": FindingStatus.found.value,
            "source_status": SourceStatus.succeeded.value,
            "confidence": Confidence.high.value,
            "verification_status": VerificationStatus.verified.value,
            "title": summary,
            "evidence": f"Public {chain} ledger record retrieved for {address} (discovered via {pivot_from or 'investigation'}).",
            "data": details,
            "observed_at": datetime.now(UTC),
            "evidence_hash": compute_evidence_hash(api_url, 200, summary),
        }
    except Exception:
        return None
