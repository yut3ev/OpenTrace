"""Smart Username Permutator and Linguistic Stylometry Correlation Engine."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

_STOP_WORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "are",
        "was",
        "were",
        "have",
        "has",
        "had",
        "not",
        "but",
        "you",
        "your",
        "our",
        "his",
        "her",
        "they",
        "their",
        "about",
        "into",
        "over",
        "after",
        "http",
        "https",
        "www",
        "com",
        "org",
        "net",
    }
)

_EMOJI_RE = re.compile(
    "[\U0001f300-\U0001f9ff\U0001fa70-\U0001faff\u2600-\u27bf]",
    flags=re.UNICODE,
)
_WORD_RE = re.compile(r"[A-Za-z0-9\u0600-\u06FF\u0400-\u04FF_'-]{2,}")
_SENTENCE_SPLIT_RE = re.compile(r"[.!?\n]+")
_ARABIC_RE = re.compile(r"[\u0600-\u06FF]")
_CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")
_LATIN_RE = re.compile(r"[A-Za-z]")


def generate_username_permutations(
    base_username: str,
    *,
    max_variants: int = 24,
) -> list[dict[str, str]]:
    """Generate ranked OSINT username permutations (suffixes, prefixes, separators, leetspeak)."""
    cleaned = base_username.strip().lstrip("@").strip()
    if not cleaned or len(cleaned) < 2:
        return []

    raw_lower = cleaned.lower()
    # Strip trailing digits or common separators to also derive core root
    core = re.sub(r"[._-]+$", "", re.sub(r"\d+$", "", raw_lower)) or raw_lower
    tokens = [t for t in re.split(r"[._-]+", raw_lower) if t]

    candidates: list[tuple[str, str]] = []

    # 1. Separator variations if multi-token or camelCase
    camel_parts = [
        p.lower() for p in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z]|$)|\d+", cleaned) if p
    ]
    if len(tokens) >= 2:
        joined = "".join(tokens)
        candidates.append((joined, "separator_join"))
        candidates.append((".".join(tokens), "separator_dot"))
        candidates.append(("_".join(tokens), "separator_underscore"))
        candidates.append(("-".join(tokens), "separator_hyphen"))
        if len(tokens[0]) >= 2 and len(tokens[1]) >= 2:
            candidates.append((f"{tokens[0][0]}{tokens[1]}", "initial_last"))
            candidates.append((f"{tokens[0]}{tokens[1][0]}", "first_initial"))
    elif len(camel_parts) >= 2:
        candidates.append(("_".join(camel_parts), "camel_underscore"))
        candidates.append((".".join(camel_parts), "camel_dot"))

    # 2. High-signal OSINT suffixes & prefixes
    for suf in (
        "_dev",
        ".dev",
        "_official",
        ".official",
        "_sec",
        "_io",
        "_hq",
        "_real",
        "dev",
        "official",
        "hq",
    ):
        candidates.append((f"{core}{suf}", "osint_suffix"))

    for pref in ("the", "real", "im", "its", "mr", "0x", "dev_"):
        candidates.append((f"{pref}{core}", "osint_prefix"))

    for num in ("1", "01", "99", "24", "123", "_99"):
        candidates.append((f"{core}{num}", "numeric_suffix"))

    # 3. Subtle leetspeak variant
    leet = raw_lower.translate(str.maketrans("aeoi", "4301"))
    if leet != raw_lower:
        candidates.append((leet, "leetspeak"))

    seen: set[str] = {raw_lower}
    results: list[dict[str, str]] = []
    for variant, strategy in candidates:
        v = variant.strip()
        if not v or len(v) < 3 or len(v) > 40 or v in seen:
            continue
        if not re.match(r"^[a-z0-9._-]+$", v):
            continue
        seen.add(v)
        results.append({"username": v, "strategy": strategy, "base": cleaned})
        if len(results) >= max_variants:
            break
    return results


def _char_ngrams(text: str, n: int = 3) -> Counter[str]:
    norm = re.sub(r"\s+", " ", text.lower()).strip()
    if len(norm) < n:
        return Counter()
    return Counter(norm[i : i + n] for i in range(len(norm) - n + 1))


def _cosine_counter(a: Counter[str], b: Counter[str]) -> float:
    if not a or not b:
        return 0.0
    common = set(a.keys()) & set(b.keys())
    num = sum(a[k] * b[k] for k in common)
    na = math.sqrt(sum(v * v for v in a.values()))
    nb = math.sqrt(sum(v * v for v in b.values()))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return num / (na * nb)


def extract_style_fingerprint(text: str) -> dict[str, Any]:
    """Compute measurable linguistic and formatting style markers for text/bio."""
    raw = (text or "").strip()
    char_len = len(raw)
    emojis = _EMOJI_RE.findall(raw)
    words = [w.lower() for w in _WORD_RE.findall(raw)]
    sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(raw) if s.strip()]
    meaningful = [w for w in words if w not in _STOP_WORDS and len(w) >= 3]

    scripts: list[str] = []
    if _LATIN_RE.search(raw):
        scripts.append("Latin")
    if _ARABIC_RE.search(raw):
        scripts.append("Arabic")
    if _CYRILLIC_RE.search(raw):
        scripts.append("Cyrillic")

    word_count = len(words)
    sent_count = max(1, len(sentences)) if raw else 0
    avg_word_len = round(sum(len(w) for w in words) / word_count, 2) if word_count else 0.0
    avg_sent_len = round(word_count / sent_count, 2) if sent_count else 0.0
    ttr = round(len(set(words)) / word_count, 3) if word_count else 0.0

    alpha_chars = sum(1 for ch in raw if ch.isalpha())
    upper_chars = sum(1 for ch in raw if ch.isupper())
    digit_chars = sum(1 for ch in raw if ch.isdigit())

    return {
        "char_count": char_len,
        "word_count": word_count,
        "sentence_count": sent_count,
        "avg_word_length": avg_word_len,
        "avg_sentence_length": avg_sent_len,
        "emoji_count": len(emojis),
        "emoji_ratio": round(len(emojis) / max(1, word_count), 4) if word_count else 0.0,
        "uppercase_ratio": round(upper_chars / max(1, alpha_chars), 4) if alpha_chars else 0.0,
        "digit_ratio": round(digit_chars / max(1, char_len), 4) if char_len else 0.0,
        "exclamation_count": raw.count("!"),
        "question_count": raw.count("?"),
        "vocabulary_richness_ttr": ttr,
        "scripts": scripts,
        "top_tokens": [tok for tok, _ in Counter(meaningful).most_common(8)],
    }


def compare_stylometry(
    text_a: str,
    text_b: str,
    *,
    label_a: str = "Sample A",
    label_b: str = "Sample B",
) -> dict[str, Any]:
    """Compare writing styles of two text corpora/bios and return interpretable similarity metrics."""
    clean_a = (text_a or "").strip()
    clean_b = (text_b or "").strip()
    fp_a = extract_style_fingerprint(clean_a)
    fp_b = extract_style_fingerprint(clean_b)

    if len(clean_a) < 12 or len(clean_b) < 12:
        return {
            "label_a": label_a,
            "label_b": label_b,
            "sufficient_text": False,
            "composite_similarity": 0.0,
            "char_3gram_cosine": 0.0,
            "token_jaccard": 0.0,
            "punctuation_similarity": 0.0,
            "shared_tokens": [],
            "verdict": "Insufficient text (< 12 chars) for reliable stylometry",
            "fingerprint_a": fp_a,
            "fingerprint_b": fp_b,
        }

    gram_sim = _cosine_counter(_char_ngrams(clean_a, 3), _char_ngrams(clean_b, 3))

    toks_a = {w for w in _WORD_RE.findall(clean_a.lower()) if w not in _STOP_WORDS and len(w) >= 3}
    toks_b = {w for w in _WORD_RE.findall(clean_b.lower()) if w not in _STOP_WORDS and len(w) >= 3}
    shared = sorted(toks_a & toks_b)
    union = toks_a | toks_b
    jaccard = len(shared) / len(union) if union else 0.0

    # Structural & punctuation cadence closeness
    cadence_diffs = [
        min(1.0, abs(fp_a["emoji_ratio"] - fp_b["emoji_ratio"]) * 2.0),
        min(1.0, abs(fp_a["uppercase_ratio"] - fp_b["uppercase_ratio"]) * 2.0),
        min(1.0, abs(fp_a["avg_word_length"] - fp_b["avg_word_length"]) / 6.0),
    ]
    punct_sim = max(0.0, 1.0 - (sum(cadence_diffs) / len(cadence_diffs)))

    composite = round(0.55 * gram_sim + 0.25 * jaccard + 0.20 * punct_sim, 4)
    if composite >= 0.65:
        verdict = "Strong stylistic match"
    elif composite >= 0.42:
        verdict = "Moderate stylistic similarity"
    else:
        verdict = "Low stylistic similarity"

    return {
        "label_a": label_a,
        "label_b": label_b,
        "sufficient_text": True,
        "composite_similarity": composite,
        "char_3gram_cosine": round(gram_sim, 4),
        "token_jaccard": round(jaccard, 4),
        "punctuation_similarity": round(punct_sim, 4),
        "shared_tokens": shared[:12],
        "verdict": verdict,
        "fingerprint_a": fp_a,
        "fingerprint_b": fp_b,
    }


def analyze_profile_stylometry(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Build per-platform style fingerprints and pairwise comparisons from discovered profile bios."""
    platform_texts: dict[str, list[str]] = {}
    for f in findings:
        if f.get("status") not in ("found", "info"):
            continue
        data = f.get("data")
        if not isinstance(data, dict):
            continue
        plat = str(f.get("source_name") or f.get("module_id") or "").strip()
        if not plat:
            continue
        chunks: list[str] = []
        for k in ("bio", "aboutMe", "description"):
            val = data.get(k)
            if isinstance(val, str) and len(val.strip()) >= 12:
                chunks.append(val.strip())
        if chunks:
            bucket = platform_texts.setdefault(plat, [])
            for c in chunks:
                if c not in bucket:
                    bucket.append(c)

    corpora: list[tuple[str, str]] = [
        (plat, " ".join(chunks)[:2000])
        for plat, chunks in platform_texts.items()
        if len(" ".join(chunks)) >= 12
    ]

    fingerprints = [
        {"platform": plat, **extract_style_fingerprint(txt)} for plat, txt in corpora[:12]
    ]

    comparisons: list[dict[str, Any]] = []
    for i in range(len(corpora)):
        for j in range(i + 1, min(len(corpora), 8)):
            comp = compare_stylometry(
                corpora[i][1],
                corpora[j][1],
                label_a=corpora[i][0],
                label_b=corpora[j][0],
            )
            comparisons.append(
                {
                    "platform_a": comp["label_a"],
                    "platform_b": comp["label_b"],
                    "composite_similarity": comp["composite_similarity"],
                    "char_3gram_cosine": comp["char_3gram_cosine"],
                    "token_jaccard": comp["token_jaccard"],
                    "shared_tokens": comp["shared_tokens"],
                    "verdict": comp["verdict"],
                }
            )

    comparisons.sort(key=lambda c: c["composite_similarity"], reverse=True)
    return {
        "platforms_analyzed": len(fingerprints),
        "fingerprints": fingerprints,
        "pairwise_comparisons": comparisons[:15],
    }
