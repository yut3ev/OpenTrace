"""Name Intelligence: Transliteration, Phonetic Matching (Soundex/Metaphone) & Person Disambiguation."""

from __future__ import annotations

import itertools
import re
from typing import Any

_ARABIC_TO_LATIN: dict[str, str] = {
    "ا": "a",
    "أ": "a",
    "إ": "e",
    "آ": "a",
    "ب": "b",
    "ت": "t",
    "ث": "th",
    "ج": "g",
    "ح": "h",
    "خ": "kh",
    "د": "d",
    "ذ": "dh",
    "ر": "r",
    "ز": "z",
    "س": "s",
    "ش": "sh",
    "ص": "s",
    "ض": "d",
    "ط": "t",
    "ظ": "z",
    "ع": "a",
    "غ": "gh",
    "ف": "f",
    "ق": "q",
    "ك": "k",
    "ل": "l",
    "م": "m",
    "ن": "n",
    "ه": "h",
    "و": "o",
    "ي": "y",
    "ى": "a",
    "ة": "a",
    "ئ": "e",
    "ؤ": "o",
}

_SPELLING_EQUIVALENTS: tuple[tuple[str, ...], ...] = (
    ("mohamed", "mohammed", "muhammad", "mohammad", "muhammed", "محمد"),
    ("ahmed", "ahmad", "أحمد", "احمد"),
    ("youssef", "yousef", "yusuf", "yousif", "يوسف"),
    ("mahmoud", "mahmud", "محمود"),
    ("omar", "umar", "عمر"),
    ("khaled", "khalid", "خالد"),
    ("mustafa", "mostafa", "moustafa", "مصطفى", "مصطفي"),
    ("ibrahim", "ebrahim", "إبراهيم", "ابراهيم"),
    ("hassan", "hasan", "حسن"),
    ("hussein", "hussain", "hossain", "حسين"),
    ("tariq", "tarek", "طارق"),
    ("karim", "kareem", "كريم"),
    ("nour", "noor", "نور"),
    ("sara", "sarah", "سارة", "ساره"),
    ("fatima", "fatma", "فاطمة", "فاطمه"),
    ("ali", "aly", "علي", "على"),
    ("abdelrahman", "abdulrahman", "abdurrahman", "عبدالرحمن"),
    ("abdullah", "abdallah", "عبدالله"),
    ("osama", "usama", "أسامة", "اسامه"),
    ("yasser", "yasir", "ياسر"),
    ("amr", "amer", "عمرو"),
    ("jon", "john", "jonathan"),
    ("stephen", "steven"),
    ("michael", "mikhail", "micheal"),
    ("catherine", "katherine", "kathryn"),
)

_EQUIV_LOOKUP: dict[str, tuple[str, ...]] = {}
for _group in _SPELLING_EQUIVALENTS:
    for _tok in _group:
        _EQUIV_LOOKUP[_tok] = _group

_SOUNDEX_MAP = {
    "b": "1",
    "f": "1",
    "p": "1",
    "v": "1",
    "c": "2",
    "g": "2",
    "j": "2",
    "k": "2",
    "q": "2",
    "s": "2",
    "x": "2",
    "z": "2",
    "d": "3",
    "t": "3",
    "l": "4",
    "m": "5",
    "n": "5",
    "r": "6",
}


def transliterate_arabic_to_latin(text: str) -> str:
    """Convert Arabic script characters to a normalized Latin transliteration."""
    out: list[str] = []
    for ch in text:
        if ch in _ARABIC_TO_LATIN:
            out.append(_ARABIC_TO_LATIN[ch])
        elif ch.isascii():
            out.append(ch)
        elif ch.isspace():
            out.append(" ")
    return re.sub(r"\s+", " ", "".join(out)).strip()


def soundex(token: str) -> str:
    """Compute classic 4-character American Soundex code for a Latin word."""
    letters = re.sub(r"[^a-z]", "", token.lower())
    if not letters:
        return ""
    first = letters[0].upper()
    digits: list[str] = []
    prev = _SOUNDEX_MAP.get(letters[0], "")
    for ch in letters[1:]:
        code = _SOUNDEX_MAP.get(ch, "")
        if code and code != prev:
            digits.append(code)
        prev = code
    return (first + "".join(digits) + "000")[:4]


def metaphone_key(token: str) -> str:
    """Compute a compact phonetic key resilient to common spelling/transliteration shifts."""
    s = re.sub(r"[^a-z]", "", token.lower())
    if not s:
        return ""
    s = re.sub(r"ph", "f", s)
    s = re.sub(r"ck|q", "k", s)
    s = re.sub(r"kh", "k", s)
    s = re.sub(r"gh", "g", s)
    s = re.sub(r"ou|oo|u", "o", s)
    s = re.sub(r"ee|ie|y", "i", s)
    s = re.sub(r"(.)\1+", r"\1", s)
    if len(s) > 1:
        s = s[0] + re.sub(r"[aeiou]", "", s[1:])
    return s[:8].upper()


def generate_name_variants(name: str, *, max_variants: int = 20) -> dict[str, Any]:
    """Generate Arabic/English transliterations, spelling variants, and phonetic keys."""
    clean = re.sub(r"\s+", " ", name.strip())
    if not clean:
        return {
            "input_name": "",
            "latin_transliteration": "",
            "soundex": [],
            "metaphone": [],
            "variants": [],
        }

    has_arabic = any("\u0600" <= ch <= "\u06ff" for ch in clean)
    tokens = clean.split(" ")
    per_token_options: list[list[str]] = []

    for tok in tokens[:4]:
        low = tok.lower()
        opts: list[str] = []
        if low in _EQUIV_LOOKUP:
            for alt in _EQUIV_LOOKUP[low]:
                if alt.isascii():
                    opts.append(alt.title())
            # Also keep Arabic form if present
            for alt in _EQUIV_LOOKUP[low]:
                if not alt.isascii() and alt not in opts:
                    opts.append(alt)
        else:
            latin = transliterate_arabic_to_latin(tok) if has_arabic else tok
            if latin:
                opts.append(latin.title())
                if latin.lower() in _EQUIV_LOOKUP:
                    for alt in _EQUIV_LOOKUP[latin.lower()]:
                        if alt.isascii() and alt.title() not in opts:
                            opts.append(alt.title())
            if tok not in opts:
                opts.append(tok)
        per_token_options.append(opts[:5])

    latin_full = (
        " ".join(
            next((o for o in opts if o.isascii()), transliterate_arabic_to_latin(tok).title())
            for tok, opts in zip(tokens[:4], per_token_options, strict=False)
        ).strip()
        if has_arabic
        else clean
    )

    latin_tokens = [t for t in re.findall(r"[A-Za-z]+", latin_full)]
    variants: list[str] = []
    seen: set[str] = set()

    for combo in itertools.product(*per_token_options):
        joined = " ".join(combo).strip()
        key = joined.lower()
        if joined and key not in seen:
            seen.add(key)
            variants.append(joined)
        if len(variants) >= max_variants:
            break

    # Add reversed order (Last First) for 2-part Latin names
    if len(latin_tokens) == 2 and len(variants) < max_variants:
        rev = f"{latin_tokens[1]} {latin_tokens[0]}"
        if rev.lower() not in seen:
            variants.append(rev)

    return {
        "input_name": clean,
        "has_arabic": has_arabic,
        "latin_transliteration": latin_full,
        "soundex": [soundex(t) for t in latin_tokens if t],
        "metaphone": [metaphone_key(t) for t in latin_tokens if t],
        "variants": variants[:max_variants],
    }


def _extract_feature_tokens(text: str) -> set[str]:
    stop = {"the", "and", "for", "with", "from", "that", "this", "into", "about", "user", "profile"}
    return {w for w in re.findall(r"[a-z]{4,}", text.lower()) if w not in stop}


def disambiguate_person_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Cluster multi-source findings into distinct candidate persons to avoid name conflation."""
    records: list[dict[str, Any]] = []
    for idx, f in enumerate(findings):
        if f.get("status") not in ("found", "info"):
            continue
        data = f.get("data")
        if not isinstance(data, dict):
            continue
        platform = str(
            data.get("platform") or f.get("source_name") or f.get("module_id") or f"Source-{idx}"
        )
        location = (
            str(data.get("location") or data.get("country") or data.get("city") or "")
            .strip()
            .lower()
        )
        org = (
            str(data.get("company") or data.get("affiliation") or data.get("organization") or "")
            .strip()
            .lower()
        )
        avatar = str(data.get("avatar_url") or "").strip()
        website = str(data.get("website") or data.get("blog") or "").strip().lower()
        bio = str(data.get("bio") or data.get("description") or f.get("evidence") or "")
        keywords = _extract_feature_tokens(f"{org} {bio}")

        if not any((location, org, avatar, website, keywords)):
            continue
        records.append(
            {
                "finding_id": f.get("id") or f"f-{idx}",
                "platform": platform,
                "display_name": data.get("display_name")
                or data.get("name")
                or f.get("display_name"),
                "url": data.get("profile_url") or f.get("source_url"),
                "location": location,
                "org": org,
                "avatar": avatar,
                "website": website,
                "keywords": keywords,
            }
        )

    clusters: list[dict[str, Any]] = []
    for rec in records:
        best_cluster: dict[str, Any] | None = None
        best_score = 0.0
        best_reasons: list[str] = []

        for cl in clusters:
            score = 0.0
            reasons: list[str] = []
            if rec["avatar"] and rec["avatar"] in cl["_avatars"]:
                score += 0.7
                reasons.append("shared_avatar")
            if rec["website"] and rec["website"] in cl["_websites"]:
                score += 0.6
                reasons.append("shared_website")
            if rec["org"] and rec["org"] in cl["_orgs"]:
                score += 0.45
                reasons.append("shared_organization")
            if rec["location"] and rec["location"] in cl["_locations"]:
                score += 0.35
                reasons.append("shared_location")
            overlap = rec["keywords"] & cl["_keywords"]
            if len(overlap) >= 2:
                score += min(0.4, len(overlap) * 0.1)
                reasons.append(f"shared_topics({','.join(sorted(overlap)[:3])})")

            if score >= 0.35 and score > best_score:
                best_score = score
                best_cluster = cl
                best_reasons = reasons

        if best_cluster is not None:
            best_cluster["members"].append(
                {
                    "finding_id": rec["finding_id"],
                    "platform": rec["platform"],
                    "display_name": rec["display_name"],
                    "url": rec["url"],
                    "match_reasons": best_reasons,
                }
            )
            if rec["location"]:
                best_cluster["_locations"].add(rec["location"])
            if rec["org"]:
                best_cluster["_orgs"].add(rec["org"])
            if rec["avatar"]:
                best_cluster["_avatars"].add(rec["avatar"])
            if rec["website"]:
                best_cluster["_websites"].add(rec["website"])
            best_cluster["_keywords"].update(rec["keywords"])
        else:
            clusters.append(
                {
                    "cluster_id": f"person-candidate-{len(clusters) + 1}",
                    "label": f"Candidate Person #{len(clusters) + 1}",
                    "members": [
                        {
                            "finding_id": rec["finding_id"],
                            "platform": rec["platform"],
                            "display_name": rec["display_name"],
                            "url": rec["url"],
                            "match_reasons": ["seed"],
                        }
                    ],
                    "_locations": {rec["location"]} if rec["location"] else set(),
                    "_orgs": {rec["org"]} if rec["org"] else set(),
                    "_avatars": {rec["avatar"]} if rec["avatar"] else set(),
                    "_websites": {rec["website"]} if rec["website"] else set(),
                    "_keywords": set(rec["keywords"]),
                }
            )

    formatted: list[dict[str, Any]] = []
    for cl in clusters:
        formatted.append(
            {
                "cluster_id": cl["cluster_id"],
                "label": cl["label"],
                "member_count": len(cl["members"]),
                "platforms": sorted({m["platform"] for m in cl["members"]}),
                "locations": sorted(cl["_locations"]),
                "organizations": sorted(cl["_orgs"]),
                "top_topics": sorted(cl["_keywords"])[:6],
                "members": cl["members"],
            }
        )
    formatted.sort(key=lambda c: c["member_count"], reverse=True)
    return {
        "total_records_clustered": len(records),
        "distinct_person_clusters": len(formatted),
        "clusters": formatted[:12],
    }
