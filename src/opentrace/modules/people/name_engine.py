"""Multilingual Name Intelligence Engine with Arabic-English transliteration and contextual variant generation.

Generates structured search variants across English and Arabic names with explicit
method provenance and conservative candidate confidence scoring.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# Arabic Unicode character ranges
_ARABIC_RE = re.compile(r"[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF]")

# Common Arabic Name Transliteration Table
_ARABIC_TO_ENGLISH_MAP: dict[str, list[str]] = {
    "محمد": ["Mohamed", "Mohammed", "Muhammad", "Muhammed", "Mohamad"],
    "احمد": ["Ahmed", "Ahmad"],
    "أحمد": ["Ahmed", "Ahmad"],
    "محمود": ["Mahmoud", "Mahmood"],
    "علي": ["Ali", "Aly"],
    "على": ["Ali", "Aly"],
    "عمر": ["Omar", "Umar"],
    "عمرو": ["Amr"],
    "خالد": ["Khaled", "Khalid"],
    "طارق": ["Tarek", "Tariq"],
    "يوسف": ["Youssef", "Yousef", "Yusuf"],
    "ابراهيم": ["Ibrahim", "Ebrahim"],
    "إبراهيم": ["Ibrahim", "Ebrahim"],
    "حسن": ["Hassan", "Hasan"],
    "حسين": ["Hussein", "Husayn", "Hussain"],
    "مصطفى": ["Mostafa", "Mustafa"],
    "سعيد": ["Saeed", "Said"],
    "سالم": ["Salem", "Salim"],
    "سارة": ["Sara", "Sarah"],
    "ساره": ["Sara", "Sarah"],
    "فاطمة": ["Fatima", "Fatma"],
    "فاطمه": ["Fatima", "Fatma"],
    "مريم": ["Mariam", "Maryam"],
    "نور": ["Nour", "Noor"],
    "كريم": ["Karim", "Kareem"],
    "هاني": ["Hani", "Hany"],
    "رامي": ["Rami", "Ramy"],
    "وليد": ["Walid", "Waleed"],
    "سامح": ["Sameh"],
    "عادل": ["Adel", "Adil"],
    "صلاح": ["Salah"],
    "جمال": ["Gamal", "Jamal"],
    "كمال": ["Kamal"],
    "ياسر": ["Yasser", "Yasir"],
    "حمزة": ["Hamza"],
    "حمزه": ["Hamza"],
    "بلال": ["Belal", "Bilal"],
    "زياد": ["Ziad", "Zeyad"],
    "هشام": ["Hesham", "Hisham"],
    "سامي": ["Sami", "Samy"],
    "منى": ["Mona"],
    "هدى": ["Hoda", "Huda"],
    "أمل": ["Amal"],
    "رانيا": ["Rania"],
    "دينا": ["Dina"],
    "ياسمين": ["Yasmine", "Yasmin"],
}

# Common English Nickname / Abbreviation Map
_ENGLISH_NICKNAME_MAP: dict[str, list[str]] = {
    "william": ["Bill", "Will", "Billy", "Liam"],
    "robert": ["Bob", "Rob", "Bobby", "Robbie"],
    "richard": ["Dick", "Rick", "Rich", "Richie"],
    "michael": ["Mike", "Mick", "Mikey"],
    "james": ["Jim", "Jimmy", "Jamie"],
    "alexander": ["Alex", "Alec", "Sasha"],
    "christopher": ["Chris"],
    "matthew": ["Matt"],
    "daniel": ["Dan", "Danny"],
    "joseph": ["Joe", "Joey"],
    "anthony": ["Tony"],
    "thomas": ["Tom", "Tommy"],
    "benjamin": ["Ben", "Benny"],
    "samuel": ["Sam", "Sammy"],
    "elizabeth": ["Liz", "Beth", "Eliza", "Betty"],
    "jennifer": ["Jen", "Jenny"],
    "katherine": ["Kate", "Katie", "Kathy"],
    "margaret": ["Maggie", "Peggy"],
}


def is_arabic(text: str) -> bool:
    """Check if input text contains Arabic script."""
    return bool(_ARABIC_RE.search(text))


def normalize_arabic(text: str) -> str:
    """Normalize Arabic orthography (alif forms, taa marbuta, yaa)."""
    text = re.sub(r"[إأآا]", "ا", text)
    text = re.sub(r"ة", "ه", text)
    text = re.sub(r"ى", "ي", text)
    # Remove tashkeel (diacritics)
    text = re.sub(r"[\u064B-\u065F\u0670]", "", text)
    return text.strip()


@dataclass(frozen=True)
class NameVariant:
    """A generated search variant with full derivation provenance."""

    original_input: str
    variant_text: str
    method: str  # original, arabic_transliteration, compound_expansion, nickname_alias, context_enrichment
    language: str  # ar, en, mixed
    search_context: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.5  # 0.0 to 1.0 (conservative candidate rating)


@dataclass
class NameQueryContext:
    """Structured contextual parameters for targeted name investigations."""

    full_name: str
    country: str | None = None
    city: str | None = None
    organization: str | None = None
    profession: str | None = None
    keywords: list[str] = field(default_factory=list)


class NameIntelligenceEngine:
    """Engine for generating comprehensive, attributable name variants across languages."""

    def __init__(self) -> None:
        pass

    def generate_variants(self, context: NameQueryContext) -> list[NameVariant]:
        """Generate all deterministic transliterations, abbreviations, and context queries."""
        raw_name = context.full_name.strip()
        variants: list[NameVariant] = []
        seen_strings: set[str] = set()

        def add_variant(
            v_text: str,
            method: str,
            lang: str,
            conf: float,
            extra_ctx: dict[str, Any] | None = None,
        ) -> None:
            clean = " ".join(v_text.split())
            if clean and clean.lower() not in seen_strings:
                seen_strings.add(clean.lower())
                ctx = {
                    "country": context.country,
                    "city": context.city,
                    "organization": context.organization,
                    "profession": context.profession,
                    **(extra_ctx or {}),
                }
                variants.append(
                    NameVariant(
                        original_input=raw_name,
                        variant_text=clean,
                        method=method,
                        language=lang,
                        search_context=ctx,
                        confidence=conf,
                    )
                )

        # 1. Base Original Variant
        is_ar = is_arabic(raw_name)
        base_lang = "ar" if is_ar else "en"
        add_variant(raw_name, "original", base_lang, 1.0)

        # 2. Arabic Transliteration & Expansion
        if is_ar:
            norm_ar = normalize_arabic(raw_name)
            if norm_ar != raw_name:
                add_variant(norm_ar, "arabic_normalization", "ar", 0.95)

            # Split name parts (first, middle, last)
            parts = raw_name.split()
            # Handle Theophoric compound names like عبد الله -> Abdullah / Abdallah
            trans_parts: list[list[str]] = []
            idx = 0
            while idx < len(parts):
                p = parts[idx]
                p_norm = normalize_arabic(p)
                if p in ("عبد", "سيف", "نور", "علاء") and idx + 1 < len(parts):
                    next_p = parts[idx + 1]
                    next_norm = normalize_arabic(next_p)
                    # Compound name detected
                    compound_ar = f"{p} {next_p}"
                    compound_combos = []
                    if p == "عبد":
                        if next_norm in ("الله", "الرحمن", "الرحيم", "العزيز", "الكريم"):
                            name_suffix = next_norm.replace("ال", "")
                            compound_combos.extend(
                                [
                                    "Abdullah"
                                    if next_norm == "الله"
                                    else f"Abdel{name_suffix.capitalize()}",
                                    "Abdallah"
                                    if next_norm == "الله"
                                    else f"Abdul{name_suffix.capitalize()}",
                                    "Abd Allah"
                                    if next_norm == "الله"
                                    else f"Abd el {name_suffix.capitalize()}",
                                ]
                            )
                        else:
                            compound_combos.append(f"Abdel {next_p}")
                    else:
                        compound_combos.append(f"{p} {next_p}")
                    trans_parts.append(compound_combos)
                    add_variant(compound_ar, "compound_arabic", "ar", 0.9)
                    idx += 2
                    continue

                # Single token lookup
                token_variants = _ARABIC_TO_ENGLISH_MAP.get(p) or _ARABIC_TO_ENGLISH_MAP.get(p_norm)
                if token_variants:
                    trans_parts.append(token_variants)
                else:
                    trans_parts.append([p])
                idx += 1

            # Generate cross-product of top transliterations (bounded to top 6 combinations)
            import itertools

            combinations = list(itertools.product(*trans_parts))[:8]
            for combo in combinations:
                combo_str = " ".join(combo)
                if not is_arabic(combo_str):
                    add_variant(combo_str, "arabic_transliteration", "en", 0.85)

        # 3. English Nicknames & Alias Expansions
        else:
            parts = raw_name.split()
            if parts:
                first = parts[0].lower()
                nicknames = _ENGLISH_NICKNAME_MAP.get(first, [])
                for nick in nicknames:
                    new_parts = [nick] + parts[1:]
                    add_variant(" ".join(new_parts), "english_nickname", "en", 0.75)

                # First + Last name only if middle names exist
                if len(parts) > 2:
                    add_variant(f"{parts[0]} {parts[-1]}", "first_last_abbreviation", "en", 0.8)

        # 4. Context-Enriched Target Search Strings
        # Combine top name candidates with supplied geo or professional context
        primary_names = [v.variant_text for v in variants[:4]]
        for name_val in primary_names:
            if context.organization:
                add_variant(
                    f'"{name_val}" "{context.organization}"',
                    "context_organization",
                    "mixed",
                    0.7,
                    {"context_type": "organization"},
                )
            if context.profession:
                add_variant(
                    f'"{name_val}" "{context.profession}"',
                    "context_profession",
                    "mixed",
                    0.7,
                    {"context_type": "profession"},
                )
            if context.country:
                add_variant(
                    f'"{name_val}" "{context.country}"',
                    "context_country",
                    "mixed",
                    0.65,
                    {"context_type": "country"},
                )
            if context.city:
                add_variant(
                    f'"{name_val}" "{context.city}"',
                    "context_city",
                    "mixed",
                    0.65,
                    {"context_type": "city"},
                )

        return variants
