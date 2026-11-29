# Multilingual Name Intelligence & Transliteration Engine

## 1. Overview

The OpenTrace Multilingual Name Intelligence Engine addresses a critical challenge in international OSINT: personal names across Arabic, English, and regional linguistic communities often appear under dozens of orthographic and transliterated variations across social platforms, registries, and search engines.

A simplistic exact-string query misses the majority of public footprints. The Name Intelligence Engine provides deterministic orthographic normalization, phonetic variant expansion, theophoric compound name handling, English nickname mapping, and contextual search enrichment.

---

## 2. Architecture & Pipeline

```
Raw Name Target ──► [Script Detector]
                           │
       ┌───────────────────┴───────────────────┐
       ▼                                       ▼
  [Arabic Pipeline]                     [Latin / English Pipeline]
  - Diacritic (Tashkeel) Stripping     - Case / Whitespace Normalization
  - Orthographic Normalization         - Nickname Expansion (e.g. William -> Bill)
    (أ/إ/آ -> ا, ة -> ه, ى -> ي)       - Professional & Location Enrichment
  - Compound Prefix Splitting
    (e.g., عبد الله -> Abdullah/Abdallah)
  - Arabic-to-English Transliteration
       │                                       │
       └───────────────────┬───────────────────┘
                           ▼
              [Contextual Query Generator]
     (Appends Country, City, Organization, Profession)
                           │
                           ▼
          [Bounded High-Signal Variant Set]
```

---

## 3. Linguistic Normalization Rules

### 3.1 Arabic Orthographic Harmonization
Arabic web text contains frequent inconsistencies due to keyboard layout variations and regional spelling conventions:

| Original Characters | Normalized Form | Rationale |
|---------------------|-----------------|-----------|
| `أ` (Alif with Hamza above), `إ` (Alif with Hamza below), `آ` (Alif Madda) | `ا` (Bare Alif) | Unifies diverse orthographic spellings of names like أحمد, إبراهيم, آسر. |
| `ة` (Taa Marbuta) | `ه` (Haa) | Harmonizes end-of-word feminine markers (e.g., فاطمة vs فاطمه). |
| `ى` (Alif Maqsura) | `ي` (Yaa) | Prevents missed matches on names like منى vs مني. |
| `َ ً ُ ٌ ِ ٍ ّ ْ` (Tashkeel / Harakat) | *Stripped* | Removes vocalization marks that rarely exist in user account handles. |
| `ـ` (Tatweel / Kashida) | *Stripped* | Removes aesthetic typographical elongation characters. |

### 3.2 Theophoric & Compound Name Expansion
Arabic names starting with prefixes like `عبد` (Abd / Slave of) followed by divine attributes exhibit multiple transliteration standards:

| Arabic Compound | Generated English Search Vectors |
|-----------------|----------------------------------|
| `عبد الله` | `Abdullah`, `Abdallah`, `Abd Allah`, `Abdo` |
| `عبد الرحمن` | `Abdulrahman`, `Abdelrahman`, `Abd Al-Rahman` |
| `عبد العزيز` | `Abdulaziz`, `Abdelaziz`, `Abd Al-Aziz` |

### 3.3 Common Arabic-English Transliteration Map
Key phonetic mappings ensure high search recall across global registries:
- `محمد` -> `Mohamed`, `Mohammed`, `Muhammad`, `Mohammad`
- `أحمد` / `احمد` -> `Ahmed`, `Ahmad`
- `علي` -> `Ali`, `Aly`
- `محمود` -> `Mahmoud`, `Mahmood`
- `يوسف` -> `Youssef`, `Yousef`, `Joseph`
- `عمر` -> `Omar`, `Umar`

---

## 4. Contextual Disambiguation

When an investigator provides contextual parameters (`country`, `city`, `organization`, `profession`), the engine generates targeted composite vectors without exceeding search provider rate limits:
- Base: `Mohamed Ali`
- Contextual: `"Mohamed Ali" Cairo`, `"Mohamed Ali" Cybersecurity`, `"Mohamed Ali" OpenTrace`

---

## 5. Security & Safety

- **No Subprocess Invocations:** Pure Python algorithmic parsing without spawning external shells or NLP daemon binaries.
- **SSRF-Safe Integration:** Output vectors feed directly into OpenTrace search adapters protected by anti-SSRF redirect interceptors.
