# Entity Resolution & False-Positive Reduction Engine

## 1. Objective

In multi-source OSINT investigations, a major failure mode of automated tools is **false-positive attribution** (e.g. associating an unrelated account in Tokyo with an investigator's target in Berlin simply because both share the username `alex92`).

The OpenTrace Entity Resolution Engine replaces uncritical binary matching with **conservative, multi-factor, explainable scoring** that quantifies the confidence of identity linkage and explicitly flags contradictions.

---

## 2. Match Classification Tiers

| Match Tier | Score Range | Definition | Analyst Guidance |
|------------|-------------|------------|------------------|
| `confirmed_match` | 80.0 – 100.0 | Cryptographic or multiple corroborated unique identity attributes without conflict. | Verified link; safe for primary evidence presentation. |
| `strong_candidate` | 60.0 – 79.9 | High identifier alignment (exact handle + matching name + matching employer/location). | High probability link; recommended for correlation. |
| `possible_match` | 35.0 – 59.9 | Partial signal alignment (shared handle or name alone). | Candidate observation requiring manual validation. |
| `weak_match` | 10.1 – 34.9 | Low similarity or isolated coincidental match. | Excluded from primary relationship graph. |
| `contradicted_match` | Any (<40.0 with contradiction) | Explicit contradictory facts observed (e.g. conflicting emails or incompatible declared locations). | Identity link rejected and flagged with justification. |
| `insufficient_evidence` | 0.0 – 10.0 | No corroborating evidence to establish an identity link. | Discarded as background noise. |

---

## 3. Multi-Factor Scoring Model

The resolution algorithm evaluates candidate observations across five weighted dimensions:

### 3.1 Cryptographic & Direct Unique Identifiers (+50.0)
- **Verified Email Match:** If candidate observation shares a cryptographically verified email (`alice@example.com`), it awards `+50.0` points.
- **Email Conflict:** If candidate declared a different verified primary email address, a contradiction flag is recorded.

### 3.2 Username Handle Similarity (+15.0 to +30.0)
- **Exact Case-Insensitive Match:** `+30.0` points.
- **High Edit-Distance Similarity (>80% ratio):** `+15.0` points.
- **Low Handle Similarity (<40% ratio):** Negative factor recorded.

### 3.3 Full / Display Name Alignment (+15.0 to +25.0)
- **Exact Full Name Match:** `+25.0` points.
- **Phonetic / High Edit-Distance Similarity (>85%):** `+15.0` points.
- **Dissimilar Names (<35%):** Negative factor recorded.

### 3.4 Professional & Organization Affiliation (+20.0)
- **Shared Organization Substring:** If target belongs to `"OpenTrace OSINT"` and candidate profile mentions `"OpenTrace"`, awards `+20.0` points.

### 3.5 Geographic Correlation & Contradiction Penalty (-25.0)
- **Shared Country/Region:** `+15.0` points.
- **Mutually Exclusive Locations:** If target is verified in `"Egypt"` while candidate explicitly declares `"Japan"`, a **-25.0 penalty** is applied and a `contradiction` event is registered.

---

## 4. Explainable Audit Trail

Every evaluation generates a structured `ResolutionExplanation` containing:
- `score`: Continuous numerical score from 0.0 to 100.0.
- `tier`: One of the six categorical tiers.
- `positive_factors`: Explicit list of corroborating evidence lines.
- `negative_factors`: Explicit list of non-matching attributes.
- `contradictions`: Specific conflicts that triggered penalty or rejection.
- `justification`: Human-readable summary for analyst reports.
