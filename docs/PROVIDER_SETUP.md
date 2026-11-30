# Optional Provider Setup Guide

OpenTrace works out-of-the-box with **zero paid API keys** across 156 free/public adapters. The following 4 adapters are strictly **optional** and automatically report `requires_api_key` until configured:

| Adapter ID | Provider | Environment Variable(s) | Purpose |
| :--- | :--- | :--- | :--- |
| `email.hibp` | Have I Been Pwned v3 | `HIBP_API_KEY` | Authorized breach metadata lookup |
| `email.hunter_verifier` | Hunter.io | `HUNTER_API_KEY` | Authorized email deliverability verification |
| `phone.provider_api` | Numverify | `NUMVERIFY_API_KEY` | Authorized carrier and line-type lookup |
| `phone.hlr_lookup` | Twilio Lookup API | `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` | Authorized HLR carrier validation |

**Security Note:** Never commit `.env` files or API keys to Git, and never store API keys in investigation logs or database payloads.
