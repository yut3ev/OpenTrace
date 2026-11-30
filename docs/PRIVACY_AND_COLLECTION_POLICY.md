# Privacy, Legal & Collection Policy

1. **Public & Authorized Sources Only:** OpenTrace collects strictly publicly published information or authorized lookups using user-supplied API keys.
2. **No Prohibited Techniques:** Strictly no credential dumps, SMTP `VRFY`/`RCPT` mailbox probing, login/CAPTCHA bypass, session hijacking, facial recognition, or phone subscriber doxxing.
3. **Conservative Identity Resolution:** Shared usernames or similar names never trigger automatic identity merging; all cross-platform links are preserved as candidate relationships with explicit evidence and confidence.
4. **Anti-SSRF & Data Minimization:** Every outbound HTTP call flows through `create_safe_client()` blocking private IPv4/IPv6 ranges, loopback, and cloud metadata endpoints (`169.254.169.254`) across redirects.
5. **Phone & Email Boundaries:** Phone lookups return E.164 normalization, numbering-plan timezone estimates, and allocation metadata only — never physical device tracking or owner names. Email security checks inspect DNS `MX`/`SPF`/`DMARC`/`DKIM` passively.
