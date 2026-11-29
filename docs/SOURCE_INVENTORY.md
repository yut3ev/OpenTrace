# OpenTrace OSINT — Complete Source Inventory (Phase 0 Audit)

> **Audit Date:** 2026-11-29  
> **Auditor:** Principal OSINT Platform Architect  
> **Total Registered Sources:** 149  

## 1. Executive Summary of Source Inventory

| Category | Count | Free / Public Web | Requires API Key | Dedicated Unit Test |
| :--- | :--- | :--- | :--- | :--- |
| **Academic** | 1 | 1 | 0 | 0 |
| **Audio** | 6 | 6 | 0 | 0 |
| **Blogging** | 7 | 7 | 0 | 3 |
| **Community** | 13 | 13 | 0 | 1 |
| **Creative** | 14 | 14 | 0 | 1 |
| **Creator** | 4 | 4 | 0 | 0 |
| **Developer** | 38 | 38 | 0 | 9 |
| **Email** | 8 | 8 | 0 | 4 |
| **Gaming** | 17 | 17 | 0 | 3 |
| **General** | 5 | 5 | 0 | 4 |
| **Media** | 3 | 3 | 0 | 0 |
| **Messaging** | 1 | 1 | 0 | 0 |
| **People** | 9 | 9 | 0 | 0 |
| **Phone** | 6 | 6 | 0 | 1 |
| **Security** | 1 | 1 | 0 | 0 |
| **Social** | 14 | 14 | 0 | 4 |
| **Web** | 2 | 2 | 0 | 0 |
| **Total** | **149** | **149** | **0** | **30** |

---

## 2. Complete Detailed Source Manifest

### Status Taxonomy:
- **Implemented:** Source adapter class is fully coded with request logic, URL templating, and soft-404 detection.
- **Operational / Free-Tier:** Requires zero paid subscription; uses public web discovery or open API.
- **Dedicated Unit Test:** Explicitly mocked and validated in test files under `tests/unit/`.
- **Shared-Pattern:** Validated via base adapter contract and orchestrator integration tests.

| ID | Source Name | Category | Target Types | Implementation File | Key Req. | Timeout | Test Coverage |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| `email.crossref_author` | **CrossRef Academic Contact** | academic | email | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/email/extended_email.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.audioboom` | **Audioboom** | audio | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.audiomack` | **Audiomack** | audio | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.bandcamp_fans` | **Bandcamp Fan Collection** | audio | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.freesound` | **Freesound** | audio | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.mixcloud` | **Mixcloud** | audio | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.reverbnation` | **ReverbNation** | audio | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.blogger` | **Blogger (Blogspot)** | blogging | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.devto` | **Dev.to** | blogging | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/developer.py` | No ($0) | 10.0s | `test_developer_modules.py` |
| `username.livejournal` | **LiveJournal** | blogging | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.medium` | **Medium** | blogging | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | `test_extended_modules.py` |
| `username.substack` | **Substack** | blogging | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | `test_extended_modules.py` |
| `username.telegraph` | **Telegra.ph** | blogging | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.wordpress` | **WordPress.com** | blogging | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.bitwarden_forum` | **Bitwarden Community** | community | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.discourse_meta` | **Discourse Meta** | community | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.fdroid_forum` | **F-Droid Forum** | community | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.gravatar_profile` | **Gravatar Public Profile** | community | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.hackernews` | **Hacker News** | community | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/gaming_community.py` | No ($0) | 10.0s | `test_gaming_community_modules.py` |
| `username.opensea` | **OpenSea** | community | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.quora` | **Quora** | community | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.scratch_community` | **Scratch Community** | community | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.trello` | **Trello** | community | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.wikipedia` | **Wikipedia User** | community | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/gaming_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.wikiquote` | **Wikiquote User** | community | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.wikivoyage` | **Wikivoyage User** | community | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.wiktionary` | **Wiktionary User** | community | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.500px` | **500px** | creative | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.archive_org` | **Internet Archive** | creative | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.artstation` | **ArtStation** | creative | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.bandcamp` | **Bandcamp** | creative | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.behance` | **Behance** | creative | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.deviantart` | **DeviantArt** | creative | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | `test_sherlock_and_phase2_modules.py` |
| `username.dribbble` | **Dribbble** | creative | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.flickr` | **Flickr** | creative | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.instructables` | **Instructables** | creative | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.pixiv` | **Pixiv** | creative | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.smugmug` | **SmugMug** | creative | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.soundcloud` | **SoundCloud** | creative | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.vimeo` | **Vimeo** | creative | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.wattpad` | **Wattpad** | creative | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.buymeacoffee` | **Buy Me a Coffee** | creator | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.linktree` | **Linktree** | creator | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.patreon` | **Patreon** | creator | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.producthunt` | **Product Hunt** | creator | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | Shared-Pattern |
| `email.github_commits` | **GitHub Commit Authors** | developer | email | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/email/extended_email.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.ankiweb` | **AnkiWeb** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.asciinema` | **asciinema** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.bitbucket` | **Bitbucket** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/developer.py` | No ($0) | 10.0s | `test_developer_modules.py` |
| `username.bugcrowd` | **Bugcrowd** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.codeberg` | **Codeberg** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_dev.py` | No ($0) | 10.0s | `test_extended_modules.py` |
| `username.codecademy` | **Codecademy** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.codeforces` | **Codeforces** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_gaming.py` | No ($0) | 10.0s | `test_extended_modules.py` |
| `username.coderwall` | **Coderwall** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.codewars` | **Codewars** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | `test_sherlock_and_phase2_modules.py` |
| `username.cratesio` | **Crates.io** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_dev.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.devpost` | **Devpost** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.dockerhub` | **Docker Hub** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/developer.py` | No ($0) | 10.0s | `test_developer_modules.py` |
| `username.exercism` | **Exercism** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.freecodecamp` | **freeCodeCamp** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.geeksforgeeks` | **GeeksforGeeks** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.gitea` | **Gitea.com** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.hackerrank` | **HackerRank** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | `test_sherlock_and_phase2_modules.py` |
| `username.hackthebox` | **Hack The Box** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.hashnode` | **Hashnode** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_dev.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.huggingface` | **Hugging Face** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.kaggle` | **Kaggle** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_dev.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.launchpad` | **Launchpad** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.leetcode` | **LeetCode** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_gaming.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.lobsters` | **Lobsters** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.npm` | **npm** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/developer.py` | No ($0) | 10.0s | `test_developer_modules.py` |
| `username.packagist` | **Packagist** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_dev.py` | No ($0) | 10.0s | `test_extended_modules.py` |
| `username.pastebin` | **Pastebin** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.pypi` | **PyPI** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/developer.py` | No ($0) | 10.0s | `test_developer_modules.py` |
| `username.replit` | **Replit** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_dev.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.rubygems` | **RubyGems** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_dev.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.scratch` | **MIT Scratch** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.sourceforge` | **SourceForge** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_dev.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.sourcehut` | **SourceHut** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.stackexchange` | **Stack Overflow** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_dev.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.topcoder` | **Topcoder** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.wakatime` | **WakaTime** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.weblate` | **Weblate** | developer | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_developer.py` | No ($0) | 10.0s | Shared-Pattern |
| `email.cert_transparency` | **Certificate Transparency Logs (crt.sh)** | email | email | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/email/free_osint.py` | No ($0) | 10.0s | Shared-Pattern |
| `email.disposable` | **Disposable Email Check** | email | email | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/email/disposable.py` | No ($0) | 1.0s | `test_new_email_modules.py` |
| `email.gravatar` | **Gravatar Profile Discovery** | email | email | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/email/gravatar.py` | No ($0) | 5.0s | `test_new_email_modules.py` |
| `email.hibp` | **HaveIBeenPwned API (Authorized)** | email | email | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/email/hibp.py` | No ($0) | 8.0s | `test_provider_modules.py` |
| `email.hunter_verifier` | **Hunter.io Email Verifier** | email | email | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/email/extended_email.py` | No ($0) | 8.0s | Shared-Pattern |
| `email.rdap_domain` | **Domain RDAP Registration Info** | email | email | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/email/free_osint.py` | No ($0) | 8.0s | Shared-Pattern |
| `email.security` | **Domain SPF & DMARC Security** | email | email | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/email/security.py` | No ($0) | 5.0s | `test_new_email_modules.py` |
| `email.security_txt` | **RFC 9116 security.txt Policy** | email | email | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/email/free_osint.py` | No ($0) | 6.0s | Shared-Pattern |
| `username.boardgamegeek` | **BoardGameGeek** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.chess_com` | **Chess.com** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/gaming_community.py` | No ($0) | 10.0s | `test_gaming_community_modules.py` |
| `username.chessgames` | **Chessgames.com** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.itchio` | **itch.io** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.kongregate` | **Kongregate** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.lichess` | **Lichess** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/gaming_community.py` | No ($0) | 10.0s | `test_gaming_community_modules.py` |
| `username.namemc` | **NameMC (Minecraft)** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.newgrounds` | **Newgrounds** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.nexusmods` | **Nexus Mods** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.osu` | **osu!** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.roblox` | **Roblox** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.speedrun` | **Speedrun.com** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.speedrun_profile` | **Speedrun Leaderboard** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.spigotmc` | **SpigotMC** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.steam` | **Steam Community** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_gaming.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.tryhackme` | **TryHackMe** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_gaming.py` | No ($0) | 10.0s | `test_extended_modules.py` |
| `username.twitch` | **Twitch** | gaming | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_gaming.py` | No ($0) | 10.0s | Shared-Pattern |
| `email.dns` | **Email Domain DNS MX Lookup** | general | email | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/email/dns.py` | No ($0) | 5.0s | `test_correlation.py`, `test_email_modules.py` |
| `email.syntax` | **Email Syntax Validation** | general | email | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/email/syntax.py` | No ($0) | 2.0s | `test_api_investigations.py`, `test_cli.py`, `test_email_modules.py` |
| `phone.numbering` | **Phone Numbering Plan Metadata** | general | phone | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/phone/numbering.py` | No ($0) | 2.0s | `test_api_investigations.py`, `test_cli.py`, `test_phone_module.py` |
| `username.github` | **GitHub Public Profile** | general | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/github.py` | No ($0) | 10.0s | `test_api_investigations.py`, `test_exports.py`, `test_sources_and_stats_api.py`, `test_cli.py`, `test_correlation.py`, `test_evidence.py`, `test_retries.py` |
| `username.gitlab` | **GitLab Public Profile** | general | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/gitlab.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.anilist` | **AniList** | media | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.myanimelist` | **MyAnimeList** | media | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.trakt` | **Trakt.tv** | media | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_creative.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.telegram` | **Telegram** | messaging | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_gaming.py` | No ($0) | 10.0s | Shared-Pattern |
| `name.dblp` | **DBLP Computer Science Bibliography** | people | name | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/people/dblp.py` | No ($0) | 8.0s | Shared-Pattern |
| `name.openalex` | **OpenAlex Scholarly Author Search** | people | name | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/people/openalex.py` | No ($0) | 8.0s | Shared-Pattern |
| `name.semantic_scholar` | **Semantic Scholar Academic Authors** | people | name | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/people/free_people.py` | No ($0) | 8.0s | Shared-Pattern |
| `name.wikidata` | **Wikidata Biographical Entities** | people | name | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/people/free_people.py` | No ($0) | 8.0s | Shared-Pattern |
| `name.wikipedia` | **Wikipedia Notable People Search** | people | name | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/people/wikipedia.py` | No ($0) | 8.0s | Shared-Pattern |
| `name.wikipedia_search` | **Wikipedia Full-Text Article Search** | people | name | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/people/free_people.py` | No ($0) | 8.0s | Shared-Pattern |
| `people.arxiv` | **arXiv Scientific Preprints** | people | name | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/people/extended_people.py` | No ($0) | 10.0s | Shared-Pattern |
| `people.crossref` | **CrossRef Author Search** | people | name | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/people/extended_people.py` | No ($0) | 10.0s | Shared-Pattern |
| `people.search_query` | **Public Search Engine Query Generator** | people | name | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/people/extended_people.py` | No ($0) | 10.0s | Shared-Pattern |
| `phone.carrier_prefix` | **Telecommunications Carrier Prefix** | phone | phone | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/phone/extended_phone.py` | No ($0) | 10.0s | Shared-Pattern |
| `phone.hlr_lookup` | **Twilio Carrier Lookup (Authorized)** | phone | phone | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/phone/extended_phone.py` | No ($0) | 8.0s | Shared-Pattern |
| `phone.international_format` | **ITU-T E.164 Format Validator** | phone | phone | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/phone/extended_phone.py` | No ($0) | 10.0s | Shared-Pattern |
| `phone.provider_api` | **Authorized Phone Lookup Provider** | phone | phone | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/phone/provider.py` | No ($0) | 8.0s | `test_provider_modules.py` |
| `phone.timezone` | **Phone Timezone & Geo-Region** | phone | phone | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/phone/free_phone.py` | No ($0) | 2.0s | Shared-Pattern |
| `phone.validation_rules` | **ITU-T Number Type & Line Validation** | phone | phone | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/phone/free_phone.py` | No ($0) | 2.0s | Shared-Pattern |
| `email.pgp_keyserver` | **OpenPGP Keyserver** | security | email | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/email/extended_email.py` | No ($0) | 8.0s | Shared-Pattern |
| `username.aboutme` | **About.me** | social | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.bluesky` | **Bluesky** | social | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/social.py` | No ($0) | 10.0s | `test_social_modules.py` |
| `username.disqus` | **Disqus** | social | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.duolingo` | **Duolingo** | social | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_gaming.py` | No ($0) | 10.0s | `test_extended_modules.py` |
| `username.goodreads` | **Goodreads** | social | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_gaming.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.keybase` | **Keybase** | social | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/social.py` | No ($0) | 10.0s | `test_social_modules.py` |
| `username.lastfm` | **Last.fm** | social | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_gaming.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.letterboxd` | **Letterboxd** | social | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_gaming.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.mastodon` | **Mastodon (social)** | social | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/social.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.pinterest` | **Pinterest** | social | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.reddit` | **Reddit** | social | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/social.py` | No ($0) | 10.0s | `test_social_modules.py` |
| `username.strava` | **Strava** | social | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_gaming.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.tumblr` | **Tumblr** | social | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/extended_social.py` | No ($0) | 10.0s | Shared-Pattern |
| `username.vero` | **Vero** | social | username | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/usernames/sherlock_community.py` | No ($0) | 10.0s | Shared-Pattern |
| `web.duckduckgo_instant` | **DuckDuckGo Instant Answer Search** | web | web, name | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/web/search.py` | No ($0) | 8.0s | Shared-Pattern |
| `web.open_search` | **Open Web Search Gateway** | web | web, name | `C:/Users/MOHAMED/.gemini/antigravity/scratch/OpenTrace/src/opentrace/modules/web/search.py` | No ($0) | 8.0s | Shared-Pattern |