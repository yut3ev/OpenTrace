"""Curated 100-source Direct Search Catalog, query link builders, and classification engine.

Provides human-facing direct search links, verified templates, and source classification
under the OpenTrace 100-source expansion specification.
"""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

DEFAULT_CATALOG_CSV = Path(__file__).resolve().parents[3] / "sources" / "curated_100_sources.csv"

# Known query templates for direct manual searches and web search providers
KNOWN_QUERY_TEMPLATES: dict[str, dict[str, Any]] = {
    "google search": {
        "template": "https://www.google.com/search?q={query}",
        "targets": ["query", "username", "email", "domain", "ip", "name", "phone"],
    },
    "brave search": {
        "template": "https://search.brave.com/search?q={query}",
        "targets": ["query", "username", "email", "domain", "ip", "name", "phone"],
    },
    "bing search": {
        "template": "https://www.bing.com/search?q={query}",
        "targets": ["query", "username", "email", "domain", "ip", "name", "phone"],
    },
    "duckduckgo": {
        "template": "https://duckduckgo.com/?q={query}",
        "targets": ["query", "username", "email", "domain", "ip", "name", "phone"],
    },
    "yandex search": {
        "template": "https://yandex.com/search/?text={query}",
        "targets": ["query", "username", "email", "domain", "ip", "name", "phone"],
    },
    "namechk": {
        "template": "https://namechk.com/",
        "targets": ["username", "domain"],
    },
    "idcrawl": {
        "template": "https://www.idcrawl.com/u/{username}",
        "targets": ["username", "name"],
    },
    "freeusername": {
        "template": "https://freeusername.com/search?q={username}",
        "targets": ["username"],
    },
    "whatsmyname app": {
        "template": "https://whatsmynameapp.net/",
        "targets": ["username"],
    },
    "handlehawk": {
        "template": "https://handlehawk.com/",
        "targets": ["username"],
    },
    "open measures": {
        "template": "https://public.openmeasures.io/",
        "targets": ["query", "username"],
    },
    "think-pol": {
        "template": "https://think-pol.com/tools/",
        "targets": ["username", "query"],
    },
    "reddit user analyser": {
        "template": "https://reddit-user-analyser.net/#{username}",
        "targets": ["username"],
    },
    "arctic shift": {
        "template": "https://arctic-shift.photon-reddit.com/search?q={query}",
        "targets": ["query", "username"],
    },
    "tgstat": {
        "template": "https://tgstat.com/search?q={query}",
        "targets": ["telegram", "query", "username"],
    },
    "telegago": {
        "template": "https://telegago.com/?q={query}",
        "targets": ["telegram", "query", "username"],
    },
    "snapchat explore": {
        "template": "https://www.snapchat.com/explore/{username}",
        "targets": ["username"],
    },
    "memorylol": {
        "template": "https://api.memory.lol/v1/tw/{username}",
        "targets": ["username"],
    },
    "nitter": {
        "template": "https://nitter.net/{username}",
        "targets": ["username"],
    },
    "social searcher": {
        "template": "https://www.social-searcher.com/social-buzz/?q5={query}",
        "targets": ["username", "query", "name"],
    },
    "socialblade": {
        "template": "https://socialblade.com/youtube/user/{username}",
        "targets": ["username"],
    },
    "reddit metis": {
        "template": "https://redditmetis.com/user/{username}",
        "targets": ["username"],
    },
    "redective": {
        "template": "https://www.redective.com/?r=e&a=search&s=user&t=redective&q={username}",
        "targets": ["username"],
    },
    "clearsky": {
        "template": "https://clearsky.app/{username}.bsky.social",
        "targets": ["username"],
    },
    "tiktok profile": {
        "template": "https://www.tiktok.com/@{username}",
        "targets": ["username"],
    },
    "dumpoir": {
        "template": "https://dumpoir.com/v/{username}",
        "targets": ["username"],
    },
    "vk (vkontakte)": {
        "template": "https://vk.com/{username}",
        "targets": ["username"],
    },
    "odnoklassniki (ok.ru)": {
        "template": "https://ok.ru/{username}",
        "targets": ["username"],
    },
    "ask.fm": {
        "template": "https://ask.fm/{username}",
        "targets": ["username"],
    },
    "fb email search": {
        "template": "https://www.facebook.com/public?query={email}&nomc=0",
        "targets": ["email"],
    },
    "waybien": {
        "template": "https://waybien.com/en?q={query}",
        "targets": ["query", "username"],
    },
    "numlookup": {
        "template": "https://www.numlookup.com/",
        "targets": ["phone"],
    },
    "sync.me": {
        "template": "https://sync.me/search/?number={phone}",
        "targets": ["phone"],
    },
    "truecaller": {
        "template": "https://www.truecaller.com/search/us/{phone}",
        "targets": ["phone"],
    },
    "infobel": {
        "template": "https://www.infobel.com/",
        "targets": ["phone"],
    },
    "numbering plans": {
        "template": "https://www.numberingplans.com/?page=analysis&sub=phonenr",
        "targets": ["phone"],
    },
    "whitepages reverse phone": {
        "template": "https://www.whitepages.com/reverse-phone",
        "targets": ["phone"],
    },
    "family tree now (phone)": {
        "template": "https://www.familytreenow.com/search/genealogy/results?phoneno={phone}",
        "targets": ["phone"],
    },
    "epieos": {
        "template": "https://epieos.com/?q={email}",
        "targets": ["email"],
    },
    "emailrep": {
        "template": "https://emailrep.io/{email}",
        "targets": ["email"],
    },
    "knowem": {
        "template": "https://knowem.com/checkusernames.php?u={username}",
        "targets": ["username"],
    },
    "usersearch": {
        "template": "https://usersearch.org/results_normal.php?URL_username={username}",
        "targets": ["username"],
    },
    "openpgp key server": {
        "template": "https://keys.openpgp.org/search?q={email}",
        "targets": ["email"],
    },
    "mit pgp key server": {
        "template": "https://pgp.mit.edu/pks/lookup?op=index&search={email}",
        "targets": ["email"],
    },
    "protonmail pgp (username)": {
        "template": "https://api.protonmail.ch/pks/lookup?op=index&search={username}@protonmail.com",
        "targets": ["username"],
    },
    "protonmail pks (email)": {
        "template": "https://api.protonmail.ch/pks/lookup?op=index&search={email}",
        "targets": ["email"],
    },
    "github public events": {
        "template": "https://api.github.com/users/{username}/events/public",
        "targets": ["username"],
    },
    "tinder usernames": {
        "template": "https://www.gotinder.com/@{username}",
        "targets": ["username"],
    },
    "thatsthem": {
        "template": "https://thatsthem.com/email/{email}",
        "targets": ["email"],
    },
    "skymem": {
        "template": "https://www.skymem.info/srch?q={domain}",
        "targets": ["domain", "email"],
    },
    "email format": {
        "template": "https://www.email-format.com/d/{domain}/",
        "targets": ["domain"],
    },
    "amazon usernames": {
        "template": "https://www.google.com/search?q=site:amazon.com+{username}",
        "targets": ["username"],
    },
    "thatsthem (people search)": {
        "template": "https://thatsthem.com/name/{query}",
        "targets": ["name", "query"],
    },
    "webmii": {
        "template": "https://webmii.com/people?n={query}",
        "targets": ["name", "query"],
    },
    "peekyou": {
        "template": "https://www.peekyou.com/{query}",
        "targets": ["name", "username"],
    },
    "yasni": {
        "template": "https://www.yasni.com/{query}/check+people",
        "targets": ["name", "query"],
    },
    "idcrawl (people search)": {
        "template": "https://www.idcrawl.com/{query}",
        "targets": ["name", "username"],
    },
    "familytreenow": {
        "template": "https://www.familytreenow.com/search/genealogy/results?first={query}",
        "targets": ["name", "query"],
    },
    "192.com": {
        "template": "https://www.192.com/atoz/people/{query}/",
        "targets": ["name", "query"],
    },
    "lullar": {
        "template": "https://www.lullar.com/",
        "targets": ["name", "username"],
    },
    "spytox": {
        "template": "https://www.spytox.com/people/search?name={query}",
        "targets": ["name", "phone"],
    },
    "whitepages": {
        "template": "https://www.whitepages.com/name/{query}",
        "targets": ["name", "phone"],
    },
    "anywho": {
        "template": "https://www.anywho.com/people/{query}",
        "targets": ["name", "phone"],
    },
    "usa-people-search.com": {
        "template": "https://www.usa-people-search.com/name/{query}",
        "targets": ["name", "query"],
    },
    "big mastodon hashtag search": {
        "template": "https://mastogizmos.com/bmhs.html?q={query}",
        "targets": ["query", "username"],
    },
    "mw geofind": {
        "template": "https://mattw.io/youtube-geofind/location",
        "targets": ["query"],
    },
    "behind the email": {
        "template": "https://behindtheemail.com/",
        "targets": ["email"],
    },
    "gravatar": {
        "template": "https://gravatar.com/{username}",
        "targets": ["email", "username"],
    },
    "hunter.io": {
        "template": "https://hunter.io/verify/{email}",
        "targets": ["email", "domain"],
    },
    "mailtester": {
        "template": "https://mailtester.com/",
        "targets": ["email"],
    },
    "haveibeenransom": {
        "template": "https://haveibeenransom.com/",
        "targets": ["domain", "name", "email"],
    },
    "leak-lookup": {
        "template": "https://leak-lookup.com/search",
        "targets": ["email", "username", "domain"],
    },
    "whiteintel": {
        "template": "https://www.whiteintel.io/",
        "targets": ["domain", "email", "ip"],
    },
    "intelx / intelligence x": {
        "template": "https://intelx.io/?s={query}",
        "targets": ["email", "domain", "ip", "username", "query"],
    },
    "ransomlook": {
        "template": "https://www.ransomlook.io/",
        "targets": ["domain", "name"],
    },
    "dnsdumpster": {
        "template": "https://dnsdumpster.com/",
        "targets": ["domain"],
    },
    "robtex": {
        "template": "https://www.robtex.com/dns-lookup/{domain}",
        "targets": ["domain", "ip"],
    },
    "dnslytics": {
        "template": "https://dnslytics.com/domain/{domain}",
        "targets": ["domain", "ip"],
    },
    "viewdns": {
        "template": "https://viewdns.info/iphistory/?domain={domain}",
        "targets": ["domain", "ip"],
    },
    "securitytrails": {
        "template": "https://securitytrails.com/domain/{domain}/dns",
        "targets": ["domain", "ip"],
    },
    "urlscan.io": {
        "template": "https://urlscan.io/search/#{domain}",
        "targets": ["domain", "ip"],
    },
    "virustotal": {
        "template": "https://www.virustotal.com/gui/search/{query}",
        "targets": ["domain", "ip", "url"],
    },
    "abuseipdb": {
        "template": "https://www.abuseipdb.com/check/{ip}",
        "targets": ["ip"],
    },
    "greynoise": {
        "template": "https://viz.greynoise.io/query/?gnql={ip}",
        "targets": ["ip"],
    },
    "shodan": {
        "template": "https://www.shodan.io/search?query={query}",
        "targets": ["ip", "domain", "query"],
    },
    "censys": {
        "template": "https://search.censys.io/hosts?q={query}",
        "targets": ["ip", "domain", "query"],
    },
    "zoomeye": {
        "template": "https://www.zoomeye.ai/searchResult?q={query}",
        "targets": ["ip", "domain", "query"],
    },
    "fofa": {
        "template": "https://fofa.info/result?qbase64={query}",
        "targets": ["domain", "ip", "query"],
    },
    "netlas": {
        "template": "https://app.netlas.io/responses/?q={query}",
        "targets": ["domain", "ip", "query"],
    },
    "ipinfo": {
        "template": "https://ipinfo.io/{ip}",
        "targets": ["ip"],
    },
    "ip-api": {
        "template": "https://ip-api.com/#{ip}",
        "targets": ["ip"],
    },
    "ipwhois": {
        "template": "https://ipwhois.io/",
        "targets": ["ip", "domain"],
    },
    "builtwith": {
        "template": "https://builtwith.com/{domain}",
        "targets": ["domain"],
    },
    "wayback machine cdx": {
        "template": "https://web.archive.org/web/*/{domain}",
        "targets": ["domain", "url"],
    },
    "dorksearch": {
        "template": "https://dorksearch.com/",
        "targets": ["query", "domain"],
    },
    "people search dork builder": {
        "template": "https://yogsec.github.io/People-Search/",
        "targets": ["name", "username"],
    },
    "wikipedia api": {
        "template": "https://en.wikipedia.org/wiki/Special:Search?search={query}",
        "targets": ["name", "query", "domain"],
    },
    "crossref api": {
        "template": "https://search.crossref.org/?q={query}",
        "targets": ["name", "email", "query"],
    },
    "semantic scholar api": {
        "template": "https://www.semanticscholar.org/search?q={query}",
        "targets": ["name", "query"],
    },
    "orcid public api": {
        "template": "https://orcid.org/orcid-search/search?searchQuery={query}",
        "targets": ["name", "query"],
    },
    "dblp": {
        "template": "https://dblp.org/search?q={query}",
        "targets": ["name", "query"],
    },
    "opencorporates": {
        "template": "https://opencorporates.com/companies?q={query}",
        "targets": ["name", "domain", "query"],
    },
    "companies house": {
        "template": "https://find-and-update.company-information.service.gov.uk/search?q={query}",
        "targets": ["name", "query"],
    },
    "sec edgar": {
        "template": "https://www.sec.gov/edgar/searchedgar/companysearch?company={query}",
        "targets": ["domain", "name", "query"],
    },
    "gleif lei search": {
        "template": "https://search.gleif.org/#/search/fulltextSearch={query}",
        "targets": ["domain", "name", "query"],
    },
    "eu open data portal": {
        "template": "https://data.europa.eu/data/datasets?query={query}",
        "targets": ["query"],
    },
    "opensanctions": {
        "template": "https://www.opensanctions.org/search/?q={query}",
        "targets": ["name", "query"],
    },
    "gdelt": {
        "template": "https://api.gdeltproject.org/api/v2/doc/doc?query={query}&mode=artlist",
        "targets": ["name", "domain", "query"],
    },
    "crt.sh": {
        "template": "https://crt.sh/?q={domain}",
        "targets": ["domain"],
    },
    "rdap / rdap.org": {
        "template": "https://rdap.org/domain/{domain}",
        "targets": ["domain", "ip"],
    },
    "xposedornot": {
        "template": "https://xposedornot.com/",
        "targets": ["email"],
    },
    "have i been pwned": {
        "template": "https://haveibeenpwned.com/account/{email}",
        "targets": ["email"],
    },
}


def _clean_id(name: str) -> str:
    """Generate clean slug identifier from source name."""
    s = name.lower()
    s = re.sub(r"[^a-z0-9_]+", "_", s).strip("_")
    return f"direct.{s}"


def _infer_target_types(category: str, source_name: str) -> list[str]:
    """Infer applicable target input types based on source category."""
    cat_lower = category.lower()
    name_lower = source_name.lower()
    if name_lower in KNOWN_QUERY_TEMPLATES:
        return list(KNOWN_QUERY_TEMPLATES[name_lower]["targets"])

    if "username" in cat_lower or "socmint" in cat_lower:
        return ["username", "name"]
    elif "email" in cat_lower or "breach" in cat_lower:
        return ["email", "domain"]
    elif "domain" in cat_lower or "web archive" in cat_lower:
        return ["domain", "ip"]
    elif "public records" in cat_lower or "academic" in cat_lower:
        return ["name", "query"]
    elif "scraping" in cat_lower or "crawling" in cat_lower:
        return ["domain", "url"]
    return ["query"]


@dataclass(frozen=True)
class DirectSearchSource:
    """Represents a curated OSINT source or manual direct-search provider."""

    id: str
    source_name: str
    category: str
    official_url: str
    what_it_adds: str
    integration_mode: str
    login_requirement: str
    priority: str
    decision: str
    verification_state: str
    safety_and_implementation_notes: str
    supported_input_types: list[str] = field(default_factory=list)
    query_template: str | None = None
    is_direct_search: bool = True
    is_rejected: bool = False

    def build_search_url(self, target: str, target_type: str | None = None) -> str | None:
        """Construct safe, URL-encoded destination link for direct manual querying."""
        if not target or not isinstance(target, str):
            return self.official_url or None

        clean_val = target.strip()
        if not clean_val or any(c in clean_val for c in ("\r", "\n", "\0")):
            return self.official_url or None

        if self.is_rejected:
            return None

        template = self.query_template
        if not template:
            return self.official_url

        # Clean domain/host from full URL if required
        domain_val = clean_val
        if "@" in clean_val and ("domain" in template or target_type == "domain"):
            domain_val = clean_val.split("@")[-1]
        elif "://" in clean_val:
            try:
                parsed = urlparse(clean_val)
                domain_val = parsed.netloc or clean_val
            except Exception:
                domain_val = clean_val

        encoded_val = quote(clean_val)
        encoded_domain = quote(domain_val)

        res_url = template
        res_url = res_url.replace("{query}", encoded_val)
        res_url = res_url.replace("{username}", encoded_val)
        res_url = res_url.replace("{email}", encoded_val)
        res_url = res_url.replace("{name}", encoded_val)
        res_url = res_url.replace("{phone}", encoded_val)
        res_url = res_url.replace("{ip}", encoded_val)
        res_url = res_url.replace("{domain}", encoded_domain)
        res_url = res_url.replace("{url}", encoded_val)
        return res_url

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source_name": self.source_name,
            "category": self.category,
            "official_url": self.official_url,
            "what_it_adds": self.what_it_adds,
            "integration_mode": self.integration_mode,
            "login_requirement": self.login_requirement,
            "priority": self.priority,
            "decision": self.decision,
            "verification_state": self.verification_state,
            "safety_and_implementation_notes": self.safety_and_implementation_notes,
            "supported_input_types": self.supported_input_types,
            "query_template": self.query_template,
            "is_direct_search": self.is_direct_search,
            "is_rejected": self.is_rejected,
        }


class DirectSearchCatalog:
    """Singleton catalog storing curated 100-source inventory and link generation."""

    _instance: DirectSearchCatalog | None = None

    def __init__(self, csv_path: Path | None = None) -> None:
        self.csv_path = csv_path or DEFAULT_CATALOG_CSV
        self.sources: list[DirectSearchSource] = []
        self._load_catalog()

    @classmethod
    def get_instance(cls) -> DirectSearchCatalog:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def _load_catalog(self) -> None:
        if not self.csv_path.exists():
            return

        items: list[DirectSearchSource] = []
        with open(self.csv_path, encoding="utf-8-sig") as fp:
            reader = csv.DictReader(fp)
            for row in reader:
                name = row.get("source", "").strip()
                if not name:
                    continue

                cat = row.get("category", "").strip()
                official_url = row.get("official_or_search_url", "").strip()
                adds = row.get("what_it_adds", "").strip()
                mode = row.get("integration_mode", "").strip()
                login = row.get("login_requirement", "").strip()
                prio = row.get("priority", "").strip()
                decision = row.get("decision", "").strip()
                vstate = row.get("verification_state", "Needs live verification").strip()
                notes = row.get("safety_and_implementation_notes", "").strip()

                is_rej = prio.lower() == "reject" or "reject" in decision.lower()
                clean_name_key = name.lower()

                # Determine query template and supported targets
                known_info = KNOWN_QUERY_TEMPLATES.get(clean_name_key, {})
                q_template = known_info.get("template")
                if not q_template and ("search" in official_url.lower() or "{" in official_url):
                    q_template = official_url

                targets = known_info.get("targets") or _infer_target_types(cat, name)
                source_id = _clean_id(name)

                items.append(
                    DirectSearchSource(
                        id=source_id,
                        source_name=name,
                        category=cat,
                        official_url=official_url,
                        what_it_adds=adds,
                        integration_mode=mode,
                        login_requirement=login,
                        priority=prio,
                        decision=decision,
                        verification_state=vstate,
                        safety_and_implementation_notes=notes,
                        supported_input_types=targets,
                        query_template=q_template,
                        is_direct_search=not is_rej,
                        is_rejected=is_rej,
                    )
                )

        self.sources = items

    def list_sources(
        self,
        target_type: str | None = None,
        category: str | None = None,
        priority: str | None = None,
        search: str | None = None,
        include_rejected: bool = False,
    ) -> list[DirectSearchSource]:
        """Filter sources by target type, category, and keyword search."""
        res: list[DirectSearchSource] = []
        q_search = search.lower().strip() if search else None
        q_target = target_type.lower().strip() if target_type else None
        q_cat = category.lower().strip() if category else None
        q_prio = priority.upper().strip() if priority else None

        for s in self.sources:
            if not include_rejected and s.is_rejected:
                continue
            if q_prio and s.priority.upper() != q_prio:
                continue
            if q_cat and q_cat not in s.category.lower():
                continue
            if q_target and q_target not in [t.lower() for t in s.supported_input_types]:
                continue
            if q_search:
                match = (
                    q_search in s.source_name.lower()
                    or q_search in s.what_it_adds.lower()
                    or q_search in s.id.lower()
                )
                if not match:
                    continue
            res.append(s)
        return res

    def get_source(self, source_id: str) -> DirectSearchSource | None:
        return next((s for s in self.sources if s.id == source_id), None)

    def build_search_links(
        self, target: str, target_type: str, limit: int = 15
    ) -> list[dict[str, Any]]:
        """Return curated safe search links with pre-constructed URLs for operator convenience."""
        matches = self.list_sources(target_type=target_type, include_rejected=False)
        links: list[dict[str, Any]] = []

        for s in matches:
            if not s.query_template and not s.official_url:
                continue
            direct_url = s.build_search_url(target, target_type=target_type)
            if not direct_url:
                continue
            links.append(
                {
                    "id": s.id,
                    "title": s.source_name,
                    "category": s.category,
                    "direct_url": direct_url,
                    "official_url": s.official_url,
                    "login_requirement": s.login_requirement,
                    "priority": s.priority,
                    "integration_mode": s.integration_mode,
                    "is_manual": True,
                    "notice": "Manual direct search link. Opens official provider page in a new tab.",
                }
            )
            if len(links) >= limit:
                break

        return links

    def get_summary(self) -> dict[str, Any]:
        """Return canonical summary counts across all curated 100 sources."""
        total = len(self.sources)
        p0 = sum(1 for s in self.sources if s.priority.upper() == "P0")
        p1 = sum(1 for s in self.sources if s.priority.upper() == "P1")
        p2 = sum(1 for s in self.sources if s.priority.upper() == "P2")
        rejected = sum(1 for s in self.sources if s.is_rejected)
        direct_search = sum(1 for s in self.sources if s.is_direct_search and not s.is_rejected)
        categories = sorted({s.category for s in self.sources})

        return {
            "total_curated_sources": total,
            "p0_sources": p0,
            "p1_sources": p1,
            "p2_direct_search": p2,
            "rejected_sources": rejected,
            "active_direct_search_links": direct_search,
            "categories": categories,
        }
