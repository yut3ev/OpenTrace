"""Module registry for discovering, validating, and managing OSINT modules."""

from __future__ import annotations

import logging

from opentrace.api.schemas.common import TargetType
from opentrace.core.errors import ModuleError
from opentrace.modules.base import OSINTModule
from opentrace.modules.email.disposable import DisposableEmailModule
from opentrace.modules.email.dns import EmailDNSModule
from opentrace.modules.email.email_deep_intel_pack import get_email_deep_intel_modules
from opentrace.modules.email.email_expansion_pack import get_email_expansion_modules
from opentrace.modules.email.email_osint_pack import (
    EmailAliasRelayDetectorModule,
    EmailCorporatePatternModule,
    EmailGravatarWkdPgpModule,
)
from opentrace.modules.email.extended_email import (
    CrossrefAuthorEmailModule,
    GitHubCommitsEmailModule,
    HunterVerifierEmailModule,
    MicrosoftTenantEmailModule,
    PgpKeyserverEmailModule,
    ProtonVerificationEmailModule,
)
from opentrace.modules.email.free_osint import (
    EmailCertificateTransparencyModule,
    EmailRDAPDomainModule,
    EmailSecurityTxtModule,
)
from opentrace.modules.email.gravatar import GravatarEmailModule, HashtrayGravatarUsernameModule
from opentrace.modules.email.hibp import HaveIBeenPwnedEmailModule
from opentrace.modules.email.mailaccess_discovery import MailAccessDiscoveryModule
from opentrace.modules.email.registration_engine import EmailRegistrationEngineModule
from opentrace.modules.email.security import EmailSecurityModule
from opentrace.modules.email.syntax import EmailSyntaxModule
from opentrace.modules.email.xposedornot import XposedOrNotEmailModule
from opentrace.modules.ip.infrastructure import (
    IpBgpviewAsnModule,
    IpGeolocationAsnModule,
    IpGreyNoiseCommunityModule,
    IpLeakIXInfrastructureModule,
    IpRdapAsnModule,
    IpReverseDnsPtrModule,
    IpRipestatAsnModule,
    IpShodanInternetDbModule,
    IpTorExitNodeModule,
    IpValidatorBogonModule,
)
from opentrace.modules.multi_target_expansion_v2 import get_multi_target_expansion_v2_modules
from opentrace.modules.people.dblp import DblpAuthorModule
from opentrace.modules.people.extended_people import (
    ArxivAuthorModule,
    CompaniesHouseOfficerModule,
    CrossrefAuthorModule,
    EuropePmcAuthorModule,
    GleifLeiEntityOfficerModule,
    HalScienceAuthorModule,
    OpenCorporatesOfficerModule,
    OpenLibraryAuthorModule,
    PubmedAuthorModule,
    SearchQueryGeneratorModule,
    SecEdgarOfficerInsiderModule,
    ZenodoAuthorModule,
)
from opentrace.modules.people.free_people import (
    SemanticScholarAuthorModule,
    WikidataEntityModule,
    WikipediaFullTextSearchModule,
)
from opentrace.modules.people.name_intel_module import NameIntelligenceModule
from opentrace.modules.people.openalex import OpenAlexAuthorModule
from opentrace.modules.people.orcid_gdelt import GdeltNewsModule, OrcidPublicModule
from opentrace.modules.people.people_expansion_pack import get_people_expansion_modules
from opentrace.modules.people.wikipedia import WikipediaPersonModule
from opentrace.modules.phone.exposure_timeline import PhoneExposureTimelineModule
from opentrace.modules.phone.extended_phone import (
    PhoneCarrierPrefixModule,
    PhoneEmergencyTollFreeModule,
    PhoneHlrLookupModule,
    PhoneInternationalModule,
    PhoneLineTypeModule,
    PhoneMccMncModule,
    PhoneNanpaAllocationModule,
    PhoneNationalDestinationCodeModule,
    PhoneNumverifyMetadataModule,
    PhoneVoipClecRiskModule,
)
from opentrace.modules.phone.free_phone import (
    PhoneInfogaFormatsModule,
    PhoneTimezoneModule,
    PhoneValidationRulesModule,
)
from opentrace.modules.phone.messaging_bridge import PhoneMessagingCallerIdModule
from opentrace.modules.phone.numbering import PhoneNumberingModule
from opentrace.modules.phone.phone_deep_intel_pack import get_phone_deep_intel_modules
from opentrace.modules.phone.phone_expansion_pack import get_phone_expansion_modules
from opentrace.modules.phone.phone_osint_pack import (
    PhoneHlrPortingIntelModule,
    PhoneMultiFormatDorkPivotModule,
    PhonePublicPaymentHintsModule,
)
from opentrace.modules.phone.provider import AuthorizedPhoneLookupModule
from opentrace.modules.phone.telecom_byok_pack import get_telecom_byok_modules
from opentrace.modules.security.cloud_secret_scanner import CloudSecretExposureModule
from opentrace.modules.security.infostealer_intel import InfoStealerBreachMetadataModule
from opentrace.modules.security.leaker_breach import LeakerBreachMetadataModule
from opentrace.modules.security.threat_leak_intel import (
    OpenSanctionsModule,
    PublicPasteLeakSearchModule,
    RansomwareLeaksModule,
)
from opentrace.modules.telegram.orchestrator import TelegramIntelligenceModule
from opentrace.modules.usernames.blackbird_and_userscanner import (
    load_blackbird_and_userscanner_adapters,
)
from opentrace.modules.usernames.developer import (
    BitbucketUsernameModule,
    DevToUsernameModule,
    DockerHubUsernameModule,
    HuggingFaceUsernameModule,
    NpmUsernameModule,
    PyPIUsernameModule,
)
from opentrace.modules.usernames.extended_dev import (
    CodebergUsernameModule,
    CratesIoUsernameModule,
    HashnodeUsernameModule,
    KaggleUsernameModule,
    PackagistUsernameModule,
    ReplitUsernameModule,
    RubyGemsUsernameModule,
    SourceForgeUsernameModule,
    StackExchangeUsernameModule,
)
from opentrace.modules.usernames.extended_gaming import (
    CodeforcesUsernameModule,
    DuolingoUsernameModule,
    GoodreadsUsernameModule,
    LastFmUsernameModule,
    LeetCodeUsernameModule,
    LetterboxdUsernameModule,
    SteamUsernameModule,
    StravaUsernameModule,
    TelegramUsernameModule,
    TryHackMeUsernameModule,
    TwitchUsernameModule,
)
from opentrace.modules.usernames.extended_social import (
    AboutMeUsernameModule,
    BandcampUsernameModule,
    BehanceUsernameModule,
    BuyMeACoffeeUsernameModule,
    DevpostUsernameModule,
    DisqusUsernameModule,
    DribbbleUsernameModule,
    FlickrUsernameModule,
    LinktreeUsernameModule,
    MediumUsernameModule,
    PatreonUsernameModule,
    PinterestUsernameModule,
    ProductHuntUsernameModule,
    SoundCloudUsernameModule,
    SubstackUsernameModule,
    TumblrUsernameModule,
    VimeoUsernameModule,
)
from opentrace.modules.usernames.gaming_community import (
    ChessComUsernameModule,
    HackerNewsUsernameModule,
    LichessUsernameModule,
    WikipediaUserModule,
)
from opentrace.modules.usernames.github import GitHubUsernameModule
from opentrace.modules.usernames.gitlab import GitLabUsernameModule
from opentrace.modules.usernames.gitleak import GitLeakUsernameModule
from opentrace.modules.usernames.gosearch_provider import (
    GoSearchProvider,
    load_gosearch_site_adapters,
)
from opentrace.modules.usernames.immutable_id_pivot import UsernameImmutableIdModule
from opentrace.modules.usernames.link_in_bio import UsernameLinkInBioExtractorModule
from opentrace.modules.usernames.maigret_engine import load_maigret_site_adapters
from opentrace.modules.usernames.maigret_engine_provider import MaigretEngineModule
from opentrace.modules.usernames.major_social_indexed import get_major_social_indexed_modules
from opentrace.modules.usernames.permutator import UsernamePermutationModule
from opentrace.modules.usernames.sherlock_community import (
    BitwardenForumUsernameModule,
    BloggerUsernameModule,
    DiscourseMetaUsernameModule,
    FDroidForumUsernameModule,
    GravatarProfileUsernameModule,
    KongregateUsernameModule,
    LiveJournalUsernameModule,
    NameMCUsernameModule,
    NewgroundsUsernameModule,
    NexusModsUsernameModule,
    OpenSeaUsernameModule,
    OsuUsernameModule,
    QuoraUsernameModule,
    RobloxUsernameModule,
    ScratchForumUsernameModule,
    SpeedrunUsernameModule,
    SpeedrunWRUsernameModule,
    SpigotMCUsernameModule,
    TelegraphUsernameModule,
    TrelloUsernameModule,
    VeroUsernameModule,
    WikiquoteUsernameModule,
    WikivoyageUsernameModule,
    WiktionaryUsernameModule,
    WordPressUsernameModule,
)
from opentrace.modules.usernames.sherlock_creative import (
    AniListUsernameModule,
    ArchiveOrgUsernameModule,
    ArtStationUsernameModule,
    AudioboomUsernameModule,
    AudiomackUsernameModule,
    BandcampFansUsernameModule,
    BoardGameGeekUsernameModule,
    ChessgamesUsernameModule,
    DeviantArtUsernameModule,
    FiveHundredPxUsernameModule,
    FreesoundUsernameModule,
    InstructablesUsernameModule,
    ItchIoUsernameModule,
    MixcloudUsernameModule,
    MyAnimeListUsernameModule,
    PixivUsernameModule,
    ReverbNationUsernameModule,
    SmugMugUsernameModule,
    TraktUsernameModule,
    WattpadUsernameModule,
)
from opentrace.modules.usernames.sherlock_developer import (
    AnkiWebUsernameModule,
    AsciinemaUsernameModule,
    BugcrowdUsernameModule,
    CodecademyUsernameModule,
    CoderwallUsernameModule,
    CodewarsUsernameModule,
    ExercismUsernameModule,
    FreeCodeCampUsernameModule,
    GeeksforGeeksUsernameModule,
    GiteaUsernameModule,
    HackerRankUsernameModule,
    HackTheBoxUsernameModule,
    LaunchpadUsernameModule,
    LobstersUsernameModule,
    PastebinUsernameModule,
    ScratchUsernameModule,
    SourceHutUsernameModule,
    TopcoderUsernameModule,
    WakatimeUsernameModule,
    WeblateUsernameModule,
)
from opentrace.modules.usernames.sherlock_engine import SherlockEngineModule
from opentrace.modules.usernames.social import (
    BlueskyUsernameModule,
    KeybaseUsernameModule,
    MastodonUsernameModule,
    RedditUsernameModule,
)
from opentrace.modules.usernames.social_forum_modules import (
    UsernameForumArchivePivotModule,
    UsernameSocialGraphModule,
)
from opentrace.modules.usernames.social_osint import (
    GitHubGistsUsernameModule,
    MemoryLOLUsernameModule,
    ProtonMailUsernameModule,
)
from opentrace.modules.usernames.username_expansion_pack import get_username_expansion_modules
from opentrace.modules.usernames.whatsmyname import load_curated_wmn_rules
from opentrace.modules.web.archives_and_corporate import (
    CommonCrawlIndexModule,
    SecEdgarCompanyModule,
    WaybackCdxModule,
    WebAlienVaultOtxModule,
    WebCrtShCertificateModule,
    WebDnsRecordModule,
    WebDnssecValidatorModule,
    WebHackerTargetDnsModule,
    WebRdapDomainModule,
    WebRobotsSitemapModule,
    WebSecurityHeadersModule,
    WebSecurityTxtModule,
    WebTlsProtocolAuditModule,
    WebUrlscanIntelligenceModule,
)
from opentrace.modules.web.doc_metadata import WebAnalyticsFaviconModule, WebPdfMetadataModule
from opentrace.modules.web.document_metadata import WebDocumentMetadataCrawlerModule
from opentrace.modules.web.domain_intel import DomainIntelligenceModule
from opentrace.modules.web.domain_osint_pack import (
    WebCertSanClusterModule,
    WebDisclosureFilesModule,
    WebRdapTransferTimelineModule,
    WebVerifiedIdentityTagsModule,
)
from opentrace.modules.web.infra_fingerprint import WebInfraFingerprintModule
from opentrace.modules.web.passive_dns_origin import PassiveDnsOriginModule
from opentrace.modules.web.search import DuckDuckGoInstantModule, OpenWebSearchModule

logger = logging.getLogger("opentrace.modules.registry")


class ModuleRegistry:
    """Registry maintaining all available and active OSINT modules."""

    def __init__(self) -> None:
        self._modules: dict[str, OSINTModule] = {}
        self._enabled_overrides: dict[str, bool] = {}

    def register(self, module: OSINTModule) -> None:
        """Register a module instance. Verifies unique ID."""
        meta = module.metadata
        if meta.id in self._modules:
            raise ModuleError(
                f"Module with ID '{meta.id}' is already registered.",
                module_id=meta.id,
            )
        self._modules[meta.id] = module
        logger.debug("Registered module '%s' (%s)", meta.id, meta.name)

    def upsert(self, module: OSINTModule) -> None:
        """Register or replace an existing module (used for live custom no-code sources)."""
        self._modules[module.metadata.id] = module

    def unregister(self, module_id: str) -> bool:
        """Remove a registered module by ID."""
        self._enabled_overrides.pop(module_id, None)
        return self._modules.pop(module_id, None) is not None

    def get(self, module_id: str) -> OSINTModule | None:
        """Retrieve a registered module by its ID."""
        return self._modules.get(module_id)

    def is_enabled(self, module_id: str) -> bool:
        """Return runtime enabled state honoring dynamic overrides."""
        mod = self._modules.get(module_id)
        if not mod:
            return False
        if module_id in self._enabled_overrides:
            return self._enabled_overrides[module_id]
        return mod.metadata.enabled

    def set_enabled(self, module_id: str, enabled: bool) -> bool:
        """Enable or disable a registered module at runtime."""
        mod = self._modules.get(module_id)
        if not mod:
            return False
        self._enabled_overrides[module_id] = enabled
        if hasattr(mod, "set_enabled") and callable(mod.set_enabled):
            mod.set_enabled(enabled)
        try:
            mod.metadata.enabled = enabled
        except Exception:
            pass
        return True

    def list_all(self) -> list[OSINTModule]:
        """Return all registered modules."""
        return list(self._modules.values())

    def list_for_target(self, target_type: TargetType | str) -> list[OSINTModule]:
        """Return all enabled modules supporting the specified target type."""
        target_val = target_type.value if isinstance(target_type, TargetType) else target_type
        return [
            m
            for m in self._modules.values()
            if self.is_enabled(m.metadata.id) and m.supports(target_val)
        ]

    def clear(self) -> None:
        """Clear all registered modules."""
        self._modules.clear()
        self._enabled_overrides.clear()

    @staticmethod
    def get_canonical_source_key(mod: OSINTModule, target_type: str) -> str:
        """Derive the canonical source key for unique platform/endpoint deduplication."""
        if target_type == "username" and hasattr(mod, "platform_definition"):
            defn = getattr(mod, "platform_definition", {})
            url = defn.get("url_pattern") or defn.get("uri_check") or defn.get("base_url") or ""
            if url:
                import re
                import urllib.parse

                domain = urllib.parse.urlsplit(
                    url.replace("{username}", "u").replace("{}", "u")
                ).netloc.lower()
                domain = re.sub(r"^(www|m|api|mobile|syndication)\.", "", domain)
                domain = re.sub(r"^u\.", "", domain)
                if domain:
                    return f"username:{domain}"
        return f"{target_type}:{mod.metadata.id}"

    def get_canonical_source_counts(self) -> dict[str, int]:
        """Return the count of unique canonical sources/platforms for each target type."""
        canonical_keys: dict[str, set[str]] = {}
        for mod in self._modules.values():
            if not self.is_enabled(mod.metadata.id):
                continue
            for t in mod.metadata.supported_targets:
                key = self.get_canonical_source_key(mod, t.value)
                canonical_keys.setdefault(t.value, set()).add(key)
        return {target: len(keys) for target, keys in canonical_keys.items()}

    def list_canonical_for_target(self, target_type: TargetType | str) -> list[OSINTModule]:
        """Return unique canonical modules for the given target, prioritizing native and high-reliability adapters."""
        target_val = target_type.value if isinstance(target_type, TargetType) else target_type
        mods = self.list_for_target(target_val)

        def _priority(m: OSINTModule) -> int:
            engine = ""
            if hasattr(m, "get_originating_engine"):
                engine = m.get_originating_engine()
            elif hasattr(m, "originating_engine"):
                engine = getattr(m, "originating_engine", "")
            if "native" in engine:
                return 5
            if "whatsmyname" in engine:
                return 4
            if "sherlock" in engine:
                return 3
            if "maigret" in engine:
                return 2
            if "gosearch" in engine:
                return 1
            return 0

        selected_by_key: dict[str, OSINTModule] = {}
        for m in sorted(mods, key=_priority, reverse=True):
            key = self.get_canonical_source_key(m, target_val)
            if key not in selected_by_key:
                selected_by_key[key] = m
        return list(selected_by_key.values())

    def load_plugins_from_directory(self, directory_path: str) -> list[OSINTModule]:
        """Scan directory and register external plugins dynamically."""
        from opentrace.core.plugin_loader import PluginLoader

        loader = PluginLoader(registry=self)
        return loader.load_plugins_from_directory(directory_path)


_default_registry: ModuleRegistry | None = None


def get_default_registry() -> ModuleRegistry:
    """Return the populated default registry containing all verified modules."""
    global _default_registry
    if _default_registry is None:
        reg = ModuleRegistry()

        # ------------------------------------------------------------------
        # USERNAME ADAPTERS (Core & Extended)
        # ------------------------------------------------------------------
        # Core Developer
        reg.register(GitHubUsernameModule())
        reg.register(GitLeakUsernameModule())
        reg.register(GitLabUsernameModule())
        reg.register(BitbucketUsernameModule())
        reg.register(DockerHubUsernameModule())
        reg.register(PyPIUsernameModule())
        reg.register(NpmUsernameModule())
        reg.register(HuggingFaceUsernameModule())
        reg.register(DevToUsernameModule())

        # Extended Developer
        reg.register(CodebergUsernameModule())
        reg.register(HashnodeUsernameModule())
        reg.register(KaggleUsernameModule())
        reg.register(ReplitUsernameModule())
        reg.register(SourceForgeUsernameModule())
        reg.register(PackagistUsernameModule())
        reg.register(RubyGemsUsernameModule())
        reg.register(CratesIoUsernameModule())
        reg.register(StackExchangeUsernameModule())

        # Core Social
        reg.register(MastodonUsernameModule())
        reg.register(BlueskyUsernameModule())
        reg.register(RedditUsernameModule())
        reg.register(KeybaseUsernameModule())
        reg.register(MemoryLOLUsernameModule())
        reg.register(ProtonMailUsernameModule())
        reg.register(GitHubGistsUsernameModule())

        # Extended Social, Creator, & Publishing
        reg.register(MediumUsernameModule())
        reg.register(SubstackUsernameModule())
        reg.register(TumblrUsernameModule())
        reg.register(DisqusUsernameModule())
        reg.register(ProductHuntUsernameModule())
        reg.register(DevpostUsernameModule())
        reg.register(AboutMeUsernameModule())
        reg.register(LinktreeUsernameModule())
        reg.register(BuyMeACoffeeUsernameModule())
        reg.register(PatreonUsernameModule())
        reg.register(PinterestUsernameModule())
        reg.register(FlickrUsernameModule())
        reg.register(VimeoUsernameModule())
        reg.register(SoundCloudUsernameModule())
        reg.register(BandcampUsernameModule())
        reg.register(BehanceUsernameModule())
        reg.register(DribbbleUsernameModule())

        # Core Gaming & Community
        reg.register(ChessComUsernameModule())
        reg.register(LichessUsernameModule())
        reg.register(HackerNewsUsernameModule())
        reg.register(WikipediaUserModule())

        # Extended Gaming, Security, & Competitive
        reg.register(SteamUsernameModule())
        reg.register(TwitchUsernameModule())
        reg.register(GoodreadsUsernameModule())
        reg.register(LetterboxdUsernameModule())
        reg.register(LastFmUsernameModule())
        reg.register(StravaUsernameModule())
        reg.register(DuolingoUsernameModule())
        reg.register(TryHackMeUsernameModule())
        reg.register(LeetCodeUsernameModule())
        reg.register(CodeforcesUsernameModule())
        reg.register(TelegramUsernameModule())

        # Sherlock Developer Platforms (MIT)
        reg.register(HackerRankUsernameModule())
        reg.register(CodewarsUsernameModule())
        reg.register(CodecademyUsernameModule())
        reg.register(GeeksforGeeksUsernameModule())
        reg.register(TopcoderUsernameModule())
        reg.register(WakatimeUsernameModule())
        reg.register(HackTheBoxUsernameModule())
        reg.register(BugcrowdUsernameModule())
        reg.register(LaunchpadUsernameModule())
        reg.register(AsciinemaUsernameModule())
        reg.register(AnkiWebUsernameModule())
        reg.register(FreeCodeCampUsernameModule())
        reg.register(CoderwallUsernameModule())
        reg.register(LobstersUsernameModule())
        reg.register(ScratchUsernameModule())
        reg.register(ExercismUsernameModule())
        reg.register(WeblateUsernameModule())
        reg.register(GiteaUsernameModule())
        reg.register(SourceHutUsernameModule())
        reg.register(PastebinUsernameModule())

        # Sherlock Creative, Audio & Media Platforms (MIT)
        reg.register(DeviantArtUsernameModule())
        reg.register(ArtStationUsernameModule())
        reg.register(FiveHundredPxUsernameModule())
        reg.register(MixcloudUsernameModule())
        reg.register(AudiomackUsernameModule())
        reg.register(ReverbNationUsernameModule())
        reg.register(FreesoundUsernameModule())
        reg.register(SmugMugUsernameModule())
        reg.register(PixivUsernameModule())
        reg.register(WattpadUsernameModule())
        reg.register(ArchiveOrgUsernameModule())
        reg.register(ItchIoUsernameModule())
        reg.register(AudioboomUsernameModule())
        reg.register(InstructablesUsernameModule())
        reg.register(BandcampFansUsernameModule())
        reg.register(TraktUsernameModule())
        reg.register(MyAnimeListUsernameModule())
        reg.register(AniListUsernameModule())
        reg.register(BoardGameGeekUsernameModule())
        reg.register(ChessgamesUsernameModule())

        # Sherlock Community, Forums & Gaming Platforms (MIT)
        reg.register(QuoraUsernameModule())
        reg.register(DiscourseMetaUsernameModule())
        reg.register(FDroidForumUsernameModule())
        reg.register(BitwardenForumUsernameModule())
        reg.register(SpeedrunUsernameModule())
        reg.register(RobloxUsernameModule())
        reg.register(OsuUsernameModule())
        reg.register(NameMCUsernameModule())
        reg.register(KongregateUsernameModule())
        reg.register(NewgroundsUsernameModule())
        reg.register(WikiquoteUsernameModule())
        reg.register(WiktionaryUsernameModule())
        reg.register(WikivoyageUsernameModule())
        reg.register(WordPressUsernameModule())
        reg.register(BloggerUsernameModule())
        reg.register(LiveJournalUsernameModule())
        reg.register(TelegraphUsernameModule())
        reg.register(VeroUsernameModule())
        reg.register(GravatarProfileUsernameModule())
        reg.register(OpenSeaUsernameModule())
        reg.register(TrelloUsernameModule())
        reg.register(SpigotMCUsernameModule())
        reg.register(NexusModsUsernameModule())
        reg.register(ScratchForumUsernameModule())
        reg.register(SpeedrunWRUsernameModule())
        for _uname_exp_mod in get_username_expansion_modules():
            reg.register(_uname_exp_mod)

        # ------------------------------------------------------------------
        # EMAIL ADAPTERS (Core & Extended)
        # ------------------------------------------------------------------
        reg.register(EmailSyntaxModule())
        reg.register(EmailDNSModule())
        reg.register(DisposableEmailModule())
        reg.register(GravatarEmailModule())
        reg.register(EmailSecurityModule())
        reg.register(HaveIBeenPwnedEmailModule())
        reg.register(XposedOrNotEmailModule())
        reg.register(GitHubCommitsEmailModule())
        reg.register(PgpKeyserverEmailModule())
        reg.register(CrossrefAuthorEmailModule())
        reg.register(HunterVerifierEmailModule())
        reg.register(EmailRDAPDomainModule())
        reg.register(EmailSecurityTxtModule())
        reg.register(EmailCertificateTransparencyModule())
        reg.register(ProtonVerificationEmailModule())
        reg.register(MicrosoftTenantEmailModule())
        reg.register(EmailRegistrationEngineModule())
        reg.register(EmailAliasRelayDetectorModule())
        reg.register(EmailCorporatePatternModule())
        reg.register(EmailGravatarWkdPgpModule())
        for _email_exp_mod in get_email_expansion_modules():
            reg.register(_email_exp_mod)
        for _email_deep_mod in get_email_deep_intel_modules():
            reg.register(_email_deep_mod)

        # ------------------------------------------------------------------
        # PHONE ADAPTERS (Core & Extended)
        # ------------------------------------------------------------------
        reg.register(PhoneNumberingModule())
        reg.register(AuthorizedPhoneLookupModule())
        reg.register(PhoneInternationalModule())
        reg.register(PhoneCarrierPrefixModule())
        reg.register(PhoneHlrLookupModule())
        reg.register(PhoneTimezoneModule())
        reg.register(PhoneValidationRulesModule())
        reg.register(PhoneInfogaFormatsModule())
        reg.register(PhoneLineTypeModule())
        reg.register(PhoneMccMncModule())
        reg.register(PhoneNanpaAllocationModule())
        reg.register(PhoneNationalDestinationCodeModule())
        reg.register(PhoneEmergencyTollFreeModule())
        reg.register(PhoneVoipClecRiskModule())
        reg.register(PhoneNumverifyMetadataModule())
        reg.register(PhoneMessagingCallerIdModule())
        reg.register(PhoneHlrPortingIntelModule())
        reg.register(PhoneMultiFormatDorkPivotModule())
        reg.register(PhonePublicPaymentHintsModule())
        reg.register(PhoneExposureTimelineModule())
        for _phone_exp_mod in get_phone_expansion_modules():
            reg.register(_phone_exp_mod)
        for _phone_deep_mod in get_phone_deep_intel_modules():
            reg.register(_phone_deep_mod)
        for _telecom_byok_mod in get_telecom_byok_modules():
            reg.register(_telecom_byok_mod)

        # ------------------------------------------------------------------
        # PEOPLE & PUBLIC SCHOLAR ADAPTERS (Core & Extended)
        # ------------------------------------------------------------------
        reg.register(WikipediaPersonModule())
        reg.register(DblpAuthorModule())
        reg.register(OpenAlexAuthorModule())
        reg.register(CrossrefAuthorModule())
        reg.register(ArxivAuthorModule())
        reg.register(SearchQueryGeneratorModule())
        reg.register(WikidataEntityModule())
        reg.register(SemanticScholarAuthorModule())
        reg.register(WikipediaFullTextSearchModule())
        reg.register(NameIntelligenceModule())
        reg.register(OrcidPublicModule())
        reg.register(GdeltNewsModule())
        reg.register(PubmedAuthorModule())
        reg.register(OpenLibraryAuthorModule())
        reg.register(ZenodoAuthorModule())
        reg.register(EuropePmcAuthorModule())
        reg.register(HalScienceAuthorModule())
        reg.register(OpenCorporatesOfficerModule())
        reg.register(CompaniesHouseOfficerModule())
        reg.register(SecEdgarOfficerInsiderModule())
        reg.register(GleifLeiEntityOfficerModule())
        for _people_exp_mod in get_people_expansion_modules():
            reg.register(_people_exp_mod)

        # ------------------------------------------------------------------
        # WEB SEARCH & DOMAIN INTEL ADAPTERS
        # ------------------------------------------------------------------
        reg.register(DuckDuckGoInstantModule())
        reg.register(OpenWebSearchModule())
        reg.register(DomainIntelligenceModule())
        reg.register(WaybackCdxModule())
        reg.register(CommonCrawlIndexModule())
        reg.register(SecEdgarCompanyModule())
        reg.register(WebRdapDomainModule())
        reg.register(WebSecurityHeadersModule())
        reg.register(WebDnsRecordModule())
        reg.register(WebDnssecValidatorModule())
        reg.register(WebCrtShCertificateModule())
        reg.register(WebUrlscanIntelligenceModule())
        reg.register(WebPdfMetadataModule())
        reg.register(WebAnalyticsFaviconModule())
        reg.register(WebHackerTargetDnsModule())
        reg.register(WebAlienVaultOtxModule())
        reg.register(WebSecurityTxtModule())
        reg.register(WebRobotsSitemapModule())
        reg.register(WebTlsProtocolAuditModule())
        reg.register(PassiveDnsOriginModule())
        reg.register(WebDocumentMetadataCrawlerModule())
        reg.register(WebDisclosureFilesModule())
        reg.register(WebCertSanClusterModule())
        reg.register(WebRdapTransferTimelineModule())
        reg.register(WebVerifiedIdentityTagsModule())
        reg.register(WebInfraFingerprintModule())

        # ------------------------------------------------------------------
        # SANCTIONS, RANSOMWARE LEAKS & PUBLIC PASTE INTELLIGENCE
        # ------------------------------------------------------------------
        reg.register(OpenSanctionsModule())
        reg.register(RansomwareLeaksModule())
        reg.register(PublicPasteLeakSearchModule())
        reg.register(InfoStealerBreachMetadataModule())
        reg.register(CloudSecretExposureModule())

        # ------------------------------------------------------------------
        # IP INFRASTRUCTURE & NETWORK INTELLIGENCE ADAPTERS
        # ------------------------------------------------------------------
        reg.register(IpValidatorBogonModule())
        reg.register(IpRdapAsnModule())
        reg.register(IpRipestatAsnModule())
        reg.register(IpBgpviewAsnModule())
        reg.register(IpReverseDnsPtrModule())
        reg.register(IpGeolocationAsnModule())
        reg.register(IpGreyNoiseCommunityModule())
        reg.register(IpLeakIXInfrastructureModule())
        reg.register(IpShodanInternetDbModule())
        reg.register(IpTorExitNodeModule())

        # ------------------------------------------------------------------
        # WHATSMYNAME CURATED DATASET ADAPTERS
        # ------------------------------------------------------------------
        for wmn_adapter in load_curated_wmn_rules():
            reg.register(wmn_adapter)

        # ------------------------------------------------------------------
        # MAIGRET SITE DEFINITION ADAPTERS (MIT)
        # ------------------------------------------------------------------
        for maigret_adapter in load_maigret_site_adapters():
            reg.register(maigret_adapter)

        # ------------------------------------------------------------------
        # FIVE MANDATORY INTEGRATIONS (Hashtray, Leaker, Blackbird, User-Scanner, MailAccess)
        # ------------------------------------------------------------------
        reg.register(HashtrayGravatarUsernameModule())
        reg.register(LeakerBreachMetadataModule())
        reg.register(MailAccessDiscoveryModule())
        reg.register(TelegramIntelligenceModule())
        for bb_us_adapter in load_blackbird_and_userscanner_adapters():
            reg.register(bb_us_adapter)

        # ------------------------------------------------------------------
        # GOSEARCH EXTERNAL USERNAME ENGINE & SITE ADAPTERS (GPL-3.0)
        # ------------------------------------------------------------------
        reg.register(GoSearchProvider())
        for gs_adapter in load_gosearch_site_adapters():
            reg.register(gs_adapter)

        # ------------------------------------------------------------------
        # UNIFIED SHERLOCK SITE DATABASE ENGINE (MIT, 481 sites in 1 engine)
        # ------------------------------------------------------------------
        reg.register(SherlockEngineModule())

        # ------------------------------------------------------------------
        # UNIFIED MAIGRET SITE DATABASE ENGINE (MIT, 16k+ sites in 1 engine)
        # ------------------------------------------------------------------
        reg.register(MaigretEngineModule())
        for _major_soc_mod in get_major_social_indexed_modules():
            reg.register(_major_soc_mod)
        reg.register(UsernamePermutationModule())
        reg.register(UsernameSocialGraphModule())
        reg.register(UsernameForumArchivePivotModule())
        reg.register(UsernameLinkInBioExtractorModule())
        reg.register(UsernameImmutableIdModule())

        # ------------------------------------------------------------------
        # MULTI-TARGET EXPANSION PACK V2 (14 VERIFIED PUBLIC-API MODULES)
        # ------------------------------------------------------------------
        for _v2_mod in get_multi_target_expansion_v2_modules():
            reg.register(_v2_mod)

        # Load persisted analyst-defined no-code custom OSINT sources
        try:
            from opentrace.core.custom_sources import (
                DynamicCustomSourceModule,
                list_custom_sources,
            )

            for custom_spec in list_custom_sources():
                reg.upsert(DynamicCustomSourceModule(custom_spec))
                reg.set_enabled(custom_spec.id, custom_spec.enabled)
        except Exception as exc:
            logger.warning("Failed to load custom OSINT sources: %s", exc)

        _default_registry = reg
    return _default_registry
