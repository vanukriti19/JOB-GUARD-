"""
Phase 6 Step 2 — Modular External Intelligence Service.

Integrates:
1. Google Safe Browsing API v4 (threatMatches:find)
2. VirusTotal API v3 (URL reputation & submission)
3. RDAP Domain Registration Intelligence (domain creation date, age & expiry checks)

All outbound HTTP requests strictly reuse Phase 6 Step 1 SSRF defenses
(PinnedIPNetworkBackend, SafeURLHTTPTransport, URL validation, per-hop redirect
validation, strict timeouts, and bounded response reads). Provider API keys stay
strictly in backend headers and are never placed in query URLs, logs, or responses.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Callable
from datetime import datetime, timezone
import json
import re
import time
from typing import Any

from urllib.parse import urljoin

import anyio
import httpx
from publicsuffixlist import PublicSuffixList
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.core.config import Settings
from app.core.logging_utils import get_bureau_logger
from app.core.security import sanitize_untrusted_text
from app.core.url_safety import (
    DEFAULT_MAX_REDIRECTS,
    REDIRECT_STATUS_CODES,
    ResolverFunc,
    SafeURLHTTPTransport,
    TcpConnectorFunc,
    URLSafetyError,
    _validate_domain_name,
    create_safe_async_client,
    is_sensitive_query_param,
    read_bounded_response,
    resolve_and_validate_host,
    sanitize_url_for_lookup,
    sanitize_url_path_segments,
    validate_host_or_ip,
    validate_url_syntax,
)
from app.schemas.analysis import (
    EvidenceItem,
    ExternalVerificationStatus,
    InvestigationReport,
    RdapProviderResult,
    SafeBrowsingProviderResult,
    UrlInspectionItem,
    Verdict,
    VerdictKey,
    VerificationState,
    VirusTotalProviderResult,
)
from app.services.rule_engine import FREE_WEBMAIL_DOMAINS

logger = get_bureau_logger("jobguard.external_intel")

GOOGLE_SAFE_BROWSING_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VIRUSTOTAL_URLS_ENDPOINT = "https://www.virustotal.com/api/v3/urls"
VIRUSTOTAL_ANALYSES_ENDPOINT = "https://www.virustotal.com/api/v3/analyses"

MAX_URLS_PER_ANALYSIS = 2
MAX_DOMAINS_PER_ANALYSIS = 2
MAX_THREAT_TYPES_RECORDED = 10
GSB_MAX_THREAT_ENTRIES = 500

_RAW_URL_CANDIDATE_RE = re.compile(
    r"(?:https?://|(?:file|ftp|gopher|javascript)://)[^\s<>\"'`]+",
    re.IGNORECASE,
)
_EMAIL_ADDR_RE = re.compile(r"[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})")
_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*)?$")
_HEX_SECRET_RE = re.compile(r"^[0-9a-fA-F]{20,}$")
_OPAQUE_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/_=-]{24,}$")
_VT_ANALYSIS_ID_RE = re.compile(r"^[A-Za-z0-9._=-]{1,256}$")

# Thread-safe maintained Mozilla Public Suffix List parsers (after __init__).
_PSL_ICANN = PublicSuffixList(only_icann=True)
_PSL_ALL = PublicSuffixList(only_icann=False)

_SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "token",
        "accesstoken",
        "idtoken",
        "refreshtoken",
        "authtoken",
        "resettoken",
        "verificationtoken",
        "verifytoken",
        "securitytoken",
        "logintoken",
        "invitetoken",
        "auth",
        "authcode",
        "apikey",
        "key",
        "secret",
        "clientsecret",
        "password",
        "passwd",
        "pwd",
        "pin",
        "otp",
        "code",
        "session",
        "sessionid",
        "sid",
        "jsessionid",
        "phpsessid",
        "jwt",
        "bearer",
        "sig",
        "signature",
        "hmac",
        "nonce",
        "state",
        "csrf",
        "xsrf",
        "csrftoken",
        "xsrftoken",
        "ticket",
        "magic",
        "invite",
        "invitecode",
        "reset",
        "verify",
        "email",
        "mail",
        "user",
        "username",
        "userid",
        "applicant",
        "applicantid",
        "candidate",
        "candidateid",
        "phone",
        "mobile",
        "ssn",
        "dob",
        "aadhaar",
        "pan",
        "passport",
        "mceid",
        "fbclid",
        "gclid",
        "msclkid",
        "yclid",
        "trk",
        "trackingid",
        "uid",
        "sas",
        "se",
        "sp",
        "sr",
        "sv",
        "credential",
        "privatekey",
    }
)

_SENSITIVE_QUERY_KEY_PREFIXES: tuple[str, ...] = (
    "utm_",
    "x-amz-",
    "x-goog-",
    "mc_",
)

_GENERIC_PLATFORM_DOMAINS: frozenset[str] = frozenset(
    {
        "zoom.us",
        "meet.google.com",
        "google.com",
        "docs.google.com",
        "drive.google.com",
        "forms.gle",
        "microsoft.com",
        "teams.microsoft.com",
        "linkedin.com",
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "t.me",
        "wa.me",
        "calendly.com",
        "github.com",
        "gitlab.com",
        "notion.so",
        "notion.site",
        "typeform.com",
        "airtable.com",
        "dropbox.com",
        "onedrive.live.com",
    }
)


# ---------------------------------------------------------------------------
# Strict Pydantic Models for Untrusted External Provider Responses
# ---------------------------------------------------------------------------


class _GSBMatch(BaseModel):
    model_config = ConfigDict(extra="allow")

    threatType: str = Field(..., min_length=1, max_length=64)
    platformType: str | None = Field(default=None, max_length=64)
    threatEntryType: str | None = Field(default=None, max_length=64)


class _GSBResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    matches: list[_GSBMatch] = Field(default_factory=list, max_length=50)


class _VTStats(BaseModel):
    model_config = ConfigDict(extra="ignore")

    malicious: int = Field(..., ge=0)
    suspicious: int = Field(..., ge=0)
    harmless: int = Field(..., ge=0)
    undetected: int = Field(..., ge=0)
    timeout: int = Field(default=0, ge=0)


class _VTUrlAttributes(BaseModel):
    model_config = ConfigDict(extra="ignore")

    last_analysis_stats: _VTStats


class _VTUrlData(BaseModel):
    model_config = ConfigDict(extra="ignore")

    type: str = Field(default="url", max_length=40)
    id: str | None = Field(default=None, max_length=256)
    attributes: _VTUrlAttributes


class _VTUrlReportResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    data: _VTUrlData


class _VTSubmitData(BaseModel):
    model_config = ConfigDict(extra="ignore")

    type: str = Field(..., min_length=1, max_length=40)
    id: str = Field(..., min_length=1, max_length=256)


class _VTSubmitResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    data: _VTSubmitData


class _VTAnalysisAttributes(BaseModel):
    model_config = ConfigDict(extra="ignore")

    status: str = Field(..., min_length=1, max_length=40)
    stats: _VTStats | None = None


class _VTAnalysisData(BaseModel):
    model_config = ConfigDict(extra="ignore")

    type: str = Field(default="analysis", max_length=40)
    attributes: _VTAnalysisAttributes


class _VTAnalysisResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    data: _VTAnalysisData


class _RdapEvent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    eventAction: str = Field(..., min_length=1, max_length=64)
    eventDate: str = Field(..., min_length=1, max_length=64)


class _RdapResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    objectClassName: str | None = Field(default=None, max_length=40)
    ldhName: str | None = Field(default=None, max_length=255)
    status: list[str] = Field(default_factory=list, max_length=25)
    events: list[_RdapEvent] = Field(default_factory=list, max_length=50)


# ---------------------------------------------------------------------------
# Pure Helpers (Identifier Encoding, Target Extraction, Date Parsing)
# ---------------------------------------------------------------------------


def encode_virustotal_url_id(normalized_url: str) -> str:
    """Compute official VirusTotal v3 URL identifier: unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(normalized_url.encode("utf-8")).decode("ascii").rstrip("=")


def _is_sensitive_query_param(key: str, value: str) -> bool:
    """Detect auth tokens, signatures, PII emails, and tracking parameters in URL queries."""
    return is_sensitive_query_param(key, value)


def _sanitize_path_segments(path: str) -> tuple[str, bool]:
    """Scrub embedded emails, JWTs, or opaque token strings inside URL paths."""
    return sanitize_url_path_segments(path)


def sanitize_url_for_external_lookup(
    normalized_url: str,
    *,
    strip_all_query_params: bool = False,
) -> tuple[str, bool]:
    """
    Remove/redact credentials, PII, tokens, and tracking secrets before external lookup.

    - strip_all_query_params=True (used for Google Safe Browsing & non-retained storage):
      drops all query parameters while preserving origin and sanitized path.
    - strip_all_query_params=False (used for VirusTotal): drops sensitive query keys/values
      and scrubs sensitive path segments while preserving safe routing parameters (e.g. ?role=intern).
    """
    return sanitize_url_for_lookup(
        normalized_url,
        strip_all_query_params=strip_all_query_params,
    )


def is_shared_hosting_or_platform(hostname: str) -> bool:
    """
    Identify multi-tenant hosting/conferencing/shortener domains so they do not mask
    an employer or phishing domain during RDAP target selection.
    """
    try:
        ascii_host, ip_obj = validate_host_or_ip(hostname)
    except URLSafetyError:
        return False

    if ip_obj is not None:
        return False

    icann_priv = _PSL_ICANN.privatesuffix(ascii_host)
    all_pub = _PSL_ALL.publicsuffix(ascii_host)
    icann_pub = _PSL_ICANN.publicsuffix(ascii_host)

    # Entries listed only under Mozilla PSL's PRIVATE DOMAINS section (e.g., github.io, vercel.app)
    if all_pub and icann_pub and all_pub != icann_pub:
        return True

    if ascii_host in _GENERIC_PLATFORM_DOMAINS or (icann_priv and icann_priv in _GENERIC_PLATFORM_DOMAINS):
        return True

    return False


def extract_registrable_domain(hostname: str) -> str | None:
    """
    Validate hostname and reduce subdomains to an ICANN registrable RDAP lookup domain
    using the maintained Mozilla Public Suffix List (`publicsuffixlist`).

    Returns None if the hostname is an IP literal, bare public suffix, or fails domain validation.
    """
    try:
        ascii_host, ip_obj = validate_host_or_ip(hostname)
    except URLSafetyError:
        return None

    if ip_obj is not None:
        return None

    candidate = _PSL_ICANN.privatesuffix(ascii_host)
    if not candidate:
        return None

    try:
        return _validate_domain_name(candidate)
    except URLSafetyError:
        return None


def _parse_iso_utc_datetime(raw_date: str) -> datetime | None:
    """Parse an untrusted ISO-8601 timestamp string into timezone-aware UTC datetime."""
    cleaned = sanitize_untrusted_text(raw_date, max_length=64)
    if not cleaned:
        return None
    normalized = f"{cleaned[:-1]}+00:00" if cleaned.endswith("Z") else cleaned
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _strip_trailing_sentence_punctuation(candidate: str) -> str:
    cleaned = candidate.rstrip(".,;>")
    while cleaned.endswith(")") and cleaned.count(")") > cleaned.count("("):
        cleaned = cleaned[:-1].rstrip(".,;>")
    while cleaned.endswith("]") and cleaned.count("]") > cleaned.count("["):
        cleaned = cleaned[:-1].rstrip(".,;>")
    return cleaned


def extract_investigation_plan(
    submission_fields: dict[str, str | None],
) -> tuple[list[str], list[str], int]:
    """
    Extract safe public URLs and prioritized RDAP registrable domains.

    Domain prioritization ensures relevant recruiter/employer domains (from contact emails or
    dedicated landing URLs) are never overlooked due to preceding meeting/form/shared links.
    Never exposes email local-parts.
    """
    valid_urls: list[str] = []
    seen_urls: set[str] = set()
    blocked_urls_count = 0

    non_platform_url_domains: list[str] = []
    fallback_platform_domains: list[str] = []
    explicit_contact_domains: list[str] = []
    body_email_domains: list[str] = []

    url_search_fields = (
        submission_fields.get("content"),
        submission_fields.get("recruiter_contact"),
        submission_fields.get("title"),
        submission_fields.get("subject"),
        submission_fields.get("sender_handle"),
    )
    for text in url_search_fields:
        if not text:
            continue
        for match in _RAW_URL_CANDIDATE_RE.finditer(text):
            raw_candidate = _strip_trailing_sentence_punctuation(match.group(0))
            try:
                validated = validate_url_syntax(raw_candidate)
            except URLSafetyError:
                blocked_urls_count += 1
                continue

            if validated.normalized_url not in seen_urls:
                seen_urls.add(validated.normalized_url)
                valid_urls.append(validated.normalized_url)

            if not validated.is_ip_literal:
                reg = extract_registrable_domain(validated.hostname)
                if reg and reg not in FREE_WEBMAIL_DOMAINS:
                    if is_shared_hosting_or_platform(validated.hostname):
                        if reg not in fallback_platform_domains:
                            fallback_platform_domains.append(reg)
                    else:
                        if reg not in non_platform_url_domains:
                            non_platform_url_domains.append(reg)

    explicit_email_sources = (
        submission_fields.get("sender_email"),
        submission_fields.get("reply_to_email"),
        submission_fields.get("recruiter_contact"),
    )
    for text in explicit_email_sources:
        if not text:
            continue
        for match in _EMAIL_ADDR_RE.finditer(text):
            raw_dom = match.group(1).lower().strip(".")
            reg = extract_registrable_domain(raw_dom)
            if reg and reg not in FREE_WEBMAIL_DOMAINS and not is_shared_hosting_or_platform(raw_dom):
                if reg not in explicit_contact_domains:
                    explicit_contact_domains.append(reg)

    content_text = submission_fields.get("content")
    if content_text:
        for match in _EMAIL_ADDR_RE.finditer(content_text):
            raw_dom = match.group(1).lower().strip(".")
            reg = extract_registrable_domain(raw_dom)
            if reg and reg not in FREE_WEBMAIL_DOMAINS and not is_shared_hosting_or_platform(raw_dom):
                if reg not in body_email_domains:
                    body_email_domains.append(reg)

    # Prioritize dedicated URL & explicit contact domains over body emails and shared platforms.
    ordered_domains: list[str] = []
    for bucket in (
        explicit_contact_domains,
        non_platform_url_domains,
        body_email_domains,
    ):
        for dom in bucket:
            if dom not in ordered_domains:
                ordered_domains.append(dom)

    if not ordered_domains:
        for dom in fallback_platform_domains:
            if dom not in ordered_domains:
                ordered_domains.append(dom)

    return valid_urls, ordered_domains, blocked_urls_count


def extract_investigation_targets(
    submission_fields: dict[str, str | None],
) -> tuple[list[str], str | None, int]:
    """
    Backward-compatible helper returning `(valid_urls, primary_domain, blocked_urls_count)`.
    """
    urls, domains, blocked = extract_investigation_plan(submission_fields)
    return urls, (domains[0] if domains else None), blocked


def extract_explicit_url_plan(
    explicit_urls: list[str],
    submission_fields: dict[str, str | None],
) -> tuple[list[str], list[str], int]:
    """
    Validate all explicitly submitted URLs without count truncation and collect
    prioritized registrable domains across every URL plus context notes.
    """
    valid_urls: list[str] = []
    seen_urls: set[str] = set()
    blocked_urls_count = 0

    non_platform_url_domains: list[str] = []
    fallback_platform_domains: list[str] = []
    explicit_contact_domains: list[str] = []
    body_email_domains: list[str] = []

    for raw_candidate in explicit_urls:
        try:
            validated = validate_url_syntax(raw_candidate)
        except URLSafetyError:
            blocked_urls_count += 1
            continue

        if validated.normalized_url not in seen_urls:
            seen_urls.add(validated.normalized_url)
            valid_urls.append(validated.normalized_url)

        if not validated.is_ip_literal:
            reg = extract_registrable_domain(validated.hostname)
            if reg and reg not in FREE_WEBMAIL_DOMAINS:
                if is_shared_hosting_or_platform(validated.hostname):
                    if reg not in fallback_platform_domains:
                        fallback_platform_domains.append(reg)
                else:
                    if reg not in non_platform_url_domains:
                        non_platform_url_domains.append(reg)

    # Also extract corporate domains from explicit email headers (e.g., .eml) and notes/title.
    for field_key in ("sender_email", "reply_to_email", "return_path"):
        text = submission_fields.get(field_key)
        if not text:
            continue
        for match in _EMAIL_ADDR_RE.finditer(text):
            raw_dom = match.group(1).lower().strip(".")
            reg = extract_registrable_domain(raw_dom)
            if reg and reg not in FREE_WEBMAIL_DOMAINS and not is_shared_hosting_or_platform(raw_dom):
                if reg not in explicit_contact_domains:
                    explicit_contact_domains.append(reg)

    for field_key in ("title", "content", "context_notes"):
        text = submission_fields.get(field_key)
        if not text:
            continue
        for match in _EMAIL_ADDR_RE.finditer(text):
            raw_dom = match.group(1).lower().strip(".")
            reg = extract_registrable_domain(raw_dom)
            if reg and reg not in FREE_WEBMAIL_DOMAINS and not is_shared_hosting_or_platform(raw_dom):
                if reg not in body_email_domains:
                    body_email_domains.append(reg)

    ordered_domains: list[str] = []
    for bucket in (
        non_platform_url_domains,
        explicit_contact_domains,
        body_email_domains,
        fallback_platform_domains,
    ):
        for dom in bucket:
            if dom not in ordered_domains:
                ordered_domains.append(dom)

    return valid_urls, ordered_domains, blocked_urls_count


def _parse_retry_after_seconds(headers: httpx.Headers) -> int:
    raw = headers.get("retry-after")
    if not raw:
        return 60
    try:
        seconds = int(float(raw.strip()))
    except ValueError:
        return 60
    return max(1, min(300, seconds))


# ---------------------------------------------------------------------------
# Main External Intelligence Service
# ---------------------------------------------------------------------------


class VirusTotalCooldownTracker:
    """Thread/async-safe cooldown state for honoring VirusTotal 429 Retry-After limits."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._cooldown_until: float = 0.0

    async def in_cooldown(self) -> bool:
        async with self._lock:
            return time.monotonic() < self._cooldown_until

    async def trigger(self, seconds: int) -> None:
        async with self._lock:
            self._cooldown_until = max(self._cooldown_until, time.monotonic() + max(1, seconds))

    def reset(self) -> None:
        self._cooldown_until = 0.0


SHARED_VT_COOLDOWN = VirusTotalCooldownTracker()


class ExternalIntelligenceService:
    """
    Coordinates Google Safe Browsing, VirusTotal, and RDAP checks behind Step 1 SSRF defenses.

    All provider lookups are independent, fail closed to `unavailable`, never leak API keys,
    and treat provider payloads strictly as untrusted data.
    """

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: ResolverFunc | None = None,
        tcp_connector: TcpConnectorFunc | None = None,
        now_fn: Callable[[], datetime] | None = None,
        vt_cooldown: VirusTotalCooldownTracker | None = None,
    ) -> None:
        self.settings = settings
        self._transport = transport
        self._resolver = resolver
        self._tcp_connector = tcp_connector
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self._vt_cooldown = vt_cooldown if vt_cooldown is not None else VirusTotalCooldownTracker()

    async def _safe_provider_request(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        form_data: dict[str, str] | None = None,
        allow_https_redirects: bool = False,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
    ) -> tuple[int, httpx.Headers, bytes]:
        """
        Execute an outbound HTTPS provider request through Step 1 SafeURLHTTPTransport.

        Redirects are forbidden on keyed API calls so credentials are never forwarded;
        RDAP allows HTTPS-only redirects where every hop is independently DNS/SSRF validated.
        """
        initial = validate_url_syntax(url)
        if initial.scheme != "https":
            raise URLSafetyError("External intelligence providers must use HTTPS.")

        timeout_sec = float(self.settings.EXTERNAL_INTEL_TIMEOUT_SECONDS)
        max_bytes = int(self.settings.EXTERNAL_INTEL_MAX_RESPONSE_BYTES)
        allowed_redirects = max(0, min(5, max_redirects)) if allow_https_redirects else 0

        current_url = initial.normalized_url
        visited: set[str] = {current_url}

        async with create_safe_async_client(
            transport=self._transport,
            resolver=self._resolver,
            tcp_connector=self._tcp_connector,
            connect_timeout_seconds=timeout_sec,
            read_timeout_seconds=timeout_sec,
            dns_timeout_seconds=timeout_sec,
        ) as client:
            with anyio.fail_after(timeout_sec):
                redirects_followed = 0
                while True:
                    hop = validate_url_syntax(current_url)
                    if hop.scheme != "https":
                        raise URLSafetyError("Provider redirect downgraded away from HTTPS.")

                    if self._transport is not None and not isinstance(
                        self._transport, SafeURLHTTPTransport
                    ):
                        if self._resolver is not None or not hop.is_ip_literal:
                            await resolve_and_validate_host(
                                hop.hostname,
                                hop.port,
                                resolver=self._resolver,
                                dns_timeout_seconds=timeout_sec,
                            )

                    request = client.build_request(
                        method=method,
                        url=hop.normalized_url,
                        headers=headers,
                        json=json_body if redirects_followed == 0 else None,
                        data=form_data if redirects_followed == 0 else None,
                    )
                    response = await client.send(request, stream=True)
                    try:
                        if response.status_code in REDIRECT_STATUS_CODES:
                            if not allow_https_redirects:
                                raise httpx.HTTPError("Unexpected redirect from keyed provider API.")
                            location = response.headers.get("location")
                            if not location or not location.strip():
                                raise URLSafetyError("Redirect response omitted Location header.")
                            if redirects_followed >= allowed_redirects:
                                raise URLSafetyError("Maximum RDAP redirect limit exceeded.")

                            next_url = urljoin(hop.normalized_url, location.strip())
                            next_validated = validate_url_syntax(next_url)
                            if next_validated.scheme != "https":
                                raise URLSafetyError("RDAP redirect must remain HTTPS.")
                            if next_validated.normalized_url in visited:
                                raise URLSafetyError("RDAP redirect loop detected.")

                            visited.add(next_validated.normalized_url)
                            current_url = next_validated.normalized_url
                            redirects_followed += 1
                            continue

                        body_bytes, _ = await read_bounded_response(response, max_bytes)
                        return response.status_code, response.headers, body_bytes
                    finally:
                        await response.aclose()

    # -----------------------------------------------------------------------
    # 1. Google Safe Browsing API v4
    # -----------------------------------------------------------------------

    async def check_google_safe_browsing(
        self,
        urls: list[str],
        *,
        max_urls: int = MAX_URLS_PER_ANALYSIS,
    ) -> SafeBrowsingProviderResult:
        api_key = self.settings.GOOGLE_SAFE_BROWSING_API_KEY.strip()
        if not api_key:
            return SafeBrowsingProviderResult(
                status=VerificationState.UNAVAILABLE,
                reason="missing_api_key",
                summary="Google Safe Browsing API key is not configured on the backend.",
            )

        if not urls:
            return SafeBrowsingProviderResult(
                status=VerificationState.NOT_APPLICABLE,
                reason="no_public_urls",
                summary="No public URLs in submission to verify with Google Safe Browsing.",
            )

        validated_urls: list[str] = []
        redacted_count = 0
        url_cap = max(1, min(max_urls, GSB_MAX_THREAT_ENTRIES))
        for u in urls[:url_cap]:
            try:
                # Minimize Google Safe Browsing payload: transmit origin + sanitized path only,
                # omitting all query parameters and sensitive path tokens.
                minimized_url, was_redacted = sanitize_url_for_external_lookup(
                    u,
                    strip_all_query_params=True,
                )
                if minimized_url not in validated_urls:
                    validated_urls.append(minimized_url)
                if was_redacted:
                    redacted_count += 1
            except URLSafetyError:
                continue

        if not validated_urls:
            return SafeBrowsingProviderResult(
                status=VerificationState.NOT_APPLICABLE,
                reason="no_valid_public_urls",
                summary="Submitted URLs failed safety pre-checks and were not queried externally.",
            )

        payload = {
            "client": {"clientId": "jobguard-bureau", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": u} for u in validated_urls],
            },
        }
        headers = {
            "X-Goog-Api-Key": api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

        try:
            status_code, _resp_headers, body_bytes = await self._safe_provider_request(
                method="POST",
                url=GOOGLE_SAFE_BROWSING_ENDPOINT,
                headers=headers,
                json_body=payload,
                allow_https_redirects=False,
            )
        except (TimeoutError, httpx.TimeoutException):
            logger.warning("external_intel_gsb status=unavailable reason=timeout")
            return SafeBrowsingProviderResult(
                status=VerificationState.UNAVAILABLE,
                checked_urls=validated_urls,
                redacted_urls_count=redacted_count,
                reason="timeout",
                summary="Google Safe Browsing lookup timed out.",
            )
        except (URLSafetyError, httpx.HTTPError) as exc:
            logger.warning(
                "external_intel_gsb status=unavailable reason=transport_error type=%s",
                type(exc).__name__,
            )
            return SafeBrowsingProviderResult(
                status=VerificationState.UNAVAILABLE,
                checked_urls=validated_urls,
                redacted_urls_count=redacted_count,
                reason="network_error",
                summary="Google Safe Browsing could not be reached securely.",
            )

        if status_code == 429:
            logger.warning("external_intel_gsb status=unavailable reason=quota_exceeded")
            return SafeBrowsingProviderResult(
                status=VerificationState.UNAVAILABLE,
                checked_urls=validated_urls,
                redacted_urls_count=redacted_count,
                reason="quota_exceeded",
                summary="Google Safe Browsing quota or rate limit was exceeded.",
            )
        if status_code != 200:
            logger.warning("external_intel_gsb status=unavailable reason=http_%d", status_code)
            return SafeBrowsingProviderResult(
                status=VerificationState.UNAVAILABLE,
                checked_urls=validated_urls,
                redacted_urls_count=redacted_count,
                reason=f"http_{status_code}",
                summary=f"Google Safe Browsing returned an unavailable status (HTTP {status_code}).",
            )

        try:
            decoded = json.loads(body_bytes.decode("utf-8", errors="strict"))
            if not isinstance(decoded, dict):
                raise ValueError("GSB payload is not a JSON object.")
            parsed = _GSBResponse.model_validate(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, ValueError):
            logger.warning("external_intel_gsb status=unavailable reason=invalid_response")
            return SafeBrowsingProviderResult(
                status=VerificationState.UNAVAILABLE,
                checked_urls=validated_urls,
                redacted_urls_count=redacted_count,
                reason="invalid_response",
                summary="Google Safe Browsing returned an invalid or unexpected response format.",
            )

        if parsed.matches:
            threat_types: list[str] = []
            for m in parsed.matches:
                cleaned_type = sanitize_untrusted_text(m.threatType, max_length=64)
                if cleaned_type and cleaned_type not in threat_types:
                    threat_types.append(cleaned_type)
                    if len(threat_types) >= MAX_THREAT_TYPES_RECORDED:
                        break
            return SafeBrowsingProviderResult(
                status=VerificationState.VERIFIED_MALICIOUS,
                checked_urls=validated_urls,
                redacted_urls_count=redacted_count,
                threat_types=threat_types,
                matches_count=len(parsed.matches),
                reason="threat_match",
                summary=(
                    f"Google Safe Browsing flagged threat(s): {', '.join(threat_types)}."
                    if threat_types
                    else "Google Safe Browsing reported one or more threat matches."
                ),
            )

        redaction_note = (
            " (query parameters stripped before check)" if redacted_count > 0 else ""
        )
        return SafeBrowsingProviderResult(
            status=VerificationState.VERIFIED_SAFE,
            checked_urls=validated_urls,
            redacted_urls_count=redacted_count,
            matches_count=0,
            reason="no_matches",
            summary=(
                f"Google Safe Browsing found no listed threats across "
                f"{len(validated_urls)} URL(s){redaction_note}."
            ),
        )

    # -----------------------------------------------------------------------
    # 2. VirusTotal API v3
    # -----------------------------------------------------------------------

    async def _check_single_url_virustotal(
        self,
        sanitized_url: str,
        api_key: str,
        *,
        allow_submission: bool = False,
    ) -> tuple[VerificationState, str, _VTStats | None, bool, str | None, str]:
        """
        Query VirusTotal report for one sanitized URL.

        Never submits an unindexed URL (`POST /api/v3/urls`) on 404 unless explicit
        user consent (`allow_submission=True`) has been provided.
        """
        url_id = encode_virustotal_url_id(sanitized_url)
        headers = {
            "x-apikey": api_key,
            "Accept": "application/json",
        }

        try:
            status_code, resp_headers, body_bytes = await self._safe_provider_request(
                method="GET",
                url=f"{VIRUSTOTAL_URLS_ENDPOINT}/{url_id}",
                headers=headers,
                allow_https_redirects=False,
            )
        except (TimeoutError, httpx.TimeoutException):
            return VerificationState.UNAVAILABLE, url_id, None, False, "timeout", "VirusTotal lookup timed out."
        except (URLSafetyError, httpx.HTTPError):
            return (
                VerificationState.UNAVAILABLE,
                url_id,
                None,
                False,
                "network_error",
                "VirusTotal API request failed safely.",
            )

        if status_code == 429:
            retry_sec = _parse_retry_after_seconds(resp_headers)
            await self._vt_cooldown.trigger(retry_sec)
            return (
                VerificationState.UNAVAILABLE,
                url_id,
                None,
                False,
                "rate_limited",
                "VirusTotal API rate limit reached; try again later.",
            )

        if status_code == 404:
            if not allow_submission:
                return (
                    VerificationState.UNAVAILABLE,
                    url_id,
                    None,
                    False,
                    "not_indexed_no_consent",
                    "URL is not indexed in VirusTotal; automatic submission skipped without explicit user consent.",
                )

            # Submit unindexed public URL only when user explicitly consented.
            try:
                sub_code, sub_headers, sub_body = await self._safe_provider_request(
                    method="POST",
                    url=VIRUSTOTAL_URLS_ENDPOINT,
                    headers=headers,
                    form_data={"url": sanitized_url},
                    allow_https_redirects=False,
                )
            except (TimeoutError, httpx.TimeoutException):
                return (
                    VerificationState.UNAVAILABLE,
                    url_id,
                    None,
                    True,
                    "timeout",
                    "VirusTotal submission timed out.",
                )
            except (URLSafetyError, httpx.HTTPError):
                return (
                    VerificationState.UNAVAILABLE,
                    url_id,
                    None,
                    False,
                    "network_error",
                    "VirusTotal submission failed safely.",
                )

            if sub_code == 429:
                retry_sec = _parse_retry_after_seconds(sub_headers)
                await self._vt_cooldown.trigger(retry_sec)
                return (
                    VerificationState.UNAVAILABLE,
                    url_id,
                    None,
                    False,
                    "rate_limited",
                    "VirusTotal API rate limit reached during submission.",
                )

            if sub_code not in (200, 201):
                return (
                    VerificationState.UNAVAILABLE,
                    url_id,
                    None,
                    False,
                    f"submit_http_{sub_code}",
                    f"VirusTotal submission returned HTTP {sub_code}.",
                )

            try:
                sub_json = json.loads(sub_body.decode("utf-8", errors="strict"))
                sub_parsed = _VTSubmitResponse.model_validate(sub_json)
            except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, ValueError):
                return (
                    VerificationState.UNAVAILABLE,
                    url_id,
                    None,
                    False,
                    "invalid_response",
                    "VirusTotal submission returned invalid JSON.",
                )

            raw_id = (sub_parsed.data.id or "").strip()
            if not raw_id or ".." in raw_id or not _VT_ANALYSIS_ID_RE.fullmatch(raw_id):
                return (
                    VerificationState.UNAVAILABLE,
                    url_id,
                    None,
                    False,
                    "invalid_analysis_id",
                    "VirusTotal returned an invalid analysis identifier.",
                )
            analysis_id = raw_id

            # Check analysis status once (no tight loop so free-tier quotas remain respected)
            try:
                ana_code, ana_headers, ana_body = await self._safe_provider_request(
                    method="GET",
                    url=f"{VIRUSTOTAL_ANALYSES_ENDPOINT}/{analysis_id}",
                    headers=headers,
                    allow_https_redirects=False,
                )
            except (TimeoutError, httpx.TimeoutException, URLSafetyError, httpx.HTTPError):
                return (
                    VerificationState.UNAVAILABLE,
                    url_id,
                    None,
                    True,
                    "pending_analysis",
                    "VirusTotal scan submitted and currently pending completion.",
                )

            if ana_code == 429:
                retry_sec = _parse_retry_after_seconds(ana_headers)
                await self._vt_cooldown.trigger(retry_sec)
                return (
                    VerificationState.UNAVAILABLE,
                    url_id,
                    None,
                    True,
                    "pending_rate_limited",
                    "VirusTotal scan queued; follow-up rate limited.",
                )

            if ana_code != 200:
                return (
                    VerificationState.UNAVAILABLE,
                    url_id,
                    None,
                    True,
                    "pending_analysis",
                    "VirusTotal scan submitted and awaiting completion.",
                )

            try:
                ana_json = json.loads(ana_body.decode("utf-8", errors="strict"))
                ana_parsed = _VTAnalysisResponse.model_validate(ana_json)
            except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, ValueError):
                return (
                    VerificationState.UNAVAILABLE,
                    url_id,
                    None,
                    False,
                    "invalid_response",
                    "VirusTotal analysis payload failed validation.",
                )

            if ana_parsed.data.attributes.status.lower() != "completed" or ana_parsed.data.attributes.stats is None:
                return (
                    VerificationState.UNAVAILABLE,
                    url_id,
                    None,
                    True,
                    "pending_analysis",
                    "VirusTotal analysis is queued or in progress; cannot treat as safe.",
                )

            stats = ana_parsed.data.attributes.stats
            return self._classify_vt_stats(url_id, stats)

        if status_code != 200:
            return (
                VerificationState.UNAVAILABLE,
                url_id,
                None,
                False,
                f"http_{status_code}",
                f"VirusTotal returned HTTP {status_code}; treated as unavailable.",
            )

        try:
            decoded = json.loads(body_bytes.decode("utf-8", errors="strict"))
            parsed = _VTUrlReportResponse.model_validate(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, ValueError):
            return (
                VerificationState.UNAVAILABLE,
                url_id,
                None,
                False,
                "invalid_response",
                "VirusTotal returned an invalid URL report format.",
            )

        return self._classify_vt_stats(url_id, parsed.data.attributes.last_analysis_stats)

    @staticmethod
    def _classify_vt_stats(
        url_id: str,
        stats: _VTStats,
    ) -> tuple[VerificationState, str, _VTStats, bool, str, str]:
        total_evaluated = stats.malicious + stats.suspicious + stats.harmless + stats.undetected
        if total_evaluated == 0:
            return (
                VerificationState.UNAVAILABLE,
                url_id,
                stats,
                True,
                "pending_analysis",
                "VirusTotal analysis has zero completed vendor scans.",
            )
        if stats.malicious > 0 or stats.suspicious >= 2:
            return (
                VerificationState.VERIFIED_MALICIOUS,
                url_id,
                stats,
                False,
                "malicious_detections",
                f"VirusTotal flagged malicious/suspicious detections (malicious={stats.malicious}, suspicious={stats.suspicious}).",
            )
        if stats.suspicious == 1:
            return (
                VerificationState.UNAVAILABLE,
                url_id,
                stats,
                False,
                "inconclusive_suspicious",
                "VirusTotal reported 1 suspicious engine verdict; inconclusive, not marked safe.",
            )
        return (
            VerificationState.VERIFIED_SAFE,
            url_id,
            stats,
            False,
            "clean_scans",
            f"VirusTotal vendor scans reported no malicious detections (harmless={stats.harmless}, undetected={stats.undetected}).",
        )

    async def check_virustotal(
        self,
        urls: list[str],
        *,
        allow_submission: bool = False,
        retain_original: bool = False,
        max_urls: int = MAX_URLS_PER_ANALYSIS,
    ) -> VirusTotalProviderResult:
        api_key = self.settings.VIRUSTOTAL_API_KEY.strip()
        if not api_key:
            return VirusTotalProviderResult(
                status=VerificationState.UNAVAILABLE,
                submission_consented=allow_submission,
                reason="missing_api_key",
                summary="VirusTotal API key is not configured on the backend.",
            )

        if not urls:
            return VirusTotalProviderResult(
                status=VerificationState.NOT_APPLICABLE,
                submission_consented=allow_submission,
                reason="no_public_urls",
                summary="No public URLs in submission to verify with VirusTotal.",
            )

        sanitized_urls: list[str] = []
        redacted_count = 0
        vt_cap = max(1, max_urls)
        for u in urls[:vt_cap]:
            try:
                clean_url, was_redacted = sanitize_url_for_external_lookup(
                    u,
                    strip_all_query_params=False,
                )
                if clean_url not in sanitized_urls:
                    sanitized_urls.append(clean_url)
                if was_redacted:
                    redacted_count += 1
            except URLSafetyError:
                continue

        if not sanitized_urls:
            return VirusTotalProviderResult(
                status=VerificationState.NOT_APPLICABLE,
                submission_consented=allow_submission,
                reason="no_valid_public_urls",
                summary="Submitted URLs failed safety pre-checks and were not sent to VirusTotal.",
            )

        storage_safe_urls = [
            sanitize_url_for_external_lookup(u, strip_all_query_params=True)[0]
            for u in sanitized_urls
        ]

        in_cooldown = await self._vt_cooldown.in_cooldown()
        if in_cooldown:
            return VirusTotalProviderResult(
                status=VerificationState.UNAVAILABLE,
                checked_urls=sanitized_urls if retain_original else storage_safe_urls,
                redacted_urls_count=redacted_count,
                url_ids=[encode_virustotal_url_id(u) for u in sanitized_urls] if retain_original else [],
                submission_consented=allow_submission,
                reason="rate_limited",
                summary="VirusTotal lookups are temporarily paused due to recent API rate limiting.",
            )

        url_ids: list[str] = []
        url_states: list[VerificationState] = []
        reasons: list[str] = []
        summaries: list[str] = []
        malicious_total = 0
        suspicious_total = 0
        harmless_total = 0
        undetected_total = 0
        any_pending = False

        for target_url in sanitized_urls:
            state, url_id, stats, pending, reason, summary = await self._check_single_url_virustotal(
                target_url,
                api_key,
                allow_submission=allow_submission,
            )
            url_ids.append(url_id)
            url_states.append(state)
            any_pending = any_pending or pending
            if reason:
                reasons.append(reason)
            if summary:
                summaries.append(summary)
            if stats is not None:
                malicious_total += stats.malicious
                suspicious_total += stats.suspicious
                harmless_total += stats.harmless
                undetected_total += stats.undetected

        if VerificationState.VERIFIED_MALICIOUS in url_states:
            overall_status = VerificationState.VERIFIED_MALICIOUS
        elif VerificationState.UNAVAILABLE in url_states or any_pending:
            overall_status = VerificationState.UNAVAILABLE
        elif all(st == VerificationState.VERIFIED_SAFE for st in url_states):
            overall_status = VerificationState.VERIFIED_SAFE
        else:
            overall_status = VerificationState.UNAVAILABLE

        if overall_status == VerificationState.UNAVAILABLE and reasons:
            logger.warning("external_intel_vt status=unavailable reason=%s", reasons[0])

        return VirusTotalProviderResult(
            status=overall_status,
            checked_urls=sanitized_urls if retain_original else storage_safe_urls,
            redacted_urls_count=redacted_count,
            url_ids=url_ids if retain_original else [],
            malicious_count=malicious_total,
            suspicious_count=suspicious_total,
            harmless_count=harmless_total,
            undetected_count=undetected_total,
            pending_analysis=any_pending,
            submission_consented=allow_submission,
            reason=reasons[0] if reasons else None,
            summary=" ".join(dict.fromkeys(summaries)),
        )

    # -----------------------------------------------------------------------
    # 3. RDAP Domain Registration Intelligence
    # -----------------------------------------------------------------------

    async def check_rdap_domain(self, domain: str | None) -> RdapProviderResult:
        if not domain:
            return RdapProviderResult(
                status=VerificationState.NOT_APPLICABLE,
                reason="no_corporate_domain",
                summary="No non-webmail corporate or link domain extracted for RDAP lookup.",
            )

        registrable = extract_registrable_domain(domain)
        if not registrable:
            return RdapProviderResult(
                status=VerificationState.NOT_APPLICABLE,
                reason="invalid_or_ip_domain",
                summary="Target host is an IP literal or invalid domain for RDAP lookup.",
            )

        base = self.settings.RDAP_BOOTSTRAP_BASE_URL.rstrip("/")
        rdap_url = f"{base}/{registrable}"

        try:
            validate_url_syntax(rdap_url)
        except URLSafetyError:
            return RdapProviderResult(
                status=VerificationState.UNAVAILABLE,
                domain=registrable,
                reason="unsafe_rdap_endpoint",
                summary="Configured RDAP endpoint failed URL safety checks.",
            )

        try:
            status_code, _headers, body_bytes = await self._safe_provider_request(
                method="GET",
                url=rdap_url,
                headers={"Accept": "application/rdap+json, application/json"},
                allow_https_redirects=True,
                max_redirects=3,
            )
        except (TimeoutError, httpx.TimeoutException):
            logger.warning("external_intel_rdap status=unavailable reason=timeout")
            return RdapProviderResult(
                status=VerificationState.UNAVAILABLE,
                domain=registrable,
                reason="timeout",
                summary="RDAP domain registration lookup timed out.",
            )
        except (URLSafetyError, httpx.HTTPError) as exc:
            logger.warning(
                "external_intel_rdap status=unavailable reason=transport_error type=%s",
                type(exc).__name__,
            )
            return RdapProviderResult(
                status=VerificationState.UNAVAILABLE,
                domain=registrable,
                reason="network_or_ssrf_blocked",
                summary="RDAP lookup failed or was blocked by SSRF redirect protections.",
            )

        if status_code == 404:
            return RdapProviderResult(
                status=VerificationState.UNAVAILABLE,
                domain=registrable,
                reason="not_found",
                summary=f"RDAP registry returned 404 for '{registrable}' (unregistered or unavailable).",
            )
        if status_code == 429:
            return RdapProviderResult(
                status=VerificationState.UNAVAILABLE,
                domain=registrable,
                reason="rate_limited",
                summary="RDAP server rate-limited registration queries.",
            )
        if status_code != 200:
            return RdapProviderResult(
                status=VerificationState.UNAVAILABLE,
                domain=registrable,
                reason=f"http_{status_code}",
                summary=f"RDAP server returned HTTP {status_code} for '{registrable}'.",
            )

        try:
            decoded = json.loads(body_bytes.decode("utf-8", errors="strict"))
            if not isinstance(decoded, dict):
                raise ValueError("RDAP response must be a JSON object.")
            parsed = _RdapResponse.model_validate(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, ValueError):
            logger.warning("external_intel_rdap status=unavailable reason=invalid_response")
            return RdapProviderResult(
                status=VerificationState.UNAVAILABLE,
                domain=registrable,
                reason="invalid_response",
                summary="RDAP server returned malformed or invalid JSON data.",
            )

        if parsed.objectClassName and parsed.objectClassName.lower() != "domain":
            return RdapProviderResult(
                status=VerificationState.UNAVAILABLE,
                domain=registrable,
                reason="invalid_object_class",
                summary="RDAP response did not represent a domain registration record.",
            )

        created_dt: datetime | None = None
        expires_dt: datetime | None = None
        for ev in parsed.events:
            action = ev.eventAction.strip().lower()
            if action == "registration" and created_dt is None:
                created_dt = _parse_iso_utc_datetime(ev.eventDate)
            elif action == "expiration" and expires_dt is None:
                expires_dt = _parse_iso_utc_datetime(ev.eventDate)

        now_utc = self._now_fn()
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        else:
            now_utc = now_utc.astimezone(timezone.utc)

        if created_dt is not None and created_dt > now_utc:
            # Future creation dates indicate untrusted or corrupted registration telemetry
            created_dt = None

        status_flags = [
            sanitize_untrusted_text(s, max_length=64)
            for s in parsed.status[:15]
            if sanitize_untrusted_text(s, max_length=64)
        ]

        warnings: list[str] = []
        is_expired = expires_dt is not None and expires_dt < now_utc
        if is_expired and expires_dt is not None:
            warnings.append(
                f"Domain registration for '{registrable}' appears expired ({expires_dt.date().isoformat()})."
            )

        has_critical_rdap_flag = any(
            flag.lower() in {"serverhold", "clienthold", "pendingdelete", "redemptionperiod"}
            for flag in status_flags
        )
        if has_critical_rdap_flag:
            warnings.append(
                f"RDAP status includes hold or pending-deletion flags: {', '.join(status_flags[:5])}."
            )

        if created_dt is None:
            return RdapProviderResult(
                status=VerificationState.UNAVAILABLE,
                domain=registrable,
                rdap_status_flags=status_flags,
                creation_date=None,
                expiration_date=expires_dt.isoformat() if expires_dt else None,
                domain_age_days=None,
                newly_registered=False,
                expired=is_expired,
                warnings=warnings,
                reason="missing_creation_date",
                summary=f"RDAP record found for '{registrable}', but creation date was unavailable.",
            )

        age_days = max(0, (now_utc - created_dt).days)
        warning_days = int(self.settings.RDAP_NEW_DOMAIN_WARNING_DAYS)
        newly_registered = age_days < warning_days
        if newly_registered:
            warnings.append(
                f"Domain '{registrable}' was registered {age_days} day(s) ago (warning signal only; verify official ownership independently)."
            )

        # Established non-expired registration without holds -> verified_safe for continuity only;
        # newly registered / expired / held domains stay unavailable (caution, not proof of fraud).
        if is_expired or newly_registered or has_critical_rdap_flag:
            rdap_state = VerificationState.UNAVAILABLE
            if is_expired:
                reason = "expired_domain"
            elif has_critical_rdap_flag:
                reason = "critical_rdap_status_flag"
            else:
                reason = "newly_registered_warning"
            summary = " ".join(warnings)
        else:
            rdap_state = VerificationState.VERIFIED_SAFE
            reason = "established_domain"
            summary = (
                f"Domain '{registrable}' registered on {created_dt.date().isoformat()} "
                f"({age_days} days old); age alone does not prove employer authenticity."
            )

        return RdapProviderResult(
            status=rdap_state,
            domain=registrable,
            checked_domains=[registrable],
            rdap_status_flags=status_flags,
            creation_date=created_dt.isoformat(),
            expiration_date=expires_dt.isoformat() if expires_dt else None,
            domain_age_days=age_days,
            newly_registered=newly_registered,
            expired=is_expired,
            warnings=warnings,
            reason=reason,
            summary=summary,
        )

    async def check_rdap_domains(self, domains: list[str]) -> RdapProviderResult:
        """
        Inspect up to MAX_DOMAINS_PER_ANALYSIS prioritized domains with RDAP.

        Surfaces warnings if ANY evaluated domain is newly registered, expired, or held, and
        never returns verified_safe unless all evaluated domains pass continuity checks.
        """
        cleaned_domains: list[str] = []
        for dom in domains[:MAX_DOMAINS_PER_ANALYSIS]:
            reg = extract_registrable_domain(dom)
            if reg and reg not in cleaned_domains:
                cleaned_domains.append(reg)

        if not cleaned_domains:
            return RdapProviderResult(
                status=VerificationState.NOT_APPLICABLE,
                reason="no_corporate_domain",
                summary="No non-webmail corporate or link domain extracted for RDAP lookup.",
            )

        if len(cleaned_domains) == 1:
            return await self.check_rdap_domain(cleaned_domains[0])

        results = await asyncio.gather(*(self.check_rdap_domain(d) for d in cleaned_domains))
        all_warnings: list[str] = []
        all_flags: list[str] = []
        summaries: list[str] = []

        for res in results:
            for w in res.warnings:
                if w not in all_warnings:
                    all_warnings.append(w)
            for f in res.rdap_status_flags:
                if f not in all_flags:
                    all_flags.append(f)
            if res.summary and res.summary not in summaries:
                summaries.append(res.summary)

        def _priority_rank(res: RdapProviderResult) -> tuple[int, int]:
            # Rank warnings/risk signals first so recent/expired recruiter domains are prominent.
            if res.expired:
                return (5, 0)
            if any(w for w in res.warnings):
                return (4, -(res.domain_age_days or 0))
            if res.newly_registered:
                return (3, -(res.domain_age_days or 0))
            if res.status == VerificationState.UNAVAILABLE:
                return (2, 0)
            if res.status == VerificationState.VERIFIED_SAFE:
                return (1, 0)
            return (0, 0)

        primary = max(results, key=_priority_rank)
        if any(r.status != VerificationState.VERIFIED_SAFE for r in results) or all_warnings:
            combined_status = VerificationState.UNAVAILABLE
        else:
            combined_status = VerificationState.VERIFIED_SAFE

        return RdapProviderResult(
            status=combined_status,
            domain=primary.domain,
            checked_domains=cleaned_domains,
            rdap_status_flags=all_flags[:15],
            creation_date=primary.creation_date,
            expiration_date=primary.expiration_date,
            domain_age_days=primary.domain_age_days,
            newly_registered=any(r.newly_registered for r in results),
            expired=any(r.expired for r in results),
            warnings=all_warnings,
            reason=primary.reason,
            summary=" ".join(summaries),
        )

    # -----------------------------------------------------------------------
    # Orchestrator
    # -----------------------------------------------------------------------

    async def analyze(
        self,
        *,
        submission_fields: dict[str, str | None],
        allow_virustotal_submission: bool = False,
        retain_original: bool = False,
        explicit_urls: list[str] | None = None,
    ) -> ExternalVerificationStatus:
        """
        Run all three external intelligence checks independently without failing the pipeline.
        """
        is_explicit_url_mode = explicit_urls is not None
        if is_explicit_url_mode:
            target_urls, all_domains, blocked_count = extract_explicit_url_plan(
                explicit_urls or [],
                submission_fields,
            )
            rdap_target_domains = all_domains[:MAX_DOMAINS_PER_ANALYSIS]
            gsb_limit = GSB_MAX_THREAT_ENTRIES
        else:
            target_urls, all_domains, blocked_count = extract_investigation_plan(
                submission_fields
            )
            rdap_target_domains = all_domains[:MAX_DOMAINS_PER_ANALYSIS]
            gsb_limit = MAX_URLS_PER_ANALYSIS

        gsb_task = self.check_google_safe_browsing(target_urls, max_urls=gsb_limit)
        vt_task = self.check_virustotal(
            target_urls,
            allow_submission=allow_virustotal_submission,
            retain_original=retain_original,
            max_urls=MAX_URLS_PER_ANALYSIS,
        )
        rdap_task = self.check_rdap_domains(rdap_target_domains)

        gsb_res, vt_res, rdap_res = await asyncio.gather(
            gsb_task,
            vt_task,
            rdap_task,
            return_exceptions=True,
        )

        if isinstance(gsb_res, Exception):
            logger.warning("external_intel_gsb_unhandled type=%s", type(gsb_res).__name__)
            gsb_res = SafeBrowsingProviderResult(
                status=VerificationState.UNAVAILABLE,
                reason="unexpected_error",
                summary="Google Safe Browsing check failed unexpectedly; treated as unavailable.",
            )

        if isinstance(vt_res, Exception):
            logger.warning("external_intel_vt_unhandled type=%s", type(vt_res).__name__)
            vt_res = VirusTotalProviderResult(
                status=VerificationState.UNAVAILABLE,
                submission_consented=allow_virustotal_submission,
                reason="unexpected_error",
                summary="VirusTotal check failed unexpectedly; treated as unavailable.",
            )

        if isinstance(rdap_res, Exception):
            logger.warning("external_intel_rdap_unhandled type=%s", type(rdap_res).__name__)
            rdap_res = RdapProviderResult(
                status=VerificationState.UNAVAILABLE,
                domain=rdap_target_domains[0] if rdap_target_domains else None,
                checked_domains=rdap_target_domains,
                reason="unexpected_error",
                summary="RDAP lookup failed unexpectedly; treated as unavailable.",
            )

        partial_notes: list[str] = []
        if len(target_urls) > gsb_limit and gsb_res.reason not in (
            "missing_api_key",
            "no_public_urls",
            "no_valid_public_urls",
        ):
            skipped_gsb = len(target_urls) - len(gsb_res.checked_urls)
            if skipped_gsb > 0:
                partial_notes.append(
                    f"Google Safe Browsing checked {len(gsb_res.checked_urls)} of {len(target_urls)} URL(s); "
                    f"{skipped_gsb} URL(s) exceeded provider batch limit and were not checked."
                )
                if gsb_res.status == VerificationState.VERIFIED_SAFE:
                    gsb_res = gsb_res.model_copy(
                        update={
                            "status": VerificationState.UNAVAILABLE,
                            "reason": "partial_coverage",
                            "summary": partial_notes[-1],
                        }
                    )

        if len(target_urls) > MAX_URLS_PER_ANALYSIS:
            checked_vt_count = len(vt_res.checked_urls)
            if vt_res.reason not in ("missing_api_key", "no_public_urls", "no_valid_public_urls"):
                skipped_vt = max(0, len(target_urls) - checked_vt_count)
                if skipped_vt > 0:
                    vt_msg = (
                        f"VirusTotal lookup limit checked {checked_vt_count} of {len(target_urls)} URL(s); "
                        f"{skipped_vt} remaining URL(s) were not checked externally."
                    )
                    partial_notes.append(vt_msg)
                    if vt_res.status == VerificationState.VERIFIED_SAFE:
                        vt_res = vt_res.model_copy(
                            update={
                                "status": VerificationState.UNAVAILABLE,
                                "reason": "partial_rate_limit_coverage",
                                "summary": f"{vt_res.summary} {vt_msg}".strip(),
                            }
                        )

        if len(all_domains) > MAX_DOMAINS_PER_ANALYSIS:
            checked_dom_count = len(rdap_res.checked_domains)
            if len(all_domains) > checked_dom_count and rdap_res.reason != "no_corporate_domain":
                skipped_doms = len(all_domains) - checked_dom_count
                rdap_msg = (
                    f"RDAP lookup checked {checked_dom_count} of {len(all_domains)} unique domain(s); "
                    f"{skipped_doms} domain(s) were not queried."
                )
                partial_notes.append(rdap_msg)
                if rdap_res.status == VerificationState.VERIFIED_SAFE:
                    rdap_res = rdap_res.model_copy(
                        update={
                            "status": VerificationState.UNAVAILABLE,
                            "reason": "partial_domain_coverage",
                            "summary": f"{rdap_res.summary} {rdap_msg}".strip(),
                        }
                    )

        notes: list[str] = []
        if blocked_count > 0:
            notes.append(
                f"Blocked {blocked_count} unsafe or non-public URL(s) from external lookups."
            )
        for detail in (gsb_res.summary, vt_res.summary, rdap_res.summary, *partial_notes):
            if detail and detail not in notes:
                notes.append(detail)

        if retain_original:
            stored_urls = [
                sanitize_url_for_external_lookup(u, strip_all_query_params=False)[0]
                for u in target_urls
            ]
        else:
            stored_urls = [
                sanitize_url_for_external_lookup(u, strip_all_query_params=True)[0]
                for u in target_urls
            ]

        gsb_valid_run = gsb_res.status in (
            VerificationState.VERIFIED_SAFE,
            VerificationState.VERIFIED_MALICIOUS,
        ) or gsb_res.reason == "partial_coverage"
        gsb_checked_set = set(gsb_res.checked_urls) if gsb_valid_run else set()

        vt_valid_run = vt_res.status in (
            VerificationState.VERIFIED_SAFE,
            VerificationState.VERIFIED_MALICIOUS,
        ) or vt_res.reason == "partial_rate_limit_coverage"
        vt_checked_set: set[str] = set()
        if vt_valid_run:
            for checked_u in vt_res.checked_urls:
                try:
                    vt_checked_set.add(
                        sanitize_url_for_external_lookup(checked_u, strip_all_query_params=True)[0]
                    )
                except URLSafetyError:
                    vt_checked_set.add(checked_u)

        unchecked_urls: list[str] = []
        for idx, raw_u in enumerate(target_urls):
            try:
                lookup_key = sanitize_url_for_external_lookup(
                    raw_u,
                    strip_all_query_params=True,
                )[0]
            except URLSafetyError:
                lookup_key = raw_u
            if not (lookup_key in gsb_checked_set and lookup_key in vt_checked_set):
                disp_u = stored_urls[idx]
                if disp_u not in unchecked_urls:
                    unchecked_urls.append(disp_u)

        return ExternalVerificationStatus(
            google_safe_browsing=gsb_res.status,
            virustotal=vt_res.status,
            whois_rdap=rdap_res.status,
            notes=notes,
            checked_urls=stored_urls,
            checked_domain=rdap_res.domain or (rdap_target_domains[0] if rdap_target_domains else None),
            blocked_urls_count=blocked_count,
            submitted_urls_count=len(explicit_urls) if is_explicit_url_mode else len(target_urls),
            unchecked_urls=unchecked_urls,
            safe_browsing_result=gsb_res,
            virustotal_result=vt_res,
            rdap_result=rdap_res,
        )


def reconcile_url_inspections(
    external_status: ExternalVerificationStatus,
    inspections: list[UrlInspectionItem],
) -> ExternalVerificationStatus:
    """Attach per-URL inspection telemetry and truthful external-provider coverage flags."""
    if not inspections:
        return external_status

    gsb_res = external_status.safe_browsing_result
    gsb_valid_run = gsb_res is not None and (
        gsb_res.status in (VerificationState.VERIFIED_SAFE, VerificationState.VERIFIED_MALICIOUS)
        or gsb_res.reason == "partial_coverage"
    )
    gsb_urls = set(gsb_res.checked_urls) if (gsb_res and gsb_valid_run) else set()

    vt_res = external_status.virustotal_result
    vt_valid_run = vt_res is not None and (
        vt_res.status in (VerificationState.VERIFIED_SAFE, VerificationState.VERIFIED_MALICIOUS)
        or vt_res.reason == "partial_rate_limit_coverage"
    )
    vt_urls: set[str] = set()
    if vt_res and vt_valid_run:
        for checked_u in vt_res.checked_urls:
            try:
                vt_urls.add(sanitize_url_for_external_lookup(checked_u, strip_all_query_params=True)[0])
            except URLSafetyError:
                vt_urls.add(checked_u)

    rdap_res = external_status.rdap_result
    rdap_domains: set[str] = set()
    if rdap_res and (
        rdap_res.status == VerificationState.VERIFIED_SAFE
        or rdap_res.reason == "partial_domain_coverage"
        or rdap_res.creation_date is not None
        or bool(rdap_res.warnings)
    ):
        rdap_domains = set(rdap_res.checked_domains)

    updated_items: list[UrlInspectionItem] = []
    unchecked_urls: list[str] = []
    runtime_blocked_count = 0
    timed_out_count = 0
    not_fetched_count = 0
    notes = list(external_status.notes)

    for item in inspections:
        if item.local_status == "valid" and item.fetch_status == "blocked":
            runtime_blocked_count += 1
        elif item.local_status == "valid" and item.fetch_status == "timeout":
            timed_out_count += 1
        elif item.local_status == "valid" and item.fetch_status == "not_fetched":
            not_fetched_count += 1

        lookup_key = item.url
        if item.local_status == "valid":
            try:
                lookup_key = sanitize_url_for_external_lookup(
                    item.url,
                    strip_all_query_params=True,
                )[0]
            except URLSafetyError:
                lookup_key = item.url

        gsb_checked = item.local_status == "valid" and lookup_key in gsb_urls
        vt_checked = item.local_status == "valid" and lookup_key in vt_urls
        rdap_checked = bool(item.registrable_domain and item.registrable_domain in rdap_domains)

        if item.local_status == "valid" and (
            not (gsb_checked and vt_checked)
            or item.fetch_status in ("timeout", "not_fetched")
        ):
            if item.url not in unchecked_urls:
                unchecked_urls.append(item.url)

        updated_items.append(
            item.model_copy(
                update={
                    "gsb_checked": gsb_checked,
                    "vt_checked": vt_checked,
                    "rdap_checked": rdap_checked,
                }
            )
        )

    if runtime_blocked_count > 0:
        msg = (
            f"Runtime safe-fetch inspector blocked {runtime_blocked_count} URL(s) "
            f"attempting prohibited or unsafe redirects/destinations."
        )
        if msg not in notes:
            notes.append(msg)

    if timed_out_count > 0 or not_fetched_count > 0:
        msg = (
            "Partial live URL inspection coverage: "
            f"{timed_out_count} URL(s) timed out and {not_fetched_count} queued URL(s) "
            "remained unfetched (listed in unchecked URLs)."
        )
        if msg not in notes:
            notes.append(msg)

    return external_status.model_copy(
        update={
            "notes": notes,
            "blocked_urls_count": external_status.blocked_urls_count + runtime_blocked_count,
            "submitted_urls_count": len(updated_items),
            "unchecked_urls": unchecked_urls,
            "url_inspections": updated_items,
        }
    )


def merge_external_intel_into_report(
    report: InvestigationReport,
    external_status: ExternalVerificationStatus,
) -> InvestigationReport:
    """
    Attach Phase 6 Step 2 external verification evidence without overwriting
    Phase 4 deterministic rules or Phase 5 contextual AI results.
    """
    # Keep Phase 4 & 5 exhibits intact, replacing only the Phase 4 "Pending Phase 6" placeholder.
    updated_evidence = [
        ev
        for ev in report.evidence
        if ev.source != "External Verification (Pending Phase 6)"
    ]
    next_exhibit_num = len(updated_evidence) + 1
    updated_evidence.append(
        EvidenceItem(
            exhibit_code=f"EXH-{next_exhibit_num:02d}",
            source="External Verification (Phase 6)",
            summary=(
                f"GSB={external_status.google_safe_browsing.value}, "
                f"VirusTotal={external_status.virustotal.value}, "
                f"RDAP={external_status.whois_rdap.value}"
            ),
            excerpt="; ".join(external_status.notes)[:900] if external_status.notes else None,
        )
    )

    if external_status.url_inspections:
        inspected_count = sum(
            1 for item in external_status.url_inspections if item.fetch_status == "inspected"
        )
        blocked_count = sum(
            1 for item in external_status.url_inspections if item.fetch_status == "blocked"
        )
        unreachable_count = sum(
            1
            for item in external_status.url_inspections
            if item.fetch_status in ("unreachable", "timeout", "response_limit_exceeded")
        )
        summary_lines = [
            f"{item.url} [{item.fetch_status}"
            + (f" HTTP {item.http_status}" if item.http_status else "")
            + (f": {item.page_title}" if item.page_title else "")
            + "]"
            for item in external_status.url_inspections[:10]
        ]
        next_exhibit_num += 1
        updated_evidence.append(
            EvidenceItem(
                exhibit_code=f"EXH-{next_exhibit_num:02d}",
                source="Safe URL Inspector (Phase 6)",
                summary=(
                    f"Inspected {len(external_status.url_inspections)} submitted URL(s): "
                    f"{inspected_count} reachable, {blocked_count} blocked, "
                    f"{unreachable_count} unreachable/timed out."
                ),
                excerpt="; ".join(summary_lines)[:900] if summary_lines else None,
            )
        )

    updated_reasons = list(report.reasons)
    updated_recommendations = list(report.recommendations)
    updated_risk_score = report.risk_score
    updated_verdict = report.verdict
    updated_verdict_key = report.verdict_key

    runtime_ssrf_blocks = [
        item
        for item in external_status.url_inspections
        if item.local_status == "valid" and item.fetch_status == "blocked"
    ]
    for blocked_item in runtime_ssrf_blocks:
        reason = (
            f"[URL-SSRF] Blocked unsafe target or redirect during live inspection of "
            f"{blocked_item.url}: {blocked_item.error_reason or 'prohibited network destination'}."
        )
        if reason not in updated_reasons:
            updated_reasons.append(reason)
    if runtime_ssrf_blocks:
        updated_risk_score = max(updated_risk_score, 75)
        updated_verdict = Verdict.HIGH_RISK
        updated_verdict_key = VerdictKey.FAKE
        ssrf_advice = (
            "Do NOT open links whose redirects or DNS resolution target private, loopback, or internal addresses."
        )
        if ssrf_advice not in updated_recommendations:
            updated_recommendations.append(ssrf_advice)

    malicious_hits: list[str] = []
    if external_status.google_safe_browsing == VerificationState.VERIFIED_MALICIOUS:
        malicious_hits.append(
            external_status.safe_browsing_result.summary
            if external_status.safe_browsing_result
            else "Google Safe Browsing flagged a submitted URL as malicious."
        )
    if external_status.virustotal == VerificationState.VERIFIED_MALICIOUS:
        malicious_hits.append(
            external_status.virustotal_result.summary
            if external_status.virustotal_result
            else "VirusTotal flagged a submitted URL as malicious."
        )

    for hit in malicious_hits:
        reason = f"[EXT-THREAT] {hit}"
        if reason not in updated_reasons:
            updated_reasons.append(reason)

    if malicious_hits:
        updated_risk_score = max(updated_risk_score, 85)
        updated_verdict = Verdict.HIGH_RISK
        updated_verdict_key = VerdictKey.FAKE
        precaution = "Do NOT click links, enter credentials, or submit files to threat-flagged URLs."
        if precaution not in updated_recommendations:
            updated_recommendations.append(precaution)

    if external_status.rdap_result and external_status.rdap_result.warnings:
        for warn in external_status.rdap_result.warnings:
            rdap_note = f"[RDAP-NOTICE] {warn}"
            if rdap_note not in updated_reasons:
                updated_reasons.append(rdap_note)
        rdap_advice = "Verify employer identity independently when domain registration is recent, expired, or held."
        if rdap_advice not in updated_recommendations:
            updated_recommendations.append(rdap_advice)

    return report.model_copy(
        update={
            "risk_score": updated_risk_score,
            "verdict": updated_verdict,
            "verdict_key": updated_verdict_key,
            "reasons": updated_reasons,
            "evidence": updated_evidence,
            "recommendations": updated_recommendations,
            "recommended_precautions": updated_recommendations,
            "external_verification": external_status,
        }
    )
