import asyncio
from datetime import datetime, timedelta, timezone
import json
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from fastapi.testclient import TestClient
import httpx
import pytest

from app.api.routes import analyze as analyze_routes
from app.core.auth import AuthenticatedUser, get_bearer_token, get_current_user
from app.core.config import Settings, get_settings
from app.core.rate_limit import rate_limiter
from app.main import app
from app.schemas.analysis import (
    AIConfidence,
    AIContextualAnalysis,
    AIRiskLevel,
    ExternalVerificationStatus,
    GeminiStructuredResponse,
    JobAnalysisRequest,
    SafeBrowsingProviderResult,
    Verdict,
    VerdictKey,
    VerificationState,
    VirusTotalProviderResult,
)
from app.services.ai_analyzer import GeminiContextualAnalyzer, merge_ai_into_report
from app.services.analysis_store import SupabaseUserAnalysisStore
from app.services.external_intel import (
    ExternalIntelligenceService,
    VirusTotalCooldownTracker,
    encode_virustotal_url_id,
    extract_investigation_plan,
    extract_investigation_targets,
    extract_registrable_domain,
    is_shared_hosting_or_platform,
    merge_external_intel_into_report,
    sanitize_url_for_external_lookup,
)
from app.services.rule_engine import analyze_job_submission
from tests.test_phase6 import MockAsyncNetworkStream


async def _public_resolver(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


def _fixed_now() -> datetime:
    return datetime(2026, 12, 14, 0, 0, 0, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# 1. URL ID encoding, domain extraction, privacy & SSRF filtering
# ---------------------------------------------------------------------------


def test_virustotal_url_id_encoding_and_target_extraction():
    url = "https://careers.example.com/apply?role=intern&track=be"
    expected_id = "aHR0cHM6Ly9jYXJlZXJzLmV4YW1wbGUuY29tL2FwcGx5P3JvbGU9aW50ZXJuJnRyYWNrPWJl"
    encoded = encode_virustotal_url_id(url)
    assert encoded == expected_id
    assert "=" not in encoded

    # Extracts public corporate domain and drops free webmail & SSRF targets
    urls, domain, blocked = extract_investigation_targets(
        {
            "recruiter_contact": "alice.private@gmail.com",
            "content": (
                "Apply at https://jobs.hr.northbridge.co.uk/openings). "
                "Ignore http://127.0.0.1/admin http://169.254.169.254/meta http://\uff10\uff58\uff17\uff46.\uff10\uff58\uff11/."
            ),
        }
    )
    assert urls == ["https://jobs.hr.northbridge.co.uk/openings"]
    assert domain == "northbridge.co.uk"
    assert blocked == 3

    # Email domain fallback strips PII local-part and skips webmail
    urls_email, dom_email, _ = extract_investigation_targets(
        {
            "sender_email": "confidential.person@acme-corp.org",
            "content": "Interview invitation without URLs.",
        }
    )
    assert urls_email == []
    assert dom_email == "acme-corp.org"

    assert extract_registrable_domain("93.184.216.34") is None
    assert extract_registrable_domain("internal.local") is None
    assert extract_registrable_domain("co.uk") is None

    # Maintained Public Suffix List (ICANN + multi-label + private-PSL hosting detection)
    assert extract_registrable_domain("hr.sub.gov.br") == "sub.gov.br"
    assert extract_registrable_domain("careers.acme.co.il") == "acme.co.il"
    assert is_shared_hosting_or_platform("company.github.io") is True
    assert is_shared_hosting_or_platform("portal.vercel.app") is True
    assert is_shared_hosting_or_platform("jobs.hr.northbridge.co.uk") is False

    # Domain prioritization: Zoom/Google Docs/GitHub Pages must NOT hide recruiter corporate domain
    plan_urls, plan_domains, _ = extract_investigation_plan(
        {
            "recruiter_contact": "hr@fresh-recruiter-corp.com",
            "content": (
                "Join call https://zoom.us/j/123456 and read https://company.github.io/role "
                "or apply at https://careers.employer-portal.co.uk/jobs."
            ),
        }
    )
    assert plan_urls[:2] == [
        "https://zoom.us/j/123456",
        "https://company.github.io/role",
    ]
    assert "fresh-recruiter-corp.com" in plan_domains
    assert "zoom.us" not in plan_domains
    assert "github.io" not in plan_domains


def test_url_privacy_and_token_redaction():
    sensitive = (
        "https://careers.example.com/magic/eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.sig123/"
        "applicant@gmail.com/0123456789abcdef0123456789abcdef/senior-engineer-2026"
        "?role=intern&token=SECRET_TOK_1&email=applicant@gmail.com&fbclid=trk123&"
        "X-Amz-Signature=deadbeef&ref=AbCd1234EfGh5678IjKl9012MnOp&id=42"
    )
    vt_clean, vt_redacted = sanitize_url_for_external_lookup(sensitive, strip_all_query_params=False)
    assert vt_redacted is True
    assert "SECRET_TOK_1" not in vt_clean
    assert "applicant@gmail.com" not in vt_clean
    assert "eyJhbGciOi" not in vt_clean
    assert "0123456789abcdef0123456789abcdef" not in vt_clean
    assert "deadbeef" not in vt_clean
    assert "trk123" not in vt_clean
    assert "AbCd1234EfGh5678IjKl9012MnOp" not in vt_clean
    # Safe routing context and human career slug stay intact
    assert "senior-engineer-2026" in vt_clean
    assert "role=intern" in vt_clean
    assert "id=42" in vt_clean

    gsb_clean, gsb_redacted = sanitize_url_for_external_lookup(sensitive, strip_all_query_params=True)
    assert gsb_redacted is True
    assert "?" not in gsb_clean
    assert "role=intern" not in gsb_clean
    assert "senior-engineer-2026" in gsb_clean


# ---------------------------------------------------------------------------
# 2. Google Safe Browsing (safe, malicious, errors, quota, missing key)
# ---------------------------------------------------------------------------


def test_google_safe_browsing_safe_and_malicious(caplog):
    seen_urls: list[str] = []
    seen_threat_entries: list[str] = []

    async def safe_handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        assert "key=" not in str(request.url)
        assert request.headers.get("x-goog-api-key") == "GSB_SECRET_KEY_VALUE"
        body = json.loads(request.content.decode("utf-8"))
        for entry in body["threatInfo"]["threatEntries"]:
            seen_threat_entries.append(entry["url"])
        return httpx.Response(200, json={})

    async def malicious_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "matches": [
                    {
                        "threatType": "SOCIAL_ENGINEERING",
                        "platformType": "ANY_PLATFORM",
                        "threatEntryType": "URL",
                    }
                ]
            },
        )

    settings = Settings(GOOGLE_SAFE_BROWSING_API_KEY="GSB_SECRET_KEY_VALUE")

    async def run():
        svc_safe = ExternalIntelligenceService(
            settings,
            transport=httpx.MockTransport(safe_handler),
            resolver=_public_resolver,
        )
        res_safe = await svc_safe.check_google_safe_browsing(
            ["https://careers.example.com/apply?token=PRIVATE_TOKEN&email=user@gmail.com"]
        )

        svc_mal = ExternalIntelligenceService(
            settings,
            transport=httpx.MockTransport(malicious_handler),
            resolver=_public_resolver,
        )
        res_mal = await svc_mal.check_google_safe_browsing(["https://phish.example.org/login"])
        return res_safe, res_mal

    with caplog.at_level(logging.WARNING, logger="jobguard.external_intel"):
        res_safe, res_mal = asyncio.run(run())

    assert res_safe.status == VerificationState.VERIFIED_SAFE
    assert res_safe.matches_count == 0
    assert res_safe.redacted_urls_count == 1
    assert seen_threat_entries == ["https://careers.example.com/apply"]
    assert "PRIVATE_TOKEN" not in json.dumps(res_safe.model_dump())
    assert seen_urls == ["https://safebrowsing.googleapis.com/v4/threatMatches:find"]
    assert "GSB_SECRET_KEY_VALUE" not in json.dumps(res_safe.model_dump())

    assert res_mal.status == VerificationState.VERIFIED_MALICIOUS
    assert res_mal.threat_types == ["SOCIAL_ENGINEERING"]
    assert res_mal.matches_count == 1
    assert "GSB_SECRET_KEY_VALUE" not in "\n".join(r.getMessage() for r in caplog.records)


# ---------------------------------------------------------------------------
# 3. VirusTotal (safe, malicious, pending, 1 suspicious, rate limits)
# ---------------------------------------------------------------------------


def test_virustotal_safe_malicious_pending_and_inconclusive():
    target = "https://careers.example.com/offer"
    expected_vt_id = encode_virustotal_url_id(target)
    requested_paths: list[str] = []

    async def vt_safe_handler(request: httpx.Request) -> httpx.Response:
        requested_paths.append(request.url.path)
        assert request.headers.get("x-apikey") == "VT_SECRET_TEST_KEY"
        if request.url.path == f"/api/v3/urls/{expected_vt_id}":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "type": "url",
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 0,
                                "suspicious": 0,
                                "harmless": 62,
                                "undetected": 14,
                            }
                        },
                    }
                },
            )
        return httpx.Response(404)

    async def vt_malicious_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": {
                    "type": "url",
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 4,
                            "suspicious": 1,
                            "harmless": 40,
                            "undetected": 20,
                        }
                    },
                }
            },
        )

    async def vt_pending_handler(request: httpx.Request) -> httpx.Response:
        requested_paths.append(request.url.path)
        if request.method == "GET" and request.url.path.startswith("/api/v3/urls/"):
            return httpx.Response(404)
        if request.method == "POST" and request.url.path == "/api/v3/urls":
            return httpx.Response(200, json={"data": {"type": "analysis", "id": "ana-pending-1"}})
        if request.method == "GET" and request.url.path == "/api/v3/analyses/ana-pending-1":
            return httpx.Response(
                200, json={"data": {"type": "analysis", "attributes": {"status": "queued"}}}
            )
        return httpx.Response(500)

    async def vt_one_suspicious_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": {
                    "type": "url",
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 0,
                            "suspicious": 1,
                            "harmless": 50,
                            "undetected": 15,
                        }
                    },
                }
            },
        )

    settings = Settings(VIRUSTOTAL_API_KEY="VT_SECRET_TEST_KEY")

    async def run():
        r_safe = await ExternalIntelligenceService(
            settings, transport=httpx.MockTransport(vt_safe_handler), resolver=_public_resolver
        ).check_virustotal([target])

        r_mal = await ExternalIntelligenceService(
            settings, transport=httpx.MockTransport(vt_malicious_handler), resolver=_public_resolver
        ).check_virustotal([target])

        r_no_consent = await ExternalIntelligenceService(
            settings, transport=httpx.MockTransport(vt_pending_handler), resolver=_public_resolver
        ).check_virustotal([target])  # Default allow_submission=False must NOT POST on 404

        r_pend = await ExternalIntelligenceService(
            settings, transport=httpx.MockTransport(vt_pending_handler), resolver=_public_resolver
        ).check_virustotal([target], allow_submission=True)

        r_susp = await ExternalIntelligenceService(
            settings,
            transport=httpx.MockTransport(vt_one_suspicious_handler),
            resolver=_public_resolver,
        ).check_virustotal([target])

        return r_safe, r_mal, r_no_consent, r_pend, r_susp

    r_safe, r_mal, r_no_consent, r_pend, r_susp = asyncio.run(run())

    assert r_safe.status == VerificationState.VERIFIED_SAFE
    assert r_safe.harmless_count == 62
    assert f"/api/v3/urls/{expected_vt_id}" in requested_paths

    assert r_mal.status == VerificationState.VERIFIED_MALICIOUS
    assert r_mal.malicious_count == 4

    assert r_no_consent.status == VerificationState.UNAVAILABLE
    assert r_no_consent.reason == "not_indexed_no_consent"
    assert r_no_consent.submission_consented is False
    assert r_no_consent.pending_analysis is False

    assert r_pend.status == VerificationState.UNAVAILABLE
    assert r_pend.pending_analysis is True
    assert r_pend.submission_consented is True
    assert "/api/v3/urls" in requested_paths

    # 1 suspicious engine must never collapse to verified_safe
    assert r_susp.status == VerificationState.UNAVAILABLE
    assert r_susp.suspicious_count == 1


@pytest.mark.parametrize(
    "bad_analysis_id",
    [
        "../../users/me",
        "abc/def",
        "abc\\def",
        "ana-1?full=true",
        "ana-1#fragment",
        "bad..id",
        "id with spaces",
    ],
)
def test_virustotal_rejects_invalid_analysis_ids(bad_analysis_id: str):
    target = "https://careers.example.com/offer"
    requested_paths: list[str] = []

    async def vt_bad_id_handler(request: httpx.Request) -> httpx.Response:
        requested_paths.append(f"{request.method} {request.url.path}")
        if request.method == "GET" and request.url.path.startswith("/api/v3/urls/"):
            return httpx.Response(404)
        if request.method == "POST" and request.url.path == "/api/v3/urls":
            return httpx.Response(200, json={"data": {"type": "analysis", "id": bad_analysis_id}})
        raise AssertionError(f"Forbidden follow-up request attempted: {request.method} {request.url}")

    settings = Settings(VIRUSTOTAL_API_KEY="VT_SECRET_TEST_KEY")
    svc = ExternalIntelligenceService(
        settings, transport=httpx.MockTransport(vt_bad_id_handler), resolver=_public_resolver
    )
    res = asyncio.run(svc.check_virustotal([target], allow_submission=True))

    assert res.status == VerificationState.UNAVAILABLE
    assert res.reason == "invalid_analysis_id"
    assert not any("/api/v3/analyses/" in p for p in requested_paths)


# ---------------------------------------------------------------------------
# 4. Missing keys, rate limits, timeouts, invalid payloads & no website fetch
# ---------------------------------------------------------------------------


def test_missing_keys_and_not_applicable_statuses():
    no_keys = Settings(GOOGLE_SAFE_BROWSING_API_KEY="", VIRUSTOTAL_API_KEY="")
    with_keys = Settings(GOOGLE_SAFE_BROWSING_API_KEY="gsb-k", VIRUSTOTAL_API_KEY="vt-k")

    async def rdap_only_handler(request: httpx.Request) -> httpx.Response:
        if "rdap.org" in request.url.host:
            return httpx.Response(
                200,
                json={
                    "objectClassName": "domain",
                    "events": [
                        {
                            "eventAction": "registration",
                            "eventDate": (_fixed_now() - timedelta(days=500)).isoformat(),
                        }
                    ],
                },
            )
        raise AssertionError(f"Keyed provider {request.url.host} must not be called without API key.")

    async def unexpected_transport(_request: httpx.Request) -> httpx.Response:
        raise AssertionError("Transport must not be called when no public URLs or corporate domains exist.")

    async def run():
        res_missing = await ExternalIntelligenceService(
            no_keys,
            transport=httpx.MockTransport(rdap_only_handler),
            resolver=_public_resolver,
            now_fn=_fixed_now,
        ).analyze(submission_fields={"content": "Apply at https://careers.example.com/apply"})

        res_no_targets = await ExternalIntelligenceService(
            with_keys, transport=httpx.MockTransport(unexpected_transport), resolver=_public_resolver
        ).analyze(
            submission_fields={
                "recruiter_contact": "hr@gmail.com",
                "content": "Plain text job listing with no links.",
            }
        )
        return res_missing, res_no_targets

    res_missing, res_no_targets = asyncio.run(run())

    assert res_missing.google_safe_browsing == VerificationState.UNAVAILABLE
    assert res_missing.virustotal == VerificationState.UNAVAILABLE
    assert res_missing.whois_rdap == VerificationState.VERIFIED_SAFE  # RDAP runs without API key

    assert res_no_targets.google_safe_browsing == VerificationState.NOT_APPLICABLE
    assert res_no_targets.virustotal == VerificationState.NOT_APPLICABLE
    assert res_no_targets.whois_rdap == VerificationState.NOT_APPLICABLE


def test_rate_limits_timeouts_and_invalid_provider_responses(caplog):
    vt_calls = 0

    async def rate_limit_handler(request: httpx.Request) -> httpx.Response:
        nonlocal vt_calls
        if "virustotal.com" in request.url.host:
            vt_calls += 1
            return httpx.Response(429, headers={"Retry-After": "120"})
        return httpx.Response(429)

    async def bad_payload_handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if "safebrowsing" in host:
            return httpx.Response(200, json={"unexpected_field": True, "matches": "invalid"})
        if "virustotal" in host:
            return httpx.Response(200, content=b"{not-valid-json")
        return httpx.Response(200, json={"objectClassName": "entity", "events": []})

    settings = Settings(
        GOOGLE_SAFE_BROWSING_API_KEY="GSB_DO_NOT_LOG",
        VIRUSTOTAL_API_KEY="VT_DO_NOT_LOG",
        EXTERNAL_INTEL_TIMEOUT_SECONDS=1.0,
    )

    async def run():
        cooldown = VirusTotalCooldownTracker()
        rl_svc = ExternalIntelligenceService(
            settings,
            transport=httpx.MockTransport(rate_limit_handler),
            resolver=_public_resolver,
            vt_cooldown=cooldown,
        )
        rl_1 = await rl_svc.analyze(submission_fields={"content": "https://careers.example.com/1"})
        rl_2 = await rl_svc.check_virustotal(["https://careers.example.com/2"])

        bad_svc = ExternalIntelligenceService(
            settings,
            transport=httpx.MockTransport(bad_payload_handler),
            resolver=_public_resolver,
        )
        bad_res = await bad_svc.analyze(submission_fields={"content": "https://careers.example.com/bad"})
        return rl_1, rl_2, bad_res

    with caplog.at_level(logging.WARNING, logger="jobguard.external_intel"):
        rl_1, rl_2, bad_res = asyncio.run(run())

    # Timeout check using anyio.sleep longer than EXTERNAL_INTEL_TIMEOUT_SECONDS=1.0 via MockAsyncNetworkStream
    async def slow_tcp_connector(host: str, port: int, **_kwargs):
        return MockAsyncNetworkStream(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            peer_addr=(host, port),
            read_delay_seconds=1.5,
        )

    timeout_svc = ExternalIntelligenceService(
        Settings(
            GOOGLE_SAFE_BROWSING_API_KEY="GSB_DO_NOT_LOG",
            VIRUSTOTAL_API_KEY="VT_DO_NOT_LOG",
            EXTERNAL_INTEL_TIMEOUT_SECONDS=1.0,
        ),
        resolver=_public_resolver,
        tcp_connector=slow_tcp_connector,
    )
    timeout_res = asyncio.run(
        timeout_svc.analyze(submission_fields={"content": "https://careers.example.com/slow"})
    )

    assert rl_1.google_safe_browsing == VerificationState.UNAVAILABLE
    assert rl_1.virustotal == VerificationState.UNAVAILABLE
    assert rl_1.whois_rdap == VerificationState.UNAVAILABLE
    assert vt_calls == 1  # Cooldown blocked second VT call after 429
    assert rl_2.status == VerificationState.UNAVAILABLE
    assert rl_2.reason == "rate_limited"

    assert bad_res.google_safe_browsing == VerificationState.UNAVAILABLE
    assert bad_res.virustotal == VerificationState.UNAVAILABLE
    assert bad_res.whois_rdap == VerificationState.UNAVAILABLE

    assert timeout_res.google_safe_browsing == VerificationState.UNAVAILABLE
    assert timeout_res.virustotal == VerificationState.UNAVAILABLE
    assert timeout_res.whois_rdap == VerificationState.UNAVAILABLE

    logs = "\n".join(r.getMessage() for r in caplog.records)
    assert "GSB_DO_NOT_LOG" not in logs
    assert "VT_DO_NOT_LOG" not in logs


# ---------------------------------------------------------------------------
# 5. RDAP creation dates, missing dates, newly registered, expired & SSRF redirects
# ---------------------------------------------------------------------------


def test_rdap_creation_missing_new_and_expired_domains():
    now = _fixed_now()
    established_created = (now - timedelta(days=820)).isoformat()
    future_expiry = (now + timedelta(days=300)).isoformat()
    recent_created = (now - timedelta(days=12)).isoformat()
    past_expiry = (now - timedelta(days=15)).isoformat()

    async def established_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "objectClassName": "domain",
                "ldhName": "established.example.com",
                "status": ["client transfer prohibited"],
                "events": [
                    {"eventAction": "registration", "eventDate": established_created},
                    {"eventAction": "expiration", "eventDate": future_expiry},
                ],
            },
        )

    async def missing_date_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "objectClassName": "domain",
                "events": [{"eventAction": "last changed", "eventDate": established_created}],
            },
        )

    async def new_domain_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "objectClassName": "domain",
                "events": [
                    {"eventAction": "registration", "eventDate": recent_created},
                    {"eventAction": "expiration", "eventDate": future_expiry},
                ],
            },
        )

    async def expired_domain_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "objectClassName": "domain",
                "events": [
                    {"eventAction": "registration", "eventDate": established_created},
                    {"eventAction": "expiration", "eventDate": past_expiry},
                ],
            },
        )

    settings = Settings(RDAP_NEW_DOMAIN_WARNING_DAYS=90)

    async def run():
        r_est = await ExternalIntelligenceService(
            settings, transport=httpx.MockTransport(established_handler), resolver=_public_resolver, now_fn=_fixed_now
        ).check_rdap_domain("sub.established.example.com")

        r_miss = await ExternalIntelligenceService(
            settings, transport=httpx.MockTransport(missing_date_handler), resolver=_public_resolver, now_fn=_fixed_now
        ).check_rdap_domain("nodate.example.org")

        r_new = await ExternalIntelligenceService(
            settings, transport=httpx.MockTransport(new_domain_handler), resolver=_public_resolver, now_fn=_fixed_now
        ).check_rdap_domain("fresh-hr.example.com")

        r_exp = await ExternalIntelligenceService(
            settings, transport=httpx.MockTransport(expired_domain_handler), resolver=_public_resolver, now_fn=_fixed_now
        ).check_rdap_domain("expired-hr.example.com")
        return r_est, r_miss, r_new, r_exp

    r_est, r_miss, r_new, r_exp = asyncio.run(run())

    assert r_est.status == VerificationState.VERIFIED_SAFE
    assert r_est.domain == "example.com"
    assert r_est.domain_age_days == 820
    assert r_est.newly_registered is False
    assert r_est.expired is False

    assert r_miss.status == VerificationState.UNAVAILABLE
    assert r_miss.reason == "missing_creation_date"
    assert r_miss.domain_age_days is None

    assert r_new.status == VerificationState.UNAVAILABLE
    assert r_new.newly_registered is True
    assert r_new.domain_age_days == 12
    assert r_new.warnings

    assert r_exp.status == VerificationState.UNAVAILABLE
    assert r_exp.expired is True
    assert r_exp.warnings

    # Newly registered domain is treated strictly as a warning signal, NOT proof of fraud!
    legit_report = analyze_job_submission(
        JobAnalysisRequest(
            title="Software Engineer",
            company_name="FreshStartup",
            recruiter_contact="jobs@fresh-hr.example.com",
            content="Includes technical interview and hiring manager panel interview.",
        )
    )
    ext_only_new = ExternalVerificationStatus(
        google_safe_browsing=VerificationState.NOT_APPLICABLE,
        virustotal=VerificationState.NOT_APPLICABLE,
        whois_rdap=r_new.status,
        notes=[r_new.summary],
        checked_domain=r_new.domain,
        rdap_result=r_new,
    )
    merged_new = merge_external_intel_into_report(legit_report, ext_only_new)
    assert merged_new.verdict == Verdict.LIKELY_GENUINE
    assert merged_new.risk_score == legit_report.risk_score
    assert any("[RDAP-NOTICE]" in reason for reason in merged_new.reasons)


def test_rdap_blocks_ssrf_redirects_and_never_visits_submitted_website():
    dialed_hosts: list[str] = []

    async def ssrf_redirect_resolver(host: str, _port: int):
        if host == "rdap.org":
            return ["93.184.216.34"]
        if host == "submitted-site.example.org":
            raise AssertionError("Submitted website must NEVER be resolved or visited directly.")
        raise AssertionError(f"Unexpected resolution: {host}")

    async def ssrf_redirect_connector(host: str, port: int, **_kwargs):
        dialed_hosts.append(host)
        raw = (
            b"HTTP/1.1 302 Found\r\n"
            b"Location: https://127.0.0.1/rdap-secret\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n\r\n"
        )
        return MockAsyncNetworkStream(raw, peer_addr=(host, port))

    settings = Settings(GOOGLE_SAFE_BROWSING_API_KEY="", VIRUSTOTAL_API_KEY="")
    svc = ExternalIntelligenceService(
        settings,
        resolver=ssrf_redirect_resolver,
        tcp_connector=ssrf_redirect_connector,
    )
    res = asyncio.run(svc.analyze(submission_fields={"content": "https://submitted-site.example.org/apply"}))

    assert res.whois_rdap == VerificationState.UNAVAILABLE
    assert res.rdap_result is not None
    assert res.rdap_result.reason == "network_or_ssrf_blocked"
    assert dialed_hosts == ["93.184.216.34"]  # Never dialed 127.0.0.1 or submitted-site.example.org


# ---------------------------------------------------------------------------
# 6. End-to-end API failure isolation, Phase 4/5 preservation & RLS persistence
# ---------------------------------------------------------------------------


def test_api_pipeline_preserves_phase4_and_phase5_and_persists_rls(monkeypatch):
    rate_limiter.reset()
    stored_row: dict | None = None

    class FakeResponse:
        def __init__(self, status_code: int, data):
            self.status_code = status_code
            self._data = data

        def json(self):
            return self._data

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, headers=None, json=None):
            nonlocal stored_row
            assert headers["apikey"] == "anon-public-key"
            assert headers["Authorization"] == "Bearer caller-jwt-phase6"
            if url.endswith("/analyses"):
                stored_row = {
                    **json,
                    "id": "uuid-phase6-row",
                    "created_at": "2026-12-14T00:00:00Z",
                }
                return FakeResponse(201, [stored_row])
            return FakeResponse(201, [])

        async def get(self, url, headers=None, params=None):
            assert headers["Authorization"] == "Bearer caller-jwt-phase6"
            assert params["user_id"] == "eq.user-p6-1"
            if url.endswith("/analyses"):
                return FakeResponse(200, [stored_row] if stored_row else [])
            return FakeResponse(200, [])

    # Mock Gemini Phase 5 analyzer
    ai_parsed = GeminiStructuredResponse(
        contextual_assessment="Phase 5 contextual assessment preserved cleanly.",
        suspicious_patterns=["Asks for upfront registration deposit."],
        supporting_observations=[],
        missing_information=["Employer domain registration requires caution."],
        confidence=AIConfidence.MEDIUM,
        additional_precautions=["Never transfer upfront deposits."],
        contextual_risk_level=AIRiskLevel.HIGH,
    )
    fake_ai_client = SimpleNamespace(
        aio=SimpleNamespace(
            models=SimpleNamespace(
                generate_content=AsyncMock(return_value=SimpleNamespace(parsed=ai_parsed, text=None))
            )
        )
    )

    # Provider transport: GSB fails (500), VT returns malicious (200), RDAP returns 10-day domain
    recent_created = (_fixed_now() - timedelta(days=10)).isoformat()

    async def mixed_provider_handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if "safebrowsing" in host:
            return httpx.Response(500, json={"error": "server error"})
        if "virustotal" in host:
            return httpx.Response(
                200,
                json={
                    "data": {
                        "type": "url",
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 3,
                                "suspicious": 0,
                                "harmless": 45,
                                "undetected": 12,
                            }
                        },
                    }
                },
            )
        return httpx.Response(
            200,
            json={
                "objectClassName": "domain",
                "events": [{"eventAction": "registration", "eventDate": recent_created}],
            },
        )

    settings = Settings(
        SUPABASE_URL="https://example.supabase.co",
        SUPABASE_ANON_KEY="anon-public-key",
        GEMINI_API_KEY="gemini-secret-p6",
        GOOGLE_SAFE_BROWSING_API_KEY="gsb-secret-p6",
        VIRUSTOTAL_API_KEY="vt-secret-p6",
        RATE_LIMIT_PER_MINUTE=30,
    )
    analyzer = GeminiContextualAnalyzer(settings)
    monkeypatch.setattr(analyzer, "_create_client", lambda: fake_ai_client)

    ext_service = ExternalIntelligenceService(
        settings,
        transport=httpx.MockTransport(mixed_provider_handler),
        resolver=_public_resolver,
        now_fn=_fixed_now,
    )

    orig_async_client = httpx.AsyncClient

    def selective_async_client(*args, **kwargs):
        if "transport" in kwargs:
            return orig_async_client(*args, **kwargs)
        return FakeAsyncClient(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", selective_async_client)
    store = SupabaseUserAnalysisStore(settings)

    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id="user-p6-1", email="investigator@example.com"
    )
    app.dependency_overrides[get_bearer_token] = lambda: "caller-jwt-phase6"
    app.dependency_overrides[analyze_routes.get_analysis_store] = lambda: store
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: analyzer
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: ext_service
    app.dependency_overrides[get_settings] = lambda: settings

    try:
        client = TestClient(app)
        resp = client.post(
            "/api/analyze/job",
            json={
                "title": "Remote Data Entry",
                "content": (
                    "Pay $120 registration fee today and apply at "
                    "https://scam-portal.example.org/onboarding?role=intern&token=SECRET_LIVE_TOK&email=victim@personal.com."
                ),
                "save_report": True,
                "retain_original": False,
            },
        )
        assert resp.status_code == 200
        body = resp.json()

        # Phase 4 and Phase 5 intact
        assert body["analysis_mode"] == "hybrid_rule_and_ai"
        assert body["deterministic_risk_score"] >= 72
        assert body["ai_analysis"]["status"] == "completed"
        assert body["ai_explanation"] == "Phase 5 contextual assessment preserved cleanly."
        assert any(flag["code"] == "PAY-01" for flag in body["red_flags"])

        # Phase 6 Step 2 per-provider states preserved & non-retention stripped queries + VT URL IDs
        ext = body["external_verification"]
        assert ext["google_safe_browsing"] == "unavailable"
        assert ext["virustotal"] == "verified_malicious"
        assert ext["whois_rdap"] == "unavailable"
        assert ext["checked_urls"] == ["https://scam-portal.example.org/onboarding"]
        assert ext["safe_browsing_result"]["reason"] == "http_500"
        assert ext["virustotal_result"]["malicious_count"] == 3
        assert ext["virustotal_result"]["checked_urls"] == ["https://scam-portal.example.org/onboarding"]
        assert ext["virustotal_result"]["url_ids"] == []
        assert ext["virustotal_result"]["submission_consented"] is False
        assert ext["rdap_result"]["newly_registered"] is True
        assert ext["rdap_result"]["domain_age_days"] == 10

        # Ensure secrets and private tokens never enter API response or stored DB row when retain_original=False
        serialized = json.dumps(body) + json.dumps(stored_row)
        assert "gsb-secret-p6" not in serialized
        assert "vt-secret-p6" not in serialized
        assert "gemini-secret-p6" not in serialized
        assert "SECRET_LIVE_TOK" not in json.dumps(stored_row["external_verification"])
        assert "victim@personal.com" not in json.dumps(stored_row["external_verification"])
        assert stored_row["external_verification"]["virustotal_result"]["url_ids"] == []
        assert stored_row["submitted_metadata"]["allow_virustotal_submission"] is False

        # Reload via RLS-scoped Supabase store
        loaded = asyncio.run(
            store.get_analysis(
                user_id="user-p6-1",
                user_jwt="caller-jwt-phase6",
                analysis_id_or_case=body["case_id"],
            )
        )
        assert loaded.external_verification.virustotal == VerificationState.VERIFIED_MALICIOUS
        assert loaded.external_verification.checked_urls == ["https://scam-portal.example.org/onboarding"]
        assert loaded.external_verification.virustotal_result is not None
        assert loaded.external_verification.virustotal_result.url_ids == []
        assert loaded.external_verification.rdap_result is not None
        assert loaded.external_verification.rdap_result.domain_age_days == 10
        assert loaded.ai_analysis is not None
        assert loaded.ai_analysis.status == "completed"
    finally:
        app.dependency_overrides.clear()


def test_api_virustotal_consent_flag_controls_submission_end_to_end():
    rate_limiter.reset()
    vt_requests: list[tuple[str, str, bytes]] = []

    async def vt_only_handler(request: httpx.Request) -> httpx.Response:
        if "virustotal.com" in request.url.host:
            vt_requests.append((request.method, request.url.path, request.content))
            if request.method == "GET" and request.url.path.startswith("/api/v3/urls/"):
                return httpx.Response(404)
            if request.method == "POST" and request.url.path == "/api/v3/urls":
                return httpx.Response(200, json={"data": {"type": "analysis", "id": "ana-consented-1"}})
            if request.method == "GET" and request.url.path == "/api/v3/analyses/ana-consented-1":
                return httpx.Response(
                    200,
                    json={"data": {"type": "analysis", "attributes": {"status": "queued"}}},
                )
        return httpx.Response(404)

    settings = Settings(
        GEMINI_API_KEY="",
        GOOGLE_SAFE_BROWSING_API_KEY="",
        VIRUSTOTAL_API_KEY="vt-consent-key",
        RATE_LIMIT_PER_MINUTE=30,
    )
    analyzer = GeminiContextualAnalyzer(settings)
    ext_service = ExternalIntelligenceService(
        settings,
        transport=httpx.MockTransport(vt_only_handler),
        resolver=_public_resolver,
    )
    mock_store = MagicMock()
    mock_store.save_analysis = AsyncMock(
        side_effect=lambda **kw: kw["report"].model_copy(update={"id": "uuid-consent", "persisted": True})
    )

    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id="user-consent-1", email="consent@example.com"
    )
    app.dependency_overrides[get_bearer_token] = lambda: "jwt-consent"
    app.dependency_overrides[analyze_routes.get_analysis_store] = lambda: mock_store
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: analyzer
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: ext_service
    app.dependency_overrides[get_settings] = lambda: settings

    try:
        client = TestClient(app)

        # 1. Default (allow_virustotal_submission omitted / false): NEVER POSTs to /api/v3/urls
        resp_no = client.post(
            "/api/analyze/job",
            json={
                "content": "Apply at https://unindexed.example.org/offer?role=intern&token=SECRET999."
            },
        )
        assert resp_no.status_code == 200
        ext_no = resp_no.json()["external_verification"]
        assert ext_no["virustotal"] == "unavailable"
        assert ext_no["virustotal_result"]["reason"] == "not_indexed_no_consent"
        assert ext_no["virustotal_result"]["submission_consented"] is False
        assert not any(m == "POST" for m, _p, _b in vt_requests)

        # 2. Explicit allow_virustotal_submission=True: submits sanitized URL (without token!)
        vt_requests.clear()
        resp_yes = client.post(
            "/api/analyze/job",
            json={
                "content": "Apply at https://unindexed.example.org/offer?role=intern&token=SECRET999.",
                "allow_virustotal_submission": True,
            },
        )
        assert resp_yes.status_code == 200
        ext_yes = resp_yes.json()["external_verification"]
        assert ext_yes["virustotal"] == "unavailable"
        assert ext_yes["virustotal_result"]["pending_analysis"] is True
        assert ext_yes["virustotal_result"]["submission_consented"] is True

        post_calls = [(p, body) for m, p, body in vt_requests if m == "POST"]
        assert len(post_calls) == 1
        assert post_calls[0][0] == "/api/v3/urls"
        assert b"SECRET999" not in post_calls[0][1]
        assert b"role%3Dintern" in post_calls[0][1]
    finally:
        app.dependency_overrides.clear()


def test_rdap_multi_domain_prioritization_and_store_non_retention(monkeypatch):
    now = _fixed_now()
    old_date = (now - timedelta(days=800)).isoformat()
    recent_date = (now - timedelta(days=9)).isoformat()
    queried_rdap_domains: list[str] = []

    async def multi_rdap_handler(request: httpx.Request) -> httpx.Response:
        dom = request.url.path.rsplit("/", 1)[-1]
        queried_rdap_domains.append(dom)
        if dom == "fresh-scam-hr.net":
            return httpx.Response(
                200,
                json={"objectClassName": "domain", "events": [{"eventAction": "registration", "eventDate": recent_date}]},
            )
        return httpx.Response(
            200,
            json={"objectClassName": "domain", "events": [{"eventAction": "registration", "eventDate": old_date}]},
        )

    settings = Settings(
        SUPABASE_URL="https://example.supabase.co",
        SUPABASE_ANON_KEY="anon-public-key",
        GOOGLE_SAFE_BROWSING_API_KEY="",
        VIRUSTOTAL_API_KEY="",
        RDAP_NEW_DOMAIN_WARNING_DAYS=90,
    )
    svc = ExternalIntelligenceService(
        settings,
        transport=httpx.MockTransport(multi_rdap_handler),
        resolver=_public_resolver,
        now_fn=_fixed_now,
    )
    ext = asyncio.run(
        svc.analyze(
            submission_fields={
                "recruiter_contact": "hr@portal.fresh-scam-hr.net",
                "content": "Join https://zoom.us/j/123 and check https://established.example.org/jobs.",
            }
        )
    )

    assert "zoom.us" not in queried_rdap_domains
    assert set(queried_rdap_domains) == {"fresh-scam-hr.net", "example.org"}
    assert ext.whois_rdap == VerificationState.UNAVAILABLE  # Warning from fresh domain prevents verified_safe
    assert ext.rdap_result is not None
    assert ext.rdap_result.newly_registered is True
    assert ext.rdap_result.domain == "fresh-scam-hr.net"
    assert ext.rdap_result.checked_domains == ["fresh-scam-hr.net", "example.org"]

    # Defense-in-depth store test: even if external_verification contains query params & reversible VT IDs,
    # save_analysis(..., retain_original=False) strips them before persisting under RLS.
    persisted_payload: dict = {}

    class FakeResp:
        def __init__(self, code, data):
            self.status_code = code
            self._data = data

        def json(self):
            return self._data

    class FakeStoreClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, headers=None, json=None):
            if url.endswith("/analyses"):
                persisted_payload.update(json)
                return FakeResp(201, [{**json, "id": "uuid-nonret-1", "created_at": now.isoformat()}])
            return FakeResp(201, [])

    monkeypatch.setattr(httpx, "AsyncClient", FakeStoreClient)
    base_report = analyze_job_submission(JobAnalysisRequest(content="Standard role at https://portal.example.org/apply"))
    raw_ext = ExternalVerificationStatus(
        google_safe_browsing=VerificationState.VERIFIED_SAFE,
        virustotal=VerificationState.VERIFIED_SAFE,
        whois_rdap=ext.whois_rdap,
        checked_urls=["https://portal.example.org/apply?token=SECRET_SHOULD_NOT_PERSIST"],
        safe_browsing_result=SafeBrowsingProviderResult(
            status=VerificationState.VERIFIED_SAFE,
            checked_urls=["https://portal.example.org/apply?secret=123"],
        ),
        virustotal_result=VirusTotalProviderResult(
            status=VerificationState.VERIFIED_SAFE,
            checked_urls=["https://portal.example.org/apply?secret=123"],
            url_ids=["aHR0cHM6Ly9wb3J0YWwuZXhhbXBsZS5vcmcvYXBwbHk_c2VjcmV0PTEyMw"],
        ),
        rdap_result=ext.rdap_result,
    )
    dirty_report = base_report.model_copy(update={"external_verification": raw_ext})
    store = SupabaseUserAnalysisStore(settings)
    saved = asyncio.run(
        store.save_analysis(
            user_id="user-nonret-1",
            user_jwt="jwt-nonret",
            report=dirty_report,
            submitted_metadata={"retain_original": False},
            retained_excerpt=None,
        )
    )
    saved_ext = persisted_payload["external_verification"]
    assert saved_ext["checked_urls"] == ["https://portal.example.org/apply"]
    assert saved_ext["safe_browsing_result"]["checked_urls"] == ["https://portal.example.org/apply"]
    assert saved_ext["virustotal_result"]["checked_urls"] == ["https://portal.example.org/apply"]
    assert saved_ext["virustotal_result"]["url_ids"] == []
    assert "SECRET_SHOULD_NOT_PERSIST" not in json.dumps(saved_ext)
    assert saved.external_verification.virustotal_result is not None
    assert saved.external_verification.virustotal_result.url_ids == []

    # HIGH-03 defense-in-depth: text/metadata fields ALSO scrub query/path secrets when retain_original=False
    dirty_text_report = analyze_job_submission(
        JobAnalysisRequest(
            content=(
                "Pay $180 fee via https://evil.example.org/pay?token=DB_LEAK_TOKEN_99 "
                "or https://evil.example.org/jwt/eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.sig."
            )
        ),
        redact_query_params=False,
    )
    persisted_payload.clear()
    asyncio.run(
        store.save_analysis(
            user_id="user-nonret-2",
            user_jwt="jwt-nonret",
            report=dirty_text_report,
            submitted_metadata={
                "retain_original": False,
                "raw_note": "See https://evil.example.org/pay?token=DB_LEAK_TOKEN_99",
            },
            retained_excerpt="MUST_BE_CLEARED",
            is_saved=True,
        )
    )
    assert persisted_payload["retained_excerpt"] is None
    assert "DB_LEAK_TOKEN_99" not in json.dumps(persisted_payload)
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in json.dumps(persisted_payload)


def test_text_mode_tracks_all_urls_and_reports_partial_coverage_accurately():
    now = _fixed_now()
    old_date = (now - timedelta(days=900)).isoformat()
    seen_rdap_domains: list[str] = []
    vt_checked_paths: list[str] = []

    async def multi_text_handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if "safebrowsing.googleapis.com" in url_str:
            return httpx.Response(
                200,
                json={
                    "matches": [
                        {
                            "threatType": "SOCIAL_ENGINEERING",
                            "platformType": "ANY_PLATFORM",
                            "threat": {"url": "https://three-phish.example.net/verify"},
                        }
                    ]
                },
            )
        if "virustotal.com" in url_str:
            vt_checked_paths.append(request.url.path)
            if len(vt_checked_paths) >= 3:
                return httpx.Response(429)
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 0,
                                "suspicious": 0,
                                "harmless": 40,
                                "undetected": 10,
                            }
                        }
                    }
                },
            )
        if url_str.startswith("https://rdap.org/domain/"):
            dom = request.url.path.rsplit("/", 1)[-1]
            seen_rdap_domains.append(dom)
            return httpx.Response(
                200,
                json={"objectClassName": "domain", "events": [{"eventAction": "registration", "eventDate": old_date}]},
            )
        raise AssertionError(f"Unexpected request: {url_str}")

    settings = Settings(
        SUPABASE_URL="https://example.supabase.co",
        SUPABASE_ANON_KEY="anon-public-key",
        GOOGLE_SAFE_BROWSING_API_KEY="gsb-key",
        VIRUSTOTAL_API_KEY="vt-key",
        RATE_LIMIT_PER_MINUTE=30,
    )
    svc = ExternalIntelligenceService(
        settings,
        transport=httpx.MockTransport(multi_text_handler),
        resolver=_public_resolver,
        now_fn=_fixed_now,
        vt_cooldown=VirusTotalCooldownTracker(),
    )
    ext = asyncio.run(
        svc.analyze(
            submission_fields={
                "content": (
                    "1. https://one-clean.example.com/a\n"
                    "2. https://two-clean.example.org/b\n"
                    "3. https://three-phish.example.net/verify\n"
                    "4. https://four-extra.example.io/apply\n"
                )
            }
        )
    )
    assert ext.submitted_urls_count == 4
    assert len(ext.checked_urls) == 4
    assert ext.google_safe_browsing == VerificationState.VERIFIED_MALICIOUS
    assert ext.virustotal == VerificationState.UNAVAILABLE
    assert ext.virustotal_result is not None
    assert ext.virustotal_result.reason == "partial_rate_limit_coverage"
    assert set(ext.unchecked_urls) == {
        "https://three-phish.example.net/verify",
        "https://four-extra.example.io/apply",
    }
    assert ext.rdap_result is not None
    assert ext.rdap_result.reason == "partial_domain_coverage"
    assert ext.whois_rdap == VerificationState.UNAVAILABLE
    assert set(seen_rdap_domains) == {"example.com", "example.org"}
    assert any("were not checked externally" in note for note in ext.notes)
    assert any("were not queried" in note for note in ext.notes)
