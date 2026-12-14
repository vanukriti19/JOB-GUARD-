import asyncio
from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from fastapi.testclient import TestClient
import httpcore
import httpx
import jwt
import pytest

from app.api.routes import analyze as analyze_routes
from app.core.config import Settings, get_settings
from app.core.rate_limit import concurrency_guard, rate_limiter
from app.core.url_safety import (
    ConnectionAuditEntry,
    RedirectPolicyError,
    SSRFBlockedError,
    SafeFetchResult,
    SafeURLHTTPTransport,
)
from app.main import app
from app.schemas.analysis import (
    AIConfidence,
    AIRiskLevel,
    ExternalVerificationStatus,
    GeminiStructuredResponse,
    RdapProviderResult,
    SafeBrowsingProviderResult,
    UrlAnalysisRequest,
    UrlInspectionItem,
    Verdict,
    VerificationState,
    VirusTotalProviderResult,
)
from app.services.ai_analyzer import GeminiContextualAnalyzer
from app.services.analysis_store import (
    SupabaseUserAnalysisStore,
    _prepare_external_verification_for_storage,
)
from app.services.external_intel import ExternalIntelligenceService, VirusTotalCooldownTracker
from app.services.rule_engine import analyze_url_submission
from app.services.url_inspector import UrlMetadataInspector

TEST_JWT_SECRET = "phase6-url-analysis-test-hs256-secret-32bytes"


def _make_hs256_jwt(
    *,
    sub: str = "url-auth-user-101",
    email: str = "urlinvestigator@example.com",
    expired: bool = False,
    secret: str = TEST_JWT_SECRET,
) -> str:
    now = datetime.now(timezone.utc)
    exp = now - timedelta(minutes=10) if expired else now + timedelta(minutes=30)
    return jwt.encode(
        {
            "sub": sub,
            "email": email,
            "role": "authenticated",
            "aud": "authenticated",
            "iat": int(now.timestamp()),
            "exp": int(exp.timestamp()),
        },
        secret,
        algorithm="HS256",
    )


def _offline_settings(**overrides) -> Settings:
    defaults = {
        "_env_file": None,
        "SUPABASE_URL": "https://example.supabase.co",
        "SUPABASE_ANON_KEY": "anon-public-key",
        "SUPABASE_JWT_SECRET": TEST_JWT_SECRET,
        "GEMINI_API_KEY": "",
        "GOOGLE_SAFE_BROWSING_API_KEY": "",
        "VIRUSTOTAL_API_KEY": "",
        "RATE_LIMIT_PER_MINUTE": 120,
        "ANALYSIS_MAX_CONCURRENT": 20,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _mock_ai_disabled(settings: Settings) -> GeminiContextualAnalyzer:
    return GeminiContextualAnalyzer(settings)


def _mock_external_intel_no_net(settings: Settings) -> ExternalIntelligenceService:
    async def no_network(_request: httpx.Request) -> httpx.Response:
        raise AssertionError("Unexpected network call in offline unit test")

    return ExternalIntelligenceService(
        settings,
        transport=httpx.MockTransport(no_network),
        resolver=AsyncMock(return_value=["93.184.216.34"]),
        vt_cooldown=VirusTotalCooldownTracker(),
    )


@pytest.fixture(autouse=True)
def _reset_limiter_and_overrides():
    rate_limiter._hits.clear()
    concurrency_guard._active = 0
    app.dependency_overrides.clear()
    yield
    app.dependency_overrides.clear()
    rate_limiter._hits.clear()
    concurrency_guard._active = 0


def test_guest_url_analysis_succeeds_without_auth_or_db_writes():
    settings = _offline_settings()
    fake_store = MagicMock()
    fake_store.save_analysis = AsyncMock()

    async def fake_fetch(raw_url: str, *, method: str = "HEAD", **_kwargs) -> SafeFetchResult:
        if method == "HEAD":
            return SafeFetchResult(
                initial_url=raw_url,
                final_url=raw_url,
                status_code=200,
                redirect_chain=(raw_url,),
                headers={"content-type": "text/html; charset=utf-8"},
                content_type="text/html; charset=utf-8",
                bytes_read=0,
                body_preview=b"",
                connection_audit=(),
            )
        return SafeFetchResult(
            initial_url=raw_url,
            final_url="https://careers.example.com/positions/backend",
            status_code=200,
            redirect_chain=(raw_url, "https://careers.example.com/positions/backend"),
            headers={"content-type": "text/html"},
            content_type="text/html",
            bytes_read=64,
            body_preview=b"<html><head><title>Careers at Example Corp</title></head></html>",
            connection_audit=(),
        )

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[analyze_routes.get_analysis_store] = lambda: fake_store
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: _mock_ai_disabled(settings)
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: _mock_external_intel_no_net(settings)
    app.dependency_overrides[analyze_routes.get_url_inspector] = lambda: UrlMetadataInspector(
        fetcher=fake_fetch
    )

    client = TestClient(app)
    resp = client.post(
        "/api/analyze/url",
        json={
            "title": "Public Careers Link",
            "url": "https://example.com/jobs?token=supersecret&utm_source=test",
            "retain_original": True,  # guest attempt must be forced false
            "allow_virustotal_submission": True,  # guest attempt must be forced false
            "save_report": True,  # guest attempt must be ignored
        },
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["module"] == "url"
    assert data["id"] is None
    assert data["persisted"] is False
    assert data["is_saved"] is False
    assert fake_store.save_analysis.await_count == 0

    ext = data["external_verification"]
    assert ext["submitted_urls_count"] == 1
    assert ext["virustotal_result"]["submission_consented"] is False
    inspections = ext["url_inspections"]
    assert len(inspections) == 1
    assert inspections[0]["fetch_status"] == "inspected"
    assert inspections[0]["http_status"] == 200
    assert inspections[0]["page_title"] == "Careers at Example Corp"
    # Non-retained / guest query redaction strips query string cleanly
    assert "supersecret" not in inspections[0]["url"]
    assert "?token=" not in inspections[0]["url"]
    assert "supersecret" not in data["subject_preview"]


def test_authenticated_url_analysis_persists_with_rls_and_honors_save_report():
    settings = _offline_settings()
    token = _make_hs256_jwt(sub="auth-url-user-55")
    saved_calls: list[dict] = []

    class FakeStore:
        async def save_analysis(
            self,
            *,
            user_id: str,
            user_jwt: str,
            report,
            submitted_metadata: dict,
            retained_excerpt: str | None = None,
            is_saved: bool = False,
        ):
            saved_calls.append(
                {
                    "user_id": user_id,
                    "user_jwt": user_jwt,
                    "report": report,
                    "submitted_metadata": submitted_metadata,
                    "retained_excerpt": retained_excerpt,
                    "is_saved": is_saved,
                }
            )
            return report.model_copy(
                update={
                    "id": "db-url-999",
                    "persisted": True,
                    "is_saved": is_saved,
                }
            )

    async def fake_fetch(raw_url: str, *, method: str = "HEAD", **_kwargs) -> SafeFetchResult:
        return SafeFetchResult(
            initial_url=raw_url,
            final_url=raw_url,
            status_code=200,
            redirect_chain=(raw_url,),
            headers={"content-type": "application/json"},
            content_type="application/json",
            bytes_read=0,
            body_preview=b"",
            connection_audit=(),
        )

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[analyze_routes.get_analysis_store] = lambda: FakeStore()
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: _mock_ai_disabled(settings)
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: _mock_external_intel_no_net(settings)
    app.dependency_overrides[analyze_routes.get_url_inspector] = lambda: UrlMetadataInspector(
        fetcher=fake_fetch
    )

    client = TestClient(app)
    resp = client.post(
        "/api/analyze/url",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "url": "https://careers-example.top/onboarding?ref=hr",
            "context_notes": "Requires $75 refundable deposit before onboarding.",
            "retain_original": False,
            "allow_virustotal_submission": False,
            "save_report": True,
        },
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["id"] == "db-url-999"
    assert data["persisted"] is True
    assert data["is_saved"] is True
    assert len(saved_calls) == 1
    assert saved_calls[0]["user_id"] == "auth-url-user-55"
    assert saved_calls[0]["user_jwt"] == token
    assert saved_calls[0]["is_saved"] is True
    assert saved_calls[0]["retained_excerpt"] is None
    assert saved_calls[0]["submitted_metadata"]["module"] == "url"
    assert saved_calls[0]["submitted_metadata"]["url_count"] == 1
    assert "PAY-01" in [f["code"] for f in data["red_flags"]]


def test_url_endpoint_rejects_invalid_and_expired_jwt_never_downgrading():
    settings = _offline_settings()
    app.dependency_overrides[get_settings] = lambda: settings
    client = TestClient(app)

    for bad_token in ("not.a.jwt", "totally_invalid", _make_hs256_jwt(expired=True)):
        resp = client.post(
            "/api/analyze/url",
            headers={"Authorization": f"Bearer {bad_token}"},
            json={"url": "https://example.com/careers"},
        )
        assert resp.status_code == 401


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1/admin",
        "http://localhost:8080/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/hr",
        "http://user:password@example.com/apply",
        "ftp://files.example.com/offer.pdf",
        "javascript:alert(1)",
        "http://\uff10\uff58\uff17\uff46.\uff10\uff58\uff11/",
    ],
)
def test_url_endpoint_blocks_ssrf_and_unsafe_urls_at_validation(bad_url: str):
    settings = _offline_settings()
    app.dependency_overrides[get_settings] = lambda: settings
    client = TestClient(app)

    resp = client.post("/api/analyze/url", json={"url": bad_url})
    assert resp.status_code == 422


@pytest.mark.anyio
async def test_url_inspector_uses_pinned_ip_transport_against_dns_rebinding():
    connected_targets: list[tuple[str, int]] = []
    resolutions = iter([["93.184.216.34"], ["127.0.0.1"]])

    async def mocked_resolver(_host: str, _port: int) -> list[str]:
        return next(resolutions)

    async def mocked_tcp_connector(
        *,
        host: str,
        port: int,
        timeout=None,
        local_address=None,
        socket_options=None,
    ):
        connected_targets.append((host, port))
        # Raise immediately if a private IP were ever dialed (must NEVER happen)
        assert host == "93.184.216.34"
        raise httpcore.ConnectError("Simulated offline public TCP stream stub")

    transport = SafeURLHTTPTransport(
        resolver=mocked_resolver,
        tcp_connector=mocked_tcp_connector,
    )
    inspector = UrlMetadataInspector(
        resolver=mocked_resolver,
        tcp_connector=mocked_tcp_connector,
        transport=transport,
    )

    # First call resolves to 93.184.216.34 -> dialed directly via pinned IP literal
    first = await inspector.inspect_one("https://careers.example.com/apply")
    assert connected_targets == [("93.184.216.34", 443)]
    assert first.fetch_status == "unreachable"

    # Second call simulates DNS rebinding to loopback -> blocked BEFORE TCP connector runs
    second = await inspector.inspect_one("https://careers.example.com/apply")
    assert second.fetch_status == "blocked"
    assert len(connected_targets) == 1  # NO second socket attempt against 127.0.0.1


def test_redirect_to_private_ip_during_inspection_is_blocked_and_flagged_high_risk():
    settings = _offline_settings()
    fake_store = MagicMock()
    fake_store.save_analysis = AsyncMock()

    async def redirect_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "hop.example.com":
            return httpx.Response(302, headers={"location": "http://127.0.0.1/secret-metadata"})
        raise AssertionError("Should never follow redirect to 127.0.0.1")

    inspector = UrlMetadataInspector(
        transport=httpx.MockTransport(redirect_handler),
        resolver=AsyncMock(return_value=["93.184.216.34"]),
    )

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[analyze_routes.get_analysis_store] = lambda: fake_store
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: _mock_ai_disabled(settings)
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: _mock_external_intel_no_net(settings)
    app.dependency_overrides[analyze_routes.get_url_inspector] = lambda: inspector

    client = TestClient(app)
    resp = client.post(
        "/api/analyze/url",
        json={"url": "https://hop.example.com/careers"},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["verdict"] == Verdict.HIGH_RISK.value
    assert data["risk_score"] >= 75
    assert any("[URL-SSRF]" in reason for reason in data["reasons"])
    ext = data["external_verification"]
    assert ext["blocked_urls_count"] >= 1
    assert ext["url_inspections"][0]["fetch_status"] == "blocked"


def test_metadata_inspection_head_405_falls_back_to_bounded_get_and_extracts_title():
    settings = _offline_settings()
    seen_methods: list[str] = []

    async def html_handler(request: httpx.Request) -> httpx.Response:
        seen_methods.append(request.method)
        if request.method == "HEAD":
            return httpx.Response(405)
        if str(request.url) == "https://portal.example.com/start":
            return httpx.Response(301, headers={"location": "https://careers.example.com/role?session=abc"})
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            content=b"<html><head><title>Senior Engineer &amp; Architect\x07</title></head><body>Hi</body></html>",
        )

    inspector = UrlMetadataInspector(
        transport=httpx.MockTransport(html_handler),
        resolver=AsyncMock(return_value=["93.184.216.34"]),
    )

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: _mock_ai_disabled(settings)
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: _mock_external_intel_no_net(settings)
    app.dependency_overrides[analyze_routes.get_url_inspector] = lambda: inspector

    client = TestClient(app)
    resp = client.post("/api/analyze/url", json={"url": "https://portal.example.com/start"})
    assert resp.status_code == 200
    data = resp.json()
    item = data["external_verification"]["url_inspections"][0]
    assert seen_methods == ["HEAD", "GET", "GET"]
    assert item["fetch_status"] == "inspected"
    assert item["http_status"] == 200
    assert item["page_title"] == "Senior Engineer & Architect"
    assert item["final_url"] == "https://careers.example.com/role"
    assert "?session=" not in item["final_url"]
    assert item["redirect_chain"] == [
        "https://portal.example.com/start",
        "https://careers.example.com/role",
    ]


def test_unreachable_and_timeout_urls_gracefully_return_deterministic_analysis():
    settings = _offline_settings()

    async def failing_fetch(raw_url: str, **_kwargs) -> SafeFetchResult:
        if "timeout" in raw_url:
            raise TimeoutError("Read timed out")
        raise httpx.ConnectError("Connection refused")

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: _mock_ai_disabled(settings)
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: _mock_external_intel_no_net(settings)
    app.dependency_overrides[analyze_routes.get_url_inspector] = lambda: UrlMetadataInspector(
        fetcher=failing_fetch
    )

    client = TestClient(app)
    resp = client.post(
        "/api/analyze/url",
        json={
            "url": "https://timeout-site.example/apply",
            "additional_urls": ["http://bit.ly/job-apply"],
            "context_notes": "Remit $100 refundable registration fee via Zelle.",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == Verdict.HIGH_RISK.value
    inspections = data["external_verification"]["url_inspections"]
    assert len(inspections) == 2
    assert inspections[0]["fetch_status"] == "timeout"
    assert inspections[1]["fetch_status"] == "unreachable"
    assert {"PAY-01", "PAY-02", "URL-01", "URL-04"}.issubset(
        {f["code"] for f in data["red_flags"]}
    )


def test_multiple_urls_over_ten_all_inspected_and_partial_vt_coverage_disclosed():
    settings = _offline_settings(
        GOOGLE_SAFE_BROWSING_API_KEY="gsb-mock-key",
        VIRUSTOTAL_API_KEY="vt-mock-key",
    )
    submitted_urls = [f"https://employer-{i}.example.com/apply" for i in range(1, 13)]
    # Make URL #11 insecure http + .top so we prove zero truncation of rule analysis!
    submitted_urls[10] = "http://careers-offer11.top/login?auth=secret999"

    gsb_payloads: list[dict] = []
    vt_requests: list[str] = []
    vt_post_calls = 0

    async def provider_handler(request: httpx.Request) -> httpx.Response:
        nonlocal vt_post_calls
        url_str = str(request.url)
        if url_str.startswith("https://safebrowsing.googleapis.com/"):
            body = json.loads(request.content.decode("utf-8"))
            gsb_payloads.append(body)
            return httpx.Response(200, json={})
        if url_str.startswith("https://www.virustotal.com/api/v3/urls"):
            if request.method == "POST":
                vt_post_calls += 1
                return httpx.Response(200, json={"data": {"id": "ana-1"}})
            vt_requests.append(url_str)
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 0,
                                "suspicious": 0,
                                "harmless": 45,
                                "undetected": 15,
                            }
                        }
                    }
                },
            )
        if url_str.startswith("https://rdap.org/domain/"):
            return httpx.Response(
                200,
                json={
                    "ldhName": url_str.rsplit("/", 1)[-1],
                    "status": ["active"],
                    "events": [{"eventAction": "registration", "eventDate": "2018-01-01T00:00:00Z"}],
                },
            )
        raise AssertionError(f"Unexpected HTTP call: {url_str}")

    ext_intel = ExternalIntelligenceService(
        settings,
        transport=httpx.MockTransport(provider_handler),
        resolver=AsyncMock(return_value=["93.184.216.34"]),
        vt_cooldown=VirusTotalCooldownTracker(),
    )

    async def fake_fetch(raw_url: str, **_kwargs) -> SafeFetchResult:
        return SafeFetchResult(
            initial_url=raw_url,
            final_url=raw_url,
            status_code=200,
            redirect_chain=(raw_url,),
            headers={"content-type": "text/plain"},
            content_type="text/plain",
            bytes_read=0,
            body_preview=b"",
            connection_audit=(),
        )

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: _mock_ai_disabled(settings)
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: ext_intel
    app.dependency_overrides[analyze_routes.get_url_inspector] = lambda: UrlMetadataInspector(
        fetcher=fake_fetch
    )

    client = TestClient(app)
    resp = client.post(
        "/api/analyze/url",
        json={
            "url": submitted_urls[0],
            "additional_urls": submitted_urls[1:],
            "allow_virustotal_submission": True,  # Guest -> MUST stay disabled
        },
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()

    # All 12 URLs present — no silent truncation
    ext = data["external_verification"]
    assert ext["submitted_urls_count"] == 12
    assert len(ext["url_inspections"]) == 12
    assert len(ext["checked_urls"]) == 12

    # Google Safe Browsing queried ALL 12 URLs cleanly with stripped query param on #11
    assert len(gsb_payloads) == 1
    assert len(gsb_payloads[0]["threatInfo"]["threatEntries"]) == 12
    assert ext["google_safe_browsing"] == VerificationState.VERIFIED_SAFE.value

    # VirusTotal only queried 2 URLs, did NOT POST, and MUST NOT claim verified_safe!
    assert vt_post_calls == 0
    assert len(vt_requests) == 2
    assert ext["virustotal"] == VerificationState.UNAVAILABLE.value
    assert ext["virustotal_result"]["reason"] == "partial_rate_limit_coverage"
    assert len(ext["unchecked_urls"]) == 10

    # Per-URL coverage flags accurately match what ran
    assert ext["url_inspections"][0]["gsb_checked"] is True
    assert ext["url_inspections"][0]["vt_checked"] is True
    assert ext["url_inspections"][10]["gsb_checked"] is True
    assert ext["url_inspections"][10]["vt_checked"] is False
    assert "secret999" not in ext["url_inspections"][10]["url"]

    # Rule engine evaluated URL #11 too!
    flag_codes = {f["code"] for f in data["red_flags"]}
    assert {"URL-01", "IMP-01"}.issubset(flag_codes)


def test_virustotal_consent_enforced_for_authenticated_vs_guest_users():
    settings = _offline_settings(VIRUSTOTAL_API_KEY="vt-mock-key")
    vt_methods: list[str] = []

    async def vt_handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if url_str.startswith("https://www.virustotal.com/api/v3/urls"):
            vt_methods.append(request.method)
            if request.method == "GET":
                return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
            return httpx.Response(200, json={"data": {"type": "analysis", "id": "vt-new-analysis-1"}})
        if url_str.startswith("https://www.virustotal.com/api/v3/analyses/"):
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "status": "completed",
                            "stats": {"malicious": 0, "suspicious": 0, "harmless": 30, "undetected": 10},
                        }
                    }
                },
            )
        return httpx.Response(404, json={})

    async def fake_fetch(raw_url: str, **_kwargs) -> SafeFetchResult:
        return SafeFetchResult(
            initial_url=raw_url,
            final_url=raw_url,
            status_code=200,
            redirect_chain=(raw_url,),
            headers={"content-type": "text/plain"},
            content_type="text/plain",
            bytes_read=0,
            body_preview=b"",
            connection_audit=(),
        )

    class NullStore:
        async def save_analysis(self, *, report, is_saved=False, **_kwargs):
            return report.model_copy(update={"id": "auth-vt-1", "persisted": True, "is_saved": is_saved})

    ext_intel = ExternalIntelligenceService(
        settings,
        transport=httpx.MockTransport(vt_handler),
        resolver=AsyncMock(return_value=["93.184.216.34"]),
        vt_cooldown=VirusTotalCooldownTracker(),
    )

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[analyze_routes.get_analysis_store] = lambda: NullStore()
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: _mock_ai_disabled(settings)
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: ext_intel
    app.dependency_overrides[analyze_routes.get_url_inspector] = lambda: UrlMetadataInspector(
        fetcher=fake_fetch
    )

    client = TestClient(app)

    # 1. Guest sending allow_virustotal_submission=True MUST NOT POST
    vt_methods.clear()
    guest_resp = client.post(
        "/api/analyze/url",
        json={"url": "https://unindexed.example/jobs", "allow_virustotal_submission": True},
    )
    assert guest_resp.status_code == 200
    assert "POST" not in vt_methods
    assert guest_resp.json()["external_verification"]["virustotal_result"]["reason"] == "not_indexed_no_consent"

    # 2. Authenticated user WITHOUT consent MUST NOT POST
    vt_methods.clear()
    token = _make_hs256_jwt()
    auth_no_consent = client.post(
        "/api/analyze/url",
        headers={"Authorization": f"Bearer {token}"},
        json={"url": "https://unindexed.example/jobs"},
    )
    assert auth_no_consent.status_code == 200
    assert "POST" not in vt_methods

    # 3. Authenticated user WITH explicit allow_virustotal_submission=True triggers POST
    vt_methods.clear()
    auth_consented = client.post(
        "/api/analyze/url",
        headers={"Authorization": f"Bearer {token}"},
        json={"url": "https://unindexed.example/jobs", "allow_virustotal_submission": True},
    )
    assert auth_consented.status_code == 200
    assert "POST" in vt_methods
    assert (
        auth_consented.json()["external_verification"]["virustotal"]
        == VerificationState.VERIFIED_SAFE.value
    )


def test_external_provider_failures_preserve_unavailable_and_redact_persistence_queries():
    settings = _offline_settings(
        GOOGLE_SAFE_BROWSING_API_KEY="gsb-key",
        VIRUSTOTAL_API_KEY="vt-key",
    )

    async def failing_providers(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "upstream down"})

    ext = ExternalVerificationStatus(
        google_safe_browsing=VerificationState.UNAVAILABLE,
        virustotal=VerificationState.UNAVAILABLE,
        whois_rdap=VerificationState.UNAVAILABLE,
        checked_urls=["https://example.com/offer?token=private_jwt"],
        unchecked_urls=["https://example.com/offer?secret=leak"],
        url_inspections=[
            UrlInspectionItem(
                url="https://example.com/offer?token=private_jwt",
                final_url="https://example.com/final?code=secretcode",
                redirect_chain=[
                    "https://example.com/offer?token=private_jwt",
                    "https://example.com/final?code=secretcode",
                ],
                local_status="valid",
                fetch_status="inspected",
            )
        ],
    )
    stored = _prepare_external_verification_for_storage(ext, retain_original=False)
    assert stored.checked_urls == ["https://example.com/offer"]
    assert stored.unchecked_urls == ["https://example.com/offer"]
    assert stored.url_inspections[0].url == "https://example.com/offer"
    assert stored.url_inspections[0].final_url == "https://example.com/final"
    assert stored.url_inspections[0].redirect_chain == [
        "https://example.com/offer",
        "https://example.com/final",
    ]

    # Rule engine redacts queries when retain_original is false
    req = UrlAnalysisRequest(
        url="https://careers.example.com/apply?auth=topsecret",
        retain_original=False,
    )
    rep = analyze_url_submission(req, redact_query_params=True)
    assert "topsecret" not in rep.subject_preview

    # Ensure external intel failure stays unavailable (not verified_safe)
    svc = ExternalIntelligenceService(
        settings,
        transport=httpx.MockTransport(failing_providers),
        resolver=AsyncMock(return_value=["93.184.216.34"]),
        vt_cooldown=VirusTotalCooldownTracker(),
    )
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: _mock_ai_disabled(settings)
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: svc
    app.dependency_overrides[analyze_routes.get_url_inspector] = lambda: UrlMetadataInspector(
        fetcher=AsyncMock(
            return_value=SafeFetchResult(
                initial_url="https://careers.example.com/apply",
                final_url="https://careers.example.com/apply",
                status_code=200,
                redirect_chain=("https://careers.example.com/apply",),
                headers={"content-type": "text/plain"},
                content_type="text/plain",
                bytes_read=0,
                body_preview=b"",
                connection_audit=(),
            )
        )
    )
    client = TestClient(app)
    resp = client.post("/api/analyze/url", json={"url": "https://careers.example.com/apply"})
    assert resp.status_code == 200
    ver = resp.json()["external_verification"]
    assert ver["google_safe_browsing"] == "unavailable"
    assert ver["virustotal"] == "unavailable"
    assert ver["whois_rdap"] == "unavailable"


@pytest.mark.anyio
async def test_url_inspector_enforces_total_deadline_cancels_cleanly_and_reports_unchecked():
    from app.services.external_intel import reconcile_url_inspections

    gate = asyncio.Event()
    started_fetches: list[str] = []
    cancelled_fetches: list[str] = []

    async def mixed_speed_fetch(raw_url: str, **_kwargs) -> SafeFetchResult:
        started_fetches.append(raw_url)
        if "fast.example.org" in raw_url:
            return SafeFetchResult(
                initial_url=raw_url,
                final_url=raw_url,
                status_code=200,
                redirect_chain=(raw_url,),
                headers={"content-type": "text/html"},
                content_type="text/html",
                bytes_read=10,
                body_preview=b"<title>Fast OK</title>",
                connection_audit=(),
            )
        try:
            await gate.wait()
        except asyncio.CancelledError:
            cancelled_fetches.append(raw_url)
            raise
        raise AssertionError("unreachable")

    inspector = UrlMetadataInspector(
        concurrency=2,
        total_timeout_seconds=0.05,
        fetcher=mixed_speed_fetch,
    )
    submitted = [
        "https://fast.example.org/ok?token=REDACT_FAST",
        "https://slow1.example.org/hang?secret=REDACT_SLOW1",
        "https://slow2.example.org/hang?secret=REDACT_SLOW2",
        "https://queued1.example.org/wait?secret=REDACT_Q1",
        "http://127.0.0.1/queued-private",
    ]
    items = await inspector.inspect_many(submitted, retain_original=False)
    assert len(items) == 5
    assert items[0].fetch_status == "inspected"
    assert "REDACT_FAST" not in items[0].url
    assert items[1].fetch_status == "timeout"
    assert "REDACT_SLOW1" not in items[1].url
    assert items[2].fetch_status == "timeout"
    assert "REDACT_SLOW2" not in items[2].url
    assert items[3].fetch_status == "not_fetched"
    assert "REDACT_Q1" not in items[3].url
    assert items[4].local_status == "blocked"
    assert items[4].fetch_status == "blocked"
    assert any("slow1.example.org" in u for u in cancelled_fetches)

    base_ext = ExternalVerificationStatus(
        submitted_urls_count=5,
        safe_browsing_result=None,
        virustotal_result=None,
    )
    reconciled = reconcile_url_inspections(base_ext, items)
    assert "https://slow1.example.org/hang" in reconciled.unchecked_urls
    assert "https://slow2.example.org/hang" in reconciled.unchecked_urls
    assert "https://queued1.example.org/wait" in reconciled.unchecked_urls
    assert any("Partial live URL inspection coverage" in note for note in reconciled.notes)

    # Caller cancellation cleanly cancels all in-flight tasks without leaving leaks
    async def blocking_fetch(raw_url: str, **_kwargs) -> SafeFetchResult:
        try:
            await gate.wait()
        except asyncio.CancelledError:
            cancelled_fetches.append(raw_url)
            raise
        raise AssertionError("unreachable")

    cancel_inspector = UrlMetadataInspector(
        concurrency=1,
        total_timeout_seconds=10.0,
        fetcher=blocking_fetch,
    )
    cancelled_fetches.clear()
    task = asyncio.create_task(
        cancel_inspector.inspect_many(["https://hang1.example.org", "https://hang2.example.org"])
    )
    await asyncio.sleep(0.02)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert cancelled_fetches


def test_non_retained_text_modules_preserve_rule_detection_while_scrubbing_url_secrets():
    settings = _offline_settings()
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: _mock_ai_disabled(settings)
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: ExternalIntelligenceService(
        settings,
        resolver=AsyncMock(return_value=[]),
        vt_cooldown=VirusTotalCooldownTracker(),
    )

    try:
        client = TestClient(app)
        cases = [
            (
                "/api/analyze/job",
                {
                    "title": "Data Entry https://evil.example.org/j?token=TOK_JOB_1",
                    "content": "Pay $200 registration fee via http://bit.ly/apply?secret=TOK_JOB_2",
                    "retain_original": False,
                },
                ("TOK_JOB_1", "TOK_JOB_2"),
            ),
            (
                "/api/analyze/internship",
                {
                    "content": "Guaranteed internship! Pay $99 registration fee via https://intern-pay.example.com/go?auth=TOK_INT_1",
                    "retain_original": False,
                },
                ("TOK_INT_1",),
            ),
            (
                "/api/analyze/message",
                {
                    "platform": "WhatsApp",
                    "content": "Pay $75 registration fee for VIP tasks via https://wa-scam.example.com/u?jwt=TOK_MSG_1",
                    "retain_original": False,
                },
                ("TOK_MSG_1",),
            ),
            (
                "/api/analyze/email",
                {
                    "subject": "Offer https://mail.example.com/s?secret=TOK_EML_1",
                    "content": "Urgent within 12 hours! Pay $150 registration fee at https://mail.example.com/p?code=TOK_EML_2",
                    "retain_original": False,
                },
                ("TOK_EML_1", "TOK_EML_2"),
            ),
        ]
        for endpoint, payload, forbidden_tokens in cases:
            resp = client.post(endpoint, json=payload)
            assert resp.status_code == 200, f"{endpoint}: {resp.text}"
            body = resp.json()
            assert body["risk_score"] >= 35
            assert len(body["red_flags"]) >= 1
            dumped = json.dumps(body)
            for tok in forbidden_tokens:
                assert tok not in dumped, f"{endpoint} leaked {tok}"
    finally:
        app.dependency_overrides.clear()
