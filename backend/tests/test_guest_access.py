from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from fastapi.testclient import TestClient
import httpx
import jwt
import pytest
from starlette.requests import Request

from app.api.routes import analyze as analyze_routes
from app.core.config import Settings, get_settings
from app.core.rate_limit import concurrency_guard, extract_client_ip, rate_limiter
from app.main import app
from app.schemas.analysis import (
    AIConfidence,
    AIRiskLevel,
    GeminiStructuredResponse,
    VerificationState,
)
from app.services.ai_analyzer import GeminiContextualAnalyzer
from app.services.external_intel import ExternalIntelligenceService, VirusTotalCooldownTracker

TEST_JWT_SECRET = "guest-access-test-hs256-signing-secret-32bytes"


def _make_hs256_jwt(
    *,
    sub: str = "auth-user-777",
    email: str = "investigator@example.com",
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
        "RATE_LIMIT_PER_MINUTE": 30,
        "ANALYSIS_MAX_CONCURRENT": 20,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _empty_external_intel(settings: Settings) -> ExternalIntelligenceService:
    async def no_network(_request: httpx.Request) -> httpx.Response:
        raise AssertionError("Unexpected external HTTP call in offline test")

    return ExternalIntelligenceService(
        settings,
        transport=httpx.MockTransport(no_network),
        resolver=AsyncMock(return_value=["93.184.216.34"]),
        vt_cooldown=VirusTotalCooldownTracker(),
    )


def _make_mock_ai(settings: Settings) -> GeminiContextualAnalyzer:
    parsed = GeminiStructuredResponse(
        contextual_assessment="Submission exhibits advance-fee indicators paired with unverified domains.",
        suspicious_patterns=["Upfront payment requested before onboarding."],
        supporting_observations=[],
        missing_information=["Verified corporate registration."],
        confidence=AIConfidence.HIGH,
        additional_precautions=["Do not transfer funds prior to employer verification."],
        contextual_risk_level=AIRiskLevel.HIGH,
    )

    async def fake_gen(**_kwargs):
        return SimpleNamespace(parsed=parsed, text=None)

    analyzer = GeminiContextualAnalyzer(settings)
    fake_client = SimpleNamespace(
        aio=SimpleNamespace(models=SimpleNamespace(generate_content=AsyncMock(side_effect=fake_gen)))
    )
    analyzer._create_client = lambda: fake_client  # type: ignore[method-assign]
    return analyzer


def test_guest_all_four_analysis_modules_succeed_without_auth_and_do_not_persist():
    rate_limiter.reset()
    concurrency_guard.reset()
    settings = _offline_settings(GEMINI_API_KEY="test-gemini-key")
    mock_store = MagicMock()
    mock_store.save_analysis = AsyncMock(side_effect=AssertionError("Guest request must never persist"))
    ai_analyzer = _make_mock_ai(settings)
    ext_intel = _empty_external_intel(settings)

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[analyze_routes.get_analysis_store] = lambda: mock_store
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: ai_analyzer
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: ext_intel

    try:
        client = TestClient(app)

        job_resp = client.post(
            "/api/analyze/job",
            json={
                "title": "Remote Coordinator",
                "company_name": "QuickHire",
                "recruiter_contact": "hr@gmail.com",
                "content": "Urgent hire! Remit $149 refundable deposit via Zelle to start.",
            },
        )
        assert job_resp.status_code == 200
        job_data = job_resp.json()
        assert job_data["id"] is None
        assert job_data["persisted"] is False
        assert job_data["is_saved"] is False
        assert job_data["risk_score"] >= 70
        assert job_data["ai_analysis"]["status"] == "completed"

        intern_resp = client.post(
            "/api/analyze/internship",
            json={
                "title": "Cloud Intern",
                "recruiter_contact": "internships@yahoo.com",
                "content": "Guaranteed placement internship! Pay $65 registration fee today.",
            },
        )
        assert intern_resp.status_code == 200
        assert intern_resp.json()["id"] is None
        assert intern_resp.json()["persisted"] is False

        msg_resp = client.post(
            "/api/analyze/message",
            json={
                "platform": "WhatsApp",
                "sender_handle": "+1-555-0194",
                "content": "Earn $250 daily rating hotels and recharge wallet for VIP task tier.",
            },
        )
        assert msg_resp.status_code == 200
        assert msg_resp.json()["id"] is None
        assert msg_resp.json()["persisted"] is False

        email_resp = client.post(
            "/api/analyze/email",
            json={
                "subject": "Appointment Notice",
                "sender_email": "hr@unknown-recruiters.info",
                "reply_to_email": "recruit.desk@gmail.com",
                "content": "Send passport scan and $120 courier fee within 12 hours.",
            },
        )
        assert email_resp.status_code == 200
        assert email_resp.json()["id"] is None
        assert email_resp.json()["persisted"] is False

        mock_store.save_analysis.assert_not_called()
    finally:
        rate_limiter.reset()
        concurrency_guard.reset()
        app.dependency_overrides.clear()


def test_guest_cannot_override_retention_virustotal_submission_or_persistence():
    rate_limiter.reset()
    vt_calls: list[tuple[str, str]] = []

    async def vt_handler(request: httpx.Request) -> httpx.Response:
        vt_calls.append((request.method, str(request.url.path)))
        if request.url.host == "www.virustotal.com" and request.method == "GET":
            return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
        if request.url.host == "www.virustotal.com" and request.method == "POST":
            raise AssertionError("Guest request must never POST to VirusTotal /api/v3/urls")
        return httpx.Response(404)

    settings = _offline_settings(VIRUSTOTAL_API_KEY="vt-secret-test-key")
    ext_service = ExternalIntelligenceService(
        settings,
        transport=httpx.MockTransport(vt_handler),
        resolver=AsyncMock(return_value=["93.184.216.34"]),
        vt_cooldown=VirusTotalCooldownTracker(),
    )
    mock_store = MagicMock()
    mock_store.save_analysis = AsyncMock(side_effect=AssertionError("Guest must not save"))

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[analyze_routes.get_analysis_store] = lambda: mock_store
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: GeminiContextualAnalyzer(settings)
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: ext_service

    try:
        client = TestClient(app)
        resp = client.post(
            "/api/analyze/job",
            json={
                "content": "Apply at https://unindexed-role.example.org/jobs/123?token=SECRET",
                "retain_original": True,
                "allow_virustotal_submission": True,
                "save_report": True,
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["id"] is None
        assert body["persisted"] is False
        assert body["is_saved"] is False
        vt_res = body["external_verification"]["virustotal_result"]
        assert body["external_verification"]["virustotal"] == "unavailable"
        assert vt_res["submission_consented"] is False
        assert vt_res["reason"] == "not_indexed_no_consent"
        assert not any(m == "POST" for m, _ in vt_calls)
        mock_store.save_analysis.assert_not_called()
    finally:
        rate_limiter.reset()
        app.dependency_overrides.clear()


def test_invalid_malformed_and_expired_jwts_return_401_never_guest():
    rate_limiter.reset()
    settings = _offline_settings()
    mock_store = MagicMock()
    mock_store.save_analysis = AsyncMock()
    ext_intel = _empty_external_intel(settings)

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[analyze_routes.get_analysis_store] = lambda: mock_store
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: GeminiContextualAnalyzer(settings)
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: ext_intel

    expired_jwt = _make_hs256_jwt(expired=True)
    bad_sig_jwt = _make_hs256_jwt(secret="wrong-secret-012345678901234567890123")

    bad_headers = [
        {"Authorization": "Bearer malformed-not-a-jwt"},
        {"Authorization": "Bearer "},
        {"Authorization": "Basic dXNlcjpwYXNz"},
        {"Authorization": ""},
        {"Authorization": f"Bearer {expired_jwt}"},
        {"Authorization": f"Bearer {bad_sig_jwt}"},
    ]

    try:
        client = TestClient(app)
        for path in (
            "/api/analyze/job",
            "/api/analyze/internship",
            "/api/analyze/message",
            "/api/analyze/email",
        ):
            for headers in bad_headers:
                resp = client.post(
                    path,
                    headers=headers,
                    json={"content": "Standard software engineer listing with interviews."},
                )
                assert resp.status_code == 401
        mock_store.save_analysis.assert_not_called()
    finally:
        rate_limiter.reset()
        app.dependency_overrides.clear()


def test_authenticated_user_with_real_jwt_retains_rls_persistence_and_vt_consent():
    rate_limiter.reset()
    vt_posts: list[bytes] = []

    async def vt_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "www.virustotal.com" and request.method == "GET":
            return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
        if request.url.host == "www.virustotal.com" and request.method == "POST":
            vt_posts.append(request.content)
            return httpx.Response(200, json={"data": {"type": "analysis", "attributes": {"status": "queued"}}})
        return httpx.Response(404)

    settings = _offline_settings(VIRUSTOTAL_API_KEY="vt-auth-secret-key")
    ext_service = ExternalIntelligenceService(
        settings,
        transport=httpx.MockTransport(vt_handler),
        resolver=AsyncMock(return_value=["93.184.216.34"]),
        vt_cooldown=VirusTotalCooldownTracker(),
    )

    saved_calls: list[dict] = []

    async def fake_save_analysis(
        *, user_id, user_jwt, report, submitted_metadata, retained_excerpt, is_saved=False
    ):
        saved_calls.append(
            {
                "user_id": user_id,
                "user_jwt": user_jwt,
                "retained_excerpt": retained_excerpt,
                "is_saved": is_saved,
                "meta": submitted_metadata,
            }
        )
        return report.model_copy(
            update={"id": "uuid-persisted-1", "persisted": True, "is_saved": is_saved}
        )

    mock_store = MagicMock()
    mock_store.save_analysis = AsyncMock(side_effect=fake_save_analysis)

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[analyze_routes.get_analysis_store] = lambda: mock_store
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: GeminiContextualAnalyzer(settings)
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: ext_service

    token = _make_hs256_jwt(sub="verified-user-42", email="alice@example.com")

    try:
        client = TestClient(app)
        # Default authenticated request (save_report omitted/false): MUST NOT persist DB or retain content,
        # even if client sent retain_original=True; VT POST blocked until consent=True; URL query redacted.
        resp_default = client.post(
            "/api/analyze/job",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "content": (
                    "Apply at https://unindexed-auth.example.org/role?token=TOKEN_SECRET "
                    "and pay $120 registration fee."
                ),
                "retain_original": True,
            },
        )
        assert resp_default.status_code == 200
        body_default = resp_default.json()
        assert body_default["id"] is None
        assert body_default["persisted"] is False
        assert body_default["is_saved"] is False
        assert "TOKEN_SECRET" not in json.dumps(body_default)
        assert saved_calls == []
        assert vt_posts == []

        # Non-saved authenticated requests also stay non-persisted across internship, message, email, url
        for ep, body in (
            ("/api/analyze/internship", {"content": "Intern at https://intern.example.org/x?sec=123"}),
            ("/api/analyze/message", {"platform": "Telegram", "content": "Msg https://msg.example.org/y?tok=abc"}),
            ("/api/analyze/email", {"subject": "Offer", "content": "Mail https://mail.example.org/z?k=secret"}),
            ("/api/analyze/url", {"url": "https://url.example.org/apply?token=SECRET_URL_TOK"}),
        ):
            r = client.post(ep, headers={"Authorization": f"Bearer {token}"}, json=body)
            assert r.status_code == 200, ep
            rj = r.json()
            assert rj["id"] is None
            assert rj["persisted"] is False
            assert rj["is_saved"] is False
            assert "SECRET_URL_TOK" not in json.dumps(rj)
        assert saved_calls == []

        # Explicit save_report=True + retain_original=False: persists under RLS, strips query/retained excerpt
        resp_save_no_retain = client.post(
            "/api/analyze/job",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "content": "Apply at https://unindexed-auth.example.org/role?token=TOKEN_SECRET2",
                "save_report": True,
                "retain_original": False,
            },
        )
        assert resp_save_no_retain.status_code == 200
        body_saved = resp_save_no_retain.json()
        assert body_saved["persisted"] is True
        assert body_saved["is_saved"] is True
        assert "TOKEN_SECRET2" not in json.dumps(body_saved)
        assert saved_calls[0]["user_id"] == "verified-user-42"
        assert saved_calls[0]["user_jwt"] == token
        assert saved_calls[0]["retained_excerpt"] is None
        assert saved_calls[0]["is_saved"] is True
        assert vt_posts == []

        # Explicit consent + save_report + retain_original when authenticated
        resp_consent = client.post(
            "/api/analyze/job",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "content": "Apply at https://unindexed-auth2.example.org/role?track=be",
                "retain_original": True,
                "allow_virustotal_submission": True,
                "save_report": True,
            },
        )
        assert resp_consent.status_code == 200
        body_consent = resp_consent.json()
        assert body_consent["persisted"] is True
        assert body_consent["is_saved"] is True
        assert body_consent["external_verification"]["virustotal_result"]["submission_consented"] is True
        assert saved_calls[1]["retained_excerpt"] is not None
        assert saved_calls[1]["is_saved"] is True
        assert len(vt_posts) == 1
    finally:
        rate_limiter.reset()
        app.dependency_overrides.clear()


def test_guest_provider_failure_falls_back_to_deterministic_rules_safely():
    rate_limiter.reset()

    async def failing_ext_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "upstream unavailable"})

    settings = _offline_settings(
        GEMINI_API_KEY="gemini-key-failing",
        GOOGLE_SAFE_BROWSING_API_KEY="gsb-key",
        VIRUSTOTAL_API_KEY="vt-key",
    )
    failing_ai = GeminiContextualAnalyzer(settings)

    async def fail_generate(**_kwargs):
        raise RuntimeError("Simulated provider outage")

    failing_ai._create_client = lambda: SimpleNamespace(  # type: ignore[method-assign]
        aio=SimpleNamespace(models=SimpleNamespace(generate_content=AsyncMock(side_effect=fail_generate)))
    )
    failing_ext = ExternalIntelligenceService(
        settings,
        transport=httpx.MockTransport(failing_ext_handler),
        resolver=AsyncMock(return_value=["93.184.216.34"]),
        vt_cooldown=VirusTotalCooldownTracker(),
    )

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[analyze_routes.get_ai_analyzer] = lambda: failing_ai
    app.dependency_overrides[analyze_routes.get_external_intel] = lambda: failing_ext

    try:
        client = TestClient(app)
        resp = client.post(
            "/api/analyze/job",
            json={
                "content": "Pay $180 refundable deposit via Zelle at https://portal.example.org/apply.",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["id"] is None
        assert body["persisted"] is False
        assert body["analysis_mode"] == "rule_based_only"
        assert body["risk_score"] == body["deterministic_risk_score"] >= 70
        assert body["ai_analysis"]["status"] == "failed"
        assert body["external_verification"]["google_safe_browsing"] == VerificationState.UNAVAILABLE.value
        assert body["external_verification"]["virustotal"] == VerificationState.UNAVAILABLE.value
        assert body["external_verification"]["whois_rdap"] == VerificationState.UNAVAILABLE.value
    finally:
        rate_limiter.reset()
        app.dependency_overrides.clear()


def test_protected_archive_account_and_storage_routes_still_reject_guests():
    settings = _offline_settings()
    app.dependency_overrides[get_settings] = lambda: settings
    expired_jwt = _make_hs256_jwt(expired=True)
    bad_jwt = "malformed.jwt.header"

    try:
        client = TestClient(app)
        for method, path in (
            ("GET", "/api/analyses"),
            ("GET", "/api/analyses/JG-12345678"),
            ("DELETE", "/api/analyses/ana-1"),
            ("GET", "/api/account/me"),
            ("GET", "/api/account/export"),
            ("DELETE", "/api/account/me"),
            ("POST", "/api/files/upload"),
            ("GET", "/api/files/f-1/signed-url"),
            ("DELETE", "/api/files/f-1"),
        ):
            assert client.request(method, path).status_code == 401
            assert (
                client.request(method, path, headers={"Authorization": f"Bearer {expired_jwt}"}).status_code
                == 401
            )
            assert (
                client.request(method, path, headers={"Authorization": f"Bearer {bad_jwt}"}).status_code
                == 401
            )
    finally:
        app.dependency_overrides.clear()


def test_malformed_jwt_returns_401_even_when_supabase_unconfigured():
    rate_limiter.reset()
    unconfigured = Settings(
        _env_file=None,
        SUPABASE_URL="",
        SUPABASE_ANON_KEY="",
        SUPABASE_JWT_SECRET="",
        GEMINI_API_KEY="",
    )
    app.dependency_overrides[get_settings] = lambda: unconfigured
    alg_none_token = jwt.encode({"sub": "u1", "aud": "authenticated"}, key="", algorithm=None)
    valid_looking_hs256 = _make_hs256_jwt()

    try:
        client = TestClient(app)
        for bad in ("not-a-jwt", "header.only", alg_none_token):
            resp = client.post(
                "/api/analyze/job",
                headers={"Authorization": f"Bearer {bad}"},
                json={"content": "Standard job listing requiring technical interviews."},
            )
            assert resp.status_code == 401

        # A structurally valid signed JWT must fail closed (503) rather than downgrade to guest (200)
        unverifiable = client.post(
            "/api/analyze/job",
            headers={"Authorization": f"Bearer {valid_looking_hs256}"},
            json={"content": "Standard job listing requiring technical interviews."},
        )
        assert unverifiable.status_code == 503
    finally:
        rate_limiter.reset()
        app.dependency_overrides.clear()


def test_rate_limiter_expiration_cleanup_and_concurrency(monkeypatch):
    from app.core import rate_limit as rl_module

    rl_module.rate_limiter.reset()
    fake_now = 1000.0
    monkeypatch.setattr(rl_module.time, "monotonic", lambda: fake_now)

    allowed_1, _ = rl_module.rate_limiter.check_and_record("analyze:guest:203.0.113.10", 30)
    assert allowed_1 is True
    assert "analyze:guest:203.0.113.10" in rl_module.rate_limiter._hits

    # Advance past the 60s window and trigger another IP check: dormant expired key must be purged
    fake_now = 1065.0
    allowed_2, _ = rl_module.rate_limiter.check_and_record("analyze:guest:203.0.113.20", 30)
    assert allowed_2 is True
    assert "analyze:guest:203.0.113.10" not in rl_module.rate_limiter._hits
    assert "analyze:guest:203.0.113.20" in rl_module.rate_limiter._hits

    # Advance past the second key's window and run prune_expired(): map empties completely
    fake_now = 1130.0
    removed = rl_module.rate_limiter.prune_expired()
    assert removed == 1
    assert len(rl_module.rate_limiter._hits) == 0

    # Verify thread-safe flood enforcement under concurrent callers (preserve RATE_LIMIT_PER_MINUTE=30)
    rl_module.rate_limiter.reset()

    def _hit(idx: int) -> bool:
        ok, _retry = rl_module.rate_limiter.check_and_record("analyze:guest:concurrent-ip", 30)
        return ok

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(_hit, range(45)))

    assert sum(1 for r in results if r) == 30
    assert sum(1 for r in results if not r) == 15
    rl_module.rate_limiter.reset()


def test_trusted_proxy_ip_extraction_ignores_spoofed_forwarded_for():
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/analyze/job",
        "headers": [(b"x-forwarded-for", b"203.0.113.99, 10.0.0.5")],
        "client": ("198.51.100.10", 50000),
    }
    req = Request(scope)

    # Without TRUSTED_PROXY_IPS, X-Forwarded-For is ignored.
    assert extract_client_ip(req, _offline_settings(TRUSTED_PROXY_IPS="")) == "198.51.100.10"

    # Untrusted direct peer is ignored even when TRUSTED_PROXY_IPS is set.
    assert (
        extract_client_ip(req, _offline_settings(TRUSTED_PROXY_IPS="10.0.0.0/8")) == "198.51.100.10"
    )

    # Trusted proxy peer strips right-to-left and returns external client hop, ignoring attacker-injected left hop.
    proxied_scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/analyze/job",
        "headers": [(b"x-forwarded-for", b"1.2.3.4, 203.0.113.77, 10.0.0.5")],
        "client": ("10.0.0.5", 50000),
    }
    proxied_req = Request(proxied_scope)
    assert (
        extract_client_ip(proxied_req, _offline_settings(TRUSTED_PROXY_IPS="10.0.0.0/8"))
        == "203.0.113.77"
    )


def test_concurrency_flood_guard_returns_503_when_saturated():
    rate_limiter.reset()
    concurrency_guard.reset()
    settings = _offline_settings(ANALYSIS_MAX_CONCURRENT=1)
    assert concurrency_guard.acquire(1) is True

    app.dependency_overrides[get_settings] = lambda: settings
    try:
        client = TestClient(app)
        resp = client.post(
            "/api/analyze/job",
            json={"content": "Normal job posting with technical screening rounds."},
        )
        assert resp.status_code == 503
        assert "Retry-After" in resp.headers
    finally:
        concurrency_guard.release()
        concurrency_guard.reset()
        rate_limiter.reset()
        app.dependency_overrides.clear()
