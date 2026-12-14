import socket

import anyio
from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.main import app
from app.schemas.analysis import (
    AnalysisModule,
    EmailAnalysisRequest,
    ExternalVerificationStatus,
    InternshipAnalysisRequest,
    InvestigationReport,
    JobAnalysisRequest,
    MessageAnalysisRequest,
    UrlAnalysisRequest,
    Verdict,
    VerdictKey,
)


def test_analysis_module_enum_preserves_existing_values_and_adds_offer_letter():
    expected = {
        AnalysisModule.JOB: "job",
        AnalysisModule.INTERNSHIP: "internship",
        AnalysisModule.EMAIL: "email",
        AnalysisModule.MESSAGE: "message",
        AnalysisModule.URL: "url",
        AnalysisModule.DOCUMENT: "document",
        AnalysisModule.IMAGE: "image",
        AnalysisModule.OFFER_LETTER: "offer_letter",
    }
    assert list(AnalysisModule) == list(expected.keys())
    for member, value in expected.items():
        assert member.value == value
        assert AnalysisModule(value) is member

    report = InvestigationReport(
        case_id="JG-OFFER001",
        module=AnalysisModule.OFFER_LETTER,
        title="Offer Letter Review",
        subject_preview="Appointment clauses",
        risk_score=10,
        verdict=Verdict.LIKELY_GENUINE,
        verdict_key=VerdictKey.LIKELY_GENUINE,
        ai_explanation="Sample",
        external_verification=ExternalVerificationStatus(),
    )
    assert report.module == AnalysisModule.OFFER_LETTER


def test_url_analysis_request_valid_multi_url_parsing_and_defaults(monkeypatch):
    def fail_sync_dns(*_args, **_kwargs):
        raise AssertionError("Schema validation must not perform DNS lookups")

    async def fail_async_dns(*_args, **_kwargs):
        raise AssertionError("Schema validation must not perform async DNS lookups")

    monkeypatch.setattr(socket, "getaddrinfo", fail_sync_dns)
    monkeypatch.setattr(anyio, "getaddrinfo", fail_async_dns)

    many_urls = [f"https://portal-{idx}.example.com/apply" for idx in range(1, 13)]
    req = UrlAnalysisRequest(
        title="  Urgent \x00Onboarding Link  ",
        url="HTTPS://Careers.Example.COM:443/apply?role=dev",
        additional_urls=[
            "https://careers.example.com/apply?role=dev",  # duplicate of primary -> deduped
            *many_urls,
            many_urls[0],  # duplicate inside list -> deduped
        ],
        context_notes="  Received via\x07 SMS recruitment message.  ",
    )

    assert req.url == "https://careers.example.com/apply?role=dev"
    assert req.additional_urls == many_urls
    assert req.title == "Urgent Onboarding Link"
    assert req.context_notes == "Received via SMS recruitment message."
    assert req.retain_original is False
    assert req.allow_virustotal_submission is False
    assert req.save_report is False


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "not-a-valid-url",
        "https://",
        "http://localhost/admin",
        "http://127.0.0.1/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://user:pass@careers.example.com/apply",
        "http://\uff10\uff58\uff17\uff46.\uff10\uff58\uff11/",
        "https://careers.example.com:80/apply",
    ],
)
def test_url_analysis_request_rejects_malformed_and_unsafe_urls(bad_url: str):
    with pytest.raises(ValidationError):
        UrlAnalysisRequest(url=bad_url)

    with pytest.raises(ValidationError):
        UrlAnalysisRequest(url="https://careers.example.com/apply", additional_urls=[bad_url])


@pytest.mark.parametrize(
    "bad_scheme_url",
    [
        "ftp://files.example.com/offer.pdf",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "data:text/html,<script>alert(1)</script>",
        "gopher://127.0.0.1:70/",
    ],
)
def test_url_analysis_request_rejects_unsupported_schemes(bad_scheme_url: str):
    with pytest.raises(ValidationError):
        UrlAnalysisRequest(url=bad_scheme_url)


def test_url_analysis_request_forbids_extra_fields():
    with pytest.raises(ValidationError):
        UrlAnalysisRequest(
            url="https://careers.example.com/apply",
            user_id="attacker-spoof",  # type: ignore[call-arg]
        )

    with pytest.raises(ValidationError):
        UrlAnalysisRequest(
            url="https://careers.example.com/apply",
            risk_score=0,  # type: ignore[call-arg]
        )


def test_existing_request_schemas_remain_compatible():
    job = JobAnalysisRequest(content="Backend Software Engineer interview stages.")
    intern = InternshipAnalysisRequest(content="Summer Cloud Internship with engineering mentor.")
    msg = MessageAnalysisRequest(content="Hello from recruiter on WhatsApp.")
    email = EmailAnalysisRequest(content="Interview scheduled with hiring panel tomorrow.")

    for item in (job, intern, msg, email):
        assert item.retain_original is False
        assert item.allow_virustotal_submission is False
        assert item.save_report is False


def test_meta_modules_endpoint_reports_all_eight_modules_accurately():
    client = TestClient(app)
    resp = client.get("/api/meta/modules")
    assert resp.status_code == 200
    payload = resp.json()
    modules = payload["modules"]
    assert len(modules) == 8

    by_id = {m["id"]: m for m in modules}
    assert by_id["job"] == {
        "id": "job",
        "label": "Job Listings",
        "endpoint": "/api/analyze/job",
        "status": "active",
    }
    assert by_id["internship"]["status"] == "active"
    assert by_id["email"]["status"] == "active"
    assert by_id["message"]["status"] == "active"
    assert by_id["url"]["status"] == "active"
    assert by_id["document"]["status"] == "active"
    assert by_id["image"]["status"] == "active"

    assert by_id["offer_letter"]["status"] == "active"
    assert by_id["url"]["endpoint"] == "/api/analyze/url"
    assert by_id["document"]["endpoint"] == "/api/analyze/document"
    assert by_id["image"]["endpoint"] == "/api/analyze/document"
    assert by_id["offer_letter"]["endpoint"] == "/api/analyze/offer-letter"
