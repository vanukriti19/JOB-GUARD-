from datetime import datetime, timezone
from enum import Enum
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.security import sanitize_untrusted_text
from app.core.url_safety import validate_url_syntax


class Verdict(str, Enum):
    LIKELY_GENUINE = "Likely Genuine"
    SUSPICIOUS = "Suspicious"
    HIGH_RISK = "High Risk"


class VerdictKey(str, Enum):
    LIKELY_GENUINE = "likely_genuine"
    SUSPICIOUS = "suspicious"
    FAKE = "fake"


class AnalysisModule(str, Enum):
    JOB = "job"
    INTERNSHIP = "internship"
    EMAIL = "email"
    MESSAGE = "message"
    URL = "url"
    DOCUMENT = "document"
    IMAGE = "image"
    OFFER_LETTER = "offer_letter"


class VerificationState(str, Enum):
    VERIFIED_SAFE = "verified_safe"
    VERIFIED_MALICIOUS = "verified_malicious"
    UNAVAILABLE = "unavailable"
    NOT_APPLICABLE = "not_applicable"


class AIConfidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class AIRiskLevel(str, Enum):
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"


class GeminiStructuredResponse(BaseModel):
    """Strict schema expected from Google Gemini structured JSON output."""

    model_config = ConfigDict(extra="forbid")

    contextual_assessment: str = Field(..., min_length=10, max_length=2500)
    suspicious_patterns: list[str] = Field(default_factory=list, max_length=10)
    supporting_observations: list[str] = Field(default_factory=list, max_length=10)
    missing_information: list[str] = Field(default_factory=list, max_length=10)
    confidence: AIConfidence
    additional_precautions: list[str] = Field(default_factory=list, max_length=10)
    contextual_risk_level: AIRiskLevel = AIRiskLevel.MODERATE


class AIContextualAnalysis(BaseModel):
    """Validated, sanitized Phase 5 AI assessment attached to an investigation dossier."""

    status: Literal["completed", "unavailable", "failed"] = "unavailable"
    provider: str = "gemini"
    model: str | None = None
    contextual_assessment: str = ""
    suspicious_patterns: list[str] = Field(default_factory=list)
    supporting_observations: list[str] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    confidence: AIConfidence = AIConfidence.LOW
    additional_precautions: list[str] = Field(default_factory=list)
    contextual_risk_level: AIRiskLevel | None = None
    ai_risk_adjustment: int = Field(default=0, ge=0, le=35)
    fallback_reason: str | None = None


class EvidenceItem(BaseModel):
    exhibit_code: str = Field(..., examples=["EXH-01"])
    source: str = Field(..., description="Engine or API that produced the evidence")
    summary: str = Field(..., min_length=3)
    excerpt: str | None = Field(default=None, max_length=1000)


class FlagItem(BaseModel):
    code: str
    title: str
    severity: str = Field(pattern="^(low|medium|high|critical)$")
    explanation: str
    evidence_excerpt: str | None = Field(default=None, max_length=500)


class SafeBrowsingProviderResult(BaseModel):
    """Structured per-provider outcome for Google Safe Browsing checks."""

    status: VerificationState = VerificationState.UNAVAILABLE
    checked_urls: list[str] = Field(default_factory=list)
    redacted_urls_count: int = Field(default=0, ge=0)
    threat_types: list[str] = Field(default_factory=list)
    matches_count: int = Field(default=0, ge=0)
    reason: str | None = None
    summary: str = ""


class VirusTotalProviderResult(BaseModel):
    """Structured per-provider outcome for VirusTotal URL reputation checks."""

    status: VerificationState = VerificationState.UNAVAILABLE
    checked_urls: list[str] = Field(default_factory=list)
    redacted_urls_count: int = Field(default=0, ge=0)
    url_ids: list[str] = Field(default_factory=list)
    malicious_count: int = Field(default=0, ge=0)
    suspicious_count: int = Field(default=0, ge=0)
    harmless_count: int = Field(default=0, ge=0)
    undetected_count: int = Field(default=0, ge=0)
    pending_analysis: bool = False
    submission_consented: bool = False
    reason: str | None = None
    summary: str = ""


class RdapProviderResult(BaseModel):
    """Structured per-provider outcome for RDAP domain registration intelligence."""

    status: VerificationState = VerificationState.UNAVAILABLE
    domain: str | None = None
    checked_domains: list[str] = Field(default_factory=list)
    rdap_status_flags: list[str] = Field(default_factory=list)
    creation_date: str | None = None
    expiration_date: str | None = None
    domain_age_days: int | None = Field(default=None, ge=0)
    newly_registered: bool = False
    expired: bool = False
    warnings: list[str] = Field(default_factory=list)
    reason: str | None = None
    summary: str = ""


class UrlInspectionItem(BaseModel):
    """Per-URL local validation, bounded metadata fetch, and provider coverage record."""

    url: str
    local_status: str = "valid"
    fetch_status: str = "not_fetched"
    http_status: int | None = None
    final_url: str | None = None
    redirect_chain: list[str] = Field(default_factory=list)
    content_type: str | None = None
    page_title: str | None = None
    registrable_domain: str | None = None
    error_reason: str | None = None
    gsb_checked: bool = False
    vt_checked: bool = False
    rdap_checked: bool = False


class ExternalVerificationStatus(BaseModel):
    google_safe_browsing: VerificationState = VerificationState.UNAVAILABLE
    virustotal: VerificationState = VerificationState.UNAVAILABLE
    whois_rdap: VerificationState = VerificationState.UNAVAILABLE
    notes: list[str] = Field(default_factory=list)
    checked_urls: list[str] = Field(default_factory=list)
    checked_domain: str | None = None
    blocked_urls_count: int = Field(default=0, ge=0)
    submitted_urls_count: int = Field(default=0, ge=0)
    unchecked_urls: list[str] = Field(default_factory=list)
    url_inspections: list[UrlInspectionItem] = Field(default_factory=list)
    safe_browsing_result: SafeBrowsingProviderResult | None = None
    virustotal_result: VirusTotalProviderResult | None = None
    rdap_result: RdapProviderResult | None = None


class JobAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, max_length=200)
    company_name: str | None = Field(default=None, max_length=160)
    recruiter_contact: str | None = Field(default=None, max_length=200)
    salary_text: str | None = Field(default=None, max_length=120)
    content: str = Field(..., min_length=15, max_length=25000)
    retain_original: bool = False
    allow_virustotal_submission: bool = False
    save_report: bool = False


class InternshipAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, max_length=200)
    organization_name: str | None = Field(default=None, max_length=160)
    recruiter_contact: str | None = Field(default=None, max_length=200)
    stipend_text: str | None = Field(default=None, max_length=120)
    content: str = Field(..., min_length=15, max_length=25000)
    retain_original: bool = False
    allow_virustotal_submission: bool = False
    save_report: bool = False


class MessageAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, max_length=200)
    platform: str = Field(default="WhatsApp", max_length=40)
    sender_handle: str | None = Field(default=None, max_length=160)
    content: str = Field(..., min_length=10, max_length=15000)
    retain_original: bool = False
    allow_virustotal_submission: bool = False
    save_report: bool = False


class EmailAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    subject: str | None = Field(default=None, max_length=240)
    sender_email: str | None = Field(default=None, max_length=200)
    reply_to_email: str | None = Field(default=None, max_length=200)
    raw_headers: str | None = Field(default=None, max_length=10000)
    content: str = Field(..., min_length=15, max_length=25000)
    retain_original: bool = False
    allow_virustotal_submission: bool = False
    save_report: bool = False


class UrlAnalysisRequest(BaseModel):
    """Validated request schema for dedicated Phase 6 URL investigations."""

    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, max_length=200)
    url: str = Field(..., min_length=1, max_length=2048)
    additional_urls: list[str] = Field(default_factory=list)
    context_notes: str | None = Field(default=None, max_length=15000)
    retain_original: bool = False
    allow_virustotal_submission: bool = False
    save_report: bool = False

    @field_validator("url")
    @classmethod
    def _validate_primary_url(cls, value: str) -> str:
        # Pure syntactic & IP/SSRF validation (no DNS lookups or network calls).
        return validate_url_syntax(value).normalized_url

    @field_validator("additional_urls")
    @classmethod
    def _validate_additional_urls(cls, values: list[str]) -> list[str]:
        normalized_list: list[str] = []
        seen: set[str] = set()
        for raw in values:
            normalized = validate_url_syntax(raw).normalized_url
            if normalized not in seen:
                seen.add(normalized)
                normalized_list.append(normalized)
        return normalized_list

    @field_validator("title", "context_notes")
    @classmethod
    def _sanitize_optional_text(cls, value: str | None, info) -> str | None:
        if value is None:
            return None
        max_len = 200 if info.field_name == "title" else 15000
        cleaned = sanitize_untrusted_text(value, max_length=max_len)
        return cleaned or None

    @model_validator(mode="after")
    def _deduplicate_against_primary(self) -> "UrlAnalysisRequest":
        if self.additional_urls:
            self.additional_urls = [u for u in self.additional_urls if u != self.url]
        return self


class UploadedFileSummary(BaseModel):
    """Non-sensitive metadata for a retained private storage attachment linked to an analysis."""

    id: str | None = None
    analysis_id: str | None = None
    bucket_id: str = "investigation-uploads"
    storage_path: str
    original_filename: str
    mime_type: str
    size_bytes: int = Field(..., ge=1)
    sha256_hash: str
    retained: bool = False
    created_at: datetime | str | None = None


class InvestigationReport(BaseModel):
    id: str | None = None
    case_id: str
    module: AnalysisModule
    title: str
    subject_preview: str
    deterministic_risk_score: int = Field(default=0, ge=0, le=100)
    risk_score: int = Field(..., ge=0, le=100)
    scoring_formula: str = "deterministic_rule_score"
    verdict: Verdict
    verdict_key: VerdictKey
    analysis_mode: str = "rule_based_only"
    reasons: list[str] = Field(default_factory=list)
    red_flags: list[FlagItem] = Field(default_factory=list)
    trust_indicators: list[str] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    ai_explanation: str
    ai_analysis: AIContextualAnalysis | None = None
    recommendations: list[str] = Field(default_factory=list)
    recommended_precautions: list[str] = Field(default_factory=list)
    external_verification: ExternalVerificationStatus
    uploaded_files: list[UploadedFileSummary] = Field(default_factory=list)
    persisted: bool = False
    is_saved: bool = False
    investigator_note: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
