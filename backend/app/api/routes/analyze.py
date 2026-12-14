import asyncio

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status

from app.core.auth import AuthenticatedUser, get_optional_bearer_token
from app.core.config import Settings, get_settings
from app.core.file_validation import read_bounded_upload_bytes
from app.core.logging_utils import get_bureau_logger
from app.core.rate_limit import enforce_analysis_rate_limit
from app.core.security import sanitize_untrusted_text
from app.schemas.analysis import (
    AnalysisModule,
    EmailAnalysisRequest,
    ExternalVerificationStatus,
    InternshipAnalysisRequest,
    InvestigationReport,
    JobAnalysisRequest,
    MessageAnalysisRequest,
    UploadedFileSummary,
    UrlAnalysisRequest,
)
from app.services.ai_analyzer import GeminiContextualAnalyzer, merge_ai_into_report
from app.services.analysis_store import SupabaseUserAnalysisStore
from app.services.document_parser import SecureDocumentParser
from app.services.ocr_engine import LocalOCRService
from app.services.external_intel import (
    SHARED_VT_COOLDOWN,
    ExternalIntelligenceService,
    merge_external_intel_into_report,
    reconcile_url_inspections,
)
from app.services.rule_engine import (
    _redact_urls_in_text,
    analyze_document_submission,
    analyze_email_submission,
    analyze_internship_submission,
    analyze_job_submission,
    analyze_message_submission,
    analyze_offer_letter_submission,
    analyze_url_submission,
)
from app.services.url_inspector import UrlMetadataInspector, format_url_for_storage

router = APIRouter(prefix="/analyze", tags=["detection-engines"])
logger = get_bureau_logger("jobguard.analyze")


def get_analysis_store(settings: Settings = Depends(get_settings)) -> SupabaseUserAnalysisStore:
    return SupabaseUserAnalysisStore(settings)


def get_ai_analyzer(settings: Settings = Depends(get_settings)) -> GeminiContextualAnalyzer:
    return GeminiContextualAnalyzer(settings)


def get_external_intel(settings: Settings = Depends(get_settings)) -> ExternalIntelligenceService:
    return ExternalIntelligenceService(settings, vt_cooldown=SHARED_VT_COOLDOWN)


def get_url_inspector(settings: Settings = Depends(get_settings)) -> UrlMetadataInspector:
    return UrlMetadataInspector(
        total_timeout_seconds=settings.URL_INSPECTOR_TOTAL_TIMEOUT_SECONDS
    )


def get_ocr_service(settings: Settings = Depends(get_settings)) -> LocalOCRService:
    return LocalOCRService(
        preferred_engine=settings.OCR_ENGINE,
        tesseract_cmd=settings.TESSERACT_CMD,
        timeout_seconds=settings.OCR_TIMEOUT_SECONDS,
        max_concurrent=settings.OCR_MAX_CONCURRENT,
    )


def get_document_parser(
    settings: Settings = Depends(get_settings),
    ocr_service: LocalOCRService = Depends(get_ocr_service),
) -> SecureDocumentParser:
    return SecureDocumentParser(
        max_size_mb=settings.MAX_UPLOAD_SIZE_MB,
        parser_timeout_seconds=max(15.0, settings.OCR_TIMEOUT_SECONDS + 5.0),
        enable_ocr=True,
        ocr_service=ocr_service,
    )


async def _run_hybrid_and_persist(
    *,
    current_user: AuthenticatedUser | None,
    user_jwt: str | None,
    store: SupabaseUserAnalysisStore,
    ai_analyzer: GeminiContextualAnalyzer,
    external_intel: ExternalIntelligenceService | None = None,
    url_inspector: UrlMetadataInspector | None = None,
    explicit_urls: list[str] | None = None,
    rule_report: InvestigationReport,
    submission_fields: dict[str, str | None],
    submitted_metadata: dict,
    retained_excerpt: str | None,
    allow_virustotal_submission: bool = False,
    retain_original: bool = False,
    save_report: bool = False,
    retained_file_payload: dict | None = None,
) -> InvestigationReport:
    """Execute rule, AI, external-intel, and URL-inspector pipelines; enforce auth & retention rules."""
    is_authenticated = current_user is not None and bool(user_jwt)
    effective_is_saved = bool(save_report and is_authenticated)
    should_persist = effective_is_saved

    # Guests and non-saved reports never persist to Supabase or retain originals/files.
    effective_retain = bool(retain_original and should_persist)
    effective_vt_submission = bool(allow_virustotal_submission and is_authenticated)
    effective_excerpt = retained_excerpt if effective_retain else None
    ai_submission_fields: dict[str, str | None] = (
        submission_fields
        if effective_retain
        else {
            key: (
                _redact_urls_in_text(val, redact_query_params=True)
                if val is not None
                else None
            )
            for key, val in submission_fields.items()
        }
    )

    inspections = None
    if external_intel is not None and url_inspector is not None and explicit_urls is not None:
        if explicit_urls:
            ai_result, external_status, inspections = await asyncio.gather(
                ai_analyzer.analyze(report=rule_report, submission_fields=ai_submission_fields),
                external_intel.analyze(
                    submission_fields=submission_fields,
                    allow_virustotal_submission=effective_vt_submission,
                    retain_original=effective_retain,
                    explicit_urls=explicit_urls,
                ),
                url_inspector.inspect_many(
                    explicit_urls,
                    retain_original=effective_retain,
                ),
            )
        else:
            ai_result, external_status = await asyncio.gather(
                ai_analyzer.analyze(report=rule_report, submission_fields=ai_submission_fields),
                external_intel.analyze(
                    submission_fields=submission_fields,
                    allow_virustotal_submission=effective_vt_submission,
                    retain_original=effective_retain,
                    explicit_urls=[],
                ),
            )
            inspections = []
    elif external_intel is not None:
        ai_result, external_status = await asyncio.gather(
            ai_analyzer.analyze(report=rule_report, submission_fields=ai_submission_fields),
            external_intel.analyze(
                submission_fields=submission_fields,
                allow_virustotal_submission=effective_vt_submission,
                retain_original=effective_retain,
                explicit_urls=explicit_urls,
            ),
        )
    elif url_inspector is not None and explicit_urls is not None:
        if explicit_urls:
            ai_result, inspections = await asyncio.gather(
                ai_analyzer.analyze(report=rule_report, submission_fields=ai_submission_fields),
                url_inspector.inspect_many(
                    explicit_urls,
                    retain_original=effective_retain,
                ),
            )
        else:
            ai_result = await ai_analyzer.analyze(
                report=rule_report,
                submission_fields=ai_submission_fields,
            )
            inspections = []
        external_status = ExternalVerificationStatus(submitted_urls_count=len(explicit_urls))
    else:
        ai_result = await ai_analyzer.analyze(
            report=rule_report,
            submission_fields=ai_submission_fields,
        )
        external_status = None

    if external_status is not None and inspections:
        external_status = reconcile_url_inspections(external_status, inspections)

    combined_report = merge_ai_into_report(rule_report, ai_result)
    if external_status is not None:
        combined_report = merge_external_intel_into_report(combined_report, external_status)

    if should_persist:
        assert current_user is not None and user_jwt is not None
        enriched_metadata = {
            **submitted_metadata,
            "retain_original": effective_retain,
            "allow_virustotal_submission": effective_vt_submission,
            "analysis_mode": combined_report.analysis_mode,
            "deterministic_risk_score": combined_report.deterministic_risk_score,
            "scoring_formula": combined_report.scoring_formula,
            "ai_analysis": (
                combined_report.ai_analysis.model_dump()
                if combined_report.ai_analysis
                else None
            ),
        }
        save_kwargs = {
            "user_id": current_user.id,
            "user_jwt": user_jwt,
            "report": combined_report,
            "submitted_metadata": enriched_metadata,
            "retained_excerpt": effective_excerpt,
        }
        if effective_is_saved:
            save_kwargs["is_saved"] = True
        result_report = await store.save_analysis(**save_kwargs)

        if effective_retain and retained_file_payload is not None and result_report.id:
            try:
                file_row = await store.save_retained_file(
                    user_id=current_user.id,
                    user_jwt=user_jwt,
                    analysis_id=result_report.id,
                    safe_filename=retained_file_payload["safe_filename"],
                    mime_type=retained_file_payload["mime_type"],
                    content=retained_file_payload["content"],
                    sha256_hash=retained_file_payload["sha256_hash"],
                )
                result_report = result_report.model_copy(
                    update={"uploaded_files": [UploadedFileSummary.model_validate(file_row)]}
                )
            except Exception:
                try:
                    await store.delete_analysis(
                        user_id=current_user.id,
                        user_jwt=user_jwt,
                        analysis_id=result_report.id,
                    )
                except Exception:
                    pass
                raise
    else:
        result_report = combined_report.model_copy(
            update={"id": None, "persisted": False, "is_saved": False, "uploaded_files": []}
        )

    flag_codes = [f.code for f in result_report.red_flags]
    logger.info(
        "analysis_completed case_id=%s auth_mode=%s module=%s mode=%s verdict=%s det_score=%d risk_score=%d ai_status=%s gsb=%s vt=%s rdap=%s flags=%s persisted=%s",
        result_report.case_id,
        "authenticated" if is_authenticated else "guest",
        result_report.module.value,
        result_report.analysis_mode,
        result_report.verdict_key.value,
        result_report.deterministic_risk_score,
        result_report.risk_score,
        result_report.ai_analysis.status if result_report.ai_analysis else "none",
        result_report.external_verification.google_safe_browsing.value,
        result_report.external_verification.virustotal.value,
        result_report.external_verification.whois_rdap.value,
        ",".join(flag_codes) or "none",
        result_report.persisted,
    )
    return result_report


@router.post("/job", response_model=InvestigationReport)
async def analyze_job(
    payload: JobAnalysisRequest,
    current_user: AuthenticatedUser | None = Depends(enforce_analysis_rate_limit),
    user_jwt: str | None = Depends(get_optional_bearer_token),
    store: SupabaseUserAnalysisStore = Depends(get_analysis_store),
    ai_analyzer: GeminiContextualAnalyzer = Depends(get_ai_analyzer),
    external_intel: ExternalIntelligenceService = Depends(get_external_intel),
) -> InvestigationReport:
    """Analyze a job listing using rules, AI, and external intel (guest or authenticated RLS)."""
    is_authenticated = current_user is not None and bool(user_jwt)
    effective_retain = bool(is_authenticated and payload.save_report and payload.retain_original)
    rule_report = analyze_job_submission(
        payload,
        redact_query_params=not effective_retain,
    )
    retained = (
        sanitize_untrusted_text(payload.content, 4000)
        if effective_retain
        else None
    )
    return await _run_hybrid_and_persist(
        current_user=current_user,
        user_jwt=user_jwt,
        store=store,
        ai_analyzer=ai_analyzer,
        external_intel=external_intel,
        rule_report=rule_report,
        submission_fields={
            "title": payload.title,
            "company_name": payload.company_name,
            "recruiter_contact": payload.recruiter_contact,
            "salary_text": payload.salary_text,
            "content": payload.content,
        },
        submitted_metadata={
            "module": "job",
            "has_company": bool(payload.company_name),
            "retain_original": effective_retain,
        },
        retained_excerpt=retained,
        allow_virustotal_submission=payload.allow_virustotal_submission,
        retain_original=payload.retain_original,
        save_report=payload.save_report,
    )


@router.post("/internship", response_model=InvestigationReport)
async def analyze_internship(
    payload: InternshipAnalysisRequest,
    current_user: AuthenticatedUser | None = Depends(enforce_analysis_rate_limit),
    user_jwt: str | None = Depends(get_optional_bearer_token),
    store: SupabaseUserAnalysisStore = Depends(get_analysis_store),
    ai_analyzer: GeminiContextualAnalyzer = Depends(get_ai_analyzer),
    external_intel: ExternalIntelligenceService = Depends(get_external_intel),
) -> InvestigationReport:
    """Analyze an internship offer using rules, AI, and external intel (guest or authenticated)."""
    is_authenticated = current_user is not None and bool(user_jwt)
    effective_retain = bool(is_authenticated and payload.save_report and payload.retain_original)
    rule_report = analyze_internship_submission(
        payload,
        redact_query_params=not effective_retain,
    )
    retained = (
        sanitize_untrusted_text(payload.content, 4000)
        if effective_retain
        else None
    )
    return await _run_hybrid_and_persist(
        current_user=current_user,
        user_jwt=user_jwt,
        store=store,
        ai_analyzer=ai_analyzer,
        external_intel=external_intel,
        rule_report=rule_report,
        submission_fields={
            "title": payload.title,
            "organization_name": payload.organization_name,
            "recruiter_contact": payload.recruiter_contact,
            "stipend_text": payload.stipend_text,
            "content": payload.content,
        },
        submitted_metadata={
            "module": "internship",
            "has_organization": bool(payload.organization_name),
            "retain_original": effective_retain,
        },
        retained_excerpt=retained,
        allow_virustotal_submission=payload.allow_virustotal_submission,
        retain_original=payload.retain_original,
        save_report=payload.save_report,
    )


@router.post("/message", response_model=InvestigationReport)
async def analyze_message(
    payload: MessageAnalysisRequest,
    current_user: AuthenticatedUser | None = Depends(enforce_analysis_rate_limit),
    user_jwt: str | None = Depends(get_optional_bearer_token),
    store: SupabaseUserAnalysisStore = Depends(get_analysis_store),
    ai_analyzer: GeminiContextualAnalyzer = Depends(get_ai_analyzer),
    external_intel: ExternalIntelligenceService = Depends(get_external_intel),
) -> InvestigationReport:
    """Analyze a WhatsApp, Telegram, or SMS message (guest or authenticated)."""
    is_authenticated = current_user is not None and bool(user_jwt)
    effective_retain = bool(is_authenticated and payload.save_report and payload.retain_original)
    rule_report = analyze_message_submission(
        payload,
        redact_query_params=not effective_retain,
    )
    retained = (
        sanitize_untrusted_text(payload.content, 4000)
        if effective_retain
        else None
    )
    return await _run_hybrid_and_persist(
        current_user=current_user,
        user_jwt=user_jwt,
        store=store,
        ai_analyzer=ai_analyzer,
        external_intel=external_intel,
        rule_report=rule_report,
        submission_fields={
            "title": payload.title,
            "platform": payload.platform,
            "sender_handle": payload.sender_handle,
            "content": payload.content,
        },
        submitted_metadata={
            "module": "message",
            "platform": sanitize_untrusted_text(payload.platform, 40),
            "retain_original": effective_retain,
        },
        retained_excerpt=retained,
        allow_virustotal_submission=payload.allow_virustotal_submission,
        retain_original=payload.retain_original,
        save_report=payload.save_report,
    )


@router.post("/email", response_model=InvestigationReport)
async def analyze_email(
    payload: EmailAnalysisRequest,
    current_user: AuthenticatedUser | None = Depends(enforce_analysis_rate_limit),
    user_jwt: str | None = Depends(get_optional_bearer_token),
    store: SupabaseUserAnalysisStore = Depends(get_analysis_store),
    ai_analyzer: GeminiContextualAnalyzer = Depends(get_ai_analyzer),
    external_intel: ExternalIntelligenceService = Depends(get_external_intel),
) -> InvestigationReport:
    """Analyze a recruitment email using rules, AI, and external intel (guest or authenticated)."""
    is_authenticated = current_user is not None and bool(user_jwt)
    effective_retain = bool(is_authenticated and payload.save_report and payload.retain_original)
    rule_report = analyze_email_submission(
        payload,
        redact_query_params=not effective_retain,
    )
    retained = (
        sanitize_untrusted_text(payload.content, 4000)
        if effective_retain
        else None
    )
    return await _run_hybrid_and_persist(
        current_user=current_user,
        user_jwt=user_jwt,
        store=store,
        ai_analyzer=ai_analyzer,
        external_intel=external_intel,
        rule_report=rule_report,
        submission_fields={
            "subject": payload.subject,
            "sender_email": payload.sender_email,
            "reply_to_email": payload.reply_to_email,
            "raw_headers": payload.raw_headers,
            "content": payload.content,
        },
        submitted_metadata={
            "module": "email",
            "has_raw_headers": bool(payload.raw_headers),
            "retain_original": effective_retain,
        },
        retained_excerpt=retained,
        allow_virustotal_submission=payload.allow_virustotal_submission,
        retain_original=payload.retain_original,
        save_report=payload.save_report,
    )


@router.post("/url", response_model=InvestigationReport)
async def analyze_url(
    payload: UrlAnalysisRequest,
    current_user: AuthenticatedUser | None = Depends(enforce_analysis_rate_limit),
    user_jwt: str | None = Depends(get_optional_bearer_token),
    store: SupabaseUserAnalysisStore = Depends(get_analysis_store),
    ai_analyzer: GeminiContextualAnalyzer = Depends(get_ai_analyzer),
    external_intel: ExternalIntelligenceService = Depends(get_external_intel),
    url_inspector: UrlMetadataInspector = Depends(get_url_inspector),
) -> InvestigationReport:
    """Analyze one or more suspicious URLs using rules, pinned-IP safe fetch, AI, and external intel."""
    is_authenticated = current_user is not None and bool(user_jwt)
    effective_retain = bool(payload.retain_original and is_authenticated and payload.save_report)
    all_urls = [payload.url, *payload.additional_urls]
    sanitized_urls = [
        format_url_for_storage(u, retain_original=effective_retain) for u in all_urls
    ]

    rule_report = analyze_url_submission(
        payload,
        redact_query_params=not effective_retain,
    )
    retained = (
        sanitize_untrusted_text(
            "\n".join(p for p in (*all_urls, payload.context_notes or "") if p),
            4000,
        )
        if effective_retain
        else None
    )
    return await _run_hybrid_and_persist(
        current_user=current_user,
        user_jwt=user_jwt,
        store=store,
        ai_analyzer=ai_analyzer,
        external_intel=external_intel,
        url_inspector=url_inspector,
        explicit_urls=all_urls,
        rule_report=rule_report,
        submission_fields={
            "title": payload.title,
            "urls": "\n".join(sanitized_urls),
            "context_notes": payload.context_notes,
            "content": "\n".join(
                p for p in (*sanitized_urls, payload.context_notes or "") if p
            ),
        },
        submitted_metadata={
            "module": "url",
            "url_count": len(all_urls),
            "has_context_notes": bool(payload.context_notes),
            "retain_original": effective_retain,
        },
        retained_excerpt=retained,
        allow_virustotal_submission=payload.allow_virustotal_submission,
        retain_original=payload.retain_original,
        save_report=payload.save_report,
    )


async def _analyze_uploaded_file_common(
    *,
    target_module: AnalysisModule,
    file: UploadFile,
    title: str | None,
    context_notes: str | None,
    retain_original: bool,
    allow_virustotal_submission: bool,
    save_report: bool,
    current_user: AuthenticatedUser | None,
    user_jwt: str | None,
    settings: Settings,
    store: SupabaseUserAnalysisStore,
    ai_analyzer: GeminiContextualAnalyzer,
    external_intel: ExternalIntelligenceService,
    url_inspector: UrlMetadataInspector,
    document_parser: SecureDocumentParser,
    claimed_company: str | None = None,
    recruiter_email: str | None = None,
    offered_compensation: str | None = None,
) -> InvestigationReport:
    """Shared bounded extraction, OCR, hybrid analysis, and opt-in persistence pipeline."""
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    raw_bytes = await read_bounded_upload_bytes(
        file,
        max_bytes=max_bytes,
        max_size_mb=settings.MAX_UPLOAD_SIZE_MB,
    )

    extraction = await document_parser.extract_document(
        filename=file.filename or "upload.bin",
        content=raw_bytes,
        mime_type=file.content_type,
    )

    if extraction.extraction_status == "rejected":
        reason = extraction.error_reason or ""
        if reason == "validation_http_413":
            http_status = status.HTTP_413_CONTENT_TOO_LARGE
        elif reason.startswith("validation_http_400"):
            http_status = status.HTTP_400_BAD_REQUEST
        else:
            http_status = status.HTTP_422_UNPROCESSABLE_ENTITY
        raise HTTPException(
            status_code=http_status,
            detail=(
                extraction.warnings[0]
                if extraction.warnings
                else "Uploaded document failed safety validation."
            ),
        )

    if extraction.extraction_status == "resource_limited":
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                extraction.warnings[0]
                if extraction.warnings
                else "OCR worker pool is busy handling concurrent documents. Please retry shortly."
            ),
            headers={"Retry-After": "2"},
        )

    if extraction.extraction_status == "engine_unavailable":
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                extraction.warnings[0]
                if extraction.warnings
                else "Local OCR engine is not available on this server."
            ),
        )

    if extraction.extraction_status in ("ocr_required", "unreadable"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                extraction.warnings[0]
                if extraction.warnings
                else "No readable text could be extracted from the uploaded image or scanned PDF."
            ),
        )

    if extraction.extraction_status == "encrypted":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                extraction.warnings[0]
                if extraction.warnings
                else "Uploaded PDF is encrypted or password-protected."
            ),
        )

    if extraction.extraction_status == "malformed":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                extraction.warnings[0]
                if extraction.warnings
                else "Uploaded document is malformed or unreadable."
            ),
        )

    if extraction.extraction_status == "timed_out":
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=(
                extraction.warnings[0]
                if extraction.warnings
                else "Document extraction timed out."
            ),
        )

    is_authenticated = current_user is not None and bool(user_jwt)
    effective_save = bool(save_report and is_authenticated)
    effective_retain = bool(retain_original and is_authenticated and effective_save)

    clean_title = sanitize_untrusted_text(title or "", 160) or None
    clean_notes = sanitize_untrusted_text(context_notes or "", 15000) or None
    clean_company = sanitize_untrusted_text(claimed_company or "", 160) or None
    clean_recruiter_email = sanitize_untrusted_text(recruiter_email or "", 200) or None
    clean_compensation = sanitize_untrusted_text(offered_compensation or "", 120) or None

    offer_signals: dict[str, object] | None = None
    if target_module == AnalysisModule.OFFER_LETTER:
        rule_report, offer_signals = analyze_offer_letter_submission(
            title=clean_title,
            safe_filename=extraction.safe_filename,
            file_type=extraction.file_type,
            extraction_status=extraction.extraction_status,
            extracted_text=extraction.extracted_text,
            document_metadata=extraction.metadata,
            extracted_urls=extraction.extracted_urls,
            warnings=extraction.warnings,
            page_count=extraction.page_count,
            claimed_company=clean_company,
            recruiter_email=clean_recruiter_email,
            offered_compensation=clean_compensation,
            context_notes=clean_notes,
            redact_query_params=not effective_retain,
        )
    else:
        rule_report = analyze_document_submission(
            title=clean_title,
            safe_filename=extraction.safe_filename,
            file_type=extraction.file_type,
            extraction_status=extraction.extraction_status,
            extracted_text=extraction.extracted_text,
            document_metadata=extraction.metadata,
            extracted_urls=extraction.extracted_urls,
            warnings=extraction.warnings,
            page_count=extraction.page_count,
            context_notes=clean_notes,
            redact_query_params=not effective_retain,
        )

    sanitized_urls = [
        format_url_for_storage(u, retain_original=effective_retain)
        for u in extraction.extracted_urls
    ]
    safe_extracted_text = _redact_urls_in_text(
        sanitize_untrusted_text(extraction.extracted_text, 12000),
        redact_query_params=not effective_retain,
    )
    safe_notes = _redact_urls_in_text(
        clean_notes or "",
        redact_query_params=not effective_retain,
    )

    submission_fields: dict[str, str | None] = {
        "title": clean_title or str(extraction.metadata.get("subject") or "") or None,
        "file_type": extraction.file_type,
        "urls": "\n".join(sanitized_urls) if sanitized_urls else None,
        "context_notes": safe_notes or None,
        "content": "\n".join(p for p in (safe_extracted_text, safe_notes) if p),
    }
    if target_module == AnalysisModule.OFFER_LETTER:
        if clean_company:
            submission_fields["claimed_company"] = clean_company
        if clean_recruiter_email:
            submission_fields["recruiter_email"] = clean_recruiter_email
        if clean_compensation:
            submission_fields["offered_compensation"] = clean_compensation
        if offer_signals:
            missing = offer_signals.get("missing_elements") or []
            if missing:
                submission_fields["missing_offer_elements"] = ", ".join(str(m) for m in missing)
            corp_domains = offer_signals.get("corporate_domains") or []
            if corp_domains:
                submission_fields["detected_corporate_domains"] = ", ".join(
                    str(d) for d in corp_domains
                )
    if extraction.file_type == "eml":
        submission_fields["sender_email"] = (
            sanitize_untrusted_text(str(extraction.metadata.get("from") or ""), 200) or None
        )
        submission_fields["reply_to_email"] = (
            sanitize_untrusted_text(str(extraction.metadata.get("reply_to") or ""), 200) or None
        )
        submission_fields["return_path"] = (
            sanitize_untrusted_text(str(extraction.metadata.get("return_path") or ""), 200) or None
        )

    retained_excerpt = (
        sanitize_untrusted_text(extraction.extracted_text, 4000)
        if effective_retain
        else None
    )
    retained_file_payload = (
        {
            "safe_filename": extraction.safe_filename,
            "mime_type": extraction.mime_type,
            "content": raw_bytes,
            "sha256_hash": extraction.sha256_hash,
        }
        if effective_retain
        else None
    )

    submitted_meta: dict[str, object] = {
        "module": target_module.value,
        "file_type": extraction.file_type,
        "safe_filename": extraction.safe_filename,
        "sha256_hash": extraction.sha256_hash,
        "size_bytes": extraction.size_bytes,
        "page_count": extraction.page_count,
        "partial_extraction": extraction.partial_extraction,
        "extracted_urls_count": len(extraction.extracted_urls),
        "ocr_used": bool(extraction.metadata.get("ocr_used", False)),
        "ocr_engine": extraction.metadata.get("ocr_engine"),
        "ocr_pages_count": len(extraction.metadata.get("ocr_pages") or []),
        "retain_original": effective_retain,
    }
    if target_module == AnalysisModule.OFFER_LETTER and offer_signals is not None:
        submitted_meta["offer_signals"] = {
            "has_position": bool(offer_signals.get("has_position")),
            "has_compensation": bool(offer_signals.get("has_compensation")),
            "has_joining_date": bool(offer_signals.get("has_joining_date")),
            "has_company_or_contact": bool(offer_signals.get("has_company_or_contact")),
            "missing_elements": list(offer_signals.get("missing_elements") or []),
            "corporate_domains": list(offer_signals.get("corporate_domains") or []),
        }

    return await _run_hybrid_and_persist(
        current_user=current_user,
        user_jwt=user_jwt,
        store=store,
        ai_analyzer=ai_analyzer,
        external_intel=external_intel,
        url_inspector=url_inspector,
        explicit_urls=extraction.extracted_urls,
        rule_report=rule_report,
        submission_fields=submission_fields,
        submitted_metadata=submitted_meta,
        retained_excerpt=retained_excerpt,
        allow_virustotal_submission=allow_virustotal_submission,
        retain_original=retain_original,
        save_report=save_report,
        retained_file_payload=retained_file_payload,
    )


@router.post("/document", response_model=InvestigationReport)
async def analyze_document(
    file: UploadFile = File(...),
    title: str | None = Form(default=None, max_length=200),
    context_notes: str | None = Form(default=None, max_length=15000),
    retain_original: bool = Form(default=False),
    allow_virustotal_submission: bool = Form(default=False),
    save_report: bool = Form(default=False),
    current_user: AuthenticatedUser | None = Depends(enforce_analysis_rate_limit),
    user_jwt: str | None = Depends(get_optional_bearer_token),
    settings: Settings = Depends(get_settings),
    store: SupabaseUserAnalysisStore = Depends(get_analysis_store),
    ai_analyzer: GeminiContextualAnalyzer = Depends(get_ai_analyzer),
    external_intel: ExternalIntelligenceService = Depends(get_external_intel),
    url_inspector: UrlMetadataInspector = Depends(get_url_inspector),
    document_parser: SecureDocumentParser = Depends(get_document_parser),
) -> InvestigationReport:
    """Extract and analyze PDF, DOCX, TXT, EML, or OCR image (PNG/JPG/JPEG/WEBP) uploads."""
    return await _analyze_uploaded_file_common(
        target_module=AnalysisModule.DOCUMENT,
        file=file,
        title=title,
        context_notes=context_notes,
        retain_original=retain_original,
        allow_virustotal_submission=allow_virustotal_submission,
        save_report=save_report,
        current_user=current_user,
        user_jwt=user_jwt,
        settings=settings,
        store=store,
        ai_analyzer=ai_analyzer,
        external_intel=external_intel,
        url_inspector=url_inspector,
        document_parser=document_parser,
    )


@router.post("/offer-letter", response_model=InvestigationReport)
async def analyze_offer_letter(
    file: UploadFile = File(...),
    title: str | None = Form(default=None, max_length=200),
    claimed_company: str | None = Form(default=None, max_length=160),
    recruiter_email: str | None = Form(default=None, max_length=200),
    offered_compensation: str | None = Form(default=None, max_length=120),
    context_notes: str | None = Form(default=None, max_length=15000),
    retain_original: bool = Form(default=False),
    allow_virustotal_submission: bool = Form(default=False),
    save_report: bool = Form(default=False),
    current_user: AuthenticatedUser | None = Depends(enforce_analysis_rate_limit),
    user_jwt: str | None = Depends(get_optional_bearer_token),
    settings: Settings = Depends(get_settings),
    store: SupabaseUserAnalysisStore = Depends(get_analysis_store),
    ai_analyzer: GeminiContextualAnalyzer = Depends(get_ai_analyzer),
    external_intel: ExternalIntelligenceService = Depends(get_external_intel),
    url_inspector: UrlMetadataInspector = Depends(get_url_inspector),
    document_parser: SecureDocumentParser = Depends(get_document_parser),
) -> InvestigationReport:
    """Dedicated offer-letter and appointment-letter fraud analysis across supported document and OCR formats."""
    return await _analyze_uploaded_file_common(
        target_module=AnalysisModule.OFFER_LETTER,
        file=file,
        title=title,
        context_notes=context_notes,
        retain_original=retain_original,
        allow_virustotal_submission=allow_virustotal_submission,
        save_report=save_report,
        current_user=current_user,
        user_jwt=user_jwt,
        settings=settings,
        store=store,
        ai_analyzer=ai_analyzer,
        external_intel=external_intel,
        url_inspector=url_inspector,
        document_parser=document_parser,
        claimed_company=claimed_company,
        recruiter_email=recruiter_email,
        offered_compensation=offered_compensation,
    )
