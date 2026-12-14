from typing import Any
from urllib.parse import quote
from uuid import uuid4

from fastapi import HTTPException, status
import httpx

from app.core.config import Settings
from app.core.url_safety import URLSafetyError, redact_urls_in_text
from app.schemas.analysis import (
    AIContextualAnalysis,
    AnalysisModule,
    EvidenceItem,
    ExternalVerificationStatus,
    FlagItem,
    InvestigationReport,
    Verdict,
    VerdictKey,
)
from app.services.external_intel import sanitize_url_for_external_lookup
from app.services.rule_engine import sanitize_report_urls

UUID_PATH_RE = (
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _strip_urls_for_non_retention(raw_urls: list[str]) -> list[str]:
    sanitized: list[str] = []
    for raw_url in raw_urls:
        try:
            stripped, _ = sanitize_url_for_external_lookup(raw_url, strip_all_query_params=True)
            if stripped not in sanitized:
                sanitized.append(stripped)
        except URLSafetyError:
            continue
    return sanitized


def _prepare_external_verification_for_storage(
    ext: ExternalVerificationStatus,
    *,
    retain_original: bool,
) -> ExternalVerificationStatus:
    """Ensure full query strings and reversible VT URL IDs are never persisted when retain_original=False."""
    if retain_original:
        return ext

    safe_sb = (
        ext.safe_browsing_result.model_copy(
            update={"checked_urls": _strip_urls_for_non_retention(ext.safe_browsing_result.checked_urls)}
        )
        if ext.safe_browsing_result is not None
        else None
    )
    safe_vt = (
        ext.virustotal_result.model_copy(
            update={
                "checked_urls": _strip_urls_for_non_retention(ext.virustotal_result.checked_urls),
                "url_ids": [],
            }
        )
        if ext.virustotal_result is not None
        else None
    )
    safe_inspections = []
    for item in ext.url_inspections:
        safe_url_list = _strip_urls_for_non_retention([item.url]) if item.url else []
        safe_final_list = (
            _strip_urls_for_non_retention([item.final_url]) if item.final_url else []
        )
        safe_inspections.append(
            item.model_copy(
                update={
                    "url": (
                        safe_url_list[0]
                        if safe_url_list
                        else ("[redacted]" if item.url else "")
                    ),
                    "final_url": (
                        safe_final_list[0]
                        if safe_final_list
                        else ("[redacted]" if item.final_url else None)
                    ),
                    "redirect_chain": _strip_urls_for_non_retention(item.redirect_chain),
                }
            )
        )

    return ext.model_copy(
        update={
            "checked_urls": _strip_urls_for_non_retention(ext.checked_urls),
            "unchecked_urls": _strip_urls_for_non_retention(ext.unchecked_urls),
            "url_inspections": safe_inspections,
            "safe_browsing_result": safe_sb,
            "virustotal_result": safe_vt,
        }
    )


def _redact_metadata_strings(value: Any) -> Any:
    """Recursively strip URL query params, credentials, and opaque tokens from persisted metadata."""
    if isinstance(value, str):
        return redact_urls_in_text(value, redact_query_params=True)
    if isinstance(value, list):
        return [_redact_metadata_strings(item) for item in value]
    if isinstance(value, tuple):
        return [_redact_metadata_strings(item) for item in value]
    if isinstance(value, dict):
        return {k: _redact_metadata_strings(v) for k, v in value.items()}
    return value


def _sanitize_ai_analysis_for_non_retained(
    ai_analysis: AIContextualAnalysis | None,
) -> AIContextualAnalysis | None:
    if ai_analysis is None:
        return None
    return ai_analysis.model_copy(
        update={
            "contextual_assessment": redact_urls_in_text(
                ai_analysis.contextual_assessment,
                redact_query_params=True,
            ),
            "suspicious_patterns": [
                redact_urls_in_text(item, redact_query_params=True)
                for item in ai_analysis.suspicious_patterns
            ],
            "supporting_observations": [
                redact_urls_in_text(item, redact_query_params=True)
                for item in ai_analysis.supporting_observations
            ],
            "missing_information": [
                redact_urls_in_text(item, redact_query_params=True)
                for item in ai_analysis.missing_information
            ],
            "additional_precautions": [
                redact_urls_in_text(item, redact_query_params=True)
                for item in ai_analysis.additional_precautions
            ],
        }
    )


def _sanitize_report_for_non_retained_storage(report: InvestigationReport) -> InvestigationReport:
    """Defense-in-depth scrub ensuring no raw URL queries/credentials persist when retain_original=False."""
    scrubbed = sanitize_report_urls(report)
    return scrubbed.model_copy(
        update={
            "ai_explanation": redact_urls_in_text(
                scrubbed.ai_explanation,
                redact_query_params=True,
            ),
            "recommendations": [
                redact_urls_in_text(rec, redact_query_params=True)
                for rec in scrubbed.recommendations
            ],
            "recommended_precautions": [
                redact_urls_in_text(rec, redact_query_params=True)
                for rec in scrubbed.recommended_precautions
            ],
            "ai_analysis": _sanitize_ai_analysis_for_non_retained(scrubbed.ai_analysis),
        }
    )


class SupabaseUserAnalysisStore:
    """Persists and queries private analyses using the caller's verified JWT so PostgreSQL RLS stays enforced."""

    def __init__(self, settings: Settings):
        self.settings = settings

    def _headers(self, user_jwt: str, prefer: str | None = None) -> dict[str, str]:
        if not self.settings.supabase_rls_configured:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Supabase URL and anon key are required for RLS-scoped persistence.",
            )
        headers = {
            "apikey": self.settings.SUPABASE_ANON_KEY,
            "Authorization": f"Bearer {user_jwt}",
            "Content-Type": "application/json",
        }
        if prefer:
            headers["Prefer"] = prefer
        return headers

    async def save_analysis(
        self,
        *,
        user_id: str,
        user_jwt: str,
        report: InvestigationReport,
        submitted_metadata: dict,
        retained_excerpt: str | None,
        is_saved: bool = False,
    ) -> InvestigationReport:
        base_url = self.settings.SUPABASE_URL.rstrip("/")
        retain_original = bool(submitted_metadata.get("retain_original", False))
        stored_ext = _prepare_external_verification_for_storage(
            report.external_verification,
            retain_original=retain_original,
        )
        sanitized_report = report.model_copy(update={"external_verification": stored_ext})
        stored_metadata = submitted_metadata
        stored_excerpt = retained_excerpt if retain_original else None
        if not retain_original:
            sanitized_report = _sanitize_report_for_non_retained_storage(sanitized_report)
            stored_metadata = _redact_metadata_strings(submitted_metadata)

        analysis_payload = {
            "user_id": user_id,
            "case_id": sanitized_report.case_id,
            "module": sanitized_report.module.value,
            "title": sanitized_report.title[:240],
            "subject_preview": sanitized_report.subject_preview[:600],
            "submitted_metadata": stored_metadata,
            "retained_excerpt": stored_excerpt,
            "risk_score": sanitized_report.risk_score,
            "verdict": sanitized_report.verdict.value,
            "trust_indicators": sanitized_report.trust_indicators,
            "evidence": [ev.model_dump() for ev in sanitized_report.evidence],
            "ai_explanation": sanitized_report.ai_explanation,
            "recommended_precautions": sanitized_report.recommendations,
            "external_verification": stored_ext.model_dump(mode="json"),
            "is_saved": bool(is_saved),
            "investigator_note": "",
        }

        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    f"{base_url}/rest/v1/analyses",
                    headers=self._headers(user_jwt, prefer="return=representation"),
                    json=analysis_payload,
                )
                if resp.status_code not in (200, 201):
                    raise HTTPException(
                        status_code=status.HTTP_502_BAD_GATEWAY,
                        detail=f"Failed to persist analysis under RLS (HTTP {resp.status_code}).",
                    )
                created_rows = resp.json()
                created = created_rows[0] if created_rows else None
                analysis_id = str(created["id"]) if created else None

                if analysis_id and sanitized_report.red_flags:
                    flag_rows = [
                        {
                            "analysis_id": analysis_id,
                            "user_id": user_id,
                            "code": flag.code[:40],
                            "title": flag.title[:200],
                            "severity": flag.severity,
                            "explanation": flag.explanation,
                            "evidence_excerpt": flag.evidence_excerpt,
                        }
                        for flag in sanitized_report.red_flags
                    ]
                    flag_resp = await client.post(
                        f"{base_url}/rest/v1/analysis_flags",
                        headers=self._headers(user_jwt),
                        json=flag_rows,
                    )
                    if flag_resp.status_code not in (200, 201, 204):
                        # Roll back partial analyses row so failed flag inserts leave no orphan records.
                        await client.delete(
                            f"{base_url}/rest/v1/analyses",
                            headers=self._headers(user_jwt),
                            params={"id": f"eq.{analysis_id}", "user_id": f"eq.{user_id}"},
                        )
                        raise HTTPException(
                            status_code=status.HTTP_502_BAD_GATEWAY,
                            detail=f"Failed to persist analysis flags under RLS (HTTP {flag_resp.status_code}).",
                        )
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Could not reach Supabase database service.",
            ) from exc

        return sanitized_report.model_copy(
            update={
                "id": analysis_id,
                "persisted": True,
                "is_saved": bool(is_saved),
                "created_at": created["created_at"]
                if created and "created_at" in created
                else sanitized_report.created_at,
            }
        )

    async def delete_analysis(
        self,
        *,
        user_id: str,
        user_jwt: str,
        analysis_id: str,
    ) -> None:
        """Delete an owned analysis row under RLS (used for transactional rollback)."""
        base_url = self.settings.SUPABASE_URL.rstrip("/")
        async with httpx.AsyncClient(timeout=10.0) as client:
            await client.delete(
                f"{base_url}/rest/v1/analyses",
                headers=self._headers(user_jwt),
                params={"id": f"eq.{analysis_id}", "user_id": f"eq.{user_id}"},
            )

    async def save_retained_file(
        self,
        *,
        user_id: str,
        user_jwt: str,
        analysis_id: str,
        safe_filename: str,
        mime_type: str,
        content: bytes,
        sha256_hash: str,
    ) -> dict:
        """Upload an explicitly retained original document under private Storage + RLS.

        Rolls back the uploaded Storage object if the corresponding `uploaded_files` insert fails.
        """
        if not self.settings.supabase_rls_configured:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Supabase URL and anon key are required for RLS-scoped storage retention.",
            )

        base_url = self.settings.SUPABASE_URL.rstrip("/")
        bucket = self.settings.SUPABASE_STORAGE_BUCKET
        storage_path = f"{user_id}/{uuid4()}-{safe_filename}"
        encoded_object_path = "/".join(quote(part, safe="") for part in storage_path.split("/"))
        object_url = f"{base_url}/storage/v1/object/{bucket}/{encoded_object_path}"

        storage_headers = {
            "apikey": self.settings.SUPABASE_ANON_KEY,
            "Authorization": f"Bearer {user_jwt}",
            "Content-Type": mime_type,
            "x-upsert": "false",
        }

        async with httpx.AsyncClient(timeout=20.0) as client:
            try:
                upload_resp = await client.post(
                    object_url,
                    headers=storage_headers,
                    content=content,
                )
            except httpx.HTTPError as exc:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="Could not reach Supabase Storage service.",
                ) from exc

            if upload_resp.status_code not in (200, 201):
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Failed to upload retained document under RLS (HTTP {upload_resp.status_code}).",
                )

            record = {
                "user_id": user_id,
                "analysis_id": analysis_id,
                "bucket_id": bucket,
                "storage_path": storage_path,
                "original_filename": safe_filename,
                "mime_type": mime_type,
                "size_bytes": len(content),
                "sha256_hash": sha256_hash,
                "retained": True,
            }

            try:
                meta_resp = await client.post(
                    f"{base_url}/rest/v1/uploaded_files",
                    headers=self._headers(user_jwt, prefer="return=representation"),
                    json=record,
                )
                if meta_resp.status_code not in (200, 201):
                    raise HTTPException(
                        status_code=status.HTTP_502_BAD_GATEWAY,
                        detail=f"Failed to link retained document metadata under RLS (HTTP {meta_resp.status_code}).",
                    )
            except Exception:
                # Best-effort Storage rollback so failed DB linking leaves zero orphaned objects.
                try:
                    await client.delete(
                        object_url,
                        headers={
                            "apikey": self.settings.SUPABASE_ANON_KEY,
                            "Authorization": f"Bearer {user_jwt}",
                        },
                    )
                except httpx.HTTPError:
                    pass
                raise

            created_rows = meta_resp.json()
            return created_rows[0] if created_rows else record

    def _row_to_report(
        self, row: dict, flag_rows: list[dict]
    ) -> InvestigationReport:
        verdict = Verdict(row["verdict"])
        verdict_key = (
            VerdictKey.FAKE
            if verdict == Verdict.HIGH_RISK
            else VerdictKey.SUSPICIOUS
            if verdict == Verdict.SUSPICIOUS
            else VerdictKey.LIKELY_GENUINE
        )
        flags = [
            FlagItem(
                code=str(f["code"]),
                title=str(f["title"]),
                severity=str(f["severity"]),
                explanation=str(f["explanation"]),
                evidence_excerpt=f.get("evidence_excerpt"),
            )
            for f in flag_rows
        ]
        precautions = [str(x) for x in (row.get("recommended_precautions") or [])]
        meta = row.get("submitted_metadata") or {}
        raw_ai = meta.get("ai_analysis")
        ai_analysis = None
        if isinstance(raw_ai, dict):
            try:
                ai_analysis = AIContextualAnalysis.model_validate(raw_ai)
            except Exception:
                ai_analysis = None

        raw_ext = row.get("external_verification")
        if isinstance(raw_ext, dict):
            try:
                external_verification = ExternalVerificationStatus.model_validate(raw_ext)
            except Exception:
                external_verification = ExternalVerificationStatus()
        else:
            external_verification = ExternalVerificationStatus()

        reasons = [f"[{f.code}] {f.title}: {f.explanation}" for f in flags]
        if ai_analysis and ai_analysis.status == "completed":
            for pat in ai_analysis.suspicious_patterns[:3]:
                note = f"[AI-CONTEXT] {pat}"
                if note not in reasons:
                    reasons.append(note)
        if external_verification.safe_browsing_result and external_verification.google_safe_browsing.value == "verified_malicious":
            note = f"[EXT-THREAT] {external_verification.safe_browsing_result.summary}"
            if note not in reasons:
                reasons.append(note)
        if external_verification.virustotal_result and external_verification.virustotal.value == "verified_malicious":
            note = f"[EXT-THREAT] {external_verification.virustotal_result.summary}"
            if note not in reasons:
                reasons.append(note)
        if external_verification.rdap_result and external_verification.rdap_result.warnings:
            for warn in external_verification.rdap_result.warnings:
                note = f"[RDAP-NOTICE] {warn}"
                if note not in reasons:
                    reasons.append(note)
        if not reasons:
            reasons = ["No deterministic red flags matched in recorded submission."]

        det_score = int(meta.get("deterministic_risk_score", row["risk_score"]))
        scoring_formula = str(meta.get("scoring_formula") or "deterministic_rule_score")
        analysis_mode = str(meta.get("analysis_mode") or "rule_based_only")

        return InvestigationReport(
            id=str(row["id"]),
            case_id=str(row["case_id"]),
            module=AnalysisModule(row["module"]),
            title=str(row.get("title") or "Untitled Case"),
            subject_preview=str(row.get("subject_preview") or ""),
            deterministic_risk_score=det_score,
            risk_score=int(row["risk_score"]),
            scoring_formula=scoring_formula,
            verdict=verdict,
            verdict_key=verdict_key,
            analysis_mode=analysis_mode,
            reasons=reasons,
            red_flags=flags,
            trust_indicators=[str(x) for x in (row.get("trust_indicators") or [])],
            evidence=[EvidenceItem(**ev) for ev in (row.get("evidence") or [])],
            ai_explanation=str(row.get("ai_explanation") or ""),
            ai_analysis=ai_analysis,
            recommendations=precautions,
            recommended_precautions=precautions,
            external_verification=external_verification,
            persisted=True,
            is_saved=bool(row.get("is_saved", False)),
            investigator_note=str(row.get("investigator_note") or ""),
            created_at=row["created_at"],
        )

    async def list_analyses(
        self, *, user_id: str, user_jwt: str, limit: int = 50
    ) -> list[InvestigationReport]:
        base_url = self.settings.SUPABASE_URL.rstrip("/")
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(
                    f"{base_url}/rest/v1/analyses",
                    headers=self._headers(user_jwt),
                    params={
                        "select": "*",
                        "user_id": f"eq.{user_id}",
                        "order": "created_at.desc",
                        "limit": str(limit),
                    },
                )
                if resp.status_code != 200:
                    raise HTTPException(
                        status_code=status.HTTP_502_BAD_GATEWAY,
                        detail=f"Failed to query user analyses (HTTP {resp.status_code}).",
                    )
                rows = resp.json()
                if not rows:
                    return []

                ids = ",".join(str(r["id"]) for r in rows)
                flag_resp = await client.get(
                    f"{base_url}/rest/v1/analysis_flags",
                    headers=self._headers(user_jwt),
                    params={
                        "select": "*",
                        "analysis_id": f"in.({ids})",
                    },
                )
                flag_rows = flag_resp.json() if flag_resp.status_code == 200 else []
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Could not reach Supabase database service.",
            ) from exc

        flags_by_aid: dict[str, list[dict]] = {}
        for f in flag_rows:
            flags_by_aid.setdefault(str(f["analysis_id"]), []).append(f)

        return [
            self._row_to_report(r, flags_by_aid.get(str(r["id"]), []))
            for r in rows
        ]

    async def get_analysis(
        self, *, user_id: str, user_jwt: str, analysis_id_or_case: str
    ) -> InvestigationReport:
        import re

        base_url = self.settings.SUPABASE_URL.rstrip("/")
        is_uuid = bool(re.match(UUID_PATH_RE, analysis_id_or_case))
        filter_key = "id" if is_uuid else "case_id"

        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(
                    f"{base_url}/rest/v1/analyses",
                    headers=self._headers(user_jwt),
                    params={
                        "select": "*",
                        "user_id": f"eq.{user_id}",
                        filter_key: f"eq.{analysis_id_or_case}",
                        "limit": "1",
                    },
                )
                if resp.status_code != 200:
                    raise HTTPException(
                        status_code=status.HTTP_502_BAD_GATEWAY,
                        detail=f"Failed to fetch analysis (HTTP {resp.status_code}).",
                    )
                rows = resp.json()
                if not rows:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail="Analysis record not found.",
                    )
                row = rows[0]

                flag_resp = await client.get(
                    f"{base_url}/rest/v1/analysis_flags",
                    headers=self._headers(user_jwt),
                    params={
                        "select": "*",
                        "analysis_id": f"eq.{row['id']}",
                        "user_id": f"eq.{user_id}",
                    },
                )
                flag_rows = flag_resp.json() if flag_resp.status_code == 200 else []
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Could not reach Supabase database service.",
            ) from exc

        return self._row_to_report(row, flag_rows)
