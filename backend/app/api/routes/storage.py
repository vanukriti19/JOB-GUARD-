from fastapi import APIRouter, Depends, File, Form, Query, UploadFile

from app.core.auth import AuthenticatedUser, get_current_user
from app.core.config import Settings, get_settings
from app.core.file_validation import read_bounded_upload_bytes, validate_upload_payload
from app.services.supabase_admin import SupabaseAdminService

router = APIRouter(prefix="/files", tags=["private-storage"])


def get_supabase_admin(settings: Settings = Depends(get_settings)) -> SupabaseAdminService:
    return SupabaseAdminService(settings)


@router.post("/upload")
async def upload_investigation_file(
    file: UploadFile = File(...),
    retained: bool = Form(default=False),
    analysis_id: str | None = Form(default=None),
    current_user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
    admin: SupabaseAdminService = Depends(get_supabase_admin),
) -> dict:
    """Validate and store an investigation attachment in the private Supabase bucket."""
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    raw_bytes = await read_bounded_upload_bytes(
        file,
        max_bytes=max_bytes,
        max_size_mb=settings.MAX_UPLOAD_SIZE_MB,
    )
    safe_name, canonical_mime, sha256_hash = validate_upload_payload(
        filename=file.filename or "upload.bin",
        mime_type=file.content_type,
        content=raw_bytes,
        max_size_mb=settings.MAX_UPLOAD_SIZE_MB,
    )
    normalized_analysis_id = (
        analysis_id.strip() if isinstance(analysis_id, str) and analysis_id.strip() else None
    )
    row = admin.upload_private_file(
        user_id=current_user.id,
        safe_filename=safe_name,
        mime_type=canonical_mime,
        content=raw_bytes,
        sha256_hash=sha256_hash,
        retained=retained,
        analysis_id=normalized_analysis_id,
    )
    return {"file": row}


@router.get("/{file_id}/signed-url")
async def get_file_signed_url(
    file_id: str,
    expires_in: int = Query(default=60, ge=15, le=300),
    current_user: AuthenticatedUser = Depends(get_current_user),
    admin: SupabaseAdminService = Depends(get_supabase_admin),
) -> dict:
    """Return a short-lived signed URL after verifying ownership."""
    return admin.create_signed_download_url(
        user_id=current_user.id,
        file_id=file_id,
        expires_in=expires_in,
    )


@router.delete("/{file_id}")
async def delete_uploaded_file(
    file_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
    admin: SupabaseAdminService = Depends(get_supabase_admin),
) -> dict:
    """Delete an owned uploaded file from private storage and database."""
    return admin.delete_user_file(user_id=current_user.id, file_id=file_id)
