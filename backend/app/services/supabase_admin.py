from datetime import datetime, timezone
from uuid import uuid4

from fastapi import HTTPException, status
from supabase import Client, create_client

from app.core.config import Settings


class SupabaseAdminService:
    """Privileged backend-only Supabase helper using SUPABASE_SERVICE_ROLE_KEY."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self._client: Client | None = None

    @property
    def client(self) -> Client:
        if not self.settings.supabase_admin_configured:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Supabase server credentials are not configured.",
            )
        if self._client is None:
            self._client = create_client(
                self.settings.SUPABASE_URL,
                self.settings.SUPABASE_SERVICE_ROLE_KEY,
            )
        return self._client

    def upload_private_file(
        self,
        *,
        user_id: str,
        safe_filename: str,
        mime_type: str,
        content: bytes,
        sha256_hash: str,
        retained: bool,
        analysis_id: str | None = None,
    ) -> dict:
        normalized_analysis_id = (
            analysis_id.strip() if isinstance(analysis_id, str) and analysis_id.strip() else None
        )
        if normalized_analysis_id is not None:
            try:
                owner_res = (
                    self.client.table("analyses")
                    .select("id, user_id")
                    .eq("id", normalized_analysis_id)
                    .limit(1)
                    .execute()
                )
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid target analysis identifier.",
                ) from exc
            owner_rows = owner_res.data or []
            if not owner_rows:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Target analysis record not found.",
                )
            if str(owner_rows[0].get("user_id") or "") != user_id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cannot attach uploaded file to another user's analysis.",
                )

        bucket = self.settings.SUPABASE_STORAGE_BUCKET
        storage_path = f"{user_id}/{uuid4()}-{safe_filename}"

        self.client.storage.from_(bucket).upload(
            path=storage_path,
            file=content,
            file_options={"content-type": mime_type, "upsert": "false"},
        )

        record = {
            "user_id": user_id,
            "analysis_id": normalized_analysis_id,
            "bucket_id": bucket,
            "storage_path": storage_path,
            "original_filename": safe_filename,
            "mime_type": mime_type,
            "size_bytes": len(content),
            "sha256_hash": sha256_hash,
            "retained": retained,
        }
        try:
            inserted = self.client.table("uploaded_files").insert(record).execute()
        except Exception:
            try:
                self.client.storage.from_(bucket).remove([storage_path])
            except Exception:
                pass
            raise
        rows = inserted.data or []
        return rows[0] if rows else record

    def create_signed_download_url(
        self, *, user_id: str, file_id: str, expires_in: int = 60
    ) -> dict:
        res = (
            self.client.table("uploaded_files")
            .select("id, user_id, bucket_id, storage_path, original_filename, mime_type")
            .eq("id", file_id)
            .eq("user_id", user_id)
            .limit(1)
            .execute()
        )
        rows = res.data or []
        if not rows:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Uploaded file record not found.",
            )
        file_row = rows[0]
        if not str(file_row["storage_path"]).startswith(f"{user_id}/"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Storage path ownership check failed.",
            )
        signed = self.client.storage.from_(file_row["bucket_id"]).create_signed_url(
            file_row["storage_path"],
            expires_in,
        )
        signed_url = signed.get("signedURL") or signed.get("signedUrl")
        if not signed_url:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Failed to generate signed download URL.",
            )
        return {
            "file_id": file_row["id"],
            "filename": file_row["original_filename"],
            "mime_type": file_row["mime_type"],
            "expires_in": expires_in,
            "signed_url": signed_url,
        }

    def delete_user_file(self, *, user_id: str, file_id: str) -> dict:
        res = (
            self.client.table("uploaded_files")
            .select("id, bucket_id, storage_path")
            .eq("id", file_id)
            .eq("user_id", user_id)
            .limit(1)
            .execute()
        )
        rows = res.data or []
        if not rows:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="File not found or not owned by current user.",
            )
        row = rows[0]
        if not str(row["storage_path"]).startswith(f"{user_id}/"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Storage path ownership check failed.",
            )
        self.client.storage.from_(row["bucket_id"]).remove([row["storage_path"]])
        self.client.table("uploaded_files").delete().eq("id", file_id).eq("user_id", user_id).execute()
        return {"deleted": True, "file_id": file_id}

    def delete_user_analysis(self, *, user_id: str, analysis_id: str) -> dict:
        existing = (
            self.client.table("analyses")
            .select("id")
            .eq("id", analysis_id)
            .eq("user_id", user_id)
            .limit(1)
            .execute()
        )
        if not (existing.data or []):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Analysis not found.",
            )

        linked_files = (
            self.client.table("uploaded_files")
            .select("id, bucket_id, storage_path")
            .eq("analysis_id", analysis_id)
            .eq("user_id", user_id)
            .execute()
        ).data or []

        for f in linked_files:
            if str(f["storage_path"]).startswith(f"{user_id}/"):
                self.client.storage.from_(f["bucket_id"]).remove([f["storage_path"]])

        self.client.table("uploaded_files").delete().eq("analysis_id", analysis_id).eq(
            "user_id", user_id
        ).execute()
        self.client.table("analyses").delete().eq("id", analysis_id).eq("user_id", user_id).execute()
        return {"deleted": True, "analysis_id": analysis_id, "files_removed": len(linked_files)}

    def export_user_data(self, *, user_id: str, email: str | None) -> dict:
        profile_res = self.client.table("profiles").select("*").eq("id", user_id).limit(1).execute()
        analyses_res = (
            self.client.table("analyses")
            .select("*")
            .eq("user_id", user_id)
            .order("created_at", desc=True)
            .execute()
        )
        flags_res = (
            self.client.table("analysis_flags")
            .select("*")
            .eq("user_id", user_id)
            .execute()
        )
        files_res = (
            self.client.table("uploaded_files")
            .select("id, analysis_id, original_filename, mime_type, size_bytes, sha256_hash, retained, created_at")
            .eq("user_id", user_id)
            .execute()
        )
        feedback_res = (
            self.client.table("user_feedback")
            .select("*")
            .eq("user_id", user_id)
            .execute()
        )
        return {
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "account": {"id": user_id, "email": email},
            "profile": (profile_res.data or [None])[0],
            "analyses": analyses_res.data or [],
            "analysis_flags": flags_res.data or [],
            "uploaded_files": files_res.data or [],
            "user_feedback": feedback_res.data or [],
        }

    def delete_user_account(self, *, user_id: str) -> dict:
        """Delete all private storage objects, user-owned DB rows, and the Supabase Auth user."""
        files = (
            self.client.table("uploaded_files")
            .select("bucket_id, storage_path")
            .eq("user_id", user_id)
            .execute()
        ).data or []

        by_bucket: dict[str, list[str]] = {}
        for f in files:
            if str(f["storage_path"]).startswith(f"{user_id}/"):
                by_bucket.setdefault(f["bucket_id"], []).append(f["storage_path"])

        for bucket_id, paths in by_bucket.items():
            if paths:
                self.client.storage.from_(bucket_id).remove(paths)

        # Explicitly clean up user-owned records before deleting auth.users (cascade safety)
        self.client.table("user_feedback").delete().eq("user_id", user_id).execute()
        self.client.table("uploaded_files").delete().eq("user_id", user_id).execute()
        self.client.table("analysis_flags").delete().eq("user_id", user_id).execute()
        self.client.table("analyses").delete().eq("user_id", user_id).execute()
        self.client.table("profiles").delete().eq("id", user_id).execute()

        # Delete Supabase Auth identity via admin API
        self.client.auth.admin.delete_user(user_id)
        return {"deleted": True, "files_removed": len(files)}
