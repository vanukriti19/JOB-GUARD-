import hashlib
from pathlib import Path
import re

from fastapi import HTTPException, UploadFile, status

SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")

ALLOWED_UPLOAD_TYPES: dict[str, set[str]] = {
    ".pdf": {"application/pdf"},
    ".docx": {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/zip",
        "application/octet-stream",
    },
    ".png": {"image/png"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".webp": {"image/webp"},
    ".eml": {"message/rfc822", "text/plain", "application/octet-stream"},
    ".txt": {"text/plain"},
}


def sanitize_filename(filename: str) -> str:
    """Strip directory traversal and unsafe characters from uploaded filenames."""
    base = Path(filename or "upload.bin").name
    cleaned = SAFE_FILENAME_RE.sub("_", base).strip("._")
    return cleaned[:120] or "upload.bin"


def _matches_magic_bytes(ext: str, content: bytes) -> bool:
    if ext == ".pdf":
        return content.startswith(b"%PDF-")
    if ext == ".docx":
        return content.startswith(b"PK\x03\x04")
    if ext == ".png":
        return content.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in {".jpg", ".jpeg"}:
        return content.startswith(b"\xff\xd8\xff")
    if ext == ".webp":
        return len(content) >= 12 and content[:4] == b"RIFF" and content[8:12] == b"WEBP"
    if ext in {".eml", ".txt"}:
        # Reject binary executables or null-byte payloads disguised as text/email
        return b"\x00" not in content[:4096]
    return False


def validate_upload_payload(
    filename: str,
    mime_type: str | None,
    content: bytes,
    max_size_mb: int = 10,
) -> tuple[str, str, str]:
    """Validate extension, MIME type, magic bytes, and size. Returns (safe_name, mime, sha256)."""
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_UPLOAD_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file extension '{ext or 'none'}'. Allowed: PDF, DOCX, PNG, JPG, WEBP, EML, TXT.",
        )

    max_bytes = max_size_mb * 1024 * 1024
    if not content:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )
    if len(content) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"File exceeds the maximum allowed size of {max_size_mb} MB.",
        )

    normalized_mime = (mime_type or "").split(";")[0].strip().lower()
    if normalized_mime and normalized_mime not in ALLOWED_UPLOAD_TYPES[ext]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"MIME type '{normalized_mime}' does not match extension '{ext}'.",
        )

    if not _matches_magic_bytes(ext, content):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File signature does not match declared '{ext}' format.",
        )

    canonical_mime = {
        ".pdf": "application/pdf",
        ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".webp": "image/webp",
        ".eml": "message/rfc822",
        ".txt": "text/plain",
    }[ext]

    digest = hashlib.sha256(content).hexdigest()
    return safe_name, canonical_mime, digest


async def read_bounded_upload_bytes(
    file: UploadFile,
    *,
    max_bytes: int,
    max_size_mb: int,
) -> bytes:
    """Read a multipart UploadFile in bounded chunks to protect memory prior to validation."""
    byte_limit = max(1, max_bytes)
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = await file.read(65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > byte_limit:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail=f"File exceeds the maximum allowed size of {max_size_mb} MB.",
                )
            chunks.append(chunk)
    finally:
        await file.close()
    return b"".join(chunks)
