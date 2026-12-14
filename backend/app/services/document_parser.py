"""Phase 6 Step 3 — Secure, Bounded Document Extraction Service.

Provides isolated, bounded text and metadata extraction for:
- TXT  (strict UTF-8 decoding with controlled replacement fallback)
- EML  (standard-library email parser with MIME part/attachment/HTML safety limits)
- PDF  (PyMuPDF page-by-page extraction, hyperlinks, metadata, encrypted/image-only detection)
- DOCX (pre-parse ZIP-bomb / compression-ratio / XXE archive checks + python-docx extraction)

Blocking CPU/filesystem parser work executes off the FastAPI event loop with explicit
timeouts, strict input validation via ``app.core.file_validation``, sanitized untrusted
output via ``app.core.security.sanitize_untrusted_text``, and deterministic cleanup of
managed temporary files. No network requests, external URL fetching, OCR, or LLM calls
occur inside this module.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from email import policy as email_policy
from email.parser import BytesParser
import hashlib
from html import unescape as html_unescape
from html.parser import HTMLParser
import math
from pathlib import Path
import re
import shutil
import tempfile
import threading
import time
from typing import Any, Literal
import zipfile

import docx
from docx.opc.exceptions import PackageNotFoundError
import fitz  # PyMuPDF
from fastapi import HTTPException
from pydantic import BaseModel, Field

from app.core.file_validation import sanitize_filename, validate_upload_payload
from app.core.logging_utils import get_bureau_logger
from app.core.security import sanitize_untrusted_text
from app.services.ocr_engine import (
    MAX_IMAGE_HEIGHT,
    MAX_IMAGE_PIXELS,
    MAX_IMAGE_WIDTH,
    LocalOCRService,
    validate_and_normalize_image_sync,
)

logger = get_bureau_logger("jobguard.document_parser")

MAX_UPLOAD_SIZE_MB: int = 10
DEFAULT_MAX_EXTRACTED_CHARS: int = 50_000
DEFAULT_MAX_PDF_PAGES: int = 25
DEFAULT_MAX_EML_PARTS: int = 25
DEFAULT_MAX_EML_ATTACHMENTS: int = 5
DEFAULT_MAX_EML_ATTACHMENT_BYTES: int = 2 * 1024 * 1024  # 2 MiB
DEFAULT_DOCX_MAX_ENTRIES: int = 250
DEFAULT_DOCX_MAX_UNCOMPRESSED_BYTES: int = 25 * 1024 * 1024  # 25 MiB
DEFAULT_DOCX_MAX_SINGLE_ENTRY_BYTES: int = 10 * 1024 * 1024  # 10 MiB
DEFAULT_DOCX_MAX_COMPRESSION_RATIO: float = 100.0
DEFAULT_PARSER_TIMEOUT_SECONDS: float = 15.0
DEFAULT_MAX_EXTRACTED_URLS: int = 100
DEFAULT_MIN_OCR_TRIGGER_NON_WS_CHARS: int = 20
DEFAULT_MAX_PDF_RENDER_EDGE_PX: int = 3000
DEFAULT_MAX_PDF_RENDER_PIXELS: int = 9_000_000

SUPPORTED_TEXT_DOCUMENT_EXTENSIONS = frozenset({".txt", ".eml", ".pdf", ".docx"})
IMAGE_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp"})

_URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"'`\])]+", re.IGNORECASE)
_HTML_HREF_RE = re.compile(r"""href\s*=\s*["'](https?://[^"'>\s]+)["']""", re.IGNORECASE)
_DISALLOWED_XML_DECL_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class _ParserTimeoutError(Exception):
    """Raised cooperatively inside sync extractors when timeout cancellation fires."""


class DocumentExtractionResult(BaseModel):
    """Structured extraction output containing zero raw uploaded file bytes."""

    file_type: Literal["txt", "eml", "pdf", "docx", "image", "unknown"]
    safe_filename: str
    mime_type: str
    size_bytes: int = Field(ge=0)
    sha256_hash: str
    extraction_status: Literal[
        "extracted",
        "partial",
        "ocr_required",
        "unreadable",
        "encrypted",
        "malformed",
        "rejected",
        "timed_out",
        "resource_limited",
        "engine_unavailable",
    ]
    extracted_text: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)
    extracted_urls: list[str] = Field(default_factory=list)
    page_count: int | None = None
    processed_page_count: int | None = None
    warnings: list[str] = Field(default_factory=list)
    ocr_required: bool = False
    partial_extraction: bool = False
    truncated: bool = False
    error_reason: str | None = None


class _SafeHTMLTextExtractor(HTMLParser):
    """Strip HTML tags and skip <script>/<style>/<svg> contents without executing code."""

    _SKIP_TAGS = frozenset({"script", "style", "noscript", "svg", "head"})
    _BLOCK_TAGS = frozenset({"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self._skip_depth = 0
        self._chunks: list[str] = []
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if lower in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth == 0:
            if lower in self._BLOCK_TAGS:
                self._chunks.append("\n")
            if lower == "a":
                for attr_name, attr_val in attrs:
                    if attr_name.lower() == "href" and attr_val:
                        cleaned = attr_val.strip()
                        if cleaned.lower().startswith(("http://", "https://")):
                            self.links.append(cleaned)

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif self._skip_depth == 0 and lower in self._BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self._chunks.append(data)

    def handle_entityref(self, name: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(html_unescape(f"&{name};"))

    def handle_charref(self, name: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(html_unescape(f"&#{name};"))

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        lines = [line.strip() for line in raw.splitlines()]
        return "\n".join(line for line in lines if line)


def _strip_trailing_url_punctuation(url: str) -> str:
    return url.rstrip(".,;:!?)\"'`]")


def _extract_urls_from_text(
    text: str,
    *,
    extra_urls: list[str] | None = None,
    max_urls: int = DEFAULT_MAX_EXTRACTED_URLS,
) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def _add_candidate(raw: str) -> None:
        if len(found) >= max_urls:
            return
        cleaned = sanitize_untrusted_text(
            _strip_trailing_url_punctuation(raw.strip()),
            max_length=1024,
        )
        if not cleaned or not cleaned.lower().startswith(("http://", "https://")):
            return
        if cleaned not in seen:
            seen.add(cleaned)
            found.append(cleaned)

    if extra_urls:
        for item in extra_urls:
            _add_candidate(item)

    if text:
        for match in _URL_EXTRACT_RE.finditer(text):
            _add_candidate(match.group(0))
            if len(found) >= max_urls:
                break

    return found


def _apply_char_budget(
    raw_text: str,
    *,
    max_chars: int,
    warnings: list[str],
) -> tuple[str, bool]:
    """Sanitize untrusted extracted text and enforce the character ceiling."""
    probe = sanitize_untrusted_text(raw_text, max_length=max_chars + 1)
    if len(probe) > max_chars:
        warnings.append(
            f"Extracted text exceeded {max_chars:,} character ceiling and was truncated."
        )
        return probe[:max_chars].rstrip(), True
    return probe, False


def _sanitize_meta_value(value: Any, *, max_length: int = 500) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return sanitize_untrusted_text(value.isoformat(), max_length=max_length) or None
    text = sanitize_untrusted_text(str(value), max_length=max_length)
    return text or None


def _check_cancelled(cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise _ParserTimeoutError("Parser cancelled after timeout.")


# ---------------------------------------------------------------------------
# 1. Plain Text Extraction (.txt)
# ---------------------------------------------------------------------------


def _extract_txt_sync(
    content: bytes,
    *,
    safe_filename: str,
    mime_type: str,
    sha256_hash: str,
    max_chars: int,
    cancel_event: threading.Event | None = None,
) -> DocumentExtractionResult:
    _check_cancelled(cancel_event)
    if b"\x00" in content:
        return DocumentExtractionResult(
            file_type="txt",
            safe_filename=safe_filename,
            mime_type=mime_type,
            size_bytes=len(content),
            sha256_hash=sha256_hash,
            extraction_status="rejected",
            warnings=["Rejected text file containing binary NUL bytes."],
            error_reason="binary_null_bytes_detected",
        )

    warnings: list[str] = []
    partial = False
    encoding_used = "utf-8"

    try:
        decoded = content.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        decoded = content.decode("utf-8", errors="replace")
        encoding_used = "utf-8-lossy"
        partial = True
        warnings.append(
            "Input bytes were not valid UTF-8; undecodable sequences were replaced safely."
        )

    if decoded.startswith("\ufeff"):
        decoded = decoded[1:]

    extracted_text, truncated = _apply_char_budget(
        decoded,
        max_chars=max_chars,
        warnings=warnings,
    )
    partial = partial or truncated
    urls = _extract_urls_from_text(extracted_text)

    status = "partial" if partial else "extracted"
    return DocumentExtractionResult(
        file_type="txt",
        safe_filename=safe_filename,
        mime_type=mime_type,
        size_bytes=len(content),
        sha256_hash=sha256_hash,
        extraction_status=status,
        extracted_text=extracted_text,
        metadata={
            "encoding": encoding_used,
            "char_count": len(extracted_text),
        },
        extracted_urls=urls,
        warnings=warnings,
        partial_extraction=partial,
        truncated=truncated,
    )


# ---------------------------------------------------------------------------
# 2. Email Message Extraction (.eml)
# ---------------------------------------------------------------------------


def _extract_eml_sync(
    content: bytes,
    *,
    safe_filename: str,
    mime_type: str,
    sha256_hash: str,
    max_chars: int,
    max_eml_parts: int,
    max_eml_attachments: int,
    max_eml_attachment_bytes: int,
    cancel_event: threading.Event | None = None,
) -> DocumentExtractionResult:
    _check_cancelled(cancel_event)
    if b"\x00" in content:
        return DocumentExtractionResult(
            file_type="eml",
            safe_filename=safe_filename,
            mime_type=mime_type,
            size_bytes=len(content),
            sha256_hash=sha256_hash,
            extraction_status="rejected",
            warnings=["Rejected email file containing binary NUL bytes."],
            error_reason="binary_null_bytes_detected",
        )

    try:
        msg = BytesParser(policy=email_policy.default).parsebytes(content)
    except Exception as exc:
        return DocumentExtractionResult(
            file_type="eml",
            safe_filename=safe_filename,
            mime_type=mime_type,
            size_bytes=len(content),
            sha256_hash=sha256_hash,
            extraction_status="malformed",
            warnings=["Could not parse RFC-822 email structure safely."],
            error_reason=f"eml_parse_error:{type(exc).__name__}",
        )

    warnings: list[str] = []
    partial = False

    if not msg.keys():
        return DocumentExtractionResult(
            file_type="eml",
            safe_filename=safe_filename,
            mime_type=mime_type,
            size_bytes=len(content),
            sha256_hash=sha256_hash,
            extraction_status="malformed",
            warnings=["Email file contained no valid RFC-822 headers."],
            error_reason="eml_missing_headers",
        )

    auth_results = [
        sanitize_untrusted_text(str(val), max_length=600)
        for val in msg.get_all("Authentication-Results", [])[:5]
    ]
    received_spf = [
        sanitize_untrusted_text(str(val), max_length=400)
        for val in msg.get_all("Received-SPF", [])[:3]
    ]

    headers_meta: dict[str, Any] = {
        "subject": _sanitize_meta_value(msg.get("Subject")),
        "from": _sanitize_meta_value(msg.get("From")),
        "to": _sanitize_meta_value(msg.get("To")),
        "reply_to": _sanitize_meta_value(msg.get("Reply-To")),
        "return_path": _sanitize_meta_value(msg.get("Return-Path")),
        "date": _sanitize_meta_value(msg.get("Date")),
        "message_id": _sanitize_meta_value(msg.get("Message-ID")),
        "authentication_results": "; ".join(v for v in auth_results if v) or None,
        "received_spf": "; ".join(v for v in received_spf if v) or None,
    }

    plain_parts: list[str] = []
    html_parts: list[str] = []
    html_links: list[str] = []
    attachments_meta: list[dict[str, Any]] = []
    attachment_count = 0
    parts_walked = 0

    for part in msg.walk():
        _check_cancelled(cancel_event)
        parts_walked += 1
        if parts_walked > max_eml_parts:
            partial = True
            warnings.append(
                f"Email exceeded {max_eml_parts} MIME part limit; remaining parts skipped."
            )
            break

        if part.is_multipart():
            continue

        disposition = (part.get_content_disposition() or "").lower()
        raw_att_name = part.get_filename()
        ctype = (part.get_content_type() or "application/octet-stream").lower()

        is_attachment = (
            disposition == "attachment"
            or bool(raw_att_name)
            or ctype not in ("text/plain", "text/html")
        )
        if is_attachment:
            attachment_count += 1
            if attachment_count > max_eml_attachments:
                partial = True
                limit_warn = (
                    f"Email attachment count exceeded limit ({max_eml_attachments}); "
                    "extra attachments were omitted."
                )
                if limit_warn not in warnings:
                    warnings.append(limit_warn)
                continue

            safe_att_name = sanitize_filename(raw_att_name or f"attachment_{attachment_count}")
            raw_encoded = part.get_payload(decode=False)
            est_size = len(raw_encoded.encode("utf-8", errors="ignore")) if isinstance(raw_encoded, str) else len(part.as_bytes())
            if est_size > max_eml_attachment_bytes:
                partial = True
                warnings.append(
                    f"Skipped oversized attachment '{safe_att_name}' exceeding {max_eml_attachment_bytes:,}-byte limit."
                )
                attachments_meta.append(
                    {
                        "filename": safe_att_name,
                        "content_type": sanitize_untrusted_text(ctype, 120),
                        "skipped_oversized": True,
                    }
                )
                continue

            decoded_att = part.get_payload(decode=True)
            att_size = len(decoded_att) if isinstance(decoded_att, (bytes, bytearray)) else 0
            # Never execute or unpack attachment bytes; store metadata only.
            attachments_meta.append(
                {
                    "filename": safe_att_name,
                    "content_type": sanitize_untrusted_text(ctype, 120),
                    "size_bytes": att_size,
                }
            )
            continue

        raw_part = part.get_payload(decode=False)
        if isinstance(raw_part, str) and len(raw_part) > max_eml_attachment_bytes * 2:
            partial = True
            warnings.append(
                f"Skipped oversized email body part ({ctype}) exceeding size limit."
            )
            continue

        payload_bytes = part.get_payload(decode=True)
        if not isinstance(payload_bytes, (bytes, bytearray)):
            continue
        if len(payload_bytes) > max_eml_attachment_bytes:
            partial = True
            warnings.append(
                f"Skipped oversized decoded email body part ({ctype}) exceeding size limit."
            )
            continue

        charset = part.get_content_charset("utf-8") or "utf-8"
        try:
            decoded_text = bytes(payload_bytes).decode(charset, errors="strict")
        except (LookupError, UnicodeDecodeError):
            decoded_text = bytes(payload_bytes).decode("utf-8", errors="replace")
            partial = True
            decode_warn = "Some email body sequences used fallback UTF-8 decoding."
            if decode_warn not in warnings:
                warnings.append(decode_warn)

        if ctype == "text/plain":
            plain_parts.append(decoded_text)
        elif ctype == "text/html":
            parser = _SafeHTMLTextExtractor()
            parser.feed(decoded_text)
            parser.close()
            html_text = parser.get_text()
            if html_text:
                html_parts.append(html_text)
            html_links.extend(parser.links)
            html_links.extend(m.group(1) for m in _HTML_HREF_RE.finditer(decoded_text))

    if plain_parts:
        raw_body = "\n\n".join(p.strip() for p in plain_parts if p.strip())
    elif html_parts:
        raw_body = "\n\n".join(html_parts)
        warnings.append(
            "Plain-text email body absent; extracted sanitized text from HTML fallback."
        )
    else:
        raw_body = ""

    extracted_text, truncated = _apply_char_budget(
        raw_body,
        max_chars=max_chars,
        warnings=warnings,
    )
    partial = partial or truncated

    header_url_text = "\n".join(
        str(v)
        for v in (headers_meta.get("subject"), headers_meta.get("from"), headers_meta.get("reply_to"))
        if v
    )
    urls = _extract_urls_from_text(
        f"{header_url_text}\n{extracted_text}",
        extra_urls=html_links,
    )

    headers_clean = {k: v for k, v in headers_meta.items() if v is not None}
    metadata: dict[str, Any] = {
        **headers_clean,
        "parts_inspected": min(parts_walked, max_eml_parts),
        "attachment_count": attachment_count,
        "attachments": attachments_meta,
    }

    status = "partial" if partial else "extracted"
    return DocumentExtractionResult(
        file_type="eml",
        safe_filename=safe_filename,
        mime_type=mime_type,
        size_bytes=len(content),
        sha256_hash=sha256_hash,
        extraction_status=status,
        extracted_text=extracted_text,
        metadata=metadata,
        extracted_urls=urls,
        warnings=warnings,
        partial_extraction=partial,
        truncated=truncated,
    )


# ---------------------------------------------------------------------------
# 3. PDF Extraction (.pdf via PyMuPDF)
# ---------------------------------------------------------------------------


def _extract_pdf_sync(
    content: bytes,
    *,
    safe_filename: str,
    mime_type: str,
    sha256_hash: str,
    max_chars: int,
    max_pdf_pages: int,
    workdir: Path,
    enable_ocr: bool = False,
    ocr_service: LocalOCRService | None = None,
    min_ocr_trigger_chars: int = DEFAULT_MIN_OCR_TRIGGER_NON_WS_CHARS,
    deadline_monotonic: float | None = None,
    cancel_event: threading.Event | None = None,
) -> DocumentExtractionResult:
    pdf_path = workdir / "input.pdf"
    pdf_path.write_bytes(content)

    doc: fitz.Document | None = None
    try:
        try:
            doc = fitz.open(str(pdf_path))
        except Exception as exc:
            return DocumentExtractionResult(
                file_type="pdf",
                safe_filename=safe_filename,
                mime_type=mime_type,
                size_bytes=len(content),
                sha256_hash=sha256_hash,
                extraction_status="malformed",
                warnings=["PDF structure could not be parsed cleanly (malformed or corrupted file)."],
                error_reason=f"pdf_malformed:{type(exc).__name__}",
            )

        total_pages = len(doc)
        if doc.is_encrypted and doc.needs_pass:
            return DocumentExtractionResult(
                file_type="pdf",
                safe_filename=safe_filename,
                mime_type=mime_type,
                size_bytes=len(content),
                sha256_hash=sha256_hash,
                extraction_status="encrypted",
                metadata={"is_encrypted": True, "page_count": total_pages},
                page_count=total_pages,
                processed_page_count=0,
                warnings=[
                    "PDF is password-protected or encrypted and cannot be extracted without unlocking."
                ],
                error_reason="pdf_encrypted",
            )

        if total_pages <= 0:
            return DocumentExtractionResult(
                file_type="pdf",
                safe_filename=safe_filename,
                mime_type=mime_type,
                size_bytes=len(content),
                sha256_hash=sha256_hash,
                extraction_status="malformed",
                page_count=0,
                processed_page_count=0,
                warnings=["PDF document contains zero pages."],
                error_reason="pdf_zero_pages",
            )

        raw_meta = doc.metadata or {}
        clean_meta: dict[str, Any] = {
            "is_encrypted": bool(doc.is_encrypted),
            "page_count": total_pages,
        }
        for key in ("title", "author", "subject", "creator", "producer", "creationDate", "modDate"):
            val = _sanitize_meta_value(raw_meta.get(key))
            if val:
                clean_meta[key] = val

        warnings: list[str] = []
        partial = False
        truncated = False

        pages_to_process = min(total_pages, max_pdf_pages)
        if total_pages > max_pdf_pages:
            partial = True
            truncated = True
            warnings.append(
                f"PDF contains {total_pages} pages; bounded extraction processed first {max_pdf_pages} pages."
            )

        page_texts: list[str] = []
        embedded_uris: list[str] = []
        accumulated_len = 0
        has_raster_images = False
        processed_count = 0
        text_pages: list[int] = []
        ocr_pages: list[int] = []
        ocr_engines_used: list[str] = []
        ocr_unavailable_seen = False

        for page_idx in range(pages_to_process):
            _check_cancelled(cancel_event)
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                raise _ParserTimeoutError("PDF extraction deadline exceeded.")

            page_num = page_idx + 1
            try:
                page = doc.load_page(page_idx)
                page_text = sanitize_untrusted_text(page.get_text("text") or "", max_length=max_chars + 1)
                for link in page.get_links():
                    uri = link.get("uri")
                    if isinstance(uri, str) and uri.strip():
                        embedded_uris.append(uri.strip())
                page_has_images = bool(page.get_images(full=False))
                if page_has_images:
                    has_raster_images = True
            except Exception as exc:
                return DocumentExtractionResult(
                    file_type="pdf",
                    safe_filename=safe_filename,
                    mime_type=mime_type,
                    size_bytes=len(content),
                    sha256_hash=sha256_hash,
                    extraction_status="malformed",
                    metadata=clean_meta,
                    page_count=total_pages,
                    processed_page_count=processed_count,
                    warnings=["PDF page stream failed safety parsing (malformed PDF data)."],
                    error_reason=f"pdf_page_error:{type(exc).__name__}",
                )

            non_ws_len = len(re.sub(r"\s+", "", page_text))
            needs_page_ocr = (non_ws_len == 0) or (
                non_ws_len < min_ocr_trigger_chars and page_has_images
            )

            combined_page_output = page_text
            if needs_page_ocr and enable_ocr and ocr_service is not None:
                rect = page.rect
                w_pt = float(getattr(rect, "width", 0.0) or 0.0)
                h_pt = float(getattr(rect, "height", 0.0) or 0.0)
                if w_pt <= 0 or h_pt <= 0:
                    partial = True
                    warnings.append(f"Skipped rendering PDF page {page_num} with invalid bounds.")
                else:
                    target_scale = 200.0 / 72.0
                    edge_scale = DEFAULT_MAX_PDF_RENDER_EDGE_PX / max(w_pt, h_pt)
                    area_scale = math.sqrt(DEFAULT_MAX_PDF_RENDER_PIXELS / max(w_pt * h_pt, 1.0))
                    safe_scale = max(0.25, min(target_scale, edge_scale, area_scale))

                    page_png_path = workdir / f"pdf_page_{page_num}.png"
                    pix = None
                    try:
                        pix = page.get_pixmap(matrix=fitz.Matrix(safe_scale, safe_scale), alpha=False)
                        if (pix.width * pix.height) > DEFAULT_MAX_PDF_RENDER_PIXELS:
                            partial = True
                            warnings.append(
                                f"Skipped OCR on PDF page {page_num} because rendered pixel count exceeded safety budget."
                            )
                        else:
                            pix.save(str(page_png_path))
                            pix = None
                            remaining_budget = max(256, max_chars - accumulated_len)
                            per_call_timeout = ocr_service.timeout_seconds
                            if deadline_monotonic is not None:
                                remaining_sec = deadline_monotonic - time.monotonic()
                                if remaining_sec <= 0.05:
                                    raise _ParserTimeoutError("OCR deadline exceeded during scanned PDF extraction.")
                                per_call_timeout = min(per_call_timeout, remaining_sec)

                            ocr_res = ocr_service.ocr_png_file_sync(
                                page_png_path,
                                timeout_seconds=per_call_timeout,
                                max_chars=remaining_budget,
                                cancel_event=cancel_event,
                            )
                            if ocr_res.status == "timed_out":
                                return DocumentExtractionResult(
                                    file_type="pdf",
                                    safe_filename=safe_filename,
                                    mime_type=mime_type,
                                    size_bytes=len(content),
                                    sha256_hash=sha256_hash,
                                    extraction_status="timed_out",
                                    metadata=clean_meta,
                                    page_count=total_pages,
                                    processed_page_count=processed_count,
                                    warnings=ocr_res.warnings,
                                    ocr_required=True,
                                    error_reason="ocr_timeout",
                                )
                            if ocr_res.status == "resource_limited":
                                return DocumentExtractionResult(
                                    file_type="pdf",
                                    safe_filename=safe_filename,
                                    mime_type=mime_type,
                                    size_bytes=len(content),
                                    sha256_hash=sha256_hash,
                                    extraction_status="resource_limited",
                                    metadata=clean_meta,
                                    page_count=total_pages,
                                    processed_page_count=processed_count,
                                    warnings=ocr_res.warnings,
                                    ocr_required=True,
                                    error_reason="ocr_concurrency_limit",
                                )
                            if ocr_res.status == "engine_unavailable":
                                ocr_unavailable_seen = True
                                partial = True
                                for w in ocr_res.warnings:
                                    if w not in warnings:
                                        warnings.append(w)
                            elif ocr_res.status == "failed":
                                partial = True
                                warnings.append(f"Local OCR failed on scanned PDF page {page_num}.")
                            elif ocr_res.status == "ok" and ocr_res.text:
                                ocr_pages.append(page_num)
                                if ocr_res.engine not in ocr_engines_used:
                                    ocr_engines_used.append(ocr_res.engine)
                                combined_page_output = (
                                    f"[Page {page_num} - OCR]\n{page_text}\n{ocr_res.text}".strip()
                                    if page_text
                                    else f"[Page {page_num} - OCR]\n{ocr_res.text}"
                                )
                    except _ParserTimeoutError:
                        raise
                    except Exception as exc:
                        partial = True
                        warnings.append(
                            f"Failed rendering scanned PDF page {page_num} cleanly ({type(exc).__name__})."
                        )
                    finally:
                        pix = None
                        page_png_path.unlink(missing_ok=True)
            else:
                if page_text:
                    text_pages.append(page_num)

            processed_count += 1
            if not needs_page_ocr and page_text and page_num not in text_pages:
                text_pages.append(page_num)

            if combined_page_output:
                page_texts.append(combined_page_output)
                accumulated_len += len(combined_page_output) + 2
                if accumulated_len > max_chars:
                    break

        combined_raw = "\n\n".join(page_texts)
        extracted_text, char_truncated = _apply_char_budget(
            combined_raw,
            max_chars=max_chars,
            warnings=warnings,
        )
        truncated = truncated or char_truncated
        partial = partial or truncated

        urls = _extract_urls_from_text(extracted_text, extra_urls=embedded_uris)
        clean_meta["images_detected"] = has_raster_images
        clean_meta["text_pages"] = text_pages
        if ocr_pages:
            clean_meta["ocr_used"] = True
            clean_meta["ocr_pages"] = ocr_pages
            clean_meta["ocr_engine"] = ",".join(ocr_engines_used) if ocr_engines_used else None
            warnings.append(
                f"Applied local OCR to {len(ocr_pages)} scanned PDF page(s) "
                f"(page {', '.join(map(str, ocr_pages[:10]))}); OCR text is treated as untrusted evidence."
            )
        else:
            clean_meta["ocr_used"] = False

        if not extracted_text.strip():
            if not enable_ocr:
                warnings.append(
                    "No selectable text was found in PDF"
                    + (" (raster image content detected)" if has_images_or_blank(has_raster_images) else "")
                    + "; OCR (Phase 6 Step 4) is required."
                )
                return DocumentExtractionResult(
                    file_type="pdf",
                    safe_filename=safe_filename,
                    mime_type=mime_type,
                    size_bytes=len(content),
                    sha256_hash=sha256_hash,
                    extraction_status="ocr_required",
                    extracted_text="",
                    metadata=clean_meta,
                    extracted_urls=urls,
                    page_count=total_pages,
                    processed_page_count=processed_count,
                    warnings=warnings,
                    ocr_required=True,
                    partial_extraction=partial,
                    truncated=truncated,
                )

            if ocr_unavailable_seen:
                return DocumentExtractionResult(
                    file_type="pdf",
                    safe_filename=safe_filename,
                    mime_type=mime_type,
                    size_bytes=len(content),
                    sha256_hash=sha256_hash,
                    extraction_status="engine_unavailable",
                    extracted_text="",
                    metadata=clean_meta,
                    extracted_urls=urls,
                    page_count=total_pages,
                    processed_page_count=processed_count,
                    warnings=warnings,
                    ocr_required=True,
                    partial_extraction=partial,
                    truncated=truncated,
                    error_reason="ocr_engine_unavailable",
                )

            warnings.append(
                "No readable text was detected in scanned PDF pages via OCR."
            )
            return DocumentExtractionResult(
                file_type="pdf",
                safe_filename=safe_filename,
                mime_type=mime_type,
                size_bytes=len(content),
                sha256_hash=sha256_hash,
                extraction_status="unreadable",
                extracted_text="",
                metadata=clean_meta,
                extracted_urls=urls,
                page_count=total_pages,
                processed_page_count=processed_count,
                warnings=warnings,
                ocr_required=True,
                partial_extraction=partial,
                truncated=truncated,
                error_reason="ocr_no_text",
            )

        status = "partial" if partial else "extracted"
        return DocumentExtractionResult(
            file_type="pdf",
            safe_filename=safe_filename,
            mime_type=mime_type,
            size_bytes=len(content),
            sha256_hash=sha256_hash,
            extraction_status=status,
            extracted_text=extracted_text,
            metadata=clean_meta,
            extracted_urls=urls,
            page_count=total_pages,
            processed_page_count=processed_count,
            warnings=warnings,
            ocr_required=bool(ocr_pages),
            partial_extraction=partial,
            truncated=truncated,
        )
    finally:
        if doc is not None:
            doc.close()


def has_images_or_blank(flag: bool) -> bool:
    return flag


# ---------------------------------------------------------------------------
# 4. DOCX Extraction (ZIP-bomb / XXE Pre-Checks + python-docx)
# ---------------------------------------------------------------------------


def _is_unsafe_zip_member_name(name: str) -> bool:
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or ":" in normalized:
        return True
    parts = normalized.split("/")
    return any(part == ".." for part in parts)


def _inspect_docx_zip_safety(
    docx_path: Path,
    *,
    max_entries: int,
    max_uncompressed_bytes: int,
    max_single_entry_bytes: int,
    max_compression_ratio: float,
    cancel_event: threading.Event | None = None,
) -> tuple[bool, str, str | None]:
    """
    Validate ZIP container boundaries and XML security BEFORE passing to python-docx/lxml.
    Returns `(is_safe, error_status, reason_message)`.
    """
    try:
        zfile_ctx = zipfile.ZipFile(docx_path, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        return False, "malformed", f"Invalid or corrupted DOCX ZIP archive ({type(exc).__name__})."

    try:
        with zfile_ctx as zfile:
            infos = zfile.infolist()
            if not infos:
                return False, "malformed", "DOCX archive is empty."

            if len(infos) > max_entries:
                return (
                    False,
                    "rejected",
                    f"DOCX archive exceeded entry limit ({len(infos)} > {max_entries}); rejected as suspicious archive.",
                )

            entry_names = set()
            declared_total = 0
            compressed_total = 0

            for info in infos:
                _check_cancelled(cancel_event)
                if _is_unsafe_zip_member_name(info.filename):
                    return (
                        False,
                        "rejected",
                        "DOCX archive contains unsafe path traversal entry names.",
                    )
                entry_names.add(info.filename)

                if info.file_size > max_single_entry_bytes:
                    return (
                        False,
                        "rejected",
                        f"DOCX entry exceeds maximum single-entry uncompressed size ({max_single_entry_bytes:,} bytes).",
                    )
                declared_total += info.file_size
                compressed_total += info.compress_size

                if declared_total > max_uncompressed_bytes:
                    return (
                        False,
                        "rejected",
                        f"DOCX archive exceeds total uncompressed budget ({max_uncompressed_bytes:,} bytes); rejected as ZIP bomb.",
                    )

                if info.file_size > 16_384:
                    if info.compress_size <= 0:
                        return (
                            False,
                            "rejected",
                            "DOCX archive entry has suspicious zero compressed size; rejected as ZIP bomb.",
                        )
                    ratio = info.file_size / info.compress_size
                    if ratio > max_compression_ratio:
                        return (
                            False,
                            "rejected",
                            f"DOCX compression ratio ({ratio:.1f}:1) exceeds safe ceiling ({max_compression_ratio:.0f}:1); rejected as potential ZIP bomb.",
                        )

            if declared_total > 32_768:
                if compressed_total <= 0 or (declared_total / compressed_total) > max_compression_ratio:
                    return (
                        False,
                        "rejected",
                        f"DOCX aggregate compression ratio exceeds safe ceiling ({max_compression_ratio:.0f}:1); rejected as potential ZIP bomb.",
                    )

            if "word/document.xml" not in entry_names or "[Content_Types].xml" not in entry_names:
                return (
                    False,
                    "malformed",
                    "ZIP archive is missing required WordprocessingML components ('word/document.xml').",
                )

            # Stream-verify actual decompressed bytes (guards against spoofed ZIP headers) & block XXE DOCTYPE/ENTITY.
            actual_total = 0
            for info in infos:
                _check_cancelled(cancel_event)
                is_xml_part = info.filename.lower().endswith((".xml", ".rels"))
                entry_actual = 0
                tail_overlap = b""
                try:
                    with zfile.open(info, "r") as stream:
                        while True:
                            _check_cancelled(cancel_event)
                            chunk = stream.read(65_536)
                            if not chunk:
                                break
                            entry_actual += len(chunk)
                            actual_total += len(chunk)

                            if entry_actual > max_single_entry_bytes or actual_total > max_uncompressed_bytes:
                                return (
                                    False,
                                    "rejected",
                                    "DOCX actual decompressed stream exceeded safe size budget (potential ZIP bomb).",
                                )
                            if entry_actual > 16_384 and (
                                info.compress_size <= 0
                                or (entry_actual / info.compress_size) > max_compression_ratio
                            ):
                                return (
                                    False,
                                    "rejected",
                                    "DOCX actual decompressed compression ratio exceeded ceiling (potential ZIP bomb).",
                                )

                            if is_xml_part:
                                scan_buf = tail_overlap + chunk
                                if _DISALLOWED_XML_DECL_RE.search(scan_buf):
                                    return (
                                        False,
                                        "rejected",
                                        "DOCX XML contains disallowed DOCTYPE or ENTITY declaration.",
                                    )
                                tail_overlap = scan_buf[-16:]
                except _ParserTimeoutError:
                    raise
                except Exception as exc:
                    return (
                        False,
                        "malformed",
                        f"Failed reading DOCX archive entry cleanly ({type(exc).__name__}).",
                    )
    except _ParserTimeoutError:
        raise
    except (zipfile.BadZipFile, OSError) as exc:
        return False, "malformed", f"Malformed DOCX archive ({type(exc).__name__})."

    return True, "ok", None


def _extract_docx_sync(
    content: bytes,
    *,
    safe_filename: str,
    mime_type: str,
    sha256_hash: str,
    max_chars: int,
    max_entries: int,
    max_uncompressed_bytes: int,
    max_single_entry_bytes: int,
    max_compression_ratio: float,
    workdir: Path,
    cancel_event: threading.Event | None = None,
) -> DocumentExtractionResult:
    docx_path = workdir / "input.docx"
    docx_path.write_bytes(content)

    is_safe, err_status, reason = _inspect_docx_zip_safety(
        docx_path,
        max_entries=max_entries,
        max_uncompressed_bytes=max_uncompressed_bytes,
        max_single_entry_bytes=max_single_entry_bytes,
        max_compression_ratio=max_compression_ratio,
        cancel_event=cancel_event,
    )
    if not is_safe:
        return DocumentExtractionResult(
            file_type="docx",
            safe_filename=safe_filename,
            mime_type=mime_type,
            size_bytes=len(content),
            sha256_hash=sha256_hash,
            extraction_status="rejected" if err_status == "rejected" else "malformed",
            warnings=[reason or "DOCX archive failed safety inspection."],
            error_reason=reason,
        )

    try:
        document = docx.Document(str(docx_path))
    except (PackageNotFoundError, ValueError, KeyError, OSError, Exception) as exc:
        return DocumentExtractionResult(
            file_type="docx",
            safe_filename=safe_filename,
            mime_type=mime_type,
            size_bytes=len(content),
            sha256_hash=sha256_hash,
            extraction_status="malformed",
            warnings=["Could not parse DOCX document XML structure safely."],
            error_reason=f"docx_malformed:{type(exc).__name__}",
        )

    warnings: list[str] = []
    props = document.core_properties
    clean_meta: dict[str, Any] = {}
    for prop_name in ("title", "author", "subject", "keywords", "comments", "last_modified_by", "created", "modified"):
        val = _sanitize_meta_value(getattr(props, prop_name, None))
        if val:
            clean_meta[prop_name] = val

    # Inspect relationship targets locally without fetching any external URL/resource.
    rel_urls: list[str] = []
    external_non_hyperlink_count = 0
    for rel in document.part.rels.values():
        _check_cancelled(cancel_event)
        rel_type_lower = (getattr(rel, "reltype", "") or "").lower()
        target_ref = getattr(rel, "target_ref", None)
        if "hyperlink" in rel_type_lower and isinstance(target_ref, str):
            rel_urls.append(target_ref.strip())
        elif getattr(rel, "is_external", False):
            external_non_hyperlink_count += 1

    if external_non_hyperlink_count > 0:
        warnings.append(
            f"Ignored {external_non_hyperlink_count} external non-hyperlink DOCX relationship reference(s); external resources are never fetched."
        )

    text_chunks: list[str] = []
    accumulated = 0
    budget_reached = False

    def _append_chunk(raw_line: str) -> None:
        nonlocal accumulated, budget_reached
        cleaned = sanitize_untrusted_text(raw_line, max_length=max_chars + 1)
        if not cleaned:
            return
        text_chunks.append(cleaned)
        accumulated += len(cleaned) + 1
        if accumulated > max_chars:
            budget_reached = True

    for para in document.paragraphs:
        _check_cancelled(cancel_event)
        if budget_reached:
            break
        _append_chunk(para.text)

    if not budget_reached:
        for table in document.tables:
            _check_cancelled(cancel_event)
            if budget_reached:
                break
            for row in table.rows:
                _check_cancelled(cancel_event)
                cell_texts: list[str] = []
                for cell in row.cells:
                    cleaned_cell = sanitize_untrusted_text(cell.text, max_length=2000).replace("\n", " ")
                    if cleaned_cell and cleaned_cell not in cell_texts:
                        cell_texts.append(cleaned_cell)
                if cell_texts:
                    _append_chunk(" | ".join(cell_texts))
                if budget_reached:
                    break

    clean_meta["paragraph_count"] = len(document.paragraphs)
    clean_meta["table_count"] = len(document.tables)

    combined = "\n".join(text_chunks)
    extracted_text, truncated = _apply_char_budget(
        combined,
        max_chars=max_chars,
        warnings=warnings,
    )
    urls = _extract_urls_from_text(extracted_text, extra_urls=rel_urls)

    status = "partial" if truncated else "extracted"
    return DocumentExtractionResult(
        file_type="docx",
        safe_filename=safe_filename,
        mime_type=mime_type,
        size_bytes=len(content),
        sha256_hash=sha256_hash,
        extraction_status=status,
        extracted_text=extracted_text,
        metadata=clean_meta,
        extracted_urls=urls,
        warnings=warnings,
        partial_extraction=truncated,
        truncated=truncated,
    )


# ---------------------------------------------------------------------------
# 5. Raster Image OCR Extraction (.png, .jpg, .jpeg, .webp)
# ---------------------------------------------------------------------------


def _extract_image_sync(
    content: bytes,
    *,
    ext: str,
    safe_filename: str,
    mime_type: str,
    sha256_hash: str,
    max_chars: int,
    max_width: int,
    max_height: int,
    max_pixels: int,
    ocr_service: LocalOCRService,
    workdir: Path,
    deadline_monotonic: float | None = None,
    cancel_event: threading.Event | None = None,
) -> DocumentExtractionResult:
    _check_cancelled(cancel_event)
    clean_png_path = workdir / "normalized_ocr.png"
    try:
        ok, err_status, img_meta, err_reason = validate_and_normalize_image_sync(
            content,
            expected_ext=ext,
            dest_png_path=clean_png_path,
            max_width=max_width,
            max_height=max_height,
            max_pixels=max_pixels,
        )
        if not ok:
            return DocumentExtractionResult(
                file_type="image",
                safe_filename=safe_filename,
                mime_type=mime_type,
                size_bytes=len(content),
                sha256_hash=sha256_hash,
                extraction_status="rejected" if err_status == "rejected" else "malformed",
                metadata=img_meta,
                warnings=[err_reason or "Image validation failed."],
                error_reason=err_reason,
            )

        _check_cancelled(cancel_event)
        effective_timeout = ocr_service.timeout_seconds
        if deadline_monotonic is not None:
            remaining = deadline_monotonic - time.monotonic()
            if remaining <= 0.05:
                raise _ParserTimeoutError("OCR deadline exceeded before worker start.")
            effective_timeout = min(effective_timeout, remaining)

        ocr_res = ocr_service.ocr_png_file_sync(
            clean_png_path,
            timeout_seconds=effective_timeout,
            max_chars=max_chars + 1,
            cancel_event=cancel_event,
        )
    finally:
        clean_png_path.unlink(missing_ok=True)

    if ocr_res.status == "timed_out":
        return DocumentExtractionResult(
            file_type="image",
            safe_filename=safe_filename,
            mime_type=mime_type,
            size_bytes=len(content),
            sha256_hash=sha256_hash,
            extraction_status="timed_out",
            metadata=img_meta,
            warnings=ocr_res.warnings,
            ocr_required=True,
            error_reason=ocr_res.error_reason or "ocr_timeout",
        )

    if ocr_res.status == "resource_limited":
        return DocumentExtractionResult(
            file_type="image",
            safe_filename=safe_filename,
            mime_type=mime_type,
            size_bytes=len(content),
            sha256_hash=sha256_hash,
            extraction_status="resource_limited",
            metadata=img_meta,
            warnings=ocr_res.warnings,
            ocr_required=True,
            error_reason=ocr_res.error_reason or "ocr_concurrency_limit",
        )

    if ocr_res.status == "engine_unavailable":
        return DocumentExtractionResult(
            file_type="image",
            safe_filename=safe_filename,
            mime_type=mime_type,
            size_bytes=len(content),
            sha256_hash=sha256_hash,
            extraction_status="engine_unavailable",
            metadata=img_meta,
            warnings=ocr_res.warnings,
            ocr_required=True,
            error_reason=ocr_res.error_reason or "ocr_engine_unavailable",
        )

    if ocr_res.status == "failed":
        return DocumentExtractionResult(
            file_type="image",
            safe_filename=safe_filename,
            mime_type=mime_type,
            size_bytes=len(content),
            sha256_hash=sha256_hash,
            extraction_status="unreadable",
            metadata=img_meta,
            warnings=ocr_res.warnings or ["Local OCR engine failed reading the image."],
            ocr_required=True,
            error_reason=ocr_res.error_reason or "ocr_failed",
        )

    if ocr_res.status == "no_text" or not ocr_res.text.strip():
        return DocumentExtractionResult(
            file_type="image",
            safe_filename=safe_filename,
            mime_type=mime_type,
            size_bytes=len(content),
            sha256_hash=sha256_hash,
            extraction_status="unreadable",
            extracted_text="",
            metadata={**img_meta, "ocr_used": True, "ocr_engine": ocr_res.engine},
            warnings=ocr_res.warnings
            or ["OCR completed but detected no readable text in the uploaded image."],
            ocr_required=True,
            error_reason="ocr_no_text",
        )

    warnings: list[str] = [
        f"Extracted image text using local OCR ({ocr_res.engine}); OCR text is treated as untrusted evidence."
    ]
    extracted_text, truncated = _apply_char_budget(
        ocr_res.text,
        max_chars=max_chars,
        warnings=warnings,
    )
    urls = _extract_urls_from_text(extracted_text)

    status = "partial" if truncated else "extracted"
    return DocumentExtractionResult(
        file_type="image",
        safe_filename=safe_filename,
        mime_type=mime_type,
        size_bytes=len(content),
        sha256_hash=sha256_hash,
        extraction_status=status,
        extracted_text=extracted_text,
        metadata={**img_meta, "ocr_used": True, "ocr_engine": ocr_res.engine},
        extracted_urls=urls,
        warnings=warnings,
        ocr_required=True,
        partial_extraction=truncated,
        truncated=truncated,
    )


# ---------------------------------------------------------------------------
# Public Secure Document Extraction Service
# ---------------------------------------------------------------------------


class SecureDocumentParser:
    """Bounded, async-safe document extraction service for TXT, EML, PDF, DOCX, and optional local OCR."""

    def __init__(
        self,
        *,
        max_size_mb: int = MAX_UPLOAD_SIZE_MB,
        max_extracted_chars: int = DEFAULT_MAX_EXTRACTED_CHARS,
        max_pdf_pages: int = DEFAULT_MAX_PDF_PAGES,
        max_eml_parts: int = DEFAULT_MAX_EML_PARTS,
        max_eml_attachments: int = DEFAULT_MAX_EML_ATTACHMENTS,
        max_eml_attachment_bytes: int = DEFAULT_MAX_EML_ATTACHMENT_BYTES,
        docx_max_entries: int = DEFAULT_DOCX_MAX_ENTRIES,
        docx_max_uncompressed_bytes: int = DEFAULT_DOCX_MAX_UNCOMPRESSED_BYTES,
        docx_max_single_entry_bytes: int = DEFAULT_DOCX_MAX_SINGLE_ENTRY_BYTES,
        docx_max_compression_ratio: float = DEFAULT_DOCX_MAX_COMPRESSION_RATIO,
        parser_timeout_seconds: float = DEFAULT_PARSER_TIMEOUT_SECONDS,
        enable_ocr: bool = False,
        ocr_service: LocalOCRService | None = None,
        max_image_width: int = MAX_IMAGE_WIDTH,
        max_image_height: int = MAX_IMAGE_HEIGHT,
        max_image_pixels: int = MAX_IMAGE_PIXELS,
        min_ocr_trigger_chars: int = DEFAULT_MIN_OCR_TRIGGER_NON_WS_CHARS,
        temp_dir: Path | None = None,
    ) -> None:
        self.max_size_mb = max_size_mb
        self.max_extracted_chars = max_extracted_chars
        self.max_pdf_pages = max_pdf_pages
        self.max_eml_parts = max_eml_parts
        self.max_eml_attachments = max_eml_attachments
        self.max_eml_attachment_bytes = max_eml_attachment_bytes
        self.docx_max_entries = docx_max_entries
        self.docx_max_uncompressed_bytes = docx_max_uncompressed_bytes
        self.docx_max_single_entry_bytes = docx_max_single_entry_bytes
        self.docx_max_compression_ratio = docx_max_compression_ratio
        self.parser_timeout_seconds = max(0.01, parser_timeout_seconds)
        self.enable_ocr = bool(enable_ocr or ocr_service is not None)
        self.ocr_service = ocr_service or (LocalOCRService() if self.enable_ocr else None)
        self.max_image_width = max_image_width
        self.max_image_height = max_image_height
        self.max_image_pixels = max_image_pixels
        self.min_ocr_trigger_chars = min_ocr_trigger_chars
        self.temp_dir = temp_dir

    def _extract_validated_sync(
        self,
        *,
        ext: str,
        safe_name: str,
        canonical_mime: str,
        sha256_hash: str,
        content: bytes,
        workdir: Path | None = None,
        deadline_monotonic: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> DocumentExtractionResult:
        if ext == ".txt":
            return _extract_txt_sync(
                content,
                safe_filename=safe_name,
                mime_type=canonical_mime,
                sha256_hash=sha256_hash,
                max_chars=self.max_extracted_chars,
                cancel_event=cancel_event,
            )

        if ext == ".eml":
            return _extract_eml_sync(
                content,
                safe_filename=safe_name,
                mime_type=canonical_mime,
                sha256_hash=sha256_hash,
                max_chars=self.max_extracted_chars,
                max_eml_parts=self.max_eml_parts,
                max_eml_attachments=self.max_eml_attachments,
                max_eml_attachment_bytes=self.max_eml_attachment_bytes,
                cancel_event=cancel_event,
            )

        if ext == ".pdf":
            assert workdir is not None
            return _extract_pdf_sync(
                content,
                safe_filename=safe_name,
                mime_type=canonical_mime,
                sha256_hash=sha256_hash,
                max_chars=self.max_extracted_chars,
                max_pdf_pages=self.max_pdf_pages,
                workdir=workdir,
                enable_ocr=self.enable_ocr,
                ocr_service=self.ocr_service,
                min_ocr_trigger_chars=self.min_ocr_trigger_chars,
                deadline_monotonic=deadline_monotonic,
                cancel_event=cancel_event,
            )

        if ext == ".docx":
            assert workdir is not None
            return _extract_docx_sync(
                content,
                safe_filename=safe_name,
                mime_type=canonical_mime,
                sha256_hash=sha256_hash,
                max_chars=self.max_extracted_chars,
                max_entries=self.docx_max_entries,
                max_uncompressed_bytes=self.docx_max_uncompressed_bytes,
                max_single_entry_bytes=self.docx_max_single_entry_bytes,
                max_compression_ratio=self.docx_max_compression_ratio,
                workdir=workdir,
                cancel_event=cancel_event,
            )

        if ext in IMAGE_EXTENSIONS and self.enable_ocr and self.ocr_service is not None:
            assert workdir is not None
            return _extract_image_sync(
                content,
                ext=ext,
                safe_filename=safe_name,
                mime_type=canonical_mime,
                sha256_hash=sha256_hash,
                max_chars=self.max_extracted_chars,
                max_width=self.max_image_width,
                max_height=self.max_image_height,
                max_pixels=self.max_image_pixels,
                ocr_service=self.ocr_service,
                workdir=workdir,
                deadline_monotonic=deadline_monotonic,
                cancel_event=cancel_event,
            )

        return DocumentExtractionResult(
            file_type="unknown",
            safe_filename=safe_name,
            mime_type=canonical_mime,
            size_bytes=len(content),
            sha256_hash=sha256_hash,
            extraction_status="rejected",
            warnings=[f"Unsupported document extension '{ext}'."],
            error_reason="unsupported_document_type",
        )

    def _run_with_managed_workdir_sync(
        self,
        *,
        ext: str,
        safe_name: str,
        canonical_mime: str,
        sha256_hash: str,
        content: bytes,
        workdir: Path,
        deadline_monotonic: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> DocumentExtractionResult:
        try:
            return self._extract_validated_sync(
                ext=ext,
                safe_name=safe_name,
                canonical_mime=canonical_mime,
                sha256_hash=sha256_hash,
                content=content,
                workdir=workdir,
                deadline_monotonic=deadline_monotonic,
                cancel_event=cancel_event,
            )
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    def _validate_envelope(
        self,
        *,
        filename: str,
        mime_type: str | None,
        content: bytes,
    ) -> tuple[bool, str, str, str, str, DocumentExtractionResult | None]:
        safe_fallback = sanitize_filename(filename or "upload.bin")
        ext_fallback = Path(safe_fallback).suffix.lower()
        file_type_guess = {
            ".txt": "txt",
            ".eml": "eml",
            ".pdf": "pdf",
            ".docx": "docx",
            ".png": "image",
            ".jpg": "image",
            ".jpeg": "image",
            ".webp": "image",
        }.get(ext_fallback, "unknown")
        digest_fallback = hashlib.sha256(content).hexdigest()

        try:
            safe_name, canonical_mime, digest = validate_upload_payload(
                filename=filename,
                mime_type=mime_type,
                content=content,
                max_size_mb=self.max_size_mb,
            )
        except HTTPException as exc:
            err_detail = str(exc.detail)
            logger.warning(
                "document_validation_rejected type=%s size=%d sha=%s",
                file_type_guess,
                len(content),
                digest_fallback[:12],
            )
            return (
                False,
                ext_fallback,
                safe_fallback,
                (mime_type or "application/octet-stream"),
                digest_fallback,
                DocumentExtractionResult(
                    file_type=file_type_guess,  # type: ignore[arg-type]
                    safe_filename=safe_fallback,
                    mime_type=(mime_type or "application/octet-stream").split(";")[0].strip().lower(),
                    size_bytes=len(content),
                    sha256_hash=digest_fallback,
                    extraction_status="rejected",
                    warnings=[err_detail],
                    error_reason=f"validation_http_{exc.status_code}",
                ),
            )

        ext = Path(safe_name).suffix.lower()
        if ext in IMAGE_EXTENSIONS and not self.enable_ocr:
            return (
                False,
                ext,
                safe_name,
                canonical_mime,
                digest,
                DocumentExtractionResult(
                    file_type="image",
                    safe_filename=safe_name,
                    mime_type=canonical_mime,
                    size_bytes=len(content),
                    sha256_hash=digest,
                    extraction_status="ocr_required",
                    ocr_required=True,
                    warnings=[
                        "Raster image OCR extraction is not active in Phase 6 Step 3 (scheduled for Step 4)."
                    ],
                    error_reason="image_ocr_not_enabled",
                ),
            )

        return True, ext, safe_name, canonical_mime, digest, None

    async def extract_document(
        self,
        *,
        filename: str,
        content: bytes,
        mime_type: str | None = None,
    ) -> DocumentExtractionResult:
        """Validate upload boundaries and extract bounded text/metadata off the event loop."""
        ok, ext, safe_name, canonical_mime, digest, early_result = self._validate_envelope(
            filename=filename,
            mime_type=mime_type,
            content=content,
        )
        if not ok or early_result is not None:
            assert early_result is not None
            return early_result

        if self.temp_dir is not None:
            self.temp_dir.mkdir(parents=True, exist_ok=True)
        workdir = Path(tempfile.mkdtemp(prefix="jg_doc_", dir=self.temp_dir))
        cancel_event = threading.Event()
        deadline_monotonic = time.monotonic() + self.parser_timeout_seconds
        file_type_label: Literal["txt", "eml", "pdf", "docx", "image"] = (
            "image" if ext in IMAGE_EXTENSIONS else ext.lstrip(".")  # type: ignore[assignment]
        )

        try:
            result = await asyncio.wait_for(
                asyncio.to_thread(
                    self._run_with_managed_workdir_sync,
                    ext=ext,
                    safe_name=safe_name,
                    canonical_mime=canonical_mime,
                    sha256_hash=digest,
                    content=content,
                    workdir=workdir,
                    deadline_monotonic=deadline_monotonic,
                    cancel_event=cancel_event,
                ),
                timeout=self.parser_timeout_seconds,
            )
        except TimeoutError:
            cancel_event.set()
            shutil.rmtree(workdir, ignore_errors=True)
            logger.warning(
                "document_extraction_timeout type=%s size=%d sha=%s timeout=%.2f",
                file_type_label,
                len(content),
                digest[:12],
                self.parser_timeout_seconds,
            )
            return DocumentExtractionResult(
                file_type=file_type_label,
                safe_filename=safe_name,
                mime_type=canonical_mime,
                size_bytes=len(content),
                sha256_hash=digest,
                extraction_status="timed_out",
                warnings=[
                    f"Document extraction exceeded {self.parser_timeout_seconds:.1f}s processing timeout and was aborted."
                ],
                error_reason="parser_timeout",
            )
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

        logger.info(
            "document_extracted type=%s status=%s size=%d sha=%s chars=%d ocr=%s partial=%s warnings=%d",
            result.file_type,
            result.extraction_status,
            result.size_bytes,
            digest[:12],
            len(result.extracted_text),
            result.ocr_required,
            result.partial_extraction,
            len(result.warnings),
        )
        return result
