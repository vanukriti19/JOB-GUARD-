"""Bounded, SSRF-safe URL metadata inspection for Phase 6 Step 2.

All outbound requests flow exclusively through ``safe_fetch_url_metadata``
(pinned-IP transport, manual per-hop redirect validation, private/reserved
IP blocking, strict timeouts, and bounded response reads). No raw body content
is ever stored, and untrusted titles/URLs are sanitized before inclusion in
analysis dossiers.
"""

from __future__ import annotations

import asyncio
import html
import logging
import math
import re
from collections.abc import Awaitable, Callable

import httpx

from app.core.security import sanitize_untrusted_text
from app.core.url_safety import (
    DEFAULT_MAX_REDIRECTS,
    MalformedURLError,
    RedirectPolicyError,
    ResolverFunc,
    ResponseLimitError,
    SSRFBlockedError,
    SafeFetchResult,
    TcpConnectorFunc,
    URLSafetyError,
    redact_url_string,
    safe_fetch_url_metadata,
    validate_url_syntax,
)
from app.schemas.analysis import UrlInspectionItem
from app.services.external_intel import extract_registrable_domain

logger = logging.getLogger(__name__)

MAX_CONCURRENT_URL_INSPECTIONS = 4
DEFAULT_INSPECTOR_MAX_RESPONSE_BYTES = 262_144  # 256 KiB metadata read ceiling
DEFAULT_INSPECT_MANY_TOTAL_TIMEOUT_SECONDS = 25.0
MAX_HTML_TITLE_SNIPPET_BYTES = 65_536

_HTML_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def redact_raw_url_for_display(raw_url: str, *, strip_query: bool) -> str:
    """Fallback sanitizer for malformed or blocked URLs that fail strict parsing."""
    sanitized = redact_url_string(
        sanitize_untrusted_text(raw_url, max_length=1024),
        strip_all_query_params=strip_query,
        max_length=512,
    )
    return sanitize_untrusted_text(sanitized, max_length=512)


def format_url_for_storage(url: str, *, retain_original: bool) -> str:
    """Normalize and redact credentials/query tokens when retention is disabled."""
    return redact_raw_url_for_display(url, strip_query=not retain_original)


def extract_page_title(body: bytes, content_type: str | None) -> str | None:
    """Safely extract and sanitize HTML <title> from a bounded preview buffer."""
    if not body:
        return None
    if content_type and "html" not in content_type.lower():
        return None
    snippet = body[:MAX_HTML_TITLE_SNIPPET_BYTES].decode("utf-8", errors="replace")
    match = _HTML_TITLE_RE.search(snippet)
    if not match:
        return None
    collapsed = " ".join(html.unescape(match.group(1)).split())
    cleaned = sanitize_untrusted_text(collapsed, max_length=200)
    return cleaned or None


def _parse_content_length(headers: dict[str, str]) -> int | None:
    raw = headers.get("content-length")
    if not raw:
        return None
    try:
        val = int(raw.strip())
    except ValueError:
        return None
    return val if val >= 0 else None


class UrlMetadataInspector:
    """Concurrently inspect submitted URLs with bounded concurrency and SSRF safety."""

    def __init__(
        self,
        *,
        concurrency: int = MAX_CONCURRENT_URL_INSPECTIONS,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        max_response_bytes: int = DEFAULT_INSPECTOR_MAX_RESPONSE_BYTES,
        total_timeout_seconds: float | None = DEFAULT_INSPECT_MANY_TOTAL_TIMEOUT_SECONDS,
        resolver: ResolverFunc | None = None,
        tcp_connector: TcpConnectorFunc | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        fetcher: Callable[..., Awaitable[SafeFetchResult]] = safe_fetch_url_metadata,
    ) -> None:
        if total_timeout_seconds is not None and (
            isinstance(total_timeout_seconds, bool)
            or not isinstance(total_timeout_seconds, (int, float))
            or not math.isfinite(total_timeout_seconds)
            or total_timeout_seconds <= 0
        ):
            raise ValueError("total_timeout_seconds must be a positive finite number or None.")
        self.concurrency = max(1, concurrency)
        self.max_redirects = max_redirects
        self.max_response_bytes = max_response_bytes
        self.total_timeout_seconds = (
            float(total_timeout_seconds) if total_timeout_seconds is not None else None
        )
        self.resolver = resolver
        self.tcp_connector = tcp_connector
        self.transport = transport
        self.fetcher = fetcher

    async def _fetch(self, url: str, *, method: str, max_redirects: int) -> SafeFetchResult:
        return await self.fetcher(
            url,
            method=method,
            max_redirects=max_redirects,
            max_response_bytes=self.max_response_bytes,
            resolver=self.resolver,
            tcp_connector=self.tcp_connector,
            transport=self.transport,
        )

    async def inspect_one(
        self,
        raw_url: str,
        *,
        retain_original: bool = False,
        semaphore: asyncio.Semaphore | None = None,
        index: int | None = None,
        started_indices: set[int] | None = None,
    ) -> UrlInspectionItem:
        """Validate and safely fetch bounded metadata for a single submitted URL."""
        try:
            validated = validate_url_syntax(raw_url)
        except MalformedURLError as exc:
            return UrlInspectionItem(
                url=redact_raw_url_for_display(raw_url, strip_query=not retain_original),
                local_status="malformed",
                fetch_status="blocked",
                error_reason=sanitize_untrusted_text(str(exc), max_length=220),
            )
        except URLSafetyError as exc:
            return UrlInspectionItem(
                url=redact_raw_url_for_display(raw_url, strip_query=not retain_original),
                local_status="blocked",
                fetch_status="blocked",
                error_reason=sanitize_untrusted_text(str(exc), max_length=220),
            )

        display_url = format_url_for_storage(
            validated.normalized_url,
            retain_original=retain_original,
        )
        reg_domain = (
            None if validated.is_ip_literal else extract_registrable_domain(validated.hostname)
        )

        async def _execute_fetch() -> UrlInspectionItem:
            try:
                head_res = await self._fetch(
                    validated.normalized_url,
                    method="HEAD",
                    max_redirects=self.max_redirects,
                )
            except (SSRFBlockedError, RedirectPolicyError) as exc:
                return UrlInspectionItem(
                    url=display_url,
                    local_status="valid",
                    fetch_status="blocked",
                    registrable_domain=reg_domain,
                    error_reason=sanitize_untrusted_text(str(exc), max_length=220),
                )
            except MalformedURLError as exc:
                return UrlInspectionItem(
                    url=display_url,
                    local_status="malformed",
                    fetch_status="blocked",
                    registrable_domain=reg_domain,
                    error_reason=sanitize_untrusted_text(str(exc), max_length=220),
                )
            except ResponseLimitError as exc:
                return UrlInspectionItem(
                    url=display_url,
                    local_status="valid",
                    fetch_status="response_limit_exceeded",
                    registrable_domain=reg_domain,
                    error_reason=sanitize_untrusted_text(str(exc), max_length=220),
                )
            except (TimeoutError, httpx.TimeoutException):
                return UrlInspectionItem(
                    url=display_url,
                    local_status="valid",
                    fetch_status="timeout",
                    registrable_domain=reg_domain,
                    error_reason="URL inspection timed out.",
                )
            except (URLSafetyError, httpx.HTTPError) as exc:
                return UrlInspectionItem(
                    url=display_url,
                    local_status="valid",
                    fetch_status="unreachable",
                    registrable_domain=reg_domain,
                    error_reason=f"URL unreachable ({type(exc).__name__}).",
                )

            final_res = head_res
            combined_chain = list(head_res.redirect_chain)
            title = extract_page_title(head_res.body_preview, head_res.content_type)
            soft_note: str | None = None

            is_html = "html" in (head_res.content_type or "").lower()
            should_fetch_get = (
                not head_res.body_preview
                and (
                    head_res.status_code in (405, 501)
                    or (200 <= head_res.status_code < 400 and is_html)
                )
            )
            if should_fetch_get:
                content_len = _parse_content_length(head_res.headers)
                if content_len is not None and content_len > self.max_response_bytes:
                    soft_note = "Page title skipped: response exceeded metadata size ceiling."
                else:
                    remaining_redirects = max(
                        0,
                        self.max_redirects - max(0, len(head_res.redirect_chain) - 1),
                    )
                    try:
                        get_res = await self._fetch(
                            head_res.final_url,
                            method="GET",
                            max_redirects=remaining_redirects,
                        )
                        final_res = get_res
                        if len(get_res.redirect_chain) > 1:
                            combined_chain.extend(get_res.redirect_chain[1:])
                        title = extract_page_title(get_res.body_preview, get_res.content_type)
                    except (SSRFBlockedError, RedirectPolicyError) as exc:
                        return UrlInspectionItem(
                            url=display_url,
                            local_status="valid",
                            fetch_status="blocked",
                            registrable_domain=reg_domain,
                            redirect_chain=[
                                format_url_for_storage(u, retain_original=retain_original)
                                for u in combined_chain
                            ],
                            error_reason=sanitize_untrusted_text(str(exc), max_length=220),
                        )
                    except ResponseLimitError:
                        if head_res.status_code in (405, 501):
                            return UrlInspectionItem(
                                url=display_url,
                                local_status="valid",
                                fetch_status="response_limit_exceeded",
                                registrable_domain=reg_domain,
                                redirect_chain=[
                                    format_url_for_storage(u, retain_original=retain_original)
                                    for u in combined_chain
                                ],
                                error_reason="HTML metadata fetch exceeded response size limit.",
                            )
                        soft_note = "Response exceeded bounded metadata ceiling; page title omitted."
                    except (TimeoutError, httpx.TimeoutException):
                        if head_res.status_code in (405, 501):
                            return UrlInspectionItem(
                                url=display_url,
                                local_status="valid",
                                fetch_status="timeout",
                                registrable_domain=reg_domain,
                                error_reason="URL inspection timed out.",
                            )
                        soft_note = "Page title read timed out after initial header response."
                    except (URLSafetyError, httpx.HTTPError) as exc:
                        if head_res.status_code in (405, 501):
                            return UrlInspectionItem(
                                url=display_url,
                                local_status="valid",
                                fetch_status="unreachable",
                                registrable_domain=reg_domain,
                                error_reason=f"URL unreachable ({type(exc).__name__}).",
                            )
                        soft_note = f"Header succeeded, title fetch unavailable ({type(exc).__name__})."

            final_domain = reg_domain
            try:
                final_parsed = validate_url_syntax(final_res.final_url)
                if not final_parsed.is_ip_literal:
                    final_domain = (
                        extract_registrable_domain(final_parsed.hostname) or reg_domain
                    )
            except URLSafetyError:
                final_domain = reg_domain

            return UrlInspectionItem(
                url=display_url,
                local_status="valid",
                fetch_status="inspected",
                http_status=final_res.status_code,
                final_url=format_url_for_storage(
                    final_res.final_url,
                    retain_original=retain_original,
                ),
                redirect_chain=[
                    format_url_for_storage(u, retain_original=retain_original)
                    for u in combined_chain
                ],
                content_type=sanitize_untrusted_text(
                    (final_res.content_type or "").split(";", 1)[0],
                    max_length=120,
                )
                or None,
                page_title=title,
                registrable_domain=final_domain,
                error_reason=soft_note,
            )

        if semaphore is None:
            if started_indices is not None and index is not None:
                started_indices.add(index)
            return await _execute_fetch()
        async with semaphore:
            if started_indices is not None and index is not None:
                started_indices.add(index)
            return await _execute_fetch()

    def _build_unfinished_item(
        self,
        raw_url: str,
        *,
        retain_original: bool,
        was_started: bool,
    ) -> UrlInspectionItem:
        display_url = redact_raw_url_for_display(raw_url, strip_query=not retain_original)
        try:
            validated = validate_url_syntax(raw_url)
        except MalformedURLError as exc:
            return UrlInspectionItem(
                url=display_url,
                local_status="malformed",
                fetch_status="blocked",
                error_reason=sanitize_untrusted_text(str(exc), max_length=220),
            )
        except URLSafetyError as exc:
            return UrlInspectionItem(
                url=display_url,
                local_status="blocked",
                fetch_status="blocked",
                error_reason=sanitize_untrusted_text(str(exc), max_length=220),
            )

        domain = extract_registrable_domain(validated.hostname)
        storage_url = format_url_for_storage(
            validated.normalized_url,
            retain_original=retain_original,
        )
        if was_started:
            return UrlInspectionItem(
                url=storage_url,
                local_status="valid",
                fetch_status="timeout",
                registrable_domain=domain,
                error_reason="URL inspection aborted after exceeding the overall request deadline.",
            )
        return UrlInspectionItem(
            url=storage_url,
            local_status="valid",
            fetch_status="not_fetched",
            registrable_domain=domain,
            error_reason="URL remained queued and was not fetched before the overall request deadline.",
        )

    async def inspect_many(
        self,
        raw_urls: list[str],
        *,
        retain_original: bool = False,
        total_timeout_seconds: float | None = None,
    ) -> list[UrlInspectionItem]:
        """Inspect all submitted URLs concurrently under a bounded request-level deadline."""
        if not raw_urls:
            return []

        effective_timeout = (
            self.total_timeout_seconds
            if total_timeout_seconds is None
            else float(total_timeout_seconds)
        )
        if effective_timeout is not None and (
            isinstance(effective_timeout, bool)
            or not math.isfinite(effective_timeout)
            or effective_timeout <= 0
        ):
            raise ValueError("total_timeout_seconds must be a positive finite number.")

        sem = asyncio.Semaphore(self.concurrency)
        started_indices: set[int] = set()
        tasks = [
            asyncio.create_task(
                self.inspect_one(
                    u,
                    retain_original=retain_original,
                    semaphore=sem,
                    index=idx,
                    started_indices=started_indices,
                )
            )
            for idx, u in enumerate(raw_urls)
        ]

        try:
            _done, pending = await asyncio.wait(tasks, timeout=effective_timeout)
            if pending:
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
        except BaseException:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise

        normalized: list[UrlInspectionItem] = []
        for idx, task in enumerate(tasks):
            if task.cancelled():
                normalized.append(
                    self._build_unfinished_item(
                        raw_urls[idx],
                        retain_original=retain_original,
                        was_started=(idx in started_indices),
                    )
                )
                continue

            exc = task.exception()
            if exc is not None:
                logger.warning("url_inspector_unhandled type=%s", type(exc).__name__)
                normalized.append(
                    UrlInspectionItem(
                        url=redact_raw_url_for_display(
                            raw_urls[idx], strip_query=not retain_original
                        ),
                        local_status="valid",
                        fetch_status="unreachable",
                        error_reason=f"Inspection failed unexpectedly ({type(exc).__name__}).",
                    )
                )
            else:
                normalized.append(task.result())
        return normalized
