from collections import deque
from collections.abc import AsyncIterator
import ipaddress
import threading
import time

from fastapi import Depends, HTTPException, Request, status

from app.core.auth import AuthenticatedUser, get_optional_current_user
from app.core.config import Settings, get_settings


class SlidingWindowRateLimiter:
    """Thread-safe, process-local per-key sliding-window rate limiter (1-minute window).

    Cleans up expired timestamps and removes empty/expired keys to bound memory usage.
    Multi-worker deployments require an external shared store (such as Redis).
    """

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}
        self._last_cleanup: float | None = None
        self._lock = threading.Lock()

    def _prune_stale_locked(self, now: float, cutoff: float) -> int:
        stale_keys = [
            key for key, dq in self._hits.items() if not dq or dq[-1] <= cutoff
        ]
        for key in stale_keys:
            del self._hits[key]
        self._last_cleanup = now
        return len(stale_keys)

    def check_and_record(self, key: str, max_per_minute: int) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            if self._last_cleanup is None or now < self._last_cleanup:
                self._last_cleanup = now
            elif now - self._last_cleanup >= 60.0 or len(self._hits) > 1000:
                self._prune_stale_locked(now, cutoff)

            bucket = self._hits.get(key)
            if bucket is not None:
                while bucket and bucket[0] <= cutoff:
                    bucket.popleft()
                if not bucket:
                    del self._hits[key]
                    bucket = None

            if bucket is not None and len(bucket) >= max_per_minute:
                retry_after = max(1, int(60 - (now - bucket[0])) + 1)
                return False, retry_after

            if bucket is None:
                bucket = deque()
                self._hits[key] = bucket
            bucket.append(now)
            return True, 0

    def prune_expired(self) -> int:
        """Delete all expired/empty buckets and return the number of keys removed."""
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            return self._prune_stale_locked(now, cutoff)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
            self._last_cleanup = None


class ConcurrencyGuard:
    """Thread-safe active-request counter preventing server exhaustion during traffic spikes."""

    def __init__(self) -> None:
        self._active = 0
        self._lock = threading.Lock()

    def acquire(self, max_concurrent: int) -> bool:
        with self._lock:
            if self._active >= max_concurrent:
                return False
            self._active += 1
            return True

    def release(self) -> None:
        with self._lock:
            if self._active > 0:
                self._active -= 1

    def reset(self) -> None:
        with self._lock:
            self._active = 0


rate_limiter = SlidingWindowRateLimiter()
concurrency_guard = ConcurrencyGuard()
ocr_concurrency_guard = ConcurrencyGuard()


def extract_client_ip(request: Request, settings: Settings) -> str:
    """Resolve client IP for flood protection using trusted-proxy validation only.

    Arbitrary client-supplied X-Forwarded-For headers are ignored unless the immediate
    peer IP falls within configured TRUSTED_PROXY_IPS.
    """
    direct_host = request.client.host if request.client and request.client.host else "unknown"
    trusted_nets = settings.trusted_proxy_networks
    if not trusted_nets:
        return direct_host

    try:
        direct_addr = ipaddress.ip_address(direct_host)
    except ValueError:
        return direct_host

    if not any(direct_addr in net for net in trusted_nets):
        return direct_host

    forwarded_for = request.headers.get("x-forwarded-for", "")
    if not forwarded_for:
        return direct_host

    hops = [part.strip() for part in forwarded_for.split(",") if part.strip()]
    for hop in reversed(hops):
        try:
            hop_addr = ipaddress.ip_address(hop)
        except ValueError:
            return direct_host
        if not any(hop_addr in net for net in trusted_nets):
            return str(hop_addr)
    return direct_host


async def enforce_analysis_rate_limit(
    request: Request,
    current_user: AuthenticatedUser | None = Depends(get_optional_current_user),
    settings: Settings = Depends(get_settings),
) -> AsyncIterator[AuthenticatedUser | None]:
    """Enforce infrastructure flood and concurrency safeguards for guests and signed-in users."""
    client_ip = extract_client_ip(request, settings)
    key = (
        f"analyze:user:{current_user.id}:{client_ip}"
        if current_user is not None
        else f"analyze:guest:{client_ip}"
    )
    allowed, retry_after = rate_limiter.check_and_record(key, settings.RATE_LIMIT_PER_MINUTE)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many rapid analysis requests. Please wait briefly before retrying.",
            headers={"Retry-After": str(retry_after)},
        )

    if not concurrency_guard.acquire(settings.ANALYSIS_MAX_CONCURRENT):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Analysis service is temporarily busy handling concurrent requests. Please retry shortly.",
            headers={"Retry-After": "2"},
        )
    try:
        yield current_user
    finally:
        concurrency_guard.release()
