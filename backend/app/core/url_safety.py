"""Strict URL validation, IP normalization, SSRF protection, and DNS-rebinding-safe HTTP transport."""

from __future__ import annotations

import contextlib
import ipaddress
import math
import re
import socket
import ssl
import time
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlsplit, urlunsplit

import anyio
import httpcore
import httpx
from httpx._transports.default import AsyncResponseStream, map_httpcore_exceptions

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
SCHEME_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}
ALLOWED_PORTS: frozenset[int] = frozenset(SCHEME_DEFAULT_PORTS.values())
REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})

MAX_URL_LENGTH: int = 2048
DEFAULT_MAX_REDIRECTS: int = 3
DEFAULT_CONNECT_TIMEOUT_SECONDS: float = 3.0
DEFAULT_READ_TIMEOUT_SECONDS: float = 5.0
DEFAULT_TOTAL_TIMEOUT_SECONDS: float = 8.0
DEFAULT_DNS_TIMEOUT_SECONDS: float = 2.5
DEFAULT_MAX_RESPONSE_BYTES: int = 1_048_576  # 1 MiB strict ceiling

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.goog",
        "metadata.google.internal",
        "instance-data",
    }
)

BLOCKED_HOSTNAME_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
    ".corp",
    ".lan",
    ".intranet",
)

# Explicit special-use networks to reject regardless of Python version ipaddress behavior.
_BLOCKED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),       # "This host on this network"
    ipaddress.ip_network("10.0.0.0/8"),      # RFC 1918 private
    ipaddress.ip_network("100.64.0.0/10"),   # RFC 6598 Shared Address Space (CGNAT)
    ipaddress.ip_network("127.0.0.0/8"),     # Loopback
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local / cloud metadata (169.254.169.254)
    ipaddress.ip_network("172.16.0.0/12"),   # RFC 1918 private
    ipaddress.ip_network("192.0.0.0/24"),    # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),    # TEST-NET-1
    ipaddress.ip_network("192.88.99.0/24"),  # Deprecated 6to4 relay anycast
    ipaddress.ip_network("192.168.0.0/16"),  # RFC 1918 private
    ipaddress.ip_network("198.18.0.0/15"),   # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"), # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),     # Multicast
    ipaddress.ip_network("240.0.0.0/4"),     # Reserved / broadcast
)

_BLOCKED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("::/128"),          # Unspecified
    ipaddress.ip_network("::1/128"),         # Loopback
    ipaddress.ip_network("::ffff:0:0/96"),   # IPv4-mapped IPv6
    ipaddress.ip_network("100::/64"),        # Discard-only
    ipaddress.ip_network("2001:20::/28"),    # ORCHIDv2 (non-routable experimental overlay)
    ipaddress.ip_network("2001:db8::/32"),   # Documentation
    ipaddress.ip_network("3ffe::/16"),       # Deprecated 6bone (unallocated/non-public)
    ipaddress.ip_network("fc00::/7"),        # Unique local addresses (includes fd00:ec2::254)
    ipaddress.ip_network("fe80::/10"),       # Link-local
    ipaddress.ip_network("fec0::/10"),       # Deprecated site-local
    ipaddress.ip_network("ff00::/8"),        # Multicast
)

_NAT64_WELL_KNOWN_NETWORK = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_USE_NETWORK = ipaddress.ip_network("64:ff9b:1::/48")

_UNSAFE_RAW_URL_CHARS_RE = re.compile(r"[\x00-\x20\x7f\\]")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ALL_NUMERIC_OR_HEX_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_URL_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})")
_URL_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*)?$")
_URL_HEX_SECRET_RE = re.compile(r"^[0-9a-fA-F]{20,}$")
_URL_OPAQUE_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/_=-]{24,}$")
_TEXT_URL_REDACT_RE = re.compile(r"(?:https?|ftp|file|gopher)://[^\s<>\"'`\])]+", re.IGNORECASE)

_SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "token",
        "accesstoken",
        "idtoken",
        "refreshtoken",
        "authtoken",
        "resettoken",
        "verificationtoken",
        "verifytoken",
        "securitytoken",
        "logintoken",
        "invitetoken",
        "auth",
        "authcode",
        "apikey",
        "key",
        "secret",
        "clientsecret",
        "password",
        "passwd",
        "pwd",
        "pin",
        "otp",
        "code",
        "session",
        "sessionid",
        "sid",
        "jsessionid",
        "phpsessid",
        "jwt",
        "bearer",
        "sig",
        "signature",
        "hmac",
        "nonce",
        "state",
        "csrf",
        "xsrf",
        "csrftoken",
        "xsrftoken",
        "ticket",
        "magic",
        "invite",
        "invitecode",
        "reset",
        "verify",
        "email",
        "mail",
        "user",
        "username",
        "userid",
        "applicant",
        "applicantid",
        "candidate",
        "candidateid",
        "phone",
        "mobile",
        "ssn",
        "dob",
        "aadhaar",
        "pan",
        "passport",
        "mceid",
        "fbclid",
        "gclid",
        "msclkid",
        "yclid",
        "trk",
        "trackingid",
        "uid",
        "sas",
        "se",
        "sp",
        "sr",
        "sv",
        "credential",
        "privatekey",
    }
)
_SENSITIVE_QUERY_KEY_PREFIXES: tuple[str, ...] = (
    "utm_",
    "x-amz-",
    "x-goog-",
    "mc_",
)

IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
ResolverFunc = Callable[[str, int], Awaitable[Sequence[str]]]
TcpConnectorFunc = Callable[..., Awaitable[httpcore.AsyncNetworkStream]]


class URLSafetyError(ValueError):
    """Base error raised when a URL fails validation or SSRF protection checks."""


class MalformedURLError(URLSafetyError):
    """Raised when URL syntax or host representation is invalid or ambiguous."""


class SSRFBlockedError(URLSafetyError):
    """Raised when a URL targets a forbidden scheme, port, host, or non-public IP."""


class RedirectPolicyError(URLSafetyError):
    """Raised when redirect handling detects an unsafe destination, loop, or excess hops."""


class ResponseLimitError(URLSafetyError):
    """Raised when an upstream response exceeds configured size or protocol safety limits."""


@dataclass(frozen=True, slots=True)
class ValidatedURL:
    """Normalized components of a syntactically validated public HTTP(S) URL."""

    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    is_ip_literal: bool
    ip_address: IPAddr | None = None


@dataclass(frozen=True, slots=True)
class ConnectionAuditEntry:
    """Records resolved and verified peer IP details for an individual TCP connection."""

    requested_host: str
    port: int
    resolved_ips: tuple[str, ...]
    pinned_ip: str
    verified_peer_ip: str


@dataclass(frozen=True, slots=True)
class SafeFetchResult:
    """Structured result from bounded SSRF-safe HTTP/HTTPS retrieval."""

    initial_url: str
    final_url: str
    status_code: int
    redirect_chain: tuple[str, ...] = field(default_factory=tuple)
    headers: dict[str, str] = field(default_factory=dict)
    content_type: str | None = None
    bytes_read: int = 0
    body_preview: bytes = b""
    connection_audit: tuple[ConnectionAuditEntry, ...] = field(default_factory=tuple)


def _strip_single_trailing_dot(host: str) -> str:
    if host.endswith(".."):
        raise MalformedURLError("Malformed hostname with consecutive trailing dots.")
    return host[:-1] if host.endswith(".") else host


def _parse_numeric_ipv4_part(part: str) -> int:
    if not part or len(part) > 32:
        raise MalformedURLError("Malformed IPv4 numeric segment.")

    if re.fullmatch(r"0[xX][0-9a-fA-F]+", part):
        return int(part, 16)
    if part == "0":
        return 0
    if part.startswith("0"):
        if not re.fullmatch(r"0[0-7]+", part):
            raise MalformedURLError("Malformed octal IPv4 representation.")
        return int(part, 8)
    if re.fullmatch(r"[1-9][0-9]*", part):
        return int(part, 10)
    raise MalformedURLError("Malformed IPv4 numeric representation.")


def _parse_unusual_ipv4_literal(hostname: str) -> ipaddress.IPv4Address | None:
    """
    Detect and normalize non-standard IPv4 representations (integer, hex, octal, shortened).

    Returns canonical IPv4Address when the entire host is a numeric IPv4 representation,
    None when the host is not an all-numeric/hex IPv4 expression, or raises MalformedURLError
    if it is an invalid/overflowing numeric IP literal.
    """
    candidate = _strip_single_trailing_dot(hostname.strip())
    if not candidate or ":" in candidate or "[" in candidate or "]" in candidate:
        return None

    try:
        ip_obj = ipaddress.ip_address(candidate)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            return ip_obj
    except ValueError:
        pass

    parts = candidate.split(".")
    if not (1 <= len(parts) <= 4):
        if parts and all(_ALL_NUMERIC_OR_HEX_RE.match(p) for p in parts):
            raise MalformedURLError("Malformed numeric IPv4 host with too many segments.")
        return None

    if not all(_ALL_NUMERIC_OR_HEX_RE.match(part) for part in parts):
        return None

    values = [_parse_numeric_ipv4_part(part) for part in parts]
    count = len(values)

    if count == 1:
        val = values[0]
        if not (0 <= val <= 0xFFFFFFFF):
            raise MalformedURLError("Integer IPv4 literal out of 32-bit range.")
        return ipaddress.IPv4Address(val)

    if count == 2:
        a, b = values
        if not (0 <= a <= 255 and 0 <= b <= 0xFFFFFF):
            raise MalformedURLError("Shortened 2-part IPv4 literal out of range.")
        return ipaddress.IPv4Address((a << 24) | b)

    if count == 3:
        a, b, c = values
        if not (0 <= a <= 255 and 0 <= b <= 255 and 0 <= c <= 0xFFFF):
            raise MalformedURLError("Shortened 3-part IPv4 literal out of range.")
        return ipaddress.IPv4Address((a << 24) | (b << 16) | c)

    a, b, c, d = values
    if not all(0 <= octet <= 255 for octet in (a, b, c, d)):
        raise MalformedURLError("Dotted IPv4 literal octet out of range.")
    return ipaddress.IPv4Address((a << 24) | (b << 16) | (c << 8) | d)


def _parse_ip_literal(raw_host: str, *, allow_brackets: bool = True) -> IPAddr | None:
    """Parse standard or unusual IPv4/IPv6 literal; raise on zone IDs or bad IP literals."""
    host = raw_host.strip()
    if not host:
        return None

    if "%" in host:
        raise SSRFBlockedError("Scoped IPv6 zone identifiers are blocked.")

    has_brackets = host.startswith("[") or host.endswith("]")
    if has_brackets:
        if not allow_brackets or not (host.startswith("[") and host.endswith("]")):
            raise MalformedURLError("Malformed bracketed IP literal.")
        inner = host[1:-1]
        if "%" in inner:
            raise SSRFBlockedError("Scoped IPv6 zone identifiers are blocked.")
        try:
            ip_obj = ipaddress.ip_address(inner)
        except ValueError as exc:
            raise MalformedURLError("Invalid bracketed IPv6 address literal.") from exc
        if not isinstance(ip_obj, ipaddress.IPv6Address):
            raise MalformedURLError("Only IPv6 addresses may be enclosed in brackets.")
        return ip_obj

    # Try standard IPv4 or IPv6 first.
    if ":" in host:
        try:
            return ipaddress.ip_address(host)
        except ValueError as exc:
            raise MalformedURLError("Invalid IPv6 address literal.") from exc

    return _parse_unusual_ipv4_literal(host)


def is_public_ip(ip_obj: IPAddr) -> tuple[bool, str]:
    """
    Validate that an IPv4/IPv6 address is strictly globally routable and public.

    Handles IPv4-mapped IPv6, 6to4, Teredo, NAT64 embedded IPv4, CGNAT, cloud metadata,
    loopback, link-local, RFC 1918 private, unspecified, multicast, and reserved ranges.
    """
    if isinstance(ip_obj, ipaddress.IPv4Address):
        for net in _BLOCKED_IPV4_NETWORKS:
            if ip_obj in net:
                return False, f"Blocked non-public IPv4 address target ({net.with_prefixlen})."
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or not ip_obj.is_global
        ):
            return False, "Non-public or reserved IPv4 target is blocked."
        return True, "Public IPv4 address."

    # IPv6 validation, including embedded IPv4 transition mechanisms.
    if ip_obj.ipv4_mapped is not None:
        ok, _reason = is_public_ip(ip_obj.ipv4_mapped)
        if not ok:
            return False, "IPv4-mapped IPv6 address resolves to a blocked non-public IPv4 range."
        return False, "IPv4-mapped IPv6 literals are blocked."

    if ip_obj.sixtofour is not None:
        ok, _reason = is_public_ip(ip_obj.sixtofour)
        if not ok:
            return False, "6to4 IPv6 address embeds a blocked non-public IPv4 address."
        return False, "6to4 transition IPv6 addresses are blocked."

    if ip_obj.teredo is not None:
        return False, "Teredo transition IPv6 addresses are blocked."

    if ip_obj in _NAT64_WELL_KNOWN_NETWORK or ip_obj in _NAT64_LOCAL_USE_NETWORK:
        embedded_v4 = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
        ok, _reason = is_public_ip(embedded_v4)
        if not ok:
            return False, "NAT64 IPv6 address embeds a blocked non-public IPv4 address."
        return False, "NAT64 embedded IPv4 addresses are blocked."

    for net in _BLOCKED_IPV6_NETWORKS:
        if ip_obj in net:
            return False, f"Blocked non-public IPv6 address target ({net.with_prefixlen})."

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or ip_obj.is_site_local
        or not ip_obj.is_global
    ):
        return False, "Non-public or reserved IPv6 target is blocked."

    return True, "Public IPv6 address."


def ensure_public_ip(ip_obj: IPAddr) -> IPAddr:
    """Return ip_obj if publicly routable, otherwise raise SSRFBlockedError."""
    ok, reason = is_public_ip(ip_obj)
    if not ok:
        raise SSRFBlockedError(reason)
    return ip_obj


def _extract_host_and_port_from_netloc(netloc: str, scheme: str) -> tuple[str, int, bool]:
    """Strictly parse host & port from URL netloc without permitting authority confusion."""
    if not netloc:
        raise MalformedURLError("URL must include a hostname.")

    if "@" in netloc:
        raise SSRFBlockedError("Embedded credentials in URLs are blocked.")

    raw_host_part: str
    port_str: str | None = None
    explicit_bracketed = False

    if netloc.startswith("["):
        closing_idx = netloc.find("]")
        if closing_idx == -1:
            raise MalformedURLError("Unclosed IPv6 bracket in URL authority.")
        raw_host_part = netloc[: closing_idx + 1]
        remainder = netloc[closing_idx + 1 :]
        explicit_bracketed = True
        if remainder:
            if not remainder.startswith(":"):
                raise MalformedURLError("Malformed characters after IPv6 host bracket.")
            port_str = remainder[1:]
            if not port_str:
                raise MalformedURLError("Trailing colon with missing port number.")
    else:
        if "[" in netloc or "]" in netloc:
            raise MalformedURLError("Unexpected bracket character in URL hostname.")
        colon_count = netloc.count(":")
        if colon_count > 1:
            raise MalformedURLError("Unbracketed IPv6 literals or multiple colons in host are invalid.")
        if colon_count == 1:
            raw_host_part, port_str = netloc.split(":", 1)
            if not port_str:
                raise MalformedURLError("Trailing colon with missing port number.")
        else:
            raw_host_part = netloc

    if not raw_host_part:
        raise MalformedURLError("URL must include a non-empty hostname.")

    expected_port = SCHEME_DEFAULT_PORTS[scheme]
    if port_str is not None:
        if not port_str.isascii() or not port_str.isdigit():
            raise MalformedURLError("Invalid non-numeric port specification.")
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise MalformedURLError("Port number out of valid TCP range (1-65535).")
        if port != expected_port:
            raise SSRFBlockedError(
                f"{scheme.upper()} URLs are only permitted on port {expected_port}."
            )
    else:
        port = expected_port

    return raw_host_part, port, explicit_bracketed


def _idna_ascii_normalize(raw_host: str) -> str:
    """Normalize a raw host string via single-dot trimming and IDNA ASCII encoding."""
    cleaned = _strip_single_trailing_dot(raw_host.strip().lower())
    if not cleaned:
        raise MalformedURLError("Empty hostname.")

    if "%" in cleaned:
        raise MalformedURLError("Percent-encoded characters are not permitted in hostnames.")

    try:
        ascii_host = cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise MalformedURLError("Hostname failed IDNA normalization.") from exc

    ascii_host = _strip_single_trailing_dot(ascii_host)
    if not ascii_host:
        raise MalformedURLError("Empty hostname.")

    if "%" in ascii_host:
        raise MalformedURLError("Percent-encoded characters are not permitted in hostnames.")

    if _UNSAFE_RAW_URL_CHARS_RE.search(ascii_host):
        raise MalformedURLError("Hostname contains unsafe control characters after normalization.")

    return ascii_host


def _validate_domain_name(raw_host: str) -> str:
    """
    Validate and ASCII-normalize a public domain name; reject internal hostnames and
    any IDNA-normalized numeric IP literal so obfuscated IPs never fall through as domains.
    """
    ascii_host = _idna_ascii_normalize(raw_host)

    # Critical: re-run IP detection AFTER IDNA normalization so fullwidth/Unicode obfuscated
    # numeric IPv4/IPv6 addresses (e.g., '０ｘ７ｆ.０ｘ１' -> '0x7f.0x1') never pass as domains.
    normalized_ip = _parse_ip_literal(ascii_host, allow_brackets=True)
    if normalized_ip is not None:
        ensure_public_ip(normalized_ip)
        raise SSRFBlockedError("Numeric IP addresses are not permitted where a domain name is expected.")

    if len(ascii_host) > 253:
        raise MalformedURLError("Hostname exceeds maximum DNS length.")

    if ascii_host in BLOCKED_HOSTNAMES:
        raise SSRFBlockedError("Localhost and internal service hostnames are blocked.")

    if ascii_host.endswith(BLOCKED_HOSTNAME_SUFFIXES):
        raise SSRFBlockedError("Internal domain suffixes are blocked.")

    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise SSRFBlockedError("Unqualified single-label hostnames are blocked.")

    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise MalformedURLError("Hostname contains invalid domain label syntax.")

    # Reject all-numeric TLDs (e.g., malformed IP lookalikes like 127.0.0.999)
    if labels[-1].isdigit():
        raise MalformedURLError("Numeric top-level domains are invalid.")

    return ascii_host


def _resolve_and_classify_host_syntax(
    raw_host_part: str,
    *,
    explicit_bracketed: bool = False,
) -> tuple[str, IPAddr | None]:
    """
    Classify host into either canonical public IP literal or validated ASCII IDNA domain.

    Runs IP literal parsing both BEFORE and AFTER IDNA normalization so Unicode/fullwidth
    obfuscated numeric or bracketed IP representations are caught consistently.
    """
    ip_obj = _parse_ip_literal(raw_host_part, allow_brackets=True)
    if ip_obj is not None:
        ensure_public_ip(ip_obj)
        return str(ip_obj), ip_obj

    if explicit_bracketed:
        raise MalformedURLError("Bracketed hosts must contain a valid IPv6 address.")

    ascii_host = _idna_ascii_normalize(raw_host_part)
    ip_after_idna = _parse_ip_literal(ascii_host, allow_brackets=True)
    if ip_after_idna is not None:
        ensure_public_ip(ip_after_idna)
        # Reject Unicode/fullwidth-obfuscated numeric IPs unconditionally instead of accepting
        # obfuscated literals as valid public targets or falling through as domains.
        raise SSRFBlockedError("Unicode or IDNA-obfuscated IP literal hosts are blocked.")

    canonical_domain = _validate_domain_name(ascii_host)
    return canonical_domain, None


def _build_normalized_url(
    scheme: str,
    canonical_host: str,
    port: int,
    path: str,
    query: str,
    is_ipv6: bool,
) -> str:
    host_netloc = f"[{canonical_host}]" if is_ipv6 else canonical_host
    default_port = 443 if scheme == "https" else 80
    netloc = host_netloc if port == default_port else f"{host_netloc}:{port}"
    normalized_path = path or "/"
    return f"{scheme}://{netloc}{normalized_path}" + (f"?{query}" if query else "")


def validate_url_syntax(raw_url: str) -> ValidatedURL:
    """
    Validate URL syntax, scheme, ports, credentials, hostname, and IP representations.

    Does NOT perform network DNS resolution; use resolve_and_validate_host or
    SafeURLHTTPTransport for full DNS + socket-pinned SSRF enforcement.
    """
    if not isinstance(raw_url, str):
        raise MalformedURLError("URL must be a string.")

    trimmed = raw_url.strip()
    if not trimmed:
        raise MalformedURLError("URL cannot be empty.")

    if len(trimmed) > MAX_URL_LENGTH:
        raise MalformedURLError(f"URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters.")

    if _UNSAFE_RAW_URL_CHARS_RE.search(trimmed):
        raise MalformedURLError("URL contains unsafe control characters, whitespace, or backslashes.")

    try:
        parsed = urlsplit(trimmed)
    except ValueError as exc:
        raise MalformedURLError("Malformed URL syntax.") from exc

    scheme = parsed.scheme.lower()
    if not scheme:
        raise MalformedURLError("URL must include an HTTP or HTTPS scheme.")
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFBlockedError("Only HTTP and HTTPS URLs are permitted.")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("Embedded credentials in URLs are blocked.")

    raw_host_part, port, explicit_bracketed = _extract_host_and_port_from_netloc(parsed.netloc, scheme)
    canonical_host, ip_obj = _resolve_and_classify_host_syntax(
        raw_host_part,
        explicit_bracketed=explicit_bracketed,
    )
    is_ipv6 = isinstance(ip_obj, ipaddress.IPv6Address)
    normalized = _build_normalized_url(
        scheme=scheme,
        canonical_host=canonical_host,
        port=port,
        path=parsed.path,
        query=parsed.query,
        is_ipv6=is_ipv6,
    )
    return ValidatedURL(
        original_url=raw_url,
        normalized_url=normalized,
        scheme=scheme,
        hostname=canonical_host,
        port=port,
        is_ip_literal=ip_obj is not None,
        ip_address=ip_obj,
    )


def validate_host_or_ip(host: str) -> tuple[str, IPAddr | None]:
    """Validate a raw hostname or IP address string without URL scheme wrapper."""
    if not host or not isinstance(host, str) or _UNSAFE_RAW_URL_CHARS_RE.search(host.strip()):
        raise MalformedURLError("Malformed host value.")

    trimmed = host.strip()
    explicit_bracketed = trimmed.startswith("[")
    return _resolve_and_classify_host_syntax(trimmed, explicit_bracketed=explicit_bracketed)


def is_sensitive_query_param(key: str, value: str) -> bool:
    """Detect auth tokens, signatures, PII emails, and tracking parameters in URL queries."""
    raw_lower = key.strip().lower()
    if raw_lower.startswith(_SENSITIVE_QUERY_KEY_PREFIXES):
        return True

    canonical_key = raw_lower.replace("-", "").replace("_", "")
    if canonical_key in _SENSITIVE_QUERY_KEYS or any(
        token_word in canonical_key
        for token_word in ("token", "secret", "password", "passwd", "signature", "apikey", "session", "email")
    ):
        return True

    decoded_val = unquote(value or "").strip()
    if not decoded_val:
        return False

    if _URL_EMAIL_RE.search(decoded_val):
        return True
    if _URL_JWT_RE.match(decoded_val):
        return True
    if _URL_HEX_SECRET_RE.match(decoded_val):
        return True
    if _URL_OPAQUE_TOKEN_RE.match(decoded_val):
        has_alpha = any(c.isalpha() for c in decoded_val)
        has_digit_or_sym = any(c.isdigit() or c in "+/_=" for c in decoded_val)
        if has_alpha and has_digit_or_sym:
            return True

    return False


def sanitize_url_path_segments(path: str) -> tuple[str, bool]:
    """Scrub embedded emails, JWTs, or opaque token strings inside URL paths."""
    if not path or path == "/":
        return path or "/", False

    segments = path.split("/")
    redacted = False
    cleaned_segments: list[str] = []
    for seg in segments:
        if not seg:
            cleaned_segments.append(seg)
            continue
        decoded_seg = unquote(seg)
        if _URL_EMAIL_RE.search(decoded_seg) or _URL_JWT_RE.match(decoded_seg) or _URL_HEX_SECRET_RE.match(seg):
            cleaned_segments.append("[redacted]")
            redacted = True
            continue
        if _URL_OPAQUE_TOKEN_RE.match(seg):
            has_upper = any(c.isupper() for c in seg)
            has_lower = any(c.islower() for c in seg)
            has_digit = any(c.isdigit() for c in seg)
            if (has_upper and has_lower and has_digit) or (has_digit and ("+" in seg or "/" in seg or "=" in seg)):
                cleaned_segments.append("[redacted]")
                redacted = True
                continue
        cleaned_segments.append(seg)

    return "/".join(cleaned_segments), redacted


def sanitize_url_for_lookup(
    normalized_url: str,
    *,
    strip_all_query_params: bool = False,
) -> tuple[str, bool]:
    """Remove/redact credentials, PII, tokens, and queries for external lookup or safe storage."""
    validated = validate_url_syntax(normalized_url)
    parts = urlsplit(validated.normalized_url)
    sanitized_path, path_redacted = sanitize_url_path_segments(parts.path)
    redacted = path_redacted

    if not parts.query:
        rebuilt = urlunsplit((parts.scheme, parts.netloc, sanitized_path, "", ""))
        return rebuilt, redacted

    if strip_all_query_params:
        rebuilt = urlunsplit((parts.scheme, parts.netloc, sanitized_path, "", ""))
        return rebuilt, True

    kept_pairs: list[tuple[str, str]] = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        if is_sensitive_query_param(k, v):
            redacted = True
            continue
        kept_pairs.append((k, v))

    new_query = urlencode(kept_pairs, doseq=True)
    rebuilt = urlunsplit((parts.scheme, parts.netloc, sanitized_path, new_query, ""))
    return rebuilt, redacted


def redact_url_string(
    raw_url: str,
    *,
    strip_all_query_params: bool = True,
    max_length: int = 1024,
) -> str:
    """Redact credentials, sensitive path tokens, and queries from valid or malformed/blocked URLs."""
    try:
        sanitized, _ = sanitize_url_for_lookup(
            raw_url,
            strip_all_query_params=strip_all_query_params,
        )
        return sanitized[:max_length]
    except URLSafetyError:
        cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", raw_url or "").strip()[:max_length]
        try:
            parsed = urlsplit(cleaned)
        except ValueError:
            return "[malformed-url]"
        if not parsed.scheme or not parsed.hostname:
            base = cleaned.split("?", 1)[0].split("#", 1)[0] if strip_all_query_params else cleaned
            return base[:max_length]
        port_part = f":{parsed.port}" if parsed.port else ""
        host_part = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        sanitized_path, _ = sanitize_url_path_segments(parsed.path or "/")
        if strip_all_query_params or not parsed.query:
            new_query = ""
        else:
            kept_pairs = [
                (k, v)
                for k, v in parse_qsl(parsed.query, keep_blank_values=True)
                if not is_sensitive_query_param(k, v)
            ]
            new_query = urlencode(kept_pairs, doseq=True)
        return urlunsplit((parsed.scheme.lower(), f"{host_part}{port_part}", sanitized_path, new_query, ""))[:max_length]


def redact_urls_in_text(
    raw_text: str,
    *,
    redact_query_params: bool = True,
) -> str:
    """Redact credentials, sensitive path segments, and query strings from inline URLs in text."""
    if not raw_text or not redact_query_params:
        return raw_text or ""

    def _replace(match: re.Match[str]) -> str:
        raw_match = match.group(0)
        core = raw_match.rstrip(".,;:!?\"'`]")
        while core.endswith(")") and core.count(")") > core.count("("):
            core = core[:-1]
        trailing = raw_match[len(core) :]
        if not core:
            return raw_match
        return redact_url_string(core, strip_all_query_params=True) + trailing

    return _TEXT_URL_REDACT_RE.sub(_replace, raw_text)


def _validate_positive_timeout(value: float, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a positive finite number.")
    return float(value)


def _validate_positive_max_bytes(value: int, name: str = "max_response_bytes") -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ResponseLimitError(f"{name} must be an integer >= 1.")
    return value


def _validate_redirect_limit(max_redirects: int) -> int:
    if isinstance(max_redirects, bool) or not isinstance(max_redirects, int) or not (0 <= max_redirects <= 5):
        raise RedirectPolicyError("max_redirects must be an integer between 0 and 5.")
    return max_redirects


async def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve hostname to IPv4/IPv6 address strings using async OS getaddrinfo."""
    infos = await anyio.getaddrinfo(
        hostname,
        port,
        family=socket.AF_UNSPEC,
        type=socket.SOCK_STREAM,
    )
    ips: list[str] = []
    seen: set[str] = set()
    for _family, _type, _proto, _canonname, sockaddr in infos:
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    return ips


async def resolve_and_validate_host(
    hostname: str,
    port: int,
    *,
    resolver: ResolverFunc | None = None,
    dns_timeout_seconds: float = DEFAULT_DNS_TIMEOUT_SECONDS,
) -> list[str]:
    """
    Resolve hostname and strictly validate EVERY returned IPv4 and IPv6 address.

    Fails closed if DNS returns no addresses or if ANY returned address is non-public
    (mitigating split-horizon and mixed public/private DNS rebinding responses).
    """
    validated_timeout = _validate_positive_timeout(dns_timeout_seconds, "dns_timeout_seconds")

    if port not in ALLOWED_PORTS:
        raise SSRFBlockedError("Only standard HTTP (80) and HTTPS (443) ports are permitted.")

    canonical_host, literal_ip = validate_host_or_ip(hostname)
    if literal_ip is not None:
        return [str(literal_ip)]

    active_resolver = resolver or default_dns_resolver
    try:
        with anyio.fail_after(validated_timeout):
            raw_ips = await active_resolver(canonical_host, port)
    except TimeoutError as exc:
        raise SSRFBlockedError("DNS resolution timed out; failing closed.") from exc
    except OSError as exc:
        raise SSRFBlockedError("DNS resolution failed; destination blocked.") from exc

    if not raw_ips:
        raise SSRFBlockedError("Hostname did not resolve to any IP addresses.")

    validated_ips: list[str] = []
    seen: set[str] = set()
    for raw_ip in raw_ips:
        ip_obj = _parse_ip_literal(str(raw_ip), allow_brackets=False)
        if ip_obj is None:
            raise SSRFBlockedError("DNS resolver returned an invalid IP address.")
        ensure_public_ip(ip_obj)
        canonical_ip = str(ip_obj)
        if canonical_ip not in seen:
            seen.add(canonical_ip)
            validated_ips.append(canonical_ip)

    if not validated_ips:
        raise SSRFBlockedError("Hostname yielded no usable public IP addresses.")

    return validated_ips


def _extract_peer_ip(stream: httpcore.AsyncNetworkStream) -> str | None:
    """Inspect connected stream peer address from httpcore AsyncNetworkStream."""
    server_addr = stream.get_extra_info("server_addr")
    if isinstance(server_addr, tuple) and server_addr:
        return str(server_addr[0])

    sock = stream.get_extra_info("socket")
    if sock is not None and hasattr(sock, "getpeername"):
        with contextlib.suppress(OSError, ValueError):
            peer = sock.getpeername()
            if isinstance(peer, tuple) and peer:
                return str(peer[0])

    return None


async def _verify_connected_peer(stream: httpcore.AsyncNetworkStream, expected_ip: str) -> str:
    """
    Verify actual connected socket peer IP equals the pinned public IP.

    Fails closed by closing the stream and raising SSRFBlockedError if peer info
    is missing, malformed, non-public, or differs from expected_ip.
    """
    raw_peer_ip = _extract_peer_ip(stream)
    if not raw_peer_ip:
        await stream.aclose()
        raise SSRFBlockedError("Unable to verify connected peer IP address; failing closed.")

    try:
        peer_ip_obj = _parse_ip_literal(raw_peer_ip, allow_brackets=False)
        if peer_ip_obj is None:
            await stream.aclose()
            raise SSRFBlockedError("Connected peer reported an invalid IP address; failing closed.")
        ensure_public_ip(peer_ip_obj)
        expected_ip_obj = ipaddress.ip_address(expected_ip)
        if peer_ip_obj != expected_ip_obj:
            await stream.aclose()
            raise SSRFBlockedError("Connected peer IP mismatched pinned destination IP; failing closed.")
    except URLSafetyError:
        await stream.aclose()
        raise

    return str(peer_ip_obj)


class PinnedIPNetworkBackend(httpcore.AsyncNetworkBackend):
    """
    httpcore AsyncNetworkBackend that prevents DNS rebinding by pinning validated IPs.

    At actual TCP connection time:
    1. Resolves hostname and validates EVERY returned IPv4/IPv6 address.
    2. Connects directly to the pinned IP literal (preventing a second OS DNS lookup),
       while httpcore retains the original hostname for TLS SNI & cert verification.
    3. Verifies connected socket peername matches the pinned public IP before returning.
    4. Disables UNIX domain sockets completely.
    """

    def __init__(
        self,
        *,
        resolver: ResolverFunc | None = None,
        tcp_connector: TcpConnectorFunc | None = None,
        dns_timeout_seconds: float = DEFAULT_DNS_TIMEOUT_SECONDS,
        audit_log: list[ConnectionAuditEntry] | None = None,
    ) -> None:
        self._resolver = resolver
        self._tcp_connector = tcp_connector
        self._inner_backend = httpcore.AnyIOBackend()
        self._dns_timeout_seconds = _validate_positive_timeout(
            dns_timeout_seconds, "dns_timeout_seconds"
        )
        self.audit_log: list[ConnectionAuditEntry] = audit_log if audit_log is not None else []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore._backends.base.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        validated_ips = await resolve_and_validate_host(
            host,
            port,
            resolver=self._resolver,
            dns_timeout_seconds=self._dns_timeout_seconds,
        )

        # Pin TCP connection directly to the first validated IP literal (no re-resolution).
        # If an already-validated IP from the same DNS answer fails TCP connect, try the next
        # validated IP from that identical DNS answer, never re-resolving or connecting on timeout.
        last_connect_exc: Exception | None = None
        for pinned_ip in validated_ips:
            try:
                if self._tcp_connector is not None:
                    stream = await self._tcp_connector(
                        host=pinned_ip,
                        port=port,
                        timeout=timeout,
                        local_address=local_address,
                        socket_options=socket_options,
                    )
                else:
                    stream = await self._inner_backend.connect_tcp(
                        host=pinned_ip,
                        port=port,
                        timeout=timeout,
                        local_address=local_address,
                        socket_options=socket_options,
                    )
            except httpcore.ConnectError as exc:
                last_connect_exc = exc
                continue

            verified_peer_ip = await _verify_connected_peer(stream, expected_ip=pinned_ip)
            self.audit_log.append(
                ConnectionAuditEntry(
                    requested_host=host,
                    port=port,
                    resolved_ips=tuple(validated_ips),
                    pinned_ip=pinned_ip,
                    verified_peer_ip=verified_peer_ip,
                )
            )
            return stream

        assert last_connect_exc is not None
        raise last_connect_exc

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore._backends.base.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise SSRFBlockedError("Unix domain socket connections are disabled for SSRF protection.")

    async def sleep(self, seconds: float) -> None:
        await self._inner_backend.sleep(seconds)


class SafeURLHTTPTransport(httpx.AsyncBaseTransport):
    """
    Async HTTPX transport enforcing per-connection IP pinning, peer verification,
    strict timeouts, disabled proxies, and disabled HTTP/2 connection coalescing.
    """

    def __init__(
        self,
        *,
        resolver: ResolverFunc | None = None,
        tcp_connector: TcpConnectorFunc | None = None,
        ssl_context: ssl.SSLContext | None = None,
        dns_timeout_seconds: float = DEFAULT_DNS_TIMEOUT_SECONDS,
        audit_log: list[ConnectionAuditEntry] | None = None,
    ) -> None:
        context = ssl_context or httpx.create_ssl_context(verify=True, trust_env=False)
        self.network_backend = PinnedIPNetworkBackend(
            resolver=resolver,
            tcp_connector=tcp_connector,
            dns_timeout_seconds=dns_timeout_seconds,
            audit_log=audit_log,
        )
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=context,
            max_connections=4,
            max_keepalive_connections=0,
            keepalive_expiry=0.0,
            http1=True,
            http2=False,
            retries=0,
            network_backend=self.network_backend,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        # Enforce syntactic & SSRF validation even if caller uses transport directly.
        validate_url_syntax(str(request.url))

        req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        with map_httpcore_exceptions():
            resp = await self._pool.handle_async_request(req)

        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=AsyncResponseStream(resp.stream),
            extensions=resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


def create_safe_async_client(
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: ResolverFunc | None = None,
    tcp_connector: TcpConnectorFunc | None = None,
    connect_timeout_seconds: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
    read_timeout_seconds: float = DEFAULT_READ_TIMEOUT_SECONDS,
    dns_timeout_seconds: float = DEFAULT_DNS_TIMEOUT_SECONDS,
    audit_log: list[ConnectionAuditEntry] | None = None,
) -> httpx.AsyncClient:
    """Create a hardened httpx.AsyncClient with redirects, proxies, and keepalive disabled."""
    connect_timeout = _validate_positive_timeout(connect_timeout_seconds, "connect_timeout_seconds")
    read_timeout = _validate_positive_timeout(read_timeout_seconds, "read_timeout_seconds")
    dns_timeout = _validate_positive_timeout(dns_timeout_seconds, "dns_timeout_seconds")

    safe_transport = transport or SafeURLHTTPTransport(
        resolver=resolver,
        tcp_connector=tcp_connector,
        dns_timeout_seconds=dns_timeout,
        audit_log=audit_log,
    )
    timeout = httpx.Timeout(
        timeout=read_timeout,
        connect=connect_timeout,
        read=read_timeout,
        write=connect_timeout,
        pool=connect_timeout,
    )
    return httpx.AsyncClient(
        transport=safe_transport,
        follow_redirects=False,
        trust_env=False,
        timeout=timeout,
        headers={
            "User-Agent": "JobGuard-URLInspector/1.0 (+security-check)",
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
        },
    )


async def _read_bounded_response(
    response: httpx.Response,
    max_bytes: int,
    *,
    enforce_content_length: bool = True,
) -> tuple[bytes, int]:
    """Read response stream up to max_bytes, raising ResponseLimitError if exceeded."""
    validated_max_bytes = _validate_positive_max_bytes(max_bytes, "max_bytes")
    content_length_raw = response.headers.get("content-length")
    if content_length_raw is not None:
        try:
            declared_length = int(content_length_raw.strip())
        except ValueError as exc:
            raise ResponseLimitError("Upstream returned an invalid Content-Length header.") from exc
        if declared_length < 0:
            raise ResponseLimitError("Upstream returned a negative Content-Length header.")
        if enforce_content_length and declared_length > validated_max_bytes:
            raise ResponseLimitError(
                f"Upstream Content-Length ({declared_length} bytes) exceeds limit ({validated_max_bytes} bytes)."
            )

    collected = bytearray()
    total_bytes = 0
    async for chunk in response.aiter_bytes():
        total_bytes += len(chunk)
        if total_bytes > validated_max_bytes:
            raise ResponseLimitError(
                f"Upstream response stream exceeded maximum size limit ({validated_max_bytes} bytes)."
            )
        collected.extend(chunk)

    return bytes(collected), total_bytes


read_bounded_response = _read_bounded_response


async def safe_fetch_url_metadata(
    raw_url: str,
    *,
    method: str = "HEAD",
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    connect_timeout_seconds: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
    read_timeout_seconds: float = DEFAULT_READ_TIMEOUT_SECONDS,
    total_timeout_seconds: float = DEFAULT_TOTAL_TIMEOUT_SECONDS,
    dns_timeout_seconds: float = DEFAULT_DNS_TIMEOUT_SECONDS,
    resolver: ResolverFunc | None = None,
    tcp_connector: TcpConnectorFunc | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> SafeFetchResult:
    """
    Safely inspect a URL with manual per-hop redirect validation, DNS pinning,
    strict timeouts, and response-size ceilings. Defaults to HEAD to avoid unnecessary downloads.
    """
    normalized_method = method.upper().strip()
    if normalized_method not in {"HEAD", "GET"}:
        raise MalformedURLError("Only HEAD and GET methods are permitted for URL inspection.")

    validated_redirects = _validate_redirect_limit(max_redirects)
    validated_max_bytes = _validate_positive_max_bytes(max_response_bytes, "max_response_bytes")
    validated_connect_timeout = _validate_positive_timeout(
        connect_timeout_seconds, "connect_timeout_seconds"
    )
    validated_read_timeout = _validate_positive_timeout(read_timeout_seconds, "read_timeout_seconds")
    validated_total_timeout = _validate_positive_timeout(
        total_timeout_seconds, "total_timeout_seconds"
    )
    validated_dns_timeout = _validate_positive_timeout(dns_timeout_seconds, "dns_timeout_seconds")

    initial_validated = validate_url_syntax(raw_url)
    current_url = initial_validated.normalized_url
    redirect_chain: list[str] = [current_url]
    visited_urls: set[str] = {current_url}
    audit_log: list[ConnectionAuditEntry] = []
    deadline = time.monotonic() + validated_total_timeout

    async with create_safe_async_client(
        transport=transport,
        resolver=resolver,
        tcp_connector=tcp_connector,
        connect_timeout_seconds=validated_connect_timeout,
        read_timeout_seconds=validated_read_timeout,
        dns_timeout_seconds=validated_dns_timeout,
        audit_log=audit_log,
    ) as client:
        current_request = client.build_request(normalized_method, current_url)
        try:
            with anyio.fail_after(validated_total_timeout):
                redirects_followed = 0
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("Total URL inspection timeout exceeded.")

                    hop_validated = validate_url_syntax(current_url)
                    current_request = client.build_request(
                        normalized_method, hop_validated.normalized_url
                    )

                    # If caller injected an external custom transport (e.g. MockTransport in unit tests)
                    # AND did NOT pass SafeURLHTTPTransport, run DNS validation explicitly per hop too
                    # when a resolver is supplied so mixed-IP/DNS checks still apply on mocked hops.
                    if transport is not None and not isinstance(transport, SafeURLHTTPTransport):
                        if resolver is not None or not hop_validated.is_ip_literal:
                            await resolve_and_validate_host(
                                hop_validated.hostname,
                                hop_validated.port,
                                resolver=resolver,
                                dns_timeout_seconds=validated_dns_timeout,
                            )

                    response = await client.send(current_request, stream=True)
                    try:
                        if response.status_code in REDIRECT_STATUS_CODES:
                            location = response.headers.get("location")
                            if not location or not location.strip():
                                raise RedirectPolicyError(
                                    f"Redirect response ({response.status_code}) omitted Location header."
                                )

                            if redirects_followed >= validated_redirects:
                                raise RedirectPolicyError(
                                    f"Redirect limit exceeded ({validated_redirects} hops maximum)."
                                )

                            next_raw_url = urljoin(hop_validated.normalized_url, location.strip())
                            next_validated = validate_url_syntax(next_raw_url)
                            if next_validated.normalized_url in visited_urls:
                                raise RedirectPolicyError("Redirect loop detected.")

                            visited_urls.add(next_validated.normalized_url)
                            redirect_chain.append(next_validated.normalized_url)
                            current_url = next_validated.normalized_url
                            redirects_followed += 1
                            continue

                        body_bytes, bytes_read = await _read_bounded_response(
                            response,
                            validated_max_bytes,
                            enforce_content_length=(normalized_method != "HEAD"),
                        )
                        headers_lower = {k.lower(): v for k, v in response.headers.items()}
                        active_audit = (
                            transport.network_backend.audit_log
                            if isinstance(transport, SafeURLHTTPTransport)
                            else audit_log
                        )
                        return SafeFetchResult(
                            initial_url=initial_validated.normalized_url,
                            final_url=hop_validated.normalized_url,
                            status_code=response.status_code,
                            redirect_chain=tuple(redirect_chain),
                            headers=headers_lower,
                            content_type=headers_lower.get("content-type"),
                            bytes_read=bytes_read,
                            body_preview=body_bytes,
                            connection_audit=tuple(active_audit),
                        )
                    finally:
                        await response.aclose()
        except TimeoutError as exc:
            raise httpx.ReadTimeout(
                "URL inspection timed out.",
                request=current_request,
            ) from exc
