import asyncio
from types import SimpleNamespace

import anyio
import httpcore
import httpx
import pytest

from app.core.security import is_safe_public_url
from app.core.url_safety import (
    MalformedURLError,
    PinnedIPNetworkBackend,
    RedirectPolicyError,
    ResponseLimitError,
    SafeURLHTTPTransport,
    SSRFBlockedError,
    _validate_domain_name,
    create_safe_async_client,
    resolve_and_validate_host,
    safe_fetch_url_metadata,
    validate_url_syntax,
)


class MockAsyncNetworkStream(httpcore.AsyncNetworkStream):
    """In-memory httpcore stream simulating TCP/TLS + HTTP/1.1 bytes without real sockets."""

    def __init__(
        self,
        raw_response: bytes,
        *,
        peer_addr: tuple[str, int] | None = ("93.184.216.34", 80),
        read_delay_seconds: float = 0.0,
        chunk_size: int | None = None,
        tls_records: list[dict] | None = None,
    ) -> None:
        self._response = raw_response
        self._cursor = 0
        self._peer_addr = peer_addr
        self._read_delay_seconds = read_delay_seconds
        self._chunk_size = chunk_size
        self.tls_records = tls_records if tls_records is not None else []
        self.written_chunks: list[bytes] = []
        self.closed = False
        self.tls_started = False

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        try:
            with anyio.fail_after(timeout):
                if self._read_delay_seconds > 0:
                    await anyio.sleep(self._read_delay_seconds)
                if self._cursor >= len(self._response):
                    return b""
                limit = max_bytes if self._chunk_size is None else min(max_bytes, self._chunk_size)
                chunk = self._response[self._cursor : self._cursor + limit]
                self._cursor += len(chunk)
                return chunk
        except TimeoutError as exc:
            raise httpcore.ReadTimeout("Simulated read timeout") from exc

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        if buffer:
            self.written_chunks.append(buffer)

    async def aclose(self) -> None:
        self.closed = True

    async def start_tls(
        self,
        ssl_context,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.AsyncNetworkStream:
        self.tls_started = True
        self.tls_records.append(
            {
                "server_hostname": server_hostname,
                "ssl_context": ssl_context,
            }
        )
        return self

    def get_extra_info(self, info: str):
        if info == "server_addr":
            return self._peer_addr
        if info == "is_readable":
            return not self.closed and self._cursor < len(self._response)
        if info == "ssl_object":
            return (
                SimpleNamespace(
                    version=lambda: "TLSv1.3",
                    selected_alpn_protocol=lambda: "http/1.1",
                )
                if self.tls_started
                else None
            )
        return None


# ---------------------------------------------------------------------------
# 1. Valid public HTTP/HTTPS URLs & integration with security.py
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_url", "expected_normalized"),
    [
        ("https://careers.example.com/apply?role=intern", "https://careers.example.com/apply?role=intern"),
        ("http://jobs.example.org/openings", "http://jobs.example.org/openings"),
        ("HTTPS://Portal.Example.COM:443/Listing", "https://portal.example.com/Listing"),
        ("http://jobs.example.org:80/", "http://jobs.example.org/"),
        ("https://93.184.216.34/offer", "https://93.184.216.34/offer"),
        (
            "https://[2606:2800:220:1:248:1893:25c8:1946]/v1/jobs",
            "https://[2606:2800:220:1:248:1893:25c8:1946]/v1/jobs",
        ),
        ("https://careers.example.com./apply#section", "https://careers.example.com/apply"),
    ],
)
def test_accepts_safe_public_urls(raw_url: str, expected_normalized: str):
    validated = validate_url_syntax(raw_url)
    assert validated.normalized_url == expected_normalized
    ok, _msg = is_safe_public_url(raw_url)
    assert ok is True


# ---------------------------------------------------------------------------
# 2. Localhost, private IPs, internal hostnames, schemes & ports rejection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://localhost/admin",
        "http://LOCALHOST./admin",
        "http://sub.localhost/api",
        "http://ip6-localhost/",
        "http://127.0.0.1/admin",
        "http://127.0.0.1:80/health",
        "http://127.0.0.1./",
        "http://127.255.255.254/",
        "http://10.0.0.1/internal",
        "http://172.16.0.1/",
        "http://172.31.255.254/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://metadata/computeMetadata/v1/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://service.internal/metrics",
        "http://printer.local/",
        "http://db.home.arpa/",
        "http://postgres/",
        "file:///etc/passwd",
        "ftp://careers.example.com/offer.pdf",
        "gopher://127.0.0.1:6379/_INFO",
        "javascript:alert(1)",
        "https://careers.example.com:8080/apply",
        "http://careers.example.com:22/",
        "https://careers.example.com:8443/",
        "https://careers.example.com:80/apply",  # Cross-scheme port on HTTPS
        "http://careers.example.com:443/apply",  # Cross-scheme port on HTTP
        "https://93.184.216.34:80/offer",
        "http://93.184.216.34:443/offer",
    ],
)
def test_rejects_localhost_private_internal_schemes_and_ports(blocked_url: str):
    with pytest.raises(SSRFBlockedError):
        validate_url_syntax(blocked_url)
    ok, _msg = is_safe_public_url(blocked_url)
    assert ok is False


# ---------------------------------------------------------------------------
# 3. IPv4 and IPv6 edge cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "edge_ip_url",
    [
        "http://0.0.0.0/",
        "http://0.10.0.1/",          # 0.0.0.0/8 ("this network")
        "http://100.64.0.1/",         # RFC 6598 CGNAT
        "http://100.127.255.254/",    # RFC 6598 CGNAT upper bound
        "http://192.0.2.1/",          # TEST-NET-1
        "http://198.18.0.1/",         # Benchmarking
        "http://224.0.0.1/",          # Multicast
        "http://255.255.255.255/",    # Broadcast
        "http://[::1]/",              # IPv6 loopback
        "http://[::]/",               # IPv6 unspecified
        "http://[0:0:0:0:0:0:0:1]/",  # Expanded IPv6 loopback
        "http://[fe80::1]/",          # IPv6 link-local
        "http://[fe80::1%eth0]/",     # IPv6 link-local with zone ID
        "http://[fe80::1%25eth0]/",   # Percent-encoded zone ID
        "http://[fc00::1]/",          # IPv6 ULA
        "http://[fd12:3456:789a::1]/",# IPv6 ULA
        "http://[ff02::1]/",          # IPv6 multicast
        "http://[::ffff:127.0.0.1]/", # IPv4-mapped IPv6 loopback
        "http://[::ffff:7f00:1]/",    # IPv4-mapped IPv6 hex form
        "http://[::ffff:169.254.169.254]/",
        "http://[::ffff:100.64.0.1]/",
        "http://[2002:7f00:0001::]/", # 6to4 embedding 127.0.0.1
        "http://[64:ff9b::127.0.0.1]/", # NAT64 embedding 127.0.0.1
        "http://[2001:db8::1]/",      # IPv6 documentation range
        "http://[3ffe::1]/",          # Deprecated 6bone (3ffe::/16)
        "http://[3ffe:ffff:0:1::1]/",
        "http://[2001:20::1]/",       # ORCHIDv2 (2001:20::/28)
        "http://[2001:2f:ffff::1]/",
    ],
)
def test_rejects_ipv4_and_ipv6_edge_cases(edge_ip_url: str):
    with pytest.raises(SSRFBlockedError):
        validate_url_syntax(edge_ip_url)


# ---------------------------------------------------------------------------
# 4. Embedded credentials rejection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cred_url",
    [
        "https://user:pass@careers.example.com/apply",
        "https://admin@careers.example.com/",
        "https://:secret@careers.example.com/",
        "https://@careers.example.com/",
        "http://careers.example.com@127.0.0.1/",
        "https://user@127.0.0.1/",
    ],
)
def test_rejects_embedded_credentials(cred_url: str):
    with pytest.raises(SSRFBlockedError, match="credentials"):
        validate_url_syntax(cred_url)


# ---------------------------------------------------------------------------
# 5. Unusual IP representations (integer, hex, octal, shortened dotted)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "unusual_private_url",
    [
        "http://2130706433/",          # Decimal integer -> 127.0.0.1
        "http://2852039166/latest/",   # Decimal integer -> 169.254.169.254
        "http://167772161/",           # Decimal integer -> 10.0.0.1
        "http://0/",                   # Single zero -> 0.0.0.0
        "http://0x7f000001/",          # Hex -> 127.0.0.1
        "http://0x7f.0.0.1/",          # Mixed hex/dec -> 127.0.0.1
        "http://0xa9fea9fe/",          # Hex -> 169.254.169.254
        "http://0177.0.0.1/",          # Octal -> 127.0.0.1
        "http://0177.0000.0000.0001/", # Padded octal -> 127.0.0.1
        "http://017700000001/",        # Single octal int -> 127.0.0.1
        "http://127.1/",               # Shortened 2-part -> 127.0.0.1
        "http://127.0.1/",             # Shortened 3-part -> 127.0.0.1
        "http://10.1/",                # Shortened 2-part -> 10.0.0.1
        "http://192.168.1/",           # Shortened 3-part -> 192.168.0.1
    ],
)
def test_rejects_unusual_private_ip_representations(unusual_private_url: str):
    with pytest.raises(SSRFBlockedError):
        validate_url_syntax(unusual_private_url)


def test_normalizes_unusual_public_ip_representation():
    # 134744072 == 0x08080808 == 8.8.8.8 (public IP)
    validated = validate_url_syntax("https://0x08080808/dns")
    assert validated.is_ip_literal is True
    assert validated.hostname == "8.8.8.8"
    assert validated.normalized_url == "https://8.8.8.8/dns"


@pytest.mark.parametrize(
    "unicode_obfuscated_url",
    [
        "http://\uff10\uff58\uff17\uff46.\uff10\uff58\uff11/",                   # http://０ｘ７ｆ.０ｘ１/
        "http://\uff11\uff12\uff17.\uff10.\uff10.\uff11/admin",                 # Fullwidth decimal dotted 127.0.0.1
        "http://\uff11\uff12\uff17\u3002\uff10\u3002\uff10\u3002\uff11/",       # Ideographic full-stop decimal 127.0.0.1
        "http://\uff12\uff11\uff13\uff10\uff17\uff10\uff16\uff14\uff13\uff13/", # Fullwidth integer IP -> 127.0.0.1
        "http://\uff11\uff16\uff19.\uff12\uff15\uff14.\uff11\uff16\uff19.\uff12\uff15\uff14/",
        "http://\uff11\uff10.\uff10.\uff10.\uff11/",
        "http://\uff10\uff11\uff17\uff17.\uff10.\uff10.\uff11/",               # Fullwidth octal IP -> 127.0.0.1
        "http://\u2460\u2461\u2466.\uff10.\uff10.\uff11/",                      # Circled digits -> 127.0.0.1
        "http://\u00b9\u00b2\u2077.0.0.1/",                                     # Superscript digits -> 127.0.0.1
        "http://0x7f.\uff11/",                                                  # Mixed ASCII + fullwidth shortened IP
        "http://\uff11\uff19\uff12.\uff11\uff16\uff18.\uff11.\uff11/",          # Fullwidth RFC1918 IP
        "http://\uff18.\uff18.\uff18.\uff18/",                                  # Unicode-obfuscated public IP rejected too
    ],
)
def test_rejects_unicode_and_idna_obfuscated_ips(unicode_obfuscated_url: str):
    with pytest.raises(SSRFBlockedError):
        validate_url_syntax(unicode_obfuscated_url)
    ok, _msg = is_safe_public_url(unicode_obfuscated_url)
    assert ok is False


def test_validate_domain_name_never_returns_numeric_ip():
    for host in ("0x7f.0x1", "\uff10\uff58\uff17\uff46.\uff10\uff58\uff11", "8.8.8.8", "127.0.0.1"):
        with pytest.raises(SSRFBlockedError):
            _validate_domain_name(host)


@pytest.mark.parametrize(
    ("idn_url", "expected_normalized"),
    [
        ("https://m\u00fcnchen.example.com/jobs", "https://xn--mnchen-3ya.example.com/jobs"),
        ("https://caf\u00e9.example.org/careers", "https://xn--caf-dma.example.org/careers"),
        ("https://\u4f8b\u5b50.example/apply", "https://xn--fsqu00a.example/apply"),
    ],
)
def test_accepts_legitimate_internationalized_domain_names(idn_url: str, expected_normalized: str):
    validated = validate_url_syntax(idn_url)
    assert validated.is_ip_literal is False
    assert validated.normalized_url == expected_normalized
    ok, _msg = is_safe_public_url(idn_url)
    assert ok is True


# ---------------------------------------------------------------------------
# 6 & 7. DNS resolution to private IPs & mixed public/private responses
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "dns_ips",
    [
        [],
        ["127.0.0.1"],
        ["10.0.0.5"],
        ["169.254.169.254"],
        ["100.64.1.1"],
        ["::1"],
        ["fe80::1"],
        ["::ffff:127.0.0.1"],
        ["93.184.216.34", "127.0.0.1"],        # Mixed public IPv4 + private IPv4
        ["2606:2800:220:1::1", "10.0.0.8"],    # Mixed public IPv6 + private IPv4
        ["93.184.216.34", "fe80::1"],          # Mixed public IPv4 + link-local IPv6
    ],
)
def test_dns_rejects_private_empty_or_mixed_responses(dns_ips: list[str]):
    dialed_targets: list[tuple[str, int]] = []

    async def fake_resolver(_host: str, _port: int):
        return dns_ips

    async def fake_tcp_connector(host: str, port: int, **_kwargs):
        dialed_targets.append((host, port))
        raise AssertionError("tcp_connector must never be invoked for unsafe DNS results")

    async def run():
        with pytest.raises(SSRFBlockedError):
            await resolve_and_validate_host("evil-rebind.example.com", 443, resolver=fake_resolver)

        with pytest.raises(SSRFBlockedError):
            await safe_fetch_url_metadata(
                "https://evil-rebind.example.com/job",
                resolver=fake_resolver,
                tcp_connector=fake_tcp_connector,
            )

    asyncio.run(run())
    assert dialed_targets == []


# ---------------------------------------------------------------------------
# 8. DNS rebinding simulation, IP pinning, peer verification & TLS SNI check
# ---------------------------------------------------------------------------


def test_prevents_dns_rebinding_between_precheck_and_connect():
    """
    Simulate TTL=0 DNS rebinding:
    - Lookup #1 returns a public IP (passing naive pre-checks).
    - Lookup #2 at actual TCP connect time returns 127.0.0.1.
    PinnedIPNetworkBackend must block right inside connect_tcp before dialing.
    """
    dns_calls = 0
    dialed_hosts: list[str] = []

    async def rebinding_resolver(_host: str, _port: int):
        nonlocal dns_calls
        dns_calls += 1
        return ["93.184.216.34"] if dns_calls == 1 else ["127.0.0.1"]

    async def fake_tcp_connector(host: str, **_kwargs):
        dialed_hosts.append(host)
        return MockAsyncNetworkStream(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

    async def run():
        # Step 1: initial resolution yields public IP
        first_ips = await resolve_and_validate_host("rebind.example.com", 80, resolver=rebinding_resolver)
        assert first_ips == ["93.184.216.34"]

        # Step 2: real transport resolves & pins at connect time; attacker's rebound 127.0.0.1 is blocked
        with pytest.raises(SSRFBlockedError):
            await safe_fetch_url_metadata(
                "http://rebind.example.com/offer",
                resolver=rebinding_resolver,
                tcp_connector=fake_tcp_connector,
            )

    asyncio.run(run())
    assert dns_calls == 2
    assert dialed_hosts == []


def test_pins_ip_single_dns_lookup_and_preserves_tls_hostname():
    """
    Verify connect_tcp resolves DNS once, passes pinned IP literal to TCP connector,
    verifies socket peername, and preserves original hostname for TLS SNI/certificate checks.
    """
    dns_calls = 0
    dialed_hosts: list[str] = []
    tls_records: list[dict] = []

    async def fake_resolver(host: str, port: int):
        nonlocal dns_calls
        dns_calls += 1
        assert host == "careers.example.com"
        assert port == 443
        return ["93.184.216.34"]

    async def fake_tcp_connector(host: str, port: int, **_kwargs):
        dialed_hosts.append(host)
        return MockAsyncNetworkStream(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 12\r\nConnection: close\r\n\r\n",
            peer_addr=(host, port),
            tls_records=tls_records,
        )

    async def run():
        return await safe_fetch_url_metadata(
            "https://careers.example.com/apply",
            method="HEAD",
            resolver=fake_resolver,
            tcp_connector=fake_tcp_connector,
        )

    result = asyncio.run(run())
    assert result.status_code == 200
    assert result.bytes_read == 0
    assert dns_calls == 1
    assert dialed_hosts == ["93.184.216.34"]
    assert len(tls_records) == 1
    assert tls_records[0]["server_hostname"] == "careers.example.com"
    assert len(result.connection_audit) == 1
    assert result.connection_audit[0].pinned_ip == "93.184.216.34"
    assert result.connection_audit[0].verified_peer_ip == "93.184.216.34"


def test_peer_verification_fails_closed_on_mismatched_or_missing_peer_ip():
    streams_created: list[MockAsyncNetworkStream] = []

    async def fake_resolver(_host: str, _port: int):
        return ["93.184.216.34"]

    async def mismatched_peer_connector(**_kwargs):
        stream = MockAsyncNetworkStream(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            peer_addr=("127.0.0.1", 80),
        )
        streams_created.append(stream)
        return stream

    async def missing_peer_connector(**_kwargs):
        stream = MockAsyncNetworkStream(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            peer_addr=None,
        )
        streams_created.append(stream)
        return stream

    async def run():
        with pytest.raises(SSRFBlockedError):
            await safe_fetch_url_metadata(
                "http://careers.example.com/",
                resolver=fake_resolver,
                tcp_connector=mismatched_peer_connector,
            )

        with pytest.raises(SSRFBlockedError):
            await safe_fetch_url_metadata(
                "http://careers.example.com/",
                resolver=fake_resolver,
                tcp_connector=missing_peer_connector,
            )

    asyncio.run(run())
    assert len(streams_created) == 2
    assert all(stream.closed is True for stream in streams_created)


def test_unix_domain_sockets_disabled():
    backend = PinnedIPNetworkBackend()

    async def run():
        with pytest.raises(SSRFBlockedError, match="Unix domain socket"):
            await backend.connect_unix_socket("/var/run/docker.sock")

    asyncio.run(run())


# ---------------------------------------------------------------------------
# 9 & 10. Redirects to private IPs, public redirect revalidation, loops & limits
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "unsafe_location",
    [
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/internal",
        "http://2130706433/",
        "http://metadata.google.internal/",
        "file:///etc/passwd",
        "https://user:pass@careers.example.com/",
        "https://rebind-hop.example.com/secret",
        "https://careers.example.com:80/apply",
        "http://careers.example.com:443/apply",
    ],
)
def test_redirects_to_private_or_unsafe_targets_are_blocked(unsafe_location: str):
    dialed_hosts: list[str] = []

    async def fake_resolver(host: str, _port: int):
        if host == "short.example.com":
            return ["93.184.216.34"]
        if host == "rebind-hop.example.com":
            return ["10.20.30.40"]
        raise AssertionError(f"Unexpected resolution for {host}")

    async def fake_tcp_connector(host: str, port: int, **_kwargs):
        dialed_hosts.append(host)
        raw = (
            f"HTTP/1.1 302 Found\r\n"
            f"Location: {unsafe_location}\r\n"
            f"Content-Length: 0\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8")
        return MockAsyncNetworkStream(raw, peer_addr=(host, port))

    async def run():
        with pytest.raises(SSRFBlockedError):
            await safe_fetch_url_metadata(
                "http://short.example.com/r",
                resolver=fake_resolver,
                tcp_connector=fake_tcp_connector,
            )

    asyncio.run(run())
    # Only the initial safe public IP was dialed; redirect destination was blocked before connect.
    assert dialed_hosts == ["93.184.216.34"]


def test_public_redirect_revalidates_each_hop_independently():
    resolved_hosts: list[str] = []

    async def fake_resolver(host: str, _port: int):
        resolved_hosts.append(host)
        if host == "short.example.com":
            return ["93.184.216.34"]
        if host == "careers.example.org":
            return ["151.101.1.69"]
        raise AssertionError(f"Unexpected host {host}")

    async def fake_tcp_connector(host: str, port: int, **_kwargs):
        if host == "93.184.216.34":
            raw = (
                b"HTTP/1.1 301 Moved Permanently\r\n"
                b"Location: https://careers.example.org/final\r\n"
                b"Connection: close\r\n\r\n"
            )
            return MockAsyncNetworkStream(raw, peer_addr=(host, port))
        raw = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Content-Length: 2\r\n"
            b"Connection: close\r\n\r\nOK"
        )
        return MockAsyncNetworkStream(raw, peer_addr=(host, port))

    async def run():
        return await safe_fetch_url_metadata(
            "http://short.example.com/go",
            method="GET",
            resolver=fake_resolver,
            tcp_connector=fake_tcp_connector,
        )

    result = asyncio.run(run())
    assert result.status_code == 200
    assert result.final_url == "https://careers.example.org/final"
    assert result.redirect_chain == (
        "http://short.example.com/go",
        "https://careers.example.org/final",
    )
    assert result.body_preview == b"OK"
    assert resolved_hosts == ["short.example.com", "careers.example.org"]


def test_detects_redirect_loops_and_excessive_redirects():
    async def loop_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/a":
            return httpx.Response(302, headers={"Location": "/b"})
        if request.url.path == "/b":
            return httpx.Response(302, headers={"Location": "HTTPS://EXAMPLE.COM:443/a"})
        return httpx.Response(200)

    hop_count = 0

    async def chain_handler(request: httpx.Request) -> httpx.Response:
        nonlocal hop_count
        hop_count += 1
        return httpx.Response(302, headers={"Location": f"/step-{hop_count}"})

    async def missing_location_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(302)

    async def public_resolver(_host: str, _port: int):
        return ["93.184.216.34"]

    async def run():
        with pytest.raises(RedirectPolicyError, match="loop"):
            await safe_fetch_url_metadata(
                "https://example.com/a",
                resolver=public_resolver,
                transport=httpx.MockTransport(loop_handler),
            )

        with pytest.raises(RedirectPolicyError, match="limit exceeded"):
            await safe_fetch_url_metadata(
                "https://example.com/start",
                max_redirects=2,
                resolver=public_resolver,
                transport=httpx.MockTransport(chain_handler),
            )

        with pytest.raises(RedirectPolicyError, match="Location"):
            await safe_fetch_url_metadata(
                "https://example.com/empty-redirect",
                resolver=public_resolver,
                transport=httpx.MockTransport(missing_location_handler),
            )

    asyncio.run(run())
    # Request #1 (/start -> /step-1), #2 (/step-1 -> /step-2), #3 (/step-2 -> blocks before hop 3)
    assert hop_count == 3


# ---------------------------------------------------------------------------
# 11. Timeouts, response size limits & malformed URLs
# ---------------------------------------------------------------------------


def test_enforces_timeouts_and_response_size_limits():
    async def public_resolver(_host: str, _port: int):
        return ["93.184.216.34"]

    async def slow_tcp_connector(host: str, port: int, **_kwargs):
        await anyio.sleep(0.5)
        return MockAsyncNetworkStream(b"HTTP/1.1 200 OK\r\n\r\n", peer_addr=(host, port))

    async def declared_oversized_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"A" * 2048)

    async def chunked_tcp_connector(host: str, port: int, **_kwargs):
        chunk = b"80\r\n" + (b"B" * 128) + b"\r\n"
        raw = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n"
            + (chunk * 16)
            + b"0\r\n\r\n"
        )
        return MockAsyncNetworkStream(raw, peer_addr=(host, port), chunk_size=140)

    async def run():
        with pytest.raises(httpx.TimeoutException) as total_timeout_exc:
            await safe_fetch_url_metadata(
                "http://slow.example.com/",
                total_timeout_seconds=0.05,
                resolver=public_resolver,
                tcp_connector=slow_tcp_connector,
            )
        assert total_timeout_exc.value.request is not None
        assert str(total_timeout_exc.value.request.url) == "http://slow.example.com/"

        async def slow_stream_connector(host: str, port: int, **_kwargs):
            return MockAsyncNetworkStream(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
                peer_addr=(host, port),
                read_delay_seconds=0.25,
            )

        with pytest.raises(httpx.TimeoutException) as read_timeout_exc:
            await safe_fetch_url_metadata(
                "http://slow-read.example.com/",
                read_timeout_seconds=0.05,
                total_timeout_seconds=2.0,
                resolver=public_resolver,
                tcp_connector=slow_stream_connector,
            )
        assert read_timeout_exc.value.request is not None
        assert str(read_timeout_exc.value.request.url) == "http://slow-read.example.com/"

        with pytest.raises(ResponseLimitError, match="Content-Length"):
            await safe_fetch_url_metadata(
                "https://example.com/huge-header",
                method="GET",
                max_response_bytes=512,
                resolver=public_resolver,
                transport=httpx.MockTransport(declared_oversized_handler),
            )

        with pytest.raises(ResponseLimitError, match="size limit"):
            await safe_fetch_url_metadata(
                "http://example.com/huge-stream",
                method="GET",
                max_response_bytes=512,
                resolver=public_resolver,
                tcp_connector=chunked_tcp_connector,
            )

    asyncio.run(run())


@pytest.mark.parametrize(
    "malformed_url",
    [
        "",
        "   ",
        "://missing-scheme.example.com",
        "https://",
        "http://careers.example.com\n/admin",
        "http://careers.example.com\t/",
        "https://careers.example.com\\@127.0.0.1",
        "http://[2606:2800:220:1::1/",  # Unclosed IPv6 bracket
        "http://[93.184.216.34]/",       # IPv4 inside brackets
        "http://careers.example.com:abc/",
        "http://careers.example.com:99999/",
        "http://careers.example.com:/",
        "http://127.0.0.999/",
        "http://08.0.0.1/",
        "http://\uff3b\uff1a\uff1a\uff11\uff3d/",  # Fullwidth NFKC colon blocked by urlsplit
        "https://" + ("a" * 2100) + ".example.com/",
    ],
)
def test_rejects_malformed_urls(malformed_url: str):
    with pytest.raises(MalformedURLError):
        validate_url_syntax(malformed_url)
    ok, _msg = is_safe_public_url(malformed_url)
    assert ok is False


def test_safe_url_http_transport_blocks_unsafe_request_directly():
    """Even direct httpx.AsyncClient usage of SafeURLHTTPTransport enforces SSRF checks."""

    async def run():
        transport = SafeURLHTTPTransport()
        async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
            with pytest.raises(SSRFBlockedError):
                await client.get("http://169.254.169.254/latest/meta-data/")

    asyncio.run(run())


def test_parameter_validation_rejects_invalid_limits_and_timeouts():
    async def run():
        for bad_timeout in (0, -1.0, float("nan"), float("inf"), True):
            with pytest.raises(ValueError):
                await safe_fetch_url_metadata(
                    "https://careers.example.com/",
                    total_timeout_seconds=bad_timeout,  # type: ignore[arg-type]
                )
            with pytest.raises(ValueError):
                await safe_fetch_url_metadata(
                    "https://careers.example.com/",
                    connect_timeout_seconds=bad_timeout,  # type: ignore[arg-type]
                )
            with pytest.raises(ValueError):
                await safe_fetch_url_metadata(
                    "https://careers.example.com/",
                    read_timeout_seconds=bad_timeout,  # type: ignore[arg-type]
                )
            with pytest.raises(ValueError):
                await safe_fetch_url_metadata(
                    "https://careers.example.com/",
                    dns_timeout_seconds=bad_timeout,  # type: ignore[arg-type]
                )
            with pytest.raises(ValueError):
                await resolve_and_validate_host(
                    "careers.example.com",
                    443,
                    dns_timeout_seconds=bad_timeout,  # type: ignore[arg-type]
                )

        for bad_max_bytes in (0, -1, True):
            with pytest.raises(ResponseLimitError):
                await safe_fetch_url_metadata(
                    "https://careers.example.com/",
                    max_response_bytes=bad_max_bytes,  # type: ignore[arg-type]
                )

        for bad_redirects in (-1, 6, True):
            with pytest.raises(RedirectPolicyError):
                await safe_fetch_url_metadata(
                    "https://careers.example.com/",
                    max_redirects=bad_redirects,  # type: ignore[arg-type]
                )

    asyncio.run(run())

    with pytest.raises(ValueError):
        PinnedIPNetworkBackend(dns_timeout_seconds=0)

    with pytest.raises(ValueError):
        create_safe_async_client(read_timeout_seconds=-5)
