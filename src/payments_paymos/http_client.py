"""Zero-extra-dependency stdlib HTTP/HTTPS client for Paymos Merchant API v1.

Security & reliability guarantees:
- Strictly locked to ``https://api.paymos.io`` (loopback ``http://127.0.0.1[:port]``,
  ``http://localhost[:port]``, and ``http://[::1][:port]`` allowed ONLY when explicit
  ``bool`` ``allow_loopback_http=True``).
- TLS 1.2+ with X.509 certificate and hostname verification (``ssl.CERT_REQUIRED``,
  ``check_hostname=True``, ``minimum_version=TLSv1_2``).
- SSRF IPv4 & IPv6 blocking across private, loopback, link-local, metadata, CGNAT,
  multicast, reserved, ``192.88.99.0/24`` (6to4 relay), non-``2000::/3`` IPv6,
  IPv4-mapped IPv6, NAT64 (``64:ff9b::/96`` & ``64:ff9b:1::/48``), ``2002::/16``,
  ``2001::/23``, documentation, ULA, site-local, and zoned IPv6 addresses.
- Single-lookup DNS resolution with IP pinning directly on the connected TCP socket
  (and ``server_hostname=host`` for TLS SNI/verification), preventing DNS rebinding.
- Single monotonic wall-clock deadline covering DNS resolution, TCP connect, TLS
  handshake, request write, response headers, EVERY streaming ``read1()`` body chunk,
  and any retry waits (defeating Slowloris attacks), with TLS-safe
  ``_DeadlineSocket.recv_into(nbytes=None)``.
- Zero HTTP redirects (``3xx`` fails closed immediately before reading body bytes).
- Bounded streaming response cap (``<= 1 MiB`` default, ``<= 64 KiB`` for ``/v1/time``)
  enforced on ``Content-Length``, raw wire bytes, and bounded ``zlib`` decompression.
- Strict wire contracts with ``strict_json_loads(reject_floats=True)`` on financial
  API responses and strict Hosted Checkout URL allowlisting.
"""

from __future__ import annotations

import http.client
import io
import ipaddress
import json
import math
import re
import socket
import ssl
import threading
import time
import zlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Protocol
from urllib.parse import urlsplit

from .catalog import (
    API_BASE_URL,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIME_MAX_RESPONSE_BYTES,
    DEFAULT_TIMEOUT_SECONDS,
    REFUND_MODES,
    USER_AGENT,
    encode_path_segment,
    validate_api_base_url,
    validate_api_path,
    validate_external_order_id,
    validate_hosted_checkout_url,
    validate_prefixed_invoice_id,
)
from .problem_details import (
    ProblemDetails,
    parse_problem_details_or_fallback,
)
from .redactor import (
    contains_lone_surrogate,
    redact_secrets,
    sanitize_for_display,
    validate_credential_pair,
)
from .signer import (
    canonicalize_query,
    is_unsigned_route,
    sign_request,
    utf16_len,
)
from .webhook import WebhookPayloadError, strict_json_loads

__all__ = (
    "DEFAULT_BASE_DELAY_SECONDS",
    "DEFAULT_MAX_RETRIES",
    "MAX_RETRY_DELAY_SECONDS",
    "MAX_SERVER_TIME_SECONDS",
    "MAX_TIMEOUT_SECONDS",
    "MIN_SERVER_TIME_SECONDS",
    "MIN_TIMEOUT_SECONDS",
    "DnsResolver",
    "HttpResponse",
    "HttpTransport",
    "PaymosApiError",
    "PaymosConfigurationError",
    "PaymosError",
    "PaymosHttpClient",
    "PaymosRedirectError",
    "PaymosResponseTooLargeError",
    "PaymosSSRFError",
    "PaymosTimeoutError",
    "is_blocked_ssrf_ip",
    "validate_server_time_payload",
)

DEFAULT_MAX_RETRIES = 2
DEFAULT_BASE_DELAY_SECONDS = 0.150
MAX_RETRY_DELAY_SECONDS = 30.0
MIN_TIMEOUT_SECONDS = 1.0
MAX_TIMEOUT_SECONDS = 60.0
_STREAM_CHUNK_BYTES = 8192
_MAX_CANCEL_REASON_UTF16 = 500

MIN_SERVER_TIME_SECONDS = 1_577_836_800  # 2020-01-01T00:00:00Z
MAX_SERVER_TIME_SECONDS = 4_102_444_800  # 2100-01-01T00:00:00Z

_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+\Z", re.ASCII)
_SENSITIVE_HEADER_RE = re.compile(
    r"^(?:authorization|proxy-authorization|cookie|set-cookie|"
    r"x-webhook-signature.*|x-.*(?:secret|token|key|signature).*)\Z",
    re.IGNORECASE | re.ASCII,
)

_GLOBAL_UNICAST_IPV6 = ipaddress.IPv6Network("2000::/3")

_BLOCKED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),        # unspecified / this-network
    ipaddress.IPv4Network("10.0.0.0/8"),       # RFC 1918 private
    ipaddress.IPv4Network("100.64.0.0/10"),    # CGNAT RFC 6598
    ipaddress.IPv4Network("169.254.0.0/16"),   # link-local & cloud metadata (169.254.169.254)
    ipaddress.IPv4Network("172.16.0.0/12"),    # RFC 1918 private
    ipaddress.IPv4Network("192.0.0.0/24"),     # IETF protocol assignments
    ipaddress.IPv4Network("192.0.2.0/24"),     # TEST-NET-1
    ipaddress.IPv4Network("192.88.99.0/24"),   # 6to4 relay anycast (RFC 3068 / RFC 7526)
    ipaddress.IPv4Network("192.168.0.0/16"),   # RFC 1918 private
    ipaddress.IPv4Network("198.18.0.0/15"),    # benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),   # TEST-NET-3
    ipaddress.IPv4Network("224.0.0.0/4"),      # multicast
    ipaddress.IPv4Network("240.0.0.0/4"),      # reserved & broadcast
)

_BLOCKED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),           # unspecified
    ipaddress.IPv6Network("::/96"),            # deprecated IPv4-compatible IPv6
    ipaddress.IPv6Network("::ffff:0:0/96"),    # IPv4-mapped IPv6
    ipaddress.IPv6Network("::ffff:0:0:0/96"),  # IPv4-translated (SIIT RFC 2765)
    ipaddress.IPv6Network("64:ff9b::/96"),     # NAT64 well-known prefix (RFC 6052)
    ipaddress.IPv6Network("64:ff9b:1::/48"),   # NAT64 local-use prefix (RFC 8215)
    ipaddress.IPv6Network("100::/64"),         # discard-only (RFC 6666)
    ipaddress.IPv6Network("2001::/23"),        # IETF special purpose incl. Teredo & benchmarking
    ipaddress.IPv6Network("2001:db8::/32"),    # documentation (RFC 3849)
    ipaddress.IPv6Network("2002::/16"),        # 6to4 (RFC 3056)
    ipaddress.IPv6Network("3fff::/20"),        # documentation (RFC 9637)
    ipaddress.IPv6Network("fc00::/7"),         # unique local (ULA)
    ipaddress.IPv6Network("fe80::/10"),        # link-local
    ipaddress.IPv6Network("fec0::/10"),        # deprecated site-local
    ipaddress.IPv6Network("ff00::/8"),         # multicast
)


class PaymosError(Exception):
    """Base exception for all ``django-payments-paymos`` client errors (always scrubbed & redacted)."""

    def __init__(self, message: str, *, secrets: Sequence[str] = ()) -> None:
        self._safe_message = sanitize_for_display(str(message), secrets)
        super().__init__(self._safe_message)

    def __str__(self) -> str:
        return self._safe_message

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self._safe_message!r})"


class PaymosConfigurationError(PaymosError):
    """Raised when credentials, origin, route policy, or request arguments are invalid."""


class PaymosSSRFError(PaymosError):
    """Raised when a resolved or literal target IP address violates SSRF policy."""


class PaymosTimeoutError(PaymosError):
    """Raised when a Paymos API request exceeds its monotonic wall-clock deadline."""


class PaymosRedirectError(PaymosError):
    """Raised when the upstream server responds with an HTTP 3xx redirect (never followed)."""

    def __init__(self, status: int) -> None:
        super().__init__(f"Paymos API rejected unexpected HTTP redirect ({status}).")
        self.status = status


class PaymosResponseTooLargeError(PaymosError):
    """Raised when an upstream HTTP response exceeds the allowed byte cap."""


class PaymosApiError(PaymosError):
    """Represents a non-2xx HTTP response returned by the Paymos Merchant API."""

    def __init__(
        self,
        status: int,
        raw_body: str,
        headers: Mapping[str, str] | None = None,
        *,
        secrets: Sequence[str] = (),
    ) -> None:
        self.status = status
        safe_headers: dict[str, str] = {}
        for k, v in (headers or {}).items():
            lower_k = str(k).lower()
            if _SENSITIVE_HEADER_RE.fullmatch(lower_k):
                continue
            safe_headers[lower_k] = redact_secrets(str(v), secrets)
        self.headers: dict[str, str] = safe_headers
        self.problem: ProblemDetails = parse_problem_details_or_fallback(
            status,
            raw_body,
            secrets=secrets,
        )
        self.code: str | None = self.problem.code
        self.field: str | None = self.problem.field
        self.title: str = self.problem.title
        self.detail: str = self.problem.detail
        self.trace_id: str | None = self.problem.trace_id
        self.errors = self.problem.errors
        super().__init__(self.problem.to_safe_summary(), secrets=secrets)

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(status={self.status!r}, "
            f"code={self.code!r}, detail={self.detail!r})"
        )

    @property
    def retry_after_seconds(self) -> int | None:
        seconds = _parse_retry_after_seconds(self.headers)
        return None if seconds is None else math.ceil(seconds)


@dataclass(frozen=True)
class HttpResponse:
    """Transport-level HTTP response."""

    status: int
    body: str
    headers: Mapping[str, str]


DnsResolver = Callable[[str, int], Sequence[tuple[int, int, int, str, tuple[Any, ...]]]]


class HttpTransport(Protocol):
    def __call__(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> HttpResponse: ...


def is_blocked_ssrf_ip(
    ip_value: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool = False,
) -> bool:
    """Return ``True`` iff ``ip_value`` must be blocked under SSRF protections."""
    if not isinstance(allow_loopback, bool):
        return True
    if isinstance(ip_value, str):
        if not ip_value or "%" in ip_value:
            return True
        clean = ip_value
        if clean.startswith("[") and clean.endswith("]"):
            clean = clean[1:-1]
        if not clean or "%" in clean:
            return True
        try:
            addr: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(clean)
        except ValueError:
            return True
    elif isinstance(ip_value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        addr = ip_value
    else:
        return True

    if isinstance(addr, ipaddress.IPv6Address):
        if getattr(addr, "scope_id", None):
            return True
        if addr.ipv4_mapped is not None:
            return True
        if addr.is_loopback:
            return not allow_loopback
        if addr not in _GLOBAL_UNICAST_IPV6:
            return True
        if addr.is_unspecified or addr.is_multicast or addr.is_link_local or addr.is_private or addr.is_reserved:
            return True
        for net in _BLOCKED_IPV6_NETWORKS:
            if addr in net:
                return True
        return False

    if addr.is_loopback:
        return not allow_loopback
    if addr.is_unspecified or addr.is_multicast or addr.is_link_local or addr.is_private or addr.is_reserved:
        return True
    for net4 in _BLOCKED_IPV4_NETWORKS:
        if addr in net4:
            return True
    return False


def _is_strict_loopback_ip(ip_str: str) -> bool:
    if not isinstance(ip_str, str) or not ip_str or "%" in ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        if getattr(addr, "scope_id", None) or addr.ipv4_mapped is not None:
            return False
        return addr.is_loopback
    return addr.is_loopback


def _build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


_DEFAULT_SSL_CONTEXT = _build_ssl_context()


def _remaining_or_timeout(deadline: float, monotonic: Callable[[], float]) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0.0:
        raise PaymosTimeoutError("Paymos API request exceeded overall wall-clock deadline.")
    return remaining


def _default_dns_resolver(host: str, port: int) -> Sequence[tuple[int, int, int, str, tuple[Any, ...]]]:
    return socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)


def _resolve_with_deadline(
    resolver: DnsResolver,
    host: str,
    port: int,
    deadline: float,
    monotonic: Callable[[], float],
) -> list[tuple[int, int, int, str, tuple[Any, ...]]]:
    rem = _remaining_or_timeout(deadline, monotonic)
    result_box: list[Any] = []
    error_box: list[BaseException] = []

    def _worker() -> None:
        try:
            result_box.append(list(resolver(host, port)))
        except BaseException as exc:  # pragma: no cover
            error_box.append(exc)

    thread = threading.Thread(target=_worker, name="paymos-dns-resolve", daemon=True)
    thread.start()
    thread.join(timeout=rem)
    if thread.is_alive():
        raise PaymosTimeoutError("Paymos API DNS resolution exceeded wall-clock deadline.")
    if error_box:
        err = error_box[0]
        if isinstance(err, PaymosError):
            raise err
        raise PaymosError("Paymos API DNS resolution failed.") from err
    _remaining_or_timeout(deadline, monotonic)
    if not result_box or not result_box[0]:
        raise PaymosError("Paymos API DNS resolution returned no addresses.")
    return result_box[0]


def _resolve_and_pin_addresses(
    *,
    scheme: str,
    host: str,
    port: int,
    allow_loopback_http: bool,
    resolver: DnsResolver,
    deadline: float,
    monotonic: Callable[[], float],
) -> list[tuple[int, int, int, tuple[Any, ...]]]:
    """Resolve ``host`` once within ``deadline`` and verify EVERY returned IP against SSRF policy."""
    addrinfos = _resolve_with_deadline(resolver, host, port, deadline, monotonic)
    validated: list[tuple[int, int, int, tuple[Any, ...]]] = []

    for entry in addrinfos:
        family, socktype, proto, _canon, sockaddr = entry
        if family not in (socket.AF_INET, socket.AF_INET6) or socktype != socket.SOCK_STREAM:
            raise PaymosSSRFError("Resolved socket family or type violates Paymos SSRF policy.")
        if not sockaddr or not isinstance(sockaddr[0], str):
            raise PaymosSSRFError("Resolved address format is invalid.")
        if family == socket.AF_INET6 and len(sockaddr) >= 4 and sockaddr[3] != 0:
            raise PaymosSSRFError("Zoned IPv6 address with non-zero scope_id blocked by SSRF policy.")
        ip_str = sockaddr[0]
        if scheme == "http":
            if not allow_loopback_http or not _is_strict_loopback_ip(ip_str):
                raise PaymosSSRFError(
                    "Plaintext HTTP target IP blocked: only strict loopback is permitted when allow_loopback_http=True."
                )
        else:
            if is_blocked_ssrf_ip(ip_str, allow_loopback=False):
                raise PaymosSSRFError("Target IP address blocked by Paymos SSRF policy.")
        validated.append((family, socktype, proto, sockaddr))

    if not validated:
        raise PaymosSSRFError("No SSRF-safe IP addresses resolved for target host.")
    return validated


def _connect_pinned_socket(
    *,
    scheme: str,
    host: str,
    pinned_addrs: Sequence[tuple[int, int, int, tuple[Any, ...]]],
    ssl_context: ssl.SSLContext,
    deadline: float,
    monotonic: Callable[[], float],
) -> socket.socket:
    """Connect directly to an already-validated pinned IP (zero second DNS lookup) within deadline."""
    last_exc: OSError | None = None
    for family, socktype, proto, sockaddr in pinned_addrs:
        rem = _remaining_or_timeout(deadline, monotonic)
        active_sock: socket.socket | None = None
        try:
            raw_sock = socket.socket(family, socktype, proto)
            active_sock = raw_sock
            raw_sock.settimeout(rem)
            raw_sock.connect(sockaddr)
            if scheme == "https":
                rem = _remaining_or_timeout(deadline, monotonic)
                raw_sock.settimeout(rem)
                wrapped = ssl_context.wrap_socket(raw_sock, server_hostname=host)
                active_sock = wrapped
                wrapped.settimeout(_remaining_or_timeout(deadline, monotonic))
                return wrapped
            raw_sock.settimeout(_remaining_or_timeout(deadline, monotonic))
            return raw_sock
        except (socket.timeout, TimeoutError) as exc:
            if active_sock is not None:
                try:
                    active_sock.close()
                except OSError:
                    pass
            raise PaymosTimeoutError("Paymos API connection timed out.") from exc
        except ssl.SSLError as exc:
            if active_sock is not None:
                try:
                    active_sock.close()
                except OSError:
                    pass
            raise PaymosError("Paymos API TLS handshake failed.") from exc
        except OSError as exc:
            last_exc = exc
            if active_sock is not None:
                try:
                    active_sock.close()
                except OSError:
                    pass
            continue
        except BaseException:
            if active_sock is not None:
                try:
                    active_sock.close()
                except OSError:
                    pass
            raise
    if last_exc is not None:
        raise PaymosError("Paymos API TCP connection failed.") from last_exc
    raise PaymosError("Paymos API TCP connection failed.")


class _DeadlineRawIO(io.RawIOBase):
    """RawIOBase adapter routing every buffered read/readline through ``_DeadlineSocket``."""

    def __init__(self, deadline_sock: "_DeadlineSocket") -> None:
        super().__init__()
        self._deadline_sock = deadline_sock
        self._sock = deadline_sock._sock

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int:
        if self.closed:
            raise ValueError("I/O operation on closed stream.")
        return self._deadline_sock.recv_into(b)

    def close(self) -> None:
        if not self.closed:
            super().close()
            self._deadline_sock._decref_io()


class _DeadlineSocket:
    """Socket wrapper enforcing a single monotonic wall-clock deadline before EVERY I/O syscall.

    Safely handles ``recv_into(buffer, nbytes=None)`` on ``ssl.SSLSocket`` (where passing
    explicit ``None`` raises ``TypeError`` on CPython TLS sockets).
    """

    def __init__(
        self,
        sock: socket.socket,
        deadline: float,
        monotonic: Callable[[], float],
    ) -> None:
        self._sock = sock
        self._deadline = deadline
        self._monotonic = monotonic
        self._io_refs = 0
        self._closed = False

    def _refresh_timeout(self) -> float:
        rem = _remaining_or_timeout(self._deadline, self._monotonic)
        self._sock.settimeout(rem)
        return rem

    def settimeout(self, value: float | None) -> None:
        rem = _remaining_or_timeout(self._deadline, self._monotonic)
        effective = rem if value is None else min(value, rem)
        self._sock.settimeout(effective)

    def recv(self, bufsize: int, flags: int = 0) -> bytes:
        self._refresh_timeout()
        return self._sock.recv(bufsize, flags)

    def recv_into(self, buffer: Any, nbytes: int | None = None, flags: int = 0) -> int:
        self._refresh_timeout()
        if not nbytes and flags == 0:
            return self._sock.recv_into(buffer)
        if not nbytes:
            with memoryview(buffer) as view, view.cast("B") as byte_view:
                nbytes = len(byte_view)
        return self._sock.recv_into(buffer, nbytes, flags)

    def recvfrom(self, bufsize: int, flags: int = 0) -> tuple[bytes, Any]:
        self._refresh_timeout()
        return self._sock.recvfrom(bufsize, flags)

    def recvfrom_into(
        self, buffer: Any, nbytes: int | None = None, flags: int = 0
    ) -> tuple[int, Any]:
        self._refresh_timeout()
        if not nbytes and flags == 0:
            return self._sock.recvfrom_into(buffer)
        if not nbytes:
            with memoryview(buffer) as view, view.cast("B") as byte_view:
                nbytes = len(byte_view)
        return self._sock.recvfrom_into(buffer, nbytes, flags)

    def send(self, data: Any, flags: int = 0) -> int:
        self._refresh_timeout()
        if flags == 0:
            return self._sock.send(data)
        return self._sock.send(data, flags)

    def sendall(self, data: Any, flags: int = 0) -> None:
        with memoryview(data) as view, view.cast("B") as byte_view:
            total = len(byte_view)
            sent_total = 0
            while sent_total < total:
                self._refresh_timeout()
                if flags == 0:
                    sent = self._sock.send(byte_view[sent_total:])
                else:
                    sent = self._sock.send(byte_view[sent_total:], flags)
                if sent == 0:
                    raise OSError("Socket connection broken while sending request.")
                sent_total += sent

    def makefile(self, mode: str = "r", buffering: int | None = None, **_kwargs: Any) -> Any:
        self._io_refs += 1
        raw = _DeadlineRawIO(self)
        buf_size = io.DEFAULT_BUFFER_SIZE if (buffering is None or buffering < 0) else buffering
        if buf_size == 0:
            return raw
        return io.BufferedReader(raw, buffer_size=buf_size)

    def _decref_io(self) -> None:
        self._io_refs = max(0, self._io_refs - 1)
        if self._closed and self._io_refs == 0:
            self._sock.close()

    def close(self) -> None:
        self._closed = True
        if self._io_refs == 0:
            self._sock.close()

    def force_close(self) -> None:
        self._closed = True
        self._io_refs = 0
        self._sock.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection bound to an already-connected SSRF-verified deadline-enforcing pinned socket."""

    def __init__(
        self,
        host: str,
        port: int,
        pinned_socket: Any,
        timeout: float,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout)
        self._pinned_socket = pinned_socket

    def connect(self) -> None:
        self.sock = self._pinned_socket


def _set_connection_timeout(
    conn: http.client.HTTPConnection,
    remaining: float,
    resp: http.client.HTTPResponse | None = None,
) -> None:
    conn.timeout = remaining
    if conn.sock is not None:
        conn.sock.settimeout(remaining)
    if resp is not None:
        resp_sock = getattr(getattr(getattr(resp, "fp", None), "raw", None), "_sock", None)
        if resp_sock is not None:
            resp_sock.settimeout(remaining)


def _parse_content_encoding(raw_values: Sequence[str]) -> str:
    tokens: list[str] = []
    for raw_val in raw_values:
        for part in str(raw_val).split(","):
            tok = part.strip().lower()
            if tok:
                tokens.append(tok)
    if not tokens:
        return "identity"
    if len(tokens) > 1:
        raise PaymosError("Unsupported stacked Content-Encoding in Paymos API response.")
    enc = tokens[0]
    if enc in ("identity", "gzip", "x-gzip", "deflate"):
        return enc
    raise PaymosError(f"Unsupported Content-Encoding in Paymos API response: {enc!r}.")


class _BoundedResponseDecoder:
    """Streaming wire-byte and decompression-bomb cap."""

    def __init__(self, header_pairs: Sequence[tuple[str, str]], *, max_response_bytes: int) -> None:
        self._max_response_bytes = max_response_bytes
        self._buf = bytearray()
        self._raw_bytes_read = 0
        self._decompressor: Any = None
        self._deflate_fallback_allowed = False
        self._deflate_probe = bytearray()

        ce_values: list[str] = []
        for k, v in header_pairs:
            lk = k.lower()
            if lk == "content-length":
                stripped_cl = v.strip()
                if stripped_cl.isascii() and stripped_cl.isdigit():
                    significant = stripped_cl.lstrip("0") or "0"
                    if len(significant) > 18 or int(significant) > max_response_bytes:
                        raise PaymosResponseTooLargeError(
                            f"Paymos API response exceeded maximum allowed size of {max_response_bytes} bytes."
                        )
            elif lk == "content-encoding":
                ce_values.append(v)

        encoding = _parse_content_encoding(ce_values)
        if encoding in ("gzip", "x-gzip"):
            self._decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif encoding == "deflate":
            self._decompressor = zlib.decompressobj(zlib.MAX_WBITS)
            self._deflate_fallback_allowed = True

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        self._raw_bytes_read += len(chunk)
        if self._raw_bytes_read > self._max_response_bytes:
            raise PaymosResponseTooLargeError(
                f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
            )
        if self._decompressor is None:
            if len(self._buf) + len(chunk) > self._max_response_bytes:
                raise PaymosResponseTooLargeError(
                    f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
                )
            self._buf.extend(chunk)
            return

        remaining_out = (self._max_response_bytes + 1) - len(self._buf)
        if self._deflate_fallback_allowed:
            self._deflate_probe.extend(chunk)
        try:
            out = self._decompressor.decompress(chunk, remaining_out)
        except zlib.error as exc:
            if self._deflate_fallback_allowed and len(self._buf) == 0:
                self._deflate_fallback_allowed = False
                replay_bytes = bytes(self._deflate_probe)
                self._deflate_probe.clear()
                self._decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                try:
                    out = self._decompressor.decompress(replay_bytes, remaining_out)
                except zlib.error as raw_exc:
                    raise PaymosError("Failed to decompress Paymos API response.") from raw_exc
            else:
                raise PaymosError("Failed to decompress Paymos API response.") from exc
        else:
            if self._deflate_fallback_allowed and (len(out) > 0 or self._decompressor.eof):
                self._deflate_fallback_allowed = False
                self._deflate_probe.clear()

        if len(self._buf) + len(out) > self._max_response_bytes or self._decompressor.unconsumed_tail:
            raise PaymosResponseTooLargeError(
                f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
            )
        self._buf.extend(out)

    def finish(self) -> str:
        if self._decompressor is not None:
            try:
                tail = self._decompressor.flush()
            except zlib.error as exc:
                raise PaymosError("Failed to finish decompressing Paymos API response.") from exc
            if len(self._buf) + len(tail) > self._max_response_bytes:
                raise PaymosResponseTooLargeError(
                    f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
                )
            self._buf.extend(tail)
            if self._raw_bytes_read > 0 and not self._decompressor.eof:
                raise PaymosError("Paymos API returned a truncated compressed response.")
            if self._decompressor.unused_data:
                raise PaymosError("Paymos API returned unexpected trailing compressed data.")

        try:
            return bytes(self._buf).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise PaymosError("Paymos API returned non-UTF-8 response bytes.") from exc


def _pinned_stdlib_http_transport(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes | None,
    timeout_seconds: float,
    max_response_bytes: int,
    *,
    allow_loopback_http: bool = False,
    dns_resolver: DnsResolver = _default_dns_resolver,
    ssl_context: ssl.SSLContext = _DEFAULT_SSL_CONTEXT,
    monotonic: Callable[[], float] = time.monotonic,
) -> HttpResponse:
    """Execute one HTTP/HTTPS request with SSRF IP pinning, TLS 1.2+, single wall-clock deadline, and zero redirects."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    if not host or scheme not in ("https", "http"):
        raise PaymosConfigurationError("Unsupported request URL scheme or host.")
    if scheme == "http" and not allow_loopback_http:
        raise PaymosConfigurationError("Plaintext HTTP requires explicit allow_loopback_http=True.")
    port = parsed.port or (443 if scheme == "https" else 80)
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"

    deadline = monotonic() + timeout_seconds
    pinned_addrs = _resolve_and_pin_addresses(
        scheme=scheme,
        host=host,
        port=port,
        allow_loopback_http=allow_loopback_http,
        resolver=dns_resolver,
        deadline=deadline,
        monotonic=monotonic,
    )

    pinned_sock = _connect_pinned_socket(
        scheme=scheme,
        host=host,
        pinned_addrs=pinned_addrs,
        ssl_context=ssl_context,
        deadline=deadline,
        monotonic=monotonic,
    )
    deadline_sock = _DeadlineSocket(pinned_sock, deadline=deadline, monotonic=monotonic)

    conn: _PinnedHTTPConnection | None = None
    resp: http.client.HTTPResponse | None = None
    try:
        rem = _remaining_or_timeout(deadline, monotonic)
        conn = _PinnedHTTPConnection(host=host, port=port, pinned_socket=deadline_sock, timeout=rem)
        conn.connect()
        _set_connection_timeout(conn, rem)

        send_headers = dict(headers)
        send_headers.setdefault("Accept-Encoding", "identity")
        if body is not None:
            send_headers["Content-Length"] = str(len(body))
        conn.request(method, target, body=body, headers=send_headers)

        rem = _remaining_or_timeout(deadline, monotonic)
        _set_connection_timeout(conn, rem)
        resp = conn.getresponse()

        raw_header_pairs = resp.getheaders()
        resp_headers = {k.lower(): v for k, v in raw_header_pairs}
        status = resp.status

        # Never follow redirects; fail closed immediately before reading body bytes.
        if 300 <= status <= 399:
            raise PaymosRedirectError(status)

        decoder = _BoundedResponseDecoder(raw_header_pairs, max_response_bytes=max_response_bytes)

        while True:
            rem = _remaining_or_timeout(deadline, monotonic)
            _set_connection_timeout(conn, rem, resp)
            remaining_bytes = (max_response_bytes + 1) - decoder._raw_bytes_read
            to_read = min(_STREAM_CHUNK_BYTES, max(1, remaining_bytes))
            chunk = resp.read1(to_read)
            if not chunk:
                break
            decoder.feed(chunk)
            if monotonic() >= deadline:
                raise PaymosTimeoutError("Paymos API request exceeded overall wall-clock deadline.")

        body_text = decoder.finish()
        return HttpResponse(status=status, body=body_text, headers=resp_headers)
    except (socket.timeout, TimeoutError) as exc:
        raise PaymosTimeoutError("Paymos API request timed out.") from exc
    except PaymosError:
        raise
    except (http.client.HTTPException, OSError) as exc:
        raise PaymosError("Paymos API network transport error.") from exc
    finally:
        if resp is not None:
            try:
                resp.close()
            except OSError:
                pass
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass
        try:
            deadline_sock.force_close()
        except OSError:
            pass


def _parse_retry_after_seconds(headers: Mapping[str, str]) -> float | None:
    value: str | None = None
    for key, raw in headers.items():
        if key.lower() == "retry-after":
            value = str(raw).strip()
            break
    if not value:
        return None
    if value.isascii() and value.isdigit():
        significant = value.lstrip("0") or "0"
        if len(significant) > 10:
            return MAX_RETRY_DELAY_SECONDS
        return float(int(significant))
    try:
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, (dt - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


def validate_server_time_payload(data: Any) -> dict[str, int]:
    """Validate ``GET /v1/time`` JSON payload containing integer ``server_time``."""
    if not isinstance(data, dict):
        raise PaymosError("Paymos /v1/time response must be a JSON object.")
    server_time = data.get("server_time")
    if (
        isinstance(server_time, bool)
        or not isinstance(server_time, int)
        or not (MIN_SERVER_TIME_SECONDS <= server_time <= MAX_SERVER_TIME_SECONDS)
    ):
        raise PaymosError("Paymos /v1/time returned an invalid or out-of-bounds server_time.")
    return {"server_time": server_time}


def _strict_parse_json_response(
    body_text: str,
    *,
    reject_floats: bool = False,
) -> Any:
    if not isinstance(body_text, str) or not body_text.strip():
        raise PaymosError("Paymos API returned an empty JSON response body.")
    try:
        return strict_json_loads(body_text, reject_floats=reject_floats)
    except (WebhookPayloadError, ValueError) as exc:
        raise PaymosError("Paymos API returned malformed RFC 8259 JSON.") from exc


class PaymosHttpClient:
    """Hardened stdlib HTTP/HTTPS client for Paymos Merchant API v1."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        api_secret: str | None = None,
        base_url: str = API_BASE_URL,
        allow_loopback_http: bool = False,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_retries: int = DEFAULT_MAX_RETRIES,
        transport: HttpTransport | None = None,
        dns_resolver: DnsResolver = _default_dns_resolver,
        ssl_context: ssl.SSLContext = _DEFAULT_SSL_CONTEXT,
        clock: Callable[[], int] | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or not (MIN_TIMEOUT_SECONDS <= float(timeout_seconds) <= MAX_TIMEOUT_SECONDS)
        ):
            raise PaymosConfigurationError(
                f"timeout_seconds must be between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}."
            )
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or not (1024 <= max_response_bytes <= DEFAULT_MAX_RESPONSE_BYTES)
        ):
            raise PaymosConfigurationError(
                f"max_response_bytes must be an integer between 1024 and {DEFAULT_MAX_RESPONSE_BYTES}."
            )
        if (
            isinstance(max_retries, bool)
            or not isinstance(max_retries, int)
            or not (0 <= max_retries <= 5)
        ):
            raise PaymosConfigurationError("max_retries must be an integer between 0 and 5.")

        try:
            self._base_url = validate_api_base_url(base_url, allow_loopback_http=allow_loopback_http)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        self._allow_loopback_http = allow_loopback_http
        self._timeout_seconds = float(timeout_seconds)
        self._max_response_bytes = max_response_bytes
        self._max_retries = max_retries
        self._transport = transport
        self._dns_resolver = dns_resolver
        self._ssl_context = ssl_context
        self._clock = clock or (lambda: int(time.time()))
        self._monotonic = monotonic
        self._sleep = sleep

        self._api_key: str | None = None
        self._api_secret: str | None = None
        self._key_meta = None
        if api_key is not None or api_secret is not None:
            if not api_key or not api_secret:
                raise PaymosConfigurationError("Both api_key and api_secret are required together.")
            try:
                self._key_meta = validate_credential_pair(api_key, api_secret)
            except ValueError as exc:
                raise PaymosConfigurationError(
                    str(exc), secrets=(api_key or "", api_secret or "")
                ) from exc
            self._api_key = api_key
            self._api_secret = api_secret

    @property
    def base_url(self) -> str:
        return self._base_url

    def __repr__(self) -> str:
        masked = self._key_meta.masked_key if self._key_meta is not None else "(none)"
        return (
            f"PaymosHttpClient(base_url={self._base_url!r}, "
            f"api_key={masked!r}, timeout_seconds={self._timeout_seconds!r})"
        )

    def _active_secrets(self) -> tuple[str, ...]:
        secrets: list[str] = []
        if self._api_key:
            secrets.append(self._api_key)
        if self._api_secret:
            secrets.append(self._api_secret)
        return tuple(secrets)

    def request_json(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Any] | str | None = None,
        json_body: Mapping[str, Any] | None = None,
        max_response_bytes: int | None = None,
        reject_floats: bool = True,
    ) -> Any:
        """Execute a signed (or unsigned ``/v1/time``) Paymos API request and return parsed JSON."""
        if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
            raise PaymosConfigurationError("HTTP method must be an ASCII alphabetic token.")
        upper_method = method.upper()
        try:
            clean_path = validate_api_path(path)
            query_str = canonicalize_query(query)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc), secrets=self._active_secrets()) from exc

        body_bytes: bytes | None = None
        if json_body is not None:
            body_bytes = json.dumps(
                json_body, separators=(",", ":"), ensure_ascii=False, allow_nan=False
            ).encode("utf-8")

        unsigned = is_unsigned_route(clean_path)
        headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        if body_bytes is not None:
            headers["Content-Type"] = "application/json; charset=utf-8"

        cap = self._max_response_bytes if max_response_bytes is None else max_response_bytes
        if (
            isinstance(cap, bool)
            or not isinstance(cap, int)
            or not (1024 <= cap <= DEFAULT_MAX_RESPONSE_BYTES)
        ):
            raise PaymosConfigurationError("max_response_bytes is out of allowed bounds.")

        url = f"{self._base_url}{clean_path}{query_str}"
        deadline = self._monotonic() + self._timeout_seconds
        active_secrets = self._active_secrets()

        attempt = 0
        while True:
            rem = _remaining_or_timeout(deadline, self._monotonic)
            req_headers = dict(headers)
            if not unsigned:
                if not self._api_key or not self._api_secret:
                    raise PaymosConfigurationError(
                        "Paymos API credentials (api_key and api_secret) are required."
                    )
                try:
                    signed = sign_request(
                        self._api_key,
                        self._api_secret,
                        self._clock(),
                        upper_method,
                        clean_path,
                        query_str,
                        body_bytes,
                        base_url=self._base_url,
                        allow_loopback_http=self._allow_loopback_http,
                    )
                except ValueError as exc:
                    raise PaymosConfigurationError(str(exc), secrets=active_secrets) from exc
                req_headers.update(signed.headers)

            try:
                if self._transport is not None:
                    resp = self._transport(
                        upper_method,
                        url,
                        req_headers,
                        body_bytes,
                        rem,
                        cap,
                    )
                else:
                    resp = _pinned_stdlib_http_transport(
                        upper_method,
                        url,
                        req_headers,
                        body_bytes,
                        rem,
                        cap,
                        allow_loopback_http=self._allow_loopback_http,
                        dns_resolver=self._dns_resolver,
                        ssl_context=self._ssl_context,
                        monotonic=self._monotonic,
                    )
            except (
                PaymosRedirectError,
                PaymosResponseTooLargeError,
                PaymosSSRFError,
                PaymosConfigurationError,
            ):
                raise
            except PaymosError:
                if attempt < self._max_retries and upper_method in ("GET", "HEAD", "OPTIONS"):
                    delay = min(DEFAULT_BASE_DELAY_SECONDS * (2**attempt), MAX_RETRY_DELAY_SECONDS)
                    if self._monotonic() + delay < deadline:
                        self._sleep(delay)
                        attempt += 1
                        continue
                raise

            if 300 <= resp.status <= 399:
                raise PaymosRedirectError(resp.status)

            if 200 <= resp.status <= 299:
                return _strict_parse_json_response(resp.body, reject_floats=reject_floats)

            api_err = PaymosApiError(
                resp.status,
                resp.body,
                resp.headers,
                secrets=active_secrets,
            )
            can_retry_429 = resp.status == 429 and upper_method in ("GET", "HEAD", "OPTIONS", "POST")
            can_retry_5xx = 500 <= resp.status <= 599 and upper_method in ("GET", "HEAD", "OPTIONS")
            if attempt < self._max_retries and (can_retry_429 or can_retry_5xx):
                ra = _parse_retry_after_seconds(resp.headers)
                delay = (
                    min(ra, MAX_RETRY_DELAY_SECONDS)
                    if ra is not None
                    else min(DEFAULT_BASE_DELAY_SECONDS * (2**attempt), MAX_RETRY_DELAY_SECONDS)
                )
                if self._monotonic() + delay < deadline:
                    self._sleep(delay)
                    attempt += 1
                    continue
            raise api_err

    def _validate_invoice_checkout_urls(self, data: Mapping[str, Any]) -> None:
        for field_name in ("payment_url", "hosted_checkout_url"):
            url_val = data.get(field_name)
            if url_val is not None:
                try:
                    validate_hosted_checkout_url(url_val)
                except ValueError as exc:
                    raise PaymosError(
                        f"Paymos invoice response contained an untrusted {field_name}.",
                        secrets=self._active_secrets(),
                    ) from exc

    def get_server_time(self) -> dict[str, int]:
        """Call unsigned ``GET /v1/time`` with a strict ``<= 64 KiB`` response cap."""
        data = self.request_json(
            "GET",
            "/v1/time",
            max_response_bytes=DEFAULT_TIME_MAX_RESPONSE_BYTES,
            reject_floats=True,
        )
        return validate_server_time_payload(data)

    def create_invoice(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Call signed ``POST /v1/invoices`` with strict float-free JSON parsing & checkout URL validation."""
        data = self.request_json("POST", "/v1/invoices", json_body=payload, reject_floats=True)
        if not isinstance(data, dict):
            raise PaymosError("Paymos create invoice response must be a JSON object.")
        self._validate_invoice_checkout_urls(data)
        return data

    def get_invoice(self, invoice_id: str) -> dict[str, Any]:
        """Call signed ``GET /v1/invoices/{invoice_id}`` validating checkout URLs."""
        try:
            clean_id = validate_prefixed_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc), secrets=self._active_secrets()) from exc
        data = self.request_json(
            "GET",
            f"/v1/invoices/{encode_path_segment(clean_id)}",
            reject_floats=True,
        )
        if not isinstance(data, dict):
            raise PaymosError("Paymos invoice response must be a JSON object.")
        self._validate_invoice_checkout_urls(data)
        return data

    def cancel_invoice(self, invoice_id: str, reason: str) -> dict[str, Any]:
        """Call signed ``POST /v1/invoices/{invoice_id}/cancel`` with required ``{"reason": ...}``."""
        try:
            clean_id = validate_prefixed_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc), secrets=self._active_secrets()) from exc
        if (
            not isinstance(reason, str)
            or "\x00" in reason
            or contains_lone_surrogate(reason)
            or not reason.strip()
            or utf16_len(reason.strip()) > _MAX_CANCEL_REASON_UTF16
        ):
            raise PaymosConfigurationError(
                f"reason must be a non-empty string (1..{_MAX_CANCEL_REASON_UTF16} UTF-16 code units)."
            )
        data = self.request_json(
            "POST",
            f"/v1/invoices/{encode_path_segment(clean_id)}/cancel",
            json_body={"reason": reason.strip()},
            reject_floats=True,
        )
        if not isinstance(data, dict):
            raise PaymosError("Paymos cancel invoice response must be a JSON object.")
        return data

    def create_refund(
        self,
        *,
        invoice_id: str,
        external_order_id: str,
        mode: str = "full",
    ) -> dict[str, Any]:
        """Call signed ``POST /v1/refunds`` with server-calculated amount (strict wire schema)."""
        try:
            clean_invoice_id = validate_prefixed_invoice_id(invoice_id)
            clean_ext_id = validate_external_order_id(external_order_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc), secrets=self._active_secrets()) from exc
        if not isinstance(mode, str) or mode not in REFUND_MODES:
            raise PaymosConfigurationError("Refund mode must be 'full' or 'overpayment'.")
        data = self.request_json(
            "POST",
            "/v1/refunds",
            json_body={
                "invoice_id": clean_invoice_id,
                "mode": mode,
                "external_order_id": clean_ext_id,
            },
            reject_floats=True,
        )
        if not isinstance(data, dict):
            raise PaymosError("Paymos create refund response must be a JSON object.")
        return data
