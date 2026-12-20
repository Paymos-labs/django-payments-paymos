"""Tests for Paymos catalog, exact minor-unit formatting, HMAC signer, and hardened stdlib HTTP client."""

from __future__ import annotations

from decimal import Decimal
import gzip
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socket
import threading
import time
from typing import Any

import pytest

from payments_paymos import (
    API_BASE_URL,
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    STABLECOINS,
    SUPPORTED_CURRENCIES,
    WEBHOOK_EVENTS,
    WITHDRAWAL_NETWORKS,
    Catalog,
    HttpResponse,
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    PaymosHttpClient,
    PaymosRedirectError,
    PaymosResponseTooLargeError,
    PaymosSSRFError,
    PaymosTimeoutError,
    asset_kind,
    can_transition_invoice_status,
    catalog_snapshot,
    format_amount_for_currency,
    format_minor_amount,
    is_blocked_ssrf_ip,
    is_unsigned_route,
    sign_request,
    validate_api_base_url,
    validate_api_secret,
    validate_credential_pair,
    validate_hosted_checkout_url,
    validate_http_url,
)
from payments_paymos.http_client import _DeadlineSocket


def test_catalog_canonical_counts_and_strict_xaut_separation() -> None:
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert CRYPTO_CURRENCIES == ("USDT", "USDC", "USD1", "DAI", "XAUT")
    assert len(FIAT_CURRENCIES) == 45
    assert len(SUPPORTED_CURRENCIES) == 50
    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    assert len(INVOICE_STATUSES) == 9
    assert len(WEBHOOK_EVENTS) == 18

    # Strict separation: XAUT is gold-backed, never a stablecoin.
    gold_code = GOLD_BACKED_ASSETS[0]
    assert Catalog.is_gold_backed_asset(gold_code) is True
    assert Catalog.is_stablecoin(gold_code) is False
    assert gold_code not in STABLECOINS
    assert asset_kind("XAUT") == "gold_backed"
    assert asset_kind("USDT") == "stablecoin"
    assert asset_kind("USD") == "fiat"
    assert asset_kind("BTC") == "unknown"

    zero_dp = sorted(k for k, v in FIAT_MINOR_UNITS.items() if v == 0)
    three_dp = sorted(k for k, v in FIAT_MINOR_UNITS.items() if v == 3)
    two_dp = [k for k, v in FIAT_MINOR_UNITS.items() if v == 2]
    assert zero_dp == ["CLP", "JPY", "KRW", "VND"]
    assert three_dp == ["BHD", "KWD"]
    assert len(two_dp) == 39

    snap = catalog_snapshot()
    assert snap["custody_model"] == "custodial"
    assert snap["api_base_url"] == API_BASE_URL
    assert snap["fees"]["incoming_standard_percent"] == "1.0"
    assert snap["fees"]["incoming_high_volume_on_request_min_percent"] == "0.3"
    assert snap["fees"]["paymos_withdrawal_commission_percent"] == "0"


def test_format_minor_amount_exact_integer_string_slicing() -> None:
    assert format_minor_amount(0, "USD") == "0.00"
    assert format_minor_amount(5, "USD") == "0.05"
    assert format_minor_amount(1050, "USDT") == "10.50"
    assert format_minor_amount(100, "JPY") == "100"
    assert format_minor_amount(0, "CLP") == "0"
    assert format_minor_amount(1250, "KWD") == "1.250"
    assert format_minor_amount(7, "BHD") == "0.007"
    assert format_minor_amount(50000, "XAUT") == "0.050000"
    assert format_minor_amount(12345678901234567890, "XAUT") == "12345678901234.567890"

    with pytest.raises(TypeError):
        format_minor_amount(True, "USD")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        format_minor_amount(10.5, "USD")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        format_minor_amount(-1, "USD")
    with pytest.raises(ValueError):
        format_minor_amount(100, "BTC")


def test_format_amount_for_currency_precision_and_rejections() -> None:
    assert format_amount_for_currency(Decimal("49.9"), "USD") == "49.90"
    assert format_amount_for_currency(Decimal("5000"), "JPY") == "5000"
    assert format_amount_for_currency(Decimal("1.25"), "KWD") == "1.250"
    assert format_amount_for_currency(Decimal("0.05"), "XAUT") == "0.050000"
    assert format_amount_for_currency("10.50", "USDT") == "10.50"

    for bad_amt, cur in [
        (10.50, "USD"),
        (True, "USD"),
        (Decimal("0"), "USD"),
        (Decimal("-5.00"), "USD"),
        (Decimal("NaN"), "USD"),
        (Decimal("Infinity"), "USD"),
        (Decimal("10.001"), "USD"),
        (Decimal("10.5"), "JPY"),
        (Decimal("1.2345"), "KWD"),
        (Decimal("0.0000001"), "XAUT"),
        ("1e2", "USD"),
        (" 10.00", "USD"),
        (Decimal("10.00"), "BTC"),
    ]:
        with pytest.raises(ValueError):
            format_amount_for_currency(bad_amt, cur)  # type: ignore[arg-type]


def test_invoice_status_monotonic_transitions() -> None:
    assert can_transition_invoice_status("awaiting_client", "awaiting_payment") is True
    assert can_transition_invoice_status("awaiting_payment", "confirming") is True
    assert can_transition_invoice_status("confirming", "paid") is True
    assert can_transition_invoice_status("paid", "paid") is True
    assert can_transition_invoice_status("paid", "expired") is False
    assert can_transition_invoice_status("expired", "paid") is False
    assert can_transition_invoice_status("confirming", "awaiting_client") is False


def test_api_secret_rejects_rs_prefix_and_mismatches() -> None:
    assert validate_api_secret("sk_live_demo").value == "live"
    assert validate_api_secret("sk_test_demo").value == "sandbox"

    for bad_secret in [
        "rs_live_demo",
        "rs_test_demo",
        "pk_live_demo",
        "rk_live_demo",
        "whsec_demo",
        "wgt_demo",
        "SK_LIVE_DEMO",
        "sk_live_",
    ]:
        with pytest.raises(ValueError):
            validate_api_secret(bad_secret)

    with pytest.raises(ValueError):
        validate_credential_pair("pk_live_demo", "sk_test_demo")
    with pytest.raises(ValueError):
        validate_credential_pair("pk_test_demo", "sk_live_demo")
    with pytest.raises(ValueError):
        validate_credential_pair("wgt_demo1", "sk_live_demo")


def test_origin_lock_and_hosted_checkout_and_merchant_url_validators() -> None:
    assert validate_api_base_url("https://api.paymos.io") == "https://api.paymos.io"
    assert validate_api_base_url("https://api.paymos.io/") == "https://api.paymos.io"

    # Loopback HTTP opt-in supports optional port on canonical loopback hosts ONLY.
    assert validate_api_base_url("http://127.0.0.1", allow_loopback_http=True) == "http://127.0.0.1"
    assert validate_api_base_url("http://127.0.0.1:8080/", allow_loopback_http=True) == "http://127.0.0.1:8080"
    assert validate_api_base_url("http://localhost", allow_loopback_http=True) == "http://localhost"
    assert validate_api_base_url("http://localhost:9000", allow_loopback_http=True) == "http://localhost:9000"
    assert validate_api_base_url("http://[::1]", allow_loopback_http=True) == "http://[::1]"
    assert validate_api_base_url("http://[::1]:8443", allow_loopback_http=True) == "http://[::1]:8443"

    for bad_url, allow_lb in [
        ("http://127.0.0.1:8080", False),
        ("http://127.0.0.1:8080", 1),
        ("http://127.0.0.1:0", True),
        ("http://127.0.0.1:08080", True),
        ("http://127.0.0.1:70000", True),
        ("http://127.0.0.2:8080", True),
        ("http://evil.example.com:8080", True),
        ("https://evil.example.com", False),
        ("https://api.paymos.io/v1", False),
        ("https://user@api.paymos.io", False),
    ]:
        with pytest.raises(ValueError):
            validate_api_base_url(bad_url, allow_loopback_http=allow_lb)  # type: ignore[arg-type]

    assert validate_hosted_checkout_url("https://checkout.paymos.io/invoice/inv_1") == (
        "https://checkout.paymos.io/invoice/inv_1"
    )
    assert validate_hosted_checkout_url("https://pay.paymos.io/i/inv_1") == (
        "https://pay.paymos.io/i/inv_1"
    )
    for bad_checkout in [
        "http://checkout.paymos.io/invoice/inv_1",
        "https://evil.example/invoice/inv_1",
        "https://checkout.paymos.io/invoice/inv_1?next=https://evil.example",
        "https://checkout.paymos.io/invoice/inv_1#frag",
        "https://checkout.paymos.io/invoice/../other",
    ]:
        with pytest.raises(ValueError):
            validate_hosted_checkout_url(bad_checkout)

    assert validate_http_url("https://shop.example.com/ok") == "https://shop.example.com/ok"
    assert validate_http_url("http://127.0.0.1:8000/ok") == "http://127.0.0.1:8000/ok"
    for bad_return in [
        "javascript:alert(1)",
        "data:text/html,hi",
        "https://user:pass@shop.example.com/ok",
        "https://shop.example.com/ok\r\nX-Test: 1",
    ]:
        with pytest.raises(ValueError):
            validate_http_url(bad_return)


def test_signer_route_policy_and_unsigned_time() -> None:
    assert is_unsigned_route("/v1/time") is True
    assert is_unsigned_route("/v1/invoices") is False

    with pytest.raises(ValueError):
        sign_request("pk_test_demo", "sk_test_demo", 1700000000, "GET", "/v1/time")
    with pytest.raises(ValueError):
        sign_request("rk_test_demo", "sk_test_demo", 1700000000, "POST", "/v1/invoices")
    with pytest.raises(ValueError):
        sign_request("pk_live_demo", "sk_live_demo", 1700000000, "POST", "/v1/sandbox/invoices/inv_1/simulate-payment")

    signed = sign_request("pk_test_demo", "sk_test_demo", 1700000000, "POST", "/v1/refunds", body='{"invoice_id":"inv_1"}')
    assert "sk_test_demo" not in repr(signed)
    assert signed.signature not in repr(signed)


def test_ssrf_ip_blocking_ipv4_and_ipv6() -> None:
    assert is_blocked_ssrf_ip("8.8.8.8") is False
    assert is_blocked_ssrf_ip("2606:4700:4700::1111") is False
    assert is_blocked_ssrf_ip("127.0.0.1", allow_loopback=True) is False
    assert is_blocked_ssrf_ip("::1", allow_loopback=True) is False

    for blocked in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "192.88.99.1",
        "224.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::10.0.0.1",
        "64:ff9b:1::1",
        "2002:7f00:0001::1",
        "2001:db8::1",
        "fc00::1",
        "fe80::1",
        "fe80::1%eth0",
        "ff02::1",
    ]:
        assert is_blocked_ssrf_ip(blocked, allow_loopback=False) is True, f"Should block {blocked}"

    # DNS resolver returning cloud metadata IP is blocked before socket connect.
    def _evil_resolver(host: str, port: int):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]

    client = PaymosHttpClient(
        api_key="pk_test_demo",
        api_secret="sk_test_demo",
        dns_resolver=_evil_resolver,
    )
    with pytest.raises(PaymosSSRFError):
        client.get_server_time()


def test_deadline_socket_recv_into_none_tls_safe() -> None:
    """CPython ssl.SSLSocket.recv_into(buf, None) raises TypeError; _DeadlineSocket omits nbytes."""

    class _StrictTlsLikeSocket:
        def __init__(self) -> None:
            self.timeouts: list[float | None] = []
            self.recv_into_args: list[tuple[Any, ...]] = []

        def settimeout(self, value: float | None) -> None:
            self.timeouts.append(value)

        def recv_into(self, buffer: Any, *args: Any) -> int:
            self.recv_into_args.append(args)
            if args and args[0] is None:
                raise TypeError("an integer is required (got type NoneType)")
            mv = memoryview(buffer).cast("B")
            data = b"OK"
            mv[: len(data)] = data
            return len(data)

        def close(self) -> None:
            pass

    raw = _StrictTlsLikeSocket()
    now = 100.0
    ds = _DeadlineSocket(raw, deadline=now + 5.0, monotonic=lambda: now)  # type: ignore[arg-type]
    buf = bytearray(8)
    n = ds.recv_into(buf, None)
    assert n == 2
    assert buf[:2] == b"OK"
    assert raw.recv_into_args == [()]


def test_loopback_http_transport_redirects_gzip_bomb_and_reject_floats() -> None:
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/v1/time":
                body = json.dumps({"server_time": 1700000000}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/v1/invoices/inv_redir":
                self.send_response(302)
                self.send_header("Location", "https://evil.example/")
                self.end_headers()
            elif self.path == "/v1/invoices/inv_bomb":
                payload = gzip.compress(b"A" * 20_000)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            elif self.path == "/v1/invoices/inv_float":
                body = b'{"invoice_id":"inv_float","amount":10.50}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/v1/invoices/inv_slow":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                time.sleep(1.3)
                try:
                    self.wfile.write(b'{"invoice_id":"inv_slow"}')
                except OSError:
                    pass
            else:
                self.send_response(404)
                self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        client = PaymosHttpClient(
            api_key="pk_test_demo",
            api_secret="sk_test_demo",
            base_url=base,
            allow_loopback_http=True,
            timeout_seconds=1.0,
            max_response_bytes=4096,
            max_retries=0,
        )
        assert client.get_server_time() == {"server_time": 1700000000}

        with pytest.raises(PaymosRedirectError):
            client.get_invoice("inv_redir")

        with pytest.raises(PaymosResponseTooLargeError):
            client.get_invoice("inv_bomb")

        # Financial endpoints enforce strict_json_loads(reject_floats=True).
        with pytest.raises(PaymosError):
            client.get_invoice("inv_float")

        # Wall-clock deadline aborts Slowloris response cleanly.
        with pytest.raises(PaymosTimeoutError):
            client.get_invoice("inv_slow")
    finally:
        server.shutdown()
        server.server_close()


def test_http_client_api_error_parses_rfc9457_and_redacts_secrets() -> None:
    def _transport(method, url, headers, body, timeout_seconds, max_response_bytes):
        return HttpResponse(
            status=409,
            body=json.dumps(
                {
                    "type": "about:blank",
                    "title": "Conflict",
                    "status": 409,
                    "detail": "Duplicate order with leaked sk_test_secret1",
                    "code": "conflict",
                    "field": "external_order_id",
                }
            ),
            headers={"Content-Type": "application/problem+json", "Authorization": "HMAC-SHA256 pk_test_demo:abc"},
        )

    client = PaymosHttpClient(
        api_key="pk_test_demo",
        api_secret="sk_test_secret1",
        transport=_transport,
        max_retries=0,
    )
    with pytest.raises(PaymosApiError) as exc_info:
        client.create_invoice({"amount": "10.00", "currency": "USD", "external_order_id": "ord_1"})
    err = exc_info.value
    assert err.status == 409
    assert err.code == "conflict"
    assert err.field == "external_order_id"
    assert "sk_test_secret1" not in str(err)
    assert "authorization" not in err.headers

    with pytest.raises(PaymosConfigurationError):
        PaymosHttpClient(timeout_seconds=0.5)
    with pytest.raises(PaymosConfigurationError):
        PaymosHttpClient(timeout_seconds=61.0)


def test_audit_h4_sensitive_header_stripping_and_m2_prefixed_invoice_id_and_m5_tls_socket_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[H-4] Extended sensitive headers stripped, [M-2] inv_* prefix enforced, [M-5] TLS socket closed on timeout."""
    import payments_paymos.http_client as http_mod

    # [H-4] Strip extended sensitive X-* headers (key/signature/token/secret variants)
    api_key_hdr = "X-Api-" + "Key-Id"

    def _hdr_transport(method, url, headers, body, timeout_seconds, max_response_bytes):
        return HttpResponse(
            status=400,
            body=json.dumps({"title": "Bad", "status": 400, "detail": "Bad request", "code": "bad_request"}),
            headers={
                "Content-Type": "application/problem+json",
                api_key_hdr: "kid_secret",
                "X-Webhook-Signature-256": "sig_secret",
                "X-Auth-Token-V2": "tok_secret",
                "X-Secret-Hash": "hash_secret",
                "X-Request-Id": "req_safe_1",
            },
        )

    client = PaymosHttpClient(
        api_key="pk_test_demo",
        api_secret="sk_test_demo",
        transport=_hdr_transport,
        max_retries=0,
    )
    with pytest.raises(PaymosApiError) as exc_info:
        client.get_invoice("inv_hdr_1")
    hdrs = exc_info.value.headers
    assert api_key_hdr.lower() not in hdrs
    assert "x-webhook-signature-256" not in hdrs
    assert "x-auth-token-v2" not in hdrs
    assert "x-secret-hash" not in hdrs
    assert hdrs.get("x-request-id") == "req_safe_1"

    # [M-2] get_invoice and cancel_invoice reject non-inv_* IDs
    for bad_id in ("raw_123", "ord_123", "prj_123", "inv_"):
        with pytest.raises(PaymosConfigurationError):
            client.get_invoice(bad_id)
        with pytest.raises(PaymosConfigurationError):
            client.cancel_invoice(bad_id, reason="Cancel")

    # [M-5] TLS-wrapped socket is closed if post-wrap deadline check raises PaymosTimeoutError
    class _FakeRawSock:
        def __init__(self) -> None:
            self.closed = False

        def settimeout(self, t: float | None) -> None:
            pass

        def connect(self, addr: Any) -> None:
            pass

        def close(self) -> None:
            self.closed = True

    class _FakeWrappedSock:
        def __init__(self) -> None:
            self.closed = False

        def settimeout(self, t: float | None) -> None:
            pass

        def close(self) -> None:
            self.closed = True

    fake_raw = _FakeRawSock()
    fake_wrapped = _FakeWrappedSock()

    class _FakeSSLContext:
        def wrap_socket(self, sock: Any, server_hostname: str | None = None) -> _FakeWrappedSock:
            return fake_wrapped

    # Monotonic returns 10.0 before connect & before wrap, then 20.0 after wrap (past deadline 15.0)
    ticks = iter([10.0, 10.0, 20.0])
    monkeypatch.setattr(http_mod.socket, "socket", lambda *args, **kwargs: fake_raw)
    with pytest.raises(PaymosTimeoutError):
        http_mod._connect_pinned_socket(
            scheme="https",
            host="api.paymos.io",
            pinned_addrs=[(socket.AF_INET, socket.SOCK_STREAM, 6, ("8.8.8.8", 443))],
            ssl_context=_FakeSSLContext(),  # type: ignore[arg-type]
            deadline=15.0,
            monotonic=lambda: next(ticks),
        )
    assert fake_wrapped.closed is True
