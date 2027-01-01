"""End-to-end tests with real ``django-payments`` (BasePayment, PAYMENT_VARIANTS, SQLite, RequestFactory, URLs)."""

from __future__ import annotations

from decimal import Decimal
import json
from typing import Any

from django.core.exceptions import ImproperlyConfigured
from django.test import Client, RequestFactory
import pytest
from payments import PaymentError, PaymentStatus, PurchasedItem, RedirectNeeded
from payments.core import PROVIDER_CACHE, provider_factory
from payments.signals import status_changed

from payments_paymos import (
    PAYMOS_WWW_AUTHENTICATE,
    PROBLEM_CONTENT_TYPE,
    HttpResponse as PaymosHttpResponse,
    PaymosProvider,
    build_webhook_signature_header,
)
from tests.testapp.models import Payment

NOW = 1_700_000_000
PRIMARY_SECRET = "whsec_primary"
SECONDARY_SECRET = "whsec_rotated"
CANCELLED_STATUS = getattr(PaymentStatus, "CANCELLED", PaymentStatus.REJECTED)


def _make_provider(
    *,
    api_key: str = "pk_test_demo",
    api_secret: str = "sk_test_secret",
    webhook_secret: str = PRIMARY_SECRET,
    secondary_webhook_secret: str | None = SECONDARY_SECRET,
    project_id: str | None = "prj_demo1",
    transport: Any = None,
    clock: Any = None,
    **extra_kwargs: Any,
) -> PaymosProvider:
    return PaymosProvider(
        api_key=api_key,
        api_secret=api_secret,
        webhook_secret=webhook_secret,
        secondary_webhook_secret=secondary_webhook_secret,
        project_id=project_id,
        transport=transport,
        clock=clock or (lambda: NOW),
        **extra_kwargs,
    )


def _signed_post_request(
    rf: RequestFactory,
    path: str,
    payload: dict[str, Any],
    *,
    secret: str = PRIMARY_SECRET,
    timestamp: int = NOW,
    extra_headers: dict[str, str] | None = None,
    content_type: str = "application/json; charset=utf-8",
):
    raw_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig_hdr = build_webhook_signature_header(secret, timestamp, raw_bytes)
    headers: dict[str, str] = {"HTTP_X_WEBHOOK_SIGNATURE": sig_hdr}
    if extra_headers:
        headers.update(extra_headers)
    return rf.post(path, data=raw_bytes, content_type=content_type, **headers)


def test_provider_configuration_validation_and_redacted_repr() -> None:
    provider = provider_factory("paymos")
    assert isinstance(provider, PaymosProvider)
    assert provider.is_sandbox is True
    assert provider.base_url == "https://api.paymos.io"
    assert "pk_test_demo" not in repr(provider)
    assert "sk_test_secret" not in repr(provider)
    assert PRIMARY_SECRET not in repr(provider)
    assert SECONDARY_SECRET not in repr(provider)

    # Reject Payout keys, secrets, widget keys, rs_*, live/test mismatches, capture=False/non-bool.
    for bad_kwargs in [
        {"api_key": "rk_test_demo", "api_secret": "sk_test_secret"},
        {"api_key": "sk_test_demo", "api_secret": "sk_test_secret"},
        {"api_key": "whsec_demo", "api_secret": "sk_test_secret"},
        {"api_key": "wgt_demo", "api_secret": "sk_test_secret"},
        {"api_key": "pk_test_demo", "api_secret": "rs_test_secret"},
        {"api_key": "pk_live_demo", "api_secret": "sk_test_secret"},
        {"api_key": "pk_test_demo", "api_secret": "sk_live_secret"},
        {"webhook_secret": "not_whsec"},
        {"secondary_webhook_secret": "not_whsec"},
        {"capture": False},
        {"timeout_seconds": 0.5},
        {"timeout_seconds": 61.0},
        {"tolerance_seconds": -1},
        {"tolerance_seconds": 86_401},
        {"base_url": "http://127.0.0.1:8000", "allow_loopback_http": False},
        {"base_url": "http://127.0.0.1:8000", "allow_loopback_http": 1},
        {"default_pay_currency": "BTC"},
        {"default_network": "BITCOIN"},
        {"customer_fee_percent": 101},
        {"project_id": "inv_wrong_prefix"},
    ]:
        kwargs: dict[str, Any] = {
            "api_key": "pk_test_demo",
            "api_secret": "sk_test_secret",
            "webhook_secret": PRIMARY_SECRET,
        }
        kwargs.update(bad_kwargs)
        with pytest.raises((ImproperlyConfigured, ValueError)):
            PaymosProvider(**kwargs)

    with pytest.raises(ValueError):
        PaymosProvider(
            api_key="pk_test_demo",
            api_secret="sk_test_secret",
            webhook_secret=PRIMARY_SECRET,
            capture=1,  # type: ignore[arg-type]
        )


def test_get_form_creates_signed_invoice_and_raises_redirect_needed() -> None:
    captured_requests: list[dict[str, Any]] = []

    def _transport(method, url, headers, body, timeout_seconds, max_response_bytes):
        captured_requests.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers),
                "body": json.loads(body.decode("utf-8")) if body else None,
            }
        )
        return PaymosHttpResponse(
            status=201,
            body=json.dumps(
                {
                    "invoice_id": "inv_checkout_1",
                    "project_id": "prj_demo1",
                    "status": "awaiting_client",
                    "is_final": False,
                    "is_test": True,
                    "payment_url": "https://checkout.paymos.io/invoice/inv_checkout_1",
                }
            ),
            headers={"Content-Type": "application/json"},
        )

    PROVIDER_CACHE["paymos"] = _make_provider(transport=_transport)
    payment = Payment.objects.create(
        variant="paymos",
        description="Pro Plan",
        total=Decimal("49.90"),
        currency="USD",
        billing_email="buyer@example.com",
    )
    payment._test_items = [
        PurchasedItem(
            name="Studio Pro",
            quantity=2,
            price=Decimal("24.95"),
            currency="USD",
            sku="PRO-1M",
        )
    ]

    with pytest.raises(RedirectNeeded) as redirect_exc:
        payment.get_form()

    assert str(redirect_exc.value) == "https://checkout.paymos.io/invoice/inv_checkout_1"
    payment.refresh_from_db()
    assert payment.transaction_id == "inv_checkout_1"
    assert payment.status == PaymentStatus.WAITING
    assert payment.attrs.paymos_invoice_id == "inv_checkout_1"
    assert payment.attrs.paymos_checkout_url == "https://checkout.paymos.io/invoice/inv_checkout_1"
    assert payment.attrs.paymos_environment == "sandbox"

    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req["method"] == "POST"
    assert req["url"] == "https://api.paymos.io/v1/invoices"
    assert req["headers"]["Authorization"].startswith("HMAC-SHA256 pk_test_demo:")
    assert req["headers"]["X-Request-Timestamp"] == str(NOW)
    assert req["body"] == {
        "amount": "49.90",
        "currency": "USD",
        "external_order_id": payment.token,
        "project_id": "prj_demo1",
        "client_id": "buyer@example.com",
        "products": [
            {
                "title": "Studio Pro",
                "quantity": 2,
                "unit_amount": "24.95",
                "description": "SKU: PRO-1M",
            }
        ],
    }


def test_get_form_supports_jpy_kwd_xaut_and_rejects_bad_currency_amount_and_spoofed_urls() -> None:
    def _ok_transport(method, url, headers, body, timeout_seconds, max_response_bytes):
        sent = json.loads(body.decode("utf-8"))
        inv_id = f"inv_{sent['currency'].lower()}"
        return PaymosHttpResponse(
            status=201,
            body=json.dumps(
                {
                    "invoice_id": inv_id,
                    "status": "awaiting_client",
                    "is_test": True,
                    "payment_url": f"https://pay.paymos.io/i/{inv_id}",
                }
            ),
            headers={"Content-Type": "application/json"},
        )

    provider = _make_provider(transport=_ok_transport)
    for cur, total in [("JPY", Decimal("1500")), ("KWD", Decimal("3.250")), ("XAUT", Decimal("0.050000"))]:
        p = Payment.objects.create(variant="paymos", total=total, currency=cur)
        with pytest.raises(RedirectNeeded) as exc:
            provider.get_form(p)
        assert str(exc.value) == f"https://pay.paymos.io/i/inv_{cur.lower()}"

    # Unsupported currency -> PaymentError
    bad_cur_p = Payment.objects.create(variant="paymos", total=Decimal("10.00"), currency="BTC")
    with pytest.raises(PaymentError):
        provider.get_form(bad_cur_p)

    # Non-positive total -> PaymentError
    zero_p = Payment.objects.create(variant="paymos", total=Decimal("0.00"), currency="USD")
    with pytest.raises(PaymentError):
        provider.get_form(zero_p)

    # Disallowed javascript: return URL -> PaymentError
    bad_ret_p = Payment.objects.create(variant="paymos", total=Decimal("10.00"), currency="USD")
    bad_ret_p._custom_success_url = "javascript:alert(1)"
    with pytest.raises(PaymentError):
        provider.get_form(bad_ret_p)

    # Untrusted hosted checkout URL -> PaymentError
    def _evil_checkout_transport(method, url, headers, body, timeout_seconds, max_response_bytes):
        return PaymosHttpResponse(
            status=201,
            body=json.dumps(
                {
                    "invoice_id": "inv_evil_1",
                    "status": "awaiting_client",
                    "is_test": True,
                    "payment_url": "https://evil.example/invoice/inv_evil_1",
                }
            ),
            headers={"Content-Type": "application/json"},
        )

    evil_provider = _make_provider(transport=_evil_checkout_transport)
    p2 = Payment.objects.create(variant="paymos", total=Decimal("10.00"), currency="USD")
    with pytest.raises(PaymentError):
        evil_provider.get_form(p2)

    # Mismatched invoice_id inside checkout URL -> PaymentError
    def _mismatch_url_transport(method, url, headers, body, timeout_seconds, max_response_bytes):
        return PaymosHttpResponse(
            status=201,
            body=json.dumps(
                {
                    "invoice_id": "inv_real_1",
                    "status": "awaiting_client",
                    "is_test": True,
                    "payment_url": "https://checkout.paymos.io/invoice/inv_other_2",
                }
            ),
            headers={"Content-Type": "application/json"},
        )

    mm_provider = _make_provider(transport=_mismatch_url_transport)
    p3 = Payment.objects.create(variant="paymos", total=Decimal("10.00"), currency="USD")
    with pytest.raises(PaymentError):
        mm_provider.get_form(p3)


def test_process_data_paid_dual_secret_rotation_idempotency_and_monotonic_no_downgrade() -> None:
    rf = RequestFactory()
    provider = _make_provider()
    payment = Payment.objects.create(
        variant="paymos",
        total=Decimal("25.00"),
        currency="USD",
        transaction_id="inv_e2e_1",
        status=PaymentStatus.WAITING,
    )

    signals_seen: list[str] = []

    def _on_status_change(sender, instance, **kwargs):
        signals_seen.append(instance.status)

    status_changed.connect(_on_status_change)
    try:
        # 1. Confirming event stays WAITING
        req_conf = _signed_post_request(
            rf,
            f"/payments/process/{payment.token}/",
            {
                "event_id": "evt_conf_1",
                "event_type": "invoice.confirming",
                "version": 1,
                "occurred_at": NOW,
                "data": {"invoice_id": "inv_e2e_1", "status": "confirming", "is_test": True},
            },
        )
        r_conf = provider.process_data(payment, req_conf)
        assert r_conf.status_code == 200
        payment.refresh_from_db()
        assert payment.status == PaymentStatus.WAITING

        # 2. invoice.paid signed with SECONDARY (rotated) webhook secret -> CONFIRMED!
        req_paid = _signed_post_request(
            rf,
            f"/payments/process/{payment.token}/",
            {
                "event_id": "evt_paid_1",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "invoice_id": "inv_e2e_1",
                    "status": "paid",
                    "is_test": True,
                    "order": {"external_id": payment.token, "amount": "25.00", "currency": "USD"},
                    "payment": {"network": "TRC20", "currency": "USDT", "expected": "25.00", "paid": "25.00"},
                },
            },
            secret=SECONDARY_SECRET,
        )
        r_paid = provider.process_data(payment, req_paid)
        assert r_paid.status_code == 200
        body_paid = json.loads(r_paid.content.decode("utf-8"))
        assert body_paid["received"] is True
        assert body_paid["applied"] is True
        payment.refresh_from_db()
        assert payment.status == PaymentStatus.CONFIRMED
        assert payment.captured_amount == Decimal("25.00")
        assert payment.attrs.paymos_matched_secret_slot == "secondary"
        assert signals_seen == [PaymentStatus.CONFIRMED]

        # 3. Duplicate event_id is idempotent (no second signal)
        r_dup = provider.process_data(payment, req_paid)
        assert r_dup.status_code == 200
        assert json.loads(r_dup.content.decode("utf-8"))["duplicate"] is True
        assert signals_seen == [PaymentStatus.CONFIRMED]

        # 4. Monotonic no-downgrade: invoice.expired / invoice.cancelled / invoice.confirming NEVER downgrade CONFIRMED!
        for stale_event, stale_status in [
            ("invoice.expired", "expired"),
            ("invoice.cancelled", "cancelled"),
            ("invoice.underpaid", "underpaid"),
            ("invoice.confirming", "confirming"),
        ]:
            req_stale = _signed_post_request(
                rf,
                f"/payments/process/{payment.token}/",
                {
                    "event_id": f"evt_stale_{stale_status}",
                    "event_type": stale_event,
                    "version": 1,
                    "occurred_at": NOW,
                    "data": {"invoice_id": "inv_e2e_1", "status": stale_status, "is_test": True},
                },
            )
            r_stale = provider.process_data(payment, req_stale)
            assert r_stale.status_code == 200
            assert json.loads(r_stale.content.decode("utf-8"))["applied"] is False
            payment.refresh_from_db()
            assert payment.status == PaymentStatus.CONFIRMED
            assert payment.captured_amount == Decimal("25.00")

        # 5. Overpayment refund leaves order CONFIRMED (additive audit note)
        req_over_ref = _signed_post_request(
            rf,
            f"/payments/process/{payment.token}/",
            {
                "event_id": "evt_over_ref_1",
                "event_type": "withdrawal.completed",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "withdrawal_id": "wdr_over_1",
                    "invoice_id": "inv_e2e_1",
                    "type": "refund",
                    "mode": "overpayment",
                    "status": "completed",
                    "is_test": True,
                    "amount": "2.00",
                    "currency": "USDT",
                },
            },
        )
        r_over_ref = provider.process_data(payment, req_over_ref)
        assert r_over_ref.status_code == 200
        payment.refresh_from_db()
        assert payment.status == PaymentStatus.CONFIRMED

        # 6. Full refund (withdrawal.completed type="refund" mode="full") -> REFUNDED!
        req_full_ref = _signed_post_request(
            rf,
            f"/payments/process/{payment.token}/",
            {
                "event_id": "evt_full_ref_1",
                "event_type": "withdrawal.completed",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "withdrawal_id": "wdr_full_1",
                    "invoice_id": "inv_e2e_1",
                    "type": "refund",
                    "mode": "full",
                    "status": "completed",
                    "is_test": True,
                    "amount": "25.00",
                    "currency": "USDT",
                },
            },
        )
        r_full_ref = provider.process_data(payment, req_full_ref)
        assert r_full_ref.status_code == 200
        payment.refresh_from_db()
        assert payment.status == PaymentStatus.REFUNDED
        assert payment.captured_amount == Decimal("0.00")

        # 7. Monotonic no-downgrade: invoice.paid NEVER reverts REFUNDED back to CONFIRMED!
        req_re_paid = _signed_post_request(
            rf,
            f"/payments/process/{payment.token}/",
            {
                "event_id": "evt_paid_after_refund",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": NOW,
                "data": {"invoice_id": "inv_e2e_1", "status": "paid", "is_test": True},
            },
        )
        r_re_paid = provider.process_data(payment, req_re_paid)
        assert r_re_paid.status_code == 200
        assert json.loads(r_re_paid.content.decode("utf-8"))["applied"] is False
        payment.refresh_from_db()
        assert payment.status == PaymentStatus.REFUNDED
    finally:
        status_changed.disconnect(_on_status_change)


def test_process_data_cross_invoice_spoof_env_mismatch_and_rfc9457_errors() -> None:
    rf = RequestFactory()
    provider = _make_provider()  # Sandbox pk_test_demo
    payment = Payment.objects.create(
        variant="paymos",
        total=Decimal("30.00"),
        currency="USD",
        transaction_id="inv_bound_1",
        status=PaymentStatus.WAITING,
    )

    # Cross-invoice spoofing -> 400 RFC 9457 invoice_mismatch
    req_spoof = _signed_post_request(
        rf,
        f"/payments/process/{payment.token}/",
        {
            "event_id": "evt_spoof_1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": NOW,
            "data": {"invoice_id": "inv_other_999", "status": "paid", "is_test": True},
        },
    )
    r_spoof = provider.process_data(payment, req_spoof)
    assert r_spoof.status_code == 400
    assert r_spoof["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert r_spoof["X-Content-Type-Options"] == "nosniff"
    assert r_spoof["Cache-Control"] == "no-store"
    assert json.loads(r_spoof.content.decode("utf-8"))["code"] == "invoice_mismatch"
    payment.refresh_from_db()
    assert payment.status == PaymentStatus.WAITING

    # Cross-environment replay (live event is_test=False hitting Sandbox pk_test_demo) -> 409 RFC 9457
    req_env = _signed_post_request(
        rf,
        f"/payments/process/{payment.token}/",
        {
            "event_id": "evt_env_1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": NOW,
            "data": {"invoice_id": "inv_bound_1", "status": "paid", "is_test": False},
        },
    )
    r_env = provider.process_data(payment, req_env)
    assert r_env.status_code == 409
    assert r_env["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert json.loads(r_env.content.decode("utf-8"))["code"] == "environment_mismatch"
    payment.refresh_from_db()
    assert payment.status == PaymentStatus.WAITING

    # Non-POST method -> 405 + Allow: POST RFC 9457
    req_get = rf.get(f"/payments/process/{payment.token}/")
    r_get = provider.process_data(payment, req_get)
    assert r_get.status_code == 405
    assert r_get["Allow"] == "POST"
    assert r_get["Content-Type"] == PROBLEM_CONTENT_TYPE

    # Bad signature -> 401 + WWW-Authenticate RFC 9457
    req_bad_sig = _signed_post_request(
        rf,
        f"/payments/process/{payment.token}/",
        {
            "event_id": "evt_bad_sig",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": NOW,
            "data": {"invoice_id": "inv_bound_1", "status": "paid", "is_test": True},
        },
        secret="whsec_wrong",
    )
    r_bad_sig = provider.process_data(payment, req_bad_sig)
    assert r_bad_sig.status_code == 401
    assert r_bad_sig["WWW-Authenticate"] == PAYMOS_WWW_AUTHENTICATE
    assert r_bad_sig["Content-Type"] == PROBLEM_CONTENT_TYPE

    # Oversized body -> 413 RFC 9457
    small_provider = _make_provider(max_body_bytes=64)
    req_big = _signed_post_request(
        rf,
        f"/payments/process/{payment.token}/",
        {
            "event_id": "evt_big",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": NOW,
            "data": {"invoice_id": "inv_bound_1", "status": "paid", "is_test": True, "pad": "x" * 200},
        },
    )
    r_big = small_provider.process_data(payment, req_big)
    assert r_big.status_code == 413
    assert r_big["Content-Type"] == PROBLEM_CONTENT_TYPE


def test_paid_late_preserves_terminal_status_and_records_paid_late_at() -> None:
    rf = RequestFactory()
    provider = _make_provider()
    payment = Payment.objects.create(
        variant="paymos",
        total=Decimal("40.00"),
        currency="USD",
        transaction_id="inv_late_1",
        status=PaymentStatus.WAITING,
    )

    # First expire the invoice -> REJECTED
    req_exp = _signed_post_request(
        rf,
        f"/payments/process/{payment.token}/",
        {
            "event_id": "evt_exp_1",
            "event_type": "invoice.expired",
            "version": 1,
            "occurred_at": NOW,
            "data": {"invoice_id": "inv_late_1", "status": "expired", "is_final": True, "is_test": True},
        },
    )
    assert provider.process_data(payment, req_exp).status_code == 200
    payment.refresh_from_db()
    assert payment.status == PaymentStatus.REJECTED

    # Late funds arrive -> additive audit metadata ONLY; NEVER un-expires terminal REJECTED!
    req_late = _signed_post_request(
        rf,
        f"/payments/process/{payment.token}/",
        {
            "event_id": "evt_late_1",
            "event_type": "invoice.paid_late",
            "version": 1,
            "occurred_at": NOW,
            "data": {
                "invoice_id": "inv_late_1",
                "status": "expired",
                "is_final": True,
                "is_test": True,
                "paid_late_at": NOW,
            },
        },
    )
    r_late = provider.process_data(payment, req_late)
    assert r_late.status_code == 200
    payment.refresh_from_db()
    assert payment.status == PaymentStatus.REJECTED
    assert payment.attrs.paymos_paid_late is True
    assert payment.attrs.paymos_paid_late_at == NOW
    assert len(payment.attrs.paymos_audit_notes) == 1

    # Invalid non-terminal status on invoice.paid_late -> 400 RFC 9457
    req_bad_late = _signed_post_request(
        rf,
        f"/payments/process/{payment.token}/",
        {
            "event_id": "evt_late_bad",
            "event_type": "invoice.paid_late",
            "version": 1,
            "occurred_at": NOW,
            "data": {"invoice_id": "inv_late_1", "status": "paid", "is_test": True, "paid_late_at": NOW},
        },
    )
    assert provider.process_data(payment, req_bad_late).status_code == 400


def test_refund_cancel_release_capture_and_django_static_callback_url() -> None:
    calls: list[tuple[str, str, dict[str, Any] | None]] = []

    def _transport(method, url, headers, body, timeout_seconds, max_response_bytes):
        parsed_body = json.loads(body.decode("utf-8")) if body else None
        calls.append((method, url, parsed_body))
        if url.endswith("/v1/refunds"):
            return PaymosHttpResponse(
                status=201,
                body=json.dumps(
                    {
                        "withdrawal_id": "wdr_ref_1",
                        "invoice_id": parsed_body["invoice_id"],
                        "mode": parsed_body["mode"],
                        "amount": "50.00",
                        "currency": "USD",
                        "network": "TRC20",
                        "status": "created",
                        "type": "refund",
                        "project_id": "prj_demo1",
                        "first_sender": "TTestAddress1",
                        "created_at": NOW,
                    }
                ),
                headers={"Content-Type": "application/json"},
            )
        if url.endswith("/cancel"):
            return PaymosHttpResponse(
                status=200,
                body=json.dumps({"invoice_id": "inv_cancel_1", "status": "cancelled", "is_final": True}),
                headers={"Content-Type": "application/json"},
            )
        raise AssertionError(f"Unexpected URL: {url}")

    provider = _make_provider(transport=_transport)
    PROVIDER_CACHE["paymos"] = provider

    # 1. End-to-end static callback URL via Django test Client (/payments/process/paymos/)
    p_static = Payment.objects.create(
        variant="paymos",
        total=Decimal("50.00"),
        currency="USD",
        transaction_id="inv_static_1",
        status=PaymentStatus.WAITING,
    )
    payload = {
        "event_id": "evt_static_paid",
        "event_type": "invoice.paid",
        "version": 1,
        "occurred_at": NOW,
        "data": {"invoice_id": "inv_static_1", "status": "paid", "is_test": True},
    }
    raw_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig_hdr = build_webhook_signature_header(PRIMARY_SECRET, NOW, raw_bytes)

    client = Client()
    resp = client.post(
        "/payments/process/paymos/",
        data=raw_bytes,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig_hdr,
    )
    assert resp.status_code == 200
    p_static.refresh_from_db()
    assert p_static.status == PaymentStatus.CONFIRMED
    assert p_static.captured_amount == Decimal("50.00")

    # 2. Full refund via real BasePayment.refund() -> POST /v1/refunds (NO amount on wire!)
    with pytest.raises(PaymentError):
        provider.refund(p_static, amount=Decimal("10.00"))  # arbitrary partial rejected

    p_static.refund()
    p_static.refresh_from_db()
    assert p_static.status == PaymentStatus.REFUNDED
    assert p_static.captured_amount == Decimal("0.00")
    assert p_static.attrs.paymos_refund_withdrawal_id == "wdr_ref_1"
    method, url, sent_body = calls[0]
    assert method == "POST"
    assert url == "https://api.paymos.io/v1/refunds"
    assert sent_body is not None
    assert sent_body["invoice_id"] == "inv_static_1"
    assert sent_body["mode"] == "full"
    assert "amount" not in sent_body

    # 3. release() on WAITING payment cancels via POST /v1/invoices/{id}/cancel
    p_open = Payment.objects.create(
        variant="paymos",
        total=Decimal("15.00"),
        currency="USD",
        transaction_id="inv_cancel_1",
        status=PaymentStatus.WAITING,
    )
    provider.release(p_open)
    p_open.refresh_from_db()
    assert p_open.status == CANCELLED_STATUS
    assert calls[1][0] == "POST"
    assert calls[1][1] == "https://api.paymos.io/v1/invoices/inv_cancel_1/cancel"
    assert calls[1][2] == {"reason": "Released by merchant"}

    # 4. release() on non-waiting payment & capture() raise clear NotImplementedError
    with pytest.raises(NotImplementedError):
        provider.release(p_static)
    with pytest.raises(NotImplementedError):
        provider.capture(p_static)

    # 5. refund.completed webhook alias transitions CONFIRMED -> REFUNDED
    rf = RequestFactory()
    p_ref_alias = Payment.objects.create(
        variant="paymos",
        total=Decimal("20.00"),
        currency="USD",
        transaction_id="inv_ref_alias_1",
        status=PaymentStatus.CONFIRMED,
        captured_amount=Decimal("20.00"),
    )
    req_ref_alias = _signed_post_request(
        rf,
        f"/payments/process/{p_ref_alias.token}/",
        {
            "event_id": "evt_ref_alias_1",
            "event_type": "refund.completed",
            "version": 1,
            "occurred_at": NOW,
            "data": {"invoice_id": "inv_ref_alias_1", "status": "completed", "is_test": True},
        },
    )
    r_ref_alias = provider.process_data(p_ref_alias, req_ref_alias)
    assert r_ref_alias.status_code == 200
    p_ref_alias.refresh_from_db()
    assert p_ref_alias.status == PaymentStatus.REFUNDED
    assert p_ref_alias.captured_amount == Decimal("0.00")


def test_audit_c1_get_form_rejects_terminal_and_reuses_open_invoice_without_duplicate_api_call() -> None:
    """[C-1] get_form rejects terminal/PREAUTH payments upfront & reuses valid open checkout URL."""
    http_calls: list[str] = []

    def _transport(method, url, headers, body, timeout_seconds, max_response_bytes):
        http_calls.append(url)
        return PaymosHttpResponse(
            status=201,
            body=json.dumps(
                {
                    "invoice_id": "inv_reuse_1",
                    "project_id": "prj_demo1",
                    "status": "awaiting_client",
                    "is_final": False,
                    "is_test": True,
                    "payment_url": "https://checkout.paymos.io/invoice/inv_reuse_1",
                }
            ),
            headers={"Content-Type": "application/json"},
        )

    provider = _make_provider(transport=_transport)
    # Reject terminal and PREAUTH upfront with 0 HTTP calls
    for bad_status in (
        PaymentStatus.CONFIRMED,
        PaymentStatus.REFUNDED,
        PaymentStatus.REJECTED,
        PaymentStatus.ERROR,
        PaymentStatus.PREAUTH,
        CANCELLED_STATUS,
    ):
        p_term = Payment.objects.create(
            variant="paymos",
            total=Decimal("20.00"),
            currency="USD",
            status=bad_status,
            transaction_id="inv_term_1",
        )
        with pytest.raises(PaymentError) as exc_info:
            provider.get_form(p_term)
        assert exc_info.value.code == "invalid_payment_status"
    assert http_calls == []

    # Initial creation calls POST /v1/invoices once and emits status_changed once
    signals_seen: list[str] = []

    def _on_change(sender, instance, **kwargs):
        signals_seen.append(instance.status)

    status_changed.connect(_on_change)
    try:
        p_open = Payment.objects.create(variant="paymos", total=Decimal("20.00"), currency="USD")
        with pytest.raises(RedirectNeeded) as redir1:
            provider.get_form(p_open)
        assert str(redir1.value) == "https://checkout.paymos.io/invoice/inv_reuse_1"
        assert len(http_calls) == 1
        assert signals_seen == [PaymentStatus.WAITING]

        # Repeat get_form() on WAITING payment reuses cached checkout URL with 0 extra API calls / signals
        p_open.refresh_from_db()
        with pytest.raises(RedirectNeeded) as redir2:
            provider.get_form(p_open)
        assert str(redir2.value) == "https://checkout.paymos.io/invoice/inv_reuse_1"
        assert len(http_calls) == 1
        assert signals_seen == [PaymentStatus.WAITING]

        # Mutated amount or currency on already-bound payment fails closed with 0 extra API calls
        p_open.total = Decimal("99.00")
        with pytest.raises(PaymentError) as exc_mut:
            provider.get_form(p_open)
        assert exc_mut.value.code == "invoice_already_exists"
        assert len(http_calls) == 1
    finally:
        status_changed.disconnect(_on_change)


def test_audit_c2_process_data_atomic_rollback_on_signal_failure_allows_retry() -> None:
    """[C-2] Failing status_changed handler rolls back DB status, captured_amount, and dedup list atomically."""
    rf = RequestFactory()
    provider = _make_provider()
    payment = Payment.objects.create(
        variant="paymos",
        total=Decimal("35.00"),
        currency="USD",
        transaction_id="inv_atomic_1",
        status=PaymentStatus.WAITING,
    )
    payload = {
        "event_id": "evt_atomic_paid_1",
        "event_type": "invoice.paid",
        "version": 1,
        "occurred_at": NOW,
        "data": {
            "invoice_id": "inv_atomic_1",
            "status": "paid",
            "is_test": True,
            "order": {"external_id": payment.token, "amount": "35.00", "currency": "USD"},
        },
    }

    def _failing_signal_handler(sender, instance, **kwargs):
        raise RuntimeError("downstream_order_fulfillment_boom")

    status_changed.connect(_failing_signal_handler)
    try:
        req1 = _signed_post_request(rf, f"/payments/process/{payment.token}/", payload)
        with pytest.raises(RuntimeError, match="downstream_order_fulfillment_boom"):
            provider.process_data(payment, req1)
    finally:
        status_changed.disconnect(_failing_signal_handler)

    # DB state and dedup list MUST have rolled back completely!
    payment.refresh_from_db()
    assert payment.status == PaymentStatus.WAITING
    assert payment.captured_amount == Decimal("0.00")
    extra_after_fail = json.loads(payment.extra_data or "{}")
    assert "evt_atomic_paid_1" not in extra_after_fail.get("paymos_processed_events", [])

    # Retrying the exact same webhook now succeeds cleanly!
    req2 = _signed_post_request(rf, f"/payments/process/{payment.token}/", payload)
    resp2 = provider.process_data(payment, req2)
    assert resp2.status_code == 200
    body2 = json.loads(resp2.content.decode("utf-8"))
    assert body2["applied"] is True
    assert body2["duplicate"] is False
    payment.refresh_from_db()
    assert payment.status == PaymentStatus.CONFIRMED
    assert payment.captured_amount == Decimal("35.00")


def test_audit_c3_process_data_rejects_short_amount_wrong_currency_bad_wire_status_and_terminal_promotion() -> None:
    """[C-3] Reject short amount, wrong currency, mismatched data.status, and NEVER promote terminal payments."""
    rf = RequestFactory()
    provider = _make_provider()
    payment = Payment.objects.create(
        variant="paymos",
        total=Decimal("25.00"),
        currency="USD",
        transaction_id="inv_c3_1",
        status=PaymentStatus.WAITING,
    )

    # 1. Short order.amount -> 400 amount_mismatch
    r_short = provider.process_data(
        payment,
        _signed_post_request(
            rf,
            f"/payments/process/{payment.token}/",
            {
                "event_id": "evt_c3_short",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "invoice_id": "inv_c3_1",
                    "status": "paid",
                    "is_test": True,
                    "order": {"amount": "1.00", "currency": "USD"},
                },
            },
        ),
    )
    assert r_short.status_code == 400
    assert json.loads(r_short.content.decode("utf-8"))["code"] == "amount_mismatch"

    # 2. Wrong order.currency -> 400 currency_mismatch
    r_cur = provider.process_data(
        payment,
        _signed_post_request(
            rf,
            f"/payments/process/{payment.token}/",
            {
                "event_id": "evt_c3_cur",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "invoice_id": "inv_c3_1",
                    "status": "paid",
                    "is_test": True,
                    "order": {"amount": "25.00", "currency": "EUR"},
                },
            },
        ),
    )
    assert r_cur.status_code == 400
    assert json.loads(r_cur.content.decode("utf-8"))["code"] == "currency_mismatch"

    # 3. Short crypto payment.paid when order absent and currency matches -> 400 amount_mismatch
    p_usdt = Payment.objects.create(
        variant="paymos",
        total=Decimal("100.00"),
        currency="USDT",
        transaction_id="inv_c3_usdt",
        status=PaymentStatus.WAITING,
    )
    r_usdt_short = provider.process_data(
        p_usdt,
        _signed_post_request(
            rf,
            f"/payments/process/{p_usdt.token}/",
            {
                "event_id": "evt_c3_usdt_short",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "invoice_id": "inv_c3_usdt",
                    "status": "paid",
                    "is_test": True,
                    "payment": {"currency": "USDT", "expected": "100.00", "paid": "10.00"},
                },
            },
        ),
    )
    assert r_usdt_short.status_code == 400
    assert json.loads(r_usdt_short.content.decode("utf-8"))["code"] == "amount_mismatch"

    # 4. Mismatched data.status on invoice.paid -> 400 invalid_payload
    r_bad_status = provider.process_data(
        payment,
        _signed_post_request(
            rf,
            f"/payments/process/{payment.token}/",
            {
                "event_id": "evt_c3_bad_status",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": NOW,
                "data": {"invoice_id": "inv_c3_1", "status": "expired", "is_test": True},
            },
        ),
    )
    assert r_bad_status.status_code == 400
    assert json.loads(r_bad_status.content.decode("utf-8"))["code"] == "invalid_payload"

    # 5. Terminal REJECTED/ERROR/CANCELLED payment is NEVER promoted back to CONFIRMED on invoice.paid
    for term_st in (PaymentStatus.REJECTED, PaymentStatus.ERROR, CANCELLED_STATUS):
        p_term = Payment.objects.create(
            variant="paymos",
            total=Decimal("25.00"),
            currency="USD",
            transaction_id=f"inv_term_{term_st}",
            status=term_st,
        )
        r_prom = provider.process_data(
            p_term,
            _signed_post_request(
                rf,
                f"/payments/process/{p_term.token}/",
                {
                    "event_id": f"evt_prom_{term_st}",
                    "event_type": "invoice.paid",
                    "version": 1,
                    "occurred_at": NOW,
                    "data": {
                        "invoice_id": f"inv_term_{term_st}",
                        "status": "paid",
                        "is_test": True,
                        "order": {"amount": "25.00", "currency": "USD"},
                    },
                },
            ),
        )
        assert r_prom.status_code == 200
        assert json.loads(r_prom.content.decode("utf-8"))["applied"] is False
        p_term.refresh_from_db()
        assert p_term.status == term_st
        assert p_term.captured_amount == Decimal("0.00")
        assert len(p_term.attrs.paymos_audit_notes) == 1


def test_audit_c4_refund_guards_response_validation_and_fiat_jpy_gbp_settlement() -> None:
    """[C-4] Reject unconfirmed/double refund, validate refund response, and cleanly refund JPY/GBP via BasePayment.refund()."""
    http_calls: list[dict[str, Any]] = []
    next_response: dict[str, Any] = {}

    def _transport(method, url, headers, body, timeout_seconds, max_response_bytes):
        parsed = json.loads(body.decode("utf-8"))
        http_calls.append(parsed)
        return PaymosHttpResponse(
            status=201,
            body=json.dumps(next_response),
            headers={"Content-Type": "application/json"},
        )

    provider = _make_provider(transport=_transport)
    PROVIDER_CACHE["paymos"] = provider

    # 1. Reject WAITING / REJECTED / REFUNDED / zero captured upfront with 0 HTTP calls
    for bad_status, cap in [
        (PaymentStatus.WAITING, Decimal("0.00")),
        (PaymentStatus.REJECTED, Decimal("0.00")),
        (PaymentStatus.REFUNDED, Decimal("0.00")),
        (PaymentStatus.CONFIRMED, Decimal("0.00")),
    ]:
        p_bad = Payment.objects.create(
            variant="paymos",
            total=Decimal("50.00"),
            currency="USD",
            transaction_id="inv_c4_bad",
            status=bad_status,
            captured_amount=cap,
        )
        with pytest.raises(PaymentError) as exc_info:
            provider.refund(p_bad)
        assert exc_info.value.code == "invalid_payment_status"
    assert http_calls == []

    # 2. Validate response invoice_id / mode / is_test
    p_chk = Payment.objects.create(
        variant="paymos",
        total=Decimal("50.00"),
        currency="USD",
        transaction_id="inv_c4_chk",
        status=PaymentStatus.CONFIRMED,
        captured_amount=Decimal("50.00"),
    )
    for bad_resp, expected_code in [
        ({"withdrawal_id": "wdr_1", "invoice_id": "inv_wrong", "mode": "full", "is_test": True}, "invalid_gateway_response"),
        ({"withdrawal_id": "wdr_1", "invoice_id": "inv_c4_chk", "mode": "overpayment", "is_test": True}, "invalid_gateway_response"),
        ({"withdrawal_id": "wdr_1", "invoice_id": "inv_c4_chk", "mode": "full", "is_test": False}, "environment_mismatch"),
    ]:
        next_response.clear()
        next_response.update(bad_resp)
        with pytest.raises(PaymentError) as exc_resp:
            provider.refund(p_chk)
        assert exc_resp.value.code == expected_code

    # 3. Fiat 15000 JPY and 100.00 GBP with Paymos returning crypto 100.50 USDT -> zeroes captured_amount & sets REFUNDED!
    for cur, amt in [("JPY", Decimal("15000")), ("GBP", Decimal("100.00"))]:
        p_fiat = Payment.objects.create(
            variant="paymos",
            total=amt,
            currency=cur,
            transaction_id=f"inv_fiat_{cur.lower()}",
            status=PaymentStatus.CONFIRMED,
            captured_amount=amt,
        )
        next_response.clear()
        next_response.update(
            {
                "withdrawal_id": f"wdr_{cur.lower()}",
                "invoice_id": f"inv_fiat_{cur.lower()}",
                "mode": "full",
                "amount": "100.50",
                "currency": "USDT",
                "status": "created",
                "is_test": True,
            }
        )
        p_fiat.refund()
        p_fiat.refresh_from_db()
        assert p_fiat.status == PaymentStatus.REFUNDED
        assert p_fiat.captured_amount == Decimal("0")
        assert p_fiat.attrs.paymos_refund_amount == "100.50"
        assert p_fiat.attrs.paymos_refund_currency == "USDT"


def test_audit_h5_h6_m1_m2_m4_project_id_urls_refund_event_cancel_and_token_lookup() -> None:
    """[H-5] required project_id, [H-6] URL whitespace & separate try, [M-1] refund event guard, [M-2] inv_*, [M-4] token lookup."""
    http_calls: list[str] = []

    def _transport(method, url, headers, body, timeout_seconds, max_response_bytes):
        http_calls.append(url)
        return PaymosHttpResponse(
            status=201,
            body=json.dumps(
                {
                    "invoice_id": "inv_per_pay_1",
                    "project_id": "prj_perpay",
                    "status": "awaiting_client",
                    "is_final": False,
                    "is_test": True,
                    "payment_url": "https://checkout.paymos.io/invoice/inv_per_pay_1",
                }
            ),
            headers={"Content-Type": "application/json"},
        )

    # [H-5] Missing project_id fails fast before network call; per-payment extra["paymos_project_id"] works
    no_proj_provider = _make_provider(project_id=None, transport=_transport)
    p_no_proj = Payment.objects.create(variant="paymos", total=Decimal("10.00"), currency="USD")
    with pytest.raises(PaymentError) as exc_proj:
        no_proj_provider.get_form(p_no_proj)
    assert exc_proj.value.code == "missing_project_id"
    assert http_calls == []

    p_per_proj = Payment.objects.create(
        variant="paymos",
        total=Decimal("10.00"),
        currency="USD",
        extra_data=json.dumps({"paymos_project_id": "prj_perpay"}),
    )
    with pytest.raises(RedirectNeeded) as redir_per:
        no_proj_provider.get_form(p_per_proj)
    assert str(redir_per.value) == "https://checkout.paymos.io/invoice/inv_per_pay_1"
    assert len(http_calls) == 1

    # [H-6] Leading/trailing whitespace or CRLF in merchant URLs rejected; failure URL still validated if success raises NotImplementedError
    provider = _make_provider(transport=_transport)
    p_ws = Payment.objects.create(variant="paymos", total=Decimal("10.00"), currency="USD")
    p_ws._custom_success_url = " https://shop.example.com/ok "
    with pytest.raises(PaymentError) as exc_ws:
        provider.get_form(p_ws)
    assert exc_ws.value.code == "invalid_return_url"

    p_sep = Payment.objects.create(variant="paymos", total=Decimal("10.00"), currency="USD")
    p_sep.get_success_url = lambda: (_ for _ in ()).throw(NotImplementedError())  # type: ignore[method-assign]
    p_sep._custom_failure_url = "javascript:alert(1)"
    with pytest.raises(PaymentError) as exc_sep:
        provider.get_form(p_sep)
    assert exc_sep.value.code == "invalid_return_url"

    # [M-1] withdrawal.completed with type="payout" does NOT refund; status="failed" -> 400; unknown mode -> audit-only
    rf = RequestFactory()
    p_m1 = Payment.objects.create(
        variant="paymos",
        total=Decimal("20.00"),
        currency="USD",
        transaction_id="inv_m1_1",
        status=PaymentStatus.CONFIRMED,
        captured_amount=Decimal("20.00"),
    )
    r_payout = provider.process_data(
        p_m1,
        _signed_post_request(
            rf,
            f"/payments/process/{p_m1.token}/",
            {
                "event_id": "evt_m1_payout",
                "event_type": "withdrawal.completed",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "invoice_id": "inv_m1_1",
                    "type": "payout",
                    "mode": "full",
                    "status": "completed",
                    "is_test": True,
                },
            },
        ),
    )
    assert r_payout.status_code == 200
    assert json.loads(r_payout.content.decode("utf-8"))["applied"] is False
    p_m1.refresh_from_db()
    assert p_m1.status == PaymentStatus.CONFIRMED

    r_bad_ref = provider.process_data(
        p_m1,
        _signed_post_request(
            rf,
            f"/payments/process/{p_m1.token}/",
            {
                "event_id": "evt_m1_bad_status",
                "event_type": "refund.completed",
                "version": 1,
                "occurred_at": NOW,
                "data": {"invoice_id": "inv_m1_1", "mode": "full", "status": "failed", "is_test": True},
            },
        ),
    )
    assert r_bad_ref.status_code == 400

    r_unk_mode = provider.process_data(
        p_m1,
        _signed_post_request(
            rf,
            f"/payments/process/{p_m1.token}/",
            {
                "event_id": "evt_m1_unk_mode",
                "event_type": "withdrawal.completed",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "invoice_id": "inv_m1_1",
                    "type": "refund",
                    "mode": "partial_v2",
                    "status": "completed",
                    "is_test": True,
                },
            },
        ),
    )
    assert r_unk_mode.status_code == 200
    assert json.loads(r_unk_mode.content.decode("utf-8"))["applied"] is False
    p_m1.refresh_from_db()
    assert p_m1.status == PaymentStatus.CONFIRMED

    # [M-2] cancel() enforces inv_* prefix
    p_bad_tx = Payment.objects.create(
        variant="paymos",
        total=Decimal("10.00"),
        currency="USD",
        transaction_id="raw_not_inv",
        status=PaymentStatus.WAITING,
    )
    with pytest.raises(PaymentError) as exc_m2:
        provider.cancel(p_bad_tx)
    assert exc_m2.value.code == "invalid_transaction_id"

    # [M-4] get_token_from_request rejects malformed invoice_id and mismatched external_order_id fallback
    req_bad_inv = _signed_post_request(
        rf,
        "/payments/process/paymos/",
        {
            "event_id": "evt_m4_bad",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": NOW,
            "data": {"invoice_id": "bad_not_inv", "is_test": True},
        },
    )
    with pytest.raises(PaymentError) as exc_m4a:
        provider.get_token_from_request(payment=None, request=req_bad_inv)
    assert exc_m4a.value.code == 400
    assert "malformed" in str(exc_m4a.value).lower()

    p_bound = Payment.objects.create(
        variant="paymos",
        total=Decimal("10.00"),
        currency="USD",
        transaction_id="inv_real_bound",
        status=PaymentStatus.WAITING,
    )
    req_spoof_fallback = _signed_post_request(
        rf,
        "/payments/process/paymos/",
        {
            "event_id": "evt_m4_spoof",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": NOW,
            "data": {
                "invoice_id": "inv_different_99",
                "external_order_id": p_bound.token,
                "is_test": True,
            },
        },
    )
    with pytest.raises(PaymentError) as exc_m4b:
        provider.get_token_from_request(payment=None, request=req_spoof_fallback)
    assert exc_m4b.value.code == 400
    assert "does not match" in str(exc_m4b.value).lower()


def test_audit_r2_c1_real_withdrawal_completed_refund_webhooks_accepted_with_own_external_order_id() -> None:
    """[R2-C-1] Real withdrawal.completed refund webhooks carry the refund's own external_order_id, not payment.token."""
    rf = RequestFactory()
    provider = _make_provider()

    # Case 1: external_order_id="refund-full-<payment.token>" (generated by PaymosProvider.refund())
    p1 = Payment.objects.create(
        variant="paymos",
        total=Decimal("75.00"),
        currency="USD",
        transaction_id="inv_r2_c1_1",
        status=PaymentStatus.CONFIRMED,
        captured_amount=Decimal("75.00"),
    )
    req1 = _signed_post_request(
        rf,
        f"/payments/process/{p1.token}/",
        {
            "event_id": "evt_r2_c1_ref1",
            "event_type": "withdrawal.completed",
            "version": 1,
            "occurred_at": NOW,
            "data": {
                "withdrawal_id": "wdr_r2_c1_1",
                "invoice_id": "inv_r2_c1_1",
                "type": "refund",
                "mode": "full",
                "status": "completed",
                "external_order_id": f"refund-full-{p1.token}",
                "is_test": True,
            },
        },
    )
    assert provider.get_token_from_request(payment=None, request=req1) == p1.token
    resp1 = provider.process_data(p1, req1)
    assert resp1.status_code == 200
    body1 = json.loads(resp1.content.decode("utf-8"))
    assert body1["applied"] is True
    assert body1["payment_status"] == PaymentStatus.REFUNDED
    p1.refresh_from_db()
    assert p1.status == PaymentStatus.REFUNDED
    assert p1.captured_amount == Decimal("0.00")

    # Case 2: exact contract.json shape with external_order_id="refund-order-1"
    p2 = Payment.objects.create(
        variant="paymos",
        total=Decimal("100.00"),
        currency="USD",
        transaction_id="inv_r2_c1_2",
        status=PaymentStatus.CONFIRMED,
        captured_amount=Decimal("100.00"),
    )
    req2 = _signed_post_request(
        rf,
        f"/payments/process/{p2.token}/",
        {
            "event_id": "evt_r2_c1_ref2",
            "event_type": "withdrawal.completed",
            "version": 1,
            "occurred_at": NOW,
            "data": {
                "withdrawal_id": "wdr_r2_c1_2",
                "invoice_id": "inv_r2_c1_2",
                "type": "refund",
                "mode": "full",
                "status": "completed",
                "external_order_id": "refund-order-1",
                "amount": "100.00",
                "currency": "USDT",
                "is_test": True,
            },
        },
    )
    resp2 = provider.process_data(p2, req2)
    assert resp2.status_code == 200
    assert json.loads(resp2.content.decode("utf-8"))["applied"] is True
    p2.refresh_from_db()
    assert p2.status == PaymentStatus.REFUNDED
    assert p2.captured_amount == Decimal("0.00")

    # Case 3: invoice.* events STILL enforce strict external_order_id binding -> 400 order_mismatch
    p3 = Payment.objects.create(
        variant="paymos",
        total=Decimal("40.00"),
        currency="USD",
        transaction_id="inv_r2_c1_3",
        status=PaymentStatus.WAITING,
    )
    req3 = _signed_post_request(
        rf,
        f"/payments/process/{p3.token}/",
        {
            "event_id": "evt_r2_c1_ord_mismatch",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": NOW,
            "data": {
                "invoice_id": "inv_r2_c1_3",
                "status": "paid",
                "external_order_id": "wrong-external-order-id",
                "is_test": True,
                "order": {"amount": "40.00", "currency": "USD"},
            },
        },
    )
    resp3 = provider.process_data(p3, req3)
    assert resp3.status_code == 400
    assert json.loads(resp3.content.decode("utf-8"))["code"] == "order_mismatch"
    p3.refresh_from_db()
    assert p3.status == PaymentStatus.WAITING


def test_audit_r2_m1_settled_amount_and_currency_gaps_closed() -> None:
    """[R2-M-1] Gap A: enforce payment.paid >= payment.expected even when order is valid; Gap B: enforce crypto currency match when order absent."""
    rf = RequestFactory()
    provider = _make_provider()

    # Gap A: valid order (25.00 USD) + short crypto payment (expected 25.00, paid/paid_amount/received 1.00) -> 400 amount_mismatch
    p_fiat = Payment.objects.create(
        variant="paymos",
        total=Decimal("25.00"),
        currency="USD",
        transaction_id="inv_r2_m1_a",
        status=PaymentStatus.WAITING,
    )
    for idx, paid_key in enumerate(("paid", "paid_amount", "received")):
        resp = provider.process_data(
            p_fiat,
            _signed_post_request(
                rf,
                f"/payments/process/{p_fiat.token}/",
                {
                    "event_id": f"evt_r2_m1_a_{idx}",
                    "event_type": "invoice.paid",
                    "version": 1,
                    "occurred_at": NOW,
                    "data": {
                        "invoice_id": "inv_r2_m1_a",
                        "status": "paid",
                        "is_test": True,
                        "order": {"amount": "25.00", "currency": "USD"},
                        "payment": {"currency": "USDT", "expected": "25.00", paid_key: "1.00"},
                    },
                },
            ),
        )
        assert resp.status_code == 400, f"Expected 400 for short {paid_key}, got {resp.status_code}"
        assert json.loads(resp.content.decode("utf-8"))["code"] == "amount_mismatch"
    p_fiat.refresh_from_db()
    assert p_fiat.status == PaymentStatus.WAITING

    # Gap B: crypto/gold invoice (0.050000 XAUT) with order absent and payment.currency="USDT" -> 400 currency_mismatch
    from payments_paymos.catalog import GOLD_BACKED_ASSETS

    gold_cur = GOLD_BACKED_ASSETS[0]
    p_gold = Payment.objects.create(
        variant="paymos",
        total=Decimal("0.050000"),
        currency=gold_cur,
        transaction_id="inv_r2_m1_b",
        status=PaymentStatus.WAITING,
    )
    resp_gold = provider.process_data(
        p_gold,
        _signed_post_request(
            rf,
            f"/payments/process/{p_gold.token}/",
            {
                "event_id": "evt_r2_m1_b_cur",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "invoice_id": "inv_r2_m1_b",
                    "status": "paid",
                    "is_test": True,
                    "payment": {"currency": "USDT", "expected": "0.050000", "paid": "0.050000"},
                },
            },
        ),
    )
    assert resp_gold.status_code == 400
    assert json.loads(resp_gold.content.decode("utf-8"))["code"] == "currency_mismatch"
    p_gold.refresh_from_db()
    assert p_gold.status == PaymentStatus.WAITING

    # Missing payment.currency on a crypto invoice with order absent -> also 400 currency_mismatch
    resp_gold_missing = provider.process_data(
        p_gold,
        _signed_post_request(
            rf,
            f"/payments/process/{p_gold.token}/",
            {
                "event_id": "evt_r2_m1_b_missing",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "invoice_id": "inv_r2_m1_b",
                    "status": "paid",
                    "is_test": True,
                    "payment": {"expected": "0.050000", "paid": "0.050000"},
                },
            },
        ),
    )
    assert resp_gold_missing.status_code == 400
    assert json.loads(resp_gold_missing.content.decode("utf-8"))["code"] == "currency_mismatch"


def test_audit_r2_m2_get_form_rejects_non_boolean_is_test() -> None:
    """[R2-M-2] get_form() fails closed when gateway response carries non-boolean is_test."""
    for bad_is_test in ("false", "true", 0, 1, "yes"):
        def _transport(method, url, headers, body, timeout_seconds, max_response_bytes, val=bad_is_test):
            return PaymosHttpResponse(
                status=201,
                body=json.dumps(
                    {
                        "invoice_id": "inv_r2_m2_1",
                        "project_id": "prj_demo",
                        "status": "awaiting_client",
                        "is_final": False,
                        "is_test": val,
                        "payment_url": "https://checkout.paymos.io/invoice/inv_r2_m2_1",
                    }
                ),
                headers={"Content-Type": "application/json"},
            )

        provider = _make_provider(transport=_transport)
        payment = Payment.objects.create(variant="paymos", total=Decimal("12.00"), currency="USD")
        with pytest.raises(PaymentError) as exc_info:
            provider.get_form(payment)
        assert exc_info.value.code == "environment_mismatch"
        payment.refresh_from_db()
        assert payment.transaction_id == ""


def test_d8_02_underpayment_tolerance_accepted_on_invoice_paid_and_strict_on_paid_over() -> None:
    """[D8-02] Accept tolerance-settled invoice.paid (0-2%, default 0.1%) while enforcing strict order.amount/expected and strict paid_over."""
    rf = RequestFactory()
    provider = _make_provider()

    # 1. Fiat order (100.00 USD) settled with 0.1% default tolerance (paid=99.90 vs expected=100.00 USDT) -> 200 CONFIRMED
    p_tol_01 = Payment.objects.create(
        variant="paymos",
        total=Decimal("100.00"),
        currency="USD",
        transaction_id="inv_d802_tol01",
        status=PaymentStatus.WAITING,
    )
    resp_01 = provider.process_data(
        p_tol_01,
        _signed_post_request(
            rf,
            f"/payments/process/{p_tol_01.token}/",
            {
                "event_id": "evt_d802_tol01",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "invoice_id": "inv_d802_tol01",
                    "status": "paid",
                    "is_test": True,
                    "order": {"amount": "100.00", "currency": "USD"},
                    "payment": {"currency": "USDT", "expected": "100.00", "paid": "99.90"},
                },
            },
        ),
    )
    assert resp_01.status_code == 200
    p_tol_01.refresh_from_db()
    assert p_tol_01.status == PaymentStatus.CONFIRMED
    assert p_tol_01.captured_amount == Decimal("100.00")

    # 2. Crypto invoice without order object settled within 2% tolerance (expected=100.00, paid=98.00) -> 200 CONFIRMED
    p_tol_2 = Payment.objects.create(
        variant="paymos",
        total=Decimal("100.00"),
        currency="USDT",
        transaction_id="inv_d802_tol2",
        status=PaymentStatus.WAITING,
    )
    resp_2 = provider.process_data(
        p_tol_2,
        _signed_post_request(
            rf,
            f"/payments/process/{p_tol_2.token}/",
            {
                "event_id": "evt_d802_tol2",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "invoice_id": "inv_d802_tol2",
                    "status": "paid",
                    "is_test": True,
                    "payment": {"currency": "USDT", "expected": "100.00", "paid": "98.00"},
                },
            },
        ),
    )
    assert resp_2.status_code == 200
    p_tol_2.refresh_from_db()
    assert p_tol_2.status == PaymentStatus.CONFIRMED

    # 3. Beyond 2% max Paymos tolerance (paid=97.99 vs expected=100.00) -> 400 amount_mismatch
    p_over_tol = Payment.objects.create(
        variant="paymos",
        total=Decimal("100.00"),
        currency="USD",
        transaction_id="inv_d802_short",
        status=PaymentStatus.WAITING,
    )
    resp_short = provider.process_data(
        p_over_tol,
        _signed_post_request(
            rf,
            f"/payments/process/{p_over_tol.token}/",
            {
                "event_id": "evt_d802_short",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "invoice_id": "inv_d802_short",
                    "status": "paid",
                    "is_test": True,
                    "order": {"amount": "100.00", "currency": "USD"},
                    "payment": {"currency": "USDT", "expected": "100.00", "paid": "97.99"},
                },
            },
        ),
    )
    assert resp_short.status_code == 400
    assert json.loads(resp_short.content.decode("utf-8"))["code"] == "amount_mismatch"

    # 4. Strict payment.expected >= payment.total when order absent (expected=99.90 < 100.00) -> 400 amount_mismatch
    p_exp_short = Payment.objects.create(
        variant="paymos",
        total=Decimal("100.00"),
        currency="USDT",
        transaction_id="inv_d802_expshort",
        status=PaymentStatus.WAITING,
    )
    resp_exp_short = provider.process_data(
        p_exp_short,
        _signed_post_request(
            rf,
            f"/payments/process/{p_exp_short.token}/",
            {
                "event_id": "evt_d802_expshort",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "invoice_id": "inv_d802_expshort",
                    "status": "paid",
                    "is_test": True,
                    "payment": {"currency": "USDT", "expected": "99.90", "paid": "99.90"},
                },
            },
        ),
    )
    assert resp_exp_short.status_code == 400
    assert json.loads(resp_exp_short.content.decode("utf-8"))["code"] == "amount_mismatch"

    # 5. invoice.paid_over STILL enforces strict paid >= expected (99.90 < 100.00 -> 400 amount_mismatch)
    p_paid_over = Payment.objects.create(
        variant="paymos",
        total=Decimal("100.00"),
        currency="USD",
        transaction_id="inv_d802_over",
        status=PaymentStatus.WAITING,
    )
    resp_over_short = provider.process_data(
        p_paid_over,
        _signed_post_request(
            rf,
            f"/payments/process/{p_paid_over.token}/",
            {
                "event_id": "evt_d802_over_short",
                "event_type": "invoice.paid_over",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "invoice_id": "inv_d802_over",
                    "status": "paid_over",
                    "is_test": True,
                    "order": {"amount": "100.00", "currency": "USD"},
                    "payment": {"currency": "USDT", "expected": "100.00", "paid": "99.90"},
                },
            },
        ),
    )
    assert resp_over_short.status_code == 400
    assert json.loads(resp_over_short.content.decode("utf-8"))["code"] == "amount_mismatch"

    # 6. Malformed paid syntax still returns 400 invalid_payload
    resp_bad_syntax = provider.process_data(
        p_paid_over,
        _signed_post_request(
            rf,
            f"/payments/process/{p_paid_over.token}/",
            {
                "event_id": "evt_d802_bad_syntax",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": NOW,
                "data": {
                    "invoice_id": "inv_d802_over",
                    "status": "paid",
                    "is_test": True,
                    "order": {"amount": "100.00", "currency": "USD"},
                    "payment": {"currency": "USDT", "expected": "100.00", "paid": "not-a-decimal"},
                },
            },
        ),
    )
    assert resp_bad_syntax.status_code == 400
    assert json.loads(resp_bad_syntax.content.decode("utf-8"))["code"] == "invalid_payload"


def test_refund_and_cancel_reject_cross_environment_payments_before_network_call() -> None:
    """Stored paymos_environment mismatch fails closed in refund(), cancel(), and release() with 0 HTTP calls."""
    http_calls: list[tuple[str, str]] = []

    def _fail_if_called(method, url, headers, body, timeout_seconds, max_response_bytes):
        http_calls.append((method, url))
        raise AssertionError(f"Unexpected outbound HTTP call: {method} {url}")

    sandbox_provider = _make_provider(transport=_fail_if_called)
    live_provider = _make_provider(
        api_key="pk_" + "live_" + "envguard",
        api_secret="sk_" + "live_" + "envguard",
        transport=_fail_if_called,
    )

    # 1. Sandbox payment under Live provider -> refund() and cancel() rejected with 0 HTTP calls
    p_sbx_confirmed = Payment.objects.create(
        variant="paymos",
        total=Decimal("50.00"),
        currency="USD",
        transaction_id="inv_sbx_ref_1",
        status=PaymentStatus.CONFIRMED,
        captured_amount=Decimal("50.00"),
        extra_data=json.dumps({"paymos_environment": "sandbox", "paymos_invoice_status": "paid"}),
    )
    with pytest.raises(PaymentError) as exc_ref_live:
        live_provider.refund(p_sbx_confirmed)
    assert exc_ref_live.value.code == "environment_mismatch"

    p_sbx_waiting = Payment.objects.create(
        variant="paymos",
        total=Decimal("50.00"),
        currency="USD",
        transaction_id="inv_sbx_canc_1",
        status=PaymentStatus.WAITING,
        extra_data=json.dumps({"paymos_environment": "sandbox"}),
    )
    with pytest.raises(PaymentError) as exc_canc_live:
        live_provider.cancel(p_sbx_waiting)
    assert exc_canc_live.value.code == "environment_mismatch"

    # 2. Live payment under Sandbox provider -> refund(), cancel(), and release() rejected with 0 HTTP calls
    p_live_confirmed = Payment.objects.create(
        variant="paymos",
        total=Decimal("50.00"),
        currency="USD",
        transaction_id="inv_live_ref_1",
        status=PaymentStatus.CONFIRMED,
        captured_amount=Decimal("50.00"),
        extra_data=json.dumps({"paymos_environment": "live", "paymos_invoice_status": "paid"}),
    )
    with pytest.raises(PaymentError) as exc_ref_sbx:
        sandbox_provider.refund(p_live_confirmed)
    assert exc_ref_sbx.value.code == "environment_mismatch"

    p_live_waiting = Payment.objects.create(
        variant="paymos",
        total=Decimal("50.00"),
        currency="USD",
        transaction_id="inv_live_canc_1",
        status=PaymentStatus.WAITING,
        extra_data=json.dumps({"paymos_environment": "live"}),
    )
    with pytest.raises(PaymentError) as exc_canc_sbx:
        sandbox_provider.cancel(p_live_waiting)
    assert exc_canc_sbx.value.code == "environment_mismatch"

    with pytest.raises(PaymentError) as exc_rel_sbx:
        sandbox_provider.release(p_live_waiting)
    assert exc_rel_sbx.value.code == "environment_mismatch"

    assert http_calls == []


def test_paid_over_webhook_blocks_full_refund_and_allows_overpayment_refund_e2e() -> None:
    """Real invoice.paid_over webhook populates paymos_invoice_status='paid_over'; mode='full' fails closed while mode='overpayment' works."""
    rf = RequestFactory()
    refund_requests: list[dict[str, Any]] = []

    def _transport(method, url, headers, body, timeout_seconds, max_response_bytes):
        parsed = json.loads(body.decode("utf-8")) if body else {}
        refund_requests.append({"method": method, "url": url, "body": parsed})
        return PaymosHttpResponse(
            status=201,
            body=json.dumps(
                {
                    "withdrawal_id": "wdr_overpay_e2e_1",
                    "invoice_id": parsed["invoice_id"],
                    "mode": parsed["mode"],
                    "amount": "5.00",
                    "currency": "USDT",
                    "network": "TRC20",
                    "status": "created",
                    "type": "refund",
                    "is_test": True,
                }
            ),
            headers={"Content-Type": "application/json"},
        )

    provider = _make_provider(transport=_transport)
    PROVIDER_CACHE["paymos"] = provider

    payment = Payment.objects.create(
        variant="paymos",
        total=Decimal("100.00"),
        currency="USD",
        transaction_id="inv_paid_over_e2e_1",
        status=PaymentStatus.WAITING,
        extra_data=json.dumps({"paymos_environment": "sandbox"}),
    )

    # 1. Deliver a real signed invoice.paid_over webhook through process_data()
    req_paid_over = _signed_post_request(
        rf,
        f"/payments/process/{payment.token}/",
        {
            "event_id": "evt_paid_over_e2e_1",
            "event_type": "invoice.paid_over",
            "version": 1,
            "occurred_at": NOW,
            "data": {
                "invoice_id": "inv_paid_over_e2e_1",
                "status": "paid_over",
                "is_test": True,
                "order": {"external_id": payment.token, "amount": "100.00", "currency": "USD"},
                "payment": {"currency": "USDT", "expected": "100.00", "paid": "105.00"},
            },
        },
    )
    resp = provider.process_data(payment, req_paid_over)
    assert resp.status_code == 200
    payment.refresh_from_db()
    assert payment.status == PaymentStatus.CONFIRMED
    assert payment.attrs.paymos_invoice_status == "paid_over"

    # 2. Full refund (explicit mode="full" and default BasePayment.refund()) MUST fail closed with 0 API calls
    with pytest.raises(PaymentError) as exc_full:
        provider.refund(payment, mode="full")
    assert exc_full.value.code == "paid_over_full_refund_unsupported"

    with pytest.raises(PaymentError) as exc_base:
        payment.refund()
    assert exc_base.value.code == "paid_over_full_refund_unsupported"
    assert refund_requests == []

    # 3. Explicit overpayment refund still succeeds and sends POST /v1/refunds with mode="overpayment"
    refunded_overpayment = provider.refund(payment, mode="overpayment")
    assert refunded_overpayment == Decimal("5.00")
    assert len(refund_requests) == 1
    assert refund_requests[0]["method"] == "POST"
    assert refund_requests[0]["url"] == "https://api.paymos.io/v1/refunds"
    assert refund_requests[0]["body"]["invoice_id"] == "inv_paid_over_e2e_1"
    assert refund_requests[0]["body"]["mode"] == "overpayment"
    payment.refresh_from_db()
    assert payment.attrs.paymos_refund_withdrawal_id == "wdr_overpay_e2e_1"
    assert payment.attrs.paymos_refund_mode == "overpayment"

