"""Tests for Paymos webhook verification, strict HTTP framing, memoryview.nbytes, and RFC 9457 Problem Details."""

from __future__ import annotations

from array import array
import json

import pytest

from payments_paymos import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    PAYMOS_WWW_AUTHENTICATE,
    PROBLEM_CONTENT_TYPE,
    FieldError,
    ProblemDetails,
    WebhookHeaderError,
    WebhookMethodNotAllowedError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    WebhookUnsupportedMediaTypeError,
    WebhookVerificationError,
    build_problem_details,
    build_webhook_signature_header,
    django_problem_response,
    is_method_override_query_param,
    parse_problem_details,
    parse_webhook_event,
    problem_response_headers,
    strict_json_loads,
    validate_http_webhook_request,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
    webhook_error_to_response,
)

NOW = 1_700_000_000
PRIMARY_SECRET = "whsec_primary"
SECONDARY_SECRET = "whsec_rotated"
SAMPLE_BODY = (
    '{"event_id":"evt_1","event_type":"invoice.paid","version":1,'
    '"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":true}}'
).encode("utf-8")


def test_method_override_utf8_and_percent25_non_405() -> None:
    # Valid UTF-8 query keys and literal percent-encoded '%' (rate%25=1) MUST NOT 405!
    assert is_method_override_query_param("café%201=1") is False
    assert is_method_override_query_param("rate%25=1") is False
    assert is_method_override_query_param("a=1&rate%25=1&b=2") is False

    # Actual _method overrides (raw, single/multi-encoded, semicolon-delimited) MUST 405.
    assert is_method_override_query_param("_method=DELETE") is True
    assert is_method_override_query_param("a=1;_METHOD=PUT") is True
    assert is_method_override_query_param("%5fmethod=PATCH") is True
    assert is_method_override_query_param("%255Fmethod=DELETE") is True
    assert is_method_override_query_param("%252525252525255fmethod=PUT") is True


def test_raw_body_size_cap_before_encode_and_memoryview_nbytes() -> None:
    sig_hdr = build_webhook_signature_header(PRIMARY_SECRET, NOW, SAMPLE_BODY)

    # Multi-byte memoryview: len(mv) == 200 (< 1024), but mv.nbytes == 1600 (> 1024)!
    arr = array("Q", [1] * 200)
    mv = memoryview(arr)
    assert len(mv) == 200
    assert mv.nbytes == 1600

    res = verify_webhook_signature_detailed(
        raw_body=mv,
        signature_header=sig_hdr,
        secret=PRIMARY_SECRET,
        now_seconds=NOW,
        max_body_bytes=1024,
    )
    assert res.valid is False
    assert res.reason == "payload_too_large"

    with pytest.raises(WebhookPayloadTooLargeError):
        validate_http_webhook_request(
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Webhook-Signature": sig_hdr,
            },
            raw_body=mv,
            max_body_bytes=1024,
        )

    # Oversized str rejected BEFORE .encode("utf-8") even if it contains a lone surrogate!
    oversized_str = ("a" * 1025) + "\ud800"
    res2 = verify_webhook_signature_detailed(
        raw_body=oversized_str,
        signature_header=sig_hdr,
        secret=PRIMARY_SECRET,
        now_seconds=NOW,
        max_body_bytes=1024,
    )
    assert res2.valid is False
    assert res2.reason == "payload_too_large"


def test_dual_secret_rotation_and_primary_required_401() -> None:
    hdr_primary = build_webhook_signature_header(PRIMARY_SECRET, NOW, SAMPLE_BODY)
    hdr_secondary = build_webhook_signature_header(SECONDARY_SECRET, NOW, SAMPLE_BODY)

    res_p = verify_webhook_signature(
        raw_body=SAMPLE_BODY,
        signature_header=hdr_primary,
        secret=PRIMARY_SECRET,
        secondary_webhook_secret=SECONDARY_SECRET,
        now_seconds=NOW,
    )
    assert res_p.valid is True
    assert res_p.matched_secret_slot == "primary"

    res_s = verify_webhook_signature(
        raw_body=SAMPLE_BODY,
        signature_header=hdr_secondary,
        secret=PRIMARY_SECRET,
        secondary_webhook_secret=SECONDARY_SECRET,
        now_seconds=NOW,
    )
    assert res_s.valid is True
    assert res_s.matched_secret_slot == "secondary"

    # Primary secret MUST be present and valid EVEN IF secondary_webhook_secret matches!
    for bad_primary in (None, "", "invalid_not_whsec"):
        with pytest.raises(WebhookVerificationError):
            verify_webhook_signature(
                raw_body=SAMPLE_BODY,
                signature_header=hdr_secondary,
                secret=bad_primary,
                secondary_webhook_secret=SECONDARY_SECRET,
                now_seconds=NOW,
            )

    # Tolerance 0 allows exact-second match and rejects +-1s.
    assert verify_webhook_signature(
        raw_body=SAMPLE_BODY,
        signature_header=hdr_primary,
        secret=PRIMARY_SECRET,
        tolerance_seconds=0,
        now_seconds=NOW,
    ).valid is True
    with pytest.raises(WebhookVerificationError):
        verify_webhook_signature(
            raw_body=SAMPLE_BODY,
            signature_header=hdr_primary,
            secret=PRIMARY_SECRET,
            tolerance_seconds=0,
            now_seconds=NOW + 1,
        )


def test_http_framing_precedence_and_rfc9457_responses() -> None:
    sig_hdr = build_webhook_signature_header(PRIMARY_SECRET, NOW, SAMPLE_BODY)

    # 1. 405 beats everything (including 413/415)
    with pytest.raises(WebhookMethodNotAllowedError) as exc405:
        validate_http_webhook_request(
            method="GET",
            headers={"Content-Encoding": "gzip"},
            raw_body=b"x" * 2048,
            max_body_bytes=1024,
        )
    resp405 = webhook_error_to_response(exc405.value)
    assert resp405.status_code == 405
    assert resp405["Allow"] == "POST"
    assert resp405["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert resp405["X-Content-Type-Options"] == "nosniff"
    assert resp405["Cache-Control"] == "no-store"

    # 2. 413 beats 415 Content-Encoding
    with pytest.raises(WebhookPayloadTooLargeError):
        validate_http_webhook_request(
            method="POST",
            headers={"Content-Encoding": "gzip", "Content-Type": "text/plain"},
            raw_body=b"x" * 2048,
            max_body_bytes=1024,
        )

    # 3. 415 Content-Encoding beats 400 forbidden alias
    with pytest.raises(WebhookUnsupportedMediaTypeError):
        validate_http_webhook_request(
            method="POST",
            headers={
                "Content-Encoding": "gzip",
                "X-Signature": sig_hdr,
                "Content-Type": "application/json",
            },
            raw_body=SAMPLE_BODY,
        )

    # 4. 400 forbidden alias / duplicate signature / CL+TE
    with pytest.raises(WebhookHeaderError):
        validate_http_webhook_request(
            method="POST",
            headers=[
                ("Content-Type", "application/json"),
                ("X-Webhook-Signature", sig_hdr),
                ("X-Signature", sig_hdr),
            ],
            raw_body=SAMPLE_BODY,
        )
    with pytest.raises(WebhookHeaderError):
        validate_http_webhook_request(
            method="POST",
            headers=[
                ("Content-Type", "application/json"),
                ("X-Webhook-Signature", f"{sig_hdr},{sig_hdr}"),
            ],
            raw_body=SAMPLE_BODY,
        )

    # 5. 415 Content-Type
    with pytest.raises(WebhookUnsupportedMediaTypeError):
        validate_http_webhook_request(
            method="POST",
            headers={"Content-Type": "text/plain", "X-Webhook-Signature": sig_hdr},
            raw_body=SAMPLE_BODY,
        )

    # 6. 401 missing signature emits WWW-Authenticate
    with pytest.raises(WebhookVerificationError) as exc401:
        validate_http_webhook_request(
            method="POST",
            headers={"Content-Type": "application/json; charset=utf-8"},
            raw_body=SAMPLE_BODY,
            query_string="rate%25=1&café%201=1",
        )
    resp401 = webhook_error_to_response(exc401.value)
    assert resp401.status_code == 401
    assert resp401["WWW-Authenticate"] == PAYMOS_WWW_AUTHENTICATE
    assert resp401["Content-Type"] == PROBLEM_CONTENT_TYPE


def test_strict_json_loads_and_envelope_validation() -> None:
    assert strict_json_loads(b'{"a":1,"b":"10.50"}', reject_floats=True) == {"a": 1, "b": "10.50"}

    for bad_json in [
        b'\xef\xbb\xbf{"a":1}',
        b'{"a":1,"a":2}',
        b'{"a":NaN}',
        b'{"a":9e308}',
        b'{"a":10.5}',
        b"[" * 33 + b"]" * 33,
    ]:
        with pytest.raises(WebhookPayloadError):
            strict_json_loads(bad_json, reject_floats=True)

    # Valid invoice.paid_late event with terminal status & paid_late_at
    late_body = json.dumps(
        {
            "event_id": "evt_late_1",
            "event_type": "invoice.paid_late",
            "version": 1,
            "occurred_at": NOW,
            "data": {
                "invoice_id": "inv_1",
                "status": "expired",
                "is_final": True,
                "is_test": True,
                "paid_late_at": NOW,
            },
        }
    ).encode("utf-8")
    late_sig = build_webhook_signature_header(PRIMARY_SECRET, NOW, late_body)
    ev, vr = parse_webhook_event(
        raw_body=late_body,
        signature_header=late_sig,
        secret=PRIMARY_SECRET,
        now_seconds=NOW,
    )
    assert vr.valid is True
    assert ev.event_type == "invoice.paid_late"
    assert ev.data["status"] == "expired"
    assert ev.data["paid_late_at"] == NOW


def test_field_error_and_problem_details_strict_type_checks_and_headers() -> None:
    with pytest.raises(TypeError):
        FieldError(code=123, message="Required.")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        FieldError(code="field_required", message=123)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        FieldError(code="field_required", message="Required.", field=123)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        FieldError(code="sk_live_abc", message="Secret code rejected.")

    with pytest.raises(TypeError):
        ProblemDetails(type=123, title="Bad", status=400, detail="Bad")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ProblemDetails(type="about:blank", title=123, status=400, detail="Bad")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ProblemDetails(type="about:blank", title="Bad", status=400, detail=123)  # type: ignore[arg-type]

    # Case-insensitive header collision protection keeps locked RFC 9457 headers intact.
    hdrs = problem_response_headers(
        {
            "content-type": "text/html",
            "cache-control": "public, max-age=9999",
            "x-content-type-options": "unsafe",
            "Authorization": "HMAC-SHA256 pk_test_demo:leak",
            "Allow": "POST",
        }
    )
    assert hdrs["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert hdrs["X-Content-Type-Options"] == "nosniff"
    assert hdrs["Cache-Control"] == "no-store"
    assert hdrs["Allow"] == "POST"
    assert "Authorization" not in hdrs

    prob = build_problem_details(400, "invalid_payload", "Bad payload with sk_test_demo1")
    assert "sk_test_demo1" not in prob.detail
    resp = django_problem_response(prob)
    assert resp.status_code == 400
    assert resp["Content-Type"] == PROBLEM_CONTENT_TYPE
    parsed = parse_problem_details(resp.content.decode("utf-8"), expected_status=400)
    assert parsed is not None
    assert parsed.code == "invalid_payload"
    assert DEFAULT_MAX_WEBHOOK_BODY_BYTES == 1_048_576


def test_audit_h4_h7_and_l1_problem_headers_django_framing_precedence_and_previous_secret() -> None:
    """[H-4] problem_response_headers strip extended secrets, [H-7] Django framing parity, [L-1] empty secondary fallback."""
    from django.test import RequestFactory
    from payments_paymos import verify_django_webhook_request

    # [H-4] problem_response_headers strips extended sensitive X-* headers
    api_key_hdr = "X-Api-" + "Key-Id"
    hdrs = problem_response_headers(
        {
            api_key_hdr: "kid_secret",
            "X-Webhook-Signature-256": "sig_secret",
            "X-Auth-Token-V2": "tok_secret",
            "X-Secret-Hash": "hash_secret",
            "X-Safe-Header": "ok",
        }
    )
    assert api_key_hdr not in hdrs
    assert "X-Webhook-Signature-256" not in hdrs
    assert "X-Auth-Token-V2" not in hdrs
    assert "X-Secret-Hash" not in hdrs
    assert hdrs["X-Safe-Header"] == "ok"

    # [L-1] Empty secondary_webhook_secret="" falls back to previous_webhook_secret
    sig_sec = build_webhook_signature_header(SECONDARY_SECRET, NOW, SAMPLE_BODY)
    vr = verify_webhook_signature(
        raw_body=SAMPLE_BODY,
        signature_header=sig_sec,
        secret=PRIMARY_SECRET,
        secondary_webhook_secret="",
        previous_webhook_secret=SECONDARY_SECRET,
        now_seconds=NOW,
    )
    assert vr.valid is True
    assert vr.matched_secret_slot == "secondary"

    # [H-7] Django request framing precedence matches validate_http_webhook_request():
    # (a) Content-Encoding: gzip + malformed header syntax -> 415 (before 400 header syntax error!)
    rf = RequestFactory()
    sig_pri = build_webhook_signature_header(PRIMARY_SECRET, NOW, SAMPLE_BODY)
    req_ce_bad_hdr = rf.post(
        "/payments/process/paymos/",
        data=SAMPLE_BODY,
        content_type="application/json",
        HTTP_CONTENT_ENCODING="gzip",
        HTTP_X_WEBHOOK_SIGNATURE=sig_pri,
    )
    req_ce_bad_hdr.META["HTTP_BAD\nNAME"] = "val"
    with pytest.raises(WebhookUnsupportedMediaTypeError) as exc_415:
        verify_django_webhook_request(
            req_ce_bad_hdr,
            secret=PRIMARY_SECRET,
            now_seconds=NOW,
        )
    assert webhook_error_to_response(exc_415.value).status_code == 415

    # (b) Content-Length: 99999999 + Transfer-Encoding: chunked + small body -> 400 invalid_framing (NOT 413!)
    req_cl_te = rf.post(
        "/payments/process/paymos/",
        data=SAMPLE_BODY,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig_pri,
        HTTP_TRANSFER_ENCODING="chunked",
    )
    req_cl_te.META["CONTENT_LENGTH"] = "99999999"
    with pytest.raises(WebhookHeaderError) as exc_400:
        verify_django_webhook_request(
            req_cl_te,
            secret=PRIMARY_SECRET,
            now_seconds=NOW,
        )
    resp_400 = webhook_error_to_response(exc_400.value)
    assert resp_400.status_code == 400
    assert json.loads(resp_400.content.decode("utf-8"))["code"] == "invalid_framing"
