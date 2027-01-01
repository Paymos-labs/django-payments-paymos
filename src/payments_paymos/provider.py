"""``django-payments`` community payment backend for Paymos Hosted Checkout & Webhooks.

Subclasses :class:`payments.core.BasicProvider` to integrate Paymos's custodial
crypto payment processor (4 stablecoins ``USDT``, ``USDC``, ``USD1``, ``DAI``
and gold-backed ``XAUT`` across 13 mainnet deposit networks, plus 45 ISO 4217
fiat invoicing currencies) directly into Django apps using ``django-payments``.

Wire & security guarantees:
- Production and Sandbox share the SAME API host (``https://api.paymos.io``) and
  identical ``/v1/*`` paths; environment is determined strictly by the Payment
  API key prefix (``pk_live_*`` + ``sk_live_*`` vs ``pk_test_*`` + ``sk_test_*``).
- Strictly rejects Payout keys (``rk_*``), widget keys (``wgt_*``), ``rs_*``
  secrets, and cross-environment key/secret combinations.
- Validates ``payment.currency`` against the canonical 50-currency allowlist and
  formats ``payment.total`` with exact ``Decimal`` minor-unit precision (zero floats).
- Enforces idempotent checkout initiation without duplicate invoices or terminal
  downgrades, and allowlists returned Hosted Checkout URLs strictly against
  ``https://checkout.paymos.io/invoice/{id}`` and ``https://pay.paymos.io/i/{id}``
  with matching ``invoice_id`` before raising :class:`payments.RedirectNeeded`.
- Processes webhooks in ``process_data()`` with strict HTTP framing precedence
  (``405`` -> ``413`` -> ``415`` -> ``400`` -> ``415`` -> ``401`` -> ``400``),
  constant-time ``X-Webhook-Signature`` verification with dual-secret rotation,
  ``transaction.atomic()`` + ``select_for_update()`` row locking, strict
  ``invoice_id`` / currency / amount / wire-status binding, live/sandbox
  environment enforcement (``409`` on cross-environment replay), atomic
  idempotent ``event_id`` deduplication, monotonic state transitions (never
  downgrading or re-opening terminal states), additive ``invoice.paid_late``
  handling without un-expiring terminal states, and RFC 9457
  ``application/problem+json; charset=utf-8`` error responses with zero
  exception-text leakage.
"""

from __future__ import annotations

import hmac
import json
import time
from collections.abc import Callable
from decimal import Decimal, InvalidOperation
from typing import Any
from urllib.parse import urljoin, urlsplit

from django.core.exceptions import ImproperlyConfigured
from django.db import transaction
from django.http import HttpRequest, HttpResponse
from django.urls import NoReverseMatch
from payments import PaymentError, PaymentStatus, RedirectNeeded, get_payment_model
from payments.core import BasicProvider, get_base_url

from .catalog import (
    API_BASE_URL,
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_TIMEOUT_SECONDS,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    REFUND_MODES,
    format_amount_for_currency,
    is_crypto_currency,
    is_deposit_network,
    is_supported_currency,
    is_valid_decimal_amount,
    validate_api_base_url,
    validate_external_order_id,
    validate_hosted_checkout_url,
    validate_http_url,
    validate_prefixed_invoice_id,
    validate_project_id,
)
from .http_client import (
    HttpTransport,
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    PaymosHttpClient,
)
from .problem_details import build_problem_details, django_problem_response
from .redactor import (
    KeyEnvironment,
    KeyRole,
    contains_control_char,
    contains_lone_surrogate,
    mask_key,
    sanitize_for_display,
    validate_credential_pair,
    validate_webhook_secret,
)
from .webhook import (
    PaymosWebhookEvent,
    WebhookError,
    verify_django_webhook_request,
    webhook_error_to_problem,
    webhook_error_to_response,
)

__all__ = ("PaymosProvider",)

_CANCELLED_STATUS: str = getattr(PaymentStatus, "CANCELLED", PaymentStatus.REJECTED)

_TERMINAL_PAYMENT_STATUSES: frozenset[str] = frozenset(
    {
        PaymentStatus.CONFIRMED,
        PaymentStatus.REFUNDED,
        PaymentStatus.REJECTED,
        PaymentStatus.ERROR,
        _CANCELLED_STATUS,
    }
)
_OPEN_INVOICE_EVENTS: frozenset[str] = frozenset(
    {
        "invoice.awaiting_payment",
        "invoice.confirming",
        "invoice.underpaid_waiting",
    }
)
_EVENT_TO_WIRE_STATUS: dict[str, str] = {
    "invoice.awaiting_payment": "awaiting_payment",
    "invoice.confirming": "confirming",
    "invoice.underpaid_waiting": "underpaid_waiting",
    "invoice.paid": "paid",
    "invoice.paid_over": "paid_over",
    "invoice.underpaid": "underpaid",
    "invoice.expired": "expired",
    "invoice.cancelled": "cancelled",
}
_SYNCED_PAYMENT_FIELDS: tuple[str, ...] = (
    "status",
    "transaction_id",
    "captured_amount",
    "extra_data",
    "message",
    "total",
    "currency",
    "token",
)
_MAX_RECORDED_EVENTS = 64
_MAX_AUDIT_NOTES = 32
_MAX_INVOICE_PRODUCTS = 50
_MAX_PRODUCT_TITLE_LEN = 200
_MAX_INT32 = 2_147_483_647


def _load_extra_data(payment: Any) -> dict[str, Any]:
    raw = getattr(payment, "extra_data", "") or ""
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except (ValueError, TypeError):
        return {}


def _save_extra_data(payment: Any, data: dict[str, Any]) -> None:
    payment.extra_data = json.dumps(data, separators=(",", ":"), ensure_ascii=False)


def _json_ok_response(payload: dict[str, Any], *, status: int = 200) -> HttpResponse:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    response = HttpResponse(body, status=status, content_type="application/json; charset=utf-8")
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "no-store"
    return response


def _resolve_and_validate_merchant_url(raw_url: Any, *, label: str) -> str:
    if not isinstance(raw_url, str) or not raw_url:
        raise ValueError(f"{label} must be a non-empty URL or path.")
    if (
        raw_url != raw_url.strip()
        or contains_control_char(raw_url)
        or contains_lone_surrogate(raw_url)
    ):
        raise ValueError(
            f"{label} must not contain leading/trailing whitespace or control characters."
        )
    lower = raw_url.lower()
    if lower.startswith(("http://", "https://")):
        return validate_http_url(raw_url, label=label)
    if raw_url.startswith("/") and not raw_url.startswith("//"):
        base = get_base_url()
        joined = urljoin(base.rstrip("/") + "/", raw_url.lstrip("/"))
        return validate_http_url(joined, label=label)
    raise ValueError(f"{label} must be a valid http:// or https:// URL.")


def _extract_checkout_url(invoice: dict[str, Any], expected_invoice_id: str) -> str:
    url = invoice.get("payment_url")
    if url is None:
        url = invoice.get("hosted_checkout_url")
    if not isinstance(url, str) or not url:
        raise PaymosError("Paymos create invoice response is missing hosted checkout URL.")
    try:
        validated = validate_hosted_checkout_url(url)
    except ValueError as exc:
        raise PaymosError("Paymos create invoice returned an untrusted hosted checkout URL.") from exc
    path_id = urlsplit(validated).path.rsplit("/", 1)[-1]
    if not hmac.compare_digest(path_id, expected_invoice_id):
        raise PaymosError("Paymos hosted checkout URL invoice_id does not match invoice response.")
    return validated


def _is_refund_completed_event(event: PaymosWebhookEvent) -> bool:
    data = event.data
    if "type" in data and data["type"] not in (None, "refund"):
        return False
    if event.event_type == "refund.completed":
        return True
    if event.event_type != "withdrawal.completed":
        return False
    if data.get("type") == "refund":
        return True
    if data.get("mode") in REFUND_MODES and isinstance(data.get("invoice_id"), str):
        return True
    return False


class PaymosProvider(BasicProvider):
    """Paymos Hosted Checkout & webhook payment provider for ``django-payments``.

    Configure in Django ``settings.PAYMENT_VARIANTS``::

        PAYMENT_VARIANTS = {
            "paymos": (
                "payments_paymos.PaymosProvider",
                {
                    "api_key": os.environ["PAYMOS_API_KEY"],          # pk_live_* or pk_test_*
                    "api_secret": os.environ["PAYMOS_API_SECRET"],    # sk_live_* or sk_test_*
                    "webhook_secret": os.environ["PAYMOS_WEBHOOK_SECRET"],  # whsec_*
                    "project_id": os.environ["PAYMOS_PROJECT_ID"],    # prj_*
                },
            ),
        }
    """

    def __init__(
        self,
        api_key: str,
        api_secret: str,
        webhook_secret: str,
        *,
        project_id: str | None = None,
        secondary_webhook_secret: str | None = None,
        previous_webhook_secret: str | None = None,
        base_url: str = API_BASE_URL,
        allow_loopback_http: bool = False,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        default_pay_currency: str | None = None,
        default_network: str | None = None,
        customer_fee_percent: int | None = None,
        max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
        capture: bool = True,
        transport: HttpTransport | None = None,
        clock: Callable[[], int] | None = None,
    ) -> None:
        if not isinstance(capture, bool):
            raise ValueError("capture must be a bool.")
        super().__init__(capture=capture)
        if not self._capture:
            raise ImproperlyConfigured(
                "Paymos does not support card pre-authorization; capture must be True."
            )

        # Strictly validate Payment API key (pk_live_* / pk_test_*) and matching sk_live_* / sk_test_*.
        try:
            key_meta = validate_credential_pair(api_key, api_secret)
        except ValueError as exc:
            raise ImproperlyConfigured(
                sanitize_for_display(str(exc), (str(api_key or ""), str(api_secret or "")))
            ) from exc
        if key_meta.role != KeyRole.PAYMENT:
            raise ImproperlyConfigured(
                "PaymosProvider requires a Payment API key (pk_live_* or pk_test_*), "
                "never a Payout key (rk_*)."
            )

        try:
            clean_webhook_secret = validate_webhook_secret(webhook_secret)
        except ValueError as exc:
            raise ImproperlyConfigured(
                sanitize_for_display(str(exc), (str(webhook_secret or ""),))
            ) from exc

        if secondary_webhook_secret is not None and previous_webhook_secret is not None:
            raise ImproperlyConfigured(
                "Specify either secondary_webhook_secret or previous_webhook_secret, not both."
            )
        raw_secondary = (
            secondary_webhook_secret
            if secondary_webhook_secret is not None
            else previous_webhook_secret
        )
        clean_secondary: str | None = None
        if raw_secondary is not None and raw_secondary != "":
            try:
                clean_secondary = validate_webhook_secret(raw_secondary)
            except ValueError as exc:
                raise ImproperlyConfigured(
                    sanitize_for_display(str(exc), (str(raw_secondary),))
                ) from exc

        clean_project_id: str | None = None
        if project_id is not None and project_id != "":
            try:
                clean_project_id = validate_project_id(project_id)
            except ValueError as exc:
                raise ImproperlyConfigured(str(exc)) from exc

        if (
            isinstance(tolerance_seconds, bool)
            or not isinstance(tolerance_seconds, int)
            or not (MIN_WEBHOOK_TOLERANCE_SECONDS <= tolerance_seconds <= MAX_WEBHOOK_TOLERANCE_SECONDS)
        ):
            raise ImproperlyConfigured(
                f"tolerance_seconds must be an integer between {MIN_WEBHOOK_TOLERANCE_SECONDS} "
                f"and {MAX_WEBHOOK_TOLERANCE_SECONDS}."
            )

        if (
            isinstance(max_body_bytes, bool)
            or not isinstance(max_body_bytes, int)
            or not (1 <= max_body_bytes <= DEFAULT_MAX_WEBHOOK_BODY_BYTES)
        ):
            raise ImproperlyConfigured(
                f"max_body_bytes must be an integer between 1 and {DEFAULT_MAX_WEBHOOK_BODY_BYTES}."
            )

        clean_pay_currency: str | None = None
        if default_pay_currency is not None and default_pay_currency != "":
            if (
                not isinstance(default_pay_currency, str)
                or default_pay_currency != default_pay_currency.strip()
                or contains_control_char(default_pay_currency)
            ):
                raise ImproperlyConfigured("default_pay_currency must be a valid Paymos crypto asset code.")
            upper_cur = default_pay_currency.upper()
            if not is_crypto_currency(upper_cur):
                raise ImproperlyConfigured(
                    "default_pay_currency must be one of Paymos's 4 stablecoins "
                    "(USDT, USDC, USD1, DAI) or gold-backed XAUT."
                )
            clean_pay_currency = upper_cur

        clean_network: str | None = None
        if default_network is not None and default_network != "":
            if (
                not isinstance(default_network, str)
                or default_network != default_network.strip()
                or contains_control_char(default_network)
            ):
                raise ImproperlyConfigured("default_network must be a valid Paymos deposit network.")
            upper_net = default_network.upper()
            if not is_deposit_network(upper_net):
                raise ImproperlyConfigured(
                    "default_network must be one of Paymos's 13 supported mainnet deposit networks."
                )
            clean_network = upper_net

        if customer_fee_percent is not None:
            if (
                isinstance(customer_fee_percent, bool)
                or not isinstance(customer_fee_percent, int)
                or not (0 <= customer_fee_percent <= 100)
            ):
                raise ImproperlyConfigured("customer_fee_percent must be an integer between 0 and 100.")

        try:
            validated_base_url = validate_api_base_url(
                base_url,
                allow_loopback_http=allow_loopback_http,
            )
            self._client = PaymosHttpClient(
                api_key=api_key,
                api_secret=api_secret,
                base_url=validated_base_url,
                allow_loopback_http=allow_loopback_http,
                timeout_seconds=timeout_seconds,
                transport=transport,
                clock=clock,
            )
        except (ValueError, PaymosConfigurationError) as exc:
            raise ImproperlyConfigured(
                sanitize_for_display(str(exc), (api_key, api_secret))
            ) from exc

        self._api_key = api_key
        self._api_secret = api_secret
        self._key_meta = key_meta
        self._webhook_secret = clean_webhook_secret
        self._secondary_webhook_secret = clean_secondary
        self._project_id = clean_project_id
        self._base_url = validated_base_url
        self._allow_loopback_http = allow_loopback_http
        self._timeout_seconds = float(timeout_seconds)
        self._tolerance_seconds = tolerance_seconds
        self._default_pay_currency = clean_pay_currency
        self._default_network = clean_network
        self._customer_fee_percent = customer_fee_percent
        self._max_body_bytes = max_body_bytes
        self._clock = clock or (lambda: int(time.time()))

    @property
    def environment(self) -> KeyEnvironment:
        """Return ``KeyEnvironment.SANDBOX`` for ``pk_test_*`` or ``KeyEnvironment.LIVE`` for ``pk_live_*``."""
        return self._key_meta.environment

    @property
    def is_sandbox(self) -> bool:
        """Return ``True`` when configured with Sandbox (``pk_test_*``) credentials."""
        return self._key_meta.environment == KeyEnvironment.SANDBOX

    @property
    def base_url(self) -> str:
        """Return the validated Paymos API origin (default ``https://api.paymos.io``)."""
        return self._base_url

    @property
    def default_pay_currency(self) -> str | None:
        return self._default_pay_currency

    def __repr__(self) -> str:
        return (
            f"PaymosProvider(environment={self.environment.value!r}, "
            f"api_key={mask_key(self._api_key)!r}, "
            f"webhook_secret={mask_key(self._webhook_secret)!r}, "
            f"base_url={self._base_url!r})"
        )

    def __str__(self) -> str:
        return repr(self)

    def _active_secrets(self) -> tuple[str, ...]:
        secrets = [self._api_key, self._api_secret, self._webhook_secret]
        if self._secondary_webhook_secret:
            secrets.append(self._secondary_webhook_secret)
        return tuple(secrets)

    def _build_products_payload(self, payment: Any, currency: str) -> list[dict[str, Any]]:
        items_iter = payment.get_purchased_items()
        if not items_iter:
            return []
        products: list[dict[str, Any]] = []
        for idx, item in enumerate(items_iter):
            if idx >= _MAX_INVOICE_PRODUCTS:
                raise PaymentError(
                    f"Paymos invoices support at most {_MAX_INVOICE_PRODUCTS} line items.",
                    code="too_many_products",
                )
            title = getattr(item, "name", None)
            if (
                not isinstance(title, str)
                or not title.strip()
                or "\x00" in title
                or contains_lone_surrogate(title)
            ):
                raise PaymentError("PurchasedItem.name must be a non-empty string.", code="invalid_product")
            clean_title = title.strip()[:_MAX_PRODUCT_TITLE_LEN]

            qty = getattr(item, "quantity", None)
            if isinstance(qty, bool) or not isinstance(qty, int) or not (1 <= qty <= _MAX_INT32):
                raise PaymentError(
                    "PurchasedItem.quantity must be a positive integer.",
                    code="invalid_product",
                )

            price = getattr(item, "price", None)
            try:
                unit_amount = format_amount_for_currency(price, currency, allow_zero=True)
            except ValueError as exc:
                raise PaymentError(
                    "PurchasedItem.price is invalid for the payment currency.",
                    code="invalid_product",
                ) from exc

            item_cur = getattr(item, "currency", None)
            if isinstance(item_cur, str) and item_cur.strip() and item_cur.strip().upper() != currency:
                raise PaymentError(
                    "PurchasedItem.currency must match payment.currency.",
                    code="currency_mismatch",
                )

            entry: dict[str, Any] = {
                "title": clean_title,
                "quantity": qty,
                "unit_amount": unit_amount,
            }
            sku = getattr(item, "sku", None)
            if isinstance(sku, str) and sku.strip() and "\x00" not in sku and not contains_lone_surrogate(sku):
                entry["description"] = f"SKU: {sku.strip()[:128]}"
            products.append(entry)
        return products

    def get_form(self, payment: Any, data: Any = None) -> Any:
        """Create (or idempotently resume) a Paymos Hosted Checkout invoice and raise :class:`RedirectNeeded`."""
        # Reject terminal and preauth payments upfront BEFORE any network call or mutation.
        current_status = getattr(payment, "status", None)
        if current_status in _TERMINAL_PAYMENT_STATUSES or current_status == PaymentStatus.PREAUTH:
            raise PaymentError(
                f"Cannot initiate Paymos checkout for payment in status '{current_status}'.",
                code="invalid_payment_status",
            )

        # Validate currency against Paymos's exact 50-currency allowlist (45 fiats, 4 stablecoins, XAUT).
        raw_currency = getattr(payment, "currency", "") or self._default_pay_currency or ""
        if (
            not isinstance(raw_currency, str)
            or not raw_currency.strip()
            or raw_currency != raw_currency.strip()
            or contains_control_char(raw_currency)
        ):
            raise PaymentError(
                "Unsupported payment currency: must be one of Paymos's 45 ISO 4217 fiats, "
                "4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.",
                code="invalid_currency",
            )
        currency = raw_currency.upper()
        if not is_supported_currency(currency):
            raise PaymentError(
                "Unsupported payment currency: must be one of Paymos's 45 ISO 4217 fiats, "
                "4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.",
                code="invalid_currency",
            )

        # Validate payment.total > 0 with exact Decimal minor-unit precision (zero floats!).
        total = getattr(payment, "total", None)
        if not isinstance(total, Decimal):
            raise PaymentError(
                "payment.total must be a strictly positive Decimal amount.",
                code="invalid_amount",
            )
        try:
            formatted_amount = format_amount_for_currency(total, currency)
        except ValueError as exc:
            raise PaymentError(
                sanitize_for_display(str(exc), self._active_secrets()),
                code="invalid_amount",
            ) from exc

        # Validate merchant success, cancel/failure, and callback return URLs independently.
        validated_urls: dict[str, str] = {}
        try:
            raw_success_url = payment.get_success_url()
        except NotImplementedError:
            raw_success_url = None
        if raw_success_url is not None:
            try:
                validated_urls["success_url"] = _resolve_and_validate_merchant_url(
                    raw_success_url, label="success_url"
                )
            except ValueError as exc:
                raise PaymentError(str(exc), code="invalid_return_url") from exc

        try:
            raw_failure_url = payment.get_failure_url()
        except NotImplementedError:
            raw_failure_url = None
        if raw_failure_url is not None:
            try:
                validated_urls["cancel_url"] = _resolve_and_validate_merchant_url(
                    raw_failure_url, label="cancel_url"
                )
            except ValueError as exc:
                raise PaymentError(str(exc), code="invalid_return_url") from exc

        try:
            return_url = self.get_return_url(payment)
        except (NoReverseMatch, NotImplementedError, ImproperlyConfigured):
            return_url = None
        if return_url is not None:
            try:
                validated_urls["return_url"] = _resolve_and_validate_merchant_url(
                    return_url, label="return_url"
                )
            except ValueError as exc:
                raise PaymentError(str(exc), code="invalid_return_url") from exc

        extra = _load_extra_data(payment)

        # Idempotent reuse on already-created open invoice without duplicate API calls or signals.
        existing_tx = getattr(payment, "transaction_id", "") or ""
        if existing_tx:
            try:
                clean_existing_id = validate_prefixed_invoice_id(existing_tx)
            except ValueError as exc:
                raise PaymentError(
                    "Existing payment.transaction_id is not a valid Paymos invoice_id (inv_*).",
                    code="invalid_transaction_id",
                ) from exc
            cached_url = extra.get("paymos_checkout_url")
            cached_env = extra.get("paymos_environment")
            cached_amount = extra.get("paymos_amount")
            cached_currency = extra.get("paymos_currency")
            if (
                isinstance(cached_url, str)
                and cached_env == self.environment.value
                and cached_amount == formatted_amount
                and cached_currency == currency
            ):
                try:
                    valid_cached_url = validate_hosted_checkout_url(cached_url)
                except ValueError as exc:
                    raise PaymentError(
                        "Cached Paymos hosted checkout URL is invalid.",
                        code="invalid_checkout_url",
                    ) from exc
                cached_path_id = urlsplit(valid_cached_url).path.rsplit("/", 1)[-1]
                if hmac.compare_digest(cached_path_id, clean_existing_id):
                    raise RedirectNeeded(valid_cached_url)
            raise PaymentError(
                "Payment is already bound to a Paymos invoice that cannot be safely resumed.",
                code="invoice_already_exists",
            )

        # Resolve mandatory Paymos project_id (prj_*) from provider config or per-payment extra_data.
        resolved_project = self._project_id
        if resolved_project is None and isinstance(extra.get("paymos_project_id"), str):
            try:
                resolved_project = validate_project_id(extra["paymos_project_id"])
            except ValueError as exc:
                raise PaymentError("Invalid paymos_project_id on payment.", code="invalid_project_id") from exc
        if resolved_project is None:
            raise PaymentError(
                "Paymos project_id (prj_*) is required to create an invoice.",
                code="missing_project_id",
            )

        # Ensure payment.token exists so external_order_id is deterministic and idempotent.
        if not getattr(payment, "token", ""):
            payment.save()
        try:
            external_order_id = validate_external_order_id(str(payment.token))
        except ValueError as exc:
            raise PaymentError(
                "payment.token cannot be used as a valid external_order_id.",
                code="invalid_order_id",
            ) from exc

        payload: dict[str, Any] = {
            "project_id": resolved_project,
            "amount": formatted_amount,
            "currency": currency,
            "external_order_id": external_order_id,
        }
        if self._default_network is not None and is_crypto_currency(currency):
            payload["network"] = self._default_network
        if self._customer_fee_percent is not None:
            payload["customer_fee_percent"] = self._customer_fee_percent

        billing_email = getattr(payment, "billing_email", "")
        if (
            isinstance(billing_email, str)
            and billing_email.strip()
            and not contains_control_char(billing_email)
            and not contains_lone_surrogate(billing_email)
        ):
            payload["client_id"] = billing_email.strip()[:200]

        products = self._build_products_payload(payment, currency)
        if products:
            payload["products"] = products

        try:
            invoice = self._client.create_invoice(payload)
        except PaymosApiError as exc:
            raise PaymentError(
                "Paymos rejected the invoice creation request.",
                code=exc.code or exc.status,
                gateway_message=exc.problem.to_safe_summary(),
            ) from exc
        except PaymosError as exc:
            raise PaymentError(
                "Failed to create Paymos invoice.",
                code="gateway_error",
                gateway_message=sanitize_for_display(str(exc), self._active_secrets()),
            ) from exc

        raw_invoice_id = invoice.get("invoice_id")
        try:
            invoice_id = validate_prefixed_invoice_id(raw_invoice_id)
        except ValueError as exc:
            raise PaymentError(
                "Paymos create invoice response returned an invalid invoice_id.",
                code="invalid_gateway_response",
            ) from exc

        resp_is_test = invoice.get("is_test")
        if resp_is_test is not None and (
            not isinstance(resp_is_test, bool) or resp_is_test != self.is_sandbox
        ):
            raise PaymentError(
                "Paymos invoice environment did not match configured API key environment.",
                code="environment_mismatch",
            )

        try:
            checkout_url = _extract_checkout_url(invoice, invoice_id)
        except PaymosError as exc:
            raise PaymentError(
                "Paymos create invoice response returned an invalid hosted checkout URL.",
                code="invalid_checkout_url",
            ) from exc

        extra.update(
            {
                "paymos_invoice_id": invoice_id,
                "paymos_checkout_url": checkout_url,
                "paymos_environment": self.environment.value,
                "paymos_external_order_id": external_order_id,
                "paymos_amount": formatted_amount,
                "paymos_currency": currency,
                "paymos_invoice_status": str(invoice.get("status", "awaiting_client")),
            }
        )
        if validated_urls:
            extra["paymos_merchant_urls"] = validated_urls
        _save_extra_data(payment, extra)

        payment.transaction_id = invoice_id
        payment.save()
        payment.change_status(PaymentStatus.WAITING)

        raise RedirectNeeded(checkout_url)

    def get_token_from_request(
        self,
        payment: Any = None,
        request: HttpRequest | None = None,
    ) -> str | None:
        """Verify Paymos webhook signature/framing FIRST, then resolve the matching payment token."""
        if request is None:
            raise PaymentError("Webhook request is required.", code=400)
        try:
            event, _vr = verify_django_webhook_request(
                request,
                self._webhook_secret,
                secondary_webhook_secret=self._secondary_webhook_secret,
                tolerance_seconds=self._tolerance_seconds,
                now_seconds=self._clock(),
                max_body_bytes=self._max_body_bytes,
                require_json_content_type=True,
                reject_floats=True,
            )
        except WebhookError as exc:
            problem = webhook_error_to_problem(exc)
            raise PaymentError(problem.detail, code=problem.status) from exc

        Payment = get_payment_model()

        # Validate invoice_id strictly whenever present (malformed invoice_id -> 400).
        clean_inv: str | None = None
        if "invoice_id" in event.data and event.data["invoice_id"] is not None:
            raw_inv = event.data["invoice_id"]
            try:
                clean_inv = validate_prefixed_invoice_id(raw_inv)
            except ValueError as exc:
                raise PaymentError("Webhook event invoice_id is malformed.", code=400) from exc
            matched = Payment._default_manager.filter(transaction_id=clean_inv).first()
            if matched is not None:
                return str(matched.token)

        # Fallback (invoice.* events only): lookup by external_order_id -> payment.token,
        # verifying transaction_id consistency.
        if event.event_type.startswith("invoice."):
            ext_id = event.data.get("external_order_id")
            if ext_id is None and isinstance(event.data.get("order"), dict):
                ext_id = event.data["order"].get("external_id")
            if isinstance(ext_id, str) and ext_id and len(ext_id) <= 64 and not contains_control_char(ext_id):
                matched = Payment._default_manager.filter(token=ext_id).first()
                if matched is not None:
                    bound_tx = getattr(matched, "transaction_id", "") or ""
                    if clean_inv is not None and bound_tx not in ("", clean_inv):
                        raise PaymentError(
                            "Webhook event invoice_id does not match the target payment.",
                            code=400,
                        )
                    return str(matched.token)

        return None

    def _validate_settled_amount_and_currency(
        self,
        payment: Any,
        event: PaymosWebhookEvent,
    ) -> HttpResponse | None:
        """Verify settled webhook currency and amount cover ``payment.total`` (zero short-pay confirmation)."""
        payment_cur = (getattr(payment, "currency", "") or "").upper()
        payment_total = getattr(payment, "total", Decimal("0.00"))
        if not isinstance(payment_total, Decimal):
            payment_total = Decimal(str(payment_total))

        order_obj = event.data.get("order")
        if order_obj is not None:
            if not isinstance(order_obj, dict):
                return django_problem_response(
                    build_problem_details(
                        400,
                        "invalid_payload",
                        "Webhook event order field must be a JSON object.",
                    )
                )
            order_cur = order_obj.get("currency")
            if order_cur is not None:
                if not isinstance(order_cur, str) or order_cur.upper() != payment_cur:
                    return django_problem_response(
                        build_problem_details(
                            400,
                            "currency_mismatch",
                            "Webhook order currency does not match payment currency.",
                        )
                    )
            order_amt = order_obj.get("amount")
            if order_amt is not None:
                if not is_valid_decimal_amount(order_amt):
                    return django_problem_response(
                        build_problem_details(
                            400,
                            "invalid_payload",
                            "Webhook order amount must be a positive decimal string.",
                        )
                    )
                if Decimal(order_amt) < payment_total:
                    return django_problem_response(
                        build_problem_details(
                            400,
                            "amount_mismatch",
                            "Webhook order amount is less than the expected payment total.",
                        )
                    )

        # Always inspect event.data.payment when present:
        # - Validate decimal syntax on expected / paid / paid_amount / received.
        # - For invoice.paid_over, require strict paid >= expected (and >= payment_total when order absent).
        # - For invoice.paid, allow Paymos merchant underpayment tolerance (0..2%, default 0.1%, floor 0.98x)
        #   while still enforcing strict order.amount >= payment_total (or payment.expected >= payment_total when order absent).
        pay_obj = event.data.get("payment")
        if pay_obj is not None:
            if not isinstance(pay_obj, dict):
                return django_problem_response(
                    build_problem_details(
                        400,
                        "invalid_payload",
                        "Webhook event payment field must be a JSON object.",
                    )
                )

            min_paid_ratio = (
                Decimal("1.00")
                if event.event_type == "invoice.paid_over"
                else Decimal("0.98")
            )

            raw_expected = pay_obj.get("expected")
            expected_dec: Decimal | None = None
            if raw_expected is not None:
                if not is_valid_decimal_amount(raw_expected):
                    return django_problem_response(
                        build_problem_details(
                            400,
                            "invalid_payload",
                            "Webhook payment expected amount must be a positive decimal string.",
                        )
                    )
                expected_dec = Decimal(raw_expected)

            for paid_key in ("paid", "paid_amount", "received"):
                raw_paid = pay_obj.get(paid_key)
                if raw_paid is not None:
                    if not is_valid_decimal_amount(raw_paid):
                        return django_problem_response(
                            build_problem_details(
                                400,
                                "invalid_payload",
                                "Webhook payment amount must be a positive decimal string.",
                            )
                        )
                    if expected_dec is not None and Decimal(raw_paid) < expected_dec * min_paid_ratio:
                        return django_problem_response(
                            build_problem_details(
                                400,
                                "amount_mismatch",
                                "Webhook paid crypto amount is less than the expected invoice amount.",
                            )
                        )

            if order_obj is None:
                pay_cur = pay_obj.get("currency")
                if is_crypto_currency(payment_cur):
                    if not isinstance(pay_cur, str) or pay_cur.upper() != payment_cur:
                        return django_problem_response(
                            build_problem_details(
                                400,
                                "currency_mismatch",
                                "Webhook payment currency does not match expected crypto/gold invoice currency.",
                            )
                        )
                if isinstance(pay_cur, str) and pay_cur.upper() == payment_cur:
                    if expected_dec is not None and expected_dec < payment_total:
                        return django_problem_response(
                            build_problem_details(
                                400,
                                "amount_mismatch",
                                "Webhook expected amount is less than the expected payment total.",
                            )
                        )
                    for key in ("paid", "paid_amount", "received"):
                        raw_amt = pay_obj.get(key)
                        if raw_amt is not None:
                            if not is_valid_decimal_amount(raw_amt):
                                return django_problem_response(
                                    build_problem_details(
                                        400,
                                        "invalid_payload",
                                        "Webhook payment amount must be a positive decimal string.",
                                    )
                                )
                            if Decimal(raw_amt) < payment_total * min_paid_ratio:
                                return django_problem_response(
                                    build_problem_details(
                                        400,
                                        "amount_mismatch",
                                        "Webhook settled amount is less than the expected payment total.",
                                    )
                                )
        return None

    def process_data(self, payment: Any, request: HttpRequest) -> HttpResponse:
        """Verify and atomically apply an authenticated Paymos webhook event to ``payment``."""
        try:
            event, verification = verify_django_webhook_request(
                request,
                self._webhook_secret,
                secondary_webhook_secret=self._secondary_webhook_secret,
                tolerance_seconds=self._tolerance_seconds,
                now_seconds=self._clock(),
                max_body_bytes=self._max_body_bytes,
                require_json_content_type=True,
                reject_floats=True,
            )
        except WebhookError as exc:
            return webhook_error_to_response(exc)

        # 1. Fail-closed environment enforcement (409 Conflict on live/sandbox mismatch).
        raw_is_test = event.data.get("is_test")
        if not isinstance(raw_is_test, bool):
            return django_problem_response(
                build_problem_details(
                    400,
                    "invalid_payload",
                    "Webhook event data must include a boolean is_test environment flag.",
                )
            )
        if raw_is_test != self.is_sandbox:
            return django_problem_response(
                build_problem_details(
                    409,
                    "environment_mismatch",
                    "Webhook event environment does not match configured Paymos API key environment.",
                )
            )

        # 2. Validate event invoice_id syntax before locking.
        event_invoice_id = event.data.get("invoice_id")
        if not isinstance(event_invoice_id, str) or not event_invoice_id:
            return django_problem_response(
                build_problem_details(
                    400,
                    "invoice_mismatch",
                    "Webhook event invoice_id is missing.",
                )
            )
        try:
            clean_event_inv = validate_prefixed_invoice_id(event_invoice_id)
        except ValueError:
            return django_problem_response(
                build_problem_details(
                    400,
                    "invoice_mismatch",
                    "Webhook event invoice_id is malformed.",
                )
            )

        event_type = event.event_type

        # 3. Validate wire data.status consistency for known invoice & refund events.
        if event_type in _EVENT_TO_WIRE_STATUS:
            raw_wire_status = event.data.get("status")
            if raw_wire_status is not None and raw_wire_status != _EVENT_TO_WIRE_STATUS[event_type]:
                return django_problem_response(
                    build_problem_details(
                        400,
                        "invalid_payload",
                        "Webhook event data.status conflicts with event_type.",
                    )
                )
        elif event_type == "invoice.paid_late":
            raw_wire_status = event.data.get("status")
            if raw_wire_status is not None and raw_wire_status not in ("expired", "underpaid"):
                return django_problem_response(
                    build_problem_details(
                        400,
                        "invalid_payload",
                        "invoice.paid_late must retain terminal status 'expired' or 'underpaid'.",
                    )
                )
            paid_late_at = event.data.get("paid_late_at")
            if paid_late_at is not None and (
                isinstance(paid_late_at, bool)
                or not isinstance(paid_late_at, int)
                or not (1 <= paid_late_at <= MAX_UNIX_TIMESTAMP)
            ):
                return django_problem_response(
                    build_problem_details(
                        400,
                        "invalid_payload",
                        "invoice.paid_late paid_late_at must be a positive Unix timestamp.",
                    )
                )
        elif _is_refund_completed_event(event):
            raw_refund_status = event.data.get("status")
            if raw_refund_status is not None and raw_refund_status != "completed":
                return django_problem_response(
                    build_problem_details(
                        400,
                        "invalid_payload",
                        "Refund completion event data.status must be 'completed'.",
                    )
                )

        # 4. Atomic row-locked read-verify-mutate-signal block (signal failure rolls back dedup & state!).
        with transaction.atomic():
            if getattr(payment, "pk", None) is not None:
                locked = type(payment)._default_manager.select_for_update().get(pk=payment.pk)
                for fname in _SYNCED_PAYMENT_FIELDS:
                    if hasattr(locked, fname):
                        setattr(payment, fname, getattr(locked, fname))

            payment_invoice_id = getattr(payment, "transaction_id", "") or ""
            if (
                not isinstance(payment_invoice_id, str)
                or not payment_invoice_id
                or not hmac.compare_digest(clean_event_inv, payment_invoice_id)
            ):
                return django_problem_response(
                    build_problem_details(
                        400,
                        "invoice_mismatch",
                        "Webhook event invoice_id does not match the target payment's transaction_id.",
                    )
                )

            extra = _load_extra_data(payment)

            # Verify external_order_id binding ONLY on invoice.* events.
            # Refund webhooks (withdrawal.completed) carry the refund's own external_order_id
            # (e.g. "refund-full-<token>" or "refund-order-1"), while invoice_id already binds them.
            if event_type.startswith("invoice."):
                event_ext_id = event.data.get("external_order_id")
                if event_ext_id is None and isinstance(event.data.get("order"), dict):
                    event_ext_id = event.data["order"].get("external_id")
                expected_ext_id = extra.get("paymos_external_order_id") or getattr(payment, "token", "")
                if (
                    isinstance(event_ext_id, str)
                    and event_ext_id
                    and isinstance(expected_ext_id, str)
                    and expected_ext_id
                    and not hmac.compare_digest(event_ext_id, expected_ext_id)
                ):
                    return django_problem_response(
                        build_problem_details(
                            400,
                            "order_mismatch",
                            "Webhook external_order_id does not match the target payment.",
                        )
                    )

            # Verify settled amount & currency BEFORE dedup/mutation on invoice.paid / invoice.paid_over.
            if event_type in ("invoice.paid", "invoice.paid_over"):
                mismatch_resp = self._validate_settled_amount_and_currency(payment, event)
                if mismatch_resp is not None:
                    return mismatch_resp

            # Idempotent event deduplication inside the atomic lock.
            processed_events = extra.get("paymos_processed_events")
            if not isinstance(processed_events, list):
                processed_events = []
            if event.event_id in processed_events:
                return _json_ok_response(
                    {
                        "received": True,
                        "duplicate": True,
                        "applied": False,
                        "event_id": event.event_id,
                        "event_type": event.event_type,
                        "payment_status": payment.status,
                    }
                )

            applied = False
            current_status = payment.status

            if event_type in ("invoice.paid", "invoice.paid_over"):
                # Monotonic: NEVER promote terminal REJECTED/ERROR/CANCELLED or mutate CONFIRMED/REFUNDED!
                if current_status not in _TERMINAL_PAYMENT_STATUSES:
                    captured = self._resolve_captured_amount(payment, event)
                    payment.captured_amount = captured
                    extra["paymos_invoice_status"] = _EVENT_TO_WIRE_STATUS[event_type]
                    extra["paymos_last_event_id"] = event.event_id
                    extra["paymos_last_event_type"] = event_type
                    extra["paymos_matched_secret_slot"] = verification.matched_secret_slot
                    self._record_payment_settlement_details(extra, event)
                    self._append_processed_event(extra, processed_events, event.event_id)
                    _save_extra_data(payment, extra)
                    payment.save(update_fields=["captured_amount", "extra_data"])
                    payment.change_status(
                        PaymentStatus.CONFIRMED,
                        message=f"Paymos invoice settled ({event_type}).",
                    )
                    applied = True
                else:
                    self._append_audit_note(
                        extra,
                        f"Ignored {event_type} ({event.event_id}): payment already terminal ({current_status}); manual review required if funds arrived.",
                    )
                    self._append_processed_event(extra, processed_events, event.event_id)
                    _save_extra_data(payment, extra)
                    payment.save(update_fields=["extra_data"])

            elif event_type in _OPEN_INVOICE_EVENTS:
                if current_status not in _TERMINAL_PAYMENT_STATUSES:
                    extra["paymos_invoice_status"] = _EVENT_TO_WIRE_STATUS[event_type]
                    extra["paymos_last_event_id"] = event.event_id
                    extra["paymos_last_event_type"] = event_type
                    self._append_processed_event(extra, processed_events, event.event_id)
                    _save_extra_data(payment, extra)
                    payment.save(update_fields=["extra_data"])
                    if current_status != PaymentStatus.WAITING:
                        payment.change_status(
                            PaymentStatus.WAITING,
                            message=f"Paymos invoice update ({event_type}).",
                        )
                    applied = True
                else:
                    self._append_audit_note(
                        extra,
                        f"Ignored open event {event_type} ({event.event_id}): payment already {current_status}.",
                    )
                    self._append_processed_event(extra, processed_events, event.event_id)
                    _save_extra_data(payment, extra)
                    payment.save(update_fields=["extra_data"])

            elif event_type in ("invoice.expired", "invoice.cancelled", "invoice.underpaid"):
                if current_status not in _TERMINAL_PAYMENT_STATUSES:
                    if event_type == "invoice.expired":
                        target_status = PaymentStatus.REJECTED
                    elif event_type == "invoice.underpaid":
                        target_status = PaymentStatus.ERROR
                    else:
                        target_status = _CANCELLED_STATUS
                    extra["paymos_invoice_status"] = _EVENT_TO_WIRE_STATUS[event_type]
                    extra["paymos_last_event_id"] = event.event_id
                    extra["paymos_last_event_type"] = event_type
                    self._append_processed_event(extra, processed_events, event.event_id)
                    _save_extra_data(payment, extra)
                    payment.save(update_fields=["extra_data"])
                    payment.change_status(
                        target_status,
                        message=f"Paymos invoice closed ({event_type}).",
                    )
                    applied = True
                else:
                    self._append_audit_note(
                        extra,
                        f"Ignored {event_type} ({event.event_id}): payment already terminal ({current_status}).",
                    )
                    self._append_processed_event(extra, processed_events, event.event_id)
                    _save_extra_data(payment, extra)
                    payment.save(update_fields=["extra_data"])

            elif event_type == "invoice.paid_late":
                raw_wire_status = event.data.get("status")
                paid_late_at = event.data.get("paid_late_at")
                wire_status = raw_wire_status if isinstance(raw_wire_status, str) else "expired"
                extra["paymos_paid_late"] = True
                extra["paymos_paid_late_at"] = paid_late_at if paid_late_at is not None else event.occurred_at
                extra["paymos_last_event_id"] = event.event_id
                extra["paymos_last_event_type"] = event_type
                self._append_audit_note(
                    extra,
                    f"Late funds received after terminal {wire_status} (paid_late_at={extra['paymos_paid_late_at']}, event={event.event_id}); manual review or refund required.",
                )
                self._append_processed_event(extra, processed_events, event.event_id)
                if current_status not in _TERMINAL_PAYMENT_STATUSES:
                    extra["paymos_invoice_status"] = wire_status
                    _save_extra_data(payment, extra)
                    payment.save(update_fields=["extra_data"])
                    terminal_status = (
                        PaymentStatus.ERROR if wire_status == "underpaid" else PaymentStatus.REJECTED
                    )
                    payment.change_status(
                        terminal_status,
                        message=f"Paymos invoice received late payment after {wire_status}.",
                    )
                    applied = True
                else:
                    _save_extra_data(payment, extra)
                    payment.save(update_fields=["extra_data"])

            elif _is_refund_completed_event(event):
                refund_mode = event.data.get("mode")
                extra["paymos_last_event_id"] = event.event_id
                extra["paymos_last_event_type"] = event_type
                if isinstance(event.data.get("withdrawal_id"), str):
                    extra["paymos_refund_withdrawal_id"] = event.data["withdrawal_id"]
                if isinstance(refund_mode, str) and refund_mode in REFUND_MODES:
                    extra["paymos_refund_mode"] = refund_mode

                is_full_refund = refund_mode == "full" or (
                    refund_mode is None and event_type == "refund.completed"
                )
                if is_full_refund and current_status == PaymentStatus.CONFIRMED:
                    payment.captured_amount = Decimal("0.00")
                    self._append_processed_event(extra, processed_events, event.event_id)
                    _save_extra_data(payment, extra)
                    payment.save(update_fields=["captured_amount", "extra_data"])
                    payment.change_status(
                        PaymentStatus.REFUNDED,
                        message=f"Paymos refund completed ({event.event_id}).",
                    )
                    applied = True
                elif refund_mode == "overpayment":
                    self._append_audit_note(
                        extra,
                        f"Paymos overpayment refund completed ({event.event_id}); order remains {current_status}.",
                    )
                    self._append_processed_event(extra, processed_events, event.event_id)
                    _save_extra_data(payment, extra)
                    payment.save(update_fields=["extra_data"])
                else:
                    self._append_audit_note(
                        extra,
                        f"Recorded refund event ({event.event_id}, mode={refund_mode!r}) without status transition (current={current_status}).",
                    )
                    self._append_processed_event(extra, processed_events, event.event_id)
                    _save_extra_data(payment, extra)
                    payment.save(update_fields=["extra_data"])
            else:
                self._append_audit_note(
                    extra,
                    f"Recorded non-terminal Paymos webhook {event_type} ({event.event_id}).",
                )
                self._append_processed_event(extra, processed_events, event.event_id)
                _save_extra_data(payment, extra)
                payment.save(update_fields=["extra_data"])

        return _json_ok_response(
            {
                "received": True,
                "duplicate": False,
                "applied": applied,
                "event_id": event.event_id,
                "event_type": event.event_type,
                "payment_status": payment.status,
            }
        )

    def _resolve_captured_amount(self, payment: Any, event: PaymosWebhookEvent) -> Decimal:
        order_obj = event.data.get("order")
        payment_cur = (getattr(payment, "currency", "") or "").upper()
        if isinstance(order_obj, dict):
            order_cur = order_obj.get("currency")
            order_amt = order_obj.get("amount")
            if (
                isinstance(order_cur, str)
                and order_cur.upper() == payment_cur
                and is_valid_decimal_amount(order_amt)
            ):
                return Decimal(order_amt)
        pay_obj = event.data.get("payment")
        if isinstance(pay_obj, dict):
            pay_cur = pay_obj.get("currency")
            for key in ("paid", "received", "expected"):
                raw_amt = pay_obj.get(key)
                if (
                    isinstance(pay_cur, str)
                    and pay_cur.upper() == payment_cur
                    and is_valid_decimal_amount(raw_amt)
                ):
                    return Decimal(raw_amt)
        total = getattr(payment, "total", Decimal("0.00"))
        return total if isinstance(total, Decimal) else Decimal(str(total))

    def _record_payment_settlement_details(
        self,
        extra: dict[str, Any],
        event: PaymosWebhookEvent,
    ) -> None:
        pay_obj = event.data.get("payment")
        if not isinstance(pay_obj, dict):
            return
        for src, dst in (
            ("network", "paymos_network"),
            ("currency", "paymos_crypto_currency"),
            ("expected", "paymos_crypto_expected"),
            ("paid", "paymos_crypto_paid"),
        ):
            val = pay_obj.get(src)
            if isinstance(val, str) and val and not contains_control_char(val):
                extra[dst] = val[:128]

    def _append_processed_event(
        self,
        extra: dict[str, Any],
        processed_events: list[str],
        event_id: str,
    ) -> None:
        updated = [e for e in processed_events if isinstance(e, str)]
        updated.append(event_id)
        extra["paymos_processed_events"] = updated[-_MAX_RECORDED_EVENTS:]

    def _append_audit_note(self, extra: dict[str, Any], note: str) -> None:
        notes = extra.get("paymos_audit_notes")
        if not isinstance(notes, list):
            notes = []
        notes.append(sanitize_for_display(note, self._active_secrets())[:300])
        extra["paymos_audit_notes"] = notes[-_MAX_AUDIT_NOTES:]

    def _assert_stored_environment_matches(self, extra: dict[str, Any]) -> None:
        stored_env = extra.get("paymos_environment")
        if stored_env is None or stored_env == "":
            return
        if not isinstance(stored_env, str) or stored_env.strip() != self.environment.value:
            raise PaymentError(
                "Stored payment environment does not match configured Paymos API key environment.",
                code="environment_mismatch",
            )

    def refund(
        self,
        payment: Any,
        amount: Decimal | None = None,
        *,
        mode: str = "full",
        external_order_id: str | None = None,
    ) -> Decimal:
        """Create a server-calculated Paymos refund via ``POST /v1/refunds`` and return exact refunded ``Decimal``."""
        if getattr(payment, "status", None) != PaymentStatus.CONFIRMED:
            raise PaymentError(
                "Only confirmed Paymos payments can be refunded.",
                code="invalid_payment_status",
            )

        captured = getattr(payment, "captured_amount", Decimal("0.00"))
        if not isinstance(captured, Decimal) or not captured.is_finite() or captured <= Decimal("0"):
            raise PaymentError(
                "Payment has no positive captured_amount available to refund.",
                code="invalid_payment_status",
            )

        invoice_id = getattr(payment, "transaction_id", "") or ""
        try:
            clean_invoice_id = validate_prefixed_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymentError(
                "Payment has no valid Paymos invoice_id (inv_*) to refund.",
                code="invalid_transaction_id",
            ) from exc

        if not isinstance(mode, str) or mode not in REFUND_MODES:
            raise PaymentError(
                "Refund mode must be 'full' or 'overpayment'.",
                code="invalid_refund_mode",
            )

        extra = _load_extra_data(payment)
        self._assert_stored_environment_matches(extra)

        if mode == "full" and str(extra.get("paymos_invoice_status") or "").strip().lower() == "paid_over":
            raise PaymentError(
                "Overpaid invoices cannot be refunded in 'full' mode; use 'overpayment' or reconcile manually.",
                code="paid_over_full_refund_unsupported",
            )

        if amount is not None:
            if isinstance(amount, bool) or not isinstance(amount, Decimal) or not amount.is_finite():
                raise PaymentError(
                    "Refund amount must be a finite positive Decimal (never float).",
                    code="invalid_amount",
                )
            if amount <= Decimal("0"):
                raise PaymentError(
                    "Refund amount must be strictly greater than zero.",
                    code="invalid_amount",
                )
            if amount > captured:
                raise PaymentError(
                    "Refund amount cannot exceed payment.captured_amount.",
                    code="amount_exceeds_captured",
                )
            if mode == "full" and amount != captured:
                raise PaymentError(
                    "Paymos refunds are server-calculated ('full' or 'overpayment') "
                    "and do not support arbitrary partial amounts.",
                    code="partial_refund_unsupported",
                )

        if external_order_id is None:
            token_base = str(getattr(payment, "token", "") or clean_invoice_id)
            candidate_ext = f"refund-{mode}-{token_base}"[:128]
        else:
            candidate_ext = external_order_id

        try:
            clean_ext_id = validate_external_order_id(candidate_ext)
        except ValueError as exc:
            raise PaymentError("Invalid refund external_order_id.", code="invalid_order_id") from exc

        try:
            refund_resp = self._client.create_refund(
                invoice_id=clean_invoice_id,
                external_order_id=clean_ext_id,
                mode=mode,
            )
        except PaymosApiError as exc:
            raise PaymentError(
                "Paymos rejected the refund request.",
                code=exc.code or exc.status,
                gateway_message=exc.problem.to_safe_summary(),
            ) from exc
        except PaymosError as exc:
            raise PaymentError(
                "Failed to create Paymos refund.",
                code="gateway_error",
                gateway_message=sanitize_for_display(str(exc), self._active_secrets()),
            ) from exc

        resp_invoice_id = refund_resp.get("invoice_id")
        if not isinstance(resp_invoice_id, str) or not hmac.compare_digest(
            resp_invoice_id, clean_invoice_id
        ):
            raise PaymentError(
                "Paymos refund response invoice_id did not match target invoice.",
                code="invalid_gateway_response",
            )
        resp_mode = refund_resp.get("mode")
        if resp_mode != mode:
            raise PaymentError(
                "Paymos refund response mode did not match requested refund mode.",
                code="invalid_gateway_response",
            )
        resp_is_test = refund_resp.get("is_test")
        if resp_is_test is not None:
            if not isinstance(resp_is_test, bool) or resp_is_test != self.is_sandbox:
                raise PaymentError(
                    "Paymos refund environment did not match configured API key environment.",
                    code="environment_mismatch",
                )

        raw_amount = refund_resp.get("amount")
        if not is_valid_decimal_amount(raw_amount):
            raise PaymentError(
                "Paymos refund response returned an invalid amount.",
                code="invalid_gateway_response",
            )
        try:
            refunded_crypto_decimal = Decimal(raw_amount)
        except InvalidOperation as exc:
            raise PaymentError(
                "Paymos refund response amount could not be parsed as Decimal.",
                code="invalid_gateway_response",
            ) from exc
        if not refunded_crypto_decimal.is_finite() or refunded_crypto_decimal <= Decimal("0"):
            raise PaymentError(
                "Paymos refund response returned a non-positive amount.",
                code="invalid_gateway_response",
            )

        extra["paymos_refund_withdrawal_id"] = str(refund_resp.get("withdrawal_id", ""))
        extra["paymos_refund_mode"] = str(resp_mode)
        extra["paymos_refund_status"] = str(refund_resp.get("status", "created"))
        extra["paymos_refund_amount"] = raw_amount
        if isinstance(refund_resp.get("currency"), str):
            extra["paymos_refund_currency"] = refund_resp["currency"]
        _save_extra_data(payment, extra)
        payment.save(update_fields=["extra_data"])

        # For full refunds, return payment.captured_amount (in payment.currency) so
        # BasePayment.refund() cleanly zeroes captured_amount and sets REFUNDED across
        # all 45 fiat currencies as well as crypto-denominated payments.
        if mode == "full":
            return captured
        return refunded_crypto_decimal

    def cancel(self, payment: Any, *, reason: str = "Cancelled by merchant") -> None:
        """Cancel an awaiting Paymos invoice via ``POST /v1/invoices/{id}/cancel``."""
        invoice_id = getattr(payment, "transaction_id", "") or ""
        try:
            clean_invoice_id = validate_prefixed_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymentError(
                "Payment has no valid Paymos invoice_id (inv_*) to cancel.",
                code="invalid_transaction_id",
            ) from exc

        if payment.status not in (PaymentStatus.WAITING, PaymentStatus.INPUT):
            raise PaymentError(
                "Only waiting or input Paymos invoices can be cancelled.",
                code="invoice_cannot_be_cancelled",
            )

        extra = _load_extra_data(payment)
        self._assert_stored_environment_matches(extra)

        try:
            resp = self._client.cancel_invoice(clean_invoice_id, reason)
        except PaymosApiError as exc:
            raise PaymentError(
                "Paymos rejected the invoice cancellation request.",
                code=exc.code or exc.status,
                gateway_message=exc.problem.to_safe_summary(),
            ) from exc
        except PaymosError as exc:
            raise PaymentError(
                "Failed to cancel Paymos invoice.",
                code="gateway_error",
                gateway_message=sanitize_for_display(str(exc), self._active_secrets()),
            ) from exc

        extra["paymos_invoice_status"] = str(resp.get("status", "cancelled"))
        _save_extra_data(payment, extra)
        payment.save(update_fields=["extra_data"])

    def capture(self, payment: Any, amount: Decimal | None = None) -> Decimal:
        """Paymos settles incoming crypto transfers automatically without two-step pre-auth capture."""
        raise NotImplementedError(
            "Paymos settles incoming crypto payments automatically and does not support "
            "two-step card pre-authorization capture."
        )

    def release(self, payment: Any, *, reason: str = "Released by merchant") -> None:
        """Cancel an awaiting Paymos invoice when still open; otherwise raise ``NotImplementedError``."""
        if (
            payment.status in (PaymentStatus.WAITING, PaymentStatus.INPUT)
            and getattr(payment, "transaction_id", "")
        ):
            self.cancel(payment, reason=reason)
            payment.change_status(_CANCELLED_STATUS, message="Paymos invoice cancelled via release().")
            return
        raise NotImplementedError(
            "Paymos does not support card pre-authorization release; use cancel() for "
            "awaiting invoices or refund() for confirmed payments."
        )
