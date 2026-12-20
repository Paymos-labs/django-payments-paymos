# django-payments-paymos

[![PyPI](https://img.shields.io/pypi/v/django-payments-paymos.svg)](https://pypi.org/project/django-payments-paymos/)
[![Python](https://img.shields.io/pypi/pyversions/django-payments-paymos.svg)](https://pypi.org/project/django-payments-paymos/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Community payment backend for [`django-payments`](https://django-payments.readthedocs.io/en/latest/backends.html) integrating [Paymos](https://paymos.io/) Hosted Checkout, constant-time HMAC-SHA256 webhooks, invoice cancellation, and server-calculated refunds.

## About Paymos

[Paymos](https://paymos.io/) is a custodial crypto payment processor with unified double-entry merchant balances per asset:

- **4 stablecoins:** `USDT`, `USDC`, `USD1`, `DAI` (2 invoice decimal places)
- **1 gold-backed asset:** `XAUT` (6 invoice decimal places)
- **13 mainnet deposit networks:** `TRC20` (Tron), `ERC20` (Ethereum), `BEP20` (BNB Smart Chain), `POLYGON` (Polygon), `ARBITRUM` (Arbitrum), `OPTIMISM` (Optimism), `BASE` (Base), `TON` (TON), `AVAX` (Avalanche), `SOL` (Solana), `NEAR` (NEAR, deposit-only), `SUI` (Sui, deposit-only), and `PLASMA` (Plasma)
- **11 mainnet withdrawal networks:** all deposit networks except deposit-only `NEAR` and `SUI`
- **45 ISO 4217 fiat invoicing currencies:** exact `0`-decimal (`JPY`, `KRW`, `VND`, `CLP`), `3`-decimal (`BHD`, `KWD`), and `2`-decimal (39 currencies) minor-unit formatting
- **Transparent pricing ([paymos.io/pricing](https://paymos.io/pricing)):** 1.0% standard incoming processing fee (configurable 0–100% payer pass-through; reduced down to 0.3% on request for high-volume merchants) and 0% Paymos withdrawal commission (disclosed subsidised network fee only)
- **Self-serve onboarding:** Sandbox and Production API access without KYC/KYB gating at sign-up

## Features

- **Zero extra third-party HTTP/crypto dependencies:** depends solely on `django-payments` (and `Django`); uses Python's standard library (`http.client`, `ssl`, `hmac`, `hashlib`, `json`, `decimal`) with TLS 1.2+ certificate verification, single-lookup DNS IP pinning with SSRF IPv4/IPv6 blocking, zero HTTP redirects, monotonic wall-clock timeouts, and bounded streaming decompression.
- **Single API origin for Production and Sandbox:** both environments use `https://api.paymos.io` and identical `/v1/*` paths (`/v1/invoices`, `/v1/invoices/{id}`, `/v1/invoices/{id}/cancel`, `/v1/refunds`). Environment selection is strictly driven by API key prefix (`pk_live_*` + `sk_live_*` vs `pk_test_*` + `sk_test_*`).
- **Idiomatic `django-payments` Hosted Checkout flow:** `PaymosProvider.get_form(payment)` validates `payment.currency` and `Decimal` `payment.total`, creates an idempotent Paymos invoice signed with `Authorization: HMAC-SHA256 {api_key}:{base64_hmac}` + `X-Request-Timestamp`, verifies the returned checkout URL against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`, stores `payment.transaction_id`, transitions to `PaymentStatus.WAITING`, and raises `payments.RedirectNeeded`.
- **Hardened webhook processing (`process_data` & `get_token_from_request`):**
  - Strict HTTP framing precedence: `405` (+ `Allow: POST`, rejecting `_method` query overrides and method-override headers without false-405 on UTF-8 or `%25` keys) -> `413` (`1 MiB` streaming cap before UTF-8 decode) -> `415` (`Content-Encoding`) -> `400` (RFC 9110 header syntax, `CL+TE`, forbidden signature aliases, duplicate headers) -> `415` (`Content-Type: application/json`) -> `401` (branchless constant-time `hmac.compare_digest` over `X-Webhook-Signature: t=...,v1=...` with dual-secret rotation and primary-secret fail-closed check) -> `400` (strict RFC 8259 JSON & envelope schema).
  - Strict cross-invoice spoof rejection (`400`), live/sandbox cross-environment replay rejection (`409`), idempotent `event_id` deduplication, monotonic status transitions (never downgrading `CONFIRMED` or `REFUNDED`), additive `invoice.paid_late` handling (preserving terminal `expired`/`underpaid` status and recording `paid_late_at`), and RFC 9457 `application/problem+json; charset=utf-8` error envelopes with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
- **Server-calculated refunds & cancellation:** `payment.refund()` calls `POST /v1/refunds` (`mode="full"` or `mode="overpayment"`) returning the exact refunded `Decimal`; `payment.cancel()` / `provider.release()` cancels open `WAITING` invoices via `POST /v1/invoices/{id}/cancel`.

## Installation

```bash
pip install django-payments-paymos
```

Requires Python 3.10+, Django 4.2+, and `django-payments>=2.0,<5`.

## Configuration

Add `payments_paymos.PaymosProvider` to `PAYMENT_VARIANTS` in your Django `settings.py`:

```python
import os

PAYMENT_HOST = "shop.example.com"
PAYMENT_USES_SSL = True
PAYMENT_MODEL = "orders.Payment"

PAYMENT_VARIANTS = {
    "paymos": (
        "payments_paymos.PaymosProvider",
        {
            "api_key": os.environ["PAYMOS_API_KEY"],              # pk_live_* or pk_test_*
            "api_secret": os.environ["PAYMOS_API_SECRET"],        # sk_live_* or sk_test_*
            "webhook_secret": os.environ["PAYMOS_WEBHOOK_SECRET"],  # whsec_*
            "project_id": os.environ["PAYMOS_PROJECT_ID"],        # prj_*
            # Optional zero-downtime webhook secret rotation:
            "secondary_webhook_secret": os.environ.get("PAYMOS_WEBHOOK_SECRET_PREV"),
            # Optional request timeout (1.0..60.0s, default 15.0) & webhook replay tolerance (0..86400s, default 300):
            "timeout_seconds": 15.0,
            "tolerance_seconds": 300,
            # Optional default crypto asset when payment.currency is unset (USDT, USDC, USD1, DAI, or XAUT):
            "default_pay_currency": "USDT",
        },
    ),
}
```

Include `payments.urls` in your root `urls.py`:

```python
from django.urls import include, path

urlpatterns = [
    path("payments/", include("payments.urls")),
]
```

Configure your Paymos webhook endpoint in the Merchant Dashboard to deliver to either:
- Static provider callback URL: `https://shop.example.com/payments/process/paymos/`
- Per-payment callback URL: `https://shop.example.com/payments/process/<uuid:token>/`

## Usage

### 1. Redirect customers to Paymos Hosted Checkout

```python
from decimal import Decimal
from django.shortcuts import redirect
from payments import RedirectNeeded, get_payment_model

def start_checkout(request):
    Payment = get_payment_model()
    payment = Payment.objects.create(
        variant="paymos",
        description="Annual subscription",
        total=Decimal("49.99"),
        currency="USD",
        billing_email="buyer@example.com",
    )
    try:
        payment.get_form()
    except RedirectNeeded as redirect_to:
        return redirect(str(redirect_to))
```

### 2. Webhook status mapping

| Paymos Webhook Event | `django-payments` `PaymentStatus` | Notes |
| --- | --- | --- |
| `invoice.awaiting_payment`, `invoice.confirming`, `invoice.underpaid_waiting` | `WAITING` | Monotonic — never downgrades terminal states |
| `invoice.paid`, `invoice.paid_over` | `CONFIRMED` | Sets exact `Decimal` `captured_amount`; never downgrades `REFUNDED` |
| `invoice.expired` | `REJECTED` | Never downgrades `CONFIRMED`/`REFUNDED` |
| `invoice.underpaid` | `ERROR` | Never downgrades `CONFIRMED`/`REFUNDED` |
| `invoice.cancelled` | `CANCELLED` (`REJECTED` on `<4.0`) | Never downgrades `CONFIRMED`/`REFUNDED` |
| `invoice.paid_late` | Unchanged terminal status | Additive audit metadata (`paid_late_at`) without un-expiring |
| `withdrawal.completed` (`type="refund"`, `mode="full"`) / `refund.completed` | `REFUNDED` | Transitions `CONFIRMED` -> `REFUNDED` (`captured_amount = 0.00`); `mode="overpayment"` keeps order `CONFIRMED` |

### 3. Refunds and cancellations

```python
# Full server-calculated refund via POST /v1/refunds
payment.refund()

# Cancel an awaiting invoice via POST /v1/invoices/{id}/cancel
payment.cancel()
```

## Documentation

- [Paymos API Overview](https://paymos.io/docs/overview)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Server SDKs](https://paymos.io/docs/server-sdks)

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities privately to **security@paymos.io**.

## License

MIT License. Copyright (c) 2026 Paymos Labs.
