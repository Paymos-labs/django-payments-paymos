# Changelog

All notable changes to `django-payments-paymos` are documented in this file.

## [Unreleased]

## [1.0.2] - 2027-01-01

- fix(plugins): enforce fail-closed auth, refund/lock guards, and invoice ownership across 23 plugins

## [1.0.1] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.0] - 2026-12-20

### Added
- `PaymosProvider(BasicProvider)` backend for `django-payments` supporting Hosted Checkout redirect (`get_form` -> `RedirectNeeded`), authenticated webhook processing (`process_data`), static webhook routing (`get_token_from_request`), server-calculated refunds (`refund` via `POST /v1/refunds`), and awaiting-invoice cancellation (`cancel` / `release` via `POST /v1/invoices/{id}/cancel`).
- Zero-extra-dependency stdlib HTTP/HTTPS client locked to `https://api.paymos.io` with TLS 1.2+, SSRF IPv4/IPv6 blocking, single-lookup DNS IP pinning, monotonic `_DeadlineSocket` anti-Slowloris timeouts, bounded streaming decompression, and `strict_json_loads(reject_floats=True)` on financial responses.
- Canonical Paymos Merchant API v1 HMAC-SHA256 request signer (`Authorization: HMAC-SHA256 {api_key}:{base64_hmac}` + `X-Request-Timestamp`) and constant-time branchless `X-Webhook-Signature` verifier with dual-secret rotation and strict HTTP framing (`405` -> `413` -> `415` -> `400` -> `415` -> `401` -> `400`).
- Canonical Paymos asset, network, currency (45 ISO 4217 fiats, 4 stablecoins `USDT`/`USDC`/`USD1`/`DAI`, gold-backed `XAUT`), 9 `InvoiceStatus`, and 18 webhook event catalog with exact integer string slicing `format_minor_amount()` and `Decimal` formatting `format_amount_for_currency()`.
- RFC 9457 `ProblemDetails` builder/parser/Django `HttpResponse` adapter and linear-time O(N) secret redactor and ANSI control scrubber.
- Full pinned 20/20 Paymos SDK conformance vector suite (`tests/fixtures/contract.json`) and real `django-payments` SQLite E2E test coverage.
