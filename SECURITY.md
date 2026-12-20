# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@paymos.io** rather than opening a public GitHub issue.

Include:
- Affected version of `django-payments-paymos` and `django-payments` / `Django`
- Minimal reproduction steps
- Expected vs. observed behavior

We acknowledge reports within 2 business days and coordinate fixes before public disclosure.

## Security Guarantees in `django-payments-paymos`

- **Single Canonical API Origin & Anti-SSRF Pinning:** All Paymos Merchant API v1 requests target `https://api.paymos.io` (for both Production and Sandbox, selected solely by API key prefix `pk_live_*` vs `pk_test_*`) over TLS 1.2+ with X.509 certificate/hostname verification, single-lookup DNS IP pinning blocking private/metadata/reserved IPv4 & IPv6 ranges, zero HTTP redirects, monotonic wall-clock deadlines, and bounded streaming response decoding. Plaintext loopback (`http://127.0.0.1[:port]`, `http://localhost[:port]`, `http://[::1][:port]`) requires explicit `allow_loopback_http=True`.
- **Hosted Checkout Allowlist:** Returned checkout URLs are strictly validated against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` with matching invoice ID before raising `payments.RedirectNeeded`.
- **Constant-Time Webhook Verification & Dual-Secret Rotation:** `PaymosProvider.process_data()` enforces strict HTTP framing (`405` + `Allow: POST`, `413` 1 MiB streaming cap before UTF-8 decoding, `415` `Content-Encoding` / `Content-Type`, `400` RFC 9110 header syntax & forbidden alias rejection, `401` branchless `hmac.compare_digest` across all `(secret_slot, v1)` pairs with primary-secret requirement and zero secret-presence oracle, `400` strict RFC 8259 JSON & envelope validation).
- **Binding & Monotonic State Transitions:** Webhooks are bound to `payment.transaction_id` (`400` on cross-invoice spoofing) and live/sandbox environment (`409` on cross-environment replay), never downgrade terminal `CONFIRMED`/`REFUNDED` states, and treat `invoice.paid_late` additively without un-expiring terminal invoices.
- **RFC 9457 Problem Details & O(N) Secret Redaction:** All HTTP error responses emit `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store` without leaking exception text or secrets.
