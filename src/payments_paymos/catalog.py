"""Canonical Paymos Merchant API catalog, constants, origin lock, amount & URL validation.

Zero-drift alignment with the Paymos Merchant API v1 contract:
- Single shared API host (``https://api.paymos.io``) for both Production and Sandbox
  (loopback ``http://127.0.0.1[:port]``, ``http://localhost[:port]``, and
  ``http://[::1][:port]`` allowed ONLY when explicit ``bool`` ``allow_loopback_http=True``)
- Strict Hosted Checkout URL allowlist (``https://checkout.paymos.io/invoice/{id}``
  and ``https://pay.paymos.io/i/{id}``)
- Custodial crypto payment processor with unified double-entry merchant balances per asset
- 4 stablecoins (``USDT``, ``USDC``, ``USD1``, ``DAI``; 2 invoice decimals) kept
  strictly separate from gold-backed ``XAUT`` (6 invoice decimals)
- 13 mainnet invoice deposit networks and 11 withdrawal / Payment Channel networks
  (``NEAR`` and ``SUI`` are deposit-only)
- 45 ISO 4217 fiat invoicing currencies with exact 0dp/2dp/3dp minor units
- 9 canonical ``InvoiceStatus`` values and 18 canonical webhook event types
- Standard 1.0% incoming processing fee (0.3% on request for high-volume merchants)
  and 0% Paymos withdrawal commission (disclosed subsidised network fee only)
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from decimal import Decimal, InvalidOperation, Overflow, localcontext
from enum import Enum
from types import MappingProxyType
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from ._version import __version__
from .redactor import (
    MAX_DECODE_PASSES,
    contains_anchored_secret_prefix,
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
)

__all__ = (
    "API_BASE_URL",
    "AUTHORIZATION_HEADER",
    "AUTHORIZATION_SCHEME",
    "AUTHORIZATION_SCHEME_PREFIX",
    "CHECKOUT_HOSTS",
    "CHECKOUT_INVOICE_PREFIX",
    "CRYPTO_CURRENCIES",
    "CRYPTO_MINOR_UNITS",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_MAX_WEBHOOK_BODY_BYTES",
    "DEFAULT_TIME_MAX_RESPONSE_BYTES",
    "DEFAULT_TIMEOUT_SECONDS",
    "DEFAULT_WEBHOOK_TOLERANCE_SECONDS",
    "DEPOSIT_NETWORKS",
    "DEPOSIT_ONLY_NETWORKS",
    "DOCS_OVERVIEW_URL",
    "DOCS_SERVER_SDKS_URL",
    "DOCS_SUPPORTED_CURRENCIES_URL",
    "DOCS_TESTING_URL",
    "DOCS_WEBHOOKS_URL",
    "DOCS_WEBHOOKS_VERIFY_URL",
    "ERROR_CODES_DOCS_URL",
    "FEE_ON_REQUEST_MIN_PERCENT",
    "FEE_STANDARD_PERCENT",
    "FIAT_CURRENCIES",
    "FIAT_MINOR_UNITS",
    "GOLD_BACKED_ASSETS",
    "HOMEPAGE_URL",
    "HTTP_ERROR_CATEGORIES",
    "HTTP_STATUS_TITLES",
    "INVOICE_CREATE_ALLOWED_FIELDS",
    "INVOICE_STATUS_CATEGORIES",
    "INVOICE_STATUSES",
    "INVOICE_WEBHOOK_EVENTS",
    "MAX_EXTERNAL_ORDER_ID_UTF16",
    "MAX_UNIX_TIMESTAMP",
    "MAX_URL_LENGTH",
    "MAX_WEBHOOK_BODY_BYTES_UPPER_CAP",
    "MAX_WEBHOOK_TOLERANCE_SECONDS",
    "MIN_WEBHOOK_TOLERANCE_SECONDS",
    "NETWORK_METADATA",
    "PACKAGE_VERSION",
    "PAY_INVOICE_PREFIX",
    "PAYMENT_CHANNEL_DEPOSIT_STATUSES",
    "PAYMENT_CHANNEL_NETWORKS",
    "PAYMENT_CHANNEL_STATUSES",
    "PAYMENT_CHANNEL_WEBHOOK_EVENTS",
    "PROBLEM_CONTENT_TYPE",
    "PROBLEM_TYPE_PREFIX",
    "REFUND_MODES",
    "REQUEST_TIMESTAMP_HEADER",
    "SETTLED_INVOICE_STATUSES",
    "STABLECOINS",
    "SUPPORTED_CURRENCIES",
    "SUPPORTED_CURRENCY_MINOR_UNITS",
    "TERMINAL_INVOICE_STATUSES",
    "USER_AGENT",
    "WEBHOOK_EVENTS",
    "WEBHOOK_SIGNATURE_HEADER",
    "WITHDRAWAL_COMMISSION_PERCENT",
    "WITHDRAWAL_NETWORKS",
    "WITHDRAWAL_STATUSES",
    "WITHDRAWAL_WEBHOOK_EVENTS",
    "Catalog",
    "InvoiceStatus",
    "asset_kind",
    "build_hosted_checkout_url",
    "can_transition_invoice_status",
    "catalog_snapshot",
    "currency_minor_units",
    "encode_path_segment",
    "format_amount_for_currency",
    "format_minor_amount",
    "http_error_category",
    "inspect_multi_pass_percent",
    "invoice_status_category",
    "is_crypto_currency",
    "is_deposit_network",
    "is_deposit_only_network",
    "is_fiat_currency",
    "is_gold_backed_asset",
    "is_invoice_status",
    "is_payment_channel_network",
    "is_settled_invoice_status",
    "is_stablecoin",
    "is_supported_currency",
    "is_terminal_invoice_status",
    "is_valid_checkout_url",
    "is_valid_decimal_amount",
    "is_valid_hosted_checkout_url",
    "is_valid_non_negative_decimal_amount",
    "is_webhook_event",
    "is_withdrawal_network",
    "rfc3986_encode",
    "validate_api_base_url",
    "validate_api_path",
    "validate_checkout_url",
    "validate_external_order_id",
    "validate_hosted_checkout_url",
    "validate_http_url",
    "validate_invoice_id",
    "validate_prefixed_invoice_id",
    "validate_project_id",
)

PACKAGE_VERSION = __version__
USER_AGENT = f"paymos-django-payments/{PACKAGE_VERSION}"

# Single canonical API host shared by BOTH Production (pk_live_*/rk_live_*) and
# Sandbox (pk_test_*/rk_test_*).
API_BASE_URL = "https://api.paymos.io"

HOMEPAGE_URL = "https://paymos.io/"
DOCS_OVERVIEW_URL = "https://paymos.io/docs/overview"
DOCS_WEBHOOKS_URL = "https://paymos.io/docs/webhooks"
DOCS_WEBHOOKS_VERIFY_URL = "https://paymos.io/docs/webhooks/verify"
DOCS_SUPPORTED_CURRENCIES_URL = "https://paymos.io/docs/supported-currencies"
DOCS_TESTING_URL = "https://paymos.io/docs/testing"
DOCS_SERVER_SDKS_URL = "https://paymos.io/docs/server-sdks"
ERROR_CODES_DOCS_URL = "https://paymos.io/docs/errors/codes"

CHECKOUT_HOSTS: tuple[str, ...] = ("checkout.paymos.io", "pay.paymos.io")
CHECKOUT_INVOICE_PREFIX = "https://checkout.paymos.io/invoice/"
PAY_INVOICE_PREFIX = "https://pay.paymos.io/i/"

AUTHORIZATION_HEADER = "Authorization"
AUTHORIZATION_SCHEME = "HMAC-SHA256"
AUTHORIZATION_SCHEME_PREFIX = "HMAC-SHA256 "
REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp"
WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature"

PROBLEM_CONTENT_TYPE = "application/problem+json; charset=utf-8"
PROBLEM_TYPE_PREFIX = f"{ERROR_CODES_DOCS_URL}#"

DEFAULT_TIMEOUT_SECONDS = 15.0
DEFAULT_MAX_RESPONSE_BYTES = 1_048_576  # 1 MiB
DEFAULT_TIME_MAX_RESPONSE_BYTES = 65_536  # 64 KiB for unsigned GET /v1/time
DEFAULT_MAX_WEBHOOK_BODY_BYTES = 1_048_576  # 1 MiB
MAX_WEBHOOK_BODY_BYTES_UPPER_CAP = 10_485_760  # 10 MiB
DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300
MIN_WEBHOOK_TOLERANCE_SECONDS = 0
MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400
MAX_UNIX_TIMESTAMP = 999_999_999_999
MAX_URL_LENGTH = 2048
MAX_EXTERNAL_ORDER_ID_UTF16 = 128

# Canonical fee constants (decimal strings to preserve exact precision).
FEE_STANDARD_PERCENT = "1.0"
FEE_ON_REQUEST_MIN_PERCENT = "0.3"
WITHDRAWAL_COMMISSION_PERCENT = "0"

INVOICE_CREATE_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "project_id",
        "amount",
        "currency",
        "external_order_id",
        "network",
        "customer_fee_percent",
        "client_id",
        "products",
    }
)

REFUND_MODES: tuple[str, ...] = ("full", "overpayment")

# 4 supported stablecoins (2 invoice decimal places).
STABLECOINS: tuple[str, ...] = ("USDT", "USDC", "USD1", "DAI")

# 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins).
GOLD_BACKED_ASSETS: tuple[str, ...] = ("XAUT",)

# All 5 supported crypto assets (4 stablecoins + 1 gold-backed asset).
CRYPTO_CURRENCIES: tuple[str, ...] = STABLECOINS + GOLD_BACKED_ASSETS

CRYPTO_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {
        "USDT": 2,
        "USDC": 2,
        "USD1": 2,
        "DAI": 2,
        "XAUT": 6,
    }
)

# Canonical 45 ISO 4217 fiat invoicing currencies mapped to exact minor units:
# - 4 zero-decimal currencies: JPY, KRW, VND, CLP
# - 2 three-decimal currencies: BHD, KWD
# - 39 two-decimal currencies
FIAT_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {
        # 0 decimals (4)
        "JPY": 0,
        "KRW": 0,
        "VND": 0,
        "CLP": 0,
        # 3 decimals (2)
        "BHD": 3,
        "KWD": 3,
        # 2 decimals (39)
        "USD": 2,
        "EUR": 2,
        "GBP": 2,
        "CHF": 2,
        "CAD": 2,
        "AUD": 2,
        "NZD": 2,
        "PLN": 2,
        "CZK": 2,
        "DKK": 2,
        "SEK": 2,
        "NOK": 2,
        "HUF": 2,
        "RUB": 2,
        "UAH": 2,
        "GEL": 2,
        "CNY": 2,
        "HKD": 2,
        "INR": 2,
        "IDR": 2,
        "MYR": 2,
        "PHP": 2,
        "THB": 2,
        "PKR": 2,
        "SGD": 2,
        "BRL": 2,
        "MXN": 2,
        "ARS": 2,
        "TRY": 2,
        "AED": 2,
        "ILS": 2,
        "NGN": 2,
        "ZAR": 2,
        "BDT": 2,
        "BMD": 2,
        "LKR": 2,
        "MMK": 2,
        "SAR": 2,
        "TWD": 2,
    }
)

FIAT_CURRENCIES: tuple[str, ...] = tuple(FIAT_MINOR_UNITS.keys())

SUPPORTED_CURRENCY_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {**FIAT_MINOR_UNITS, **CRYPTO_MINOR_UNITS}
)
SUPPORTED_CURRENCIES: tuple[str, ...] = FIAT_CURRENCIES + CRYPTO_CURRENCIES

# 13 mainnet invoice deposit networks.
DEPOSIT_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
    "PLASMA",
)

# 11 mainnet withdrawal and Payment Channel networks (NEAR and SUI are deposit-only).
WITHDRAWAL_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
)
PAYMENT_CHANNEL_NETWORKS: tuple[str, ...] = WITHDRAWAL_NETWORKS
DEPOSIT_ONLY_NETWORKS: tuple[str, ...] = ("NEAR", "SUI")

NETWORK_METADATA: Mapping[str, Mapping[str, Any]] = MappingProxyType(
    {
        "TRC20": MappingProxyType({"display_name": "Tron", "address_group": "Tron", "deposit_only": False}),
        "ERC20": MappingProxyType({"display_name": "Ethereum", "address_group": "EVM", "deposit_only": False}),
        "BEP20": MappingProxyType({"display_name": "BNB Smart Chain", "address_group": "EVM", "deposit_only": False}),
        "POLYGON": MappingProxyType({"display_name": "Polygon", "address_group": "EVM", "deposit_only": False}),
        "ARBITRUM": MappingProxyType({"display_name": "Arbitrum", "address_group": "EVM", "deposit_only": False}),
        "OPTIMISM": MappingProxyType({"display_name": "Optimism", "address_group": "EVM", "deposit_only": False}),
        "BASE": MappingProxyType({"display_name": "Base", "address_group": "EVM", "deposit_only": False}),
        "TON": MappingProxyType({"display_name": "TON", "address_group": "TON", "deposit_only": False}),
        "AVAX": MappingProxyType({"display_name": "Avalanche", "address_group": "EVM", "deposit_only": False}),
        "SOL": MappingProxyType({"display_name": "Solana", "address_group": "Solana", "deposit_only": False}),
        "NEAR": MappingProxyType({"display_name": "NEAR", "address_group": "NEAR", "deposit_only": True}),
        "SUI": MappingProxyType({"display_name": "Sui", "address_group": "Sui", "deposit_only": True}),
        "PLASMA": MappingProxyType({"display_name": "Plasma", "address_group": "EVM", "deposit_only": False}),
    }
)


class InvoiceStatus(str, Enum):
    """Canonical 9 Paymos invoice wire statuses."""

    AWAITING_CLIENT = "awaiting_client"
    AWAITING_PAYMENT = "awaiting_payment"
    CONFIRMING = "confirming"
    UNDERPAID_WAITING = "underpaid_waiting"
    PAID = "paid"
    PAID_OVER = "paid_over"
    UNDERPAID = "underpaid"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


INVOICE_STATUSES: tuple[str, ...] = tuple(item.value for item in InvoiceStatus)
TERMINAL_INVOICE_STATUSES: tuple[str, ...] = ("paid", "paid_over", "underpaid", "expired", "cancelled")
SETTLED_INVOICE_STATUSES: tuple[str, ...] = ("paid", "paid_over")

INVOICE_STATUS_CATEGORIES: Mapping[str, str] = MappingProxyType(
    {
        "awaiting_client": "open",
        "awaiting_payment": "open",
        "confirming": "open",
        "underpaid_waiting": "open",
        "paid": "settled",
        "paid_over": "settled",
        "underpaid": "failed",
        "expired": "failed",
        "cancelled": "failed",
    }
)

_OPEN_STATUS_RANK: Mapping[str, int] = MappingProxyType(
    {
        "awaiting_client": 0,
        "awaiting_payment": 1,
        "confirming": 2,
        "underpaid_waiting": 2,
    }
)

WITHDRAWAL_STATUSES: tuple[str, ...] = (
    "created",
    "pending_review",
    "signed",
    "cancelling",
    "completed",
    "failed",
    "cancelled",
)

PAYMENT_CHANNEL_STATUSES: tuple[str, ...] = ("active", "blocked", "provisioning")
PAYMENT_CHANNEL_DEPOSIT_STATUSES: tuple[str, ...] = ("confirming", "reorged", "confirmed")

# Canonical 18 Paymos webhook event types:
# 9 invoice + 3 payment channel + 6 withdrawal (refunds deliver via withdrawal.* with type="refund").
INVOICE_WEBHOOK_EVENTS: tuple[str, ...] = (
    "invoice.awaiting_payment",
    "invoice.confirming",
    "invoice.underpaid_waiting",
    "invoice.paid",
    "invoice.paid_over",
    "invoice.underpaid",
    "invoice.expired",
    "invoice.cancelled",
    "invoice.paid_late",
)

PAYMENT_CHANNEL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "payment_channel.deposit.confirming",
    "payment_channel.deposit.confirmed",
    "payment_channel.deposit.reorged",
)

WITHDRAWAL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "withdrawal.created",
    "withdrawal.processing",
    "withdrawal.completed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.completion_rewound",
)

WEBHOOK_EVENTS: tuple[str, ...] = (
    INVOICE_WEBHOOK_EVENTS + PAYMENT_CHANNEL_WEBHOOK_EVENTS + WITHDRAWAL_WEBHOOK_EVENTS
)

HTTP_ERROR_CATEGORIES: Mapping[int, str] = MappingProxyType(
    {
        400: "validation",
        401: "authentication",
        403: "permission",
        404: "not_found",
        409: "conflict",
        410: "gone",
        429: "rate_limit",
        500: "server",
        503: "unavailable",
    }
)

HTTP_STATUS_TITLES: Mapping[int, str] = MappingProxyType(
    {
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not Found",
        405: "Method Not Allowed",
        409: "Conflict",
        410: "Gone",
        413: "Payload Too Large",
        415: "Unsupported Media Type",
        422: "Unprocessable Content",
        429: "Too Many Requests",
        500: "Internal Server Error",
        502: "Bad Gateway",
        503: "Service Unavailable",
        504: "Gateway Timeout",
    }
)

_STABLECOIN_SET = frozenset(STABLECOINS)
_GOLD_BACKED_SET = frozenset(GOLD_BACKED_ASSETS)
_CRYPTO_SET = frozenset(CRYPTO_CURRENCIES)
_FIAT_SET = frozenset(FIAT_CURRENCIES)
_DEPOSIT_NETWORK_SET = frozenset(DEPOSIT_NETWORKS)
_WITHDRAWAL_NETWORK_SET = frozenset(WITHDRAWAL_NETWORKS)
_DEPOSIT_ONLY_NETWORK_SET = frozenset(DEPOSIT_ONLY_NETWORKS)
_INVOICE_STATUS_SET = frozenset(INVOICE_STATUSES)
_TERMINAL_INVOICE_STATUS_SET = frozenset(TERMINAL_INVOICE_STATUSES)
_SETTLED_INVOICE_STATUS_SET = frozenset(SETTLED_INVOICE_STATUSES)
_WEBHOOK_EVENT_SET = frozenset(WEBHOOK_EVENTS)

_CHECKOUT_URL_RE = re.compile(
    r"^https://(?:checkout\.paymos\.io/invoice|pay\.paymos\.io/i)/([A-Za-z0-9_-]{1,128})\Z",
    re.ASCII,
)
_INVOICE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z", re.ASCII)
_PREFIXED_INVOICE_ID_RE = re.compile(r"^inv_[A-Za-z0-9_-]{1,124}\Z", re.ASCII)
_PROJECT_ID_RE = re.compile(r"^prj_[A-Za-z0-9_-]{1,124}\Z", re.ASCII)
_PRINTABLE_ASCII_PATH_RE = re.compile(r"^/[\x21-\x7e]*\Z", re.ASCII)
_BAD_PERCENT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})", re.ASCII)
_ENCODED_FORBIDDEN_PATH_RE = re.compile(
    r"%(?:2e|2f|3b|5c|00|0a|0d|3f|23|0[0-9a-f]|1[0-9a-f]|7f)",
    re.IGNORECASE | re.ASCII,
)
_LOOPBACK_HTTP_RE = re.compile(
    r"^http://(127\.0\.0\.1|localhost|\[::1\])(?::([1-9][0-9]{0,4}))?/?\Z",
    re.ASCII,
)
_NON_NEGATIVE_DECIMAL_RE = re.compile(r"^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\Z", re.ASCII)
_POSITIVE_DIGIT_RE = re.compile(r"[1-9]", re.ASCII)
_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z", re.ASCII)
_CANONICAL_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}\Z", re.ASCII)


# ---------------------------------------------------------------------------
# Catalog predicates & structured snapshot
# ---------------------------------------------------------------------------


def is_stablecoin(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is one of the 4 Paymos stablecoins (never ``XAUT``)."""
    return isinstance(currency, str) and currency in _STABLECOIN_SET


def is_gold_backed_asset(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is Paymos's gold-backed asset (``XAUT``)."""
    return isinstance(currency, str) and currency in _GOLD_BACKED_SET


def is_crypto_currency(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is one of the 5 supported crypto assets."""
    return isinstance(currency, str) and currency in _CRYPTO_SET


def is_fiat_currency(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is one of the 45 supported ISO 4217 fiat codes."""
    return isinstance(currency, str) and currency in _FIAT_SET


def is_supported_currency(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is in Paymos's 50-currency allowlist."""
    return isinstance(currency, str) and currency in SUPPORTED_CURRENCY_MINOR_UNITS


def currency_minor_units(currency: Any) -> int | None:
    """Return exact invoice decimal places for ``currency``, or ``None`` if unsupported."""
    if not isinstance(currency, str):
        return None
    return SUPPORTED_CURRENCY_MINOR_UNITS.get(currency)


def format_minor_amount(minor_units_amount: int, currency: str) -> str:
    """Format an integer minor-unit count as a canonical fixed-decimal Paymos amount string.

    Uses exact integer string slicing (zero IEEE-754 floating-point math and zero
    arbitrary-precision rounding):
    - ``0`` dp (``JPY``, ``KRW``, ``VND``, ``CLP``): ``"100"``
    - ``2`` dp (4 stablecoins & 39 fiats): ``"10.50"``
    - ``3`` dp (``BHD``, ``KWD``): ``"1.250"``
    - ``6`` dp (gold-backed ``XAUT``): ``"0.050000"``
    """
    if isinstance(minor_units_amount, bool) or not isinstance(minor_units_amount, int):
        raise TypeError("minor_units_amount must be an integer.")
    if minor_units_amount < 0:
        raise ValueError("minor_units_amount must be non-negative.")
    decimals = currency_minor_units(currency)
    if decimals is None:
        raise ValueError(f"Unsupported Paymos currency: {currency!r}")
    if decimals == 0:
        return str(minor_units_amount)
    digits = str(minor_units_amount).zfill(decimals + 1)
    return f"{digits[:-decimals]}.{digits[-decimals:]}"


def asset_kind(currency: Any) -> str:
    """Classify ``currency`` as ``'stablecoin'``, ``'gold_backed'``, ``'fiat'``, or ``'unknown'``."""
    if is_stablecoin(currency):
        return "stablecoin"
    if is_gold_backed_asset(currency):
        return "gold_backed"
    if is_fiat_currency(currency):
        return "fiat"
    return "unknown"


def is_deposit_network(network: Any) -> bool:
    """Return ``True`` iff ``network`` is one of the 13 invoice deposit networks."""
    return isinstance(network, str) and network in _DEPOSIT_NETWORK_SET


def is_withdrawal_network(network: Any) -> bool:
    """Return ``True`` iff ``network`` is one of the 11 withdrawal networks."""
    return isinstance(network, str) and network in _WITHDRAWAL_NETWORK_SET


def is_payment_channel_network(network: Any) -> bool:
    """Return ``True`` iff ``network`` is one of the 11 Payment Channel networks."""
    return is_withdrawal_network(network)


def is_deposit_only_network(network: Any) -> bool:
    """Return ``True`` iff ``network`` is deposit-only (``NEAR`` or ``SUI``)."""
    return isinstance(network, str) and network in _DEPOSIT_ONLY_NETWORK_SET


def is_invoice_status(status: Any) -> bool:
    """Return ``True`` iff ``status`` is one of the 9 canonical ``InvoiceStatus`` values."""
    val = status.value if isinstance(status, InvoiceStatus) else status
    return isinstance(val, str) and val in _INVOICE_STATUS_SET


def is_terminal_invoice_status(status: Any) -> bool:
    """Return ``True`` iff ``status`` is one of the 5 terminal invoice statuses."""
    val = status.value if isinstance(status, InvoiceStatus) else status
    return isinstance(val, str) and val in _TERMINAL_INVOICE_STATUS_SET


def is_settled_invoice_status(status: Any) -> bool:
    """Return ``True`` iff ``status`` is a settled terminal status (``paid`` or ``paid_over``)."""
    val = status.value if isinstance(status, InvoiceStatus) else status
    return isinstance(val, str) and val in _SETTLED_INVOICE_STATUS_SET


def invoice_status_category(status: Any) -> str:
    """Map an ``InvoiceStatus`` value to ``'open'``, ``'settled'``, ``'failed'``, or ``'unknown'``."""
    val = status.value if isinstance(status, InvoiceStatus) else status
    if not isinstance(val, str):
        return "unknown"
    return INVOICE_STATUS_CATEGORIES.get(val, "unknown")


def can_transition_invoice_status(current: Any, next_status: Any) -> bool:
    """Enforce monotonic invoice status transitions (never regress terminal or open states)."""
    cur = current.value if isinstance(current, InvoiceStatus) else current
    nxt = next_status.value if isinstance(next_status, InvoiceStatus) else next_status
    if not isinstance(cur, str) or not isinstance(nxt, str):
        return False
    if cur not in _INVOICE_STATUS_SET or nxt not in _INVOICE_STATUS_SET:
        return False
    if cur == nxt:
        return True
    if cur in _TERMINAL_INVOICE_STATUS_SET:
        return False
    if nxt in _TERMINAL_INVOICE_STATUS_SET:
        return True
    return _OPEN_STATUS_RANK[nxt] >= _OPEN_STATUS_RANK[cur]


def is_webhook_event(event_type: Any) -> bool:
    """Return ``True`` iff ``event_type`` is one of the 18 canonical webhook event types."""
    return isinstance(event_type, str) and event_type in _WEBHOOK_EVENT_SET


def http_error_category(status_code: int) -> str | None:
    """Return canonical Paymos contract error category for ``status_code``, or ``None``."""
    if isinstance(status_code, bool) or not isinstance(status_code, int):
        return None
    return HTTP_ERROR_CATEGORIES.get(status_code)


def catalog_snapshot() -> dict[str, Any]:
    """Return a clean JSON-serializable snapshot of the canonical Paymos catalog."""
    return {
        "api_base_url": API_BASE_URL,
        "custody_model": "custodial",
        "hosted_checkout_hosts": list(CHECKOUT_HOSTS),
        "stablecoins": [
            {"code": code, "invoice_decimals": CRYPTO_MINOR_UNITS[code]}
            for code in STABLECOINS
        ],
        "gold_backed_assets": [
            {"code": code, "invoice_decimals": CRYPTO_MINOR_UNITS[code]}
            for code in GOLD_BACKED_ASSETS
        ],
        "deposit_networks": [
            {
                "code": net,
                "display_name": NETWORK_METADATA[net]["display_name"],
                "address_group": NETWORK_METADATA[net]["address_group"],
                "deposit_only": bool(NETWORK_METADATA[net]["deposit_only"]),
                "withdrawals_supported": not bool(NETWORK_METADATA[net]["deposit_only"]),
                "payment_channels_supported": not bool(NETWORK_METADATA[net]["deposit_only"]),
            }
            for net in DEPOSIT_NETWORKS
        ],
        "withdrawal_networks": list(WITHDRAWAL_NETWORKS),
        "payment_channel_networks": list(PAYMENT_CHANNEL_NETWORKS),
        "deposit_only_networks": list(DEPOSIT_ONLY_NETWORKS),
        "fiat_currencies": dict(FIAT_MINOR_UNITS),
        "invoice_statuses": list(INVOICE_STATUSES),
        "webhook_events": list(WEBHOOK_EVENTS),
        "fees": {
            "incoming_standard_percent": FEE_STANDARD_PERCENT,
            "incoming_high_volume_on_request_min_percent": FEE_ON_REQUEST_MIN_PERCENT,
            "paymos_withdrawal_commission_percent": WITHDRAWAL_COMMISSION_PERCENT,
            "withdrawal_network_fee_note": "Disclosed subsidised network fee only",
        },
        "documentation_urls": {
            "overview": DOCS_OVERVIEW_URL,
            "webhooks": DOCS_WEBHOOKS_URL,
            "webhooks_verify": DOCS_WEBHOOKS_VERIFY_URL,
            "supported_currencies": DOCS_SUPPORTED_CURRENCIES_URL,
            "testing": DOCS_TESTING_URL,
            "server_sdks": DOCS_SERVER_SDKS_URL,
            "error_codes": ERROR_CODES_DOCS_URL,
        },
    }


class Catalog:
    """Read-only namespace bundling Paymos canonical assets, networks, fiats, statuses, and webhook events."""

    API_BASE_URL = API_BASE_URL
    CHECKOUT_HOSTS = CHECKOUT_HOSTS
    CHECKOUT_INVOICE_PREFIX = CHECKOUT_INVOICE_PREFIX
    PAY_INVOICE_PREFIX = PAY_INVOICE_PREFIX

    FEE_STANDARD_PERCENT = FEE_STANDARD_PERCENT
    FEE_ON_REQUEST_MIN_PERCENT = FEE_ON_REQUEST_MIN_PERCENT
    WITHDRAWAL_COMMISSION_PERCENT = WITHDRAWAL_COMMISSION_PERCENT

    STABLECOINS = STABLECOINS
    GOLD_BACKED_ASSETS = GOLD_BACKED_ASSETS
    CRYPTO_CURRENCIES = CRYPTO_CURRENCIES
    CRYPTO_MINOR_UNITS = CRYPTO_MINOR_UNITS

    FIAT_CURRENCIES = FIAT_CURRENCIES
    FIAT_MINOR_UNITS = FIAT_MINOR_UNITS
    SUPPORTED_CURRENCIES = SUPPORTED_CURRENCIES
    SUPPORTED_CURRENCY_MINOR_UNITS = SUPPORTED_CURRENCY_MINOR_UNITS

    DEPOSIT_NETWORKS = DEPOSIT_NETWORKS
    WITHDRAWAL_NETWORKS = WITHDRAWAL_NETWORKS
    PAYMENT_CHANNEL_NETWORKS = PAYMENT_CHANNEL_NETWORKS
    DEPOSIT_ONLY_NETWORKS = DEPOSIT_ONLY_NETWORKS
    NETWORK_METADATA = NETWORK_METADATA

    INVOICE_STATUSES = INVOICE_STATUSES
    TERMINAL_INVOICE_STATUSES = TERMINAL_INVOICE_STATUSES
    SETTLED_INVOICE_STATUSES = SETTLED_INVOICE_STATUSES
    INVOICE_STATUS_CATEGORIES = INVOICE_STATUS_CATEGORIES
    WITHDRAWAL_STATUSES = WITHDRAWAL_STATUSES
    PAYMENT_CHANNEL_STATUSES = PAYMENT_CHANNEL_STATUSES
    PAYMENT_CHANNEL_DEPOSIT_STATUSES = PAYMENT_CHANNEL_DEPOSIT_STATUSES
    REFUND_MODES = REFUND_MODES

    INVOICE_WEBHOOK_EVENTS = INVOICE_WEBHOOK_EVENTS
    PAYMENT_CHANNEL_WEBHOOK_EVENTS = PAYMENT_CHANNEL_WEBHOOK_EVENTS
    WITHDRAWAL_WEBHOOK_EVENTS = WITHDRAWAL_WEBHOOK_EVENTS
    WEBHOOK_EVENTS = WEBHOOK_EVENTS

    HTTP_ERROR_CATEGORIES = HTTP_ERROR_CATEGORIES
    HTTP_STATUS_TITLES = HTTP_STATUS_TITLES

    is_stablecoin = staticmethod(is_stablecoin)
    is_gold_backed_asset = staticmethod(is_gold_backed_asset)
    is_crypto_currency = staticmethod(is_crypto_currency)
    is_fiat_currency = staticmethod(is_fiat_currency)
    is_supported_currency = staticmethod(is_supported_currency)
    currency_minor_units = staticmethod(currency_minor_units)
    format_minor_amount = staticmethod(format_minor_amount)
    format_amount_for_currency = staticmethod(lambda amount, currency: format_amount_for_currency(amount, currency))
    asset_kind = staticmethod(asset_kind)
    is_deposit_network = staticmethod(is_deposit_network)
    is_withdrawal_network = staticmethod(is_withdrawal_network)
    is_payment_channel_network = staticmethod(is_payment_channel_network)
    is_deposit_only_network = staticmethod(is_deposit_only_network)
    is_invoice_status = staticmethod(is_invoice_status)
    is_terminal_invoice_status = staticmethod(is_terminal_invoice_status)
    is_settled_invoice_status = staticmethod(is_settled_invoice_status)
    invoice_status_category = staticmethod(invoice_status_category)
    can_transition_invoice_status = staticmethod(can_transition_invoice_status)
    is_webhook_event = staticmethod(is_webhook_event)
    http_error_category = staticmethod(http_error_category)
    snapshot = staticmethod(catalog_snapshot)


# ---------------------------------------------------------------------------
# Strict amount, API origin, path, ID, and Hosted Checkout URL validation
# ---------------------------------------------------------------------------


def is_valid_non_negative_decimal_amount(value: Any) -> bool:
    """Validate a non-negative decimal string (1..20 integer digits, 0..18 fractional digits)."""
    return isinstance(value, str) and bool(_NON_NEGATIVE_DECIMAL_RE.fullmatch(value))


def is_valid_decimal_amount(value: Any) -> bool:
    """Validate a strictly positive decimal string without whitespace or scientific notation."""
    return is_valid_non_negative_decimal_amount(value) and bool(_POSITIVE_DIGIT_RE.search(value))


def format_amount_for_currency(
    amount: Decimal | str | int,
    currency: str,
    *,
    allow_zero: bool = False,
) -> str:
    """Validate and format a decimal amount to the exact minor units of ``currency``.

    Strictly rejects floats, booleans, NaN/Infinity, scientific notation strings
    (e.g. ``'1e2'``), surrounding whitespace, unsupported currencies, negative
    values (and zero unless ``allow_zero=True``), and excess fractional decimal
    places beyond the currency's minor unit precision.
    """
    if not isinstance(currency, str) or not currency.strip():
        raise ValueError(
            "Unsupported currency: must be one of Paymos's 45 ISO 4217 fiats, "
            "4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT."
        )
    if currency != currency.strip() or contains_control_char(currency):
        raise ValueError("currency must be an uppercase currency code without whitespace or controls.")
    clean_currency = currency.upper()
    if not is_supported_currency(clean_currency):
        raise ValueError(
            "Unsupported currency: must be one of Paymos's 45 ISO 4217 fiats, "
            "4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT."
        )
    minor_units = SUPPORTED_CURRENCY_MINOR_UNITS[clean_currency]

    if isinstance(amount, bool):
        raise ValueError("amount must be a fixed-decimal string, Decimal, or int (not bool).")
    if isinstance(amount, str):
        validator = is_valid_non_negative_decimal_amount if allow_zero else is_valid_decimal_amount
        if not amount or amount != amount.strip() or not validator(amount):
            raise ValueError(
                "amount must be a fixed-decimal string without scientific notation or whitespace."
            )
        try:
            dec = Decimal(amount)
        except InvalidOperation as exc:
            raise ValueError("amount is not a valid decimal number.") from exc
    elif isinstance(amount, Decimal):
        dec = amount
    elif isinstance(amount, int):
        if (amount < 0 if allow_zero else amount <= 0) or amount >= 10**20:
            raise ValueError("amount must be an integer within supported magnitude bounds.")
        dec = Decimal(amount)
    else:
        raise ValueError("amount must be a fixed-decimal string, Decimal, or int (never float).")

    if not dec.is_finite():
        raise ValueError("amount must be a finite decimal number.")
    tup = dec.as_tuple()
    exp = tup.exponent
    if (
        not isinstance(exp, int)
        or exp < -18
        or exp > 20
        or len(tup.digits) > 38
        or (dec != 0 and dec.adjusted() > 20)
    ):
        raise ValueError("amount exceeds supported decimal precision or magnitude bounds.")
    if allow_zero:
        if dec < 0:
            raise ValueError("amount must be non-negative.")
    else:
        if dec <= 0:
            raise ValueError("amount must be strictly greater than zero.")

    quant = Decimal(1) if minor_units == 0 else Decimal(1).scaleb(-minor_units)
    try:
        with localcontext() as ctx:
            ctx.prec = 50
            normalized = dec.normalize()
            norm_exp = normalized.as_tuple().exponent
            if dec != 0 and isinstance(norm_exp, int) and (-norm_exp) > minor_units:
                raise ValueError(
                    f"amount exceeds maximum {minor_units} decimal places for {clean_currency}."
                )
            formatted = f"{dec.quantize(quant):f}"
    except (InvalidOperation, Overflow) as exc:
        raise ValueError("amount could not be formatted within decimal bounds.") from exc

    check = is_valid_non_negative_decimal_amount if allow_zero else is_valid_decimal_amount
    if not check(formatted):
        raise ValueError("Formatted amount is not a valid decimal string.")
    return formatted


def _unquote_strict_or_none(value: str) -> str | None:
    try:
        return unquote(value, errors="strict")
    except UnicodeDecodeError:
        return None


def inspect_multi_pass_percent(
    value: str,
    *,
    max_passes: int = MAX_DECODE_PASSES,
    strict_raw_percent: bool = True,
) -> tuple[tuple[str, ...], bool]:
    """Decode percent-encoding up to ``max_passes`` rounds, returning ``(passes, exceeded)``.

    Validates malformed ``%`` escapes on the raw wire string (pass 0) while allowing literal
    ``%`` produced by decoding valid ``%25`` on later passes (so benign tokens such as
    ``rate%25`` decode cleanly to ``rate%`` without spurious errors, while multi-pass
    ``%252f`` or ``%255fmethod`` still decode fully).
    """
    if not isinstance(value, str):
        raise ValueError("Value must be a string.")
    if contains_lone_surrogate(value):
        raise ValueError("Value must be valid UTF-8.")

    passes: list[str] = [value]
    if "%" not in value:
        return tuple(passes), False

    if strict_raw_percent and _BAD_PERCENT_ESCAPE_RE.search(value):
        raise ValueError("Malformed percent-encoding sequence.")

    current = value
    for _ in range(max_passes):
        decoded = _unquote_strict_or_none(current)
        if decoded is None:
            raise ValueError("Invalid UTF-8 sequence in percent-encoding.")
        if decoded == current:
            return tuple(passes), False
        passes.append(decoded)
        current = decoded

    if "%" in current:
        probe = _unquote_strict_or_none(current)
        if probe is None:
            raise ValueError("Invalid UTF-8 sequence in percent-encoding.")
        if probe != current:
            return tuple(passes), True

    return tuple(passes), False


def rfc3986_encode(value: str) -> str:
    """RFC 3986 percent-encode ``value`` (leaving only unreserved ``-._~`` unescaped)."""
    if not isinstance(value, str):
        raise TypeError("URI component must be a string.")
    if contains_lone_surrogate(value):
        raise ValueError("URI component must be valid UTF-8.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("URI component must be valid UTF-8.") from exc
    return quote(value, safe="-._~")


def encode_path_segment(segment: str) -> str:
    """Validate and RFC 3986-encode a single non-empty API path segment."""
    if not isinstance(segment, str) or not segment.strip():
        raise ValueError("Path segment must be a non-empty string.")
    clean = segment.strip()
    if (
        clean in (".", "..")
        or "/" in clean
        or "\\" in clean
        or "?" in clean
        or "#" in clean
        or ";" in clean
        or "%" in clean
        or contains_control_char(clean)
        or contains_lone_surrogate(clean)
    ):
        raise ValueError("Path segment contains disallowed characters.")
    if contains_anchored_secret_prefix(clean):
        raise ValueError("Path segment must not contain Paymos credentials.")
    return rfc3986_encode(clean)


def validate_invoice_id(invoice_id: str) -> str:
    """Strictly validate a Paymos invoice ID (1..128 ASCII ``[A-Za-z0-9_-]``)."""
    if not isinstance(invoice_id, str) or not _INVOICE_ID_RE.fullmatch(invoice_id):
        raise ValueError(
            "invoice_id must be 1 to 128 ASCII letters, digits, underscores, or hyphens."
        )
    if contains_anchored_secret_prefix(invoice_id) or redact_secrets(invoice_id) != invoice_id:
        raise ValueError("invoice_id must never contain Paymos API or webhook keys.")
    return invoice_id


def validate_prefixed_invoice_id(invoice_id: str) -> str:
    """Strictly validate an ``inv_*`` Paymos invoice identifier."""
    clean = validate_invoice_id(invoice_id)
    if not _PREFIXED_INVOICE_ID_RE.fullmatch(clean):
        raise ValueError("invoice_id must start with 'inv_' followed by 1..124 identifier characters.")
    return clean


def validate_project_id(project_id: str) -> str:
    """Strictly validate a ``prj_*`` Paymos project identifier."""
    if not isinstance(project_id, str) or not _PROJECT_ID_RE.fullmatch(project_id):
        raise ValueError("project_id must start with 'prj_' followed by 1..124 identifier characters.")
    if contains_anchored_secret_prefix(project_id) or redact_secrets(project_id) != project_id:
        raise ValueError("project_id must never contain Paymos API or webhook keys.")
    return project_id


def validate_external_order_id(external_order_id: str) -> str:
    """Strictly validate an idempotent ``external_order_id`` (1..128 UTF-16 code units)."""
    if (
        not isinstance(external_order_id, str)
        or not external_order_id
        or external_order_id != external_order_id.strip()
        or contains_control_char(external_order_id)
        or contains_lone_surrogate(external_order_id)
    ):
        raise ValueError("external_order_id must be a trimmed non-empty string without controls.")
    utf16_units = len(external_order_id.encode("utf-16-le")) // 2
    if utf16_units < 1 or utf16_units > MAX_EXTERNAL_ORDER_ID_UTF16:
        raise ValueError(
            f"external_order_id must be 1..{MAX_EXTERNAL_ORDER_ID_UTF16} UTF-16 code units."
        )
    if contains_anchored_secret_prefix(external_order_id):
        raise ValueError("external_order_id must not contain Paymos credential prefixes.")
    return external_order_id


def build_hosted_checkout_url(invoice_id: str, *, short: bool = False) -> str:
    """Construct an allowlisted Paymos Hosted Checkout URL from a validated ``invoice_id``."""
    clean_id = validate_invoice_id(invoice_id)
    prefix = PAY_INVOICE_PREFIX if short else CHECKOUT_INVOICE_PREFIX
    return f"{prefix}{clean_id}"


def validate_hosted_checkout_url(url: str) -> str:
    """Strictly allowlist Paymos Hosted Checkout URLs.

    Permits ONLY:
    - ``https://checkout.paymos.io/invoice/{id}``
    - ``https://pay.paymos.io/i/{id}``
    """
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        raise ValueError(
            "Checkout payment_url must match https://checkout.paymos.io/invoice/{id} "
            "or https://pay.paymos.io/i/{id}."
        )
    if not url.isascii() or contains_control_char(url):
        raise ValueError("Checkout payment_url must be printable ASCII without controls.")

    match = _CHECKOUT_URL_RE.fullmatch(url)
    if match is None:
        raise ValueError(
            "Checkout payment_url must strictly match https://checkout.paymos.io/invoice/{id} "
            "or https://pay.paymos.io/i/{id} with no query, fragment, port, userinfo, "
            "percent-encoding, or path traversal."
        )

    validate_invoice_id(match.group(1))

    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.netloc not in CHECKOUT_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port is not None
        or parsed.query != ""
        or parsed.fragment != ""
    ):
        raise ValueError("Checkout payment_url failed structural Hosted Checkout host validation.")

    return url


validate_checkout_url = validate_hosted_checkout_url


def is_valid_hosted_checkout_url(url: str) -> bool:
    """Return ``True`` iff ``url`` passes strict Hosted Checkout URL allowlist validation."""
    try:
        validate_hosted_checkout_url(url)
        return True
    except ValueError:
        return False


is_valid_checkout_url = is_valid_hosted_checkout_url


def _is_valid_url_host(host: str) -> bool:
    if not host or len(host) > 253 or host.startswith(".") or host.endswith("."):
        return False
    if "[" in host or "]" in host:
        if not (host.startswith("[") and host.endswith("]")):
            return False
        inner = host[1:-1]
        if not inner or "%" in inner or "[" in inner or "]" in inner:
            return False
        try:
            ipaddress.IPv6Address(inner)
            return True
        except ValueError:
            return False
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        pass
    return all(_DNS_LABEL_RE.fullmatch(label) for label in host.split("."))


def validate_http_url(url: str, *, label: str = "URL") -> str:
    """Validate a merchant callback/success/cancel URL as strict ``http://`` or ``https://``."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        raise ValueError(f"{label} must be a non-empty http:// or https:// URL (<= {MAX_URL_LENGTH} chars).")
    if not url.isascii() or url != url.strip() or contains_control_char(url) or contains_lone_surrogate(url):
        raise ValueError(f"{label} must be printable ASCII without whitespace or control characters.")
    if any(ch in url for ch in ("\\", "@", "<", ">", '"', "'", "`", " ", "\t")):
        raise ValueError(f"{label} contains disallowed URL characters or userinfo.")

    lower = url.lower()
    if lower.startswith("https://"):
        scheme = "https"
        after = url[8:]
    elif lower.startswith("http://"):
        scheme = "http"
        after = url[7:]
    else:
        raise ValueError(f"{label} must use the http:// or https:// scheme.")

    delim_positions = [idx for idx in (after.find("/"), after.find("?"), after.find("#")) if idx != -1]
    authority = after[: min(delim_positions)] if delim_positions else after
    if not authority:
        raise ValueError(f"{label} is missing a host.")

    if authority.startswith("["):
        close_b = authority.find("]")
        if close_b == -1:
            raise ValueError(f"{label} contains an invalid IPv6 host literal.")
        host = authority[: close_b + 1]
        port_part = authority[close_b + 1 :]
        if port_part:
            if not port_part.startswith(":") or not _CANONICAL_PORT_RE.fullmatch(port_part[1:]) or int(port_part[1:]) > 65535:
                raise ValueError(f"{label} contains an invalid port.")
    else:
        if "[" in authority or "]" in authority:
            raise ValueError(f"{label} contains invalid bracket characters.")
        if ":" in authority:
            host, port_str = authority.split(":", 1)
            if ":" in port_str or not _CANONICAL_PORT_RE.fullmatch(port_str) or int(port_str) > 65535:
                raise ValueError(f"{label} contains an invalid port.")
        else:
            host = authority

    if not _is_valid_url_host(host):
        raise ValueError(f"{label} contains an invalid hostname.")

    parsed = urlsplit(url)
    if parsed.scheme.lower() != scheme or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{label} failed structural HTTP URL validation.")
    return url


def validate_api_base_url(
    base_url: str = API_BASE_URL,
    *,
    allow_loopback_http: bool = False,
) -> str:
    """Validate and normalize the Paymos API origin.

    Production and Sandbox traffic are strictly locked to ``https://api.paymos.io``.
    Loopback ``http://127.0.0.1[:port]``, ``http://localhost[:port]``, and
    ``http://[::1][:port]`` are permitted ONLY when explicit ``bool``
    ``allow_loopback_http=True`` is supplied.
    """
    if not isinstance(allow_loopback_http, bool):
        raise ValueError("allow_loopback_http must be a bool.")
    if not isinstance(base_url, str) or not base_url or len(base_url) > MAX_URL_LENGTH:
        raise ValueError("base_url must be https://api.paymos.io.")
    if not base_url.isascii() or base_url != base_url.strip() or contains_control_char(base_url):
        raise ValueError("base_url must be printable ASCII without whitespace or controls.")
    if any(ch in base_url for ch in ("?", "#", "\\", "@", ";")):
        raise ValueError(
            "base_url must not contain userinfo, query, fragment, matrix params, or backslashes."
        )

    if base_url in (API_BASE_URL, f"{API_BASE_URL}/"):
        return API_BASE_URL

    if allow_loopback_http:
        match = _LOOPBACK_HTTP_RE.fullmatch(base_url)
        if match is not None:
            host = match.group(1)
            raw_port = match.group(2)
            if raw_port is None:
                return f"http://{host}"
            port = int(raw_port)
            if 1 <= port <= 65535:
                return f"http://{host}:{port}"

    raise ValueError(
        "Untrusted API base_url rejected: Paymos Merchant API requests are strictly locked "
        "to https://api.paymos.io (loopback HTTP requires explicit allow_loopback_http=True)."
    )


def validate_api_path(path: str) -> str:
    """Validate a Paymos API request path against traversal, matrix params (';'), and smuggling."""
    if (
        not isinstance(path, str)
        or not path
        or len(path) > MAX_URL_LENGTH
        or not _PRINTABLE_ASCII_PATH_RE.fullmatch(path)
        or "//" in path
        or any(ch in path for ch in ("?", "#", "\\", ";"))
        or _BAD_PERCENT_ESCAPE_RE.search(path)
        or _ENCODED_FORBIDDEN_PATH_RE.search(path)
    ):
        raise ValueError(
            "Request path must start with '/' and contain printable ASCII without duplicate "
            "slashes, dot traversal, matrix parameters (';'), backslashes, '?', '#', whitespace, "
            "or encoded controls."
        )

    passes, exceeded = inspect_multi_pass_percent(path)
    if exceeded:
        raise ValueError("Request path contains excessive nested percent-encoding.")

    for candidate in passes:
        if _ENCODED_FORBIDDEN_PATH_RE.search(candidate):
            raise ValueError("Request path contains forbidden percent-encoded delimiters or controls.")
        if (
            not candidate.startswith("/")
            or "//" in candidate
            or "\\" in candidate
            or "?" in candidate
            or "#" in candidate
            or ";" in candidate
            or contains_control_char(candidate)
            or contains_lone_surrogate(candidate)
        ):
            raise ValueError("Request path failed multi-pass decoded structural validation.")
        for seg in candidate.split("/"):
            if seg in (".", ".."):
                raise ValueError("Request path must not contain '.' or '..' traversal segments.")
        if contains_anchored_secret_prefix(candidate) or redact_secrets(candidate) != candidate:
            raise ValueError("Request path must not contain Paymos credentials.")

    return path
