"""Canonical RFC 9457 Problem Details representation, strict parser, and Django HttpResponse builder.

Security guarantees:
- Strict ``isinstance(..., str)`` type checks on :class:`FieldError` and :class:`ProblemDetails`.
- Always keeps top-level ``detail``, ``code``, and ``field`` separate from the
  per-field ``errors`` tuple (never promotes field errors into top-level attributes).
- ``is_safe_problem_code`` strictly validates ``^[a-z0-9][a-z0-9_.-]{0,63}$`` and
  blocks anchored secret prefixes and explicit secrets in BOTH top-level ``code``
  and per-field ``errors[].code``.
- ``validate_problem_type_uri`` strictly allowlists ``"about:blank"`` or validated
  ``https://`` URIs, rejecting ``@`` userinfo, empty/``:0``/leading-zero/``>65535``
  ports, raw ``[``/``]`` outside bracketed IPv6 authority literals, HTML/RFC 3986
  unsafe characters, controls, secrets, and excessive percent-encoding.
- Case-insensitive header collision prevention in ``problem_response_headers`` with
  locked security headers:
  - ``Content-Type: application/problem+json; charset=utf-8``
  - ``X-Content-Type-Options: nosniff``
  - ``Cache-Control: no-store``
- Strict RFC 8259 JSON parsing rejecting BOM, duplicate keys, depth > 32, lone surrogates,
  oversized numbers, ``NaN``/``Infinity``, and non-finite float overflow (e.g. ``9e308``).
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from django.http import HttpResponse

from .catalog import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    ERROR_CODES_DOCS_URL,
    HTTP_STATUS_TITLES,
    MAX_URL_LENGTH,
    PROBLEM_CONTENT_TYPE,
    PROBLEM_TYPE_PREFIX,
    http_error_category,
    inspect_multi_pass_percent,
    validate_api_path,
)
from .redactor import (
    contains_anchored_secret_prefix,
    contains_control_char,
    contains_lone_surrogate,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
)

__all__ = (
    "MAX_FIELD_ERRORS",
    "MAX_PROBLEM_BODY_BYTES",
    "MAX_TEXT_LENGTH",
    "FieldError",
    "ProblemDetails",
    "build_problem_details",
    "default_code_for_status",
    "default_title_for_status",
    "django_problem_response",
    "is_safe_code",
    "is_safe_problem_code",
    "is_valid_type_uri",
    "parse_problem_details",
    "parse_problem_details_or_fallback",
    "problem_response_headers",
    "problem_type_uri",
    "validate_problem_type_uri",
)

MAX_FIELD_ERRORS = 50
MAX_TEXT_LENGTH = 512
MAX_PROBLEM_BODY_BYTES = DEFAULT_MAX_WEBHOOK_BODY_BYTES
_MAX_PROBLEM_JSON_DEPTH = 32
_MAX_PROBLEM_JSON_NUMBER_CHARS = 64
_MAX_PROBLEM_JSON_EXPONENT = 10_000

_VALID_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}\Z", re.ASCII)
_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z", re.ASCII)
_CANONICAL_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}\Z", re.ASCII)
_RFC9110_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,128}\Z", re.ASCII)
_HEADER_VALUE_FORBIDDEN_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]")
_URI_UNSAFE_CHARS = frozenset('\\@"<>`{}|^;\' \t\r\n')
_CANONICAL_WWW_AUTHENTICATE = 'HMAC-SHA256 realm="paymos-webhook"'
_SENSITIVE_HEADER_RE = re.compile(
    r"^(?:authorization|proxy-authorization|cookie|set-cookie|"
    r"x-webhook-signature.*|x-.*(?:secret|token|key|signature).*)\Z",
    re.IGNORECASE | re.ASCII,
)
_RESERVED_HEADERS = frozenset({"content-type", "x-content-type-options", "cache-control"})


def is_safe_problem_code(code: Any, secrets: Sequence[str] = ()) -> bool:
    """Return ``True`` iff ``code`` matches ``^[a-z0-9][a-z0-9_.-]{0,63}$`` with zero secrets."""
    if not isinstance(code, str) or not _VALID_CODE_RE.fullmatch(code):
        return False
    if contains_anchored_secret_prefix(code):
        return False
    return redact_secrets(code, secrets) == code


is_safe_code = is_safe_problem_code


def _is_valid_https_host(host: str) -> bool:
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
    for label in host.split("."):
        if not _DNS_LABEL_RE.fullmatch(label):
            return False
    return True


def validate_problem_type_uri(uri: Any, secrets: Sequence[str] = ()) -> bool:
    """Return ``True`` iff ``uri`` is ``"about:blank"`` or a strictly validated ``https://`` URI."""
    if not isinstance(uri, str) or not uri or len(uri) > MAX_URL_LENGTH:
        return False
    if uri == "about:blank":
        return True
    if not uri.isascii() or contains_control_char(uri) or contains_lone_surrogate(uri):
        return False
    if any(ch in _URI_UNSAFE_CHARS for ch in uri):
        return False
    if uri.count("#") > 1:
        return False
    if not uri.startswith("https://"):
        return False

    after_scheme = uri[len("https://") :]
    if not after_scheme:
        return False

    delim_positions = [idx for idx in (after_scheme.find("/"), after_scheme.find("?"), after_scheme.find("#")) if idx != -1]
    if delim_positions:
        auth_end = min(delim_positions)
        authority = after_scheme[:auth_end]
        tail = after_scheme[auth_end:]
    else:
        authority = after_scheme
        tail = ""

    if not authority or "@" in authority:
        return False

    if "[" in tail or "]" in tail:
        return False

    if authority.startswith("["):
        close_bracket = authority.find("]")
        if close_bracket == -1:
            return False
        host = authority[: close_bracket + 1]
        port_part = authority[close_bracket + 1 :]
        if port_part:
            if not port_part.startswith(":"):
                return False
            port_str = port_part[1:]
            if not _CANONICAL_PORT_RE.fullmatch(port_str) or int(port_str) > 65535:
                return False
    else:
        if "[" in authority or "]" in authority:
            return False
        if ":" in authority:
            host, port_str = authority.split(":", 1)
            if ":" in port_str or not _CANONICAL_PORT_RE.fullmatch(port_str) or int(port_str) > 65535:
                return False
        else:
            host = authority

    if not _is_valid_https_host(host):
        return False

    if tail.startswith("/"):
        q_idx = tail.find("?")
        f_idx = tail.find("#")
        cut_positions = [idx for idx in (q_idx, f_idx) if idx != -1]
        path_part = tail[: min(cut_positions)] if cut_positions else tail
        try:
            validate_api_path(path_part)
        except ValueError:
            return False

    try:
        passes, exceeded = inspect_multi_pass_percent(uri)
    except ValueError:
        return False
    if exceeded:
        return False
    for candidate in passes:
        if (
            contains_control_char(candidate)
            or contains_anchored_secret_prefix(candidate)
            or redact_secrets(candidate, secrets) != candidate
        ):
            return False
    return True


is_valid_type_uri = validate_problem_type_uri


def problem_type_uri(code: str | None, secrets: Sequence[str] = ()) -> str:
    """Return ``https://paymos.io/docs/errors/codes#<code>`` or the docs base URL."""
    if code is not None and is_safe_problem_code(code, secrets):
        return f"{PROBLEM_TYPE_PREFIX}{code}"
    return ERROR_CODES_DOCS_URL


def default_code_for_status(status: int) -> str:
    """Return canonical Paymos error code for an HTTP status code."""
    mapped = http_error_category(status)
    if mapped is not None:
        return mapped
    return {
        405: "method_not_allowed",
        413: "payload_too_large",
        415: "unsupported_media_type",
        422: "validation",
        502: "bad_gateway",
        504: "request_timeout",
    }.get(status, "api_error")


def default_title_for_status(status: int) -> str:
    """Return a fixed safe human-readable title for an HTTP status code."""
    return HTTP_STATUS_TITLES.get(status, "Paymos API Error")


def problem_response_headers(
    extra_headers: Mapping[str, str] | None = None,
    *,
    secrets: Sequence[str] = (),
) -> dict[str, str]:
    """Return mandatory RFC 9457 Problem Details HTTP headers with case-insensitive collision protection."""
    headers: dict[str, str] = {
        "Content-Type": PROBLEM_CONTENT_TYPE,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }
    seen_lower: set[str] = set(_RESERVED_HEADERS)

    if extra_headers:
        for key, value in extra_headers.items():
            if not isinstance(key, str) or not isinstance(value, str):
                continue
            if not _RFC9110_HEADER_NAME_RE.fullmatch(key):
                continue
            if (
                _HEADER_VALUE_FORBIDDEN_RE.search(value)
                or contains_lone_surrogate(value)
                or any(ord(ch) > 0xFF for ch in value)
            ):
                continue
            lower_key = key.lower()
            if lower_key in seen_lower:
                continue
            if _SENSITIVE_HEADER_RE.match(lower_key):
                continue
            seen_lower.add(lower_key)
            if lower_key == "www-authenticate" and value == _CANONICAL_WWW_AUTHENTICATE:
                headers[key] = value
            else:
                headers[key] = sanitize_for_display(value, secrets)
    return headers


@dataclass(frozen=True)
class FieldError:
    """Individual field validation error inside an RFC 9457 ``errors`` tuple."""

    code: str
    message: str
    field: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.code, str):
            raise TypeError("FieldError.code must be a str.")
        if not isinstance(self.message, str):
            raise TypeError("FieldError.message must be a str.")
        if self.field is not None and not isinstance(self.field, str):
            raise TypeError("FieldError.field must be a str or None.")
        if not is_safe_problem_code(self.code):
            raise ValueError(
                "FieldError.code must match ^[a-z0-9][a-z0-9_.-]{0,63}$ without secrets."
            )
        if contains_lone_surrogate(self.message) or contains_lone_surrogate(self.field):
            raise ValueError("FieldError text fields must be valid UTF-8.")
        cleaned_msg = redact_and_truncate(self.message, 240)
        if not cleaned_msg:
            raise ValueError("FieldError.message must not be blank.")
        object.__setattr__(self, "message", cleaned_msg)
        if self.field is not None:
            cleaned_field = redact_and_truncate(self.field, 128)
            object.__setattr__(self, "field", cleaned_field or None)

    def __repr__(self) -> str:
        safe_field = redact_and_truncate(self.field, 128) if self.field is not None else None
        return (
            f"FieldError(code={self.code!r}, field={safe_field!r}, "
            f"message={redact_and_truncate(self.message, 240)!r})"
        )

    def __str__(self) -> str:
        return repr(self)

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"code": self.code}
        if self.field is not None:
            result["field"] = self.field
        result["message"] = self.message
        return result


@dataclass(frozen=True)
class ProblemDetails:
    """Canonical RFC 9457 Problem Details payload with fail-closed secret redaction and sanitized ``repr``."""

    type: str
    title: str
    status: int
    detail: str
    code: str | None = None
    field: str | None = None
    instance: str | None = None
    trace_id: str | None = None
    errors: tuple[FieldError, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.type, str):
            raise TypeError("ProblemDetails.type must be a str.")
        if not isinstance(self.title, str):
            raise TypeError("ProblemDetails.title must be a str.")
        if not isinstance(self.detail, str):
            raise TypeError("ProblemDetails.detail must be a str.")
        for attr_name, attr_val in (
            ("code", self.code),
            ("field", self.field),
            ("instance", self.instance),
            ("trace_id", self.trace_id),
        ):
            if attr_val is not None and not isinstance(attr_val, str):
                raise TypeError(f"ProblemDetails.{attr_name} must be a str or None.")
        if (
            isinstance(self.status, bool)
            or not isinstance(self.status, int)
            or not (400 <= self.status <= 599)
        ):
            raise ValueError("ProblemDetails.status must be an integer between 400 and 599.")
        if not validate_problem_type_uri(self.type):
            raise ValueError(
                "ProblemDetails.type must be 'about:blank' or a strictly validated https:// URI."
            )
        if self.code is not None and not is_safe_problem_code(self.code):
            raise ValueError("ProblemDetails.code is invalid or contains credentials.")
        for candidate in (self.title, self.detail, self.field, self.instance, self.trace_id):
            if contains_lone_surrogate(candidate):
                raise ValueError("ProblemDetails text fields must be valid UTF-8.")

        safe_title = redact_and_truncate(self.title, 160) or default_title_for_status(self.status)
        safe_detail = redact_and_truncate(self.detail, MAX_TEXT_LENGTH) or safe_title
        safe_field = redact_and_truncate(self.field, 128) if self.field is not None else ""
        safe_instance = redact_and_truncate(self.instance, 256) if self.instance is not None else ""
        safe_trace_id = redact_and_truncate(self.trace_id, 128) if self.trace_id is not None else ""

        object.__setattr__(self, "title", safe_title)
        object.__setattr__(self, "detail", safe_detail)
        object.__setattr__(self, "field", safe_field or None)
        object.__setattr__(self, "instance", safe_instance or None)
        object.__setattr__(self, "trace_id", safe_trace_id or None)

        if len(self.errors) > MAX_FIELD_ERRORS:
            raise ValueError(f"ProblemDetails.errors cannot exceed {MAX_FIELD_ERRORS} entries.")
        validated_errors: list[FieldError] = []
        for entry in self.errors:
            if not isinstance(entry, FieldError):
                raise TypeError("Each entry in ProblemDetails.errors must be a FieldError.")
            validated_errors.append(entry)
        object.__setattr__(self, "errors", tuple(validated_errors))

    def __repr__(self) -> str:
        safe_title = redact_and_truncate(self.title, 160)
        safe_detail = redact_and_truncate(self.detail, MAX_TEXT_LENGTH)
        safe_field = redact_and_truncate(self.field, 128) if self.field is not None else None
        safe_instance = redact_and_truncate(self.instance, 256) if self.instance is not None else None
        safe_trace_id = redact_and_truncate(self.trace_id, 128) if self.trace_id is not None else None
        return (
            f"ProblemDetails(type={self.type!r}, title={safe_title!r}, status={self.status!r}, "
            f"detail={safe_detail!r}, code={self.code!r}, field={safe_field!r}, "
            f"instance={safe_instance!r}, trace_id={safe_trace_id!r}, "
            f"errors_count={len(self.errors)!r})"
        )

    def __str__(self) -> str:
        return self.to_safe_summary()

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "type": self.type,
            "title": self.title,
            "status": self.status,
            "detail": self.detail,
        }
        if self.code is not None:
            payload["code"] = self.code
        if self.field is not None:
            payload["field"] = self.field
        if self.instance is not None:
            payload["instance"] = self.instance
        if self.trace_id is not None:
            payload["trace_id"] = self.trace_id
        if self.errors:
            payload["errors"] = [item.to_dict() for item in self.errors]
        return payload

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), ensure_ascii=False)

    def to_http_response(
        self,
        *,
        extra_headers: Mapping[str, str] | None = None,
        secrets: Sequence[str] = (),
    ) -> HttpResponse:
        """Build a Django :class:`HttpResponse` with RFC 9457 media type and locked security headers."""
        return django_problem_response(self, extra_headers=extra_headers, secrets=secrets)

    def to_safe_summary(self) -> str:
        """Format a safe single-line summary keeping top-level fields separate from field errors."""
        parts = [f"HTTP {self.status}"]
        if self.code:
            parts.append(f"[{self.code}]")
        parts.append(self.detail or self.title)
        summary = " ".join(parts)
        if self.field:
            summary += f" (field: {self.field})"
        elif self.errors:
            count = len(self.errors)
            noun = "field error" if count == 1 else "field errors"
            summary += f" ({count} {noun})"
        return summary


def django_problem_response(
    problem: ProblemDetails,
    *,
    extra_headers: Mapping[str, str] | None = None,
    secrets: Sequence[str] = (),
) -> HttpResponse:
    """Build a Django :class:`HttpResponse` emitting RFC 9457 ``application/problem+json``."""
    headers = problem_response_headers(extra_headers, secrets=secrets)
    body_bytes = problem.to_json().encode("utf-8")
    response = HttpResponse(
        body_bytes,
        status=problem.status,
        content_type=PROBLEM_CONTENT_TYPE,
    )
    for k, v in headers.items():
        response[k] = v
    return response


def build_problem_details(
    status: int,
    code: str,
    detail: str,
    *,
    title: str | None = None,
    type_uri: str | None = None,
    field: str | None = None,
    instance: str | None = None,
    trace_id: str | None = None,
    errors: Sequence[FieldError] = (),
    secrets: Sequence[str] = (),
) -> ProblemDetails:
    """Build a sanitized local RFC 9457 ``ProblemDetails`` payload."""
    if isinstance(status, bool) or not isinstance(status, int) or not (400 <= status <= 599):
        raise ValueError("ProblemDetails status must be between 400 and 599.")
    safe_code = code if is_safe_problem_code(code, secrets) else default_code_for_status(status)
    safe_type = (
        type_uri
        if (type_uri is not None and validate_problem_type_uri(type_uri, secrets))
        else problem_type_uri(safe_code, secrets)
    )
    safe_title = redact_and_truncate(title or default_title_for_status(status), 160, secrets)
    safe_detail = redact_and_truncate(detail, MAX_TEXT_LENGTH, secrets) or safe_title
    safe_field = redact_and_truncate(field, 128, secrets) if field is not None else None
    safe_instance = redact_and_truncate(instance, 256, secrets) if instance is not None else None
    safe_trace_id = redact_and_truncate(trace_id, 128, secrets) if trace_id is not None else None
    sanitized_errors: list[FieldError] = []
    for entry in errors[:MAX_FIELD_ERRORS]:
        if not isinstance(entry, FieldError):
            raise TypeError("Each entry in errors must be a FieldError.")
        safe_err_code = (
            entry.code
            if is_safe_problem_code(entry.code, secrets)
            else default_code_for_status(status)
        )
        safe_err_msg = (
            redact_and_truncate(entry.message, 240, secrets) or default_title_for_status(status)
        )
        safe_err_field = (
            redact_and_truncate(entry.field, 128, secrets) if entry.field is not None else None
        )
        sanitized_errors.append(
            FieldError(
                code=safe_err_code,
                message=safe_err_msg,
                field=safe_err_field or None,
            )
        )
    return ProblemDetails(
        type=safe_type,
        title=safe_title,
        status=status,
        detail=safe_detail,
        code=safe_code,
        field=safe_field or None,
        instance=safe_instance or None,
        trace_id=safe_trace_id or None,
        errors=tuple(sanitized_errors),
    )


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def _strict_problem_parse_int(token: str) -> int:
    if len(token) > _MAX_PROBLEM_JSON_NUMBER_CHARS:
        raise ValueError("JSON integer token exceeds maximum allowed length.")
    return int(token)


def _strict_problem_parse_float(token: str) -> float:
    if len(token) > _MAX_PROBLEM_JSON_NUMBER_CHARS:
        raise ValueError("JSON numeric token exceeds maximum allowed length.")
    e_idx = token.find("e")
    if e_idx == -1:
        e_idx = token.find("E")
    if e_idx != -1:
        exp_str = token[e_idx + 1 :]
        if exp_str.startswith(("+", "-")):
            exp_str = exp_str[1:]
        if not exp_str or len(exp_str) > 5 or int(exp_str) > _MAX_PROBLEM_JSON_EXPONENT:
            raise ValueError("JSON numeric exponent exceeds maximum allowed bound.")
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("JSON float overflowed to non-finite value.")
    return val


def _check_problem_json_depth(text: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch in ("{", "["):
                depth += 1
                if depth > _MAX_PROBLEM_JSON_DEPTH:
                    raise ValueError("JSON nesting depth exceeded.")
            elif ch in ("}", "]"):
                if depth > 0:
                    depth -= 1


def _reject_duplicate_problem_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON object key.")
        obj[key] = val
    return obj


def _strict_load_problem_json(raw_body: str) -> Any:
    if raw_body.startswith("\ufeff"):
        raise ValueError("UTF-8 BOM is not permitted in JSON payload.")
    if contains_lone_surrogate(raw_body):
        raise ValueError("JSON input contains lone UTF-16 surrogate.")
    _check_problem_json_depth(raw_body)
    parsed = json.loads(
        raw_body,
        object_pairs_hook=_reject_duplicate_problem_keys,
        parse_constant=_reject_json_constant,
        parse_int=_strict_problem_parse_int,
        parse_float=_strict_problem_parse_float,
    )
    stack: list[tuple[Any, int]] = [(parsed, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            if contains_lone_surrogate(node):
                raise ValueError("Lone UTF-16 surrogate in JSON string.")
        elif isinstance(node, dict):
            next_depth = depth + 1
            if next_depth > _MAX_PROBLEM_JSON_DEPTH:
                raise ValueError("JSON nesting depth exceeded.")
            for k, v in node.items():
                if isinstance(k, str) and contains_lone_surrogate(k):
                    raise ValueError("Lone UTF-16 surrogate in JSON key.")
                stack.append((v, next_depth))
        elif isinstance(node, list):
            next_depth = depth + 1
            if next_depth > _MAX_PROBLEM_JSON_DEPTH:
                raise ValueError("JSON nesting depth exceeded.")
            for item in node:
                stack.append((item, next_depth))
    return parsed


def parse_problem_details(
    raw_body: str | None,
    *,
    expected_status: int | None = None,
    secrets: Sequence[str] = (),
) -> ProblemDetails | None:
    """Strictly parse a Paymos RFC 9457 Problem Details JSON body."""
    if not isinstance(raw_body, str) or not raw_body.strip():
        return None
    if len(raw_body) > MAX_PROBLEM_BODY_BYTES:
        return None
    try:
        if len(raw_body.encode("utf-8")) > MAX_PROBLEM_BODY_BYTES:
            return None
    except UnicodeEncodeError:
        return None

    if expected_status is not None and (
        isinstance(expected_status, bool)
        or not isinstance(expected_status, int)
        or not (400 <= expected_status <= 599)
    ):
        return None

    try:
        parsed = _strict_load_problem_json(raw_body)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None

    raw_status = parsed.get("status")
    body_status: int | None = None
    if raw_status is not None:
        if (
            isinstance(raw_status, bool)
            or not isinstance(raw_status, int)
            or not (400 <= raw_status <= 599)
        ):
            return None
        body_status = raw_status
        if expected_status is not None and body_status != expected_status:
            return None

    resolved_status = body_status if body_status is not None else expected_status
    if resolved_status is None or not (400 <= resolved_status <= 599):
        return None

    raw_type = parsed.get("type")
    if raw_type is None:
        resolved_type = "about:blank"
    elif isinstance(raw_type, str) and validate_problem_type_uri(raw_type, secrets):
        resolved_type = raw_type
    else:
        return None

    raw_code = parsed.get("code")
    if raw_code is None:
        resolved_code: str | None = None
    elif isinstance(raw_code, str) and is_safe_problem_code(raw_code, secrets):
        resolved_code = raw_code
    else:
        return None

    raw_title = parsed.get("title")
    raw_detail = parsed.get("detail")
    raw_field = parsed.get("field")
    raw_instance = parsed.get("instance")
    raw_trace_id = parsed.get("trace_id")

    for opt in (raw_title, raw_detail, raw_field, raw_instance, raw_trace_id):
        if opt is not None and not isinstance(opt, str):
            return None

    cleaned_title = redact_and_truncate(raw_title, 160, secrets) if raw_title is not None else ""
    cleaned_detail = (
        redact_and_truncate(raw_detail, MAX_TEXT_LENGTH, secrets) if raw_detail is not None else ""
    )
    cleaned_field = redact_and_truncate(raw_field, 128, secrets) if raw_field is not None else ""
    cleaned_instance = (
        redact_and_truncate(raw_instance, 256, secrets) if raw_instance is not None else ""
    )
    cleaned_trace_id = (
        redact_and_truncate(raw_trace_id, 128, secrets) if raw_trace_id is not None else ""
    )

    raw_errors = parsed.get("errors")
    field_errors: list[FieldError] = []
    if raw_errors is not None:
        if not isinstance(raw_errors, list):
            return None
        for item in raw_errors:
            if len(field_errors) >= MAX_FIELD_ERRORS:
                break
            if not isinstance(item, dict):
                return None
            e_code = item.get("code")
            e_msg = item.get("message")
            e_field = item.get("field")
            if not isinstance(e_code, str) or not isinstance(e_msg, str):
                return None
            if e_field is not None and not isinstance(e_field, str):
                return None
            if not is_safe_problem_code(e_code, secrets):
                return None
            cleaned_msg = redact_and_truncate(e_msg, 240, secrets)
            if not cleaned_msg:
                return None
            cleaned_efield = (
                redact_and_truncate(e_field, 128, secrets) if e_field is not None else ""
            )
            field_errors.append(
                FieldError(
                    code=e_code,
                    field=cleaned_efield or None,
                    message=cleaned_msg,
                )
            )

    has_marker = bool(cleaned_title or cleaned_detail or resolved_code is not None or field_errors)
    if not has_marker:
        return None

    safe_title = cleaned_title or default_title_for_status(resolved_status)
    safe_detail = cleaned_detail or safe_title
    return ProblemDetails(
        type=resolved_type,
        title=safe_title,
        status=resolved_status,
        detail=safe_detail,
        code=resolved_code,
        field=cleaned_field or None,
        instance=cleaned_instance or None,
        trace_id=cleaned_trace_id or None,
        errors=tuple(field_errors),
    )


def parse_problem_details_or_fallback(
    http_status: int,
    raw_body: str | None,
    *,
    secrets: Sequence[str] = (),
) -> ProblemDetails:
    """Parse RFC 9457 Problem Details or synthesize a fixed safe fallback without leaking raw bodies."""
    base_status = (
        http_status
        if (
            isinstance(http_status, int)
            and not isinstance(http_status, bool)
            and 400 <= http_status <= 599
        )
        else 502
    )
    strict = parse_problem_details(raw_body, expected_status=base_status, secrets=secrets)
    if strict is not None:
        return strict
    code = default_code_for_status(base_status)
    title = default_title_for_status(base_status)
    return build_problem_details(
        base_status,
        code,
        f"Paymos API returned HTTP {base_status} ({title}).",
        title=title,
        secrets=secrets,
    )
