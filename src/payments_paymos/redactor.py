"""Strictly O(N) fail-closed secret redactor, key masker, and ECMA-48 ANSI/control scrubber.

Security invariants:
- Strictly linear-time O(N) character scanners with zero catastrophic regex backtracking.
- O(segments) canonical root-span mapping with lazy C-array materialization, C ``str.find``
  candidate locators, lazy C-jump quote tracking, and full ``CREDENTIAL_PREFIXES`` prefilter
  (26 KB true 6-pass ``%252525252561`` + ``" Bearer Basic v1 pk_"`` + active secret completes
  well under 50 ms).
- UTF-8-safe control-string scanning (preserving multi-byte Unicode such as ``Übung``,
  ``Straße``, ``😀``, ``Привет``, ``支付`` while still detecting standalone C1 controls).
- Monotonic OSC and ST watermarks guarantee O(N) performance on adversarial 7-bit and
  8-bit C1 CSI, OSC, DCS/SOS/PM/APC, nF ESC, VT100, and 2-byte ESC floods.
- Complete ``Esc2`` equivalence modes (``all``, ``non_ident``, ``vt100``, ``non_alpha``),
  5-bit selective control-string unwrapping (``strip_intro_2byte=True`` for all 5 kinds
  and ``False`` for ``[APC, DCS, SOS]``), plus alternate views preserving identifier final
  bytes of nF ESC and 0-param CSI sequences across ALL ``distinct_esc2_modes``.
- Zero interior-pass skipping: processes EVERY escape-decoded pass and uses a bounded
  ``deque`` worklist for ANSI-splitting-``%1b`` / ``\\u001b`` / ``%9b`` while tracking
  cumulative ``decode_passes`` + ``rem_passes`` (7..12-pass -> ``"[REDACTED]"``).
- Exact full ``(text, orig_starts, orig_ends, bs_level)`` view deduplication (via canonical
  ``root_spans``) and fail-closed ``MAX_TOTAL_VIEWS`` cap.
- Arbitrary-length ``\\u{000...`` leading-zero tracking in O(N) amortized time.
- Trailing delimiter handling on ``Basic`` auth tokens (``@``, ``%40``, ``%25252540``)
  while preserving RFC 9110 ``Basic``/``Bearer`` challenge parameters and non-escape prose.
- Preceding bare ``\\x1b`` / nF / incomplete CSI absorption and ``[REDACTED]`` guards
  prevent ``\\x1b[R`` / ``"REDACTED]"`` marker corruption.
- ``mask_key`` always returns ``"****"`` for unknown prefixes (zero raw character leak).
- O(N) Aho-Corasick explicit secret matcher across CRLF/CR/LF/1-space/2-space, JSON,
  ``\\/``, percent-encoded, and control-scrubbed variants.
"""

from __future__ import annotations

import json
import re
from array import array
from bisect import bisect_right
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from urllib.parse import quote

__all__ = (
    "CHALLENGE_PARAM_NAMES",
    "CREDENTIAL_PREFIXES",
    "MAX_CREDENTIAL_LENGTH",
    "MAX_DECODE_PASSES",
    "MAX_DERIVED_VIEW_CHARS",
    "MAX_TOTAL_VIEW_BYTES",
    "MAX_TOTAL_VIEWS",
    "MIN_EXPLICIT_SECRET_LENGTH",
    "REDACTED",
    "KeyEnvironment",
    "KeyMetadata",
    "KeyRole",
    "classify_api_key",
    "contains_anchored_secret_prefix",
    "contains_control_char",
    "contains_lone_surrogate",
    "contains_whitespace_or_control",
    "decode_escaped_variants",
    "mask_key",
    "redact_and_truncate",
    "redact_secrets",
    "sanitize_for_display",
    "scrub_control_chars",
    "validate_api_secret",
    "validate_credential_pair",
    "validate_webhook_secret",
)

REDACTED = "[REDACTED]"
MIN_EXPLICIT_SECRET_LENGTH = 6
MAX_CREDENTIAL_LENGTH = 256
MAX_DECODE_PASSES = 6
MAX_TOTAL_VIEWS = 512
MAX_DERIVED_VIEW_CHARS = 6 * 1024 * 1024
MAX_TOTAL_VIEW_BYTES = MAX_DERIVED_VIEW_CHARS

CREDENTIAL_PREFIXES: tuple[str, ...] = (
    "pk_live_",
    "pk_test_",
    "rk_live_",
    "rk_test_",
    "sk_live_",
    "sk_test_",
    "rs_live_",
    "rs_test_",
    "whsec_",
    "wgt_",
)

_SHORT_ANCHORED_PREFIXES: tuple[str, ...] = (
    "pk_",
    "rk_",
    "sk_",
    "rs_",
    "whsec_",
    "wgt_",
)

_API_KEY_RE = re.compile(r"^(pk|rk)_(live|test)_([!-9;-~]+)\Z", re.ASCII)
_API_SECRET_RE = re.compile(r"^sk_(live|test)_([\x21-\x7e]+)\Z", re.ASCII)
_WEBHOOK_SECRET_RE = re.compile(r"^whsec_[\x21-\x7e]+\Z", re.ASCII)

_DISALLOWED_WEBHOOK_SECRET_PREFIXES: tuple[str, ...] = (
    "pk_live_",
    "pk_test_",
    "pk_",
    "rk_live_",
    "rk_test_",
    "rk_",
    "sk_live_",
    "sk_test_",
    "sk_",
    "rs_live_",
    "rs_test_",
    "rs_",
    "wgt_live_",
    "wgt_test_",
    "wgt_",
)
_BARE_WEBHOOK_SECRET_PREFIXES: frozenset[str] = frozenset(
    {"whsec_", "whsec_live_", "whsec_test_"}
)

CHALLENGE_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "realm",
        "charset",
        "error",
        "error_description",
        "error_uri",
        "scope",
    }
)

_MAX_CHALLENGE_PARAM_LEN = max(len(p) for p in CHALLENGE_PARAM_NAMES)
_MAX_CHALLENGE_VALUE_LEN = 128
_MAX_UNQUOTED_CHALLENGE_VAL_LEN = 64
_MAX_ESC_NF_INTERMEDIATES = 16
_REDACTED_UPPER = REDACTED.upper()
_REPLACEMENT_CHAR = "\ufffd"

# 2-byte ECMA-48 ESC handling modes (bitmask over ident class 1=7/8, 2=other digits, 3=alpha)
_ESC2_NON_IDENT = 0   # mask 0b0000: strip ONLY non-ident 2-byte ESC (preserve 7/8, digits, alpha)
_ESC2_VT100 = 1       # mask 0b0010: strip non-ident + VT100 7/8 (preserve other digits, alpha)
_ESC2_NON_ALPHA = 2   # mask 0b0110: strip non-ident + 7/8 + other digits (preserve alpha)
_ESC2_ALL = 3         # mask 0b1110: strip ALL 2-byte ECMA-48 ESC (incl. alpha)

_ESC2_MASKS: tuple[int, ...] = (0b0000, 0b0010, 0b0110, 0b1110)

# Control-string stripping modes
_CS_STRIP_NONE = 0
_CS_STRIP_SELECTIVE = 1
_CS_STRIP_ALL = 2
_CS_STRIP_OSC_PT = 3

# 5-bit control-string kind bitmask
_CS_KIND_NONE = 0
_CS_KIND_OSC = 1 << 0  # \x1b] / 0x9D
_CS_KIND_DCS = 1 << 1  # \x1bP / 0x90
_CS_KIND_SOS = 1 << 2  # \x1bX / 0x98
_CS_KIND_PM = 1 << 3   # \x1b^ / 0x9E
_CS_KIND_APC = 1 << 4  # \x1b_ / 0x9F

_NON_APC_CS_KINDS: tuple[int, ...] = (
    _CS_KIND_OSC,
    _CS_KIND_DCS,
    _CS_KIND_SOS,
    _CS_KIND_PM,
)
_KEEP_INTRO_CHAR_CS_KINDS: tuple[int, ...] = (
    _CS_KIND_DCS,
    _CS_KIND_SOS,
)

# Identifier-eating CSI / nF ESC handling modes
_IDENT_SEQ_STRIP_FULL = 0   # strip full sequence (incl. final byte)
_IDENT_SEQ_BARE_ESC = 1     # strip only bare \x1b (preserves space/intermediates & final byte)
_IDENT_SEQ_KEEP_FINAL = 2   # strip intro + params/intermediates, preserve final ident byte
_IDENT_SEQ_TOKEN_LEAD = 3   # preserve final ident byte iff it leads a complete built-in prefix or explicit secret
_IDENT_SEQ_KEEP_NON_SGR = 4 # strip SGR CSI completely; preserve non-SGR ident final & strip aborted CSI intro
_CSI_STRIP_INTRO_KEEP_PAYLOAD = 5  # strip SGR & short std non-hex CSI; strip only intro on aborted/anomalous/hex CSI
_IDENT_SEQ_KEEP_NON_STD_CSI = 6    # strip SGR & std erase/cursor CSI; preserve other ident finals & aborted payload
_IDENT_SEQ_KEEP_NON_ERASE_CUR = 7  # strip SGR & erase [JK] / cursor [B-G] / ?Nh/?Nl; preserve H/M/A & other idents
_IDENT_SEQ_KEEP_LOWER_IDENT = 8    # strip SGR & uppercase std CSI / ?Nh/?Nl; preserve lowercase ident finals & aborted

# CSI / nF event bitmask stored in ev_kind when ev_type == 6
_CSI_BIT_NF_ESC = 1 << 0
_CSI_BIT_IDENT_FINAL = 1 << 1
_CSI_BIT_SGR = 1 << 2
_CSI_BIT_SHORT_STD_NONHEX = 1 << 3
_CSI_BIT_ABORTED = 1 << 4
_CSI_BIT_7BIT = 1 << 5
_CSI_BIT_STD_CURSOR_ERASE = 1 << 6
_CSI_BIT_ERASE_OR_CUR_BG = 1 << 7
_CSI_BIT_UPPER_IDENT = 1 << 8

_CSI_STD_ERASE_CURSOR_FINALS = frozenset(ord(c) for c in "HJKLMPSTX")
_CSI_CUR_AG_FINALS = frozenset(ord(c) for c in "ABCDEFG")
_CSI_ERASE_CUR_BG_FINALS = frozenset(ord(c) for c in "JKBCDEFG")

_TOKEN_LEAD_FIRST_CHARS = frozenset("pPrRsSwWbBtThHvV")

# Incremental O(1) escape-tail DFA states (strictly zero backward scans)
_TAIL_NONE = 0
_TAIL_PCT_0 = 1      # trailing '%'
_TAIL_PCT_1 = 2      # trailing '%H'
_TAIL_BS = 3         # trailing '\'
_TAIL_X_0 = 4        # trailing '\x' or '\X'
_TAIL_X_1 = 5        # trailing '\xH'
_TAIL_U4_BASE = 6    # states 6..10: '\u' + 0..4 hex digits (4 kept for surrogate pair combining)
_TAIL_U8_BASE = 11   # states 11..18: '\U' + 0..7 hex digits
_TAIL_BRACE = 19     # trailing '\u{' or '\U{' + unbounded '0's + 0..6 significant hex digits

_QUOTE_RAW = 0
_QUOTE_DECODED = 1
_QUOTE_ESCAPED = 2

_CREDENTIAL_DELIMITERS = frozenset(
    {
        '"',
        "'",
        "`",
        "<",
        ">",
        ",",
        ";",
        "(",
        ")",
        "[",
        "]",
        "{",
        "}",
        "\\",
        "&",
    }
)
_AUTH_SEPARATORS = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c", "+"})
_V1_WHITESPACE = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c"})

_AUTH_PROSE_STOPWORDS = frozenset(
    {
        "authentication",
        "authorization",
        "basic",
        "bearer",
        "credentials",
        "credential",
        "token",
        "tokens",
        "header",
        "headers",
        "scheme",
        "signature",
        "signing",
        "secret",
        "verification",
        "digest",
        "validation",
        "setup",
        "mode",
        "access",
        "auth",
        "request",
        "payload",
        "mismatch",
        "missing",
        "invalid",
        "required",
        "failed",
        "error",
        "paymos",
        "expired",
        "exceeds",
        "revoked",
        "refreshed",
        "format",
        "type",
        "prefix",
        "length",
        "status",
    }
)

_CHALLENGE_VALUE_BAD_START = frozenset(
    {" ", "\t", "\n", "\r", ",", ";", ":", "}", "]", ")", '"', "'", "\\", "<", ">", "&"}
)
_CHALLENGE_AFTER_CLOSE_OK = frozenset(
    {" ", "\t", "\n", "\r", ",", ";", ")", "]", "}", '"', "'"}
)
_RFC9110_UNQUOTED_TCHAR_EXTRA = frozenset("!#$%&'*-^_`|~")
_JSON_CONTROL_ESCAPES: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
}
_RAW_C1_SEQUENCE_BYTES = frozenset({0x90, 0x98, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F})
_C1_CONTROL_STRING_INTRODUCERS = frozenset({0x90, 0x98, 0x9D, 0x9E, 0x9F})
_CREDENTIAL_FIRST_CHARS = frozenset("pPrRsSwW")

# Strictly linear finite-automaton candidate locators (zero backtracking).
_BUILTIN_TRIGGER_RE = re.compile(r"[\\\%prswbthv]", re.IGNORECASE | re.ASCII)
_CTRL_OR_ESCAPE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff\\%]")
_CTRL_ONLY_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]")
_SPLICE_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]")
_BS_CAND_RE = re.compile(r'\\[\\"\'/nrtbfxXuU]')
_FAST_CTRL_TOKEN_RE = re.compile(
    r"\x1b\][^\x07\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x07|\x1b\\|\x9c)"
    r"|\x1b[PX\^_][^\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x1b\\|\x9c)"
    r"|\x1b\[[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]"
    r"|\x1b[\x30-\x4f\x51-\x57\x59-\x5a\x5c\x60-\x7e]"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]"
)
_OSC_TERM_RE = re.compile(r"[\x07\x0a\x0d\x1b\x90\x98\x9b\x9c\x9d\x9e\x9f]")
_ST_TERM_RE = re.compile(r"[\x0a\x0d\x1b\x90\x98\x9b\x9c\x9d\x9e\x9f]")
_CREDENTIAL_CANDIDATE_RE = re.compile(
    r"(?:pk|rk|sk|rs)_(?:live|test)_|whsec_|wgt_",
    re.IGNORECASE | re.ASCII,
)
_AUTH_SCHEME_CANDIDATE_RE = re.compile(
    r"hmac-sha256|bearer|basic|token",
    re.IGNORECASE | re.ASCII,
)
_V1_CANDIDATE_RE = re.compile(r"v1", re.IGNORECASE | re.ASCII)
_QUOTE_TRACKER_JUMP_RE = re.compile(r'[\r\n\\"\']')

_TRIGGER_BIT_BY_ORD: tuple[int, ...] = tuple(
    {
        ord("_"): 1 << 0,
        ord("1"): 1 << 1,
        ord("="): 1 << 2,
        ord("-"): 1 << 3,
        ord("a"): 1 << 4, ord("A"): 1 << 4,
        ord("b"): 1 << 5, ord("B"): 1 << 5,
        ord("c"): 1 << 6, ord("C"): 1 << 6,
        ord("e"): 1 << 7, ord("E"): 1 << 7,
        ord("g"): 1 << 8, ord("G"): 1 << 8,
        ord("h"): 1 << 9, ord("H"): 1 << 9,
        ord("i"): 1 << 10, ord("I"): 1 << 10,
        ord("k"): 1 << 11, ord("K"): 1 << 11,
        ord("m"): 1 << 12, ord("M"): 1 << 12,
        ord("n"): 1 << 13, ord("N"): 1 << 13,
        ord("o"): 1 << 14, ord("O"): 1 << 14,
        ord("p"): 1 << 15, ord("P"): 1 << 15,
        ord("r"): 1 << 16, ord("R"): 1 << 16,
        ord("s"): 1 << 17, ord("S"): 1 << 17,
        ord("t"): 1 << 18, ord("T"): 1 << 18,
        ord("v"): 1 << 19, ord("V"): 1 << 19,
        ord("w"): 1 << 20, ord("W"): 1 << 20,
        ord(":"): 1 << 21,
    }.get(idx, 0)
    for idx in range(128)
)


class KeyRole(str, Enum):
    """Paymos Merchant API key role determined by prefix."""

    PAYMENT = "payment"
    PAYOUT = "payout"


class KeyEnvironment(str, Enum):
    """Paymos environment determined purely by key/secret prefix on ``https://api.paymos.io``."""

    LIVE = "live"
    SANDBOX = "sandbox"


@dataclass(frozen=True)
class KeyMetadata:
    """Validated metadata parsed from a Paymos Merchant API key."""

    role: KeyRole
    environment: KeyEnvironment
    masked_key: str


_RootSpan = tuple[int, ...]


def _push_root_span(out: list[_RootSpan], span: _RootSpan) -> None:
    if span[0] == 1 and span[3] == 1 and span[2] == span[1] + 1 and span[4] == 0:
        span = (0, span[1], span[2])
    if out:
        prev = out[-1]
        if prev[0] == 0 and span[0] == 0 and prev[2] == span[1]:
            out[-1] = (0, prev[1], span[2])
            return
        if (
            prev[0] == 1
            and span[0] == 1
            and prev[1] == span[1]
            and prev[2] == span[2]
            and prev[4] == span[4]
        ):
            out[-1] = (1, prev[1], prev[2], prev[3] + span[3], prev[4])
            return
    out.append(span)


def _compose_root_spans(
    parent_spans: tuple[_RootSpan, ...],
    ops: Sequence[tuple[int, ...]],
) -> tuple[_RootSpan, ...]:
    if not ops:
        return ()
    if len(parent_spans) == 1 and parent_spans[0][0] == 0:
        base_off = parent_spans[0][1]
        out_fast: list[_RootSpan] = []
        for op in ops:
            if op[0] == 0:
                a, b = op[1], op[2]
                if a >= b:
                    continue
                sa = base_off + a
                sb = base_off + b
                if out_fast and out_fast[-1][0] == 0 and out_fast[-1][2] == sa:
                    out_fast[-1] = (0, out_fast[-1][1], sb)
                else:
                    out_fast.append((0, sa, sb))
            else:
                _, sa, sb, cnt, lv = op
                _push_root_span(out_fast, (1, base_off + sa, base_off + sb + 1, cnt, lv))
        return tuple(out_fast)

    n_parent = len(parent_spans)
    prefix_starts: list[int] = []
    pos = 0
    for seg in parent_spans:
        prefix_starts.append(pos)
        pos += (seg[2] - seg[1]) if seg[0] == 0 else seg[3]

    out: list[_RootSpan] = []
    hint_k = 0
    for op in ops:
        if op[0] == 0:
            a, b = op[1], op[2]
            if a >= b:
                continue
            if hint_k < n_parent and prefix_starts[hint_k] <= a:
                k = hint_k
                while k + 1 < n_parent and prefix_starts[k + 1] <= a:
                    k += 1
            else:
                k = bisect_right(prefix_starts, a) - 1
            cur = a
            while cur < b:
                seg = parent_spans[k]
                seg_start = prefix_starts[k]
                seg_len = (seg[2] - seg[1]) if seg[0] == 0 else seg[3]
                seg_end = seg_start + seg_len
                take_end = b if b < seg_end else seg_end
                take_len = take_end - cur
                off = cur - seg_start
                if seg[0] == 0:
                    _push_root_span(out, (0, seg[1] + off, seg[1] + off + take_len))
                else:
                    _push_root_span(out, (1, seg[1], seg[2], take_len, seg[4]))
                cur = take_end
                if cur >= seg_end:
                    k += 1
            hint_k = k if k < n_parent else n_parent - 1
        else:
            _, sa, sb, cnt, lv = op
            if hint_k < n_parent and prefix_starts[hint_k] <= sa:
                ka = hint_k
                while ka + 1 < n_parent and prefix_starts[ka + 1] <= sa:
                    ka += 1
            else:
                ka = bisect_right(prefix_starts, sa) - 1
            seg_a = parent_spans[ka]
            s0 = (seg_a[1] + (sa - prefix_starts[ka])) if seg_a[0] == 0 else seg_a[1]
            kb = ka
            while kb + 1 < n_parent and prefix_starts[kb + 1] <= sb:
                kb += 1
            seg_b = parent_spans[kb]
            e0 = (seg_b[1] + (sb - prefix_starts[kb]) + 1) if seg_b[0] == 0 else seg_b[2]
            _push_root_span(out, (1, s0, e0, cnt, lv))
            hint_k = kb
    return tuple(out)


def _compose_slice_spans(
    parent_spans: tuple[_RootSpan, ...],
    slice_ops: Sequence[tuple[int, int]],
    prefix_len: int = 0,
    slice_offset: int = 0,
    suffix_start: int = -1,
    parent_len: int = 0,
) -> tuple[_RootSpan, ...]:
    ranges: list[tuple[int, int]] = []
    if prefix_len > 0:
        ranges.append((0, prefix_len))
    if slice_offset == 0:
        ranges.extend(slice_ops)
    else:
        for a, b in slice_ops:
            ranges.append((a + slice_offset, b + slice_offset))
    if suffix_start >= 0 and suffix_start < parent_len:
        ranges.append((suffix_start, parent_len))
    if not ranges:
        return ()

    if len(parent_spans) == 1 and parent_spans[0][0] == 0:
        base_off = parent_spans[0][1]
        out_fast: list[_RootSpan] = []
        for a, b in ranges:
            if a >= b:
                continue
            sa = base_off + a
            sb = base_off + b
            if out_fast and out_fast[-1][2] == sa:
                out_fast[-1] = (0, out_fast[-1][1], sb)
            else:
                out_fast.append((0, sa, sb))
        return tuple(out_fast)

    n_parent = len(parent_spans)
    prefix_starts: list[int] = []
    pos = 0
    for seg in parent_spans:
        prefix_starts.append(pos)
        pos += (seg[2] - seg[1]) if seg[0] == 0 else seg[3]

    out: list[_RootSpan] = []
    hint_k = 0
    for a, b in ranges:
        if a >= b:
            continue
        if hint_k < n_parent and prefix_starts[hint_k] <= a:
            k = hint_k
            while k + 1 < n_parent and prefix_starts[k + 1] <= a:
                k += 1
        else:
            k = bisect_right(prefix_starts, a) - 1
        cur = a
        while cur < b:
            seg = parent_spans[k]
            seg_start = prefix_starts[k]
            seg_len = (seg[2] - seg[1]) if seg[0] == 0 else seg[3]
            seg_end = seg_start + seg_len
            take_end = b if b < seg_end else seg_end
            take_len = take_end - cur
            off = cur - seg_start
            if seg[0] == 0:
                sa = seg[1] + off
                sb = sa + take_len
                if out and out[-1][0] == 0 and out[-1][2] == sa:
                    out[-1] = (0, out[-1][1], sb)
                else:
                    out.append((0, sa, sb))
            else:
                _push_root_span(out, (1, seg[1], seg[2], take_len, seg[4]))
            cur = take_end
            if cur >= seg_end:
                k += 1
        hint_k = k if k < n_parent else n_parent - 1
    return tuple(out)


class _MappedView:
    """Escape/control-transformed view with lazy O(segments) canonical root spans and lazy C-array maps."""

    __slots__ = (
        "text",
        "decode_passes",
        "_root_spans",
        "_parent",
        "_ops",
        "_slice_ops",
        "_slice_prefix_len",
        "_slice_offset",
        "_slice_suffix_start",
        "_prefix_starts",
        "_orig_starts",
        "_orig_ends",
        "_bs_level",
    )

    def __init__(
        self,
        text: str,
        decode_passes: int = 0,
        *,
        parent: _MappedView | None = None,
        ops: list[tuple[int, ...]] | None = None,
        slice_ops: Sequence[tuple[int, int]] | None = None,
        slice_prefix_len: int = 0,
        slice_offset: int = 0,
        slice_suffix_start: int = -1,
    ) -> None:
        self.text = text
        self.decode_passes = decode_passes
        if parent is None:
            n = len(text)
            self._root_spans: tuple[_RootSpan, ...] | None = ((0, 0, n),) if n > 0 else ()
            self._parent: _MappedView | None = None
            self._ops: list[tuple[int, ...]] | None = None
            self._slice_ops: Sequence[tuple[int, int]] | None = None
        else:
            self._root_spans = None
            self._parent = parent
            self._ops = ops
            self._slice_ops = slice_ops
        self._slice_prefix_len = slice_prefix_len
        self._slice_offset = slice_offset
        self._slice_suffix_start = slice_suffix_start
        self._prefix_starts: list[int] | None = None
        self._orig_starts: array[int] | None = None
        self._orig_ends: array[int] | None = None
        self._bs_level: bytearray | None = None

    @property
    def root_spans(self) -> tuple[_RootSpan, ...]:
        spans = self._root_spans
        if spans is None:
            parent = self._parent
            assert parent is not None
            parent_spans = parent.root_spans
            if self._slice_ops is not None:
                spans = _compose_slice_spans(
                    parent_spans,
                    self._slice_ops,
                    self._slice_prefix_len,
                    self._slice_offset,
                    self._slice_suffix_start,
                    len(parent.text),
                )
            else:
                spans = _compose_root_spans(parent_spans, self._ops or ())
            self._root_spans = spans
            self._parent = None
            self._ops = None
            self._slice_ops = None
        return spans

    def has_short_last_slice(self, min_tail_len: int = 2048) -> bool:
        """O(1) check returning True if view definitely lacks an untouched identity tail > ``min_tail_len``."""
        if self._root_spans is not None:
            return False
        if self._slice_ops is None or self._parent is None:
            return False
        if self._slice_suffix_start >= 0:
            last_len = len(self._parent.text) - self._slice_suffix_start
        elif self._slice_ops:
            a, b = self._slice_ops[-1]
            last_len = b - a
        else:
            last_len = self._slice_prefix_len
        return last_len <= min_tail_len

    def char_info(self, idx: int) -> tuple[int, int, int]:
        """Return ``(orig_start, orig_end, bs_level)`` at output index ``idx`` in O(1) fast-path / O(log segments)."""
        if self._orig_starts is not None:
            return self._orig_starts[idx], self._orig_ends[idx], self._bs_level[idx]  # type: ignore[index]
        # O(1) fast path for matches in the first or last slice without materializing full root_spans.
        if self._root_spans is None and self._slice_ops is not None and self._parent is not None:
            parent = self._parent
            if self._slice_suffix_start >= 0:
                suf_len = len(parent.text) - self._slice_suffix_start
                suf_out_start = len(self.text) - suf_len
                if idx >= suf_out_start:
                    return parent.char_info(self._slice_suffix_start + (idx - suf_out_start))
            elif self._slice_ops:
                la, lb = self._slice_ops[-1]
                last_out_start = len(self.text) - (lb - la)
                if idx >= last_out_start:
                    return parent.char_info(la + self._slice_offset + (idx - last_out_start))
            if self._slice_prefix_len > 0:
                if idx < self._slice_prefix_len:
                    return parent.char_info(idx)
            elif self._slice_ops:
                fa, fb = self._slice_ops[0]
                if idx < fb - fa:
                    return parent.char_info(fa + self._slice_offset + idx)
        spans = self.root_spans
        starts = self._prefix_starts
        if starts is None:
            starts = []
            pos = 0
            for seg in spans:
                starts.append(pos)
                pos += (seg[2] - seg[1]) if seg[0] == 0 else seg[3]
            self._prefix_starts = starts
        k = bisect_right(starts, idx) - 1
        seg = spans[k]
        if seg[0] == 0:
            s0 = seg[1] + (idx - starts[k])
            return s0, s0 + 1, 0
        return seg[1], seg[2], seg[4]

    def maps(self) -> tuple[array[int], array[int], bytearray]:
        """Materialize ``(orig_starts, orig_ends, bs_level)`` on demand ONLY when a scanner matches."""
        if self._orig_starts is not None:
            return self._orig_starts, self._orig_ends, self._bs_level  # type: ignore[return-value]

        os_arr: array[int] = array("I")
        oe_arr: array[int] = array("I")
        lv_arr = bytearray()
        for seg in self.root_spans:
            if seg[0] == 0:
                a, b = seg[1], seg[2]
                os_arr.extend(range(a, b))
                oe_arr.extend(range(a + 1, b + 1))
                lv_arr.extend(b"\x00" * (b - a))
            else:
                _, s0, e0, cnt, lv = seg
                if cnt == 1:
                    os_arr.append(s0)
                    oe_arr.append(e0)
                    lv_arr.append(lv)
                else:
                    os_arr.extend([s0] * cnt)
                    oe_arr.extend([e0] * cnt)
                    lv_arr.extend(bytes([lv]) * cnt)
        self._orig_starts = os_arr
        self._orig_ends = oe_arr
        self._bs_level = lv_arr
        return os_arr, oe_arr, lv_arr


class _CtrlStringWatermark:
    """Strictly O(N) monotonic terminator watermark for OSC / ST control strings."""

    __slots__ = ("scan_start", "next_term", "term_end")

    def __init__(self) -> None:
        self.scan_start = -1
        self.next_term = -1
        self.term_end = -1


class _ControlEvents:
    """Pre-parsed O(N) ANSI/ECMA-48/splice control events & kept-slice groups for a single view."""

    __slots__ = (
        "ev_pos",
        "ev_type",
        "ev_kind",
        "ev_full_end",
        "has_ansi",
        "has_non_ansi_ctrl",
        "has_esc",
        "has_2byte_ident",
        "esc2_present_bits",
        "cs_mask",
        "has_ident_eating_seq",
        "ident_final_chars",
        "has_non_sgr_ident_or_aborted",
        "has_csi_payload_cand",
        "has_std_cursor_erase",
        "has_non_std_ident_or_aborted",
        "has_erase_or_cur_bg",
        "has_non_erase_ident_or_aborted",
        "has_upper_csi",
        "has_lower_ident_or_aborted",
        "has_osc_ps_prefix",
        "first_ctrl_pos",
        "last_ctrl_end",
        "literal_slices",
        "non_ansi_outside_cs",
        "cs_body_slices",
        "cs_intro_body_slices",
        "cs_unterm_intro_slices",
        "osc_pt_slices",
        "esc2_slices",
        "esc2_merged_cache",
        "cs_none_strip2_cache",
        "cs_none_keep1_cache",
        "aborted_7bit_csi_brackets",
        "ident_keep_final_slices",
        "ident_bare_esc_slices",
        "ident_non_sgr_slices",
        "csi_payload_slices",
        "ident_non_std_csi_slices",
        "ident_non_erase_cur_slices",
        "ident_lower_slices",
    )

    def __init__(
        self,
        *,
        ev_pos: list[int],
        ev_type: list[int],
        ev_kind: list[int],
        ev_full_end: list[int],
        has_ansi: bool,
        has_non_ansi_ctrl: bool,
        has_esc: bool,
        has_2byte_ident: bool,
        esc2_present_bits: int,
        cs_mask: int,
        has_ident_eating_seq: bool,
        ident_final_chars: frozenset[str],
        has_non_sgr_ident_or_aborted: bool,
        has_csi_payload_cand: bool,
        has_std_cursor_erase: bool,
        has_non_std_ident_or_aborted: bool,
        has_erase_or_cur_bg: bool,
        has_non_erase_ident_or_aborted: bool,
        has_upper_csi: bool,
        has_lower_ident_or_aborted: bool,
        has_osc_ps_prefix: bool,
        first_ctrl_pos: int,
        last_ctrl_end: int,
        literal_slices: list[tuple[int, int]],
        non_ansi_outside_cs: list[tuple[int, int]],
        cs_body_slices: dict[int, list[tuple[int, int]]],
        cs_intro_body_slices: dict[int, list[tuple[int, int]]],
        cs_unterm_intro_slices: dict[int, list[tuple[int, int]]],
        osc_pt_slices: list[tuple[int, int]],
        esc2_slices: tuple[list[tuple[int, int]], ...],
        aborted_7bit_csi_brackets: list[tuple[int, int]],
        ident_keep_final_slices: list[tuple[int, int]],
        ident_bare_esc_slices: list[tuple[int, int]],
        ident_non_sgr_slices: list[tuple[int, int]],
        csi_payload_slices: list[tuple[int, int]],
        ident_non_std_csi_slices: list[tuple[int, int]],
        ident_non_erase_cur_slices: list[tuple[int, int]],
        ident_lower_slices: list[tuple[int, int]],
    ) -> None:
        self.ev_pos = ev_pos
        self.ev_type = ev_type
        self.ev_kind = ev_kind
        self.ev_full_end = ev_full_end
        self.has_ansi = has_ansi
        self.has_non_ansi_ctrl = has_non_ansi_ctrl
        self.has_esc = has_esc
        self.has_2byte_ident = has_2byte_ident
        self.esc2_present_bits = esc2_present_bits
        self.cs_mask = cs_mask
        self.has_ident_eating_seq = has_ident_eating_seq
        self.ident_final_chars = ident_final_chars
        self.has_non_sgr_ident_or_aborted = has_non_sgr_ident_or_aborted
        self.has_csi_payload_cand = has_csi_payload_cand
        self.has_std_cursor_erase = has_std_cursor_erase
        self.has_non_std_ident_or_aborted = has_non_std_ident_or_aborted
        self.has_erase_or_cur_bg = has_erase_or_cur_bg
        self.has_non_erase_ident_or_aborted = has_non_erase_ident_or_aborted
        self.has_upper_csi = has_upper_csi
        self.has_lower_ident_or_aborted = has_lower_ident_or_aborted
        self.has_osc_ps_prefix = has_osc_ps_prefix
        self.first_ctrl_pos = first_ctrl_pos
        self.last_ctrl_end = last_ctrl_end
        self.literal_slices = literal_slices
        self.non_ansi_outside_cs = non_ansi_outside_cs
        self.cs_body_slices = cs_body_slices
        self.cs_intro_body_slices = cs_intro_body_slices
        self.cs_unterm_intro_slices = cs_unterm_intro_slices
        self.osc_pt_slices = osc_pt_slices
        self.esc2_slices = esc2_slices
        self.esc2_merged_cache: dict[int, list[tuple[int, int]]] = {}
        self.cs_none_strip2_cache: list[tuple[int, int]] | None = None
        self.cs_none_keep1_cache: list[tuple[int, int]] | None = None
        self.aborted_7bit_csi_brackets = aborted_7bit_csi_brackets
        self.ident_keep_final_slices = ident_keep_final_slices
        self.ident_bare_esc_slices = ident_bare_esc_slices
        self.ident_non_sgr_slices = ident_non_sgr_slices
        self.csi_payload_slices = csi_payload_slices
        self.ident_non_std_csi_slices = ident_non_std_csi_slices
        self.ident_non_erase_cur_slices = ident_non_erase_cur_slices
        self.ident_lower_slices = ident_lower_slices


def _is_hex_code(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x46) or (0x61 <= code <= 0x66)


def _hex_value(ch: str) -> int:
    code = ord(ch)
    if 0x30 <= code <= 0x39:
        return code - 0x30
    if 0x41 <= code <= 0x46:
        return code - 0x41 + 10
    if 0x61 <= code <= 0x66:
        return code - 0x61 + 10
    return -1


def _is_ascii_upper(code: int) -> bool:
    return 0x41 <= code <= 0x5A


def _is_ascii_lower(code: int) -> bool:
    return 0x61 <= code <= 0x7A


def _is_ascii_digit(code: int) -> bool:
    return 0x30 <= code <= 0x39


def _is_ascii_alpha(code: int) -> bool:
    return (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_ascii_alnum(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_ident_code(code: int) -> bool:
    return _is_ascii_alnum(code) or code == 0x5F


def _is_printable_ascii_only(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x21 or code > 0x7E:
            return False
    return True


def _starts_with_ascii_ci(text: str, offset: int, target_lower: str) -> bool:
    t_len = len(target_lower)
    if offset < 0 or offset + t_len > len(text):
        return False
    return text[offset : offset + t_len].lower() == target_lower


def _is_disallowed_control_code(code: int) -> bool:
    return (
        code <= 0x1F
        or (0x7F <= code <= 0x9F)
        or code == 0x2028
        or code == 0x2029
    )


def _cs_kind_7bit(code: int) -> int:
    if code == 0x5D:  # ']'
        return _CS_KIND_OSC
    if code == 0x50:  # 'P'
        return _CS_KIND_DCS
    if code == 0x58:  # 'X'
        return _CS_KIND_SOS
    if code == 0x5E:  # '^'
        return _CS_KIND_PM
    if code == 0x5F:  # '_'
        return _CS_KIND_APC
    return _CS_KIND_NONE


def _cs_kind_c1(code: int) -> int:
    if code == 0x9D:
        return _CS_KIND_OSC
    if code == 0x90:
        return _CS_KIND_DCS
    if code == 0x98:
        return _CS_KIND_SOS
    if code == 0x9E:
        return _CS_KIND_PM
    if code == 0x9F:
        return _CS_KIND_APC
    return _CS_KIND_NONE


def _is_two_byte_ecma48_esc(code: int) -> bool:
    if code < 0x30 or code > 0x7E:
        return False
    return code not in (0x5B, 0x5D, 0x50, 0x58, 0x5E, 0x5F)


def _popcount5(mask: int) -> int:
    c = 0
    while mask:
        c += mask & 1
        mask >>= 1
    return c


def contains_lone_surrogate(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains any lone UTF-16 surrogate code point."""
    if not isinstance(value, str):
        return False
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def contains_control_char(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains C0/DEL/C1 controls or U+2028/U+2029."""
    if not isinstance(value, str):
        return False
    for ch in value:
        if _is_disallowed_control_code(ord(ch)):
            return True
    return False


def contains_whitespace_or_control(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains any whitespace or disallowed control character."""
    if not isinstance(value, str):
        return False
    for ch in value:
        if ch.isspace() or _is_disallowed_control_code(ord(ch)):
            return True
    return False


def contains_anchored_secret_prefix(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains a separator-anchored Paymos credential prefix.

    Rejects anchored ``pk_``, ``rk_``, ``sk_``, ``rs_``, ``whsec_``, and ``wgt_`` prefixes
    (including bare 3-character ``pk_``/``rk_``/``sk_``/``rs_``) while allowing benign
    identifiers such as ``task_live_1``, ``orders_live_1``, and ``inv_orders_live_1``.
    """
    if not isinstance(value, str) or len(value) < 3:
        return False
    length = len(value)
    for i in range(length):
        if i > 0 and _is_ascii_alnum(ord(value[i - 1])):
            continue
        if value[i] not in _CREDENTIAL_FIRST_CHARS:
            continue
        for pref in _SHORT_ANCHORED_PREFIXES:
            if _starts_with_ascii_ci(value, i, pref):
                return True
    return False


# ---------------------------------------------------------------------------
# O(N) monotonic control-string scanning and ANSI scrubbing (UTF-8 safe)
# ---------------------------------------------------------------------------


def _scan_control_string_term(
    text: str,
    body_start: int,
    allow_bel: bool,
    wm: _CtrlStringWatermark,
) -> int:
    """Find exclusive end index of OSC/DCS/SOS/PM/APC terminator in O(N) amortized time."""
    if wm.scan_start >= 0 and wm.scan_start <= body_start <= wm.next_term:
        if wm.term_end >= 0:
            return wm.term_end
        if body_start < wm.next_term:
            return -1

    length = len(text)
    m = (_OSC_TERM_RE if allow_bel else _ST_TERM_RE).search(text, body_start)
    if m is None:
        wm.scan_start = body_start
        wm.next_term = length
        wm.term_end = -1
        return -1
    j = m.start()
    ch = text[j]
    if ch == "\x1b":
        if j + 1 < length and text[j + 1] == "\\":
            wm.scan_start = body_start
            wm.next_term = j
            wm.term_end = j + 2
            return j + 2
        wm.scan_start = body_start
        wm.next_term = j
        wm.term_end = -1
        return -1
    if (allow_bel and ch == "\x07") or ch == "\x9c":
        wm.scan_start = body_start
        wm.next_term = j
        wm.term_end = j + 1
        return j + 1
    wm.scan_start = body_start
    wm.next_term = j
    wm.term_end = -1
    return -1


def _consume_csi_tail(text: str, start_idx: int, fallback: int) -> int:
    length = len(text)
    j = start_idx
    _ord = ord
    while j < length and 0x30 <= _ord(text[j]) <= 0x3F:
        j += 1
    while j < length and 0x20 <= _ord(text[j]) <= 0x2F:
        j += 1
    if j < length and 0x40 <= _ord(text[j]) <= 0x7E:
        if text.startswith(REDACTED, j):
            return j
        return j + 1
    return fallback


def scrub_control_chars(text: str | None) -> str:
    """Strip 7-bit/8-bit ANSI CSI/OSC/DCS/SOS/PM/APC/nF/2-byte ESC, lone surrogates, and controls in O(N)."""
    if not isinstance(text, str) or not text:
        return ""
    first = _CTRL_ONLY_RE.search(text)
    if first is None:
        return text
    length = len(text)
    out: list[str] = []
    out_append = out.append
    osc_wm = _CtrlStringWatermark()
    st_wm = _CtrlStringWatermark()
    _ord = ord
    _search = _CTRL_ONLY_RE.search
    i = 0
    m: re.Match[str] | None = first
    while m is not None:
        pos = m.start()
        if pos > i:
            out_append(text[i:pos])
        i = pos
        ch = text[i]
        code = _ord(ch)
        if code == 0x1B:
            if i + 1 >= length:
                i += 1
            else:
                nxt = text[i + 1]
                nxt_code = _ord(nxt)
                if nxt == "[":
                    if text.startswith(REDACTED, i + 1):
                        i += 1
                    else:
                        i = _consume_csi_tail(text, i + 2, i + 1)
                else:
                    cs_k = _cs_kind_7bit(nxt_code)
                    if cs_k != _CS_KIND_NONE:
                        if i + 2 < length and text[i + 2] == "\x1b" and (i + 3 >= length or text[i + 3] != "\\"):
                            i += 1
                        else:
                            allow_bel = cs_k == _CS_KIND_OSC
                            wm = osc_wm if allow_bel else st_wm
                            end_idx = _scan_control_string_term(text, i + 2, allow_bel, wm)
                            i = end_idx if end_idx >= 0 else i + 1
                    elif 0x20 <= nxt_code <= 0x2F:
                        j = i + 1
                        limit = min(length, i + 1 + _MAX_ESC_NF_INTERMEDIATES)
                        while j < limit and 0x20 <= _ord(text[j]) <= 0x2F:
                            j += 1
                        if j > i + 1 and j < length and 0x30 <= _ord(text[j]) <= 0x7E:
                            # Never let nF ESC (e.g. "\x1b [") swallow the '[' of "[REDACTED]".
                            if text.startswith(REDACTED, j):
                                i = j
                            else:
                                i = j + 1
                        else:
                            i += 1
                    elif _is_two_byte_ecma48_esc(nxt_code):
                        i += 2
                    else:
                        i += 1
        elif code == 0x9B:
            i = _consume_csi_tail(text, i + 1, i + 1)
        elif code in _C1_CONTROL_STRING_INTRODUCERS:
            c1_k = _cs_kind_c1(code)
            if code == 0x9D and i + 1 < length and text[i + 1] == "\x9d":
                i += 1
            else:
                allow_bel = c1_k == _CS_KIND_OSC
                wm = osc_wm if allow_bel else st_wm
                end_idx = _scan_control_string_term(text, i + 1, allow_bel, wm)
                i = end_idx if end_idx >= 0 else i + 1
        elif code == 0x0D:
            out_append(" ")
            i += 2 if (i + 1 < length and text[i + 1] == "\n") else 1
        elif code == 0x0A or code == 0x09 or code == 0x2028 or code == 0x2029:
            out_append(" ")
            i += 1
        elif code == 0xFFFD:
            out_append(ch)
            i += 1
        else:
            i += 1
        m = _search(text, i) if i < length else None

    if i < length:
        out_append(text[i:])
    return "".join(out)


# ---------------------------------------------------------------------------
# Key masking and Paymos credential classification/validation
# ---------------------------------------------------------------------------


def mask_key(key: str | None) -> str:
    """Return a log-safe masked representation of a Paymos key (``"****"`` for unknown prefixes)."""
    if not isinstance(key, str) or not key.strip():
        return "(not configured)"
    if contains_control_char(key) or contains_lone_surrogate(key):
        return "(invalid)"
    scrubbed = scrub_control_chars(key).strip()
    if not scrubbed:
        return "(not configured)"
    for prefix in CREDENTIAL_PREFIXES:
        if _starts_with_ascii_ci(scrubbed, 0, prefix):
            return scrubbed[: len(prefix)] + "****"
    return "****"


def classify_api_key(api_key: str) -> KeyMetadata:
    """Validate and classify a Paymos Merchant API key using strict lowercase prefixes."""
    if not isinstance(api_key, str) or not api_key:
        raise ValueError("API key is required.")
    if len(api_key) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("API key exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(api_key)
        or contains_lone_surrogate(api_key)
        or not _is_printable_ascii_only(api_key)
        or ":" in api_key
    ):
        raise ValueError(
            "API key must contain printable ASCII characters without ':', whitespace, or controls."
        )
    if api_key.startswith("wgt_") or _starts_with_ascii_ci(api_key, 0, "wgt_"):
        raise ValueError(
            "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests."
        )
    match = _API_KEY_RE.fullmatch(api_key)
    if match is None:
        raise ValueError(
            "API key must use a strict lowercase prefix: 'pk_live_', 'pk_test_', 'rk_live_', or 'rk_test_'."
        )
    role_prefix, env_prefix = match.group(1), match.group(2)
    role = KeyRole.PAYMENT if role_prefix == "pk" else KeyRole.PAYOUT
    env = KeyEnvironment.LIVE if env_prefix == "live" else KeyEnvironment.SANDBOX
    return KeyMetadata(role=role, environment=env, masked_key=mask_key(api_key))


def validate_api_secret(api_secret: str) -> KeyEnvironment:
    """Validate a Paymos Merchant API signing secret (``sk_live_*`` or ``sk_test_*``)."""
    if not isinstance(api_secret, str) or not api_secret:
        raise ValueError("API secret is required.")
    if len(api_secret) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("API secret exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(api_secret)
        or contains_lone_surrogate(api_secret)
        or not _is_printable_ascii_only(api_secret)
    ):
        raise ValueError(
            "API secret must contain printable non-whitespace ASCII characters without controls."
        )
    match = _API_SECRET_RE.fullmatch(api_secret)
    if match is None:
        raise ValueError(
            "API secret must use a strict lowercase prefix: 'sk_live_' or 'sk_test_'."
        )
    return KeyEnvironment.LIVE if match.group(1) == "live" else KeyEnvironment.SANDBOX


def validate_credential_pair(api_key: str, api_secret: str) -> KeyMetadata:
    """Validate that ``api_key`` and ``api_secret`` are valid and match in environment."""
    meta = classify_api_key(api_key)
    secret_env = validate_api_secret(api_secret)
    if meta.environment != secret_env:
        raise ValueError(
            "API key and API secret environments must match (live with *_live_*, test with *_test_*)."
        )
    return meta


def validate_webhook_secret(secret: str) -> str:
    """Validate a Paymos webhook signing secret (``whsec_<printable-ascii>``)."""
    if not isinstance(secret, str) or not secret:
        raise ValueError("Webhook secret is required.")
    if len(secret) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("Webhook secret exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(secret)
        or contains_lone_surrogate(secret)
        or not _WEBHOOK_SECRET_RE.fullmatch(secret)
    ):
        raise ValueError(
            "Webhook secret must match whsec_<printable-ascii> without whitespace or controls."
        )
    lower = secret.lower()
    if lower in _BARE_WEBHOOK_SECRET_PREFIXES:
        raise ValueError("Webhook secret must include secret material after the prefix.")
    for bad in _DISALLOWED_WEBHOOK_SECRET_PREFIXES:
        if lower.startswith(bad):
            raise ValueError("Webhook secret must use the whsec_ prefix.")
    return secret


# ---------------------------------------------------------------------------
# Multi-pass O(N) escape decoder with lazy compact span ops
# ---------------------------------------------------------------------------


def _is_valid_percent_at(s: str, i: int) -> bool:
    return (
        i + 2 < len(s)
        and s[i] == "%"
        and _is_hex_code(ord(s[i + 1]))
        and _is_hex_code(ord(s[i + 2]))
    )


def _is_n_hex_at(s: str, start: int, count: int) -> bool:
    if start + count > len(s):
        return False
    for k in range(start, start + count):
        if not _is_hex_code(ord(s[k])):
            return False
    return True


def _parse_braced_unicode(s: str, brace_idx: int) -> tuple[int, int] | None:
    """Parse ``{000...HEX}`` with unbounded leading zeros and <= 6 significant hex digits (<= 0x10FFFF)."""
    length = len(s)
    if brace_idx >= length or s[brace_idx] != "{":
        return None
    p = brace_idx + 1
    saw_zero = False
    while p < length and s[p] == "0":
        saw_zero = True
        p += 1
    sig_start = p
    sig_digits = 0
    while p < length and sig_digits < 6 and _is_hex_code(ord(s[p])):
        p += 1
        sig_digits += 1
    if (not saw_zero and sig_digits == 0) or p >= length or s[p] != "}":
        return None
    cp = 0 if sig_digits == 0 else int(s[sig_start:p], 16)
    if cp > 0x10FFFF:
        return None
    return p, cp


def _parse_8hex_unicode(s: str, start: int) -> int | None:
    if not _is_n_hex_at(s, start, 8):
        return None
    cp = int(s[start : start + 8], 16)
    if cp > 0x10FFFF:
        return None
    return cp


def _is_nonquote_escape_target_at(s: str, pos: int) -> bool:
    if pos >= len(s):
        return False
    ch = s[pos]
    return (
        ch == "/"
        or ch in _JSON_CONTROL_ESCAPES
        or (ch in ("x", "X") and _is_n_hex_at(s, pos + 1, 2))
        or (ch == "U" and _parse_8hex_unicode(s, pos + 1) is not None)
        or (
            ch in ("u", "U")
            and (_is_n_hex_at(s, pos + 1, 4) or _parse_braced_unicode(s, pos + 1) is not None)
        )
    )


_SINGLE_BS_TARGETS = frozenset(("/", "n", "r", "t", "b", "f", "x", "X", "u", "U"))


def _has_decodable_escape(s: str) -> bool:
    if "%" not in s and "\\" not in s:
        return False
    length = len(s)
    pos = s.find("%")
    while pos != -1:
        if _is_valid_percent_at(s, pos):
            return True
        pos = s.find("%", pos + 1)
    _bs_search = _BS_CAND_RE.search
    m = _bs_search(s, 0)
    while m is not None:
        pos = m.start()
        run_end = pos + 1
        while run_end < length and s[run_end] == "\\":
            run_end += 1
        if run_end < length:
            after = s[run_end]
            if after in ('"', "'"):
                if (run_end - pos) & 1:
                    return True
            elif after in _SINGLE_BS_TARGETS and _is_nonquote_escape_target_at(s, run_end):
                return True
        m = _bs_search(s, run_end)
    return False


def _decode_utf8_bytes_preserving_c1(raw_bytes: bytes) -> list[str]:
    """Decode RFC 3629 UTF-8 bytes while preserving standalone raw C1 sequence bytes (0x90..0x9F)."""
    out: list[str] = []
    n = len(raw_bytes)
    i = 0
    while i < n:
        b0 = raw_bytes[i]
        if b0 < 0x80:
            out.append(chr(b0))
            i += 1
            continue
        if 0xC2 <= b0 <= 0xDF and i + 1 < n:
            b1 = raw_bytes[i + 1]
            if (b1 & 0xC0) == 0x80:
                cp = ((b0 & 0x1F) << 6) | (b1 & 0x3F)
                out.append(chr(cp))
                i += 2
                continue
        elif 0xE0 <= b0 <= 0xEF and i + 2 < n:
            b1 = raw_bytes[i + 1]
            b2 = raw_bytes[i + 2]
            if (b1 & 0xC0) == 0x80 and (b2 & 0xC0) == 0x80:
                cp = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F)
                if cp >= 0x0800 and not (0xD800 <= cp <= 0xDFFF):
                    out.append(chr(cp))
                    i += 3
                    continue
        elif 0xF0 <= b0 <= 0xF4 and i + 3 < n:
            b1 = raw_bytes[i + 1]
            b2 = raw_bytes[i + 2]
            b3 = raw_bytes[i + 3]
            if (b1 & 0xC0) == 0x80 and (b2 & 0xC0) == 0x80 and (b3 & 0xC0) == 0x80:
                cp = (
                    ((b0 & 0x07) << 18)
                    | ((b1 & 0x3F) << 12)
                    | ((b2 & 0x3F) << 6)
                    | (b3 & 0x3F)
                )
                if 0x10000 <= cp <= 0x10FFFF:
                    out.append(chr(cp))
                    i += 4
                    continue
        if b0 in _RAW_C1_SEQUENCE_BYTES:
            out.append(chr(b0))
        else:
            out.append(_REPLACEMENT_CHAR)
        i += 1
    return out


def _decode_one_mapped_pass(view: _MappedView) -> tuple[_MappedView, bool]:
    s = view.text
    pass_num = view.decode_passes + 1
    length = len(s)

    out_chunks: list[str] = []
    ops: list[tuple[int, ...]] = []
    changed = False
    i = 0
    copy_start = 0
    _bs_search = _BS_CAND_RE.search
    bs_m = _bs_search(s, 0)
    next_bs = bs_m.start() if bs_m is not None else -1
    next_pct = s.find("%", 0)

    def _flush_copy(end_idx: int) -> None:
        nonlocal copy_start
        if end_idx > copy_start:
            out_chunks.append(s[copy_start:end_idx])
            ops.append((0, copy_start, end_idx))
        copy_start = end_idx

    while i < length:
        if next_bs != -1 and next_bs < i:
            bs_m = _bs_search(s, i)
            next_bs = bs_m.start() if bs_m is not None else -1
        if next_pct != -1 and next_pct < i:
            next_pct = s.find("%", i)
        if next_bs == -1 and next_pct == -1:
            if not changed:
                return view, False
            _flush_copy(length)
            break
        if next_bs == -1:
            nxt_special = next_pct
        elif next_pct == -1:
            nxt_special = next_bs
        else:
            nxt_special = next_bs if next_bs < next_pct else next_pct

        i = nxt_special
        ch = s[i]

        # 1. Contiguous backslash runs before quotes or non-quote targets
        if ch == "\\":
            run_end = i + 1
            while run_end < length and s[run_end] == "\\":
                run_end += 1
            k = run_end - i
            after = s[run_end] if run_end < length else ""
            if after in ('"', "'"):
                if (k & 1) == 0:
                    i = run_end
                    continue
                _flush_copy(i)
                if (k % 4) == 1:
                    lit_pairs = (k - 1) // 2
                    for m in range(lit_pairs):
                        p0 = i + (m * 2)
                        out_chunks.append("\\")
                        ops.append((1, p0, p0 + 1, 1, 0))
                    out_chunks.append(after)
                    ops.append((1, run_end - 1, run_end, 1, pass_num))
                    changed = True
                    i = run_end + 1
                    copy_start = i
                    continue
                new_count = (k - 1) // 2
                for m in range(new_count):
                    p0 = i + (m * 2)
                    en = (run_end - 1) if m == new_count - 1 else (p0 + 1)
                    out_chunks.append("\\")
                    ops.append((1, p0, en, 1, 0))
                changed = True
                i = run_end
                copy_start = i
                continue

            if k >= 2:
                if after in _SINGLE_BS_TARGETS and _is_nonquote_escape_target_at(s, run_end):
                    _flush_copy(i)
                    out_chunks.append("\\")
                    ops.append((1, i, i + 1, 1, 0))
                    changed = True
                    i += 2
                    copy_start = i
                    continue
                i = run_end
                continue

            if after not in _SINGLE_BS_TARGETS:
                i = run_end
                continue

            # Single backslash escapes
            if i + 1 < length:
                nxt = s[i + 1]
                # 2. Braced Unicode escape \u{000...HEX}
                if nxt in ("u", "U"):
                    braced = _parse_braced_unicode(s, i + 2)
                    if braced is not None:
                        _flush_copy(i)
                        close_brace, cp = braced
                        emitted = _REPLACEMENT_CHAR if (cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF) else chr(cp)
                        out_chunks.append(emitted)
                        ops.append((1, i, close_brace, 1, 0))
                        changed = True
                        i = close_brace + 1
                        copy_start = i
                        continue
                    # 3a. 8-hex Unicode escape \UXXXXXXXX
                    if nxt == "U":
                        cp8 = _parse_8hex_unicode(s, i + 2)
                        if cp8 is not None:
                            _flush_copy(i)
                            emitted = _REPLACEMENT_CHAR if (0xD800 <= cp8 <= 0xDFFF) else chr(cp8)
                            out_chunks.append(emitted)
                            ops.append((1, i, i + 9, 1, 0))
                            changed = True
                            i += 10
                            copy_start = i
                            continue
                    # 3b. 4-hex Unicode escape \uXXXX (with surrogate pair combining)
                    if _is_n_hex_at(s, i + 2, 4):
                        _flush_copy(i)
                        cu = int(s[i + 2 : i + 6], 16)
                        if (
                            0xD800 <= cu <= 0xDBFF
                            and i + 11 < length
                            and s[i + 6] == "\\"
                            and s[i + 7] in ("u", "U")
                            and _is_n_hex_at(s, i + 8, 4)
                        ):
                            lo = int(s[i + 8 : i + 12], 16)
                            if 0xDC00 <= lo <= 0xDFFF:
                                combined = 0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00)
                                out_chunks.append(chr(combined))
                                ops.append((1, i, i + 11, 1, 0))
                                changed = True
                                i += 12
                                copy_start = i
                                continue
                        emitted = _REPLACEMENT_CHAR if (0xD800 <= cu <= 0xDFFF) else chr(cu)
                        out_chunks.append(emitted)
                        ops.append((1, i, i + 5, 1, 0))
                        changed = True
                        i += 6
                        copy_start = i
                        continue
                # 4. 2-hex escape \xXX
                if nxt in ("x", "X") and _is_n_hex_at(s, i + 2, 2):
                    _flush_copy(i)
                    cp = int(s[i + 2 : i + 4], 16)
                    out_chunks.append(chr(cp))
                    ops.append((1, i, i + 3, 1, 0))
                    changed = True
                    i += 4
                    copy_start = i
                    continue
                # 5. JSON escaped slash \/ and single-char control escapes
                if nxt == "/":
                    _flush_copy(i)
                    out_chunks.append("/")
                    ops.append((1, i, i + 1, 1, 0))
                    changed = True
                    i += 2
                    copy_start = i
                    continue
                ctrl_mapped = _JSON_CONTROL_ESCAPES.get(nxt)
                if ctrl_mapped is not None:
                    _flush_copy(i)
                    out_chunks.append(ctrl_mapped)
                    ops.append((1, i, i + 1, 1, 0))
                    changed = True
                    i += 2
                    copy_start = i
                    continue

        # 6. Percent-encoding %XX
        if ch == "%" and _is_valid_percent_at(s, i):
            _flush_copy(i)
            byte_val = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
            if byte_val < 0x80:
                out_chunks.append(chr(byte_val))
                ops.append((1, i, i + 2, 1, 0))
                changed = True
                i += 3
                copy_start = i
                continue
            run_start = i
            raw_bytes = bytearray()
            while i < length and _is_valid_percent_at(s, i):
                b = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
                if b < 0x80:
                    break
                raw_bytes.append(b)
                i += 3
            decoded_chars = _decode_utf8_bytes_preserving_c1(bytes(raw_bytes))
            out_chunks.append("".join(decoded_chars))
            ops.append((1, run_start, i - 1, len(decoded_chars), 0))
            changed = True
            copy_start = i
            continue

        i += 1

    if not changed:
        return view, False
    _flush_copy(length)
    return _MappedView("".join(out_chunks), pass_num, parent=view, ops=ops), True


# ---------------------------------------------------------------------------
# Pre-parsed O(N) control event builder, 5-bit selective unwrap, & worklist
# ---------------------------------------------------------------------------


def _has_splittable_escape(s: str) -> bool:
    """Return ``True`` iff ``s`` contains an incomplete ``%`` or non-ST ``\\`` escape immediately before a control char.

    100% sound necessary condition for stripping any subset of control events in ``s``
    to assemble a new decodable escape sequence. Runs in C-SIMD O(N) via ``str.find``.
    """
    n = len(s)
    ctrl_match = _SPLICE_CTRL_RE.match
    _ord = ord

    pos = s.find("%")
    while pos != -1:
        p1 = pos + 1
        if p1 < n:
            if ctrl_match(s, p1) is not None:
                return True
            if _is_hex_code(_ord(s[p1])) and p1 + 1 < n and ctrl_match(s, p1 + 1) is not None:
                return True
        pos = s.find("%", p1)

    pos = s.find("\\")
    while pos != -1:
        # 7-bit ST (\x1b\\) is always stripped as a 2-byte non-ident ESC (never emits bare '\').
        if pos > 0 and s[pos - 1] == "\x1b":
            pos = s.find("\\", pos + 1)
            continue
        p = pos + 1
        if p >= n:
            break
        if ctrl_match(s, p) is not None:
            return True
        nxt = s[p]
        if nxt in ("x", "X"):
            p += 1
            if p < n and ctrl_match(s, p) is not None:
                return True
            if p < n and _is_hex_code(_ord(s[p])):
                p += 1
                if p < n and ctrl_match(s, p) is not None:
                    return True
        elif nxt in ("u", "U"):
            p += 1
            if p < n and ctrl_match(s, p) is not None:
                return True
            if p < n and s[p] == "{":
                p += 1
                while p < n and s[p] == "0":
                    p += 1
                sig = 0
                while p < n and sig < 6 and _is_hex_code(_ord(s[p])):
                    p += 1
                    sig += 1
                if p < n and ctrl_match(s, p) is not None:
                    return True
            else:
                max_hex = 7 if nxt == "U" else 4
                cnt = 0
                while p < n and cnt < max_hex and _is_hex_code(_ord(s[p])):
                    p += 1
                    cnt += 1
                    if p < n and ctrl_match(s, p) is not None:
                        return True
        pos = s.find("\\", pos + 1)

    return False


class _IncrementalEscapeTailTracker:
    """Strictly O(1)-amortized incremental DFA tracking incomplete escape prefixes across emitted chunks.

    Zero Python generators and zero backward scans: skips segments without ``%`` or ``\\``
    in C-speed O(1) when inactive, and handles unbounded leading zeros inside ``\\u{000...``.
    """

    __slots__ = ("state", "brace_sig")

    def __init__(self) -> None:
        self.state = _TAIL_NONE
        self.brace_sig = 0

    def feed(self, seg: str) -> None:
        state = self.state
        last_pct = seg.rfind("%")
        last_bs = seg.rfind("\\")
        if last_pct == -1 and last_bs == -1:
            if state == _TAIL_NONE:
                return
            pos = 0
        else:
            pos = last_pct if last_pct > last_bs else last_bs
            state = _TAIL_NONE

        n = len(seg)
        brace_sig = self.brace_sig if state == _TAIL_BRACE else 0
        _ord = ord
        while pos < n:
            ch = seg[pos]
            if state == _TAIL_NONE:
                if ch == "%":
                    state = _TAIL_PCT_0
                elif ch == "\\":
                    state = _TAIL_BS
                else:
                    # Neither '%' nor '\' remains after pos (since pos >= max(last_pct, last_bs)).
                    break
            elif state == _TAIL_PCT_0:
                if _is_hex_code(_ord(ch)):
                    state = _TAIL_PCT_1
                elif ch == "%":
                    state = _TAIL_PCT_0
                elif ch == "\\":
                    state = _TAIL_BS
                else:
                    state = _TAIL_NONE
                    break
            elif state == _TAIL_PCT_1:
                if ch == "%":
                    state = _TAIL_PCT_0
                elif ch == "\\":
                    state = _TAIL_BS
                else:
                    state = _TAIL_NONE
                    break
            elif state == _TAIL_BS:
                if ch in ("x", "X"):
                    state = _TAIL_X_0
                elif ch == "u":
                    state = _TAIL_U4_BASE
                elif ch == "U":
                    state = _TAIL_U8_BASE
                elif ch == "\\":
                    state = _TAIL_BS
                elif ch == "%":
                    state = _TAIL_PCT_0
                else:
                    state = _TAIL_NONE
                    break
            elif state == _TAIL_X_0:
                if _is_hex_code(_ord(ch)):
                    state = _TAIL_X_1
                elif ch == "%":
                    state = _TAIL_PCT_0
                elif ch == "\\":
                    state = _TAIL_BS
                else:
                    state = _TAIL_NONE
                    break
            elif state == _TAIL_X_1:
                if ch == "%":
                    state = _TAIL_PCT_0
                elif ch == "\\":
                    state = _TAIL_BS
                else:
                    state = _TAIL_NONE
                    break
            elif _TAIL_U4_BASE <= state <= _TAIL_U4_BASE + 4:
                if state == _TAIL_U4_BASE and ch == "{":
                    state = _TAIL_BRACE
                    brace_sig = 0
                elif state < _TAIL_U4_BASE + 4 and _is_hex_code(_ord(ch)):
                    state += 1
                elif ch == "%":
                    state = _TAIL_PCT_0
                elif ch == "\\":
                    state = _TAIL_BS
                else:
                    state = _TAIL_NONE
                    break
            elif _TAIL_U8_BASE <= state <= _TAIL_U8_BASE + 7:
                if state == _TAIL_U8_BASE and ch == "{":
                    state = _TAIL_BRACE
                    brace_sig = 0
                elif state < _TAIL_U8_BASE + 7 and _is_hex_code(_ord(ch)):
                    state += 1
                elif ch == "%":
                    state = _TAIL_PCT_0
                elif ch == "\\":
                    state = _TAIL_BS
                else:
                    state = _TAIL_NONE
                    break
            else:  # _TAIL_BRACE
                if brace_sig == 0 and ch == "0":
                    pass
                elif _is_hex_code(_ord(ch)):
                    brace_sig += 1
                    if brace_sig > 6:
                        state = _TAIL_NONE
                        break
                elif ch == "%":
                    state = _TAIL_PCT_0
                elif ch == "\\":
                    state = _TAIL_BS
                else:
                    state = _TAIL_NONE
                    break
            pos += 1

        self.state = state
        self.brace_sig = brace_sig


def _classify_csi_kind(
    s: str,
    param_start: int,
    inter_start: int,
    final_idx: int,
    is_7bit: bool,
) -> int:
    """Return CSI event bitmask (SGR, short std non-hex, std erase/cursor, DEC ?Nh/?Nl, ident-final, aborted, 7-bit)."""
    bit_7 = _CSI_BIT_7BIT if is_7bit else 0
    if final_idx < 0:
        return _CSI_BIT_ABORTED | bit_7
    fin_code = ord(s[final_idx])
    bits = bit_7
    if _is_ident_code(fin_code):
        bits |= _CSI_BIT_IDENT_FINAL
    no_inter = inter_start == final_idx
    if no_inter:
        _ord = ord
        # DEC private mode ?Nh / ?Nl (e.g. ?25h, ?25l, ?1049h — digit runs <= 4, NEVER plain \x1b[l / \x1b[h)
        if (
            param_start + 1 < inter_start
            and s[param_start] == "?"
            and (fin_code == 0x68 or fin_code == 0x6C)
        ):
            dec_ok = True
            has_dig = False
            drun = 0
            for p in range(param_start + 1, inter_start):
                c = _ord(s[p])
                if 0x30 <= c <= 0x39:
                    has_dig = True
                    drun += 1
                    if drun > 4:
                        dec_ok = False
                        break
                elif c == 0x3B:
                    drun = 0
                else:
                    dec_ok = False
                    break
            if dec_ok and has_dig:
                return bits | _CSI_BIT_SHORT_STD_NONHEX | _CSI_BIT_STD_CURSOR_ERASE | _CSI_BIT_ERASE_OR_CUR_BG

        pure_short_digits = True
        has_semicolon = False
        drun = 0
        for p in range(param_start, inter_start):
            c = _ord(s[p])
            if 0x30 <= c <= 0x39:
                drun += 1
                if drun > 3:
                    pure_short_digits = False
                    break
            elif c == 0x3B:
                has_semicolon = True
                drun = 0
            else:
                pure_short_digits = False
                break
        if pure_short_digits:
            if fin_code == 0x6D:  # 'm' (SGR)
                bits |= _CSI_BIT_SGR | _CSI_BIT_SHORT_STD_NONHEX
            elif not _is_hex_code(fin_code):
                bits |= _CSI_BIT_SHORT_STD_NONHEX
            if (
                fin_code in _CSI_STD_ERASE_CURSOR_FINALS
                or (inter_start > param_start and fin_code in _CSI_CUR_AG_FINALS)
                or (has_semicolon and fin_code == 0x66)
            ):
                bits |= _CSI_BIT_STD_CURSOR_ERASE
            if fin_code in _CSI_ERASE_CUR_BG_FINALS or (has_semicolon and fin_code == 0x66):
                bits |= _CSI_BIT_ERASE_OR_CUR_BG
            if 0x41 <= fin_code <= 0x5A:
                bits |= _CSI_BIT_UPPER_IDENT
    return bits


def _append_clean_body_slices(
    s: str,
    start: int,
    end: int,
    dest: list[tuple[int, int]],
) -> None:
    """Append sub-slices of ``s[start:end]`` split around any inner splice control chars."""
    if start >= end:
        return
    _search = _SPLICE_CTRL_RE.search
    m = _search(s, start, end)
    if m is None:
        dest.append((start, end))
        return
    cur = start
    while m is not None:
        p = m.start()
        if p > cur:
            dest.append((cur, p))
        cur = p + 1
        m = _search(s, cur, end) if cur < end else None
    if cur < end:
        dest.append((cur, end))


def _preparse_control_events(view: _MappedView) -> _ControlEvents:
    """Pre-parse all ANSI/ECMA-48/splice control events & kept-slice groups ONCE in strict O(N)."""
    s = view.text
    n = len(s)
    has_ansi = False
    has_non_ansi_ctrl = False
    has_esc = False
    has_2byte_ident = False
    esc2_present_bits = 0
    cs_mask = _CS_KIND_NONE
    has_ident_eating_seq = False
    ident_finals: set[str] = set()
    has_non_sgr_ident_or_aborted = False
    has_csi_payload_cand = False
    has_std_cursor_erase = False
    has_non_std_ident_or_aborted = False
    has_erase_or_cur_bg = False
    has_non_erase_ident_or_aborted = False
    has_upper_csi = False
    has_lower_ident_or_aborted = False
    has_osc_ps_prefix = False
    first_ctrl_pos = -1
    last_ctrl_end = 0

    literal_slices: list[tuple[int, int]] = []
    non_ansi_outside_cs: list[tuple[int, int]] = []
    cs_body_slices: dict[int, list[tuple[int, int]]] = {
        _CS_KIND_OSC: [],
        _CS_KIND_DCS: [],
        _CS_KIND_SOS: [],
        _CS_KIND_PM: [],
        _CS_KIND_APC: [],
    }
    cs_intro_body_slices: dict[int, list[tuple[int, int]]] = {
        _CS_KIND_OSC: [],
        _CS_KIND_DCS: [],
        _CS_KIND_SOS: [],
        _CS_KIND_PM: [],
        _CS_KIND_APC: [],
    }
    cs_unterm_intro_slices: dict[int, list[tuple[int, int]]] = {
        _CS_KIND_OSC: [],
        _CS_KIND_DCS: [],
        _CS_KIND_SOS: [],
        _CS_KIND_PM: [],
        _CS_KIND_APC: [],
    }
    osc_pt_slices: list[tuple[int, int]] = []
    esc2_slices: tuple[list[tuple[int, int]], ...] = ([], [], [], [])
    aborted_7bit_csi_brackets: list[tuple[int, int]] = []
    ident_keep_final_slices: list[tuple[int, int]] = []
    ident_bare_esc_slices: list[tuple[int, int]] = []
    ident_non_sgr_slices: list[tuple[int, int]] = []
    csi_payload_slices: list[tuple[int, int]] = []
    ident_non_std_csi_slices: list[tuple[int, int]] = []
    ident_non_erase_cur_slices: list[tuple[int, int]] = []
    ident_lower_slices: list[tuple[int, int]] = []

    osc_wm_start = -1
    osc_wm_next = -1
    osc_wm_end = -1
    st_wm_start = -1
    st_wm_next = -1
    st_wm_end = -1
    _ord = ord
    _search = _SPLICE_CTRL_RE.search
    _osc_search = _OSC_TERM_RE.search
    _st_search = _ST_TERM_RE.search

    cs_7bit_map = {
        0x5D: _CS_KIND_OSC,
        0x50: _CS_KIND_DCS,
        0x58: _CS_KIND_SOS,
        0x5E: _CS_KIND_PM,
        0x5F: _CS_KIND_APC,
    }
    cs_c1_map = {
        0x9D: _CS_KIND_OSC,
        0x90: _CS_KIND_DCS,
        0x98: _CS_KIND_SOS,
        0x9E: _CS_KIND_PM,
        0x9F: _CS_KIND_APC,
    }

    cursor = 0
    for m in _FAST_CTRL_TOKEN_RE.finditer(s):
        i = m.start()
        if i < cursor:
            continue
        m_end = m.end()
        if first_ctrl_pos < 0:
            first_ctrl_pos = i
        if i > cursor:
            literal_slices.append((cursor, i))
        code = _ord(s[i])
        if code == 0x1B:
            has_ansi = True
            has_esc = True
            if m_end > i + 1:
                nxt = s[i + 1]
                nxt_code = _ord(nxt)
                if nxt == "[":
                    if s.startswith(REDACTED, i + 1):
                        cursor = i + 1
                    else:
                        j = m_end - 1
                        if s.startswith(REDACTED, j):
                            has_non_sgr_ident_or_aborted = True
                            has_csi_payload_cand = True
                            has_non_std_ident_or_aborted = True
                            has_non_erase_ident_or_aborted = True
                            has_lower_ident_or_aborted = True
                            aborted_7bit_csi_brackets.append((i + 1, i + 2))
                            cursor = i + 2
                        else:
                            inter_start = i + 2
                            while inter_start < j and 0x30 <= _ord(s[inter_start]) <= 0x3F:
                                inter_start += 1
                            ck = _classify_csi_kind(s, i + 2, inter_start, j, True)
                            if ck & _CSI_BIT_STD_CURSOR_ERASE:
                                has_std_cursor_erase = True
                            if ck & _CSI_BIT_ERASE_OR_CUR_BG:
                                has_erase_or_cur_bg = True
                            if ck & _CSI_BIT_UPPER_IDENT:
                                has_upper_csi = True
                            if ck & _CSI_BIT_IDENT_FINAL:
                                has_ident_eating_seq = True
                                ident_finals.add(s[j])
                                ident_keep_final_slices.append((j, m_end))
                                ident_bare_esc_slices.append((i + 1, m_end))
                                if (ck & _CSI_BIT_SGR) == 0:
                                    has_non_sgr_ident_or_aborted = True
                                    ident_non_sgr_slices.append((j, m_end))
                                    if (ck & _CSI_BIT_STD_CURSOR_ERASE) == 0:
                                        has_non_std_ident_or_aborted = True
                                        ident_non_std_csi_slices.append((j, m_end))
                                    if (ck & _CSI_BIT_ERASE_OR_CUR_BG) == 0:
                                        has_non_erase_ident_or_aborted = True
                                        ident_non_erase_cur_slices.append((j, m_end))
                                    if (ck & (_CSI_BIT_UPPER_IDENT | _CSI_BIT_STD_CURSOR_ERASE)) == 0:
                                        has_lower_ident_or_aborted = True
                                        ident_lower_slices.append((j, m_end))
                            if (ck & (_CSI_BIT_SGR | _CSI_BIT_SHORT_STD_NONHEX)) == 0:
                                has_csi_payload_cand = True
                                csi_payload_slices.append((i + 2, m_end))
                            cursor = m_end
                elif m_end > i + 2:
                    # Matched full terminated 7-bit control string via C regex!
                    cs_k = cs_7bit_map[nxt_code]
                    cs_mask |= cs_k
                    b_start = i + 2
                    term_pos = (
                        m_end - 2
                        if (m_end >= i + 4 and s[m_end - 1] == "\\" and s[m_end - 2] == "\x1b")
                        else m_end - 1
                    )
                    if b_start < term_pos:
                        if (
                            (term_pos == b_start + 1 and 0x20 <= _ord(s[b_start]) <= 0x7E)
                            or _search(s, b_start, term_pos) is None
                        ):
                            cs_body_slices[cs_k].append((b_start, term_pos))
                            cs_intro_body_slices[cs_k].append((i + 1, term_pos))
                        else:
                            cs_intro_body_slices[cs_k].append((i + 1, b_start))
                            before_len = len(cs_body_slices[cs_k])
                            _append_clean_body_slices(s, b_start, term_pos, cs_body_slices[cs_k])
                            cs_intro_body_slices[cs_k].extend(cs_body_slices[cs_k][before_len:])
                        if cs_k == _CS_KIND_OSC:
                            p_osc = b_start
                            p_lim = min(term_pos, b_start + 4)
                            while p_osc < p_lim and 0x30 <= _ord(s[p_osc]) <= 0x39:
                                p_osc += 1
                            if p_osc > b_start and p_osc < term_pos and _ord(s[p_osc]) == 0x3B:
                                pt_start = p_osc + 1
                                ps_str = s[b_start:p_osc]
                                if ps_str in ("8", "52"):
                                    semi2 = s.find(";", pt_start, min(term_pos, pt_start + 64))
                                    if semi2 >= 0:
                                        pt_start = semi2 + 1
                                if i > 0 and s[i - 1] not in (" ", "\t", "\n", "\r", ",", ";"):
                                    has_osc_ps_prefix = True
                            else:
                                pt_start = b_start
                            if pt_start < term_pos:
                                if _search(s, pt_start, term_pos) is None:
                                    osc_pt_slices.append((pt_start, term_pos))
                                else:
                                    _append_clean_body_slices(s, pt_start, term_pos, osc_pt_slices)
                    else:
                        cs_intro_body_slices[cs_k].append((i + 1, b_start))
                    cursor = m_end
                else:
                    # Matched 2-byte ECMA-48 ESC (m_end == i + 2)
                    if (
                        (0x30 <= nxt_code <= 0x39)
                        or (0x41 <= nxt_code <= 0x5A)
                        or (0x61 <= nxt_code <= 0x7A)
                        or nxt_code == 0x5F
                    ):
                        has_2byte_ident = True
                        if nxt_code == 0x37 or nxt_code == 0x38:
                            cls = 1
                        elif 0x30 <= nxt_code <= 0x39:
                            cls = 2
                        else:
                            cls = 3
                        esc2_present_bits |= 1 << cls
                        esc2_slices[cls].append((i + 1, i + 2))
                    cursor = m_end
            elif i + 1 >= n:
                cursor = i + 1
            else:
                # Bare ESC fell through (aborted CSI, unterminated 7-bit CS, nF ESC, or unknown ESC)
                nxt = s[i + 1]
                nxt_code = _ord(nxt)
                if nxt == "[":
                    if s.startswith(REDACTED, i + 1):
                        cursor = i + 1
                    else:
                        has_non_sgr_ident_or_aborted = True
                        has_csi_payload_cand = True
                        has_non_std_ident_or_aborted = True
                        has_non_erase_ident_or_aborted = True
                        has_lower_ident_or_aborted = True
                        aborted_7bit_csi_brackets.append((i + 1, i + 2))
                        cursor = i + 2
                else:
                    cs_k = cs_7bit_map.get(nxt_code, _CS_KIND_NONE)
                    if cs_k != _CS_KIND_NONE:
                        cs_mask |= cs_k
                        cs_unterm_intro_slices[cs_k].append((i + 1, i + 2))
                        cursor = i + 2
                    elif 0x20 <= nxt_code <= 0x2F:
                        j = i + 1
                        limit = min(n, i + 1 + _MAX_ESC_NF_INTERMEDIATES)
                        while j < limit and 0x20 <= _ord(s[j]) <= 0x2F:
                            j += 1
                        if j > i + 1 and j < n and 0x30 <= _ord(s[j]) <= 0x7E and not s.startswith(REDACTED, j):
                            f_end = j + 1
                            if _is_ident_code(_ord(s[j])):
                                has_ident_eating_seq = True
                                has_non_sgr_ident_or_aborted = True
                                has_non_std_ident_or_aborted = True
                                has_non_erase_ident_or_aborted = True
                                ident_finals.add(s[j])
                                ident_keep_final_slices.append((j, f_end))
                                ident_bare_esc_slices.append((i + 1, f_end))
                                ident_non_sgr_slices.append((j, f_end))
                                ident_non_std_csi_slices.append((j, f_end))
                                ident_non_erase_cur_slices.append((j, f_end))
                                if not (0x41 <= _ord(s[j]) <= 0x5A):
                                    has_lower_ident_or_aborted = True
                                    ident_lower_slices.append((j, f_end))
                            cursor = f_end
                        else:
                            cursor = i + 1
                    else:
                        cursor = i + 1
        elif code == 0x9B:
            has_ansi = True
            j = i + 1
            while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                j += 1
            inter_start = j
            while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= _ord(s[j]) <= 0x7E and not s.startswith(REDACTED, j):
                f_end = j + 1
                ck = _classify_csi_kind(s, i + 1, inter_start, j, False)
                if ck & _CSI_BIT_STD_CURSOR_ERASE:
                    has_std_cursor_erase = True
                if ck & _CSI_BIT_ERASE_OR_CUR_BG:
                    has_erase_or_cur_bg = True
                if ck & _CSI_BIT_UPPER_IDENT:
                    has_upper_csi = True
                if ck & _CSI_BIT_IDENT_FINAL:
                    has_ident_eating_seq = True
                    ident_finals.add(s[j])
                    ident_keep_final_slices.append((j, f_end))
                    ident_bare_esc_slices.append((i + 1, f_end))
                    if (ck & _CSI_BIT_SGR) == 0:
                        has_non_sgr_ident_or_aborted = True
                        ident_non_sgr_slices.append((j, f_end))
                        if (ck & _CSI_BIT_STD_CURSOR_ERASE) == 0:
                            has_non_std_ident_or_aborted = True
                            ident_non_std_csi_slices.append((j, f_end))
                        if (ck & _CSI_BIT_ERASE_OR_CUR_BG) == 0:
                            has_non_erase_ident_or_aborted = True
                            ident_non_erase_cur_slices.append((j, f_end))
                        if (ck & (_CSI_BIT_UPPER_IDENT | _CSI_BIT_STD_CURSOR_ERASE)) == 0:
                            has_lower_ident_or_aborted = True
                            ident_lower_slices.append((j, f_end))
                if (ck & (_CSI_BIT_SGR | _CSI_BIT_SHORT_STD_NONHEX)) == 0:
                    has_csi_payload_cand = True
                    csi_payload_slices.append((i + 1, f_end))
                cursor = f_end
            else:
                has_non_std_ident_or_aborted = True
                has_non_erase_ident_or_aborted = True
                has_lower_ident_or_aborted = True
                cursor = i + 1
        else:
            cs_k = cs_c1_map.get(code, _CS_KIND_NONE)
            if cs_k != _CS_KIND_NONE:
                has_ansi = True
                cs_mask |= cs_k
                b_start = i + 1
                if code == 0x9D and b_start < n and s[b_start] == "\x9d":
                    term_end = -1
                elif cs_k == _CS_KIND_OSC:
                    if osc_wm_start >= 0 and osc_wm_start <= b_start <= osc_wm_next:
                        term_end = osc_wm_end if (osc_wm_end >= 0 or b_start < osc_wm_next) else -1
                    else:
                        tm = _osc_search(s, b_start)
                        if tm is None:
                            osc_wm_start, osc_wm_next, osc_wm_end = b_start, n, -1
                            term_end = -1
                        else:
                            tj = tm.start()
                            tc = s[tj]
                            if tc == "\x07" or tc == "\x9c":
                                osc_wm_start, osc_wm_next, osc_wm_end = b_start, tj, tj + 1
                                term_end = tj + 1
                            elif tc == "\x1b" and tj + 1 < n and s[tj + 1] == "\\":
                                osc_wm_start, osc_wm_next, osc_wm_end = b_start, tj, tj + 2
                                term_end = tj + 2
                            else:
                                osc_wm_start, osc_wm_next, osc_wm_end = b_start, tj, -1
                                term_end = -1
                else:
                    if st_wm_start >= 0 and st_wm_start <= b_start <= st_wm_next:
                        term_end = st_wm_end if (st_wm_end >= 0 or b_start < st_wm_next) else -1
                    else:
                        tm = _st_search(s, b_start)
                        if tm is None:
                            st_wm_start, st_wm_next, st_wm_end = b_start, n, -1
                            term_end = -1
                        else:
                            tj = tm.start()
                            tc = s[tj]
                            if tc == "\x9c":
                                st_wm_start, st_wm_next, st_wm_end = b_start, tj, tj + 1
                                term_end = tj + 1
                            elif tc == "\x1b" and tj + 1 < n and s[tj + 1] == "\\":
                                st_wm_start, st_wm_next, st_wm_end = b_start, tj, tj + 2
                                term_end = tj + 2
                            else:
                                st_wm_start, st_wm_next, st_wm_end = b_start, tj, -1
                                term_end = -1
                if term_end >= 0:
                    term_pos = (
                        term_end - 2
                        if (term_end >= i + 3 and s[term_end - 1] == "\\" and s[term_end - 2] == "\x1b")
                        else term_end - 1
                    )
                    if b_start < term_pos:
                        if (
                            (term_pos == b_start + 1 and 0x20 <= _ord(s[b_start]) <= 0x7E)
                            or _search(s, b_start, term_pos) is None
                        ):
                            cs_body_slices[cs_k].append((b_start, term_pos))
                            cs_intro_body_slices[cs_k].append((b_start, term_pos))
                        else:
                            before_len = len(cs_body_slices[cs_k])
                            _append_clean_body_slices(s, b_start, term_pos, cs_body_slices[cs_k])
                            cs_intro_body_slices[cs_k].extend(cs_body_slices[cs_k][before_len:])
                        if cs_k == _CS_KIND_OSC:
                            p_osc = b_start
                            p_lim = min(term_pos, b_start + 4)
                            while p_osc < p_lim and 0x30 <= _ord(s[p_osc]) <= 0x39:
                                p_osc += 1
                            if p_osc > b_start and p_osc < term_pos and _ord(s[p_osc]) == 0x3B:
                                pt_start = p_osc + 1
                                ps_str = s[b_start:p_osc]
                                if ps_str in ("8", "52"):
                                    semi2 = s.find(";", pt_start, min(term_pos, pt_start + 64))
                                    if semi2 >= 0:
                                        pt_start = semi2 + 1
                                if i > 0 and s[i - 1] not in (" ", "\t", "\n", "\r", ",", ";"):
                                    has_osc_ps_prefix = True
                            else:
                                pt_start = b_start
                            if pt_start < term_pos:
                                if _search(s, pt_start, term_pos) is None:
                                    osc_pt_slices.append((pt_start, term_pos))
                                else:
                                    _append_clean_body_slices(s, pt_start, term_pos, osc_pt_slices)
                    cursor = term_end
                else:
                    cursor = b_start
            else:
                has_non_ansi_ctrl = True
                non_ansi_outside_cs.append((i, i + 1))
                cursor = i + 1

        if cursor > last_ctrl_end:
            last_ctrl_end = cursor

    if cursor < n:
        literal_slices.append((cursor, n))

    return _ControlEvents(
        ev_pos=[],
        ev_type=[],
        ev_kind=[],
        ev_full_end=[],
        has_ansi=has_ansi,
        has_non_ansi_ctrl=has_non_ansi_ctrl,
        has_esc=has_esc,
        has_2byte_ident=has_2byte_ident,
        esc2_present_bits=esc2_present_bits,
        cs_mask=cs_mask,
        has_ident_eating_seq=has_ident_eating_seq,
        ident_final_chars=frozenset(ident_finals),
        has_non_sgr_ident_or_aborted=has_non_sgr_ident_or_aborted,
        has_csi_payload_cand=has_csi_payload_cand,
        has_std_cursor_erase=has_std_cursor_erase,
        has_non_std_ident_or_aborted=has_non_std_ident_or_aborted,
        has_erase_or_cur_bg=has_erase_or_cur_bg,
        has_non_erase_ident_or_aborted=has_non_erase_ident_or_aborted,
        has_upper_csi=has_upper_csi,
        has_lower_ident_or_aborted=has_lower_ident_or_aborted,
        has_osc_ps_prefix=has_osc_ps_prefix,
        first_ctrl_pos=first_ctrl_pos,
        last_ctrl_end=last_ctrl_end,
        literal_slices=literal_slices,
        non_ansi_outside_cs=non_ansi_outside_cs,
        cs_body_slices=cs_body_slices,
        cs_intro_body_slices=cs_intro_body_slices,
        cs_unterm_intro_slices=cs_unterm_intro_slices,
        osc_pt_slices=osc_pt_slices,
        esc2_slices=esc2_slices,
        aborted_7bit_csi_brackets=aborted_7bit_csi_brackets,
        ident_keep_final_slices=ident_keep_final_slices,
        ident_bare_esc_slices=ident_bare_esc_slices,
        ident_non_sgr_slices=ident_non_sgr_slices,
        csi_payload_slices=csi_payload_slices,
        ident_non_std_csi_slices=ident_non_std_csi_slices,
        ident_non_erase_cur_slices=ident_non_erase_cur_slices,
        ident_lower_slices=ident_lower_slices,
    )


def _populate_token_lead_events(view: _MappedView, events: _ControlEvents) -> None:
    """Populate flat event arrays lazily ONLY when ``_IDENT_SEQ_TOKEN_LEAD`` is invoked."""
    if events.ev_pos:
        return
    s = view.text
    n = len(s)
    ev_pos = events.ev_pos
    ev_type = events.ev_type
    ev_kind = events.ev_kind
    ev_full_end = events.ev_full_end
    osc_wm = _CtrlStringWatermark()
    st_wm = _CtrlStringWatermark()
    _ord = ord

    for m in _SPLICE_CTRL_RE.finditer(s):
        i = m.start()
        code = _ord(s[i])
        if code == 0x1B:
            if i + 1 >= n:
                ev_pos.append(i)
                ev_type.append(5)
                ev_kind.append(0)
                ev_full_end.append(i + 1)
                continue
            nxt = s[i + 1]
            nxt_code = _ord(nxt)
            if nxt == "[":
                if s.startswith(REDACTED, i + 1):
                    ev_pos.append(i)
                    ev_type.append(1)
                    ev_kind.append(0)
                    ev_full_end.append(i + 1)
                    continue
                j = i + 2
                while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= _ord(s[j]) <= 0x7E and not s.startswith(REDACTED, j):
                    f_end = j + 1
                    if _is_ident_code(_ord(s[j])):
                        ev_pos.append(i)
                        ev_type.append(6)
                        ev_kind.append(_CSI_BIT_IDENT_FINAL | _CSI_BIT_7BIT)
                        ev_full_end.append(f_end)
                    else:
                        ev_pos.append(i)
                        ev_type.append(1)
                        ev_kind.append(0)
                        ev_full_end.append(f_end)
                else:
                    ev_pos.append(i)
                    ev_type.append(1)
                    ev_kind.append(0)
                    ev_full_end.append(i + 1)
            elif nxt_code < 0x80 and _cs_kind_7bit(nxt_code) != _CS_KIND_NONE:
                cs_k = _cs_kind_7bit(nxt_code)
                allow_bel = cs_k == _CS_KIND_OSC
                wm = osc_wm if allow_bel else st_wm
                if i + 2 < n and s[i + 2] == "\x1b" and (i + 3 >= n or s[i + 3] != "\\"):
                    f_end = i + 1
                else:
                    term_end = _scan_control_string_term(s, i + 2, allow_bel, wm)
                    f_end = term_end if term_end >= 0 else i + 1
                ev_pos.append(i)
                ev_type.append(2)
                ev_kind.append(cs_k)
                ev_full_end.append(f_end)
            elif 0x20 <= nxt_code <= 0x2F:
                j = i + 1
                limit = min(n, i + 1 + _MAX_ESC_NF_INTERMEDIATES)
                while j < limit and 0x20 <= _ord(s[j]) <= 0x2F:
                    j += 1
                if j > i + 1 and j < n and 0x30 <= _ord(s[j]) <= 0x7E and not s.startswith(REDACTED, j):
                    f_end = j + 1
                    if _is_ident_code(_ord(s[j])):
                        ev_pos.append(i)
                        ev_type.append(6)
                        ev_kind.append(_CSI_BIT_NF_ESC | _CSI_BIT_IDENT_FINAL)
                        ev_full_end.append(f_end)
                    else:
                        ev_pos.append(i)
                        ev_type.append(1)
                        ev_kind.append(0)
                        ev_full_end.append(f_end)
                else:
                    ev_pos.append(i)
                    ev_type.append(1)
                    ev_kind.append(0)
                    ev_full_end.append(i + 1)
            elif nxt_code < 0x80 and _is_two_byte_ecma48_esc(nxt_code):
                if not _is_ident_code(nxt_code):
                    ev_pos.append(i)
                    ev_type.append(1)
                    ev_kind.append(0)
                    ev_full_end.append(i + 2)
                else:
                    if nxt_code in (0x37, 0x38):
                        cls = 1
                    elif 0x30 <= nxt_code <= 0x39:
                        cls = 2
                    else:
                        cls = 3
                    ev_pos.append(i)
                    ev_type.append(4)
                    ev_kind.append(cls)
                    ev_full_end.append(i + 2)
            else:
                ev_pos.append(i)
                ev_type.append(5)
                ev_kind.append(0)
                ev_full_end.append(i + 1)
        elif code == 0x9B:
            j = i + 1
            while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= _ord(s[j]) <= 0x7E and not s.startswith(REDACTED, j):
                f_end = j + 1
                if _is_ident_code(_ord(s[j])):
                    ev_pos.append(i)
                    ev_type.append(6)
                    ev_kind.append(_CSI_BIT_IDENT_FINAL)
                    ev_full_end.append(f_end)
                else:
                    ev_pos.append(i)
                    ev_type.append(1)
                    ev_kind.append(0)
                    ev_full_end.append(f_end)
            else:
                ev_pos.append(i)
                ev_type.append(1)
                ev_kind.append(0)
                ev_full_end.append(i + 1)
        elif code in _C1_CONTROL_STRING_INTRODUCERS:
            cs_k = _cs_kind_c1(code)
            allow_bel = cs_k == _CS_KIND_OSC
            wm = osc_wm if allow_bel else st_wm
            if code == 0x9D and i + 1 < n and s[i + 1] == "\x9d":
                f_end = i + 1
            else:
                term_end = _scan_control_string_term(s, i + 1, allow_bel, wm)
                f_end = term_end if term_end >= 0 else i + 1
            ev_pos.append(i)
            ev_type.append(3)
            ev_kind.append(cs_k)
            ev_full_end.append(f_end)
        else:
            ev_pos.append(i)
            ev_type.append(0)
            ev_kind.append(0)
            ev_full_end.append(i + 1)


def _assemble_kept_slices(
    view: _MappedView,
    events: _ControlEvents,
    *,
    strip_all_controls: bool,
    cs_mode: int,
    unwrap_kind: int,
    strip_intro_2byte: bool,
    mode_2byte: int,
    check_new_esc: bool,
    ident_seq_mode: int = _IDENT_SEQ_STRIP_FULL,
) -> tuple[_MappedView, bool, bool, list[tuple[int, int]]]:
    """Assemble stripped view via C-speed Timsort over pre-grouped sorted kept slices."""
    s = view.text
    n = len(s)
    parts: list[list[tuple[int, int]]] = []
    if events.literal_slices:
        parts.append(events.literal_slices)
    if not strip_all_controls and events.non_ansi_outside_cs:
        parts.append(events.non_ansi_outside_cs)

    # Aborted 7-bit CSI '[' is preserved in normal modes, dropped in non-SGR / payload / gated CSI views.
    if (
        events.aborted_7bit_csi_brackets
        and ident_seq_mode
        not in (
            _IDENT_SEQ_KEEP_NON_SGR,
            _CSI_STRIP_INTRO_KEEP_PAYLOAD,
            _IDENT_SEQ_KEEP_NON_STD_CSI,
            _IDENT_SEQ_KEEP_NON_ERASE_CUR,
            _IDENT_SEQ_KEEP_LOWER_IDENT,
        )
    ):
        parts.append(events.aborted_7bit_csi_brackets)

    # Control strings (with cached merged lists for _CS_STRIP_NONE)
    cs_mask = events.cs_mask
    if cs_mask != _CS_KIND_NONE:
        cs_body = events.cs_body_slices
        cs_intro_body = events.cs_intro_body_slices
        cs_unterm = events.cs_unterm_intro_slices
        if cs_mode == _CS_STRIP_NONE:
            if strip_intro_2byte:
                merged_cs = events.cs_none_strip2_cache
                if merged_cs is None:
                    merged_cs = []
                    for cs_k in (_CS_KIND_OSC, _CS_KIND_DCS, _CS_KIND_SOS, _CS_KIND_PM, _CS_KIND_APC):
                        if (cs_mask & cs_k) and cs_body[cs_k]:
                            merged_cs.extend(cs_body[cs_k])
                    merged_cs.sort()
                    events.cs_none_strip2_cache = merged_cs
                if merged_cs:
                    parts.append(merged_cs)
            else:
                merged_cs = events.cs_none_keep1_cache
                if merged_cs is None:
                    merged_cs = []
                    for cs_k in (_CS_KIND_OSC, _CS_KIND_DCS, _CS_KIND_SOS, _CS_KIND_PM, _CS_KIND_APC):
                        if cs_mask & cs_k:
                            if cs_intro_body[cs_k]:
                                merged_cs.extend(cs_intro_body[cs_k])
                            if cs_unterm[cs_k]:
                                merged_cs.extend(cs_unterm[cs_k])
                    merged_cs.sort()
                    events.cs_none_keep1_cache = merged_cs
                if merged_cs:
                    parts.append(merged_cs)
        elif cs_mode == _CS_STRIP_OSC_PT:
            if events.osc_pt_slices:
                parts.append(events.osc_pt_slices)
            for cs_k in (_CS_KIND_OSC, _CS_KIND_DCS, _CS_KIND_SOS, _CS_KIND_PM, _CS_KIND_APC):
                if (cs_mask & cs_k) == 0:
                    continue
                if not strip_intro_2byte and cs_k != _CS_KIND_OSC and cs_body[cs_k]:
                    parts.append(cs_body[cs_k])
                if cs_unterm[cs_k]:
                    parts.append(cs_unterm[cs_k])
        else:
            for cs_k in (_CS_KIND_OSC, _CS_KIND_DCS, _CS_KIND_SOS, _CS_KIND_PM, _CS_KIND_APC):
                if (cs_mask & cs_k) == 0:
                    continue
                if cs_mode == _CS_STRIP_SELECTIVE and cs_k == unwrap_kind:
                    if strip_intro_2byte:
                        if cs_body[cs_k]:
                            parts.append(cs_body[cs_k])
                    else:
                        if cs_intro_body[cs_k]:
                            parts.append(cs_intro_body[cs_k])
                        if cs_unterm[cs_k]:
                            parts.append(cs_unterm[cs_k])
                else:
                    if cs_unterm[cs_k]:
                        parts.append(cs_unterm[cs_k])

    # 2-byte ECMA-48 ESC before ident (cached per mode_2byte)
    esc2_present = events.esc2_present_bits
    if esc2_present:
        esc2_merged = events.esc2_merged_cache.get(mode_2byte)
        if esc2_merged is None:
            esc2_strip_mask = _ESC2_MASKS[mode_2byte]
            esc2_slices = events.esc2_slices
            esc2_grps: list[list[tuple[int, int]]] = []
            for cls in (1, 2, 3):
                if (esc2_present & (1 << cls)) and ((esc2_strip_mask >> cls) & 1) == 0:
                    if esc2_slices[cls]:
                        esc2_grps.append(esc2_slices[cls])
            if not esc2_grps:
                esc2_merged = []
            elif len(esc2_grps) == 1:
                esc2_merged = esc2_grps[0]
            else:
                esc2_merged = []
                for g in esc2_grps:
                    esc2_merged.extend(g)
                esc2_merged.sort()
            events.esc2_merged_cache[mode_2byte] = esc2_merged
        if esc2_merged:
            parts.append(esc2_merged)

    # CSI / nF ident handling
    if ident_seq_mode == _IDENT_SEQ_KEEP_FINAL:
        if events.ident_keep_final_slices:
            parts.append(events.ident_keep_final_slices)
    elif ident_seq_mode == _IDENT_SEQ_BARE_ESC:
        if events.ident_bare_esc_slices:
            parts.append(events.ident_bare_esc_slices)
    elif ident_seq_mode == _IDENT_SEQ_KEEP_NON_SGR:
        if events.ident_non_sgr_slices:
            parts.append(events.ident_non_sgr_slices)
    elif ident_seq_mode == _CSI_STRIP_INTRO_KEEP_PAYLOAD:
        if events.csi_payload_slices:
            parts.append(events.csi_payload_slices)
    elif ident_seq_mode == _IDENT_SEQ_KEEP_NON_STD_CSI:
        if events.ident_non_std_csi_slices:
            parts.append(events.ident_non_std_csi_slices)
    elif ident_seq_mode == _IDENT_SEQ_KEEP_NON_ERASE_CUR:
        if events.ident_non_erase_cur_slices:
            parts.append(events.ident_non_erase_cur_slices)
    elif ident_seq_mode == _IDENT_SEQ_KEEP_LOWER_IDENT:
        if events.ident_lower_slices:
            parts.append(events.ident_lower_slices)

    if not parts:
        return _MappedView("", view.decode_passes, parent=view, slice_ops=[]), (n > 0), False, []

    if len(parts) == 1:
        kept = parts[0]
    else:
        kept = []
        for grp in parts:
            kept.extend(grp)
        kept.sort()

    # Check if unchanged (single slice (0, n))
    if len(kept) == 1 and kept[0][0] == 0 and kept[0][1] == n:
        return view, False, False, kept

    new_escape_possible = False
    if check_new_esc:
        tail_tracker = _IncrementalEscapeTailTracker()
        prev_end = 0
        out_chunks: list[str] = []
        for a, b in kept:
            if a > prev_end and not new_escape_possible and tail_tracker.state != _TAIL_NONE:
                new_escape_possible = True
            seg = s[a:b]
            out_chunks.append(seg)
            if not new_escape_possible and (tail_tracker.state != _TAIL_NONE or "%" in seg or "\\" in seg):
                tail_tracker.feed(seg)
            prev_end = b
        if prev_end < n and not new_escape_possible and tail_tracker.state != _TAIL_NONE:
            new_escape_possible = True
        out_text = "".join(out_chunks)
    else:
        out_text = "".join([s[a:b] for a, b in kept])

    if len(out_text) == n and out_text == s:
        return view, False, False, kept

    return (
        _MappedView(out_text, view.decode_passes, parent=view, slice_ops=kept),
        True,
        new_escape_possible,
        kept,
    )


def _matches_token_lead(
    fin: str,
    vis: str,
    explicit_matcher: _AhoCorasickMatcher | None,
) -> tuple[bool, bool]:
    """Return ``(matched, need_v1_ws_check)`` for ``fin + vis`` (``vis`` up to 12 visible chars)."""
    need_v1_ws = False
    if fin in _TOKEN_LEAD_FIRST_CHARS:
        cand = (fin + vis).lower()
        c0 = cand[0]
        if c0 == "s":
            if cand.startswith(("sk_live_", "sk_test_")):
                return True, False
        elif c0 == "p":
            if cand.startswith(("pk_live_", "pk_test_")):
                return True, False
        elif c0 == "r":
            if cand.startswith(("rk_live_", "rk_test_", "rs_live_", "rs_test_")):
                return True, False
        elif c0 == "w":
            if cand.startswith(("whsec_", "wgt_")):
                return True, False
        elif c0 == "b":
            if cand.startswith("bearer") and len(cand) > 6 and (cand[6] in _AUTH_SEPARATORS or cand[6] == ":"):
                return True, False
            if cand.startswith("basic") and len(cand) > 5 and (cand[5] in _AUTH_SEPARATORS or cand[5] == ":"):
                return True, False
        elif c0 == "t":
            if cand.startswith("token") and len(cand) > 5 and (cand[5] in _AUTH_SEPARATORS or cand[5] == ":"):
                return True, False
        elif c0 == "h":
            if cand.startswith("hmac-sha256") and len(cand) > 11 and (cand[11] in _AUTH_SEPARATORS or cand[11] == ":"):
                return True, False
        elif c0 == "v":
            if cand.startswith("v1"):
                q = 2
                clen = len(cand)
                if q < clen and cand[q] in ('"', "'"):
                    q += 1
                while q < clen and cand[q] in _V1_WHITESPACE:
                    q += 1
                if q < clen:
                    if cand[q] in ("=", ":"):
                        return True, False
                elif len(vis) == 12:
                    need_v1_ws = True

    if explicit_matcher is not None:
        next_table = explicit_matcher._next
        max_len_table = explicit_matcher._max_len
        state = next_table[0].get(fin)
        if state is not None:
            if max_len_table[state] > 0:
                return True, False
            matched_all = True
            for ch in vis:
                nxt = next_table[state].get(ch)
                if nxt is None:
                    matched_all = False
                    break
                state = nxt
                if max_len_table[state] > 0:
                    return True, False
            if matched_all and len(vis) == 12:
                return True, False

    return False, need_v1_ws


def _strip_from_events(
    view: _MappedView,
    events: _ControlEvents,
    *,
    strip_all_controls: bool,
    cs_mode: int,
    unwrap_kind: int,
    strip_intro_2byte: bool,
    mode_2byte: int,
    check_new_esc: bool,
    ident_seq_mode: int = _IDENT_SEQ_STRIP_FULL,
    explicit_matcher: _AhoCorasickMatcher | None = None,
) -> tuple[_MappedView, bool, bool]:
    s = view.text
    n = len(s)

    ev_pos = events.ev_pos
    ev_type = events.ev_type
    ev_kind = events.ev_kind
    ev_full_end = events.ev_full_end
    num_ev = len(ev_pos)

    esc2_strip_mask = _ESC2_MASKS[mode_2byte]
    intro_delta = 2 if strip_intro_2byte else 1

    out_chunks: list[str] = []
    ops: list[tuple[int, ...]] = []
    changed = False
    new_escape_possible = False
    tail_tracker = _IncrementalEscapeTailTracker() if check_new_esc else None

    # Strictly O(N) multi-event contiguous skip-run cache for _IDENT_SEQ_TOKEN_LEAD
    run_lo: list[int] = []
    run_hi: list[int] = []
    run_e_hi: list[int] = []
    first_active_run = 0
    # Dedicated O(N) cache for v1 consecutive whitespace + stripped-control runs
    v1_ws_lo = -1
    v1_ws_hi = -1
    explicit_root = explicit_matcher._next[0] if explicit_matcher is not None else None

    cursor = 0
    for e in range(num_ev):
        pos = ev_pos[e]
        if pos < cursor:
            continue
        etype = ev_type[e]
        if etype == 0 and not strip_all_controls:
            continue

        if pos > cursor:
            seg = s[cursor:pos]
            out_chunks.append(seg)
            ops.append((0, cursor, pos))
            if tail_tracker is not None and not new_escape_possible:
                if tail_tracker.state != _TAIL_NONE or "%" in seg or "\\" in seg:
                    tail_tracker.feed(seg)

        changed = True
        if tail_tracker is not None and not new_escape_possible and tail_tracker.state != _TAIL_NONE:
            new_escape_possible = True

        if etype == 2:  # 7-bit control string
            if cs_mode == _CS_STRIP_NONE or (cs_mode == _CS_STRIP_SELECTIVE and ev_kind[e] == unwrap_kind):
                cursor = pos + intro_delta
            else:
                cursor = ev_full_end[e]
        elif etype == 4:  # 2-byte ECMA-48 ESC before ident
            cursor = (pos + 2) if ((esc2_strip_mask >> ev_kind[e]) & 1) else (pos + 1)
        elif etype == 3:  # C1 control string
            if cs_mode == _CS_STRIP_NONE or (cs_mode == _CS_STRIP_SELECTIVE and ev_kind[e] == unwrap_kind):
                cursor = pos + 1
            else:
                cursor = ev_full_end[e]
        elif etype == 6:  # identifier-eating CSI or nF ESC
            if ident_seq_mode == _IDENT_SEQ_TOKEN_LEAD:
                f_end = ev_full_end[e]
                fin = s[f_end - 1]
                if fin in _TOKEN_LEAD_FIRST_CHARS or (explicit_root is not None and fin in explicit_root):
                    p = f_end
                    k = e + 1
                    while first_active_run < len(run_hi) and run_hi[first_active_run] <= p:
                        first_active_run += 1
                    r_idx = first_active_run
                    vis_parts: list[str] = []
                    vis_len = 0
                    while p < n and vis_len < 12:
                        while k < num_ev and ev_pos[k] < p:
                            k += 1
                        if k < num_ev and ev_pos[k] == p:
                            while r_idx < len(run_hi) and run_hi[r_idx] <= p:
                                r_idx += 1
                            if r_idx < len(run_lo) and run_lo[r_idx] <= p < run_hi[r_idx]:
                                p = run_hi[r_idx]
                                k = run_e_hi[r_idx]
                                continue
                            start_p = p
                            skipped = 0
                            merged = False
                            while k < num_ev and ev_pos[k] == p:
                                if r_idx < len(run_lo) and p == run_lo[r_idx]:
                                    p = run_hi[r_idx]
                                    k = run_e_hi[r_idx]
                                    run_lo[r_idx] = start_p
                                    merged = True
                                    break
                                et2 = ev_type[k]
                                if et2 == 0:
                                    if not strip_all_controls:
                                        break
                                    dest = ev_full_end[k]
                                elif et2 == 2:
                                    if cs_mode == _CS_STRIP_NONE or (
                                        cs_mode == _CS_STRIP_SELECTIVE and ev_kind[k] == unwrap_kind
                                    ):
                                        dest = ev_pos[k] + intro_delta
                                    else:
                                        dest = ev_full_end[k]
                                elif et2 == 3:
                                    if cs_mode == _CS_STRIP_NONE or (
                                        cs_mode == _CS_STRIP_SELECTIVE and ev_kind[k] == unwrap_kind
                                    ):
                                        dest = ev_pos[k] + 1
                                    else:
                                        dest = ev_full_end[k]
                                elif et2 == 4:
                                    dest = (
                                        (ev_pos[k] + 2)
                                        if ((esc2_strip_mask >> ev_kind[k]) & 1)
                                        else (ev_pos[k] + 1)
                                    )
                                else:
                                    dest = ev_full_end[k]
                                p = dest
                                skipped += 1
                                while k < num_ev and ev_pos[k] < p:
                                    k += 1
                            if skipped > 0:
                                if not merged and skipped >= 2:
                                    run_lo.insert(r_idx, start_p)
                                    run_hi.insert(r_idx, p)
                                    run_e_hi.insert(r_idx, k)
                                continue
                        next_ev_p = ev_pos[k] if k < num_ev else n
                        need = 12 - vis_len
                        take_end = p + need
                        if take_end > next_ev_p:
                            take_end = next_ev_p
                        if take_end > p:
                            vis_parts.append(s[p:take_end])
                            vis_len += take_end - p
                            p = take_end
                        else:
                            vis_parts.append(s[p])
                            vis_len += 1
                            p += 1

                    vis = "".join(vis_parts)
                    keep, need_v1_ws = _matches_token_lead(fin, vis, explicit_matcher)
                    if not keep and need_v1_ws:
                        # Coalesce arbitrary v1 whitespace + stripped controls in O(N) amortized time.
                        if v1_ws_lo <= p < v1_ws_hi:
                            p = v1_ws_hi
                        else:
                            ws_start_p = p
                            while p < n:
                                while k < num_ev and ev_pos[k] < p:
                                    k += 1
                                if k < num_ev and ev_pos[k] == p:
                                    while r_idx < len(run_hi) and run_hi[r_idx] <= p:
                                        r_idx += 1
                                    if r_idx < len(run_lo) and run_lo[r_idx] <= p < run_hi[r_idx]:
                                        p = run_hi[r_idx]
                                        k = run_e_hi[r_idx]
                                        continue
                                    et2 = ev_type[k]
                                    if et2 == 0 and not strip_all_controls:
                                        break
                                    if et2 == 2:
                                        dest = (
                                            (ev_pos[k] + intro_delta)
                                            if (
                                                cs_mode == _CS_STRIP_NONE
                                                or (cs_mode == _CS_STRIP_SELECTIVE and ev_kind[k] == unwrap_kind)
                                            )
                                            else ev_full_end[k]
                                        )
                                    elif et2 == 3:
                                        dest = (
                                            (ev_pos[k] + 1)
                                            if (
                                                cs_mode == _CS_STRIP_NONE
                                                or (cs_mode == _CS_STRIP_SELECTIVE and ev_kind[k] == unwrap_kind)
                                            )
                                            else ev_full_end[k]
                                        )
                                    elif et2 == 4:
                                        dest = (
                                            (ev_pos[k] + 2)
                                            if ((esc2_strip_mask >> ev_kind[k]) & 1)
                                            else (ev_pos[k] + 1)
                                        )
                                    else:
                                        dest = ev_full_end[k]
                                    p = dest
                                    continue
                                if s[p] in _V1_WHITESPACE:
                                    p += 1
                                    continue
                                break
                            if p > ws_start_p:
                                v1_ws_lo = ws_start_p
                                v1_ws_hi = p
                        if p < n and s[p] in ("=", ":"):
                            keep = True
                    cursor = (f_end - 1) if keep else f_end
                else:
                    cursor = f_end
            elif ident_seq_mode == _IDENT_SEQ_BARE_ESC:
                cursor = pos + 1
            elif ident_seq_mode == _IDENT_SEQ_KEEP_FINAL:
                cursor = ev_full_end[e] - 1
            else:
                cursor = ev_full_end[e]
        else:  # etype 0, 1, 5
            cursor = ev_full_end[e]

    if not changed:
        return view, False, False

    if cursor < n:
        out_chunks.append(s[cursor:n])
        ops.append((0, cursor, n))

    return (
        _MappedView("".join(out_chunks), view.decode_passes, parent=view, ops=ops),
        True,
        new_escape_possible,
    )


def _view_trigger_mask(s: str) -> int:
    """Exact sound necessary-condition trigger bitmask for built-in scanners."""
    tbl = _TRIGGER_BIT_BY_ORD
    m = 0
    for ch in set(s):
        code = ord(ch)
        if code < 128:
            m |= tbl[code]
    mask = 0
    # Auth schemes: bearer(b,e,a,r), basic(b,a,s,i,c), token(t,o,k,e,n), hmac-sha256(h,m,a,c,-,s)
    if (
        (m & 0x100B0) == 0x100B0       # b,e,a,r
        or (m & 0x20470) == 0x20470    # b,a,s,i,c
        or (m & 0x46880) == 0x46880    # t,o,k,e,n
        or (m & 0x21258) == 0x21258    # h,m,a,c,-,s
    ):
        mask |= 1
    # Webhook v1 signature: v, 1, (= or :)
    if (m & 0x80002) == 0x80002 and ((m & 0x04) or (m & (1 << 21))):
        mask |= 2
    # Credential prefixes:
    # - pk/rk/sk_{live|test}_: _, e, k, (p|r|s)
    # - rs_{live|test}_: _, e, r, s
    # - whsec_: _, w, h, s, e, c
    # - wgt_: _, w, g, t
    if m & 1:
        if (m & 0x80):  # has 'e'
            if ((m & 0x800) and (m & 0x38000)) or ((m & 0x30000) == 0x30000):
                mask |= 4
            elif (m & 0x1202C0) == 0x1202C0:  # w,h,s,e,c
                mask |= 4
        if (mask & 4) == 0 and (m & 0x140100) == 0x140100:  # w,g,t
            mask |= 4
    return mask


def _tail_for_splittable_check(text: str) -> str:
    """Return a bounded suffix of ``text`` preserving arbitrary ``\\u{000...HEX`` escape tails."""
    if not text:
        return ""
    n = len(text)
    p = n
    hex_cnt = 0
    while p > 0 and hex_cnt < 6 and _is_hex_code(ord(text[p - 1])):
        p -= 1
        hex_cnt += 1
    zero_end = p
    while p > 0 and text[p - 1] == "0":
        p -= 1
    if zero_end - p >= 1:
        head = text[max(0, p - 16) : p]
        return head + "0" + text[zero_end:]
    return text[max(0, n - 16) :]


def _build_mapped_views(
    text: str,
    *,
    include_control_views: bool = True,
    only_builtin: bool = False,
    explicit_matcher: _AhoCorasickMatcher | None = None,
    region_cache: list[tuple[str, str, int, str | None, list[tuple[str, list[tuple[int, int]], bool, bool]]]] | None = None,
) -> tuple[list[_MappedView], bool]:
    """Build raw + ALL escape-decoded + worklist control-stripped views; fail-closed on >6 passes or view/byte cap."""
    initial = _MappedView(text, 0)
    views: list[_MappedView] = [initial]
    derived_view_bytes = 0

    # Two-level exact dedup: fast O(1) text lookup with lazy root_spans comparison ONLY on text collisions.
    seen_by_text: dict[str, list[tuple[_MappedView, int]]] = {text: [(initial, -1)]}

    def _get_known_rem(v: _MappedView) -> int:
        bucket = seen_by_text.get(v.text)
        if not bucket:
            return -1
        if len(bucket) == 1 and bucket[0][0] is v:
            return bucket[0][1]
        v_spans = v.root_spans
        for existing, rem in bucket:
            if existing is v or existing.root_spans == v_spans:
                return rem
        return -1

    def _set_rem_max(v: _MappedView, rem_val: int) -> None:
        bucket = seen_by_text.get(v.text)
        if not bucket:
            return
        if len(bucket) == 1 and bucket[0][0] is v:
            if bucket[0][1] < rem_val:
                bucket[0] = (v, rem_val)
            return
        v_spans = v.root_spans
        for idx, (existing, prev) in enumerate(bucket):
            if existing is v or existing.root_spans == v_spans:
                if prev < rem_val:
                    bucket[idx] = (existing, rem_val)
                return

    def _register_view(v: _MappedView) -> tuple[bool, bool]:
        nonlocal derived_view_bytes
        v_text = v.text
        if not v_text:
            return False, False
        bucket = seen_by_text.get(v_text)
        if bucket is not None:
            # Fast O(1) structural identity check BEFORE materializing root_spans on text collisions!
            v_parent = v._parent
            v_sops = v._slice_ops
            if v._root_spans is None and v_parent is not None and v_sops is not None:
                for existing, known_rem in bucket:
                    if (
                        existing._root_spans is None
                        and existing._parent is v_parent
                        and existing._slice_prefix_len == v._slice_prefix_len
                        and existing._slice_offset == v._slice_offset
                        and existing._slice_suffix_start == v._slice_suffix_start
                        and existing._slice_ops == v_sops
                    ):
                        if known_rem >= 0 and v.decode_passes + known_rem > MAX_DECODE_PASSES:
                            return False, True
                        return False, False
            v_spans = v.root_spans
            for existing, known_rem in bucket:
                if existing.root_spans == v_spans:
                    if known_rem >= 0 and v.decode_passes + known_rem > MAX_DECODE_PASSES:
                        return False, True
                    return False, False
        if len(views) >= MAX_TOTAL_VIEWS:
            return False, True
        new_bytes = derived_view_bytes + len(v_text)
        char_budget = min(MAX_DERIVED_VIEW_CHARS, MAX_TOTAL_VIEW_BYTES)
        if new_bytes > char_budget:
            return False, True
        derived_view_bytes = new_bytes
        views.append(v)
        if bucket is None:
            seen_by_text[v_text] = [(v, -1)]
        else:
            bucket.append((v, -1))
        return True, False

    def _backfill_rem(chain: list[_MappedView], tail_rem: int) -> None:
        if tail_rem < 0 or not chain:
            return
        last_pos = len(chain) - 1
        for k, v_item in enumerate(chain):
            _set_rem_max(v_item, (last_pos - k) + tail_rem)

    worklist: deque[_MappedView] = deque()

    def _enqueue_if_has_controls(v: _MappedView) -> None:
        if include_control_views and _SPLICE_CTRL_RE.search(v.text):
            worklist.append(v)

    def _append_bounded_decodes(
        start_view: _MappedView,
        rem_passes: int,
        *,
        enqueue_new: bool,
    ) -> bool:
        """Decode up to ``rem_passes`` cumulative passes; return ``True`` if >6 passes or view cap exceeded."""
        known_start = _get_known_rem(start_view)
        if known_start >= 0:
            if start_view.decode_passes + known_start > MAX_DECODE_PASSES:
                return True
            if not enqueue_new:
                return False

        current = start_view
        if rem_passes <= 0:
            if _has_decodable_escape(current.text):
                probe, probe_changed = _decode_one_mapped_pass(current)
                if probe_changed and probe.text != current.text:
                    _set_rem_max(start_view, 1)
                    return True
            _set_rem_max(start_view, 0)
            return False

        chain: list[_MappedView] = [start_view]
        for step in range(1, rem_passes + 1):
            if not _has_decodable_escape(current.text):
                _backfill_rem(chain, 0)
                return False
            nxt, changed = _decode_one_mapped_pass(current)
            if not changed or nxt.text == current.text:
                _backfill_rem(chain, 0)
                return False
            added, cap_hit = _register_view(nxt)
            if cap_hit:
                return True
            if not added:
                known_rem = _get_known_rem(nxt)
                if known_rem >= 0:
                    if nxt.decode_passes + known_rem > MAX_DECODE_PASSES:
                        return True
                    _backfill_rem(chain, known_rem + 1)
                    if not enqueue_new:
                        return False
            if added and enqueue_new:
                _enqueue_if_has_controls(nxt)
            chain.append(nxt)
            current = nxt
            if step == rem_passes and _has_decodable_escape(current.text):
                probe, probe_changed = _decode_one_mapped_pass(current)
                if probe_changed and probe.text != current.text:
                    _backfill_rem(chain, 1)
                    return True
        _backfill_rem(chain, 0)
        return False

    if "\\" in text or "%" in text:
        if _append_bounded_decodes(initial, MAX_DECODE_PASSES, enqueue_new=False):
            return views, True
    else:
        _set_rem_max(initial, 0)

    if not include_control_views:
        return views, False

    # Enqueue ALL base views (raw + EVERY interior decode pass, zero interior-pass skipping!).
    for base_view in list(views):
        _enqueue_if_has_controls(base_view)

    local_cache: list[tuple[str, str, int, str | None, list[tuple[str, list[tuple[int, int]], bool, bool]]]] = (
        region_cache if region_cache is not None else []
    )

    _HARD_RIGHT_BOUNDARIES = (" ", "\t", "\n", "\r", ",", ";", ")", "]", "}", ">")
    _LEFT_FORBIDDEN_CHARS = frozenset(" \t\n\r+:=_\"'\\")
    _CS_FORBIDDEN_CHARS = frozenset("%\\\"'")

    while worklist:
        base = worklist.popleft()
        base_text = base.text
        base_len = len(base_text)

        # Exact algebraic shared-middle / shared-suffix reuse across decode passes & verification pass
        # (checked BEFORE _has_splittable_escape to avoid rescanning 28 KB+ control regions on passes 1..6):
        reused = False
        if local_cache:
            first_ctrl_m = _SPLICE_CTRL_RE.search(base_text)
            if first_ctrl_m is None:
                continue
            f_pos = first_ctrl_m.start()
            for c_kind, c_region, c_base_off, c_pruned_chars, c_modes in local_cache:
                r_len = len(c_region)
                if r_len == 0 or base_len - f_pos < r_len:
                    continue
                if c_kind == "middle" and base_text.startswith(c_region, f_pos):
                    after_mid = f_pos + r_len
                    if after_mid == base_len or _SPLICE_CTRL_RE.search(base_text, after_mid) is None:
                        pk = base_text[:f_pos]
                        sk = base_text[after_mid:]
                        pk_tail = _tail_for_splittable_check(pk)
                        pk_esc_tail = bool(pk_tail) and _has_splittable_escape(pk_tail + "\x1b")
                        if c_pruned_chars is not None:
                            sk_v1_sep = (
                                bool(sk)
                                and sk[0] in _V1_WHITESPACE
                                and ("=" in sk or ":" in sk)
                            )
                            trig_probe = pk + c_pruned_chars + ("=:" if sk_v1_sep else "")
                            if (
                                not only_builtin
                                or pk_esc_tail
                                or (sk and sk[0] not in _HARD_RIGHT_BOUNDARIES)
                                or any(ch in _LEFT_FORBIDDEN_CHARS for ch in pk)
                                or _view_trigger_mask(trig_probe) != 0
                            ):
                                continue
                        slice_delta = f_pos - c_base_off
                        suf_start = after_mid if after_mid < base_len else -1
                        has_sk = bool(sk)
                        for mid_text, mid_slices, mid_ne, mid_has_esc_tail in c_modes:
                            out_text = pk + mid_text + sk
                            if len(out_text) == base_len and out_text == base_text:
                                continue
                            v_reused = _MappedView(
                                out_text,
                                base.decode_passes,
                                parent=base,
                                slice_ops=mid_slices,
                                slice_prefix_len=f_pos,
                                slice_offset=slice_delta,
                                slice_suffix_start=suf_start,
                            )
                            added, cap_hit = _register_view(v_reused)
                            if cap_hit:
                                return views, True
                            if added and (mid_ne or pk_esc_tail or (mid_has_esc_tail and has_sk)):
                                rem_passes = MAX_DECODE_PASSES - v_reused.decode_passes
                                if _append_bounded_decodes(v_reused, rem_passes, enqueue_new=True):
                                    return views, True
                        reused = True
                        break
                elif c_kind == "suffix" and base_len - f_pos == r_len and base_text.endswith(c_region):
                    pk = base_text[:f_pos]
                    pk_tail = _tail_for_splittable_check(pk)
                    pk_esc_tail = bool(pk_tail) and _has_splittable_escape(pk_tail + "\x1b")
                    if c_pruned_chars is not None:
                        if (
                            not only_builtin
                            or pk_esc_tail
                            or any(ch in _LEFT_FORBIDDEN_CHARS for ch in pk)
                            or _view_trigger_mask(pk + c_pruned_chars) != 0
                        ):
                            continue
                    slice_delta = f_pos - c_base_off
                    for tail_text, tail_slices, tail_ne, _tail_esc in c_modes:
                        out_text = pk + tail_text
                        if len(out_text) == base_len and out_text == base_text:
                            continue
                        v_reused = _MappedView(
                            out_text,
                            base.decode_passes,
                            parent=base,
                            slice_ops=tail_slices,
                            slice_prefix_len=f_pos,
                            slice_offset=slice_delta,
                        )
                        added, cap_hit = _register_view(v_reused)
                        if cap_hit:
                            return views, True
                        if added and (tail_ne or pk_esc_tail):
                            rem_passes = MAX_DECODE_PASSES - v_reused.decode_passes
                            if _append_bounded_decodes(v_reused, rem_passes, enqueue_new=True):
                                return views, True
                    reused = True
                    break
        if reused:
            continue

        base_has_splittable_esc = _has_splittable_escape(base_text)

        # Exact soundness pruning BEFORE control scanning when no caller explicit secrets exist:
        if only_builtin and not base_has_splittable_esc and _view_trigger_mask(base_text) == 0:
            continue

        events = _preparse_control_events(base)
        has_ansi = events.has_ansi
        has_non_ansi_ctrl = events.has_non_ansi_ctrl
        if not has_ansi and not has_non_ansi_ctrl:
            continue
        has_esc = events.has_esc
        has_2byte_ident = events.has_2byte_ident
        esc2_present_bits = events.esc2_present_bits
        cs_mask = events.cs_mask

        # Compute exact distinct effective Esc2 modes for the 2-byte ESC classes present.
        distinct_esc2_modes: list[int] = [_ESC2_VT100]
        seen_eff_masks = {_ESC2_MASKS[_ESC2_VT100] & esc2_present_bits}
        for cand_mode in (_ESC2_NON_IDENT, _ESC2_NON_ALPHA, _ESC2_ALL):
            eff = _ESC2_MASKS[cand_mode] & esc2_present_bits
            if eff not in seen_eff_masks:
                seen_eff_masks.add(eff)
                distinct_esc2_modes.append(cand_mode)

        explicit_root = explicit_matcher._next[0] if explicit_matcher is not None else None
        has_token_lead_cand = events.has_ident_eating_seq and (
            bool(events.ident_final_chars & _TOKEN_LEAD_FIRST_CHARS)
            or (
                explicit_root is not None
                and any(ch in explicit_root for ch in events.ident_final_chars)
            )
        )

        # Record stripped outputs for exact algebraic reuse on subsequent decode passes / Pass 2
        # when control region is non-trivial.
        first_c = events.first_ctrl_pos
        last_c = events.last_ctrl_end
        should_cache = len(local_cache) < 8 and base_len >= 512 and (last_c - first_c) >= 128
        can_cache_middle = should_cache and not has_token_lead_cand and first_c >= 0 and last_c > first_c
        can_cache_suffix = should_cache and has_token_lead_cand and first_c >= 0 and first_c < base_len
        rec_mid: list[tuple[str, list[tuple[int, int]], bool, bool]] | None = [] if can_cache_middle else None
        rec_tails: list[tuple[str, list[tuple[int, int]], bool, bool]] | None = [] if can_cache_suffix else None
        suffix_tail_len = base_len - last_c

        def _record_slices(v: _MappedView, kept: list[tuple[int, int]], ne: bool) -> None:
            if rec_mid is not None:
                lo_i = 1 if (first_c > 0 and kept and kept[0][0] == 0 and kept[0][1] == first_c) else 0
                hi_i = (
                    len(kept) - 1
                    if (suffix_tail_len > 0 and kept and kept[-1][0] == last_c and kept[-1][1] == base_len)
                    else len(kept)
                )
                vt = v.text
                mid_end = len(vt) - suffix_tail_len
                mid_txt = vt[first_c:mid_end]
                mid_tail = _tail_for_splittable_check(mid_txt)
                mid_has_esc_tail = bool(mid_tail) and _has_splittable_escape(mid_tail + "\x1b")
                rec_mid.append((mid_txt, kept[lo_i:hi_i], ne, mid_has_esc_tail))
            elif rec_tails is not None:
                if first_c == 0:
                    rec_tails.append((v.text, kept, ne, False))
                elif kept and kept[0][0] == 0 and kept[0][1] == first_c:
                    rec_tails.append((v.text[first_c:], kept[1:], ne, False))

        def _add_derived(
            v: _MappedView,
            ch: bool,
            new_esc_possible: bool,
            kept: list[tuple[int, int]] | None = None,
        ) -> bool:
            if not ch:
                return False
            added, cap_hit = _register_view(v)
            if cap_hit:
                return True
            if added and kept is not None:
                _record_slices(v, kept, new_esc_possible)
            if not added or not new_esc_possible:
                return False
            rem_passes = MAX_DECODE_PASSES - v.decode_passes
            return _append_bounded_decodes(v, rem_passes, enqueue_new=True)

        def _emit_esc_modes(
            cs_mode: int,
            unwrap_kind: int,
            strip_intro_2byte: bool,
            *,
            skip_esc2_all: bool = False,
        ) -> bool:
            for esc2_mode in distinct_esc2_modes:
                if skip_esc2_all and esc2_mode == _ESC2_ALL:
                    continue
                v, ch, ne, kept = _assemble_kept_slices(
                    base,
                    events,
                    strip_all_controls=True,
                    cs_mode=cs_mode,
                    unwrap_kind=unwrap_kind,
                    strip_intro_2byte=strip_intro_2byte,
                    mode_2byte=esc2_mode,
                    check_new_esc=base_has_splittable_esc,
                )
                if _add_derived(v, ch, ne, kept):
                    return True
            return False

        # Mode 1: Full ANSI strip (preserves non-ANSI controls like BEL/C0)
        if has_ansi:
            v1, ch1, ne1, k1 = _assemble_kept_slices(
                base,
                events,
                strip_all_controls=False,
                cs_mode=_CS_STRIP_ALL,
                unwrap_kind=_CS_KIND_NONE,
                strip_intro_2byte=False,
                mode_2byte=_ESC2_ALL,
                check_new_esc=base_has_splittable_esc,
            )
            if _add_derived(v1, ch1, ne1, k1):
                return views, True

        # Mode 2: Full ANSI + all non-ANSI controls
        if has_non_ansi_ctrl:
            v2, ch2, ne2, k2 = _assemble_kept_slices(
                base,
                events,
                strip_all_controls=True,
                cs_mode=_CS_STRIP_ALL,
                unwrap_kind=_CS_KIND_NONE,
                strip_intro_2byte=False,
                mode_2byte=_ESC2_ALL,
                check_new_esc=base_has_splittable_esc,
            )
            if _add_derived(v2, ch2, ne2, k2):
                return views, True

        # TokenLead & single non-multiplied fallback views when CSI / nF ESC consumes an ident final byte
        # or carries non-SGR / aborted CSI payload. Never multiplies the 32-mode selective control-string matrix.
        if events.has_ident_eating_seq:
            if has_token_lead_cand:
                _populate_token_lead_events(base, events)
                for esc2_mode in distinct_esc2_modes:
                    vi, chi, nei = _strip_from_events(
                        base,
                        events,
                        strip_all_controls=True,
                        cs_mode=_CS_STRIP_ALL,
                        unwrap_kind=_CS_KIND_NONE,
                        strip_intro_2byte=False,
                        mode_2byte=esc2_mode,
                        check_new_esc=base_has_splittable_esc,
                        ident_seq_mode=_IDENT_SEQ_TOKEN_LEAD,
                        explicit_matcher=explicit_matcher,
                    )
                    kept_i = [(op[1], op[2]) for op in (vi._ops or ())] if chi else None
                    if _add_derived(vi, chi, nei, kept_i):
                        return views, True
                if cs_mask != _CS_KIND_NONE:
                    for esc2_mode in distinct_esc2_modes:
                        vi2, chi2, nei2 = _strip_from_events(
                            base,
                            events,
                            strip_all_controls=True,
                            cs_mode=_CS_STRIP_NONE,
                            unwrap_kind=_CS_KIND_NONE,
                            strip_intro_2byte=True,
                            mode_2byte=esc2_mode,
                            check_new_esc=base_has_splittable_esc,
                            ident_seq_mode=_IDENT_SEQ_TOKEN_LEAD,
                            explicit_matcher=explicit_matcher,
                        )
                        kept_i2 = [(op[1], op[2]) for op in (vi2._ops or ())] if chi2 else None
                        if _add_derived(vi2, chi2, nei2, kept_i2):
                            return views, True

            # Single non-multiplied fallbacks on core strip (KEEP_ALL_IDENT and BARE_ESC).
            for imode in (_IDENT_SEQ_KEEP_FINAL, _IDENT_SEQ_BARE_ESC):
                vi3, chi3, nei3, ki3 = _assemble_kept_slices(
                    base,
                    events,
                    strip_all_controls=True,
                    cs_mode=_CS_STRIP_ALL,
                    unwrap_kind=_CS_KIND_NONE,
                    strip_intro_2byte=False,
                    mode_2byte=_ESC2_ALL,
                    check_new_esc=base_has_splittable_esc,
                    ident_seq_mode=imode,
                )
                if _add_derived(vi3, chi3, nei3, ki3):
                    return views, True

        # Non-multiplied O(N) views for non-SGR CSI ident & aborted/anomalous CSI payload bypasses ([H-1]).
        if events.has_non_sgr_ident_or_aborted:
            vn, chn, nen, kn = _assemble_kept_slices(
                base,
                events,
                strip_all_controls=True,
                cs_mode=_CS_STRIP_ALL,
                unwrap_kind=_CS_KIND_NONE,
                strip_intro_2byte=False,
                mode_2byte=_ESC2_ALL,
                check_new_esc=base_has_splittable_esc,
                ident_seq_mode=_IDENT_SEQ_KEEP_NON_SGR,
            )
            if _add_derived(vn, chn, nen, kn):
                return views, True
            if cs_mask != _CS_KIND_NONE:
                vn2, chn2, nen2, kn2 = _assemble_kept_slices(
                    base,
                    events,
                    strip_all_controls=True,
                    cs_mode=_CS_STRIP_NONE,
                    unwrap_kind=_CS_KIND_NONE,
                    strip_intro_2byte=True,
                    mode_2byte=_ESC2_ALL,
                    check_new_esc=base_has_splittable_esc,
                    ident_seq_mode=_IDENT_SEQ_KEEP_NON_SGR,
                )
                if _add_derived(vn2, chn2, nen2, kn2):
                    return views, True

        if events.has_csi_payload_cand:
            vp, chp, nep, kp = _assemble_kept_slices(
                base,
                events,
                strip_all_controls=True,
                cs_mode=_CS_STRIP_ALL,
                unwrap_kind=_CS_KIND_NONE,
                strip_intro_2byte=False,
                mode_2byte=_ESC2_ALL,
                check_new_esc=base_has_splittable_esc,
                ident_seq_mode=_CSI_STRIP_INTRO_KEEP_PAYLOAD,
            )
            if _add_derived(vp, chp, nep, kp):
                return views, True
            if cs_mask != _CS_KIND_NONE:
                vp2, chp2, nep2, kp2 = _assemble_kept_slices(
                    base,
                    events,
                    strip_all_controls=True,
                    cs_mode=_CS_STRIP_NONE,
                    unwrap_kind=_CS_KIND_NONE,
                    strip_intro_2byte=True,
                    mode_2byte=_ESC2_ALL,
                    check_new_esc=base_has_splittable_esc,
                    ident_seq_mode=_CSI_STRIP_INTRO_KEEP_PAYLOAD,
                )
                if _add_derived(vp2, chp2, nep2, kp2):
                    return views, True

        # Gated O(N) views for standard non-SGR erase/cursor CSI co-occurring with other ident/aborted CSIs ([R2-H-3]).
        for gated_cond, gated_mode in (
            (events.has_std_cursor_erase and events.has_non_std_ident_or_aborted, _IDENT_SEQ_KEEP_NON_STD_CSI),
            (events.has_erase_or_cur_bg and events.has_non_erase_ident_or_aborted, _IDENT_SEQ_KEEP_NON_ERASE_CUR),
            (events.has_upper_csi and events.has_lower_ident_or_aborted, _IDENT_SEQ_KEEP_LOWER_IDENT),
        ):
            if gated_cond:
                vg, chg, neg, kg = _assemble_kept_slices(
                    base,
                    events,
                    strip_all_controls=True,
                    cs_mode=_CS_STRIP_ALL,
                    unwrap_kind=_CS_KIND_NONE,
                    strip_intro_2byte=False,
                    mode_2byte=_ESC2_ALL,
                    check_new_esc=base_has_splittable_esc,
                    ident_seq_mode=gated_mode,
                )
                if _add_derived(vg, chg, neg, kg):
                    return views, True
                if cs_mask != _CS_KIND_NONE:
                    vg2, chg2, neg2, kg2 = _assemble_kept_slices(
                        base,
                        events,
                        strip_all_controls=True,
                        cs_mode=_CS_STRIP_NONE,
                        unwrap_kind=_CS_KIND_NONE,
                        strip_intro_2byte=True,
                        mode_2byte=_ESC2_ALL,
                        check_new_esc=base_has_splittable_esc,
                        ident_seq_mode=gated_mode,
                    )
                    if _add_derived(vg2, chg2, neg2, kg2):
                        return views, True

        # Modes 3a/3b/3c: Exact equivalence classes for 2-byte ESC before identifier chars
        if has_2byte_ident:
            if _emit_esc_modes(
                _CS_STRIP_ALL,
                _CS_KIND_NONE,
                False,
                skip_esc2_all=(has_ansi or has_non_ansi_ctrl),
            ):
                return views, True

        # Exact soundness pruning for Mode 3d / Mode 4/5 when the control block is isolated
        # (no interior literal text, strict token boundary after last_c, no quotes/escapes) and
        # the union of (left_literal + cs_chars + esc2_chars) has zero built-in trigger mask.
        can_prune_cs_modes = (
            only_builtin
            and not base_has_splittable_esc
            and cs_mask != _CS_KIND_NONE
            and first_c >= 0
            and last_c > first_c
            and (last_c == base_len or base_text[last_c] in _HARD_RIGHT_BOUNDARIES)
            and all(b <= first_c or a >= last_c for a, b in events.literal_slices)
            and not any(ch in _LEFT_FORBIDDEN_CHARS for ch in base_text[:first_c])
        )
        esc2_only_chars: set[str] = set()
        if can_prune_cs_modes:
            for cls in (1, 2, 3):
                for a, b in events.esc2_slices[cls]:
                    esc2_only_chars.update(base_text[a:b])
            if esc2_only_chars & _CS_FORBIDDEN_CHARS:
                can_prune_cs_modes = False
        base_left_esc2_chars = set(base_text[:first_c]) | esc2_only_chars if can_prune_cs_modes else set()
        pruned_cs_union_chars: set[str] = set()
        did_prune_cs = False

        cs_kind_chars_cache: dict[tuple[int, bool], set[str]] = {}

        def _cs_kind_chars(kind: int, strip_intro: bool) -> set[str]:
            ck = (kind, strip_intro)
            cached = cs_kind_chars_cache.get(ck)
            if cached is not None:
                return cached
            chars: set[str] = set()
            src = events.cs_body_slices[kind] if strip_intro else events.cs_intro_body_slices[kind]
            for a, b in src:
                chars.update(base_text[a:b])
            if not strip_intro:
                for a, b in events.cs_unterm_intro_slices[kind]:
                    chars.update(base_text[a:b])
            cs_kind_chars_cache[ck] = chars
            return chars

        right_has_v1_sep = (
            can_prune_cs_modes
            and last_c < base_len
            and base_text[last_c] in _V1_WHITESPACE
            and ("=" in base_text[last_c:] or ":" in base_text[last_c:])
        )

        def _can_skip_cs_unwrap(kinds: tuple[int, ...], strip_intro: bool) -> bool:
            nonlocal did_prune_cs
            if not can_prune_cs_modes:
                return False
            union_chars = set(base_left_esc2_chars)
            mid_only = set(esc2_only_chars)
            for k_item in kinds:
                if cs_mask & k_item:
                    kc = _cs_kind_chars(k_item, strip_intro)
                    if kc & _CS_FORBIDDEN_CHARS:
                        return False
                    union_chars.update(kc)
                    mid_only.update(kc)
            if right_has_v1_sep:
                union_chars.add("=")
                union_chars.add(":")
            if _view_trigger_mask("".join(union_chars)) == 0:
                did_prune_cs = True
                pruned_cs_union_chars.update(mid_only)
                return True
            return False

        # Mode 3d (5-bit selective unwrap):
        if cs_mask & _CS_KIND_APC:
            if not _can_skip_cs_unwrap((_CS_KIND_APC,), False):
                if _emit_esc_modes(_CS_STRIP_SELECTIVE, _CS_KIND_APC, False):
                    return views, True
            if not _can_skip_cs_unwrap((_CS_KIND_APC,), True):
                if _emit_esc_modes(_CS_STRIP_SELECTIVE, _CS_KIND_APC, True):
                    return views, True

        if _popcount5(cs_mask) >= 2:
            for target_kind in _NON_APC_CS_KINDS:
                if (cs_mask & target_kind) and not _can_skip_cs_unwrap((target_kind,), True):
                    if _emit_esc_modes(_CS_STRIP_SELECTIVE, target_kind, True):
                        return views, True
            for keep_kind in _KEEP_INTRO_CHAR_CS_KINDS:
                if (cs_mask & keep_kind) and not _can_skip_cs_unwrap((keep_kind,), False):
                    if _emit_esc_modes(_CS_STRIP_SELECTIVE, keep_kind, False):
                        return views, True

        # Mode 4: Unwrap all control strings stripping 2-byte introducers
        all_cs_kinds = (_CS_KIND_OSC, _CS_KIND_DCS, _CS_KIND_SOS, _CS_KIND_PM, _CS_KIND_APC)
        if cs_mask != _CS_KIND_NONE and not _can_skip_cs_unwrap(all_cs_kinds, True):
            if _emit_esc_modes(_CS_STRIP_NONE, _CS_KIND_NONE, True):
                return views, True

        # Mode 5: Unwrap all control strings stripping only bare ESC
        if has_esc and cs_mask != _CS_KIND_NONE and not _can_skip_cs_unwrap(all_cs_kinds, False):
            if _emit_esc_modes(_CS_STRIP_NONE, _CS_KIND_NONE, False):
                return views, True

        # Mode 5b: Single non-multiplied view unwrapping OSC Pt payload (stripping numeric Ps; prefix like \x1b]0;...)
        if events.has_osc_ps_prefix and not _can_skip_cs_unwrap((_CS_KIND_OSC,), True):
            v_osc, ch_osc, ne_osc, k_osc = _assemble_kept_slices(
                base,
                events,
                strip_all_controls=True,
                cs_mode=_CS_STRIP_OSC_PT,
                unwrap_kind=_CS_KIND_OSC,
                strip_intro_2byte=True,
                mode_2byte=_ESC2_ALL,
                check_new_esc=base_has_splittable_esc,
            )
            if _add_derived(v_osc, ch_osc, ne_osc, k_osc):
                return views, True

        pruned_marker = "".join(pruned_cs_union_chars) if did_prune_cs else None
        if rec_mid:
            local_cache.append(("middle", base_text[first_c:last_c], first_c, pruned_marker, rec_mid))
        elif rec_tails:
            local_cache.append(("suffix", base_text[first_c:], first_c, pruned_marker, rec_tails))

    return views, False


def decode_escaped_variants(text: str) -> tuple[str, ...]:
    """Return bounded multi-pass escape-decoded text variants (raw + up to 6 passes)."""
    if not isinstance(text, str) or not text:
        return ()
    views, _ = _build_mapped_views(text, include_control_views=False)
    return tuple(v.text for v in views)


# ---------------------------------------------------------------------------
# O(N) Aho-Corasick explicit secret matcher (with C-speed prefilter)
# ---------------------------------------------------------------------------


class _AhoCorasickMatcher:
    """Linear-time multi-pattern matcher for expanded explicit caller secrets."""

    __slots__ = ("_next", "_fail", "_max_len", "_patterns")

    def __init__(self, patterns: Sequence[str]) -> None:
        self._patterns: tuple[str, ...] = tuple(p for p in patterns if p)
        self._next: list[dict[str, int]] = [{}]
        self._fail: list[int] = [0]
        self._max_len: list[int] = [0]

        for pattern in self._patterns:
            state = 0
            for ch in pattern:
                nxt = self._next[state].get(ch)
                if nxt is None:
                    nxt = len(self._next)
                    self._next[state][ch] = nxt
                    self._next.append({})
                    self._fail.append(0)
                    self._max_len.append(0)
                state = nxt
            if len(pattern) > self._max_len[state]:
                self._max_len[state] = len(pattern)

        queue: deque[int] = deque()
        for child in self._next[0].values():
            self._fail[child] = 0
            queue.append(child)

        while queue:
            current = queue.popleft()
            cur_fail = self._fail[current]
            for ch, child in self._next[current].items():
                f = cur_fail
                while f != 0 and ch not in self._next[f]:
                    f = self._fail[f]
                fail_target = self._next[f].get(ch, 0)
                self._fail[child] = fail_target
                if self._max_len[fail_target] > self._max_len[child]:
                    self._max_len[child] = self._max_len[fail_target]
                queue.append(child)

    def collect_spans(self, view: _MappedView, out_spans: list[tuple[int, int]]) -> None:
        if len(self._next) <= 1:
            return
        s = view.text
        if len(self._patterns) <= 64:
            for pat in self._patterns:
                pat_len = len(pat)
                pos = s.find(pat)
                while pos != -1:
                    out_spans.append(
                        (view.char_info(pos)[0], view.char_info(pos + pat_len - 1)[1])
                    )
                    pos = s.find(pat, pos + 1)
            return
        next_table = self._next
        fail_table = self._fail
        max_len_table = self._max_len
        state = 0
        for i, ch in enumerate(s):
            while state != 0 and ch not in next_table[state]:
                state = fail_table[state]
            state = next_table[state].get(ch, 0)
            match_len = max_len_table[state]
            if match_len > 0:
                start_idx = i - match_len + 1
                out_spans.append((view.char_info(start_idx)[0], view.char_info(i)[1]))


def _expand_explicit_secrets(secrets: Sequence[str]) -> list[str]:
    variants: set[str] = set()

    def _add(candidate: str | None) -> None:
        if not candidate or len(candidate) < MIN_EXPLICIT_SECRET_LENGTH:
            return
        if not candidate.strip():
            return
        if candidate.upper() in _REDACTED_UPPER:
            return
        variants.add(candidate)

    def _expand_one(base: str) -> None:
        if len(base) < MIN_EXPLICIT_SECRET_LENGTH or not base.strip() or base.upper() in _REDACTED_UPPER:
            return
        _add(base)
        if not contains_lone_surrogate(base):
            try:
                json_utf8 = json.dumps(base, ensure_ascii=False)[1:-1]
                _add(json_utf8)
                if "/" in json_utf8:
                    _add(json_utf8.replace("/", "\\/"))
            except (TypeError, ValueError):
                pass
            try:
                json_ascii = json.dumps(base, ensure_ascii=True)[1:-1]
                _add(json_ascii)
            except (TypeError, ValueError):
                pass
            try:
                pct = quote(base, safe="")
                _add(pct)
                _add(pct.lower())
                _add(quote(pct, safe=""))
            except UnicodeEncodeError:
                pass
        if "/" in base:
            _add(base.replace("/", "\\/"))

    def _expand_with_trim(candidate: str) -> None:
        _expand_one(candidate)
        trimmed = candidate.strip()
        if trimmed != candidate:
            _expand_one(trimmed)

    for item in secrets:
        if not isinstance(item, str) or not item:
            continue
        _expand_with_trim(item)
        if "\r" in item or "\n" in item:
            lf = item.replace("\r\n", "\n").replace("\r", "\n")
            if lf != item:
                _expand_with_trim(lf)
            crlf = lf.replace("\n", "\r\n")
            if crlf != item and crlf != lf:
                _expand_with_trim(crlf)
            cr = lf.replace("\n", "\r")
            if cr != item and cr != lf:
                _expand_with_trim(cr)
            _expand_with_trim(lf.replace("\n", " "))
            _expand_with_trim(lf.replace("\n", "  "))
            scrubbed_lf = scrub_control_chars(lf)
            if scrubbed_lf != lf:
                _expand_with_trim(scrubbed_lf)
        if contains_control_char(item) or contains_lone_surrogate(item):
            scrubbed = scrub_control_chars(item)
            if scrubbed and scrubbed != item:
                _expand_with_trim(scrubbed)

    return list(variants)


# ---------------------------------------------------------------------------
# Linear-time span scanners (C-speed candidate jump + O(log S) span lookup)
# ---------------------------------------------------------------------------


def _is_credential_body_char(ch: str) -> bool:
    code = ord(ch)
    if code <= 0x20 or code >= 0x7F:
        return False
    return ch not in _CREDENTIAL_DELIMITERS


def _is_basic_token_char(code: int) -> bool:
    return _is_ascii_alnum(code) or code in (0x2B, 0x2F, 0x3D, 0x3A, 0x2D, 0x5F)


def _is_redacted_placeholder_token(token: str) -> bool:
    return token == REDACTED or token == f"{REDACTED}."


def _is_auth_prose_word(token: str) -> bool:
    if not token or not token.isascii() or not token.isalpha():
        return False
    if token.islower() or token.istitle() or token.isupper():
        return token.lower() in _AUTH_PROSE_STOPWORDS
    return False


def _looks_like_bearer_token(token: str) -> bool:
    if len(token) < 4 or _is_redacted_placeholder_token(token) or _is_auth_prose_word(token):
        return False
    if len(token) >= 6:
        return True
    return any(not _is_ascii_lower(ord(ch)) for ch in token)


def _looks_like_basic_token(token: str) -> bool:
    if len(token) < 4 or _is_redacted_placeholder_token(token) or _is_auth_prose_word(token):
        return False
    has_upper = False
    has_lower = False
    has_special = False
    n = len(token)
    k = 0
    while k < n:
        ch = token[k]
        code = ord(ch)
        if _is_ascii_upper(code):
            has_upper = True
            k += 1
        elif _is_ascii_lower(code):
            has_lower = True
            k += 1
        elif _is_ascii_digit(code) or code in (0x2B, 0x2F, 0x3D, 0x3A, 0x2D, 0x5F):
            has_special = True
            k += 1
        elif ch == "\\":
            esc_end = _consume_escaped_token_unit(token, k, n)
            if esc_end > k:
                has_special = True
                k = esc_end
            else:
                return False
        else:
            return False
    if len(token) >= 8:
        return True
    return (has_upper and has_lower) or has_special


def _match_auth_scheme_at(s: str, offset: int) -> tuple[str, int] | None:
    if offset + 5 > len(s):
        return None
    c0 = s[offset]
    c1 = s[offset + 1]
    if c0 in ("b", "B"):
        if c1 in ("e", "E") and _starts_with_ascii_ci(s, offset, "bearer"):
            return ("bearer", 6)
        if c1 in ("a", "A") and _starts_with_ascii_ci(s, offset, "basic"):
            return ("basic", 5)
        return None
    if c0 in ("t", "T"):
        if c1 in ("o", "O") and _starts_with_ascii_ci(s, offset, "token"):
            return ("token", 5)
        return None
    if c0 in ("h", "H"):
        if c1 in ("m", "M") and _starts_with_ascii_ci(s, offset, "hmac-sha256"):
            return ("hmac", 11)
        return None
    return None


def _is_adjacent_auth_scheme(s: str, pos: int, length: int) -> bool:
    matched = _match_auth_scheme_at(s, pos)
    if matched is None:
        return False
    after = pos + matched[1]
    if after >= length:
        return True
    ch = s[after]
    return ch in _AUTH_SEPARATORS or ch == ":" or not _is_credential_body_char(ch)


def _escaped_backslash_level(odd_k: int) -> int:
    v = odd_k + 1
    tz = 0
    while (v & 1) == 0:
        v >>= 1
        tz += 1
    return tz


def _is_english_contraction_at(s: str, idx: int) -> bool:
    n = len(s)
    if idx <= 0 or idx + 1 >= n or s[idx] != "'" or not _is_ascii_alpha(ord(s[idx - 1])):
        return False
    if _is_adjacent_auth_scheme(s, idx + 1, n):
        return False
    word_start = idx - 1
    while word_start > 0 and _is_ascii_alpha(ord(s[word_start - 1])):
        word_start -= 1
    word_len = idx - word_start

    if word_len == 1 and s[word_start] in ("o", "O"):
        if word_start == 0 or not _is_ascii_alnum(ord(s[word_start - 1])):
            if idx + 6 <= n and (idx + 6 == n or not _is_ascii_alnum(ord(s[idx + 6]))):
                tail = s[idx + 1 : idx + 6]
                if tail == "clock" or (s[word_start] == "O" and tail == "CLOCK"):
                    return True
        return False

    if word_len == 1 and s[word_start] in ("I", "i"):
        if word_start == 0 or not _is_ascii_alnum(ord(s[word_start - 1])):
            upper_prefix = s[word_start] == "I"
            c1 = s[idx + 1]
            if idx + 2 >= n or not _is_ascii_alnum(ord(s[idx + 2])):
                if c1 in ("m", "d") or (upper_prefix and c1 in ("M", "D")):
                    return True
            if idx + 3 <= n and (idx + 3 == n or not _is_ascii_alnum(ord(s[idx + 3]))):
                t2 = s[idx + 1 : idx + 3]
                if t2 in ("ve", "ll") or (upper_prefix and t2 in ("VE", "LL")):
                    return True
        return False

    if word_len < 2:
        return False

    prev_all_upper = s[word_start:idx].isupper()
    c1 = s[idx + 1]
    if idx + 2 >= n or not _is_ascii_alnum(ord(s[idx + 2])):
        if c1 in ("s", "t", "m", "d"):
            return True
        if prev_all_upper and c1 in ("S", "T", "M", "D"):
            return True
        return False
    if idx + 3 <= n and (idx + 3 == n or not _is_ascii_alnum(ord(s[idx + 3]))):
        t2 = s[idx + 1 : idx + 3]
        if t2 in ("re", "ve", "ll"):
            return True
        if prev_all_upper and t2 in ("RE", "VE", "LL"):
            return True
    return False


def _is_english_plural_possessive_at(s: str, idx: int) -> bool:
    return (
        idx >= 2
        and s[idx] == "'"
        and s[idx - 1] in ("s", "S")
        and _is_ascii_alpha(ord(s[idx - 2]))
        and (idx + 1 >= len(s) or not _is_ascii_alnum(ord(s[idx + 1])))
    )


def _has_left_boundary_view(
    view: _MappedView,
    s: str,
    i: int,
    *,
    allow_underscore: bool = True,
    raw_text: str | None = None,
) -> bool:
    if i == 0:
        return True
    prev_code = ord(s[i - 1])
    if not _is_ascii_alnum(prev_code) and (allow_underscore or prev_code != 0x5F):
        return True
    cur_os, cur_oe, _ = view.char_info(i)
    _, prev_oe, _ = view.char_info(i - 1)
    if cur_os > prev_oe:
        return True
    if raw_text is not None and cur_oe - cur_os > 1:
        return _SPLICE_CTRL_RE.search(raw_text, cur_os, cur_oe) is not None
    return False


def _iter_ascii_ci_spans(
    s: str,
    s_low: str,
    needles: tuple[str, ...],
    fallback_re: re.Pattern[str],
) -> list[tuple[int, int]]:
    """Find all case-insensitive occurrences of ASCII ``needles`` using C ``str.find`` when index-preserving."""
    if len(s_low) != len(s):
        return [(m.start(), m.end()) for m in fallback_re.finditer(s)]
    hits: list[tuple[int, int]] = []
    for needle in needles:
        nlen = len(needle)
        pos = s_low.find(needle)
        while pos != -1:
            hits.append((pos, pos + nlen))
            pos = s_low.find(needle, pos + 1)
    if len(hits) > 1:
        hits.sort()
    return hits


_AUTH_NEEDLES: tuple[str, ...] = ("hmac-sha256", "bearer", "basic", "token")
_V1_NEEDLES: tuple[str, ...] = ("v1",)


class _QuoteTracker:
    """Scoped O(N) quote-nesting stack keyed by (quote_char, kind, level) with C ``str.find``/regex jump."""

    __slots__ = ("_view", "_s", "_pos", "_stack")

    def __init__(self, view: _MappedView) -> None:
        self._view = view
        self._s = view.text
        self._pos = 0
        self._stack: list[tuple[str, int, int]] = []

    def is_open(self, q: str, kind: int, level: int) -> bool:
        for fq, fkind, flvl in self._stack:
            if fq == q and fkind == kind and flvl == level:
                return True
        return False

    def _toggle(self, q: str, kind: int, level: int) -> None:
        for idx in range(len(self._stack) - 1, -1, -1):
            fq, fkind, flvl = self._stack[idx]
            if fq == q and fkind == kind and flvl == level:
                del self._stack[idx:]
                return
        self._stack.append((q, kind, level))

    def advance_to(self, target: int) -> None:
        s = self._s
        view = self._view
        n = len(s)
        limit = target if target < n else n
        search = _QUOTE_TRACKER_JUMP_RE.search
        while self._pos < limit:
            if not self._stack:
                dq = s.find('"', self._pos, limit)
                sq = s.find("'", self._pos, limit)
                if dq == -1 and sq == -1:
                    self._pos = limit
                    return
                if dq == -1:
                    qpos = sq
                elif sq == -1:
                    qpos = dq
                else:
                    qpos = dq if dq < sq else sq
                idx = qpos
                while idx > self._pos and s[idx - 1] == "\\":
                    idx -= 1
                self._pos = idx
            else:
                m = search(s, self._pos, limit)
                if m is None:
                    self._pos = limit
                    return
                idx = m.start()
                self._pos = idx
            ch = s[idx]
            if ch in ("\n", "\r"):
                os_i, oe_i, _ = view.char_info(idx)
                if oe_i - os_i == 1:
                    self._stack.clear()
                self._pos += 1
                continue
            if ch == "\\":
                bs_start = idx
                while self._pos < limit and s[self._pos] == "\\":
                    self._pos += 1
                k = self._pos - bs_start
                if (k & 1) == 1 and self._pos < limit:
                    esc_ch = s[self._pos]
                    if esc_ch in ('"', "'"):
                        esc_lvl = _escaped_backslash_level(k)
                        if esc_ch == "'" and _is_english_contraction_at(s, self._pos):
                            self._pos += 1
                            continue
                        if (
                            esc_ch == "'"
                            and not self.is_open("'", _QUOTE_ESCAPED, esc_lvl)
                            and _is_english_plural_possessive_at(s, self._pos)
                        ):
                            self._pos += 1
                            continue
                        self._toggle(esc_ch, _QUOTE_ESCAPED, esc_lvl)
                    self._pos += 1
                continue
            _, _, dl = view.char_info(idx)
            kind = _QUOTE_DECODED if dl > 0 else _QUOTE_RAW
            if ch == "'" and _is_english_contraction_at(s, idx):
                self._pos += 1
                continue
            if (
                ch == "'"
                and not self.is_open("'", kind, dl)
                and _is_english_plural_possessive_at(s, idx)
            ):
                self._pos += 1
                continue
            self._toggle(ch, kind, dl)
            self._pos += 1


def _is_strict_unquoted_challenge_value(s: str, start_idx: int, end_idx: int) -> bool:
    length = end_idx - start_idx
    if length <= 0 or length > _MAX_UNQUOTED_CHALLENGE_VAL_LEN:
        return False
    dots = 0
    for k in range(start_idx, end_idx):
        ch = s[k]
        if ch == ".":
            dots += 1
            if dots >= 2:
                return False
        elif not _is_ascii_alnum(ord(ch)) and ch not in _RFC9110_UNQUOTED_TCHAR_EXTRA:
            return False
    return True


def _is_rfc9110_quoted_challenge_param_at(
    view: _MappedView,
    s: str,
    raw_qt: _QuoteTracker,
    view_qt: _QuoteTracker,
    core_end: int,
) -> bool:
    n = len(s)
    if core_end >= n:
        return False

    ch = s[core_end]
    q = ""
    esc_lvl = 0
    dec_lvl = 0
    val_start = 0

    if ch == "\\":
        bs_end = core_end
        while bs_end < n and s[bs_end] == "\\":
            bs_end += 1
        run_k = bs_end - core_end
        if (run_k & 1) == 1 and bs_end < n and s[bs_end] in ('"', "'"):
            q = s[bs_end]
            esc_lvl = _escaped_backslash_level(run_k)
            val_start = bs_end + 1
        else:
            return False
    elif ch in ('"', "'"):
        q = ch
        _, _, dl_at_end = view.char_info(core_end)
        if dl_at_end > 0:
            dec_lvl = dl_at_end
            val_start = core_end + 1
        else:
            if raw_qt.is_open(q, _QUOTE_RAW, 0) or view_qt.is_open(q, _QUOTE_RAW, 0):
                return False
            val_start = core_end + 1
    else:
        return False

    if esc_lvl > 0 and view_qt.is_open(q, _QUOTE_ESCAPED, esc_lvl):
        return False
    if dec_lvl > 0 and view_qt.is_open(q, _QUOTE_DECODED, dec_lvl):
        return False
    if val_start >= n or s[val_start] in _CHALLENGE_VALUE_BAD_START:
        return False

    scan_limit = min(n, val_start + _MAX_CHALLENGE_VALUE_LEN)
    found_close = -1
    after_close = -1
    p = val_start

    while p < scan_limit:
        c = s[p]
        code = ord(c)
        if code <= 0x1F or code >= 0x7F or c in ("{", "}", "[", "]"):
            return False
        if esc_lvl > 0:
            if c == q:
                return False
            if c == "\\":
                bs_end = p
                while bs_end < n and s[bs_end] == "\\":
                    bs_end += 1
                run_k = bs_end - p
                if bs_end < n and s[bs_end] == q:
                    if (run_k & 1) == 0:
                        return False
                    c_lvl = _escaped_backslash_level(run_k)
                    if c_lvl == esc_lvl:
                        found_close = p
                        after_close = bs_end + 1
                        break
                    if c_lvl < esc_lvl:
                        return False
                    p = bs_end + 1
                    continue
                p = bs_end + (1 if ((run_k & 1) == 1 and bs_end < n) else 0)
                continue
        elif dec_lvl > 0:
            if c == q:
                _, _, p_lvl = view.char_info(p)
                if p_lvl == dec_lvl:
                    found_close = p
                    after_close = p + 1
                    break
                if p_lvl < dec_lvl:
                    return False
        else:
            if c == "\\":
                if p + 1 < n:
                    p += 2
                    continue
                return False
            if c == q and view.char_info(p)[2] == 0:
                found_close = p
                after_close = p + 1
                break
        p += 1

    if found_close <= val_start:
        return False
    if after_close < n and s[after_close] not in _CHALLENGE_AFTER_CLOSE_OK:
        if not ((esc_lvl > 0 or dec_lvl > 0) and s[after_close] == "\\"):
            return False
    return True


def _scan_rejected_challenge_quote_end(s: str, core_end: int) -> int:
    """Return exclusive end index covering a rejected quoted challenge parameter value."""
    n = len(s)
    if core_end >= n:
        return core_end
    ch = s[core_end]
    esc_run = 0
    if ch == "\\":
        bs_end = core_end
        while bs_end < n and s[bs_end] == "\\":
            bs_end += 1
        run_k = bs_end - core_end
        if (run_k & 1) == 1 and bs_end < n and s[bs_end] in ('"', "'"):
            q = s[bs_end]
            esc_run = run_k
            p = bs_end + 1
        else:
            return core_end
    elif ch in ('"', "'"):
        q = ch
        p = core_end + 1
    else:
        return core_end

    val_start = p
    after_close = -1
    while p < n:
        c = s[p]
        if c == "\n" or c == "\r":
            break
        if esc_run > 0:
            if c == q:
                after_close = p + 1
                break
            if c == "\\":
                bs_end = p
                while bs_end < n and s[bs_end] == "\\":
                    bs_end += 1
                run_k = bs_end - p
                if bs_end < n and s[bs_end] == q and (run_k & 1) == 1:
                    if run_k <= esc_run:
                        after_close = bs_end + 1
                        break
                    p = bs_end + 1
                    continue
                p = bs_end + (1 if ((run_k & 1) == 1 and bs_end < n) else 0)
                continue
        else:
            if c == "\\":
                if p + 1 < n and s[p + 1] not in ("\n", "\r"):
                    p += 2
                    continue
                break
            if c == q:
                after_close = p + 1
                break
        p += 1
    if after_close != -1 and after_close < n and s[after_close] not in _CHALLENGE_AFTER_CLOSE_OK:
        tail_p = after_close
        while tail_p < n:
            if _is_credential_body_char(s[tail_p]):
                tail_p += 1
            elif s[tail_p] == "\\":
                esc_end = _consume_escaped_token_unit(s, tail_p, n)
                if esc_end > tail_p:
                    tail_p = esc_end
                else:
                    break
            else:
                break
        if tail_p > after_close:
            return tail_p
    return p if p > val_start else core_end


def _consume_escaped_token_unit(s: str, pos: int, n: int) -> int:
    """Consume an in-token backslash escape unit at ``pos`` if safe, returning new index or ``pos``."""
    if pos + 1 >= n or s[pos] != "\\":
        return pos
    nxt = s[pos + 1]
    if nxt == "/":
        return pos + 2
    if nxt == "\\":
        run_end = pos + 2
        while run_end < n and s[run_end] == "\\":
            run_end += 1
        if run_end < n and s[run_end] in ('"', "'") and ((run_end - pos) & 1) == 1:
            return pos
        return pos + 2
    if nxt in ("x", "X") and _is_n_hex_at(s, pos + 2, 2):
        cp = (_hex_value(s[pos + 2]) << 4) | _hex_value(s[pos + 3])
        if cp >= 0x20 and cp != 0x7F and not (0x80 <= cp <= 0x9F):
            return pos + 4
        return pos
    if nxt in ("u", "U"):
        braced = _parse_braced_unicode(s, pos + 2)
        if braced is not None:
            close_brace, cp = braced
            if cp >= 0x20 and cp != 0x7F and not (0x80 <= cp <= 0x9F):
                return close_brace + 1
            return pos
        if nxt == "U":
            cp8 = _parse_8hex_unicode(s, pos + 2)
            if cp8 is not None and cp8 >= 0x20 and cp8 != 0x7F and not (0x80 <= cp8 <= 0x9F):
                return pos + 10
            return pos
        if _is_n_hex_at(s, pos + 2, 4):
            cp4 = int(s[pos + 2 : pos + 6], 16)
            if cp4 >= 0x20 and cp4 != 0x7F and not (0x80 <= cp4 <= 0x9F):
                return pos + 6
    return pos


def _collect_auth_scheme_spans(
    raw_view: _MappedView,
    view: _MappedView,
    s_low: str,
    out_spans: list[tuple[int, int]],
    *,
    matches: list[tuple[int, int]] | None = None,
) -> None:
    s = view.text
    if (
        " " not in s
        and "+" not in s
        and ":" not in s
        and "\t" not in s
        and "\n" not in s
        and "\r" not in s
        and "\x0b" not in s
        and "\x0c" not in s
    ):
        return
    if matches is None:
        matches = _iter_ascii_ci_spans(s, s_low, _AUTH_NEEDLES, _AUTH_SCHEME_CANDIDATE_RE)
    if not matches:
        return

    n = len(s)
    raw_len = len(raw_view.text)
    raw_is_identity = len(raw_view.root_spans) == 1 and raw_view.root_spans[0][0] == 0
    raw_qt: _QuoteTracker | None = None
    view_qt: _QuoteTracker | None = None
    raw_idx = 0

    cached_run_start = -1
    cached_run_end = -1
    cached_core_end = -1
    cached_run_is_basic = False
    cached_basic_last_bad = -2
    cached_basic_checked_from = -1

    min_pos = 0
    for i, _m_end in matches:
        if i < min_pos:
            continue
        if not _has_left_boundary_view(view, s, i, allow_underscore=False, raw_text=raw_view.text):
            continue
        matched = _match_auth_scheme_at(s, i)
        if matched is None:
            continue
        scheme, scheme_len = matched

        ws_start = i + scheme_len
        ws_end = ws_start
        while ws_end < n and (s[ws_end] in _AUTH_SEPARATORS or s[ws_end] == ":"):
            ws_end += 1
        if ws_end == ws_start or ws_end >= n:
            min_pos = max(ws_end, i + 1)
            continue

        quoted = False
        quote_dl = 0
        if s[ws_end] in ('"', "'"):
            q_ch = s[ws_end]
            _, _, q_dl = view.char_info(ws_end)
            if q_dl == 0:
                quoted = True
                quote_dl = 0
            else:
                if view_qt is None:
                    view_qt = _QuoteTracker(view)
                view_qt.advance_to(ws_end)
                if not view_qt.is_open(q_ch, _QUOTE_DECODED, q_dl):
                    quoted = True
                    quote_dl = q_dl
        inner_start = ws_end + 1 if quoted else ws_end
        if inner_start >= n:
            min_pos = max(ws_end, i + 1)
            continue

        if _is_adjacent_auth_scheme(s, inner_start, n):
            min_pos = inner_start
            continue

        is_basic = scheme == "basic"
        if (
            not quoted
            and cached_run_is_basic == is_basic
            and cached_run_start <= inner_start < cached_run_end
        ):
            tok_end = cached_run_end
            core_end = cached_core_end
        else:
            tok_end = inner_start
            while tok_end < n:
                if quoted and s[tok_end] == s[ws_end]:
                    break
                if s.startswith(REDACTED, tok_end):
                    tok_end += len(REDACTED)
                elif _is_credential_body_char(s[tok_end]):
                    tok_end += 1
                elif s[tok_end] == "\\":
                    esc_end = _consume_escaped_token_unit(s, tok_end, n)
                    if esc_end > tok_end:
                        tok_end = esc_end
                    else:
                        break
                else:
                    break
            core_end = tok_end
            if tok_end == n or not _is_credential_body_char(s[tok_end]):
                while core_end > inner_start and s[core_end - 1] == ".":
                    core_end -= 1
            if not quoted:
                cached_run_start = inner_start
                cached_run_end = tok_end
                cached_core_end = core_end
                cached_run_is_basic = is_basic
                cached_basic_last_bad = -2
                cached_basic_checked_from = core_end

        if core_end > inner_start:
            rejected_quote_end = -1
            if not quoted and scheme in ("basic", "bearer"):
                eq_limit = min(core_end, inner_start + _MAX_CHALLENGE_PARAM_LEN + 1)
                eq_idx = s.find("=", inner_start, eq_limit)
                if (
                    eq_idx > inner_start
                    and not (eq_idx + 1 < n and s[eq_idx + 1] == "=")
                    and s[inner_start:eq_idx].lower() in CHALLENGE_PARAM_NAMES
                ):
                    if eq_idx + 1 < core_end:
                        if _is_strict_unquoted_challenge_value(s, eq_idx + 1, core_end):
                            min_pos = max(ws_end, i + 1)
                            continue
                    elif core_end < n and s[core_end] in ('"', "'", "\\"):
                        if raw_qt is None:
                            raw_qt = _QuoteTracker(raw_view)
                        if view_qt is None:
                            view_qt = _QuoteTracker(view)
                        orig_pos = view.char_info(i)[0]
                        if raw_is_identity:
                            raw_idx = orig_pos if orig_pos < raw_len else raw_len
                        else:
                            while raw_idx < raw_len and raw_view.char_info(raw_idx)[0] < orig_pos:
                                raw_idx += 1
                        raw_qt.advance_to(raw_idx)
                        view_qt.advance_to(i)
                        if _is_rfc9110_quoted_challenge_param_at(view, s, raw_qt, view_qt, core_end):
                            min_pos = max(ws_end, i + 1)
                            continue
                        rejected_quote_end = _scan_rejected_challenge_quote_end(s, core_end)

            redact_end = core_end
            if rejected_quote_end > core_end:
                redact_end = rejected_quote_end
                should_redact = True
            elif is_basic:
                has_bs = "\\" in s[inner_start:core_end]
                has_non_basic = False
                if has_bs:
                    p_scan = inner_start
                    while p_scan < core_end:
                        if _is_basic_token_char(ord(s[p_scan])):
                            p_scan += 1
                        elif s[p_scan] == "\\":
                            esc_end = _consume_escaped_token_unit(s, p_scan, core_end)
                            if esc_end > p_scan:
                                p_scan = esc_end
                            else:
                                has_non_basic = True
                                break
                        else:
                            has_non_basic = True
                            break
                elif not quoted:
                    if cached_basic_last_bad == -2:
                        found_bad = -1
                        for idx in range(core_end - 1, inner_start - 1, -1):
                            if not _is_basic_token_char(ord(s[idx])):
                                found_bad = idx
                                break
                        cached_basic_last_bad = found_bad
                        cached_basic_checked_from = inner_start if found_bad == -1 else found_bad
                    elif cached_basic_last_bad == -1 and inner_start < cached_basic_checked_from:
                        for idx in range(cached_basic_checked_from - 1, inner_start - 1, -1):
                            if not _is_basic_token_char(ord(s[idx])):
                                cached_basic_last_bad = idx
                                break
                        cached_basic_checked_from = inner_start
                    has_non_basic = cached_basic_last_bad >= inner_start
                else:
                    for idx in range(inner_start, core_end):
                        if not _is_basic_token_char(ord(s[idx])):
                            has_non_basic = True
                            break

                if has_non_basic:
                    basic_end = inner_start
                    while basic_end < core_end:
                        if _is_basic_token_char(ord(s[basic_end])):
                            basic_end += 1
                        elif s[basic_end] == "\\":
                            esc_end = _consume_escaped_token_unit(s, basic_end, core_end)
                            if esc_end > basic_end:
                                basic_end = esc_end
                            else:
                                break
                        else:
                            break
                    boundary_ok = False
                    if basic_end > inner_start and basic_end < core_end:
                        stop_ch = s[basic_end]
                        if stop_ch == "%":
                            if _is_valid_percent_at(s, basic_end):
                                pct_byte = (
                                    (_hex_value(s[basic_end + 1]) << 4)
                                    | _hex_value(s[basic_end + 2])
                                )
                                boundary_ok = not _is_basic_token_char(pct_byte)
                        elif not _is_ascii_alnum(ord(stop_ch)):
                            boundary_ok = True
                    if not boundary_ok:
                        min_pos = inner_start if quoted else max(ws_end, i + 1)
                        continue
                    redact_end = basic_end
                should_redact = _looks_like_basic_token(s[inner_start:redact_end])
            elif scheme == "hmac":
                token = s[inner_start:core_end]
                should_redact = (
                    not _is_redacted_placeholder_token(token)
                    and not _is_auth_prose_word(token)
                    and (":" in token or len(token) >= 6)
                )
            else:
                should_redact = _looks_like_bearer_token(s[inner_start:core_end])

            if should_redact:
                out_spans.append((view.char_info(inner_start)[0], view.char_info(redact_end - 1)[1]))
                if (
                    quoted
                    and redact_end == core_end
                    and tok_end < n
                    and s[tok_end] == s[ws_end]
                    and view.char_info(tok_end)[2] == quote_dl
                ):
                    min_pos = tok_end + 1
                else:
                    min_pos = redact_end
                continue

        min_pos = inner_start if quoted else max(ws_end, i + 1)


def _collect_v1_hex_spans(
    view: _MappedView,
    s_low: str,
    out_spans: list[tuple[int, int]],
    *,
    raw_text: str | None = None,
) -> None:
    s = view.text
    n = len(s)
    if n < 19 or ("=" not in s and ":" not in s):
        return
    matches = _iter_ascii_ci_spans(s, s_low, _V1_NEEDLES, _V1_CANDIDATE_RE)
    if not matches:
        return

    min_pos = 0
    for i, _m_end in matches:
        if i < min_pos or i > n - 3:
            continue
        p = i + 2
        if i > 0 and s[i - 1] in ('"', "'") and p < n and s[p] == s[i - 1]:
            p += 1
        while p < n and s[p] in _V1_WHITESPACE:
            p += 1
        if p >= n or s[p] not in ("=", ":"):
            continue
        if not _has_left_boundary_view(view, s, i, allow_underscore=True, raw_text=raw_text):
            continue
        p += 1
        while p < n and s[p] in _V1_WHITESPACE:
            p += 1
        quoted = p < n and s[p] in ('"', "'")
        quote_char = s[p] if quoted else ""
        if quoted:
            p += 1
            while p < n and s[p] in _V1_WHITESPACE:
                p += 1
        hex_start = p
        while p < n and _is_hex_code(ord(s[p])):
            p += 1
        hex_len = p - hex_start
        right_ok = p == n or (quoted and s[p] == quote_char) or not _is_ascii_alnum(ord(s[p]))
        if hex_len >= 64 or (hex_len >= 16 and right_ok):
            out_spans.append((view.char_info(hex_start)[0], view.char_info(p - 1)[1]))
            min_pos = p + 1 if (quoted and p < n and s[p] == quote_char) else p
        else:
            min_pos = hex_start if quoted else max(p, i + 2)


def _collect_credential_prefix_spans(
    view: _MappedView,
    s_low: str,
    out_spans: list[tuple[int, int]],
    *,
    raw_text: str | None = None,
) -> None:
    s = view.text
    n = len(s)
    if n < 5 or "_" not in s:
        return
    if len(s_low) != n:
        matches = [(m.start(), m.end()) for m in _CREDENTIAL_CANDIDATE_RE.finditer(s)]
    else:
        matches = []
        pos = s_low.find("_live_")
        while pos != -1:
            if pos >= 2 and s_low[pos - 2 : pos] in ("pk", "rk", "sk", "rs"):
                matches.append((pos - 2, pos + 6))
            pos = s_low.find("_live_", pos + 1)
        pos = s_low.find("_test_")
        while pos != -1:
            if pos >= 2 and s_low[pos - 2 : pos] in ("pk", "rk", "sk", "rs"):
                matches.append((pos - 2, pos + 6))
            pos = s_low.find("_test_", pos + 1)
        pos = s_low.find("whsec_")
        while pos != -1:
            matches.append((pos, pos + 6))
            pos = s_low.find("whsec_", pos + 1)
        pos = s_low.find("wgt_")
        while pos != -1:
            matches.append((pos, pos + 4))
            pos = s_low.find("wgt_", pos + 1)
        if len(matches) > 1:
            matches.sort()
    if not matches:
        return

    min_pos = 0
    for i, body_start in matches:
        if i < min_pos:
            continue
        if not _has_left_boundary_view(view, s, i, allow_underscore=True, raw_text=raw_text):
            continue
        body_end = body_start
        leading_pct20_len = 0
        while body_end < n:
            ch = s[body_end]
            if ch == "%":
                if _is_valid_percent_at(s, body_end):
                    dec_byte = (_hex_value(s[body_end + 1]) << 4) | _hex_value(s[body_end + 2])
                    if dec_byte == 0x20 and body_end == body_start + leading_pct20_len:
                        leading_pct20_len += 3
                        body_end += 3
                        continue
                    if (
                        dec_byte <= 0x20
                        or dec_byte == 0x7F
                        or (dec_byte < 0x80 and chr(dec_byte) in _CREDENTIAL_DELIMITERS)
                    ):
                        break
                    body_end += 3
                    continue
                body_end += 1
            elif _is_credential_body_char(ch):
                body_end += 1
            elif ch == "\\":
                esc_end = _consume_escaped_token_unit(s, body_end, n)
                if esc_end > body_end:
                    body_end = esc_end
                else:
                    break
            else:
                break

        core_end = body_end
        real_body_start = body_start + leading_pct20_len
        if core_end > real_body_start and (body_end == n or not _is_credential_body_char(s[body_end])):
            trimmed = core_end
            while trimmed > real_body_start and s[trimmed - 1] == ".":
                trimmed -= 1
            if trimmed > real_body_start:
                core_end = trimmed

        if core_end > real_body_start:
            stars_start = core_end
            while stars_start > real_body_start and s[stars_start - 1] == "*":
                stars_start -= 1
            if stars_start == real_body_start:
                min_pos = max(body_end, body_start)
                continue
            out_spans.append((view.char_info(i)[0], view.char_info(core_end - 1)[1]))
        min_pos = max(body_end, body_start)


def _merge_spans(spans: list[tuple[int, int]], text_len: int) -> list[tuple[int, int]]:
    valid = [(s, e) for s, e in spans if 0 <= s < e <= text_len]
    if len(valid) <= 1:
        return valid
    valid.sort(key=lambda item: (item[0], item[1]))
    merged: list[tuple[int, int]] = [valid[0]]
    for start, end in valid[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            if end > last_end:
                merged[-1] = (last_start, end)
        else:
            merged.append((start, end))
    return merged


def _absorb_preceding_ansi_fusion_prefix(text: str, start: int, min_start: int = 0) -> int:
    """Absorb preceding bare ESC, nF ESC, or incomplete CSI (arbitrary param length) before ``[REDACTED]``."""
    st = start
    while st > min_start:
        prev = text[st - 1]
        if prev == "\x1b" or prev == "\x9b":
            st -= 1
            continue
        if prev == "[" and st - 2 >= min_start and text[st - 2] == "\x1b":
            st -= 2
            continue
        j = st
        inter_limit = max(min_start, st - _MAX_ESC_NF_INTERMEDIATES)
        while j > inter_limit and 0x20 <= ord(text[j - 1]) <= 0x2F:
            j -= 1
        if j < st and j > min_start and text[j - 1] == "\x1b":
            st = j - 1
            continue
        p = j
        while p > min_start and 0x30 <= ord(text[p - 1]) <= 0x3F:
            p -= 1
        if p < st:
            if p > min_start and text[p - 1] == "\x9b":
                st = p - 1
                continue
            if p - 2 >= min_start and text[p - 1] == "[" and text[p - 2] == "\x1b":
                st = p - 2
                continue
        break
    return st


def _apply_spans(text: str, spans: list[tuple[int, int]]) -> str:
    merged = _merge_spans(spans, len(text))
    if not merged:
        return text

    extended: list[tuple[int, int]] = []
    prev_end = 0
    for start, end in merged:
        st = _absorb_preceding_ansi_fusion_prefix(text, start, prev_end)
        extended.append((st, end))
        prev_end = end
    merged = _merge_spans(extended, len(text))

    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            parts.append(text[cursor:start])
        parts.append(REDACTED)
        cursor = end
    if cursor < len(text):
        parts.append(text[cursor:])
    return "".join(parts)


def _has_full_credential_prefix_fast(s_low: str) -> bool:
    return "_" in s_low and (
        "_live_" in s_low
        or "_test_" in s_low
        or "whsec_" in s_low
        or "wgt_" in s_low
    )


def _has_builtin_candidate_fast(s_low: str) -> bool:
    if (
        "bearer" in s_low
        or "basic" in s_low
        or "token" in s_low
        or "hmac-sha256" in s_low
        or "v1" in s_low
    ):
        return True
    return _has_full_credential_prefix_fast(s_low)


class _PrefixViewProxy:
    """Zero-copy prefix proxy over a ``_MappedView`` for skipping already-scanned untouched tails."""

    __slots__ = ("text", "decode_passes", "root_spans", "_base")

    def __init__(self, base: _MappedView, prefix_text: str) -> None:
        self._base = base
        self.text = prefix_text
        self.decode_passes = base.decode_passes
        self.root_spans = base.root_spans

    def char_info(self, idx: int) -> tuple[int, int, int]:
        return self._base.char_info(idx)


def _compute_untouched_tail_scan_limit(raw_view: _MappedView, view: _MappedView) -> int:
    """Return a sound prefix length of ``view.text`` sufficient for built-in scanning.

    When ``view`` ends with a large 1:1 untouched identity tail of ``raw_view`` (already
    scanned in ``views[0]``) and neither the raw nor transformed prefix contains quotes or
    backslashes, no built-in secret starting before the tail can cross 2 (or 3) complete
    space-delimited tokens into the untouched tail, and any match starting inside the tail
    is already found by scanning ``raw_view``.
    """
    s = view.text
    n = len(s)
    if n <= 4096 or view.has_short_last_slice(2048):
        return n
    if not view.root_spans:
        return n
    last_seg = view.root_spans[-1]
    raw_s = raw_view.text
    raw_len = len(raw_s)
    if last_seg[0] != 0 or last_seg[2] != raw_len:
        return n
    orig_start = last_seg[1]
    tail_len = raw_len - orig_start
    if orig_start <= 0 or tail_len <= 2048:
        return n
    tail_v_start = n - tail_len
    if tail_v_start <= 0 or tail_v_start > 2048 or orig_start > 2048:
        return n
    v_head = s[:tail_v_start]
    if '"' in v_head or "'" in v_head or v_head.endswith("\\"):
        return n
    r_head = raw_s[:orig_start]
    if '"' in r_head or "'" in r_head or r_head.endswith("\\"):
        return n

    need_tokens = 2 if s[tail_v_start] == " " else 3
    win_end = tail_v_start + 512
    if win_end > n:
        win_end = n
    p = tail_v_start
    tokens = 0
    while p < win_end:
        while p < win_end and s[p] == " ":
            p += 1
        if p >= win_end:
            return n
        sp = s.find(" ", p, win_end)
        if sp == -1:
            return n
        tok = s[p:sp]
        if "\\" in tok:
            return n
        if '"' in tok or "'" in tok:
            # Handle quoted challenge tokens containing spaces without losing quote balance.
            in_q = ""
            qpos = p
            while qpos < win_end:
                ch = s[qpos]
                if ch == "\\":
                    return n
                if in_q:
                    if ch == in_q:
                        in_q = ""
                else:
                    if ch == " ":
                        break
                    if ch in ('"', "'"):
                        in_q = ch
                qpos += 1
            if in_q or qpos >= win_end or s[qpos] != " ":
                return n
            sp = qpos
        tokens += 1
        p = sp + 1
        if tokens >= need_tokens:
            return p
    return n


def _collect_all_spans_across_views(
    views: list[_MappedView],
    explicit_matcher: _AhoCorasickMatcher | None,
) -> list[tuple[int, int]]:
    if not views:
        return []
    raw_view = views[0]
    spans: list[tuple[int, int]] = []
    for idx, view in enumerate(views):
        if explicit_matcher is not None:
            explicit_matcher.collect_spans(view, spans)
        scan_view: _MappedView | _PrefixViewProxy = view
        if idx > 0:
            limit = _compute_untouched_tail_scan_limit(raw_view, view)
            if limit < len(view.text):
                scan_view = _PrefixViewProxy(view, view.text[:limit])
        s = scan_view.text
        s_low = s.lower()
        if (
            " " in s
            or "+" in s
            or ":" in s
            or "\t" in s
            or "\n" in s
            or "\r" in s
            or "\x0b" in s
            or "\x0c" in s
        ):
            auth_matches = _iter_ascii_ci_spans(s, s_low, _AUTH_NEEDLES, _AUTH_SCHEME_CANDIDATE_RE)
            if auth_matches:
                _collect_auth_scheme_spans(raw_view, scan_view, s_low, spans, matches=auth_matches)  # type: ignore[arg-type]
        if ("=" in s or ":" in s) and "v1" in s_low:
            _collect_v1_hex_spans(scan_view, s_low, spans, raw_text=raw_view.text)  # type: ignore[arg-type]
        if "_" in s:
            _collect_credential_prefix_spans(scan_view, s_low, spans, raw_text=raw_view.text)  # type: ignore[arg-type]
    return spans


def _redact_explicit_secrets_only(text: str, control_secrets: Sequence[str]) -> str:
    if not text or not control_secrets:
        return text
    expanded = _expand_explicit_secrets(control_secrets)
    if not expanded:
        return text
    matcher = _AhoCorasickMatcher(expanded)
    views, exceeded = _build_mapped_views(
        text,
        include_control_views=True,
        only_builtin=False,
        explicit_matcher=matcher,
    )
    if exceeded:
        return REDACTED
    spans: list[tuple[int, int]] = []
    for view in views:
        matcher.collect_spans(view, spans)
    if not spans:
        return text
    return _apply_spans(text, spans)


def redact_secrets(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Redact Paymos credentials, auth schemes, webhook ``v1=`` signatures, and explicit secrets in O(N)."""
    if not isinstance(text, str) or not text:
        return ""

    expanded = _expand_explicit_secrets(secrets)
    if not expanded:
        if not _BUILTIN_TRIGGER_RE.search(text):
            return text
        if not _CTRL_OR_ESCAPE_RE.search(text) and not _has_builtin_candidate_fast(text.lower()):
            return text

    matcher = _AhoCorasickMatcher(expanded) if expanded else None
    only_builtin = matcher is None
    shared_region_cache: list[tuple[str, str, int, str | None, list[tuple[str, list[tuple[int, int]], bool, bool]]]] = []

    views, exceeded = _build_mapped_views(
        text,
        include_control_views=True,
        only_builtin=only_builtin,
        explicit_matcher=matcher,
        region_cache=shared_region_cache,
    )
    if exceeded:
        return REDACTED

    spans = _collect_all_spans_across_views(views, matcher)
    if not spans:
        return text

    result = _apply_spans(text, spans)

    check_views, check_exceeded = _build_mapped_views(
        result,
        include_control_views=True,
        only_builtin=only_builtin,
        explicit_matcher=matcher,
        region_cache=shared_region_cache,
    )
    if check_exceeded:
        return REDACTED
    if _collect_all_spans_across_views(check_views, matcher):
        return REDACTED
    return result


def sanitize_for_display(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Redact all secrets and strip ANSI/control characters for safe display and logging."""
    if not isinstance(text, str) or not text:
        return ""
    work = text
    control_bearing = [
        s
        for s in secrets
        if isinstance(s, str) and s and (contains_control_char(s) or contains_lone_surrogate(s))
    ]
    if control_bearing:
        work = _redact_explicit_secrets_only(work, control_bearing)
    work = redact_secrets(work, secrets)
    scrubbed = scrub_control_chars(work)
    return redact_secrets(scrubbed, secrets).strip()


def redact_and_truncate(
    text: str | None,
    max_length: int,
    secrets: Sequence[str] = (),
    *,
    ellipsis: str = "...",
) -> str:
    """Sanitize ``text`` for display and safely truncate to ``<= max_length`` characters."""
    if isinstance(max_length, bool) or not isinstance(max_length, int) or max_length < 0:
        raise ValueError("max_length must be a non-negative integer.")
    if not isinstance(text, str) or not text or max_length == 0:
        return ""

    sanitized = sanitize_for_display(text, secrets)
    if len(sanitized) <= max_length:
        return sanitized

    safe_ellipsis = sanitize_for_display(ellipsis, secrets)
    if len(safe_ellipsis) > max_length:
        safe_ellipsis = ""
    cut = max_length - len(safe_ellipsis)

    marker_len = len(REDACTED)
    search_pos = 0
    while True:
        found = sanitized.find(REDACTED, search_pos)
        if found < 0 or found >= cut:
            break
        if found < cut < found + marker_len:
            cut = found
            break
        search_pos = found + marker_len

    if safe_ellipsis:
        while cut > 0 and sanitized[cut - 1] == " ":
            cut -= 1

    out = sanitized[:cut] + safe_ellipsis
    if contains_control_char(out) or redact_secrets(out, secrets) != out:
        return REDACTED if max_length >= len(REDACTED) else ""
    return out
