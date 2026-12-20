"""Wave 52 hardened O(N) redactor tests: TokenLead, JSON-escaped quoted auth, stopwords, mask_key, MAX_DERIVED_VIEW_CHARS, and 26 KB / 100 KB / 1 MB benchmarks."""

from __future__ import annotations

import time
import tracemalloc

import pytest

from payments_paymos import (
    MAX_DERIVED_VIEW_CHARS,
    REDACTED,
    mask_key,
    redact_secrets,
    sanitize_for_display,
)
import payments_paymos.redactor as redactor_mod


def test_mask_key_returns_four_stars_for_unknown_prefixes() -> None:
    assert mask_key("pk_test_demo1") == "pk_test_****"
    assert mask_key("sk_live_demo1") == "sk_live_****"
    assert mask_key("whsec_demo1") == "whsec_****"
    assert mask_key("unknown_secret_value") == "****"
    assert mask_key("abcd1234") == "****"
    assert mask_key("") == "(not configured)"
    assert mask_key(None) == "(not configured)"
    assert mask_key("pk_test_\x00bad") == "(invalid)"


def test_exceeds_stopword_and_benign_prose_preserved() -> None:
    # "exceeds" is in _AUTH_PROSE_STOPWORDS so legitimate prose is not falsely redacted.
    msg = "JSON numeric token exceeds maximum allowed length."
    assert redact_secrets(msg) == msg
    assert redact_secrets("Basic authentication header missing.") == "Basic authentication header missing."
    assert redact_secrets("Bearer token expired") == "Bearer token expired"
    assert redact_secrets('WWW-Authenticate: Basic realm="Paymos", Bearer error="invalid_token"') == (
        'WWW-Authenticate: Basic realm="Paymos", Bearer error="invalid_token"'
    )
    # Multi-byte Unicode preserved cleanly.
    uni = "Übung Straße Привет 支付"
    assert sanitize_for_display(uni) == uni


def test_token_lead_and_json_escaped_quoted_auth_redaction() -> None:
    # CSI / nF ESC eating first char of token/credential caught by O(N) TokenLead!
    evasions = [
        "\x1b[sk_test_demo99",
        "\x1b[pk_live_demo99",
        "\x1b[whsec_demo99",
        "\x1b[Bearer secretTok99",
        "\x1b s" + "k_test_demo99",
        "\x1b[w\x1b[sk\u0090x\u009c_\x1b[mtest_SE\u0090y\u009c99",
        # JSON-escaped quoted auth header
        '{"hdr":"' + "Auth" + 'orization: Bearer \\"mySecretTok99\\""}',
        '{"hdr":"' + "Auth" + 'orization: Basic \\"dXNlcjpwYXNz\\""}',
        # VT100 2-byte ESC split
        "v\x1b7\x1b1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
        # Deep 7-pass evasion -> fail-closed [REDACTED]
        "%25252525252573k_test_demo99",
    ]
    for payload in evasions:
        out = redact_secrets(payload)
        assert REDACTED in out
        for leaked in ("demo99", "secretTok99", "mySecretTok99", "dXNlcjpwYXNz", "8f62822925c2d12af1b822"):
            assert leaked not in out, f"Leaked {leaked!r} in {out!r} for payload {payload!r}"


def test_max_derived_view_chars_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    assert MAX_DERIVED_VIEW_CHARS >= 1_000_000
    monkeypatch.setattr(redactor_mod, "MAX_DERIVED_VIEW_CHARS", 128)
    payload = "\x1b[31m" + ("a" * 200) + " Bearer tok12345"
    assert redact_secrets(payload) == REDACTED


def test_wave52_redactor_26kb_100kb_1mb_benchmarks() -> None:
    all_5_plus_vt = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1"
    all_5_plus_vt_6pct = all_5_plus_vt + "%252525252561"

    # Benchmark 1: 100 KB explicit hit (< 200 ms, < 40 MB peak RAM)
    b1_payload = all_5_plus_vt_6pct + "\x1b[a Bearer Basic v1 pk_" + ("x" * 100_000) + " myexplicitsec99"
    t0 = time.perf_counter()
    b1_out = redact_secrets(b1_payload, ("myexplicitsec99",))
    b1_ms = (time.perf_counter() - t0) * 1000.0
    assert "myexplicitsec99" not in b1_out and REDACTED in b1_out
    assert b1_ms < 200.0, f"B1 latency {b1_ms:.2f}ms >= 200ms"

    tracemalloc.start()
    _ = redact_secrets(b1_payload, ("myexplicitsec99",))
    _, b1_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert b1_peak < 40 * 1024 * 1024, f"B1 peak RAM {b1_peak / 1e6:.2f}MB >= 40MB"

    # Benchmark 2: 26 KB \x1bM + active secret (< 100 ms)
    b2_payload = all_5_plus_vt_6pct + "\x1bM Bearer Basic v1 pk_" + ("x" * 26_000) + " sk_test_demo99"
    t0 = time.perf_counter()
    b2_out = redact_secrets(b2_payload)
    b2_ms = (time.perf_counter() - t0) * 1000.0
    assert "sk_test_demo99" not in b2_out and REDACTED in b2_out
    assert b2_ms < 100.0, f"B2 latency {b2_ms:.2f}ms >= 100ms"

    # Benchmark 3: 26 KB Basic mode + active secret (< 100 ms)
    b3_payload = all_5_plus_vt_6pct + " Basic mode " + ("x" * 26_000) + " sk_test_demo99"
    t0 = time.perf_counter()
    b3_out = redact_secrets(b3_payload)
    b3_ms = (time.perf_counter() - t0) * 1000.0
    assert "sk_test_demo99" not in b3_out and REDACTED in b3_out
    assert b3_ms < 100.0, f"B3 latency {b3_ms:.2f}ms >= 100ms"

    # Benchmark 4: 27.2 KB "%252525252520" + (all_5_plus_vt * 800) (< 100 ms)
    b4_payload = "%252525252520" + (all_5_plus_vt * 800)
    t0 = time.perf_counter()
    b4_out = redact_secrets(b4_payload)
    b4_ms = (time.perf_counter() - t0) * 1000.0
    assert b4_out == b4_payload
    assert b4_ms < 100.0, f"B4 latency {b4_ms:.2f}ms >= 100ms"

    # Benchmark 5: 26 KB WWW-Authenticate benign (< 100 ms, unredacted)
    b5_payload = (
        all_5_plus_vt_6pct
        + ' WWW-Authenticate: Basic realm="Paymos", Bearer error="invalid_token" '
        + ("x" * 26_000)
    )
    t0 = time.perf_counter()
    b5_out = redact_secrets(b5_payload)
    b5_ms = (time.perf_counter() - t0) * 1000.0
    assert b5_out == b5_payload
    assert b5_ms < 100.0, f"B5 latency {b5_ms:.2f}ms >= 100ms"

    # Benchmark 6: 1 MB decoy flood (< 250 ms, fail-closed)
    b6_payload = all_5_plus_vt_6pct + " Bearer Basic v1 pk_" + ("x" * 1_000_000)
    t0 = time.perf_counter()
    b6_out = redact_secrets(b6_payload)
    b6_ms = (time.perf_counter() - t0) * 1000.0
    assert b6_out == REDACTED
    assert b6_ms < 250.0, f"B6 latency {b6_ms:.2f}ms >= 250ms"


def test_audit_h1_csi_bypasses_and_c1_variants_with_zero_false_positives() -> None:
    """[H-1] Non-SGR CSI ident, aborted CSI, long-param/intermediate CSI, and C1 0x9B variants."""
    pocs: list[tuple[str, tuple[str, ...], str]] = [
        ("sk_\x1b[t\x1b[mest_SECRET99", (), "SECRET99"),
        ("\x1b[s\x1b[k\x1b[m_test_SECRET99", (), "SECRET99"),
        ("Bea\x1b[r\x1b[mer SECRETTOKEN99", (), "SECRETTOKEN99"),
        ("my\x1b[s\x1b[mecret123", ("mysecret123",), "ecret123"),
        ("v1=012345678\x1b[0123456789abcdef", (), "abcdef"),
        ("v1=012345678\x1b[0123456789a\x1b[Kbcdef", (), "bcdef"),
        ("v1=\x1b[0123456789012345", (), "0123456789012345"),
        ("sk_test_\x1b[0123456789012345", (), "0123456789012345"),
        ("Bearer \x1b[1234567890123456", (), "1234567890123456"),
        ('\x1b["v1"\x1b[m:0123456789abcdef', (), "0123456789abcdef"),
        # C1 \x9b variants
        ("sk_\x9bt\x9bmest_SECRET99", (), "SECRET99"),
        ("\x9bs\x9bk\x9bm_test_SECRET99", (), "SECRET99"),
        ("Bea\x9br\x9bmer SECRETTOKEN99", (), "SECRETTOKEN99"),
        ("my\x9bs\x9bmecret123", ("mysecret123",), "ecret123"),
        ("v1=012345678\x9b0123456789abcdef", (), "abcdef"),
        ("v1=012345678\x9b0123456789a\x9bKbcdef", (), "bcdef"),
        ("v1=\x9b0123456789012345", (), "0123456789012345"),
        ("sk_test_\x9b0123456789012345", (), "0123456789012345"),
        ("Bearer \x9b1234567890123456", (), "1234567890123456"),
        ('\x9b"v1"\x9bm:0123456789abcdef', (), "0123456789abcdef"),
        # Non-ident final CSI
        ("v1=\x1b[0123456789012345~", (), "0123456789012345"),
        ("sk_test_\x1b[0123456789~", (), "0123456789"),
    ]
    for payload, explicit, leaked in pocs:
        out = redact_secrets(payload, explicit)
        assert REDACTED in out and leaked not in out, f"H-1 leak {leaked!r} in {out!r} for {payload!r}"

    # Zero false positives on benign SGR and WWW-Authenticate inputs
    colored_out = redact_secrets("\x1b[31msk_test_SECRET99\x1b[0m done")
    assert "SECRET99" not in colored_out and REDACTED in colored_out and "done" in colored_out
    assert redact_secrets("\x1b[31mHello World\x1b[0m") == "\x1b[31mHello World\x1b[0m"
    assert redact_secrets("v1=0123456789abcde\x1b[0m") == "v1=0123456789abcde\x1b[0m"
    assert redact_secrets('WWW-Authenticate: Basic realm="Paymos"') == 'WWW-Authenticate: Basic realm="Paymos"'


def test_audit_h2_quote_splice_after_challenge_params_and_m3_basic_escaped_units() -> None:
    """[H-2] Quote-splice after Basic/Bearer challenge params & [M-3] Basic escaped unit symmetry."""
    for payload in [
        '"unclosed\x1b]0;"\x07 Basic realm="SECRET99"',
        '"unclosed\x1b]0;"\x07 Bearer error="SECRET99"',
        '\\"unclosed\x1b]0;\\"\x07 Basic realm=\\"SECRET99\\"',
    ]:
        out = redact_secrets(payload)
        assert REDACTED in out and "SECRET99" not in out, f"H-2 leak in {out!r}"

    # Valid RFC 9110 WWW-Authenticate remains unredacted.
    valid = 'WWW-Authenticate: Basic realm="Paymos", Bearer error="invalid_token"'
    assert redact_secrets(valid) == valid

    # [M-3] Basic escaped unit symmetry
    m3_payload = r'\\x42asic\x1b[31m AB\\\\x20dXNlcjpwYXNz'
    m3_out = redact_secrets(m3_payload)
    assert REDACTED in m3_out and "dXNlcjpwYXNz" not in m3_out


def test_audit_h3_p11b_and_single_csi_vt_flood_benchmarks_and_soundness() -> None:
    """[H-3] p11b (< 100 ms) and single unit_csi_vt*800 (< 60 ms) + sound selective-unwrap check."""
    unit_csi_vt = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1\x1b[a"
    single = (unit_csi_vt * 800) + "\x1bM Bearer Basic v1 pk_ sk_test_demo99"
    p11b = "%252525252561" + single

    t0 = time.perf_counter()
    out_single = redact_secrets(single)
    single_ms = (time.perf_counter() - t0) * 1000.0
    assert "sk_test_demo99" not in out_single and REDACTED in out_single
    assert single_ms < 60.0, f"single unit_csi_vt*800 latency {single_ms:.2f}ms >= 60ms"

    t0 = time.perf_counter()
    out_p11b = redact_secrets(p11b)
    p11b_ms = (time.perf_counter() - t0) * 1000.0
    assert "sk_test_demo99" not in out_p11b and REDACTED in out_p11b
    assert p11b_ms < 100.0, f"p11b latency {p11b_ms:.2f}ms >= 100ms"

    # Soundness check: percent-encoded prefix decoding into credential prefix before DCS-hidden body
    sound_p = "%73%6b%5f%74%65%73%74%5f" + ("\x1b]0;decoy\x07\x1bPb\x1b\\" * 20) + " ok"
    sound_out = redact_secrets(sound_p)
    assert REDACTED in sound_out and "bbbbbbbbbbbbbbbbbbbb" not in sound_out
    assert "SECRET99" not in redact_secrets("sk_liv\x1b_e\x1b\\_SECRET99")
    assert "123456" not in redact_secrets("\x1b_sk_test_\x1b\\\x1b]0;DECOY\x07\x1b_123456\x1b\\")


def test_audit_r2_h1_v1_pruning_across_all_control_string_kinds_and_osc_ps() -> None:
    """[R2-H-1] Isolated-block pruning must NOT leak v1 signatures across any of the 5 control-string kinds."""
    pocs = [
        "v\x1bP1\x1b\\ =0123456789abcdef0123456789abcdef",
        "v\x1b]0;1\x07 :0123456789abcdef0123456789abcdef",
        "v\x1b]1\x07 :0123456789abcdef0123456789abcdef",
        "v\x9d0;1\x07 :0123456789abcdef0123456789abcdef",
        "v\x1b]8;;1\x07 :0123456789abcdef0123456789abcdef",
        "v\x1b]52;c;1\x07 :0123456789abcdef0123456789abcdef",
        "v\x1bP1\x1b\\\t=0123456789abcdef0123456789abcdef",
        "v\x1b^1\x1b\\ =0123456789abcdef0123456789abcdef",
        "v\x1bX1\x1b\\ =0123456789abcdef0123456789abcdef",
        "v\x1b_1\x1b\\ =0123456789abcdef0123456789abcdef",
        "%76\x1bP1\x1b\\ =0123456789abcdef0123456789abcdef",
        "%76\x1b]0;1\x07 :0123456789abcdef0123456789abcdef",
        "%252525252576\x1bP1\x1b\\ =0123456789abcdef0123456789abcdef",
        "v\x1bP1\x1b\\" + (" " * 350) + "=0123456789abcdef0123456789abcdef",
        "v\x1b]0;1\x07" + (" " * 600) + ":0123456789abcdef0123456789abcdef",
        "v\x1bP1" + (" " * 140) + "\x1b\\ " + (" " * 400) + "%3d0123456789abcdef0123456789abcdef",
    ]
    for payload in pocs:
        out = redact_secrets(payload)
        assert REDACTED in out and "0123456789abcdef" not in out, f"R2-H-1 leak: {out!r}"

    # Zero FP on benign OSC window title
    benign_osc = "\x1b]0;Paymos Dashboard\x07Ready"
    assert redact_secrets(benign_osc) == benign_osc


def test_audit_r2_h2_local_cache_reuse_seam_bypasses() -> None:
    """[R2-H-2] local_cache reuse seam must preserve arbitrary \\u{000...} tails & mid-escape tails >= 256 bytes."""
    pocs = [
        "%5cu{" + ("0" * 20) + ("\x1b[31m" * 200) + "73}k_test_SECRET99",
        "%5cU{" + ("0" * 20) + ("\x1b[31m" * 200) + "73}k_test_SECRET99",
        "%5cu{" + ("0" * 20) + "7" + ("\x1b[31m" * 200) + "3}k_test_SECRET99",
        "%5cU0000007" + ("\x1b[31m" * 200) + "3k_test_SECRET99",
        "X\x1bP" + ("a" * 300) + "%\x1b\\" + "%37%33k_test_SECRET99",
        "X\x1bP" + ("a" * 300) + "\\\x1b\\" + "%78%37%33k_test_SECRET99",
        "X\x1bP" + ("a" * 600) + "%\x1b\\" + "%37%33k_test_SECRET99",
    ]
    for payload in pocs:
        out = redact_secrets(payload)
        assert REDACTED in out and "SECRET99" not in out, f"R2-H-2 leak: {out!r}"

    # Zero FP: ordinary word boundary with encoded letter stays untouched
    assert redact_secrets("ta%73k_live_1") == "ta%73k_live_1"


def test_audit_r2_h3_csi_standard_cursor_erase_combos_and_benchmarks() -> None:
    """[R2-H-3] CSI + standard non-SGR erase/cursor combos (7-bit & C1), zero FPs, and < 50ms 11d1/11d2/11d3 benchmarks."""
    pocs: list[tuple[str, str]] = [
        ("\x1b[s\x1b[k\x1b[K_test_SECRET99", "SECRET99"),
        ("sk_\x1b[t\x1b[Kest_SECRET99", "SECRET99"),
        ("sk_\x1b[t\x1b[Hest_SECRET99", "SECRET99"),
        ("sk_\x1b[t\x1b[2Jest_SECRET99", "SECRET99"),
        ("sk_\x1b[t\x1b[1Aest_SECRET99", "SECRET99"),
        ("sk_\x1b[t\x1b[Aest_SECRET99", "SECRET99"),
        ("sk_\x1b[t\x1b[?25hest_SECRET99", "SECRET99"),
        ("sk_\x1b[t\x1b[10;20fest_SECRET99", "SECRET99"),
        ("Bea\x1b[r\x1b[Ker SECRETTOKEN99", "SECRETTOKEN99"),
        ("\x1b[v\x1b[1\x1b[K=0123456789abcdef", "0123456789abcdef"),
        ("\x9bs\x9bk\x9bK_test_SECRET99", "SECRET99"),
        ("sk_\x1b[l\x1b[Kive_SECRET99", "SECRET99"),
        ("\x1b[B\x1b[e\x1b[Karer SECRETTOKEN99", "SECRETTOKEN99"),
        ("\x1b[H\x1b[M\x1b[KAC-SHA256 key:SIG123456", "SIG123456"),
        ("HMAC-SH\x1b[A\x1b[B256 key:SIG123456", "SIG123456"),
        ("\x1b[B\x1b[a\x1b[s\x1b[i\x1b[c\x1b[K dXNlcjpwYXNz", "dXNlcjpwYXNz"),
    ]
    for payload, leaked in pocs:
        out = redact_secrets(payload)
        assert REDACTED in out and leaked not in out, f"R2-H-3 leak {leaked!r} in {out!r} for {payload!r}"

    # Zero FPs on benign terminal sequences & short hex before standard CSI
    for benign in [
        "\x1b[31mHello World\x1b[0m",
        "v1=0123456789abcde\x1b[0m",
        "v1=0123456789abcde\x1b[?25h",
        "v1=0123456789abcde\x1b[K",
        'WWW-Authenticate: Basic realm="Paymos"',
    ]:
        assert redact_secrets(benign) == benign, f"R2-H-3 FP on {benign!r}"

    colored = redact_secrets("\x1b[31msk_test_SECRET99\x1b[0m done")
    assert colored == "\x1b[31m[REDACTED]\x1b[0m done"

    # Erase/cursor CSI flood benchmarks (< 50 ms each)
    for label, unit in [
        ("11d1", "\x1b[K\x1b[a"),
        ("11d2", "\x1b[H\x1b[a"),
        ("11d3", "\x1b[?25h\x1b[a"),
    ]:
        payload = (unit * 800) + " Bearer Basic v1 pk_ sk_test_demo99"
        t0 = time.perf_counter()
        out = redact_secrets(payload)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        assert "sk_test_demo99" not in out and REDACTED in out
        assert dt_ms < 50.0, f"{label} latency {dt_ms:.2f}ms >= 50ms"


def test_audit_r2_h4_rejected_challenge_quote_trailing_secret() -> None:
    """[R2-H-4] Contiguous trailing secret after closing quote of Basic/Bearer challenge param must redact."""
    pocs: list[tuple[str, str]] = [
        ('Basic realm="foo"SECRET99', "SECRET99"),
        ('Basic realm="foo"\x1b[31mbar', "bar"),
        ('Basic realm=""SECRET99', "SECRET99"),
        ('Bearer error="foo"SECRET99', "SECRET99"),
        ("Basic realm='foo'SECRET99", "SECRET99"),
        (r'Basic realm=\"foo\"SECRET99', "SECRET99"),
        (r'Basic realm="foo"\x41SECRET99', "SECRET99"),
    ]
    for payload, leaked in pocs:
        out = redact_secrets(payload)
        assert REDACTED in out and leaked not in out, f"R2-H-4 leak {leaked!r} in {out!r}"

    # Valid RFC 9110 WWW-Authenticate remains untouched
    valid_multi = 'WWW-Authenticate: Basic realm="Paymos", charset="UTF-8"'
    assert redact_secrets(valid_multi) == valid_multi


def test_audit_r3_m1_quoted_v1_leading_whitespace() -> None:
    """[R3-M-1] Quoted v1 webhook signatures with leading whitespace inside quotes must redact cleanly."""
    samples = [
        'v1= "   0123456789abcdef"',
        '{"v1":"   0123456789abcdef"}',
        "v1= '   0123456789abcdef'",
        '{"v1":"\t\n 0123456789abcdef   "}',
    ]
    for sample in samples:
        red = redact_secrets(sample)
        assert REDACTED in red and "0123456789abcdef" not in red, f"redact_secrets leak: {red!r}"
        disp = sanitize_for_display(sample)
        assert REDACTED in disp and "0123456789abcdef" not in disp, f"sanitize_for_display leak: {disp!r}"

    # Zero FP: fewer than 16 hex chars inside quotes remains unredacted
    benign_short = '{"v1":"   0123456789abcde"}'
    assert redact_secrets(benign_short) == benign_short
