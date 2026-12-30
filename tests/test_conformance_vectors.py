"""Pinned 20/20 Paymos SDK conformance vector verification against ``tests/fixtures/contract.json``."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from payments_paymos import (
    API_BASE_URL,
    USER_AGENT,
    canonicalize_query,
    parse_problem_details,
    parse_webhook_event,
    sha256_body_hash,
    sign_request,
    verify_webhook_signature,
)

CONTRACT_PATH = Path(__file__).parent / "fixtures" / "contract.json"
EXPECTED_CONTRACT_SHA256 = "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975"


def _load_contract() -> dict[str, Any]:
    raw_bytes = CONTRACT_PATH.read_bytes().replace(b"\r\n", b"\n")
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    assert actual_sha == EXPECTED_CONTRACT_SHA256, (
        f"contract.json SHA-256 mismatch: {actual_sha} != {EXPECTED_CONTRACT_SHA256}"
    )
    return json.loads(raw_bytes.decode("utf-8"))


def _nested_get(data: dict[str, Any], path: list[str]) -> Any:
    cur: Any = data
    for key in path:
        assert isinstance(cur, dict), f"Expected dict at {key!r}"
        cur = cur[key]
    return cur


def test_contract_metadata_and_user_agent() -> None:
    contract = _load_contract()
    assert contract["schema"] == 1
    assert contract["base_url"] == API_BASE_URL == "https://api.paymos.io"
    assert USER_AGENT.startswith(contract["user_agent_prefix"])


def test_all_20_conformance_vectors() -> None:
    contract = _load_contract()
    vectors = contract["vectors"]
    verified_count = 0

    # 1. post_signing
    post_vec = vectors["post_signing"]
    assert sha256_body_hash(post_vec["body"]) == post_vec["body_sha256"]
    signed_post = sign_request(
        api_key=post_vec["api_key"],
        api_secret=post_vec["api_secret"],
        timestamp=post_vec["timestamp"],
        method=post_vec["method"],
        path=post_vec["path"],
        query=post_vec["query"],
        body=post_vec["body"],
    )
    assert signed_post.signature == post_vec["signature"]
    assert signed_post.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed_post.authorization == post_vec["authorization"]
    assert signed_post.headers["Authorization"] == post_vec["authorization"]
    assert signed_post.headers["X-Request-Timestamp"] == post_vec["timestamp"]
    verified_count += 1

    # 2. post_empty_body_signing
    empty_vec = vectors["post_empty_body_signing"]
    assert sha256_body_hash(empty_vec["body"]) == ""
    assert sha256_body_hash(None) == ""
    signed_empty = sign_request(
        api_key=empty_vec["api_key"],
        api_secret=empty_vec["api_secret"],
        timestamp=empty_vec["timestamp"],
        method=empty_vec["method"],
        path=empty_vec["path"],
        query=empty_vec["query"],
        body=empty_vec["body"],
    )
    assert signed_empty.body_hash == ""
    assert signed_empty.signature == empty_vec["signature"]
    assert signed_empty.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed_empty.authorization == empty_vec["authorization"]
    verified_count += 1

    # 3. get_query_signing
    get_vec = vectors["get_query_signing"]
    canon_query = canonicalize_query(
        {
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
        }
    )
    assert canon_query == get_vec["query"]
    signed_get = sign_request(
        api_key=get_vec["api_key"],
        api_secret=get_vec["api_secret"],
        timestamp=get_vec["timestamp"],
        method=get_vec["method"],
        path=get_vec["path"],
        query=get_vec["query"],
        body=get_vec["body"],
    )
    assert signed_get.signature == get_vec["signature"]
    assert signed_get.signature == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
    verified_count += 1

    # 4. canonical multi-v1 webhook vector
    wh_vec = vectors["webhook"]
    assert wh_vec["signature"] == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    wh_res = verify_webhook_signature(
        raw_body=wh_vec["raw_body"],
        signature_header=wh_vec["header"],
        secret=wh_vec["secret"],
        tolerance_seconds=wh_vec["tolerance_seconds"],
        now_seconds=wh_vec["now"],
    )
    assert wh_res.valid is True
    assert wh_res.matched_index == 1
    assert wh_res.matched_secret_slot == "primary"
    event, _ = parse_webhook_event(
        raw_body=wh_vec["raw_body"],
        signature_header=wh_vec["header"],
        secret=wh_vec["secret"],
        tolerance_seconds=wh_vec["tolerance_seconds"],
        now_seconds=wh_vec["now"],
    )
    assert event.event_id == "evt_123"
    assert event.event_type == "invoice.paid"
    assert event.data["invoice_id"] == "inv_123"
    verified_count += 1

    # 5..20. All 16 TON webhook conformance vectors (raw, friendly, v1, v2)
    ton = vectors["ton_webhooks"]
    assert len(ton["vectors"]) == 16
    for vec in ton["vectors"]:
        ev, vr = parse_webhook_event(
            raw_body=vec["raw_body"],
            signature_header=vec["header"],
            secret=ton["secret"],
            tolerance_seconds=300,
            now_seconds=ton["now"],
        )
        assert vr.valid is True, f"TON vector {vec['name']} failed verification"
        assert ev.event_id == vec["event_id"]
        assert ev.event_type == vec["event_type"]
        assert ev.version == vec["version"]
        for assertion in vec["expect"]:
            actual = _nested_get(ev.data, assertion["path"])
            assert actual == assertion["value"], (
                f"TON vector {vec['name']} path {assertion['path']} mismatch: "
                f"{actual!r} != {assertion['value']!r}"
            )
        verified_count += 1

    assert verified_count == 20


def test_problem_details_and_refund_contract_vectors() -> None:
    contract = _load_contract()
    pd_vecs = contract["vectors"]["problem_details"]

    flat = parse_problem_details(json.dumps(pd_vecs["flat"]), expected_status=409)
    assert flat is not None
    assert flat.status == 409
    assert flat.code == "conflict"
    assert flat.field == "client_request_id"
    assert flat.errors == ()

    multi = parse_problem_details(json.dumps(pd_vecs["multi"]), expected_status=400)
    assert multi is not None
    assert multi.status == 400
    assert multi.code == "validation_failed"
    assert multi.field is None
    assert len(multi.errors) == 1
    (first_err,) = multi.errors
    assert first_err.code == "field_required"
    assert first_err.field == "address"
    assert first_err.message == "Required."

    refund_vec = contract["vectors"]["refunds"]
    assert refund_vec["create"]["path"] == "/v1/refunds"
    assert refund_vec["overpayment"]["amount_is_server_calculated"] is True
    assert "amount" in refund_vec["create"]["rejected_fields"]
