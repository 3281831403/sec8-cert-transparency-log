"""Public smoke tests for Certificate Transparency SCT handling."""

from __future__ import annotations

import hashlib

import pytest

from ctlog import (
    encode_sct,
    encode_sct_list,
    evaluate_sct,
    inclusion_path,
    merkle_root,
    parse_sct,
    parse_sct_list,
    select_sct,
    verify_inclusion,
)

POLICY = {
    "log_ids": (bytes([0x11]) * 32, bytes([0x22]) * 32),
    "not_before": 100,
    "not_after": 200,
    "signature_algorithms": (3,),
}


def H(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def L(value):
    return hashlib.sha256(b"\x00" + value).digest()


def sct_raw(
    log_byte=0x11,
    timestamp=150,
    ext=b"",
    hash_alg=4,
    sig_alg=3,
    signature=b"\x77" * 16,
    slack=b"",
):
    signed = bytes([hash_alg, sig_alg]) + signature
    return (
        b"\x00"
        + bytes([log_byte]) * 32
        + timestamp.to_bytes(8, "big")
        + len(ext).to_bytes(2, "big")
        + ext
        + len(signed).to_bytes(2, "big")
        + signed
        + slack
    )


def list_raw(*items):
    body = b"".join(len(item).to_bytes(2, "big") + item for item in items)
    return len(body).to_bytes(2, "big") + body


def item(raw):
    return len(raw).to_bytes(2, "big") + raw


def a_sct(log_byte=0x11, timestamp=150):
    return {
        "version": 0,
        "log_id": bytes([log_byte]) * 32,
        "timestamp": timestamp,
        "extensions": b"\x00\x01\xff",
        "hash_algorithm": 4,
        "signature_algorithm": 3,
        "signature": b"\x33" * 8,
    }


def test_sct_round_trip_and_signature_framing() -> None:
    encoded = encode_sct(a_sct())
    parsed = parse_sct(encoded)
    assert parsed["log_id"] == bytes([0x11]) * 32
    assert parsed["extensions"] == b"\x00\x01\xff"
    assert parsed["signature"] == b"\x33" * 8
    with pytest.raises(ValueError):
        parse_sct(encoded + b"\x00")
    with pytest.raises(ValueError):
        parse_sct(sct_raw().replace(b"\x00", b"\x01", 1))


def test_timestamp_must_be_positive() -> None:
    assert parse_sct(sct_raw(timestamp=1))["timestamp"] == 1
    with pytest.raises(ValueError):
        parse_sct(sct_raw(timestamp=0))


def test_list_framing_is_exact() -> None:
    encoded = encode_sct_list([a_sct(0x11), a_sct(0x22, 160)])
    parsed = parse_sct_list(encoded)
    assert [item["log_id"][0] for item in parsed] == [0x11, 0x22]
    assert len(parsed) == 2
    body = item(encode_sct(a_sct(0x11))) + item(encode_sct(a_sct(0x22, 160)))
    extra = item(encode_sct(a_sct(0x33)))
    with pytest.raises(ValueError):
        parse_sct_list(len(body).to_bytes(2, "big") + body + extra)
    with pytest.raises(ValueError):
        parse_sct_list(b"\x00\x00")


def test_merkle_root_matches_rfc6962_vectors() -> None:
    a, b, c = b"a", b"b", b"c"
    assert merkle_root([a]) == L(a)
    assert merkle_root([a, b]) == H(L(a), L(b))
    assert merkle_root([a, b, c]) == H(H(L(a), L(b)), L(c))
    assert merkle_root([a, b, c, b"d"]) == H(H(L(a), L(b)), H(L(b"c"), L(b"d")))
    assert merkle_root([a, b, c, b"d", b"e"]) == H(
        H(H(L(a), L(b)), H(L(c), L(b"d"))), L(b"e")
    )
    with pytest.raises(ValueError):
        merkle_root([])


def test_audit_path_and_policy_window() -> None:
    leaves = [b"a", b"b", b"c", b"d", b"e"]
    root = merkle_root(leaves)
    for index, value in enumerate(leaves):
        assert verify_inclusion(value, index, 5, inclusion_path(index, leaves)) == root
    assert verify_inclusion(b"a", 0, 1, []) == L(b"a")
    assert select_sct([parse_sct(sct_raw(timestamp=100))], POLICY)["timestamp"] == 100
    assert select_sct([parse_sct(sct_raw(timestamp=200))], POLICY)["timestamp"] == 200
    with pytest.raises(ValueError):
        select_sct([parse_sct(sct_raw(timestamp=99))], POLICY)
    with pytest.raises(ValueError):
        select_sct([parse_sct(sct_raw(hash_alg=5))], POLICY)
    out = evaluate_sct(list_raw(sct_raw()), POLICY | {"not_before": 150, "not_after": 150})
    assert out["state"] == "accepted"
    assert out["index"] == 0