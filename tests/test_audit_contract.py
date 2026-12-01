"""Contract tests for audit finding A-2026-051.

These pin the reproducible parts of the specification: exact SCT/list
framing, strict field constraints, RFC 6962 Merkle splitting (including odd
leaf counts), strict audit-path correspondence, closed policy windows and the
parse -> dedup -> select -> settle acceptance flow.
"""

from __future__ import annotations

import hashlib
import random

import pytest

from ctlog import (
    HASH_SHA256,
    LOG_ID_LEN,
    V1,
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


# ---------------------------------------------------------------------------
# Independent RFC 6962 oracle (written from the specification, not from the
# implementation under test).
# ---------------------------------------------------------------------------


def oracle_leaf(value: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + bytes(value)).digest()


def oracle_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def oracle_split(size: int) -> int:
    cut = 1
    while cut * 2 < size:
        cut *= 2
    return cut


def oracle_mth(digests):
    if len(digests) == 1:
        return digests[0]
    cut = oracle_split(len(digests))
    return oracle_node(oracle_mth(digests[:cut]), oracle_mth(digests[cut:]))


def oracle_root(leaves):
    return oracle_mth([oracle_leaf(x) for x in leaves])


def oracle_path(index, leaves):
    digests = [oracle_leaf(x) for x in leaves]

    def walk(i, nodes):
        if len(nodes) == 1:
            return []
        cut = oracle_split(len(nodes))
        if i < cut:
            return walk(i, nodes[:cut]) + [oracle_mth(nodes[cut:])]
        return walk(i - cut, nodes[cut:]) + [oracle_mth(nodes[:cut])]

    return walk(index, digests)


def buggy_floor_half_root(leaves):
    """The defective shape: cut at n//2 instead of the largest power of two."""
    nodes = [oracle_leaf(x) for x in leaves]

    def walk(ns):
        if len(ns) == 1:
            return ns[0]
        cut = len(ns) // 2
        return oracle_node(walk(ns[:cut]), walk(ns[cut:]))

    return walk(nodes)


# ---------------------------------------------------------------------------
# Wire builders (independent of ctlog.encode_*).
# ---------------------------------------------------------------------------


def build_sct(
    version=0,
    log_byte=0x11,
    log_id=None,
    timestamp=150,
    ext=b"",
    hash_alg=4,
    sig_alg=3,
    signature=b"\x77" * 16,
    sig_len_override=None,
    ext_len_override=None,
    trailing=b"",
):
    log_id = bytes([log_byte]) * LOG_ID_LEN if log_id is None else bytes(log_id)
    signed = bytes([hash_alg, sig_alg]) + signature
    sig_block_len = len(signed) if sig_len_override is None else sig_len_override
    ext_block_len = len(ext) if ext_len_override is None else ext_len_override
    out = (
        bytes([version])
        + log_id
        + int(timestamp).to_bytes(8, "big")
        + ext_block_len.to_bytes(2, "big")
        + ext
        + sig_block_len.to_bytes(2, "big")
        + signed
        + trailing
    )
    return out


def build_list(*items, total_override=None, item_length_overrides=None):
    parts = []
    for idx, item in enumerate(items):
        if item_length_overrides is not None and idx in item_length_overrides:
            length = item_length_overrides[idx]
        else:
            length = len(item)
        parts.append(length.to_bytes(2, "big") + item)
    body = b"".join(parts)
    total = len(body) if total_override is None else total_override
    return total.to_bytes(2, "big") + body


def sct_dict(log_byte=0x11, timestamp=150, **over):
    data = {
        "version": V1,
        "log_id": bytes([log_byte]) * LOG_ID_LEN,
        "timestamp": timestamp,
        "extensions": b"\x00\x01\xff",
        "hash_algorithm": HASH_SHA256,
        "signature_algorithm": 3,
        "signature": b"\x33" * 8,
    }
    data.update(over)
    return data


# ---------------------------------------------------------------------------
# SCT parsing
# ---------------------------------------------------------------------------


def test_parse_sct_full_fields_big_endian():
    raw = build_sct(
        timestamp=0x0102030405060708,
        ext=b"\xde\xad\xbe\xef",
        hash_alg=4,
        sig_alg=3,
        signature=b"\x01\x02\x03\x04",
    )
    parsed = parse_sct(raw)
    assert parsed["version"] == 0
    assert parsed["log_id"] == bytes([0x11]) * 32
    assert parsed["timestamp"] == 0x0102030405060708
    assert parsed["extensions"] == b"\xde\xad\xbe\xef"
    assert parsed["hash_algorithm"] == 4
    assert parsed["signature_algorithm"] == 3
    assert parsed["signature"] == b"\x01\x02\x03\x04"


def test_encode_parse_round_trip_preserves_order_of_fields():
    for ext in (b"", b"\x00\x01\xff", bytes(range(256)) * 4):
        encoded = encode_sct(sct_dict(extensions=ext))
        parsed = parse_sct(encoded)
        assert parsed["extensions"] == ext
        assert parsed["signature"] == b"\x33" * 8
        assert encode_sct(parsed) == encoded


@pytest.mark.parametrize("bad_version", [1, 2, 255])
def test_sct_version_must_be_zero(bad_version):
    raw = build_sct(version=bad_version)
    with pytest.raises(ValueError):
        parse_sct(raw)
    # The first byte is the version; flipping it on a valid SCT must reject.
    valid = build_sct()
    mutated = bytes([bad_version]) + valid[1:]
    with pytest.raises(ValueError):
        parse_sct(mutated)


@pytest.mark.parametrize("bad_ts", [0])
def test_sct_timestamp_must_be_positive(bad_ts):
    with pytest.raises(ValueError):
        parse_sct(build_sct(timestamp=bad_ts))
    assert parse_sct(build_sct(timestamp=1))["timestamp"] == 1
    assert parse_sct(build_sct(timestamp=2**64 - 1))["timestamp"] == 2**64 - 1


def test_sct_trailing_bytes_rejected():
    valid = build_sct()
    with pytest.raises(ValueError):
        parse_sct(valid + b"\x00")
    with pytest.raises(ValueError):
        parse_sct(valid + b"\x00" * 7)
    with pytest.raises(ValueError):
        parse_sct(build_sct(trailing=b"\x99"))


@pytest.mark.parametrize("sig_len", [0, 1, 2])
def test_sct_signature_block_minimum_three(sig_len):
    # Declared block length shorter than hash+sig alg+one signature byte.
    raw = build_sct(sig_len_override=sig_len)
    with pytest.raises(ValueError):
        parse_sct(raw)


def test_sct_signature_block_length_must_match_end():
    valid = build_sct(signature=b"\xaa" * 5)
    # Declare a longer block than actually present -> cannot reach end exactly.
    raw_long = build_sct(signature=b"\xaa" * 5, sig_len_override=len(valid) - 48 + 10)
    with pytest.raises(ValueError):
        parse_sct(raw_long)
    # Declare a shorter block while bytes remain -> leftover rejected.
    signed = bytes([4, 3]) + b"\xaa" * 5
    short = (
        b"\x00"
        + bytes([0x11]) * 32
        + (150).to_bytes(8, "big")
        + (0).to_bytes(2, "big")
        + (len(signed) - 2).to_bytes(2, "big")
        + signed
    )
    with pytest.raises(ValueError):
        parse_sct(short)


def test_sct_extension_length_overrun_rejected():
    raw = build_sct(ext=b"ab", ext_len_override=20)
    with pytest.raises(ValueError):
        parse_sct(raw)


@pytest.mark.parametrize("ext_len", [0, 1, 5])
def test_sct_every_truncation_point_rejected(ext_len):
    valid = build_sct(ext=b"x" * ext_len, signature=b"\x77" * 16)
    for cut in range(0, len(valid)):
        with pytest.raises(ValueError):
            parse_sct(valid[:cut])


def test_parse_sct_never_raises_other_than_value_error_on_garbage():
    rng = random.Random(2026051)
    valid = build_sct()
    for _ in range(300):
        blob = bytearray(valid)
        for _ in range(rng.randint(1, 4)):
            pos = rng.randrange(len(blob))
            blob[pos] = rng.randrange(256)
        try:
            parse_sct(bytes(blob))
        except ValueError:
            pass


# ---------------------------------------------------------------------------
# List framing
# ---------------------------------------------------------------------------


def test_list_round_trip_preserves_order():
    scts = [sct_dict(0x11, 150), sct_dict(0x22, 160), sct_dict(0x33, 170)]
    encoded = encode_sct_list(scts)
    parsed = parse_sct_list(encoded)
    assert [p["log_id"][0] for p in parsed] == [0x11, 0x22, 0x33]
    assert [p["timestamp"] for p in parsed] == [150, 160, 170]


def test_encode_empty_list_rejected():
    with pytest.raises(ValueError):
        encode_sct_list([])


@pytest.mark.parametrize(
    "blob",
    [
        b"",
        b"\x00",
        b"\x00\x00",  # total length 0 -> empty list
        b"\x00\x01",  # declares 1 following byte but has none
        b"\x00\x02\x00",  # total 2 but only 1 body byte
        b"\x00\x04\x00\x00\x00",  # total exceeds actual body
    ],
)
def test_list_malformed_framing_rejected(blob):
    with pytest.raises(ValueError):
        parse_sct_list(blob)


def test_list_total_must_equal_following_bytes():
    item = build_sct()
    body = (len(item).to_bytes(2, "big") + item,)
    body_bytes = b"".join(body)
    # Declared total smaller than the real body (extra bytes appended).
    with pytest.raises(ValueError):
        parse_sct_list(len(body_bytes).to_bytes(2, "big") + body_bytes +
                        (len(item).to_bytes(2, "big") + item))
    # Declared total larger than the real body.
    with pytest.raises(ValueError):
        parse_sct_list((len(body_bytes) + 5).to_bytes(2, "big") + body_bytes)


def test_list_zero_item_length_rejected():
    with pytest.raises(ValueError):
        parse_sct_list(b"\x00\x02" + b"\x00\x00")


def test_list_item_length_overrun_rejected():
    item = build_sct()
    framed = len(item).to_bytes(2, "big") + item
    # Item length prefix claims far more than the list contains.
    bad_body = (0xFFFF).to_bytes(2, "big") + item
    with pytest.raises(ValueError):
        parse_sct_list(len(bad_body).to_bytes(2, "big") + bad_body)
    # A valid outer total but the item's own length runs past the body.
    with pytest.raises(ValueError):
        parse_sct_list(build_list(item, item_length_overrides={0: len(item) + 4}))


def test_list_item_internal_malformed_rejected():
    good = build_sct(log_byte=0x11)
    bad = build_sct(log_byte=0x22, version=1)
    with pytest.raises(ValueError):
        parse_sct_list(build_list(good, bad))


def test_list_mutation_fuzz_only_value_error_or_ok():
    rng = random.Random(424242)
    items = [build_sct(log_byte=b, timestamp=100 + i) for i, b in enumerate((0x11, 0x22))]
    valid = build_list(*items)
    for _ in range(200):
        blob = bytearray(valid)
        for _ in range(rng.randint(1, 3)):
            blob[rng.randrange(len(blob))] = rng.randrange(256)
        try:
            result = parse_sct_list(bytes(blob))
        except ValueError:
            continue
        # If it parses, order/count must be internally consistent.
        assert isinstance(result, list) and result


# ---------------------------------------------------------------------------
# Merkle roots
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("n", range(1, 13))
def test_merkle_root_matches_independent_oracle(n):
    leaves = [f"leaf-{i}".encode() for i in range(n)]
    assert merkle_root(leaves) == oracle_root(leaves)


def test_merkle_explicit_rfc6962_vectors():
    a, b, c, d, e = b"a", b"b", b"c", b"d", b"e"
    L = oracle_leaf
    H = oracle_node
    assert merkle_root([a]) == L(a)
    assert merkle_root([a, b]) == H(L(a), L(b))
    assert merkle_root([a, b, c]) == H(H(L(a), L(b)), L(c))
    assert merkle_root([a, b, c, d]) == H(H(L(a), L(b)), H(L(c), L(d)))
    assert merkle_root([a, b, c, d, e]) == H(
        H(H(L(a), L(b)), H(L(c), L(d))), L(e)
    )
    # n=7 splits at 4; n=9 splits at 8.
    seven = [bytes([97 + i]) for i in range(7)]
    assert merkle_root(seven) == H(oracle_root(seven[:4]), oracle_root(seven[4:]))
    nine = [bytes([97 + i]) for i in range(9)]
    assert merkle_root(nine) == H(oracle_root(nine[:8]), oracle_root(nine[8:]))


def test_odd_tree_does_not_use_floor_half_split():
    # The A-2026-051 regression: floor(n/2) cut mismatches the log-side root.
    for n in (3, 5, 6, 7, 9):
        leaves = [f"x{i}".encode() for i in range(n)]
        assert merkle_root(leaves) != buggy_floor_half_root(leaves)


def test_merkle_empty_rejected():
    with pytest.raises(ValueError):
        merkle_root([])


# ---------------------------------------------------------------------------
# Audit paths and inclusion verification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("n", range(1, 13))
def test_every_leaf_path_verifies_against_root(n):
    leaves = [f"leaf-{i}".encode() for i in range(n)]
    root = merkle_root(leaves)
    for index, leaf in enumerate(leaves):
        path = inclusion_path(index, leaves)
        assert path == oracle_path(index, leaves)
        assert verify_inclusion(leaf, index, n, path) == root


def test_size_one_empty_path():
    assert verify_inclusion(b"a", 0, 1, []) == oracle_leaf(b"a")
    with pytest.raises(ValueError):
        verify_inclusion(b"a", 0, 1, [b"\x00" * 32])


@pytest.mark.parametrize("n", [2, 3, 5, 8])
def test_path_extra_and_missing_entries_raise(n):
    leaves = [f"l{i}".encode() for i in range(n)]
    for index in range(n):
        path = inclusion_path(index, leaves)
        with pytest.raises(ValueError):
            verify_inclusion(leaves[index], index, n, path + [b"\x01" * 32])
        if path:
            with pytest.raises(ValueError):
                verify_inclusion(leaves[index], index, n, path[:-1])


@pytest.mark.parametrize("bad_size", [0, -1, -100])
def test_verify_zero_or_negative_size_raises(bad_size):
    with pytest.raises(ValueError):
        verify_inclusion(b"a", 0, bad_size, [])


@pytest.mark.parametrize("n,bad_index", [(5, -1), (5, 5), (5, 6), (3, 3), (1, 1)])
def test_verify_index_out_of_range_raises(n, bad_index):
    leaves = [f"l{i}".encode() for i in range(n)]
    with pytest.raises(ValueError):
        verify_inclusion(leaves[0], bad_index, n, inclusion_path(0, leaves))


def test_wrong_index_recomputes_a_different_root():
    # For every count-compatible wrong index the folded root must differ from
    # the published root; the true index is the only one that matches.
    for n in range(2, 11):
        leaves = [f"leaf-{i}".encode() for i in range(n)]
        root = merkle_root(leaves)
        for true_index, leaf in enumerate(leaves):
            path = inclusion_path(true_index, leaves)
            for wrong in range(n):
                try:
                    recomputed = verify_inclusion(leaf, wrong, n, path)
                except ValueError:
                    # Path count does not correspond to the wrong shape.
                    continue
                if wrong == true_index:
                    assert recomputed == root
                else:
                    assert recomputed != root


def test_headline_odd_tree_wrong_index_mismatch():
    # The exact A-2026-051 odd-n scenario: n=5, leaf 0's path stated with
    # index 1 must not recompute the log root.
    leaves = [b"a", b"b", b"c", b"d", b"e"]
    root = merkle_root(leaves)
    path = inclusion_path(0, leaves)
    assert len(path) == 3
    wrong_root = verify_inclusion(leaves[0], 1, 5, path)
    assert wrong_root != root
    # And the correct index still verifies.
    assert verify_inclusion(leaves[0], 0, 5, path) == root


def test_verify_accepts_tuple_and_generator_path():
    leaves = [b"a", b"b", b"c", b"d", b"e"]
    path = inclusion_path(2, leaves)
    assert verify_inclusion(leaves[2], 2, 5, tuple(path)) == merkle_root(leaves)
    assert verify_inclusion(leaves[2], 2, 5, iter(list(path))) == merkle_root(leaves)


# ---------------------------------------------------------------------------
# Selection policy
# ---------------------------------------------------------------------------


def parsed(raw):
    return parse_sct(raw)


def test_select_closed_window_boundaries():
    assert select_sct([parsed(build_sct(timestamp=100))], POLICY)["timestamp"] == 100
    assert select_sct([parsed(build_sct(timestamp=200))], POLICY)["timestamp"] == 200
    with pytest.raises(ValueError):
        select_sct([parsed(build_sct(timestamp=99))], POLICY)
    with pytest.raises(ValueError):
        select_sct([parsed(build_sct(timestamp=201))], POLICY)


def test_select_requires_sha256_hash():
    for alg in (0, 1, 2, 3, 5, 6, 255):
        with pytest.raises(ValueError):
            select_sct([parsed(build_sct(hash_alg=alg))], POLICY)
    assert select_sct([parsed(build_sct(hash_alg=4))], POLICY) is not None


def test_select_requires_allowed_signature_algorithm():
    policy = dict(POLICY, signature_algorithms=(3, 7))
    assert select_sct([parsed(build_sct(sig_alg=7))], policy)["signature_algorithm"] == 7
    with pytest.raises(ValueError):
        select_sct([parsed(build_sct(sig_alg=1))], POLICY)


def test_select_requires_allowed_log_id():
    with pytest.raises(ValueError):
        select_sct([parsed(build_sct(log_byte=0x99))], POLICY)
    near = bytes([0x11]) * 31 + bytes([0x12])
    with pytest.raises(ValueError):
        select_sct([parsed(build_sct(log_id=near))], POLICY)


def test_select_picks_first_match_in_list_order():
    candidates = [
        parsed(build_sct(log_byte=0x99, timestamp=150)),  # unknown log
        parsed(build_sct(log_byte=0x11, timestamp=99)),   # outside window
        parsed(build_sct(log_byte=0x11, timestamp=150, hash_alg=5)),  # bad hash
        parsed(build_sct(log_byte=0x11, timestamp=150, sig_alg=9)),   # bad sig
        parsed(build_sct(log_byte=0x11, timestamp=150, signature=b"first")),
        parsed(build_sct(log_byte=0x22, timestamp=160, signature=b"second")),
    ]
    chosen = select_sct(candidates, POLICY)
    assert chosen["signature"] == b"first"
    # A directly matching earlier entry wins over a later one.
    ordered = [
        parsed(build_sct(log_byte=0x22, timestamp=160, signature=b"early")),
        parsed(build_sct(log_byte=0x11, timestamp=150, signature=b"late")),
    ]
    assert select_sct(ordered, POLICY)["signature"] == b"early"


def test_select_no_match_raises():
    with pytest.raises(ValueError):
        select_sct([], POLICY)


# ---------------------------------------------------------------------------
# End-to-end acceptance flow
# ---------------------------------------------------------------------------


def test_evaluate_accepted_settles_with_position():
    raw = build_list(build_sct(log_byte=0x99, timestamp=150),
                     build_sct(log_byte=0x11, timestamp=150))
    out = evaluate_sct(raw, POLICY)
    assert out["state"] == "accepted"
    assert out["stage"] == "settle"
    assert out["reason"] == ""
    assert out["count"] == 2
    assert out["index"] == 1
    assert out["timestamp"] == 150
    assert out["log_id"] == bytes([0x11]) * 32


def test_evaluate_closed_window_at_single_point():
    raw = build_list(build_sct(timestamp=150))
    policy = dict(POLICY, not_before=150, not_after=150)
    out = evaluate_sct(raw, policy)
    assert out["state"] == "accepted"
    assert out["timestamp"] == 150


def test_evaluate_malformed_rejects_without_leaking_values():
    for raw in (b"", b"\x00\x00", b"\xff\xff\x00", build_list(build_sct(version=1))):
        out = evaluate_sct(raw, POLICY)
        assert out["state"] == "rejected"
        assert out["stage"] == "parse"
        assert out["reason"] == "malformed"
        assert out["count"] == 0
        assert out["log_id"] is None
        assert out["index"] is None
        assert out["timestamp"] is None


def test_evaluate_duplicate_log_rejected_at_dedup_before_selection():
    # Both duplicates fall outside the policy window, so a policy-stage
    # rejection would report no_policy_match; the spec requires dedup first.
    first = build_sct(log_byte=0x11, timestamp=999)
    second = build_sct(log_byte=0x11, timestamp=1000)
    raw = build_list(first, second)
    out = evaluate_sct(raw, POLICY)
    assert out["state"] == "rejected"
    assert out["stage"] == "order"
    assert out["reason"] == "duplicate_log"
    assert out["count"] == 2
    # No concrete log id / index / timestamp may be published on failure.
    assert out["log_id"] is None
    assert out["index"] is None
    assert out["timestamp"] is None


def test_evaluate_duplicate_then_a_valid_log_still_rejects():
    raw = build_list(
        build_sct(log_byte=0x22, timestamp=150),
        build_sct(log_byte=0x22, timestamp=160),
        build_sct(log_byte=0x11, timestamp=150),
    )
    out = evaluate_sct(raw, POLICY)
    assert out["state"] == "rejected"
    assert out["reason"] == "duplicate_log"
    assert out["index"] is None


def test_evaluate_policy_mismatch_stage():
    raw = build_list(build_sct(log_byte=0x11, timestamp=999))
    out = evaluate_sct(raw, POLICY)
    assert out["state"] == "rejected"
    assert out["stage"] == "policy"
    assert out["reason"] == "no_policy_match"
    assert out["count"] == 1
    assert out["log_id"] is None and out["index"] is None and out["timestamp"] is None


def test_evaluate_is_deterministic():
    raw = build_list(build_sct(log_byte=0x11, timestamp=150))
    assert evaluate_sct(raw, POLICY) == evaluate_sct(raw, POLICY)
