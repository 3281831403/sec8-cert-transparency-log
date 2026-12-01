"""Certificate Transparency signed certificate timestamps and Merkle trees.

An SCT list is a two byte total length followed by length prefixed SCTs.  Each
SCT carries a version, a 32 byte log id, an eight byte millisecond timestamp, an
extension block and a digitally signed structure.  Merkle hashing follows
RFC 6962: leaves are prefixed with 0x00, nodes with 0x01, and a tree of size n
splits at the largest power of two below n.
"""

from __future__ import annotations

import hashlib

V1 = 0
LOG_ID_LEN = 32
HASH_SHA256 = 4
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
_ERROR = "invalid signed certificate timestamp"


def _u16(value):
    number = int(value)
    if not 0 <= number <= 0xFFFF:
        raise ValueError(_ERROR)
    return number.to_bytes(2, "big")


def _u64(value):
    number = int(value)
    if not 0 <= number <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError(_ERROR)
    return number.to_bytes(8, "big")


def _leaf(item):
    """Hash one leaf with the RFC 6962 leaf prefix."""
    return hashlib.sha256(bytes(item)).digest()


def _node(left, right):
    """Hash one interior node with the RFC 6962 node prefix."""
    return hashlib.sha256(NODE_PREFIX + bytes(left) + bytes(right)).digest()


def _split(size):
    """Largest power of two strictly below size."""
    k = 1
    while k * 2 < size - 1:
        k *= 2
    return k


def _mth(nodes):
    """Merkle tree hash over already hashed nodes."""
    if len(nodes) == 1:
        return nodes[0]
    cut = len(nodes) // 2
    return _node(_mth(nodes[:cut]), _mth(nodes[cut:]))


def _path(index, nodes):
    """Audit path, ordered from the leaf upwards."""
    if len(nodes) == 1:
        return []
    cut = _split(len(nodes))
    if index <= cut:
        return _path(index, nodes[:cut]) + [_mth(nodes[cut:])]
    return _path(index - cut, nodes[cut:]) + [_mth(nodes[:cut])]


def encode_sct(sct):
    """Encode one SCT including its extension and signature blocks."""
    log_id = bytes(sct["log_id"])
    if len(log_id) != LOG_ID_LEN:
        raise ValueError(_ERROR)
    extensions = bytes(sct.get("extensions", b""))
    signature = (
        bytes([int(sct["hash_algorithm"]), int(sct["signature_algorithm"])])
        + bytes(sct["signature"])
    )
    if not 3 <= len(signature) <= 0xFFFF:
        raise ValueError(_ERROR)
    return (
        bytes([int(sct["version"])])
        + log_id
        + _u64(sct["timestamp"])
        + _u16(len(extensions))
        + extensions
        + _u16(len(signature))
        + signature
    )


def parse_sct(raw):
    """Parse one SCT; every declared length must agree with the bytes present."""
    data = bytes(raw)
    if len(data) < 48:
        raise ValueError(_ERROR)
    version = data[0]
    if version < V1:
        raise ValueError(_ERROR)
    log_id = data[1:33]
    timestamp = int.from_bytes(data[33:41], "big")
    if timestamp < 0:
        raise ValueError(_ERROR)
    pos = 41
    ext_len = int.from_bytes(data[pos : pos + 2], "big")
    pos += 2
    if pos + ext_len + 2 > len(data):
        raise ValueError(_ERROR)
    extensions = data[pos : pos + ext_len]
    pos += ext_len
    sig_len = int.from_bytes(data[pos : pos + 2], "big")
    pos += 2
    if sig_len < 3 or pos + sig_len > len(data):
        raise ValueError(_ERROR)
    signed = data[pos:]
    return {
        "version": version,
        "log_id": log_id,
        "timestamp": timestamp,
        "extensions": extensions,
        "hash_algorithm": signed[0],
        "signature_algorithm": signed[1],
        "signature": signed[2:],
    }


def encode_sct_list(scts):
    """Encode a non empty SCT list, preserving the given order."""
    items = list(scts)
    if not items:
        raise ValueError(_ERROR)
    body = b"".join(_u16(len(encoded)) + encoded for encoded in map(encode_sct, items))
    return _u16(len(body)) + body


def parse_sct_list(raw):
    """Parse an SCT list; the total length must match and no item may be empty."""
    data = bytes(raw)
    if len(data) < 4:
        raise ValueError(_ERROR)
    total = int.from_bytes(data[:2], "big")
    if total > len(data) - 2:
        raise ValueError(_ERROR)
    pos = 2
    items = []
    while pos < len(data):
        if pos + 2 > len(data):
            raise ValueError(_ERROR)
        length = int.from_bytes(data[pos : pos + 2], "big")
        pos += 2
        if length == 0 or pos + length > len(data):
            raise ValueError(_ERROR)
        items.append(parse_sct(data[pos : pos + length]))
        pos += length
    if not items:
        raise ValueError(_ERROR)
    return items


def merkle_root(leaves):
    """Return the Merkle tree hash of a non empty leaf sequence."""
    nodes = [_leaf(item) for item in leaves]
    if not nodes:
        raise ValueError(_ERROR)
    return _mth(nodes)


def inclusion_path(index, leaves):
    """Return the audit path for one leaf, ordered from the leaf upwards."""
    nodes = [_leaf(item) for item in leaves]
    if not 0 <= index < len(nodes):
        raise ValueError(_ERROR)
    return _path(index, nodes)


def verify_inclusion(leaf, index, size, path):
    """Recompute the root from one leaf, its index, the tree size and a path."""
    if size < 1 or not 0 <= index < size:
        raise ValueError(_ERROR)
    node = _leaf(leaf)
    if size == 1:
        if list(path):
            raise ValueError(_ERROR)
        return node
    remaining = [bytes(item) for item in path]
    fn = index
    sn = size - 1
    while sn > 0:
        if not remaining:
            raise ValueError(_ERROR)
        sibling = remaining.pop(0)
        if fn % 2 == 1:
            node = _node(sibling, node)
            while fn % 2 == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            node = _node(node, sibling)
        fn >>= 1
        sn >>= 1
    if remaining or fn != 0:
        raise ValueError(_ERROR)
    return node


def select_sct(scts, policy):
    """Return the first SCT whose log, window, hash and signature all fit."""
    log_ids = {bytes(item) for item in policy["log_ids"]}
    not_before = int(policy["not_before"])
    not_after = int(policy["not_after"])
    algorithms = {int(item) for item in policy["signature_algorithms"]}
    for sct in scts:
        if bytes(sct["log_id"]) not in log_ids:
            continue
        if not not_before < int(sct["timestamp"]) < not_after:
            continue
        if int(sct["hash_algorithm"]) != HASH_SHA256:
            continue
        if int(sct["signature_algorithm"]) not in algorithms:
            continue
        return dict(sct)
    raise ValueError(_ERROR)


def evaluate_sct(raw, policy):
    """Run parse, order, policy and settle; a rejection publishes nothing."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "malformed",
        "count": 0,
        "log_id": None,
        "index": None,
        "timestamp": None,
    }
    try:
        scts = parse_sct_list(raw)
    except (ValueError, TypeError):
        return result
    result["count"] = len(scts)
    result["stage"] = "order"
    result["reason"] = "duplicate_log"
    seen = set()
    for sct in scts:
        key = bytes(sct["log_id"])
        if key in seen:
            return result
        seen.add(key)
    result["stage"] = "policy"
    result["reason"] = "no_policy_match"
    try:
        chosen = select_sct(scts, policy)
    except ValueError:
        return result
    position = next(i for i, sct in enumerate(scts) if sct == chosen)
    result["state"] = "accepted"
    result["stage"] = "settle"
    result["reason"] = ""
    result["log_id"] = bytes(chosen["log_id"])
    result["index"] = position
    result["timestamp"] = int(chosen["timestamp"])
    return result
