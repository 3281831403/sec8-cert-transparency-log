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

# Fixed header inside one SCT: version(1) + log id(32) + timestamp(8)
# + extension length(2) + signature length(2) + signed block(>=3).
_MIN_SCT_LEN = 1 + LOG_ID_LEN + 8 + 2 + 2 + 3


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
    """Hash one leaf with the RFC 6962 leaf prefix (0x00)."""
    return hashlib.sha256(LEAF_PREFIX + bytes(item)).digest()


def _node(left, right):
    """Hash one interior node with the RFC 6962 node prefix (0x01)."""
    return hashlib.sha256(NODE_PREFIX + bytes(left) + bytes(right)).digest()


def _split(size):
    """Largest power of two strictly below ``size`` (RFC 6962 split point)."""
    cut = 1
    while cut * 2 < size:
        cut *= 2
    return cut


def _mth(nodes):
    """Merkle tree hash over already hashed leaf/node digests."""
    if len(nodes) == 1:
        return nodes[0]
    cut = _split(len(nodes))
    return _node(_mth(nodes[:cut]), _mth(nodes[cut:]))


def _path(index, nodes):
    """Audit path, ordered from the leaf upwards.

    The recursion follows the same split as :func:`_mth`, so the emitted
    sibling count is exactly the tree shape's path length for ``index``.
    """
    size = len(nodes)
    if size == 1:
        return []
    cut = _split(size)
    if index < cut:
        return _path(index, nodes[:cut]) + [_mth(nodes[cut:])]
    return _path(index - cut, nodes[cut:]) + [_mth(nodes[:cut])]


def encode_sct(sct):
    """Encode one SCT including its extension and signature blocks."""
    version = int(sct["version"])
    if version != V1:
        raise ValueError(_ERROR)
    log_id = bytes(sct["log_id"])
    if len(log_id) != LOG_ID_LEN:
        raise ValueError(_ERROR)
    timestamp = int(sct["timestamp"])
    if timestamp <= 0:
        raise ValueError(_ERROR)
    extensions = bytes(sct.get("extensions", b""))
    if len(extensions) > 0xFFFF:
        raise ValueError(_ERROR)
    signature = (
        bytes([int(sct["hash_algorithm"]), int(sct["signature_algorithm"])])
        + bytes(sct["signature"])
    )
    if not 3 <= len(signature) <= 0xFFFF:
        raise ValueError(_ERROR)
    return (
        bytes([version])
        + log_id
        + _u64(timestamp)
        + _u16(len(extensions))
        + extensions
        + _u16(len(signature))
        + signature
    )


def parse_sct(raw):
    """Parse one SCT; every declared length must agree with the bytes present.

    The version must be 0, the millisecond timestamp must be strictly
    positive, the signature block (hash algorithm, signature algorithm and
    signature) must be at least three bytes long and must end exactly at the
    end of the structure.  Any leftover or truncated byte is malformed.
    """
    data = bytes(raw)
    if len(data) < _MIN_SCT_LEN:
        raise ValueError(_ERROR)

    version = data[0]
    if version != V1:
        raise ValueError(_ERROR)

    log_id = data[1 : 1 + LOG_ID_LEN]
    ts_start = 1 + LOG_ID_LEN
    timestamp = int.from_bytes(data[ts_start : ts_start + 8], "big")
    if timestamp <= 0:
        raise ValueError(_ERROR)

    pos = ts_start + 8

    ext_len = int.from_bytes(data[pos : pos + 2], "big")
    pos += 2
    if pos + ext_len > len(data):
        raise ValueError(_ERROR)
    extensions = data[pos : pos + ext_len]
    pos += ext_len

    if pos + 2 > len(data):
        raise ValueError(_ERROR)
    sig_len = int.from_bytes(data[pos : pos + 2], "big")
    pos += 2
    if sig_len < 3:
        raise ValueError(_ERROR)
    # The signature block must consume the structure exactly: no truncation
    # and no trailing bytes (a trailing byte would otherwise be silently
    # absorbed into the signature).
    if pos + sig_len != len(data):
        raise ValueError(_ERROR)

    signed = data[pos : pos + sig_len]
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
    """Parse an SCT list with exact two byte framing.

    The leading two byte total length must equal the number of bytes that
    follow it.  Every item carries its own two byte length; item lengths must
    fit inside the list and the items must consume the body exactly.  An empty
    list is rejected and the input order is preserved.
    """
    data = bytes(raw)
    if len(data) < 2:
        raise ValueError(_ERROR)
    total = int.from_bytes(data[:2], "big")
    body = data[2:]
    if total != len(body) or total == 0:
        raise ValueError(_ERROR)

    pos = 0
    items = []
    while pos < total:
        if pos + 2 > total:
            raise ValueError(_ERROR)
        item_len = int.from_bytes(body[pos : pos + 2], "big")
        pos += 2
        if item_len == 0 or pos + item_len > total:
            raise ValueError(_ERROR)
        items.append(parse_sct(body[pos : pos + item_len]))
        pos += item_len

    if pos != total or not items:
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
    size = len(nodes)
    if size == 0 or not 0 <= index < size:
        raise ValueError(_ERROR)
    return _path(index, nodes)


def _fold_path(index, size, node, path, pos):
    """Fold ``path`` (leaf upwards) into a root following the split shape.

    Mirrors :func:`_path` recursion: each internal split consumes exactly one
    sibling hash.  Returns ``(root, next_position)``.
    """
    if size == 1:
        return node, pos
    cut = _split(size)
    if index < cut:
        sub_root, pos = _fold_path(index, cut, node, path, pos)
        if pos >= len(path):
            raise ValueError(_ERROR)
        sibling = path[pos]
        pos += 1
        return _node(sub_root, sibling), pos
    local_index = index - cut
    sub_root, pos = _fold_path(local_index, size - cut, node, path, pos)
    if pos >= len(path):
        raise ValueError(_ERROR)
    sibling = path[pos]
    pos += 1
    return _node(sibling, sub_root), pos


def verify_inclusion(leaf, index, size, path):
    """Recompute the root from one leaf, its index, tree size and a path.

    The path length must match the tree shape for ``(index, size)`` exactly:
    an extra or missing sibling, an out of range index or a zero size raises
    :class:`ValueError`.  The recomputed root is returned; callers compare it
    with the published tree root.  A wrong index folds to a different root.
    """
    try:
        idx = int(index)
        tree_size = int(size)
        entries = [bytes(sibling) for sibling in path]
        leaf_hash = _leaf(leaf)
    except (TypeError, ValueError) as exc:
        raise ValueError(_ERROR) from exc

    if tree_size < 1 or not 0 <= idx < tree_size:
        raise ValueError(_ERROR)

    try:
        root, used = _fold_path(idx, tree_size, leaf_hash, entries, 0)
    except ValueError:
        raise
    except (IndexError, TypeError) as exc:
        raise ValueError(_ERROR) from exc

    if used != len(entries):
        # Path has more siblings than the tree shape requires.
        raise ValueError(_ERROR)
    return root


def _matches_policy(sct, log_ids, not_before, not_after, algorithms):
    if bytes(sct["log_id"]) not in log_ids:
        return False
    timestamp = int(sct["timestamp"])
    # Window is closed on both ends.
    if timestamp < not_before or timestamp > not_after:
        return False
    if int(sct["hash_algorithm"]) != HASH_SHA256:
        return False
    if int(sct["signature_algorithm"]) not in algorithms:
        return False
    return True


def _select_index(scts, policy):
    """Return the index of the first SCT matching the policy, or ``None``."""
    log_ids = {bytes(item) for item in policy["log_ids"]}
    not_before = int(policy["not_before"])
    not_after = int(policy["not_after"])
    algorithms = {int(item) for item in policy["signature_algorithms"]}
    for position, sct in enumerate(scts):
        if _matches_policy(sct, log_ids, not_before, not_after, algorithms):
            return position
    return None


def select_sct(scts, policy):
    """Return the first SCT (list order) satisfying every policy condition."""
    position = _select_index(scts, policy)
    if position is None:
        raise ValueError(_ERROR)
    return dict(scts[position])


def evaluate_sct(raw, policy):
    """Run parse, duplicate check, selection and settle.

    Stages run in order: parse -> dedup -> select -> settle.  A duplicate log
    id is rejected at the dedup stage, before selection.  Any failure returns
    a rejected result that never carries a concrete log id, index or timestamp
    (those fields stay ``None``); only a settled acceptance publishes them.
    """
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

    # Dedup: the same log id may appear at most once.  This precedes selection
    # so a duplicate is never masked by a policy match.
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
    position = _select_index(scts, policy)
    if position is None:
        return result

    chosen = scts[position]
    result["state"] = "accepted"
    result["stage"] = "settle"
    result["reason"] = ""
    result["log_id"] = bytes(chosen["log_id"])
    result["index"] = position
    result["timestamp"] = int(chosen["timestamp"])
    return result
