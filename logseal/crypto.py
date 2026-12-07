"""Hashing primitives: JCS canonicalisation, line leaves and a Merkle tree.

The Merkle construction follows RFC 6962 (Certificate Transparency):
  leaf  = SHA-256(0x00 || data)
  node  = SHA-256(0x01 || left || right)
Domain separation prevents second-preimage attacks between leaves and nodes.
"""
from __future__ import annotations

import hashlib
from typing import Any

import rfc8785


def canonical_bytes(obj: Any) -> bytes:
    """RFC 8785 (JCS) canonical JSON bytes."""
    return rfc8785.dumps(obj)


def record_checksum(obj: Any) -> str:
    """SHA-256 over the JCS form, as a lowercase hex string without 0x."""
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def leaf_hash(line: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + line).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_root(leaves: list[bytes]) -> bytes:
    """RFC 6962 Merkle Tree Hash over already-hashed leaves."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    level = list(leaves)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level) - 1, 2):
            nxt.append(_node(level[i], level[i + 1]))
        if len(level) % 2:
            nxt.append(level[-1])  # odd node is promoted unchanged
        level = nxt
    return level[0]


def inclusion_proof(leaves: list[bytes], index: int) -> list[tuple[str, str]]:
    """Audit path for leaves[index]: list of (side, hex_hash), side is 'L' or 'R'."""
    if not 0 <= index < len(leaves):
        raise IndexError(index)
    proof: list[tuple[str, str]] = []
    level = list(leaves)
    idx = index
    while len(level) > 1:
        if idx % 2 == 1:
            proof.append(("L", level[idx - 1].hex()))
        elif idx + 1 < len(level):
            proof.append(("R", level[idx + 1].hex()))
        nxt = []
        for i in range(0, len(level) - 1, 2):
            nxt.append(_node(level[i], level[i + 1]))
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
        idx //= 2
    return proof


def verify_inclusion(line: bytes, proof: list[tuple[str, str]], root_hex: str) -> bool:
    h = leaf_hash(line)
    for side, sib_hex in proof:
        sib = bytes.fromhex(sib_hex)
        h = _node(sib, h) if side == "L" else _node(h, sib)
    return h.hex() == root_hex
