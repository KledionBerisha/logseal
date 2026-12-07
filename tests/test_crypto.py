import hashlib

import pytest

from logseal.crypto import (canonical_bytes, inclusion_proof, leaf_hash, merkle_root,
                            record_checksum, verify_inclusion)


def test_jcs_is_order_and_whitespace_independent():
    assert canonical_bytes({"b": 1, "a": [1, 2]}) == b'{"a":[1,2],"b":1}'
    assert record_checksum({"b": 1, "a": 2}) == record_checksum({"a": 2, "b": 1})
    assert record_checksum({"a": 1}) == hashlib.sha256(b'{"a":1}').hexdigest()


def test_leaf_and_node_are_domain_separated():
    a, b = leaf_hash(b"a"), leaf_hash(b"b")
    assert merkle_root([a, b]) != leaf_hash(a + b)


@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 7, 8, 100])
def test_inclusion_proofs_roundtrip(n):
    lines = [f"line {i}".encode() for i in range(n)]
    leaves = [leaf_hash(x) for x in lines]
    root = merkle_root(leaves).hex()
    for i, line in enumerate(lines):
        proof = inclusion_proof(leaves, i)
        assert verify_inclusion(line, proof, root)
        assert not verify_inclusion(line + b"x", proof, root)
