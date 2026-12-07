from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Sequence, Tuple
from eth_abi import encode
from eth_utils import keccak


def to_hex(data: bytes) -> str:
    return "0x" + data.hex()


def from_hex(hex_str: str) -> bytes:
    clean = hex_str[2:] if hex_str.startswith(("0x", "0X")) else hex_str
    return bytes.fromhex(clean)


def compute_credential_id(institution_did: str, prn: str, cohort_year: int, version_salt: bytes) -> bytes:
    """Derive a 32-byte opaque credentialId with zero PII recoverable from the hash."""
    return keccak(
        encode(
            ["string", "string", "uint256", "bytes32"],
            [institution_did, prn, cohort_year, version_salt],
        )
    )


def compute_leaf(claim_key: str, claim_value: str, salt: bytes) -> bytes:
    """
    OpenZeppelin StandardMerkleTree-compatible double-hashed salted leaf:
      leaf = keccak256(bytes.concat(keccak256(abi.encode(claimKey, claimValue, salt))))
    Matches Solidity:
      bytes32 inner = keccak256(abi.encode(claimKey, claimValue, salt));
      bytes32 leaf = keccak256(bytes.concat(inner));
    """
    if len(salt) != 32:
        raise ValueError(f"Salt must be exactly 32 bytes, got {len(salt)}")
    inner = keccak(encode(["string", "string", "bytes32"], [claim_key, claim_value, salt]))
    return keccak(inner)


def hash_pair(a: bytes, b: bytes) -> bytes:
    """Sort sibling hashes lexicographically so Solidity MerkleProof.verifyCalldata works without direction flags."""
    return keccak(a + b) if a < b else keccak(b + a)


@dataclass
class MerkleLeafEntry:
    claim_key: str
    claim_value: str
    salt: bytes
    leaf_hash: bytes
    leaf_index: int


class SaltedMerkleTree:
    """Per-student salted Merkle tree matching OpenZeppelin MerkleProof.verifyCalldata."""

    def __init__(self, entries: Sequence[Tuple[str, str, bytes]]) -> None:
        if not entries:
            raise ValueError("Cannot build Merkle tree with zero claims")

        # Canonical ordering by claim_key ensures deterministic tree construction
        sorted_entries = sorted(entries, key=lambda item: item[0])
        self.leaves: List[MerkleLeafEntry] = []
        for idx, (key, val, salt) in enumerate(sorted_entries):
            leaf_hash = compute_leaf(key, val, salt)
            self.leaves.append(
                MerkleLeafEntry(
                    claim_key=key,
                    claim_value=val,
                    salt=salt,
                    leaf_hash=leaf_hash,
                    leaf_index=idx,
                )
            )

        self._by_key: Dict[str, MerkleLeafEntry] = {e.claim_key: e for e in self.leaves}
        self._levels: List[List[bytes]] = self._build_levels([e.leaf_hash for e in self.leaves])

    @staticmethod
    def _build_levels(bottom_level: List[bytes]) -> List[List[bytes]]:
        levels: List[List[bytes]] = [list(bottom_level)]
        current = list(bottom_level)
        while len(current) > 1:
            nxt: List[bytes] = []
            for i in range(0, len(current), 2):
                if i + 1 < len(current):
                    nxt.append(hash_pair(current[i], current[i + 1]))
                else:
                    # Odd node promoted directly to next level (no leaf duplication)
                    nxt.append(current[i])
            levels.append(nxt)
            current = nxt
        return levels

    @property
    def root(self) -> bytes:
        return self._levels[-1][0]

    @property
    def root_hex(self) -> str:
        return to_hex(self.root)

    def get_proof(self, claim_key: str) -> List[bytes]:
        if claim_key not in self._by_key:
            raise KeyError(f"Claim key '{claim_key}' not found in Merkle tree")
        idx = self._by_key[claim_key].leaf_index
        proof: List[bytes] = []
        for level in self._levels[:-1]:
            sibling_idx = idx ^ 1
            if sibling_idx < len(level):
                proof.append(level[sibling_idx])
            idx //= 2
        return proof

    def get_proof_hex(self, claim_key: str) -> List[str]:
        return [to_hex(p) for p in self.get_proof(claim_key)]

    @staticmethod
    def verify_proof(leaf: bytes, proof: Sequence[bytes], root: bytes) -> bool:
        computed = leaf
        for sibling in proof:
            computed = hash_pair(computed, sibling)
        return computed == root

