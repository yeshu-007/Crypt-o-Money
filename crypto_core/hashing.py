"""Hashing helpers for wallet addresses and ledger entries."""

import hashlib
import json


def derive_address(public_key_bytes: bytes) -> str:
    """Return the SHA-256 hex digest of raw public-key bytes.

    Hashing the public key produces a shorter, fixed-length address and avoids
    exposing the full key as the wallet's user-facing identifier.
    """
    return hashlib.sha256(public_key_bytes).hexdigest()


def compute_entry_hash(
    prev_hash: str,
    account_from: str,
    account_to: str,
    amount: float,
    nonce: int,
    timestamp: str,
) -> str:
    """Return the SHA-256 hex digest for one chained ledger entry.

    Fixed serialization order matters because identical transaction data must
    always produce identical bytes and therefore the same hash.
    """
    entry_data = {
        "account_from": account_from,
        "account_to": account_to,
        "amount": amount,
        "nonce": nonce,
        "prev_hash": prev_hash,
        "timestamp": timestamp,
    }
    serialized_entry = json.dumps(
        entry_data,
        sort_keys=True,
        separators=(",", ":"),
    )

    # Including prev_hash chains entries together; changing an earlier entry
    # changes every later hash through SHA-256's avalanche effect.
    return hashlib.sha256(serialized_entry.encode("utf-8")).hexdigest()

