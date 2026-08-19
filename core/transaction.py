"""Transaction construction and signing helpers."""

import json

from crypto_core import ecdsa_wallet


def serialize_transaction(
    sender: str,
    receiver: str,
    amount: float,
    nonce: int,
) -> bytes:
    """Serialize transaction fields deterministically into UTF-8 bytes."""
    transaction = {
        "sender": sender,
        "receiver": receiver,
        "amount": amount,
        "nonce": nonce,
    }
    # Verification must re-derive these exact bytes; any difference causes
    # signature verification to fail, even for an otherwise valid transaction.
    return json.dumps(
        transaction,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def create_transaction(
    private_key,
    sender_account: str,
    receiver_account: str,
    amount: float,
    nonce: int,
) -> dict:
    """Build and sign a transaction, returning its fields and signed bytes."""
    transaction_bytes = serialize_transaction(
        sender_account,
        receiver_account,
        amount,
        nonce,
    )
    signature = ecdsa_wallet.sign_transaction(private_key, transaction_bytes)

    # Deterministic serialization is critical because signing and verification
    # must hash the exact same bytes.
    # The nonce prevents replay of an old, valid transaction.
    return {
        "sender": sender_account,
        "receiver": receiver_account,
        "amount": amount,
        "nonce": nonce,
        "signature": signature,
        "transaction_bytes": transaction_bytes,
    }

