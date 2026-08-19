"""Transaction verification, submission, and ledger integrity helpers."""

from datetime import datetime

from core import transaction as transaction_module
from core import secure_payload
from crypto_core import ecdsa_wallet, hashing
from storage import db


def submit_transaction(transaction: dict, public_key) -> dict:
    """Verify and submit a transaction, returning its acceptance result."""
    sender = transaction["sender"]
    receiver = transaction["receiver"]
    amount = transaction["amount"]
    ledger_amount = float(amount)
    nonce = transaction["nonce"]
    signature = transaction["signature"]

    # Rebuilding the signed bytes proves the signature covers these exact
    # transaction fields and prevents modified transactions from being accepted.
    transaction_bytes = transaction_module.serialize_transaction(
        sender,
        receiver,
        amount,
        nonce,
    )
    if not ecdsa_wallet.verify_signature(public_key, transaction_bytes, signature):
        return {"accepted": False, "reason": "invalid signature"}

    # A valid signature must be accepted only once, preventing replay attacks.
    if db.is_signature_used(signature):
        return {"accepted": False, "reason": "replay attack detected"}

    # Reject zero and negative transfers so balances cannot be manipulated.
    if amount <= 0:
        return {"accepted": False, "reason": "invalid amount"}

    # The sender must have enough funds before the transfer can be recorded.
    sender_wallet = db.get_wallet_by_account(sender)
    if sender_wallet is None or sender_wallet["balance"] < amount:
        return {"accepted": False, "reason": "insufficient balance"}

    receiver_wallet = db.get_wallet_by_account(receiver)
    if receiver_wallet is None or not receiver_wallet["rsa_public_key"]:
        return {
            "accepted": False,
            "reason": "receiver encryption key unavailable",
        }

    ledger_entries = db.get_ledger()
    prev_hash = ledger_entries[-1]["hash"] if ledger_entries else "0" * 64
    timestamp = datetime.utcnow().isoformat()
    entry_hash = hashing.compute_entry_hash(
        prev_hash,
        sender,
        receiver,
        ledger_amount,
        nonce,
        timestamp,
    )
    encrypted_payload, encrypted_aes_key = secure_payload.encrypt_payload(
        bytes.fromhex(receiver_wallet["rsa_public_key"]),
        transaction_bytes,
    )

    # Plaintext fields remain for hash-chaining and demo transparency; the
    # encrypted fields demonstrate real hybrid-encryption confidentiality.
    db.insert_ledger_entry(
        account_from=sender,
        account_to=receiver,
        amount=ledger_amount,
        nonce=nonce,
        signature=signature,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        timestamp=timestamp,
        encrypted_payload=encrypted_payload,
        encrypted_aes_key=encrypted_aes_key,
    )
    db.insert_used_signature(signature)
    db.update_balance(sender, -ledger_amount)
    db.update_balance(receiver, ledger_amount)

    return {"accepted": True, "reason": "transaction accepted"}


def reveal_transaction(entry_id: int, rsa_private_key) -> bytes:
    """Decrypt and return the original transaction bytes for a ledger entry."""
    entry = db.get_ledger_entry(entry_id)
    if entry is None:
        raise ValueError(f"ledger entry {entry_id} not found")
    if not entry["encrypted_payload"] or not entry["encrypted_aes_key"]:
        raise ValueError(f"ledger entry {entry_id} has no encrypted payload")
    return secure_payload.decrypt_payload(
        rsa_private_key,
        entry["encrypted_payload"],
        entry["encrypted_aes_key"],
    )


def get_ledger() -> list:
    """Return every ledger entry as a list of ordinary dictionaries."""
    return [dict(entry) for entry in db.get_ledger()]


def validate_ledger() -> dict:
    """Validate the ledger and return detailed hash-chain results.

    An entry counts as verified only when its hash was recomputed and matched
    the stored hash, and its ``prev_hash`` correctly links to the preceding
    entry (or the genesis hash for the first entry).
    """
    previous_hash = "0" * 64
    entries = db.get_ledger()
    for verified_entries, entry in enumerate(entries):
        # Recomputing each hash detects changes to its fields or to the chain.
        expected_hash = hashing.compute_entry_hash(
            previous_hash,
            entry["account_from"],
            entry["account_to"],
            entry["amount"],
            entry["nonce"],
            entry["timestamp"],
        )
        # A mismatch proves that this entry or its chain link was changed.
        if entry["prev_hash"] != previous_hash or entry["hash"] != expected_hash:
            return {
                "valid": False,
                "total_entries": len(entries),
                "verified_entries": verified_entries,
                "reason": f"tampered at entry {entry['id']}",
                "failed_entry_id": entry["id"],
            }
        previous_hash = entry["hash"]

    return {
        "valid": True,
        "total_entries": len(entries),
        "verified_entries": len(entries),
        "reason": "ledger intact",
        "failed_entry_id": None,
    }
