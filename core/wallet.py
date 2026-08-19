"""Wallet creation and lookup service."""

from crypto_core import ecdsa_wallet, hashing, rsa_keyexchange
from storage import db


def create_wallet(initial_balance: float = 0.0) -> dict:
    """Create, persist, and return a new ECDSA wallet."""
    private_key, public_key = ecdsa_wallet.generate_keypair()
    public_key_bytes = ecdsa_wallet.serialize_public_key(public_key)
    wallet_address = hashing.derive_address(public_key_bytes)
    public_key_hex = public_key_bytes.hex()
    rsa_private_key, rsa_public_key = rsa_keyexchange.generate_rsa_keypair()
    rsa_public_key_bytes = rsa_keyexchange.serialize_rsa_public_key(rsa_public_key)
    rsa_public_key_hex = rsa_public_key_bytes.hex()

    account_number = db.insert_wallet(
        wallet_address=wallet_address,
        public_key=public_key_hex,
        balance=initial_balance,
        rsa_public_key=rsa_public_key_hex,
    )

    # Neither private key is stored in the database; only the user holds them.
    return {
        "account_number": account_number,
        "wallet_address": wallet_address,
        "public_key_bytes": public_key_hex,
        "private_key": private_key,
        "rsa_private_key": rsa_private_key,
    }


def get_wallet(account_number: str) -> dict | None:
    """Load a wallet by account number, or return ``None`` if it is missing."""
    wallet = db.get_wallet_by_account(account_number)
    if wallet is None:
        return None

    return {
        "account_number": wallet["account_number"],
        "wallet_address": wallet["wallet_address"],
        "public_key": wallet["public_key"],
        "rsa_public_key": wallet["rsa_public_key"],
        "balance": wallet["balance"],
    }
