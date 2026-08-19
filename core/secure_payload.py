"""Hybrid AES-GCM and RSA-OAEP encryption for transaction payloads."""

import os

from crypto_core import aes_channel, rsa_keyexchange


def encrypt_payload(
    receiver_rsa_public_key_bytes: bytes,
    transaction_bytes: bytes,
) -> tuple:
    """Encrypt transaction bytes with AES-GCM and wrap the AES key with RSA."""
    aes_key = os.urandom(32)
    encrypted_payload = aes_channel.encrypt(aes_key, transaction_bytes)
    rsa_public_key = rsa_keyexchange.deserialize_rsa_public_key(
        receiver_rsa_public_key_bytes
    )
    encrypted_aes_key = rsa_keyexchange.encrypt_aes_key(rsa_public_key, aes_key)
    return encrypted_payload.hex(), encrypted_aes_key.hex()


def decrypt_payload(
    receiver_rsa_private_key,
    encrypted_payload_hex: str,
    encrypted_aes_key_hex: str,
) -> bytes:
    """Decrypt an RSA-wrapped AES key and use it to decrypt the payload."""
    encrypted_aes_key = bytes.fromhex(encrypted_aes_key_hex)
    aes_key = rsa_keyexchange.decrypt_aes_key(
        receiver_rsa_private_key,
        encrypted_aes_key,
    )
    encrypted_payload = bytes.fromhex(encrypted_payload_hex)
    return aes_channel.decrypt(aes_key, encrypted_payload)

