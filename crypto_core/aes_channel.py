"""Authenticated AES-GCM encryption helpers."""

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt(key: bytes, plaintext: bytes) -> bytes:
    """Encrypt plaintext with a 32-byte AES-256 key and return nonce plus ciphertext."""
    if len(key) != 32:
        raise ValueError("key must be exactly 32 bytes for AES-256")

    # A fresh nonce is required for every call; reusing one breaks GCM's
    # authentication guarantee completely.
    nonce = os.urandom(12)

    # AES-GCM is preferred over CBC or CTR because it provides authenticated
    # encryption and detects tampering, while those modes do not by themselves.
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return nonce + ciphertext


def decrypt(key: bytes, ciphertext_with_nonce: bytes) -> bytes:
    """Decrypt nonce-prefixed AES-GCM ciphertext with a 32-byte AES-256 key."""
    if len(key) != 32:
        raise ValueError("key must be exactly 32 bytes for AES-256")
    if len(ciphertext_with_nonce) < 12:
        raise ValueError("ciphertext must contain a 12-byte nonce")

    nonce = ciphertext_with_nonce[:12]
    ciphertext = ciphertext_with_nonce[12:]

    # Let InvalidTag propagate: silently catching it hides tampering, and the
    # caller must know that authentication failed.
    return AESGCM(key).decrypt(nonce, ciphertext, None)

