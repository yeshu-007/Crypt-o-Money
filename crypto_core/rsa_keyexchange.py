"""RSA-OAEP helpers for transmitting one-time AES session keys."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def generate_rsa_keypair() -> tuple:
    """Generate and return a 2048-bit RSA ``(private_key, public_key)`` pair."""
    # 2048 bits is the minimum commonly accepted safe RSA size and balances
    # security with practical key-generation and encryption performance.
    # 65537 is the standard, well-audited public exponent choice.
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    return private_key, private_key.public_key()


def encrypt_aes_key(rsa_public_key, aes_key: bytes) -> bytes:
    """Encrypt a 32-byte AES session key with RSA-OAEP and SHA-256."""
    if len(aes_key) != 32:
        raise ValueError("aes_key must be exactly 32 bytes")

    # Raw RSA is deterministic and malleable; OAEP adds randomness and
    # integrity protection to make key transport secure.
    return rsa_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def decrypt_aes_key(rsa_private_key, encrypted_aes_key: bytes) -> bytes:
    """Decrypt an RSA-OAEP-wrapped AES session key and return its 32 bytes."""
    # Decryption exceptions intentionally propagate so callers know when key
    # transport or authentication has failed.
    aes_key = rsa_private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    if len(aes_key) != 32:
        raise ValueError("decrypted AES key must be exactly 32 bytes")
    return aes_key


def serialize_rsa_public_key(public_key) -> bytes:
    """Serialize an RSA public key to PEM-encoded SubjectPublicKeyInfo bytes."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def deserialize_rsa_public_key(public_key_bytes: bytes):
    """Deserialize PEM-encoded RSA public-key bytes into a key object."""
    return serialization.load_pem_public_key(public_key_bytes)

