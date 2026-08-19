"""ECDSA key generation, serialization, signing, and verification."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def generate_keypair() -> tuple:
    """Generate and return an ECDSA ``(private_key, public_key)`` pair."""
    # SECP256K1 is the standard curve used by Bitcoin and Ethereum and is
    # well-audited and widely supported by cryptographic tooling.
    private_key = ec.generate_private_key(ec.SECP256K1())
    return private_key, private_key.public_key()


def serialize_private_key(private_key) -> bytes:
    """Serialize an ECDSA private key as unencrypted PKCS8 PEM bytes."""
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def deserialize_private_key(pem_bytes: bytes):
    """Load an ECDSA private key from unencrypted PEM bytes."""
    return serialization.load_pem_private_key(pem_bytes, password=None)


def serialize_public_key(public_key) -> bytes:
    """Serialize a public key as uncompressed X9.62 point bytes."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )


def sign_transaction(private_key, transaction_bytes: bytes) -> str:
    """Sign transaction bytes with ECDSA and SHA-256, returning hex text."""
    signature = private_key.sign(
        transaction_bytes,
        ec.ECDSA(hashes.SHA256()),
    )
    return signature.hex()


def verify_signature(
    public_key,
    transaction_bytes: bytes,
    signature_hex: str,
) -> bool:
    """Return whether a hex-encoded signature validates the transaction.

    Verification returns a boolean instead of raising so the caller can
    decide how to handle invalid or malformed signatures.
    """
    try:
        public_key.verify(
            bytes.fromhex(signature_hex),
            transaction_bytes,
            ec.ECDSA(hashes.SHA256()),
        )
        return True
    except Exception:
        return False
