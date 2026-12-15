"""PBKDF2-HMAC-SHA256 key derivation and salt utilities."""

import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PBKDF2_ITERATIONS = 600_000
SALT_SIZE = 16  # 128-bit random salt
KEY_SIZE = 32   # 256-bit AES key


def generate_salt() -> bytes:
    """Generate a cryptographically secure 16-byte random salt."""
    return os.urandom(SALT_SIZE)


def derive_key(password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    """Derive a 256-bit AES key from a password and salt using PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Password must not be empty.")
    if len(salt) != SALT_SIZE:
        raise ValueError(f"Salt must be {SALT_SIZE} bytes.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def mask_key(key: bytes) -> str:
    """Return a masked representation of a 256-bit key for safe UI display."""
    hex_str = key.hex().upper()
    return f"{hex_str[:4]} {'•••• ' * 12}{hex_str[-4:]}"
