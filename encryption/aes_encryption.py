"""Real AES-256-GCM authenticated file encryption and decryption."""

import hashlib
import os
import struct
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encryption.key_derivation import (
    PBKDF2_ITERATIONS,
    SALT_SIZE,
    derive_key,
    generate_salt,
)

MAGIC_HEADER = b"AES256GCM"
FORMAT_VERSION = 2
NONCE_SIZE = 12  # 96-bit nonce recommended for AES-GCM
TAG_SIZE = 16    # 128-bit authentication tag
SHA256_SIZE = 32

# Fixed prefix: 9B magic + 1B version + 4B iterations + 16B salt + 12B nonce + 16B tag + 32B orig_sha256 + 2B name_len + 2B ext_len
PREFIX_STRUCT = struct.Struct(">9sBI16s12s16s32sHH")


def sha256_hex(data: bytes) -> str:
    """Compute SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def encrypt_bytes(
    data: bytes,
    password: str,
    original_filename: str = "file",
    original_ext: str = "",
) -> dict:
    """Encrypt raw bytes using AES-256-GCM with PBKDF2-HMAC-SHA256 key derivation."""
    salt = generate_salt()
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt, PBKDF2_ITERATIONS)

    orig_sha256_bytes = hashlib.sha256(data).digest()
    name_bytes = original_filename.encode("utf-8")
    ext_bytes = original_ext.encode("utf-8")

    # Authenticate metadata (without tag) as AAD
    aad = (
        MAGIC_HEADER
        + struct.pack(">BI", FORMAT_VERSION, PBKDF2_ITERATIONS)
        + salt
        + nonce
        + orig_sha256_bytes
        + struct.pack(">HH", len(name_bytes), len(ext_bytes))
        + name_bytes
        + ext_bytes
    )

    aesgcm = AESGCM(key)
    ct_with_tag = aesgcm.encrypt(nonce, data, aad)

    ciphertext = ct_with_tag[:-TAG_SIZE]
    tag = ct_with_tag[-TAG_SIZE:]

    prefix = PREFIX_STRUCT.pack(
        MAGIC_HEADER,
        FORMAT_VERSION,
        PBKDF2_ITERATIONS,
        salt,
        nonce,
        tag,
        orig_sha256_bytes,
        len(name_bytes),
        len(ext_bytes),
    )
    encrypted_blob = prefix + name_bytes + ext_bytes + ciphertext

    return {
        "encrypted_bytes": encrypted_blob,
        "salt": salt,
        "nonce": nonce,
        "tag": tag,
        "iterations": PBKDF2_ITERATIONS,
        "version": FORMAT_VERSION,
        "original_filename": original_filename,
        "original_ext": original_ext,
        "ciphertext_len": len(ciphertext),
        "original_len": len(data),
        "sha256_original": orig_sha256_bytes.hex(),
    }


def parse_encrypted_header(encrypted_data: bytes) -> dict:
    """Parse and validate the binary header of an .aes file without decrypting."""
    if len(encrypted_data) < PREFIX_STRUCT.size:
        raise ValueError("Invalid encrypted file: file is too small or corrupted.")

    (
        magic,
        version,
        iterations,
        salt,
        nonce,
        tag,
        orig_sha256_bytes,
        name_len,
        ext_len,
    ) = PREFIX_STRUCT.unpack(encrypted_data[: PREFIX_STRUCT.size])

    if magic != MAGIC_HEADER:
        raise ValueError("Invalid encrypted file: unrecognized file format header.")
    if version != FORMAT_VERSION:
        raise ValueError(f"Unsupported encrypted file version: {version}.")

    meta_end = PREFIX_STRUCT.size + name_len + ext_len
    if len(encrypted_data) < meta_end:
        raise ValueError("Invalid encrypted file: missing or truncated metadata.")

    name_bytes = encrypted_data[PREFIX_STRUCT.size : PREFIX_STRUCT.size + name_len]
    ext_bytes = encrypted_data[PREFIX_STRUCT.size + name_len : meta_end]
    ciphertext = encrypted_data[meta_end:]

    return {
        "version": version,
        "iterations": iterations,
        "salt": salt,
        "nonce": nonce,
        "tag": tag,
        "orig_sha256_bytes": orig_sha256_bytes,
        "original_filename": name_bytes.decode("utf-8", errors="replace"),
        "original_ext": ext_bytes.decode("utf-8", errors="replace"),
        "name_bytes": name_bytes,
        "ext_bytes": ext_bytes,
        "ciphertext": ciphertext,
        "ciphertext_len": len(ciphertext),
    }


def decrypt_bytes(encrypted_data: bytes, password: str) -> dict:
    """Decrypt and authenticate an .aes binary blob using AES-256-GCM."""
    parsed = parse_encrypted_header(encrypted_data)
    key = derive_key(password, parsed["salt"], parsed["iterations"])

    aad = (
        MAGIC_HEADER
        + struct.pack(">BI", parsed["version"], parsed["iterations"])
        + parsed["salt"]
        + parsed["nonce"]
        + parsed["orig_sha256_bytes"]
        + struct.pack(">HH", len(parsed["name_bytes"]), len(parsed["ext_bytes"]))
        + parsed["name_bytes"]
        + parsed["ext_bytes"]
    )
    aesgcm = AESGCM(key)
    ct_with_tag = parsed["ciphertext"] + parsed["tag"]

    try:
        plaintext = aesgcm.decrypt(parsed["nonce"], ct_with_tag, aad)
    except InvalidTag as exc:
        raise InvalidTag(
            "DECRYPTION FAILED: Incorrect password or file integrity verification failed."
        ) from exc

    decrypted_sha256 = sha256_hex(plaintext)
    original_sha256 = parsed["orig_sha256_bytes"].hex()

    return {
        "decrypted_bytes": plaintext,
        "original_filename": parsed["original_filename"],
        "original_ext": parsed["original_ext"],
        "salt": parsed["salt"],
        "nonce": parsed["nonce"],
        "tag": parsed["tag"],
        "version": parsed["version"],
        "iterations": parsed["iterations"],
        "sha256_original": original_sha256,
        "sha256_decrypted": decrypted_sha256,
        "integrity_verified": original_sha256 == decrypted_sha256,
    }
