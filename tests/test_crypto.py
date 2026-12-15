"""Automated verification of NIST FIPS 197 AES-256 test vectors, AES-256-GCM, and Flask routes."""

import io
import os
from cryptography.exceptions import InvalidTag

from app import app
from encryption.aes_encryption import decrypt_bytes, encrypt_bytes
from encryption.aes_visualization import decrypt_block_visual, encrypt_block_visual


def test_nist_fips_197_aes256_vector():
    """Verify AES-256 block cipher against NIST FIPS 197 Appendix C.3."""
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    expected_ct = "8EA2B7CA516745BFEAFC49904B496089"

    enc = encrypt_block_visual(pt, key)
    assert enc["ciphertext_hex"] == expected_ct
    assert len(enc["rounds"]) == 15  # Initial AddRoundKey + 14 rounds
    assert len(enc["round_keys"]) == 15

    dec = decrypt_block_visual(bytes.fromhex(expected_ct), key)
    assert dec["plaintext_hex"] == pt.hex().upper()


def test_aes_gcm_roundtrip_and_tamper():
    data = b"Secret binary payload " + os.urandom(128)
    enc = encrypt_bytes(data, "StrongPass123")
    dec = decrypt_bytes(enc["encrypted_bytes"], "StrongPass123")
    assert dec["decrypted_bytes"] == data
    assert enc["sha256_original"] == dec["sha256_decrypted"]

    # Wrong password
    try:
        decrypt_bytes(enc["encrypted_bytes"], "WrongPass")
        assert False, "Should have raised InvalidTag"
    except InvalidTag:
        pass

    # Tampered byte
    tampered = bytearray(enc["encrypted_bytes"])
    tampered[-1] ^= 0x01
    try:
        decrypt_bytes(bytes(tampered), "StrongPass123")
        assert False, "Should have raised InvalidTag"
    except InvalidTag:
        pass


def test_flask_pages_and_api():
    client = app.test_client()
    for route in ["/", "/encrypt", "/decrypt"]:
        resp = client.get(route)
        assert resp.status_code == 200, f"Route {route} failed"

    # Test self-test endpoint
    resp = client.post("/api/run-self-test")
    assert resp.status_code == 200
    assert resp.get_json()["all_passed"] is True

    # Test upload -> encrypt -> decrypt -> download for all 8 supported formats
    formats = [
        ("sample.jpg", b"\xFF\xD8\xFF\xE0" + os.urandom(128)),
        ("sample.jpeg", b"\xFF\xD8\xFF\xE1" + os.urandom(128)),
        ("sample.png", b"\x89PNG\r\n\x1a\n" + os.urandom(128)),
        ("sample.pdf", b"%PDF-1.7\n" + os.urandom(128)),
        ("sample.docx", b"PK\x03\x04" + os.urandom(128)),
        ("sample.doc", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" + os.urandom(128)),
        ("sample.pptx", b"PK\x03\x04" + os.urandom(128)),
        ("sample.ppt", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" + os.urandom(128)),
    ]

    for fname, sample in formats:
        enc_resp = client.post(
            "/api/encrypt",
            data={
                "file": (io.BytesIO(sample), fname),
                "password": "TestPassword!99",
                "confirm_password": "TestPassword!99",
            },
            content_type="multipart/form-data",
        )
        assert enc_resp.status_code == 200
        enc_json = enc_resp.get_json()
        assert enc_json["encrypted_filename"] == f"{fname}.aes"

        dl_enc = client.get(enc_json["download_url"])
        assert dl_enc.status_code == 200

        dec_resp = client.post(
            "/api/decrypt",
            data={
                "file": (io.BytesIO(dl_enc.data), f"{fname}.aes"),
                "password": "TestPassword!99",
            },
            content_type="multipart/form-data",
        )
        assert dec_resp.status_code == 200
        dec_json = dec_resp.get_json()
        assert dec_json["original_filename"] == fname
        assert dec_json["integrity_verified"] is True
        assert dec_json["sha256_original"] == enc_json["sha256_original"]
        assert dec_json["sha256_decrypted"] == enc_json["sha256_original"]

        dl_dec = client.get(dec_json["download_url"])
        assert dl_dec.status_code == 200
        assert dl_dec.data == sample
