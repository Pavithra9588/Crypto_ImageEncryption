"""Flask web application for Image and Document Encryption and Decryption using AES-256."""

import io
import mimetypes
import os
import secrets
import uuid
from pathlib import Path

from cryptography.exceptions import InvalidTag
from flask import Flask, jsonify, render_template, request, send_file, session
from PIL import Image
from werkzeug.utils import secure_filename

from encryption.aes_encryption import decrypt_bytes, encrypt_bytes, parse_encrypted_header, sha256_hex
from encryption.aes_visualization import decrypt_block_visual, encrypt_block_visual
from encryption.key_derivation import PBKDF2_ITERATIONS, mask_key

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
ENCRYPTED_DIR = BASE_DIR / "encrypted"
TEMP_DIR = BASE_DIR / "temp"

for _d in (UPLOAD_DIR, ENCRYPTED_DIR, TEMP_DIR):
    _d.mkdir(parents=True, exist_ok=True)

ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "pdf", "doc", "docx", "ppt", "pptx"}
MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024  # 25 MB

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE_BYTES

# In-memory token map for safe, path-traversal-proof downloads
DOWNLOAD_REGISTRY = {}


def _allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def _file_category(ext: str) -> str:
    ext = ext.lower()
    if ext in {"jpg", "jpeg", "png"}:
        return "Image"
    if ext in {"pdf", "doc", "docx"}:
        return "Document"
    if ext in {"ppt", "pptx"}:
        return "Presentation"
    return "Binary"


def _get_session_stats() -> dict:
    return {
        "encrypted_count": session.get("encrypted_count", 0),
        "decrypted_count": session.get("decrypted_count", 0),
    }


@app.route("/")
def index():
    return render_template("index.html", stats=_get_session_stats(), active_page="dashboard")


@app.route("/encrypt")
def encrypt_page():
    return render_template("encrypt.html", active_page="encrypt")


@app.route("/decrypt")
def decrypt_page():
    return render_template("decrypt.html", active_page="decrypt")


@app.route("/api/stats")
def api_stats():
    return jsonify(_get_session_stats())


@app.route("/api/encrypt", methods=["POST"])
def api_encrypt():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded."}), 400

    file = request.files["file"]
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    if not file or not file.filename:
        return jsonify({"error": "No file selected."}), 400

    safe_name = secure_filename(file.filename)
    if not safe_name or not _allowed_file(safe_name):
        return jsonify(
            {"error": "Unsupported file type. Allowed: JPG, JPEG, PNG, PDF, DOC, DOCX, PPT, PPTX."}
        ), 400

    if not password or len(password) < 4:
        return jsonify({"error": "Password must be at least 4 characters long."}), 400

    if password != confirm_password:
        return jsonify({"error": "Passwords do not match."}), 400

    raw_data = file.read()
    if len(raw_data) == 0:
        return jsonify({"error": "Uploaded file is empty."}), 400
    if len(raw_data) > MAX_FILE_SIZE_BYTES:
        return jsonify({"error": "File exceeds the 25 MB size limit."}), 400

    ext = safe_name.rsplit(".", 1)[1].lower()
    image_info = None
    if ext in {"jpg", "jpeg", "png"}:
        try:
            with Image.open(io.BytesIO(raw_data)) as img:
                image_info = {"width": img.width, "height": img.height, "format": img.format, "mode": img.mode}
        except Exception:
            image_info = None

    result = encrypt_bytes(raw_data, password, original_filename=safe_name, original_ext=ext)

    encrypted_filename = f"{safe_name}.aes"
    token = uuid.uuid4().hex
    encrypted_path = ENCRYPTED_DIR / f"{token}_{encrypted_filename}"
    encrypted_path.write_bytes(result["encrypted_bytes"])

    DOWNLOAD_REGISTRY[token] = {
        "path": str(encrypted_path),
        "download_name": encrypted_filename,
        "kind": "encrypted",
    }

    session["encrypted_count"] = session.get("encrypted_count", 0) + 1

    # Educational AES-256 block visualization using first 16 bytes (padded if < 16)
    # and a separate random demonstration key (never the real derived key).
    first_16 = raw_data[:16].ljust(16, b"\x00")
    demo_key = os.urandom(32)
    visual = encrypt_block_visual(first_16, demo_key)

    first_32 = raw_data[:32]
    return jsonify(
        {
            "success": True,
            "filename": safe_name,
            "encrypted_filename": encrypted_filename,
            "extension": ext.upper(),
            "file_type": _file_category(ext),
            "original_size": result["original_len"],
            "encrypted_size": len(result["encrypted_bytes"]),
            "ciphertext_size": result["ciphertext_len"],
            "image_info": image_info,
            "sha256_original": result["sha256_original"],
            "salt_hex": result["salt"].hex().upper(),
            "nonce_hex": result["nonce"].hex().upper(),
            "tag_hex": result["tag"].hex().upper(),
            "iterations": result["iterations"],
            "masked_key": mask_key(os.urandom(32)),
            "first_32_hex": " ".join(f"{b:02X}" for b in first_32),
            "first_8_binary": [f"{b:08b}" for b in first_32[:8]],
            "ciphertext_preview_hex": " ".join(
                f"{b:02X}" for b in result["encrypted_bytes"][58:90]
            ),
            "download_url": f"/api/download/{token}",
            "visualization": visual,
            "stats": _get_session_stats(),
        }
    )


@app.route("/api/decrypt", methods=["POST"])
def api_decrypt():
    if "file" not in request.files:
        return jsonify({"error": "No encrypted file uploaded."}), 400

    file = request.files["file"]
    password = request.form.get("password", "")

    if not file or not file.filename:
        return jsonify({"error": "No file selected."}), 400

    safe_name = secure_filename(file.filename)
    if not safe_name.lower().endswith(".aes"):
        return jsonify({"error": "Please upload a valid .aes encrypted file."}), 400

    if not password:
        return jsonify({"error": "Please enter the decryption password."}), 400

    encrypted_data = file.read()
    try:
        header_info = parse_encrypted_header(encrypted_data)
        result = decrypt_bytes(encrypted_data, password)
    except InvalidTag:
        return jsonify(
            {
                "error": "DECRYPTION FAILED: Incorrect password or file integrity verification failed."
            }
        ), 400
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    original_filename = secure_filename(result["original_filename"]) or "decrypted_file"

    if not result["integrity_verified"]:
        return jsonify({"error": "ERROR: File integrity verification failed."}), 400

    token = uuid.uuid4().hex
    temp_path = TEMP_DIR / f"{token}_{original_filename}"
    temp_path.write_bytes(result["decrypted_bytes"])

    DOWNLOAD_REGISTRY[token] = {
        "path": str(temp_path),
        "download_name": original_filename,
        "kind": "decrypted",
    }

    session["decrypted_count"] = session.get("decrypted_count", 0) + 1

    # Educational reverse-order AES-256 block decryption visualization
    demo_block = header_info["ciphertext"][:16].ljust(16, b"\x00")
    demo_key = os.urandom(32)
    visual_dec = decrypt_block_visual(demo_block, demo_key)

    return jsonify(
        {
            "success": True,
            "encrypted_filename": safe_name,
            "original_filename": original_filename,
            "encrypted_size": len(encrypted_data),
            "decrypted_size": len(result["decrypted_bytes"]),
            "salt_hex": result["salt"].hex().upper(),
            "nonce_hex": result["nonce"].hex().upper(),
            "tag_hex": result["tag"].hex().upper(),
            "iterations": result["iterations"],
            "sha256_original": result["sha256_original"],
            "sha256_decrypted": result["sha256_decrypted"],
            "integrity_verified": result["integrity_verified"],
            "download_url": f"/api/download/{token}",
            "visualization": visual_dec,
            "stats": _get_session_stats(),
        }
    )


@app.route("/api/download/<token>")
def api_download(token: str):
    entry = DOWNLOAD_REGISTRY.get(token)
    if not entry or not os.path.exists(entry["path"]):
        return jsonify({"error": "Download link expired or invalid."}), 404

    mime_type = mimetypes.guess_type(entry["download_name"])[0] or "application/octet-stream"
    return send_file(
        entry["path"],
        mimetype=mime_type,
        as_attachment=True,
        download_name=entry["download_name"],
    )


@app.route("/api/visualize-block", methods=["POST"])
def api_visualize_block():
    payload = request.get_json(silent=True) or {}
    pt_hex = (payload.get("plaintext_hex") or "").replace(" ", "").strip()
    key_hex = (payload.get("key_hex") or "").replace(" ", "").strip()

    try:
        pt = bytes.fromhex(pt_hex) if pt_hex else os.urandom(16)
        key = bytes.fromhex(key_hex) if key_hex else os.urandom(32)
        if len(pt) != 16:
            return jsonify({"error": "Plaintext must be exactly 16 bytes (32 hex chars)."}), 400
        if len(key) != 32:
            return jsonify({"error": "AES-256 key must be exactly 32 bytes (64 hex chars)."}), 400
    except ValueError:
        return jsonify({"error": "Invalid hexadecimal input."}), 400

    enc_vis = encrypt_block_visual(pt, key)
    ct_bytes = bytes.fromhex(enc_vis["ciphertext_hex"])
    dec_vis = decrypt_block_visual(ct_bytes, key)

    return jsonify({"encrypt": enc_vis, "decrypt": dec_vis})


@app.route("/api/run-self-test", methods=["POST"])
def api_run_self_test():
    """Run the 9 required cryptographic verification tests."""
    tests = []
    password = "CollegeCryptoProject#2026"

    # Tests 1-5: Simulated binary payloads for JPG, PNG, PDF, DOCX, PPTX
    sample_formats = [
        ("TEST 1: JPG Image Encrypt & Decrypt", b"\xFF\xD8\xFF\xE0" + os.urandom(512)),
        ("TEST 2: PNG Image Encrypt & Decrypt", b"\x89PNG\r\n\x1a\n" + os.urandom(512)),
        ("TEST 3: PDF Document Encrypt & Decrypt", b"%PDF-1.7\n" + os.urandom(512)),
        ("TEST 4: DOCX Document Encrypt & Decrypt", b"PK\x03\x04" + os.urandom(512)),
        ("TEST 5: PPTX Presentation Encrypt & Decrypt", b"PK\x03\x04" + os.urandom(512)),
    ]

    for name, data in sample_formats:
        enc = encrypt_bytes(data, password)
        dec = decrypt_bytes(enc["encrypted_bytes"], password)
        passed = dec["decrypted_bytes"] == data and enc["sha256_original"] == dec["sha256_decrypted"]
        tests.append({"name": name, "passed": passed, "detail": f"SHA-256: {dec['sha256_decrypted'][:16]}..."})

    # TEST 6: Incorrect password
    sample = os.urandom(256)
    enc = encrypt_bytes(sample, password)
    try:
        decrypt_bytes(enc["encrypted_bytes"], "WrongPassword!")
        tests.append({"name": "TEST 6: Incorrect Password Rejection", "passed": False, "detail": "Unexpectedly succeeded"})
    except InvalidTag:
        tests.append({"name": "TEST 6: Incorrect Password Rejection", "passed": True, "detail": "Authentication verification failed as expected"})

    # TEST 7: Modify 1 byte in encrypted file
    tampered = bytearray(enc["encrypted_bytes"])
    tampered[-1] ^= 0xFF
    try:
        decrypt_bytes(bytes(tampered), password)
        tests.append({"name": "TEST 7: Tampered Ciphertext Detection", "passed": False, "detail": "Tampering not detected"})
    except InvalidTag:
        tests.append({"name": "TEST 7: Tampered Ciphertext Detection", "passed": True, "detail": "1-byte modification detected by GCM tag"})

    # TEST 8: Encrypt same data twice with same password -> different ciphertexts
    enc1 = encrypt_bytes(sample, password)
    enc2 = encrypt_bytes(sample, password)
    diff_ct = enc1["encrypted_bytes"] != enc2["encrypted_bytes"]
    tests.append({
        "name": "TEST 8: Unique Salt & Nonce Per Encryption",
        "passed": diff_ct,
        "detail": "Distinct ciphertexts generated for identical plaintext & password",
    })

    # TEST 9: SHA-256 Integrity Check
    dec1 = decrypt_bytes(enc1["encrypted_bytes"], password)
    integrity_ok = enc1["sha256_original"] == dec1["sha256_decrypted"]
    tests.append({
        "name": "TEST 9: SHA-256 File Integrity Verification",
        "passed": integrity_ok,
        "detail": "FILE INTEGRITY VERIFIED SUCCESSFULLY" if integrity_ok else "Hash mismatch",
    })

    return jsonify({"tests": tests, "all_passed": all(t["passed"] for t in tests)})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
