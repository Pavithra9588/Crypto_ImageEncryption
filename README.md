# Image and Document Encryption and Decryption Using AES-256

A complete, offline-capable Flask web application for **Cryptography and Network Security** demonstrating **real AES-256-GCM** authenticated file encryption alongside an interactive **FIPS 197 AES-256** 14-round block-cipher visualizer.

## Features
- **Real AES-256-GCM Encryption & Decryption** (`cryptography` library)
- **PBKDF2-HMAC-SHA256** key derivation (600,000 iterations, 16-byte random salt, 12-byte random nonce)
- **Supported Formats**: JPG, JPEG, PNG, PDF, DOC, DOCX, PPT, PPTX (up to 25 MB)
- **Complete 14-Round AES-256 Visualization**: Initial AddRoundKey, Rounds 1–13 (SubBytes, ShiftRows, MixColumns, AddRoundKey), Round 14 (no MixColumns), and 15-round Key Expansion
- **Automated 9-Test Verification Suite** built into the Dashboard

## Quick Start (Windows)
Double-click `run.bat` or run:
```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
Then open `http://127.0.0.1:5000` in your browser.
