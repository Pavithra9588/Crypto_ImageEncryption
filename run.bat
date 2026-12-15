@echo off
echo ============================================================
echo   AES-256 Image and Document Encryption - Launcher
echo ============================================================

python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python is not installed or not in PATH.
    pause
    exit /b 1
)

if not exist "venv" (
    echo [INFO] Creating virtual environment...
    python -m venv venv
)

echo [INFO] Activating virtual environment...
call venv\Scripts\activate.bat

echo [INFO] Installing dependencies...
pip install -r requirements.txt

echo [INFO] Starting Flask server at http://127.0.0.1:5000
start "" http://127.0.0.1:5000
python app.py
