@echo off
title AeroSentinel - Drone Security Intelligence
echo.
echo ===============================================================
echo   AEROSENTINEL // DRONE SECURITY INTELLIGENCE (SIMULATION MODE)
echo ===============================================================
echo.

cd /d "%~dp0"

if not exist ".venv" (
    echo [1/3] Creating Python virtual environment...
    python -m venv .venv
)

call .venv\Scripts\activate.bat

echo [2/3] Installing / verifying dependencies...
python -m pip install --upgrade pip --quiet
pip install -r requirements.txt --quiet

if not exist ".env" (
    if exist ".env.example" (
        copy .env.example .env >nul
        echo Created .env from .env.example (optional: add GEMINI_API_KEY).
    )
)

echo [3/3] Launching AeroSentinel on http://localhost:8501 ...
streamlit run app.py --server.port 8501
pause
