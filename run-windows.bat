@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Creating virtual environment...
    python -m venv .venv
)

".venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check -r requirements.txt

if "%HOST%"=="" set HOST=127.0.0.1
if "%PORT%"=="" set PORT=10086
if "%DATA_DIR%"=="" set DATA_DIR=.\data
if not exist ".state_key" (
    ".venv\Scripts\python.exe" -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())" > ".state_key"
)
if "%STATE_KEY%"=="" for /f "usebackq delims=" %%K in (".state_key") do set "STATE_KEY=%%K"

echo.
echo Open http://%HOST%:%PORT% in this Windows machine.
echo Press Ctrl+C to stop.
echo.

".venv\Scripts\python.exe" -m uvicorn app.main:app --host %HOST% --port %PORT%
