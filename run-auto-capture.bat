@echo off
setlocal
cd /d "%~dp0"
set "OPENSSL_CONF=%~dp0openssl-legacy.cnf"
if not exist ".venv\Scripts\mitmweb.exe" (
  echo [ERROR] Run .venv\Scripts\python.exe -m pip install mitmproxy first.
  pause
  exit /b 1
)
if not defined PORT set "PORT=10086"
set "CAPTURE_SERVICE_URL=http://127.0.0.1:%PORT%/api/credentials/import"
if defined API_TOKEN set "CAPTURE_API_TOKEN=%API_TOKEN%"
echo ============================================
echo  Auto-capture proxy : 0.0.0.0:8888
echo  Target service     : %CAPTURE_SERVICE_URL%
echo  Web UI             : http://127.0.0.1:8081
echo  Web password       : mitm2026
echo.
echo  1. Keep the balance dashboard running.
echo  2. Set the phone WiFi proxy to this computer port 8888.
echo  3. Fully close and reopen China Mobile OR China Unicom App.
echo  4. Log in successfully, then return to the dashboard.
echo  Unicom: login.htm / radomLogin.htm successful responses are imported.
echo ============================================
echo.
".venv\Scripts\mitmweb.exe" --listen-host 0.0.0.0 --listen-port 8888 --web-host 127.0.0.1 --web-port 8081 --set web_password=mitm2026 -s "tools\auto_login_capture.py"
pause
