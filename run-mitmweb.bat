@echo off
setlocal
cd /d "%~dp0"
set "OPENSSL_CONF=%~dp0openssl-legacy.cnf"
if not exist ".venv\Scripts\mitmweb.exe" (
  echo [ERROR] mitmproxy is not installed in .venv
  echo Run: .venv\Scripts\python.exe -m pip install mitmproxy
  pause
  exit /b 1
)
echo ============================================
echo  mitmweb proxy : 0.0.0.0:8888
echo  Web UI        : http://127.0.0.1:8081
echo  Web password  : mitm2026
echo ============================================
echo.
".venv\Scripts\mitmweb.exe" --listen-host 0.0.0.0 --listen-port 8888 --web-host 127.0.0.1 --web-port 8081 --set web_password=mitm2026
pause
