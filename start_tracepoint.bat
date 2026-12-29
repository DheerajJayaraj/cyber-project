@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Tracepoint virtual environment was not found.
    echo Run the setup commands in README.md first.
    pause
    exit /b 1
)

".venv\Scripts\python.exe" -c "import socket, sys; s = socket.socket(); s.settimeout(0.5); ok = s.connect_ex(('127.0.0.1', 5000)) == 0; s.close(); sys.exit(0 if ok else 1)"
if not errorlevel 1 (
    echo Tracepoint is already running at http://127.0.0.1:5000
    start "" "http://127.0.0.1:5000"
    exit /b 0
)

echo Starting Tracepoint at http://127.0.0.1:5000
echo Keep this window open while using the app. Press Ctrl+C to stop it.
start "" /min powershell -NoProfile -Command "for ($i = 0; $i -lt 40; $i++) { try { Invoke-WebRequest -Uri 'http://127.0.0.1:5000' -UseBasicParsing -TimeoutSec 1 | Out-Null; Start-Process 'http://127.0.0.1:5000'; break } catch { Start-Sleep -Milliseconds 250 } }"
".venv\Scripts\python.exe" app.py
pause
