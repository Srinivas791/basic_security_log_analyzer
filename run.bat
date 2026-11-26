@echo off
title Basic Security Log Analyzer - Local Server
echo ===================================================================
echo             BASIC SECURITY LOG ANALYZER - SOC DASHBOARD
echo ===================================================================
echo.

cd /d "%~dp0"

IF EXIST "venv\Scripts\python.exe" (
    set "PYTHON_CMD=venv\Scripts\python.exe"
) ELSE (
    set "PYTHON_CMD=python"
)

echo [*] Checking Python environment...
%PYTHON_CMD% --version >nul 2>&1
IF %ERRORLEVEL% NEQ 0 (
    echo [!] Python was not found in PATH.
    echo [*] Attempting to use Python Launcher (py)...
    set "PYTHON_CMD=py"
)

echo [*] Starting Basic Security Log Analyzer on http://127.0.0.1:5000 ...
echo [*] Press CTRL+C at any time in this window to stop the server.
echo.

start "" "http://127.0.0.1:5000"
%PYTHON_CMD% app.py

pause
