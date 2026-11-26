# run.ps1 - PowerShell launcher for Basic Security Log Analyzer
Write-Host "===================================================================" -ForegroundColor Cyan
Write-Host "          BASIC SECURITY LOG ANALYZER - SOC DASHBOARD" -ForegroundColor Cyan
Write-Host "===================================================================" -ForegroundColor Cyan
Write-Host ""

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $scriptDir

$pythonCmd = "python"
if (Test-Path ".\venv\Scripts\python.exe") {
    $pythonCmd = ".\venv\Scripts\python.exe"
}

Write-Host "[*] Launching server with: $pythonCmd" -ForegroundColor Yellow
Write-Host "[*] Access the dashboard at: http://127.0.0.1:5000" -ForegroundColor Green
Write-Host "[*] Press CTRL+C to terminate." -ForegroundColor Gray
Write-Host ""

Start-Process "http://127.0.0.1:5000"
& $pythonCmd app.py
