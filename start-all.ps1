# SysGuard EDR - Master Launcher Script
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "   SYSGUARD EDR - PERSONAL HOST SECURITY & FORENSIC VAULT" -ForegroundColor Yellow
Write-Host "   Master Launcher (Backend Agent + React Web Dashboard)" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

$CurrentDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# 1. Start Backend Agent as Administrator in a new window
Write-Host "[1/2] Launching SysGuard Backend Agent on http://localhost:5050..." -ForegroundColor Green
Start-Process powershell -Verb RunAs -ArgumentList "-NoExit", "-Command", "Set-Location '$CurrentDir\backend'; Write-Host '--- SysGuard EDR Agent (:5050) ---' -ForegroundColor Yellow; dotnet run -c Release"

# 2. Start Frontend Vite Server in a new window
Write-Host "[2/2] Launching SysGuard React UI Dashboard on http://localhost:5173..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$CurrentDir\frontend'; Write-Host '--- SysGuard React UI (:5173) ---' -ForegroundColor Cyan; npm run dev"

Write-Host "Done! The EDR Agent and Dashboard are starting in separate windows." -ForegroundColor Green
Write-Host "Open your browser to: http://localhost:5173" -ForegroundColor Yellow

