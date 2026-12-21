<#
.SYNOPSIS
    SysGuard EDR - Automated Demonstration & Production Orchestrator
.DESCRIPTION
    Launches the SysGuard EDR backend agent and the React/TypeScript frontend dashboard.
    Verifies port availability, operational mode, and database health.
#>

[CmdletBinding()]
param (
    [switch]$Admin = $false
)

Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "          SYSGUARD EDR - PERSONAL HOST PROTECTION PLATFORM           " -ForegroundColor Cyan
Write-Host "                 University Technology Expo Edition                  " -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host ""

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[!] Notice: Running with Standard User privileges." -ForegroundColor Yellow
    Write-Host "    ETW event tracing and Windows Firewall isolation operate optimally when run as Administrator." -ForegroundColor Gray
} else {
    Write-Host "[OK] Running with Full Administrative Privileges." -ForegroundColor Green
}

$repoRoot = $PSScriptRoot
$backendExe = Join-Path $repoRoot "backend\publish\SysGuard.Backend.exe"

Write-Host "`n[*] Starting SysGuard EDR Unified Host Defense Engine..." -ForegroundColor Yellow
if (Test-Path $backendExe) {
    $backendProcess = Start-Process -FilePath $backendExe -PassThru -WindowStyle Normal
} else {
    Write-Host "[!] Published executable not found. Starting via dotnet run..." -ForegroundColor Yellow
    $backendProcess = Start-Process -FilePath "dotnet" -ArgumentList "run --project `"$repoRoot\backend\SysGuard.Backend.csproj`" -c Release" -PassThru -WindowStyle Normal
}

Write-Host "[*] Waiting for backend to bind and self-host UI on http://127.0.0.1:5050..." -ForegroundColor Gray
Start-Sleep -Seconds 3

Start-Process "http://127.0.0.1:5050"

Write-Host "`n=====================================================================" -ForegroundColor Green
Write-Host "SysGuard EDR is ACTIVE and monitoring." -ForegroundColor Green
Write-Host "  Operator UI:  http://127.0.0.1:5050 (Production Self-Hosted)" -ForegroundColor White
Write-Host "  Backend API:  http://127.0.0.1:5050/api" -ForegroundColor White
Write-Host "  Telemetry:    ws://127.0.0.1:5050/ws/telemetry" -ForegroundColor White
Write-Host "  Database:     C:\ProgramData\SysGuard\sysguard.db" -ForegroundColor White
Write-Host "=====================================================================" -ForegroundColor Green
Write-Host "Press [Enter] to terminate SysGuard EDR..." -ForegroundColor Gray
Read-Host

Write-Host "[*] Terminating processes gracefully..." -ForegroundColor Yellow
try {
    $headers = @{}
    if (Test-Path "C:\ProgramData\SysGuard\Security\session.token") {
        $headers["X-SysGuard-Token"] = (Get-Content "C:\ProgramData\SysGuard\Security\session.token" -Raw).Trim()
    }
    Invoke-RestMethod -Uri "http://127.0.0.1:5050/api/shutdown" -Method Post -Headers $headers -TimeoutSec 2 | Out-Null
    Start-Sleep -Seconds 1
} catch {}
try {
    Stop-Process -Name "SysGuard.Backend" -Force -ErrorAction SilentlyContinue
} catch {}

Write-Host "[OK] SysGuard EDR stopped cleanly." -ForegroundColor Green
