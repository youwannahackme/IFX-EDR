@echo off
setlocal enabledelayedexpansion
title SysGuard EDR - Technology Expo Demonstration Launcher

echo =====================================================================
echo           SYSGUARD EDR - PERSONAL HOST PROTECTION PLATFORM          
echo                  University Technology Expo Edition                 
echo =====================================================================
echo.

:: Check for Administrative privileges
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [NOTICE] Running with Standard User privileges.
    echo          For full kernel ETW hooks and Windows Firewall isolation,
    echo          you may right-click this script and select 'Run as Administrator'.
    echo.
) else (
    echo [OK] Running with Full Administrative Privileges.
    echo.
)

:: Identify directory paths
set "ROOT_DIR=%~dp0"
set "BACKEND_EXE=%ROOT_DIR%backend\publish\SysGuard.Backend.exe"

echo [*] Starting SysGuard EDR Unified Host Defense Engine...
if exist "%BACKEND_EXE%" (
    start "SysGuard EDR Host Defense Engine" "%BACKEND_EXE%"
) else (
    echo [!] Published binary not found, launching via dotnet run...
    start "SysGuard EDR Host Defense Engine" cmd /c "cd /d "%ROOT_DIR%backend" && dotnet run -c Release"
)

echo [*] Initializing SysGuard local API and self-hosted frontend on http://127.0.0.1:5050...
timeout /t 3 /nobreak >nul

echo [*] Launching SysGuard EDR Console in browser...
start http://127.0.0.1:5050

echo.
echo =====================================================================
echo SysGuard EDR is now actively monitoring this endpoint.
echo Operator UI:  http://127.0.0.1:5050 (Production Self-Hosted)
echo API Host:     http://127.0.0.1:5050/api
echo Telemetry:    ws://127.0.0.1:5050/ws/telemetry
echo Database:     C:\ProgramData\SysGuard\sysguard.db
echo.
echo Press any key to stop all SysGuard services...
echo =====================================================================
pause >nul

echo [*] Stopping SysGuard processes...
set "SYSGUARD_TOKEN="
if exist "C:\ProgramData\SysGuard\Security\session.token" (
    set /p SYSGUARD_TOKEN=<"C:\ProgramData\SysGuard\Security\session.token"
)
curl.exe -s -X POST -H "X-SysGuard-Token: !SYSGUARD_TOKEN!" http://127.0.0.1:5050/api/shutdown >nul 2>&1
timeout /t 1 /nobreak >nul
taskkill /F /IM SysGuard.Backend.exe >nul 2>&1
echo [OK] SysGuard EDR Shutdown Complete.
