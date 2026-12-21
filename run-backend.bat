@echo off
title SysGuard EDR - Backend Agent Host (:5050)
echo ========================================================
echo   SYSGUARD EDR - PERSONAL HOST SECURITY AGENT
echo   Starting Backend Web API and Background Workers...
echo ========================================================
echo.
cd /d "%~dp0backend"
dotnet run -c Release
pause

