@echo off
setlocal
set "TBM_SCRIPT=%~dp0uninstall.ps1"
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',('\"' + $env:TBM_SCRIPT + '\"'))"
    exit /b %errorlevel%
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%TBM_SCRIPT%" %*
exit /b %errorlevel%
