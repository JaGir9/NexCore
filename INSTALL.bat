@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoLogo -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0INSTALL.ps1" %*
set "RC=%errorlevel%"
if not "%RC%"=="0" echo Installation not ready. Review .nexcore-tools\INSTALL_REPORT.txt.
exit /b %RC%
