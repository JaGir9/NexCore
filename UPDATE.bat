@echo off
setlocal
cd /d "%~dp0"
where git >nul 2>&1
if errorlevel 1 (echo Git is required. & exit /b 1)
git pull --ff-only
if errorlevel 1 exit /b 1
call INSTALL.bat %*
exit /b %errorlevel%
