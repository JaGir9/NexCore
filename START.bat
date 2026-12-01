@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
 echo Run setup.bat first.
 pause
 exit /b 1
)
set "PATH=%~dp0.venv\Scripts;%PATH%"
.venv\Scripts\python.exe NexCore.py %*
if errorlevel 1 pause
