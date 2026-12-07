@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (echo Run INSTALL.bat first. & exit /b 1)
set "PATH=%~dp0.venv\Scripts;%PATH%"
.venv\Scripts\python.exe NexCoreV3.py %*
if errorlevel 1 pause
