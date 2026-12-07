@echo off
cd /d "%~dp0"
call setup.bat
if errorlevel 1 exit /b 1
.venv\Scripts\python.exe NexCoreV3.py self-test
if errorlevel 1 exit /b 1
.venv\Scripts\python.exe NexCoreV3.py doctor
echo See docs\V3_GUIDE_ID_EN.txt for external tools.
pause
