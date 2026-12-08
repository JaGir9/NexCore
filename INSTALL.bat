@echo off
cd /d "%~dp0"
call setup.bat
if errorlevel 1 exit /b 1
.venv\Scripts\python.exe NexCoreV3.py self-test
if errorlevel 1 exit /b 1
choice /C YN /M "Run optional tool installation assistant"
if not errorlevel 2 call INSTALL_TOOLS.bat
.venv\Scripts\python.exe NexCoreV3.py doctor
echo See docs\V331_GUIDE_ID_EN.txt. Reopen CMD if tools were installed.
pause
