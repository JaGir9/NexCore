@echo off
setlocal
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe goto repair
.venv\Scripts\python.exe NexLaunch.py --check-ready
if errorlevel 1 goto repair
goto launch

:repair
if /i "%CI%"=="true" exit /b 1
echo Core dependencies are missing or need repair.
echo NexCore will offer automatic core setup with license consent.
echo For the complete optional toolchain run INSTALL.bat -Repair separately.
call INSTALL.bat -CoreOnly -Repair
if errorlevel 1 exit /b 1
if not exist .venv\Scripts\python.exe exit /b 1
.venv\Scripts\python.exe NexLaunch.py --check-ready
if errorlevel 1 exit /b 1

:launch
.venv\Scripts\python.exe NexLaunch.py %*
exit /b %errorlevel%
