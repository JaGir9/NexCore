@echo off
setlocal
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
 echo Run INSTALL.bat first.
 exit /b 1
)
.venv\Scripts\python.exe NexLaunch.py %*
exit /b %errorlevel%
