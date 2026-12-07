@echo off
cd /d "%~dp0"
call START_V3.bat %*
exit /b %errorlevel%
