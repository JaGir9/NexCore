@echo off
setlocal
cd /d "%~dp0"
echo NexCore 3.3.1 - Optional tool installation / Instalasi alat opsional
echo This uses WinGet official catalog and Android SDK Manager.
echo Tidak ada pembaruan paksa. Periksa versi sesuai proyek.
where winget >nul 2>&1
if errorlevel 1 goto sdk
where java >nul 2>&1
if not errorlevel 1 goto seven
choice /C YN /M "Install Temurin JDK 17 for compatible projects"
if errorlevel 2 goto seven
winget install --id EclipseAdoptium.Temurin.17.JDK --exact --source winget
if errorlevel 1 echo Installation not completed; use https://adoptium.net/
:seven
where 7z >nul 2>&1
if not errorlevel 1 goto jadx
if exist "%ProgramFiles%\7-Zip\7z.exe" goto jadx
choice /C YN /M "Install 7-Zip"
if errorlevel 2 goto jadx
winget install --id 7zip.7zip --exact --source winget
if errorlevel 1 echo Installation not completed; use https://www.7-zip.org/
:jadx
where jadx >nul 2>&1
if not errorlevel 1 goto sdk
choice /C YN /M "Install JADX"
if errorlevel 2 goto sdk
winget install --id Skylot.jadx --exact --source winget
if errorlevel 1 echo Installation not completed; use https://github.com/skylot/jadx/releases
:sdk
where sdkmanager >nul 2>&1
if errorlevel 1 goto manual
choice /C YN /M "Install Android API 35 and Build Tools 35.0.0 for compatible projects"
if errorlevel 2 goto manual
call sdkmanager --licenses
if errorlevel 1 goto manual
call sdkmanager "platform-tools" "platforms;android-35" "build-tools;35.0.0"
if errorlevel 1 echo SDK installation not completed. Review sdkmanager output.
:manual
echo.
echo Remaining tools / Alat yang perlu dicek:
echo Android SDK CLI: https://developer.android.com/studio#command-tools
echo Apktool: https://apktool.org/docs/install/
echo Gradle wrapper or project-compatible Gradle: https://gradle.org/install/
echo Open a NEW CMD after installing tools. Run START.bat doctor.
echo See docs\V331_GUIDE_ID_EN.txt for exact setup and compatibility.
endlocal
