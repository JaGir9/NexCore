param(
    [switch]$Yes,
    [switch]$CheckOnly,
    [switch]$Offline,
    [switch]$Repair,
    [switch]$CoreOnly
)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
function Refresh-ProcessPath {
    $paths = @($env:Path, [Environment]::GetEnvironmentVariable('Path','Machine'), [Environment]::GetEnvironmentVariable('Path','User'))
    $env:Path = ($paths -join ';')
}
function Find-CompatiblePython {
    $candidates = @()
    $launcher = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($launcher) {
        foreach ($v in @('-3.12','-3.11')) {
            try {
                $p = & $launcher.Source $v -c "import sys; print(sys.executable)" 2>$null
                if ($LASTEXITCODE -eq 0 -and $p) { $candidates += [string]($p | Select-Object -Last 1) }
            } catch { continue }
        }
    }
    foreach ($version in @('Python312','Python311')) {
        $candidates += (Join-Path $env:LOCALAPPDATA "Programs\Python\$version\python.exe")
        $candidates += (Join-Path $env:ProgramFiles "$version\python.exe")
    }
    foreach ($name in @('python.exe','python3.exe')) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source -notlike '*\WindowsApps\*') { $candidates += $cmd.Source }
    }
    foreach ($p in ($candidates | Select-Object -Unique)) {
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            try {
                & $p -c "import sys,struct; sys.exit(0 if sys.version_info[:2] in ((3,11),(3,12)) and struct.calcsize('P')==8 else 1)" 2>$null
                if ($LASTEXITCODE -eq 0) { return $p }
            } catch { continue }
        }
    }
    return $null
}
try {
    if ($CheckOnly -and $Repair) { throw 'CheckOnly and Repair are mutually exclusive.' }
    if (-not $CheckOnly -and -not $Offline -and -not $Yes) {
        Write-Host 'NexCore V3.3.3: install only missing/incompatible tools; keep other installations.'
        Write-Host 'Default FULL Windows profile: Android, Flutter, Node, Git, Gpg4win, OpenSSL, age, bundletool, LLVM, Python decompilers and archives.'
        Write-Host 'Sources: WinGet, Adoptium, Android SDK, official GitHub releases, Flutter, Gradle and PyPI.'
        Write-Host 'Full install may require many GB. Buildozer/WSL is not installed or enabled.'
        Write-Host 'Read licenses: https://developer.android.com/studio/terms'
        Write-Host 'WinGet package and source agreements, and Android SDK licenses must be accepted before automatic installation.'
        if ($Offline) {
            Write-Host 'OFFLINE: no external downloads; use already installed tools and available dependencies.'
        }
        $answer = Read-Host 'Proceed and authorize applicable package/SDK licenses? [Y/N]'
        if ($answer -notmatch '^(y|yes)$') { Write-Host 'Cancelled. No tools installed.'; exit 2 }
    }
    $python = Find-CompatiblePython
    if (-not $python -and -not $CheckOnly -and -not $Offline) {
        $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
        if (-not $winget) { throw 'Python 3.11/3.12 x64 is missing and WinGet is unavailable. Install Python from python.org and rerun.' }
        Write-Host 'Installing Python 3.12 (user scope)...'
        & $winget.Source install --id Python.Python.3.12 --exact --source winget --scope user --silent --accept-package-agreements --accept-source-agreements --disable-interactivity
        if ($LASTEXITCODE -ne 0) { throw "Python installation failed ($LASTEXITCODE). Install from python.org and rerun." }
        Refresh-ProcessPath
        $python = Find-CompatiblePython
    }
    if (-not $python) { throw 'Compatible 64-bit Python 3.11/3.12 not found. No Python installer was run in check/offline mode.' }
    $flags = @()
    if (-not $CheckOnly -and -not $Offline) { $flags += "--approved" }
    if ($CheckOnly) { $flags += '--check-only' }
    if ($Offline) { $flags += '--offline' }
    if ($Repair) { $flags += '--repair' }
    if ($CoreOnly) { $flags += '--core-only' }
    & $python (Join-Path $PSScriptRoot 'NexInstall.py') @flags
    exit $LASTEXITCODE
} catch {
    $message = $_.Exception.Message
    Write-Host "[NOT READY] $message" -ForegroundColor Red
    if (-not $CheckOnly) {
        $reportDir = Join-Path $PSScriptRoot '.nexcore-tools'
        New-Item -ItemType Directory -Force -Path $reportDir | Out-Null
        Add-Content -LiteralPath (Join-Path $reportDir 'INSTALL_REPORT.txt') -Value ("BOOTSTRAP NOT READY: " + $message)
    }
    exit 1
}
