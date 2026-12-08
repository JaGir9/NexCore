# NexCore V3.3.2 - Smart Automatic Installer

This release adds an automatic Windows x64 setup layer, not changes to the V3.3.1 recovery/rebuild/signing/security engine (version label only).

[Complete automatic installer guide (ID/EN)](docs/V332_INSTALLER_ID_EN.txt) | [Engine guide](docs/V331_GUIDE_ID_EN.txt) | [Download ZIP](https://github.com/JaGir9/NexCore/archive/refs/heads/nexcore-v3.3.2.zip) | [CI results](https://github.com/JaGir9/NexCore/actions?query=branch%3Anexcore-v3.3.2)

```bat
git clone -b nexcore-v3.3.2 https://github.com/JaGir9/NexCore.git NexCore-V332
cd NexCore-V332
INSTALL.bat
START.bat
```

One initial consent for installation and applicable package/SDK licenses. If you have already read and accept them, use `INSTALL.bat -Yes`. WinGet, Windows, or organizational policies may still require permissions. Git is required only for clone/update; ZIP works without Git. Python is bootstrapped through WinGet when available. No Android Studio, emulator or AI API required.

| Mode | Command |
|---|---|
| Auto | `INSTALL.bat` |
| Check only | `INSTALL.bat -CheckOnly` |
| Repair/recheck | `INSTALL.bat -Repair` |
| Offline check/use installed tools | `INSTALL.bat -Offline` |
| Explicit preapproval | `INSTALL.bat -Yes` |

Automatically reuse compatible tools; install supported missing tools from official sources; verify portable download SHA-256; configure a local process environment; execute version probes and engine self-tests. Python, JDK 17, Android CLI/SDK API 35, Build Tools 34/35, ADB, Apktool, JADX and Gradle 8.9 are the supported baseline. 7-Zip optional through WinGet. Other project-specific SDKs, NDK, Flutter, Buildozer, Node and dependencies are not automatically installed. Existing global tools are not forcibly removed or replaced.

Check `.nexcore-tools/INSTALL_REPORT.txt` and `.json`. READY_CORE indicates baseline tool checks and self-tests, not guaranteed APK compatibility or all legacy adapters. NOT_READY requires attention. First installation needs internet; offline mode checks existing tools, not an offline installer bundle. First Gradle build may need additional Maven dependencies.

## Engine documentation (V3.3.1 behavior retained)

# NexCore 3.3.1
### Universal APK Engineering — Original Preservation & Defensive Security Review

**Recover → inspect → edit manually → rebuild → sign → verify → review reports.**

NexCore is a local command-line toolkit for applications you own or have permission to modify. It does not require Android Studio, an emulator or an AI API. It preserves the 60 legacy actions and V3.3 recovery/rebuild workflow. Initial dependency installation may require internet access; offline builds depend on the project's cached toolchain.

> This release is a defensive static review tool, not a universal source-code recovery guarantee or a penetration-testing tool. Findings are indicators, not proof of an exploitable vulnerability. Audit does not rewrite application logic, payments, rewards, authentication or network settings.

## Documentation / Dokumentasi

| Guide | Purpose |
|---|---|
| [Complete Indonesian and English guide](docs/V331_GUIDE_ID_EN.txt) | From setup to release, including signing, editing, recovery and errors |
| [Security report guide](docs/V331_SECURITY_REPORTS_ID_EN.txt) | Report formats, limitations, remediation and official payment sandbox review |
| [V3.3 guide](docs/V33_GUIDE_ID_EN.txt) | Previous version, retained for reference |
| [V3.2 network guide](docs/V32_GUIDE_ID_EN.txt) | Existing network preservation and signing comparison |
| [Legacy 60-feature reference](docs/09_MENU_01_60.txt) | All legacy menu actions |
| [Legacy documentation index](docs/00_MULAI_DISINI.txt) | Additional adapters and tutorials |
| [Changelog](CHANGELOG.md) | Version history |
| [Security policy](SECURITY.md) | Safe reporting |
| [GitHub Actions](https://github.com/JaGir9/NexCore/actions?query=branch%3Anexcore-v3.3.1) | Actual CI results |

## Quick start / Instalasi cepat (Windows)

1. Install Git, Python 3.11 or 3.12, and a compatible JDK (JDK 17 for the provided fixture).
2. Install the Android command-line SDK, Build Tools, Apktool and optionally JADX. See the complete guide for setup and PATH. INSTALL.bat installs Python dependencies and offers optional tool setup; it cannot install all dependencies for every project.
3. Download the [V3.3.1 ZIP](https://github.com/JaGir9/NexCore/archive/refs/heads/nexcore-v3.3.1.zip), extract it, or clone:

```bat
git clone -b nexcore-v3.3.1 https://github.com/JaGir9/NexCore.git NexCore-V331
cd NexCore-V331
INSTALL.bat
START.bat doctor
START.bat
```

Open a new CMD after modifying PATH. Do not use unreviewed APKs or projects; build tools execute project code. Keep private project data outside the public repository.

## Menu / Menu angka

| Number | Action |
|---|---|
| 01 | Full Auto Recovery + Report Only Audit |
| 02 | Full Auto Rebuild + Report Only Audit |
| 03 | Product fork (manual application identity/reference edits) |
| 04 | Create offline WebView source template |
| 05 | Independent local security audit |
| 06 | Baseline rebuild (before editing) |
| 07 | Workspace backup (local copy) |
| 08 | Generate new signing key |
| 09 | 60 legacy tools |
| 10 | System doctor |
| 11 | Self-test |
| 00 | Exit |

Use 1 or 01, 2 or 02, etc. Input and workspace selection support a number, name, stem or explicit path where the engine can identify the input uniquely.

## First project / Proyek pertama

- Place your authorized APK in INPUT or select its absolute path. Choose 01 and the file number. Note WORKSPACE.
- Choose 06 for a static baseline rebuild before editing. It produces an unsigned APK; it is not installable.
- Read REPORTS/SECURITY_BEFORE.txt and SECURITY_WORKSPACE.txt. Edit PROJECT or mapped DECODED files only. ANALYSIS_ONLY is never compiled.
- Choose 02; choose signing. For the same app update use the legitimate original keystore and the same package, compatible signer and increased versionCode. If unavailable, select a valid alternative and understand it is not an update of the original installation.
- Inspect OUTPUT path and all reports. Install the signed APK on an authorized test phone. Verify all features, data migrations and offline behavior. Use official sandbox systems for online/payment tests.

Direct commands (optional):

```bat
START.bat recover Application
START.bat baseline Application
START.bat rebuild Application --signing original --keystore "D:\MyKeys\release.jks" --alias release
START.bat rebuild Application --signing custom --keystore "D:\MyKeys\release.jks" --alias release
START.bat rebuild Application --signing unsigned --strict-security
START.bat audit "D:\OwnedApps\Application.apk"
START.bat self-test
```

Default security policy is REPORT_ONLY, even when there are findings. It never authorizes distribution and never auto-modifies secrets or features. Optional --strict-security stops publication on remaining critical indicators, incomplete audit coverage, or missing/non-comparable APK baseline. Network/structure/package/certificate validation still applies in either mode. V3.3 and earlier workspaces can still rebuild in default mode, but re-recover the original APK to get schema-2 audit comparisons.

## What V3.3.1 actually adds

- Separate automatic security reports for summary, critical review, platform configuration and coverage.
- Local review of explicit AndroidManifest flags in decoded XML and compiled APK (AAPT2).
- Redacted aggregate indicators for embedded credentials, token-like material, key material, purchase SDK, authentication, cryptography, ads and privacy. No credential values, sensitive credential file paths, source snippets, byte offsets or token decoding are exported.
- Report Only leaves application content alone; signed artifacts are audited before final publication.
- Comparable APK-to-APK audit counts; a decrease under limited coverage is explicitly unverified.
- Original baseline plus previous successful artifact of the same output variant. Build directories retain version reports; SECURITY_LAST_SUCCESS.json stores the latest comparable scan.
- Strict mode is explicit and optional. It is stronger than V3.3: existing critical indicators also require review.

## Signing / Tanda tangan

Auto mode uses a supplied owner-authorized key or a unique candidate from an authorized source handoff, with the final certificate checked against the original. A key embedded in a recovered APK is **not automatically selected for signing**. The signing engine does not recover missing private keys or passwords; it prompts for legitimate access. Select custom, test, debug, unsigned or dual as appropriate. Menu 08 generates your own key once, protected by keytool password prompts. Never place production keystores or passwords in an APK or public repository.

For new Google Play apps, use the official Play Console and Play App Signing process with a project-compatible AAB and upload key. The V3.3.1 recovery/rebuild engine outputs APK, not a new fully automated Play AAB pipeline. Legacy Gradle bundle support remains available where compatible. Verify current Google Play requirements in Play Console before submission.

## Workspace and reports

Default root: `%USERPROFILE%\.nexcore\output` (Windows) or `~/.nexcore/output` (Linux/macOS). Use NEXCORE_HOME to choose a private location before launching. Each successful or failed attempt gets a separate directory; a failed directory may contain reports but no APK. Do not delete originals or backups until you verify the project.

```text
Application-workspace-<id>/
  ORIGINAL/                   untouched input copy
  PROJECT/                    buildable source, resources, Smali
  DECODED/                    mapped reversible assets
  ANALYSIS_ONLY/              reference output, not compiled
  RECOVERY_MAP.json
  REPORTS/
    SECURITY_BEFORE.json
    SECURITY_BEFORE.txt
    SECURITY_BEFORE_SUMMARY.txt
    SECURITY_BEFORE_CRITICAL.txt
    SECURITY_BEFORE_PLATFORM.txt
    SECURITY_BEFORE_REVIEW.txt
    SECURITY_BEFORE_COVERAGE.txt
    SECURITY_WORKSPACE.*
    SECURITY_LAST_SUCCESS.json (after successful build)
    SERVER_INFO.txt
    FILE_INVENTORY.txt
    RECOVERY_HISTORY.txt

Application-workspace-<id>-build-<id>/
  [signed or unsigned APK according to selected signing]
  SECURITY_POLICY.txt
  SECURITY_STAGED.*
  SECURITY_AFTER_UNSIGNED.*
  SECURITY_AFTER_<artifact stem>.*
  SECURITY_COMPARISON_<artifact stem>.*
  SECURITY_PREVIOUS_<artifact stem>.*
  NETWORK_COMPARISON.json
  SERVER_COMPARISON.txt
  BINARY_PRESERVATION.json
  SIGNATURE_COMPATIBILITY.txt
  CHANGE_REPORT.json
  BUILD_REPORT.txt
  SHA256.txt
```

The wildcard includes TXT/JSON and applicable section TXT reports. Audit reports contain redacted indicators. Other engineering outputs (inventories, network host lists, build logs, source and backups) may contain proprietary information; they are local, not safe to publish automatically.

## Tested vs not tested

CI runs Python 3.11/3.12 on Windows and Linux, and a synthetic Android fixture for recovery, resource/Smali edits, hybrid rebuild, signing and static report integration. See the actual Actions result for this commit. CI does not install/launch all APKs, verify a live server or test real payments. No universal deobfuscation, source reconstruction, full package-reference rewriting, credential recovery, split-APK conversion, automatic runtime testing or comprehensive vulnerability database is claimed.

## Update

Existing Git checkout: back up workspaces and keys outside Git, then use a fresh clone of the 3.3.1 branch or switch branches only if your checkout is clean. UPDATE.bat pulls the currently checked-out branch using fast-forward only. It does not automatically migrate from an older branch. ZIP downloads do not support git pull; download the new version separately.

**Privacy:** The GitHub repository is public. Never commit client APKs, project files, reports, signing keys, passwords or backups. Audit on a local machine with authorized access only.
