# NexCore 3.1.0 — Professional Reversible APK Engineering

Authorized local Android recovery and rebuild workspace, with conservative
reversible codecs, inventory, baseline build and signing checks.
**[Panduan Indonesia / English](docs/V31_GUIDE_ID_EN.txt)**

## Windows quick start
```bat
git clone -b nexcore-v3.1 https://github.com/JaGir9/NexCore.git
cd NexCore
INSTALL.bat
START.bat doctor
START.bat
```
Menu 01 recovery; menu 06 baseline (before edits); edit PROJECT / DECODED;
menu 02 rebuild; menu 05 legacy tools. ANALYSIS_ONLY is not build input.
Use `START.bat rebuild "workspace" --signing dual` for compatible unsigned
release builds. Signed APK can be tested on a phone; unsigned APK cannot.

Installer offers selected optional tools; Android CLI and Apktool still
require configuration. No Android Studio required. Project-compatible
dependencies needed; offline only after installation and caching.

New: content-validated opaque assets, 24-layer bounded codec recovery,
file inventory and change checks, project discovery, optional binary
analysis, baseline rebuild, package/asset verification and certificate
matching. Static Android fixture CI is provided; see Actions for status.
No universal recovery of original code, no password bypass, no guarantee
of runtime behavior. Never commit client files or keys to this public repo.

## Legacy V2 (60 tools)
Run START.bat legacy or choose menu 05. Original docs remain below.
---
# NexCore 2.0.0 — Universal Offline Edition

Python CLI with 60 menu actions for individual files, folders, batch processing, authenticated NXC archives, common encrypted formats, Android builds and source analysis.

## Quick start Windows
Install Python 3.11/3.12. Clone this repository or download ZIP.
Run setup.bat in CMD, then START.bat legacy. UPDATE.bat updates a Git clone.
External Android and decompiler tools are optional and installed separately.

## Documentation (Indonesian TXT)
- [Start here](docs/00_MULAI_DISINI.txt)
- [Windows installation](docs/01_INSTALL_WINDOWS.txt)
- [Universal auto engine](docs/02_AUTO_ENGINE.txt)
- [NXC security](docs/03_NXC_SECURITY.txt)
- [Folder / ZIP / NXC to APK and AAB](docs/04_BUILD_ANDROID.txt)
- [APK to ZIP, extraction, decompile, signing](docs/05_APK_TOOLS.txt)
- [Other encryption formats](docs/06_OTHER_ENCRYPTION.txt)
- [Archives and codecs](docs/07_ARCHIVE_CODECS.txt)
- [System management](docs/08_SYSTEM_MANAGEMENT.txt)
- [Exact menu reference 01–60](docs/09_MENU_01_60.txt)
- [Troubleshooting](docs/10_TROUBLESHOOTING.txt)
- [Offline operation and security](docs/11_OFFLINE_SECURITY.txt)
- [Practical examples](docs/12_EXAMPLES.txt)
- [Linux and macOS](docs/13_INSTALL_LINUX_MAC.txt)

## Status
All 60 menu labels map to CLI implementations or external tool adapters. Android build, external decryption and decompile compatibility depends on project, format, keys and installed toolchains. Core self-tests are provided; passing results and end-to-end external integrations have not been independently verified at upload time. No independent security audit. NXC v1 archive compatibility retained. No universal password bypass, no guarantee of exact decompiled source or unbreakable APK. No AI API fees. Initial installation and dependency acquisition may require internet.
