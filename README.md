# NexCore 3.0.0 — Reversible APK Engineering (development)

Two-stage local CLI for authorized Android project recovery and rebuild.
**Indonesia / English:** [Complete installation and usage guide](docs/V3_GUIDE_ID_EN.txt).

Windows: install Python 3.11/3.12, run INSTALL.bat, install external tools as
described in the guide, then START_V3.bat. Menu 01 recovers a workspace;
edit PROJECT and mapped DECODED files; menu 02 rebuilds and signs.
No Android Studio or emulator required. External build tools and compatible
dependencies are required. No promise of universal original-source recovery.
The repository is public: never commit client files or credentials.

Development status: new workflow is not yet independently verified end-to-end.
JADX output is analysis-only. Automatic codecs are deliberately conservative.
See the guide for supported formats, signing choices and limitations.
The existing V2 CLI and all 60 actions remain available via START.bat.

---

# NexCore 2.0.0 — Universal Offline Edition

Python CLI with 60 menu actions for individual files, folders, batch processing, authenticated NXC archives, common encrypted formats, Android builds and source analysis.

## Quick start Windows
Install Python 3.11/3.12. Clone this repository or download ZIP.
Run setup.bat in CMD, then START.bat. UPDATE.bat updates a Git clone.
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
