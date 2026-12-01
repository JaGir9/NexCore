# NexCore v1.0.0 — Private Developer Edition

Universal local development, archive and security CLI. Supports individual files, folders and batch inputs. No AI API or token charges. Initial dependency downloads and builds may require internet.

## Windows installation (CMD)
1. Install Python 3.11/3.12 from https://www.python.org/downloads/ and enable Add Python to PATH.
2. Install Git from https://git-scm.com/downloads/ or use Code > Download ZIP on the private GitHub repository, then extract.
3. Open CMD and run:

    git clone https://github.com/JaGir9/NexCore.git
    cd NexCore
    setup.bat
    .venv\Scripts\activate.bat
    python NexCore.py

Authenticate with GitHub when prompted. Do not embed tokens in clone URLs. setup.bat creates a virtual environment, installs requirements and runs self-test. Alternatively run:

    py -3 -m venv .venv
    .venv\Scripts\activate.bat
    python -m pip install -r requirements.txt
    python NexCore.py self-test
    python NexCore.py doctor

## Linux/macOS
Install Python 3.11/3.12, Git, pip and venv (python3-venv on Debian/Ubuntu if needed).

    git clone https://github.com/JaGir9/NexCore.git
    cd NexCore
    sh setup.sh
    . .venv/bin/activate
    python NexCore.py

Termux is not a supported Android build target in this version.

## Optional Android build setup
No Android SDK is needed for basic archives and encryption.
Install a compatible JDK (17 for bundled HTML template), Android Studio/SDK from https://developer.android.com/studio, SDK platform matching the project (API 35 for template), build-tools 35.0.0, platform-tools and command-line tools via SDK Manager. Accept SDK licenses manually. Set JAVA_HOME and ANDROID_HOME, add JDK bin and platform-tools to PATH. NexCore searches SDK build-tools for apksigner/zipalign. Use project's Gradle wrapper when available; HTML template without wrapper needs Gradle 8.9 on PATH (https://gradle.org/releases/). Example CMD:

    set "ANDROID_HOME=%LOCALAPPDATA%\Android\Sdk"
    set "PATH=%ANDROID_HOME%\platform-tools;%PATH%"
    python NexCore.py doctor

Optional tools: JADX (https://github.com/skylot/jadx/releases), Apktool (https://apktool.org/docs/install/), Flutter (https://docs.flutter.dev/install), Node.js/npm for prepared React Native project, Buildozer (Linux debug only), GNU objdump for native headers. Add tools to PATH. Install Python bytecode tools separately with pip install uncompyle6 decompyle3; supported bytecode versions vary. No silent SDK installation.

## Menu and commands
| No | Command | Function |
|---|---|---|
| 01 | detect | Detect format and dynamic actions |
| 02 | encode | File/folder to NXC |
| 03 | auto-decode | Supported automatic decoding |
| 04 | build | Android APK build |
| 05 | secure-build | NXC backup + release APK/AAB |
| 06 | batch | Process multiple inputs |
| 07 | decode | Restore NXC |
| 08 | verify | Verify NXC |
| 09 | rekey | Change archive password |
| 10 | keygen | Random recovery password |
| 11 | zip | File/folder to ZIP |
| 12 | extract | Extract ZIP-compatible archive |
| 13 | package | ZIP + APK + AAB |
| 14 | apk-to-zip | APK container to ZIP |
| 15 | zip-to-apk | Restore valid APK container |
| 16 | decompile | JADX Java representation |
| 17 | smali | Apktool decode |
| 18 | rebuild | Apktool unsigned rebuild |
| 19 | pyc | Python bytecode decompile |
| 20 | native | Native binary headers |
| 21 | sign | Align/sign APK |
| 22 | verify-apk | Verify APK signature |
| 23–26 | base64-encode / base64-decode / hex-encode / hex-decode | Text encodings |
| 27–28 | gzip / gunzip | GZIP |
| 29 | prepare-web | Generate Android HTML project |
| 30 | checksum | SHA-256 |
| 31 | compare | Compare file/folder |
| 32 | doctor | Dependency diagnostics |
| 33 | install-python | Python requirements |
| 34 | self-test | Core tests |
| 35 | history | Output history |
| 00 | Exit | Exit |

## Examples
    python NexCore.py --help
    python NexCore.py keygen
    python NexCore.py encode main.py
    python NexCore.py encode SmartDoc
    python NexCore.py decode "PATH_TO_NXC"
    python NexCore.py verify "PATH_TO_NXC"
    python NexCore.py batch main.py Main.java --operation encode
    python NexCore.py detect app.apk
    python NexCore.py auto-decode app.apk
    python NexCore.py zip SmartDoc
    python NexCore.py extract SmartDoc.zip

Use relative or absolute paths. Quote paths with spaces. Passwords are entered interactively and are not command arguments. Output: ~/.nexcore/output (Windows %USERPROFILE%\.nexcore\output), unique subdirectory per operation. Set NEXCORE_HOME to change it; never put output inside source directory. Original source is not deleted. Read SECURITY.md.

## Build workflow
    python NexCore.py build SmartDoc
    python NexCore.py package SmartDoc
    python NexCore.py build SmartDoc.zip
    python NexCore.py build SmartDoc --release --bundle
    python NexCore.py secure-build SmartDoc
    python NexCore.py build index.html

Only build trusted projects: build scripts execute local code. Confirm YES, or use --trusted only after reviewing the project. Android/Flutter projects must have valid Gradle/Flutter structures. Buildozer requires buildozer.spec and supports Linux debug build only. Prepared Android subprojects may need npm dependencies and project-specific preparation. Capacitor requires prepared assets/native sync; current adapter refuses unsupported configurations. Single HTML or folder containing index.html can generate local WebView app; no internet permission or JS bridge. Arbitrary standalone Java/Kotlin/Python cannot be automatically built into APK without compatible project scaffolding. R8 and release signing depend on project configuration; secure-build does not force R8 or silently sign with a release key. Verify expected certificate fingerprint yourself, especially Flutter projects that may use a debug key. AAB output must come from compiler. Build logs saved; failed builds do not claim success. Mode package retains plaintext ZIP, secure-build retains encrypted NXC backup.

## Signing
Create a local keystore outside Git:

    keytool -genkeypair -v -keystore release.jks -alias release -keyalg RSA -keysize 3072 -validity 10000
    python NexCore.py sign unsigned.apk --keystore release.jks --alias release
    python NexCore.py verify-apk "PATH_TO_SIGNED_APK"

Keep signing key and password separately backed up. AAB signing follows project Gradle/Flutter config. Apktool rebuild produces unsigned APK. Decompile cannot recover original source perfectly.

## Security and limits
Custom .nxc container using AES-256-GCM, Argon2id, random salt/nonce and authenticated header. Password loss means data loss; preserve recovery password offline. Temporary plaintext archives are normally deleted, not securely erased. Use full-disk encryption. Archive limits: 16 GiB expanded, 100000 entries; Base64/hex input limit 64 MiB. Symlinks and unsafe filenames refused. File bytes and ordinary directory structure preserved, not all filesystem metadata. Unknown encryption cannot be decoded without its key/algorithm. APK signing/R8 do not make installed executable impossible to reverse engineer. Never commit keys, tokens or passwords. No independent security audit. Work only with files you own or are authorized to inspect.

## Updating and troubleshooting
    git pull
    python -m pip install -r requirements.txt
    python NexCore.py self-test

For missing tools use doctor, install reported tool and update PATH. For build failure check build.log and project-specific SDK/JDK/Gradle requirements. Wrong NXC password has no bypass. Core self-tests are included; external Android build and decompile integrations require real workstation validation. This release implements 35 menu entries, not all 60 originally proposed. See CHANGELOG.md.
