# NexCore V3.3.3 — Full Automatic Windows Toolchain

**One installer, then one launcher.** Full native Windows setup is the default. Authorized APK recovery, manual editing, hybrid rebuild, signing, Report Only audit and 60 legacy menu actions remain.

[Download ZIP](https://github.com/JaGir9/NexCore/archive/refs/heads/nexcore-v3.3.3.zip) · [Full installer guide (ID/EN)](docs/V333_FULL_INSTALL_ID_EN.txt) · [Engine guide](docs/V331_GUIDE_ID_EN.txt) · [Actions](https://github.com/JaGir9/NexCore/actions?query=branch%3Anexcore-v3.3.3)

## Windows x64

With Git available:

```bat
git clone -b nexcore-v3.3.3 https://github.com/JaGir9/NexCore.git NexCore-V333
cd NexCore-V333
INSTALL.bat
START.bat
```

Without Git, extract the ZIP, open CMD in that folder, and run the two batch files. Python bootstrap uses WinGet if needed; full profile also installs Git if missing. After reading and accepting applicable licenses, use `INSTALL.bat -Yes`. Windows, WinGet and organization policies still apply. First installation requires internet and sufficient disk space. No Android Studio, emulator, AI API or separate manual setup of supported tools in the normal successful path.

| Command | Behavior |
|---|---|
| INSTALL.bat | Full Windows profile, one initial consent |
| INSTALL.bat -Yes | Full Windows, explicit preapproval |
| INSTALL.bat -CheckOnly | Probe and report only |
| INSTALL.bat -Repair -Yes | Recheck and install missing/incompatible tools |
| INSTALL.bat -Offline | Verify installed tools without downloads |
| INSTALL.bat -CoreOnly -Yes | Optional minimal APK/Android profile |
| UPDATE.bat -Yes | Fast-forward current branch and rerun installer |

Full baseline: Python/venv/dependencies; JDK 17; Android CLI SDK/API 35/build tools 34+35/ADB/AAPT2/APKSigner/Zipalign; Apktool/JADX/Gradle 8.9; 7-Zip/Git/Node/npm/Gpg4win/pinentry/OpenSSL 3/age/bundletool/objdump; uncompyle6/decompyle3; Flutter stable/Dart/Android cache.

Buildozer is Linux-only; WSL/system features are never enabled automatically. Project-specific NDK, SDK, Gradle, Flutter versions and dependency caches may still be required. Existing compatible tools are reused, portable publisher checksums are verified, and local tool paths are loaded for NexCore by START.bat. WinGet/SDK Manager/pip use official package mechanisms.

## Verify setup

```text
.nexcore-tools/INSTALL_REPORT.txt
.nexcore-tools/INSTALL_REPORT.json
.nexcore-tools/environment.json
```

READY_FULL_WINDOWS = supported full profile probes and self-tests passed. READY_CORE = minimal profile passed. READY_CORE_FULL_INCOMPLETE = core APK tools are ready, but at least one full-profile dependency failed (installer returns nonzero; retry Repair). NOT_READY = required core checks failed. NOT_APPLICABLE = Linux-only tool. Successful checks do not guarantee runtime or every project.

```bat
START.bat doctor
START.bat self-test
START.bat
```

## Local output and JADX recovery (V3.3.3 hotfix)

New workspaces, APK builds, audit reports and backups default to `OUTPUT/` alongside the NexCore scripts. Existing results in `%USERPROFILE%\\.nexcore\\output` are not moved or deleted. Use an explicit path to open older workspaces. `NEXCORE_HOME` remains an explicit compatibility override (`NEXCORE_HOME/output`); signing keys retain their existing private location. Do not commit `OUTPUT/` or input APKs.

Recovery runs Apktool first. JADX remains analysis-only: on a reported decompilation error it retries once in simple mode with two threads; on a JVM memory error it retries auto mode with one thread. The normal output remains in `ANALYSIS_ONLY/`; retries go into `ANALYSIS_RETRY/`. See `REPORTS/JADX_STATUS.txt` and `.json`, `jadx.log` and (when attempted) `jadx_retry.log`. Successful analysis does not guarantee fully reconstructed Java; no error is hidden. `PROJECT/` and original preservation/signing/audit behavior are unchanged.

## Decoder and metadata update (V3.3.3)

Menu 12 inspects one explicitly selected standalone data file (maximum 2 MiB; output budget 8 MiB). Auto mode recognizes only strong format signatures. Select ambiguous encodings explicitly. Supports Base16/32/32hex/58/64/64url/85/Ascii85, percent URL, HTML entities, Unicode escapes, quoted-printable, UTF-8/16/32, gzip/bzip2/xz/lzma/zlib/zstd/Brotli and JSON/XML/TOML/CSV/MessagePack/Protocol Buffers structure. Protobuf requires its original schema for semantic field meanings. Report contains format/size/structure, not raw decoded values.

Menu 13 reads a selected Java reference containing literal Kotlin Metadata and interprets the actual data1 binary declaration envelope (supported class/package subset, versions 1.4–2.2). Example: AnimatorRes reports ANNOTATION_CLASS, one constructor, zero functions/properties. No Java execution or app class loading. Unknown versions/kinds remain header-only. It is not the complete JetBrains metadata reader; names/types/extensions are not resolved. This local implementation avoids the failed Maven dependency; no separate Java metadata installation is needed.

`INSTALL.bat -Repair -Yes` automatically installs new Python dependencies (zstandard, brotli, msgpack) and skips compatible tools. No downloads during recovery. Existing reversible codec and archive/decryption adapters remain unchanged. Proper decryption requires the legitimate key/password and algorithm. No bulk secret extraction, arbitrary executable loading or automatic bypass of protections.

Menu 01 additionally writes aggregate DECODER_COVERAGE.txt/json without exposing payloads. Manual inspection reports are in OUTPUT/format-review-* and OUTPUT/metadata-review-*. The new tools are read-only; they do not change PROJECT, original bytes, rebuild mapping, signing or security policy.

[Complete decoder guide](docs/V333_DECODER_GUIDE_ID_EN.txt)

## Main menu

| Number | Operation |
|---|---|
| 01 | Full Auto Recovery + Report Only Audit |
| 02 | Full Auto Rebuild + Report Only Audit |
| 03 | Authorized product fork |
| 04 | Create offline WebView source |
| 05 | Independent security audit |
| 06 | Baseline rebuild |
| 07 | Backup workspace |
| 08 | Generate authorized signing key |
| 09 | Advanced tools — 60 legacy actions |
| 10 | Doctor |
| 11 | Self-test |
| 12 | Smart format inspector |
| 13 | Kotlin metadata declaration reader |
| 00 | Exit |

01 recover original; 06 test baseline; edit PROJECT/DECODED manually; 02 rebuild and choose authorized signing. ANALYSIS_ONLY is not compiled. Report Only audit does not alter app logic, export secret values, or validate live payments. Signing requires an authorized key or legitimate alternative. Use official sandbox/device tests. Do not distribute unresolved critical findings. Recovery and runtime compatibility are not universal.

## Documentation

- [Current Windows installation](docs/01_INSTALL_WINDOWS.txt)
- [Full installer guide ID/EN](docs/V333_FULL_INSTALL_ID_EN.txt)
- [Engine guide — V3.3.1 behavior](docs/V331_GUIDE_ID_EN.txt)
- [Security report guide](docs/V331_SECURITY_REPORTS_ID_EN.txt)
- [Documentation index](docs/00_MULAI_DISINI.txt)
- [60-feature guide](docs/09_MENU_01_60.txt)
- [Troubleshooting](docs/10_TROUBLESHOOTING.txt)
- [Changelog](CHANGELOG.md)

Earlier installation guides are historical; use current guide instead. The public repository must never contain private APKs, source, secrets, keystores, client reports or downloaded toolchains.
