#!/usr/bin/env python3
"""NexCore 2.0.0 - local archive, security and Android development CLI."""
from __future__ import annotations

import argparse
import base64
import bz2
import lzma
import tarfile
import binascii
import getpass
import gzip
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path, PurePosixPath

VERSION = "2.0.0"
MAGIC = b"NEXCORE\x01"
HEADER = len(MAGIC) + 16 + 12
TAG = 16
CHUNK = 1024 * 1024
MAX_EXPANDED = 16 * 1024**3
MAX_ENTRIES = 100000
HOME = Path(os.environ.get("NEXCORE_HOME", str(Path.home() / ".nexcore"))).expanduser()
OUTPUT = HOME / "output" if os.environ.get("NEXCORE_HOME") else Path(__file__).resolve().parent / "OUTPUT"
TOOLS = ("java", "keytool", "gradle", "sdkmanager", "apksigner", "zipalign",
         "flutter", "npm", "buildozer", "jadx", "apktool", "uncompyle6",
         "decompyle3", "javap", "objdump", "jarsigner", "7z", "gpg", "age", "openssl", "aapt2")
SOURCE = {".py": "Python", ".java": "Java", ".kt": "Kotlin",
          ".js": "JavaScript", ".ts": "TypeScript", ".html": "HTML",
          ".htm": "HTML", ".css": "CSS", ".c": "C", ".cpp": "C++",
          ".cs": "C#", ".dart": "Dart", ".json": "JSON", ".xml": "XML",
          ".sh": "Shell", ".bat": "Batch", ".ps1": "PowerShell"}


class NexError(Exception):
    pass


def fail(message):
    raise NexError(message)


def source(value):
    p = Path(value.strip().strip('"')).expanduser()
    if p.is_symlink() or not p.exists():
        fail("Input missing or symbolic link: " + str(p))
    return p.resolve()


def new_output(label, input_path=None):
    root = OUTPUT.resolve()
    if input_path and input_path.is_dir() and (
            root == input_path or input_path in root.parents):
        fail("Output is inside input. Set NEXCORE_HOME to another location.")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    safe = re.sub(r"[^a-zA-Z0-9_.-]", "_", label)[:50].strip(".") or "result"
    return Path(tempfile.mkdtemp(prefix=safe + "-", dir=root))


def digest(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(CHUNK), b""):
            h.update(b)
    return h.hexdigest()


def entries(p):
    """Do not follow symbolic links or special files."""
    if p.is_symlink():
        fail("Symbolic links are not supported: " + str(p))
    if p.is_file():
        yield p, p.name
        return
    if not p.is_dir():
        fail("Not a regular file/directory")
    yield p, p.name + "/"
    for current, dirs, files in os.walk(p, followlinks=False):
        dirs.sort()
        files.sort()
        for name in dirs + files:
            x = Path(current) / name
            if x.is_symlink() or not (x.is_file() or x.is_dir()):
                fail("Unsupported link/special file: " + str(x))
            rel = p.name + "/" + x.relative_to(p).as_posix()
            yield x, rel + ("/" if x.is_dir() else "")


def safe_name(name):
    if not name or "\\" in name or ":" in name or "\x00" in name or name.startswith("/"):
        fail("Unsafe archive path: " + repr(name))
    parts = name.rstrip("/").split("/")
    for part in parts:
        if (part in ("", ".", "..") or part.endswith((" ", "."))
                or any(ord(c) < 32 or c in '<>"|?*' for c in part)
                or re.fullmatch(r"(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", part)):
            fail("Unsafe archive name: " + repr(name))
    return parts


def zip_create(p, dest):
    count = total = 0
    seen = set()
    with zipfile.ZipFile(dest, "x", compression=zipfile.ZIP_DEFLATED,
                         compresslevel=6, allowZip64=True) as z:
        for x, name in entries(p):
            safe_name(name)
            key = name.rstrip("/").casefold()
            if key in seen:
                fail("Case-insensitive archive name collision: " + name)
            seen.add(key)
            count += 1
            total += x.stat().st_size if x.is_file() else 0
            if count > MAX_ENTRIES or total > MAX_EXPANDED:
                fail("Archive safety limit exceeded (100000 entries / 16 GiB)")
            z.write(x, name)
    return dest


def validate_zip(z, allow_encrypted=False):
    infos = z.infolist()
    if len(infos) > MAX_ENTRIES:
        fail("Too many archive entries")
    seen = {}
    total = 0
    for item in infos:
        parts = safe_name(item.filename)
        key = "/".join(parts).casefold()
        if key in seen:
            fail("Duplicate archive entry: " + item.filename)
        seen[key] = item.filename.endswith("/")
        mode = (item.external_attr >> 16) & 0xFFFF
        if stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
            fail("Special archive entry refused: " + item.filename)
        if item.flag_bits & 1 and not allow_encrypted:
            fail("Password-protected ZIP is not supported by this extractor")
        total += item.file_size
        if total > MAX_EXPANDED:
            fail("Expanded archive exceeds 16 GiB")
    for key in seen:
        for parent in PurePosixPath(key).parents:
            if str(parent) in seen and not seen[str(parent)]:
                fail("Archive path conflicts with a file")
    return infos


def zip_extract(p, dest, secret=None):
    dest.mkdir(mode=0o700, parents=True, exist_ok=False)
    try:
        with open_zip(p, secret) as z:
            infos = validate_zip(z, allow_encrypted=secret is not None)
            total = 0
            for item in infos:
                out = dest.joinpath(*safe_name(item.filename))
                if item.filename.endswith("/"):
                    out.mkdir(parents=True, exist_ok=True)
                    continue
                out.parent.mkdir(parents=True, exist_ok=True)
                with z.open(item) as src, out.open("xb") as dst:
                    for block in iter(lambda: src.read(CHUNK), b""):
                        total += len(block)
                        if total > MAX_EXPANDED:
                            fail("Extraction limit exceeded")
                        dst.write(block)
                if os.name != "nt" and (item.external_attr >> 16) & 0o111:
                    out.chmod(0o700)
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    return dest


def crypto():
    try:
        from argon2.low_level import hash_secret_raw, Type
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.exceptions import InvalidTag
    except ImportError:
        fail("Install dependencies: python -m pip install -r requirements.txt")
    return hash_secret_raw, Type, Cipher, algorithms, modes, InvalidTag


def derive(password, salt):
    h, typ, *_ = crypto()
    return h(password.encode("utf-8"), salt, time_cost=3, memory_cost=65536,
             parallelism=2, hash_len=32, type=typ.ID, version=19)


def password(new=False):
    if not sys.stdin.isatty():
        fail("An interactive terminal is required for password input")
    val = getpass.getpass("New password: " if new else "Password: ")
    if not val:
        fail("Empty password is not allowed")
    if new:
        if len(val) < 16:
            fail("Use at least 16 characters or a generated random recovery password")
        if val != getpass.getpass("Repeat password: "):
            fail("Passwords do not match")
    return val


def encrypt_archive(archive, dest, secret):
    _, _, Cipher, algorithms, modes, _ = crypto()
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    header = MAGIC + salt + nonce
    enc = Cipher(algorithms.AES(derive(secret, salt)), modes.GCM(nonce)).encryptor()
    enc.authenticate_additional_data(header)
    with archive.open("rb") as src, dest.open("xb") as dst:
        dst.write(header)
        for block in iter(lambda: src.read(CHUNK), b""):
            dst.write(enc.update(block))
        dst.write(enc.finalize())
        dst.write(enc.tag)
    return dest


def decrypt_archive(p, dest, secret):
    _, _, Cipher, algorithms, modes, InvalidTag = crypto()
    length = p.stat().st_size
    if length < HEADER + TAG:
        fail("Truncated NXC archive")
    try:
        with p.open("rb") as src:
            header = src.read(HEADER)
            if not header.startswith(MAGIC):
                fail("Unsupported NXC format/version")
            salt, nonce = header[len(MAGIC):len(MAGIC)+16], header[-12:]
            src.seek(-TAG, os.SEEK_END)
            tag = src.read(TAG)
            src.seek(HEADER)
            dec = Cipher(algorithms.AES(derive(secret, salt)), modes.GCM(nonce, tag)).decryptor()
            dec.authenticate_additional_data(header)
            remaining = length - HEADER - TAG
            with dest.open("xb") as dst:
                while remaining:
                    data = src.read(min(CHUNK, remaining))
                    if not data:
                        fail("Truncated ciphertext")
                    remaining -= len(data)
                    dst.write(dec.update(data))
                dst.write(dec.finalize())
    except InvalidTag as exc:
        dest.unlink(missing_ok=True)
        raise NexError("Authentication failed: wrong password or modified archive") from exc
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
    return dest


def encode(p, out, secret):
    """Temporary ZIP is removed; no plaintext ZIP is published."""
    dest = out / (p.name + ".nxc")
    with tempfile.TemporaryDirectory(prefix="nexcore-") as td:
        archive = zip_create(p, Path(td) / "source.zip")
        staged = Path(td) / "backup.nxc"
        encrypt_archive(archive, staged, secret)
        # Verify authenticated round-trip before publishing.
        restored = decrypt_archive(staged, Path(td) / "verified.zip", secret)
        if digest(archive) != digest(restored):
            fail("Round-trip verification failed")
        shutil.copyfile(staged, dest)
    return dest


def decode(p, out, secret, verify_only=False):
    with tempfile.TemporaryDirectory(prefix="nexcore-") as td:
        archive = decrypt_archive(p, Path(td) / "source.zip", secret)
        with zipfile.ZipFile(archive) as z:
            validate_zip(z)
            if verify_only:
                bad = z.testzip()
                if bad:
                    fail("Invalid ZIP CRC: " + bad)
                return "NXC authentication and ZIP CRC OK"
        return zip_extract(archive, out / "restored")


def rekey(p, out, old, new):
    with tempfile.TemporaryDirectory(prefix="nexcore-") as td:
        archive = decrypt_archive(p, Path(td) / "source.zip", old)
        staged = encrypt_archive(archive, Path(td) / "new.nxc", new)
        check = decrypt_archive(staged, Path(td) / "verified.zip", new)
        if digest(check) != digest(archive):
            fail("Rekey verification failed")
        result = out / p.name
        shutil.copyfile(staged, result)
        return result


def gradle_root(p):
    return p.is_dir() and any((p / n).is_file() for n in ("settings.gradle", "settings.gradle.kts"))


def detect(p):
    if p.is_dir():
        if (p / "apktool.yml").is_file():
            return "apktool-project"
        if (p / "pubspec.yaml").is_file() and (p / "android").is_dir():
            return "flutter"
        if gradle_root(p):
            return "gradle"
        if gradle_root(p / "android"):
            return "android-subproject"
        if (p / "buildozer.spec").is_file():
            return "buildozer"
        if (p / "index.html").is_file():
            return "web"
        return "folder"
    with p.open("rb") as f:
        b = f.read(32)
    if b.startswith(MAGIC):
        return "nxc"
    if b.startswith(b"NEXCORE"):
        return "nxc-unknown"
    if zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as z:
            names = set(z.namelist())
        if encrypted_zip(p):
            return "encrypted-zip"
        if "AndroidManifest.xml" in names:
            return "apk"
        if "BundleConfig.pb" in names and "base/manifest/AndroidManifest.xml" in names:
            return "aab"
        if "META-INF/MANIFEST.MF" in names or (p.suffix.lower() == ".jar" and any(n.endswith(".class") for n in names)):
            return "jar"
        return "zip"
    if b.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if b.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if b.startswith((b"age-encryption.org/v1", b"-----BEGIN AGE ENCRYPTED")):
        return "age"
    if b.startswith(b"-----BEGIN PGP MESSAGE") or p.suffix.lower() in (".gpg", ".pgp", ".asc"):
        return "openpgp-candidate"
    if b.startswith((b"Salted__", b"U2FsdGVkX1")):
        return "openssl-candidate"
    if b.startswith(b"%PDF-"):
        return "pdf"
    if b.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") and p.suffix.lower() in (".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt"):
        return "office-ole-candidate"
    if b.startswith(b"BZh"):
        if p.name.lower().endswith((".tar.bz2", ".tbz2")) and tarfile.is_tarfile(p):
            return "tar"
        return "bzip2"
    if b.startswith(b"\xfd7zXZ\x00"):
        if p.name.lower().endswith((".tar.xz", ".txz")) and tarfile.is_tarfile(p):
            return "tar"
        return "xz"
    if p.suffix.lower() == ".tar" and tarfile.is_tarfile(p):
        return "tar"
    if b.startswith(b"dex\n"):
        return "dex"
    if b.startswith(b"\xca\xfe\xba\xbe"):
        return "class"
    if b.startswith(b"\x1f\x8b"):
        if p.name.lower().endswith((".tar.gz", ".tgz")) and tarfile.is_tarfile(p):
            return "tar"
        return "gzip"
    if b.startswith((b"\x7fELF", b"MZ")):
        return "native"
    if p.suffix.lower() == ".pyc":
        return "pyc"
    if p.suffix.lower() in SOURCE:
        return "source:" + SOURCE[p.suffix.lower()]
    return "unknown"


def sdk_path():
    for val in (os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT"),
                str(Path.home() / "AppData/Local/Android/Sdk"),
                str(Path.home() / "Android/Sdk"), str(Path.home() / "Library/Android/sdk")):
        if val and Path(val).is_dir():
            return Path(val).resolve()
    return None


def tool(name):
    managed = {"openssl": "NEXCORE_OPENSSL", "objdump": "NEXCORE_OBJDUMP"}.get(name)
    if managed and os.environ.get(managed) and Path(os.environ[managed]).is_file():
        return os.environ[managed]
    found = shutil.which(name)
    if found:
        return found
    if name == "7z":
        found = shutil.which("7zz") or shutil.which("7za")
        if found:
            return found
        for root in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")):
            if root and (Path(root) / "7-Zip/7z.exe").is_file():
                return str(Path(root) / "7-Zip/7z.exe")
    sdk = sdk_path()
    if sdk:
        if name == "sdkmanager":
            for q in [sdk / "cmdline-tools/latest/bin"] + sorted((sdk / "cmdline-tools").glob("*/bin")):
                for suffix in ("", ".bat"):
                    if (q / (name + suffix)).is_file():
                        return str(q / (name + suffix))
        if name in ("apksigner", "zipalign", "aapt2"):
            versions = [x for x in (sdk / "build-tools").glob("*") if x.is_dir()]
            def version_key(x):
                return tuple(int(n) for n in re.findall(r"\d+", x.name))
            for q in sorted(versions, key=version_key, reverse=True):
                for suffix in ("", ".exe", ".bat"):
                    if (q / (name + suffix)).is_file():
                        return str(q / (name + suffix))
    fail("Required tool not found: " + name + ". See README.md.")


def doctor():
    print("Python:", sys.version.split()[0], "| OS:", sys.platform)
    print("Android SDK:", sdk_path() or "NOT FOUND")
    try:
        crypto()
        print("Crypto: OK")
    except NexError as e:
        print("Crypto:", e)
    for name in TOOLS:
        try:
            print(f"{name:15} {tool(name)}")
        except NexError:
            print(f"{name:15} NOT FOUND (optional unless needed)")
    for name in ("pyzipper", "pypdf", "msoffcrypto", "zstandard", "brotli", "msgpack", "lz4", "yaml"):
        try:
            __import__(name)
            print(f"{name:15} OK")
        except ImportError:
            print(f"{name:15} NOT FOUND")
    print("Output:", OUTPUT.resolve())


def run(args, cwd=None, log=None):
    cmd = [str(x) for x in args]
    print("[RUN]", " ".join(cmd), flush=True)
    if os.name == "nt" and cmd[0].lower().endswith((".bat", ".cmd")):
        # Batch files are interpreted by cmd.exe. Reject shell metacharacters.
        if any(re.search(r'[&|<>^%!\r\n"]', v) for v in cmd):
            fail("Unsafe Windows batch argument")
        if cwd and re.search(r'[&|<>^%!\r\n"]', str(cwd)):
            fail("Unsafe Windows working directory")
    if log is None:
        subprocess.run(cmd, cwd=cwd, check=True)
        return
    with log.open("a", encoding="utf-8") as report:
        report.write("\n[RUN] " + " ".join(cmd) + "\n")
        report.flush()
        with subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True,
                              encoding="utf-8", errors="replace") as proc:
            try:
                for line in proc.stdout:
                    print(line, end="", flush=True)
                    report.write(line)
                rc = proc.wait()
            except BaseException:
                proc.terminate()
                raise
        if rc:
            fail(f"External command failed ({rc}). See {log}")


def trusted(flag):
    if flag:
        return
    if not sys.stdin.isatty():
        fail("Build executes project code. Use --trusted only for reviewed projects.")
    if input("Only build trusted projects. Type YES to continue: ") != "YES":
        fail("Cancelled")


def build_root(p):
    if detect(p) in ("gradle", "flutter", "android-subproject", "buildozer", "web", "apktool-project"):
        return p
    children = [x for x in p.iterdir() if x.is_dir() and not x.name.startswith(".")]
    if len(children) == 1:
        return build_root(children[0])
    fail("No supported project root. See README.md.")


def web_project(src, dest):
    """Create a minimal local-only Android WebView for trusted static HTML."""
    dest.mkdir()
    app = dest / "app"
    assets = app / "src/main/assets"
    assets.mkdir(parents=True)
    if src.is_file():
        shutil.copyfile(src, assets / "index.html")
    else:
        for x, rel in entries(src):
            if x.is_dir():
                continue
            target = assets / x.relative_to(src)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(x, target)
    (dest / "settings.gradle").write_text(
        "pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }\n"
        "dependencyResolutionManagement { repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS); repositories { google(); mavenCentral() } }\n"
        "rootProject.name = 'NexCoreWeb'\ninclude ':app'\n", encoding="utf-8")
    identity = "local.nexcore.web" + hashlib.sha256(src.name.encode()).hexdigest()[:10]
    (app / "build.gradle").write_text(
        "plugins { id 'com.android.application' version '8.7.3' }\n"
        "android { namespace 'local.nexcore.web'; compileSdk 35\n"
        f"defaultConfig {{ applicationId '{identity}'; minSdk 23; targetSdk 35; versionCode 1; versionName '1.0' }}\n"
        "buildTypes { release { minifyEnabled true; shrinkResources true; proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro' } } }\n",
        encoding="utf-8")
    (app / "proguard-rules.pro").write_text("# No custom rules\n", encoding="utf-8")
    (app / "src/main/AndroidManifest.xml").write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        '<application android:label="NexCore Web" android:allowBackup="false" android:usesCleartextTraffic="false">'
        '<activity android:name=".MainActivity" android:exported="true">'
        '<intent-filter><action android:name="android.intent.action.MAIN"/>'
        '<category android:name="android.intent.category.LAUNCHER"/></intent-filter>'
        '</activity></application></manifest>', encoding="utf-8")
    java = app / "src/main/java/local/nexcore/web"
    java.mkdir(parents=True)
    (java / "MainActivity.java").write_text(
        'package local.nexcore.web;\n'
        'import android.app.Activity;\nimport android.os.Bundle;\nimport android.webkit.WebView;\n'
        'public class MainActivity extends Activity {\n'
        ' public void onCreate(Bundle state){ super.onCreate(state); WebView w=new WebView(this);'
        ' w.getSettings().setJavaScriptEnabled(true); w.getSettings().setDomStorageEnabled(true);'
        ' w.getSettings().setAllowContentAccess(false); w.getSettings().setAllowFileAccess(false);'
        ' w.getSettings().setAllowFileAccessFromFileURLs(false); w.getSettings().setAllowUniversalAccessFromFileURLs(false);'
        ' w.setWebViewClient(new android.webkit.WebViewClient(){'
        ' public boolean shouldOverrideUrlLoading(WebView v, android.webkit.WebResourceRequest r){'
        ' return !r.getUrl().toString().startsWith("file:///android_asset/"); } });'
        ' setContentView(w); w.loadUrl("file:///android_asset/index.html"); }\n}\n',
        encoding="utf-8")
    return dest


def copy_project(src, dest):
    # No symlink following, even if the project is not being archived.
    for x, name in entries(src):
        if x.is_symlink():
            fail("Project links are not supported")
    shutil.copytree(src, dest, ignore=shutil.ignore_patterns(
        ".git", ".gradle", ".dart_tool", "build", "node_modules", ".venv", "__pycache__"))
    return dest


def gradle_build(root, variant, bundle, log):
    if not sdk_path():
        fail("Android SDK not found. Set ANDROID_HOME.")
    wrapper = root / ("gradlew.bat" if os.name == "nt" else "gradlew")
    if wrapper.is_file():
        cmd = [str(wrapper)] if os.name == "nt" else ["sh", str(wrapper)]
    else:
        cmd = [tool("gradle")]
    task = variant.capitalize()
    run(cmd + ["--no-daemon", "assemble" + task] + (["bundle" + task] if bundle else []), root, log)


def publish_artifacts(root, out, release, bundle):
    candidates = []
    for x in root.rglob("*"):
        if x.is_file() and x.suffix.lower() in (".apk", ".aab") and (
                "outputs" in x.parts or "bin" in x.parts):
            candidates.append(x)
    if not any(x.suffix == ".apk" for x in candidates):
        fail("Compiler finished but no APK output found")
    if bundle and not any(x.suffix == ".aab" for x in candidates):
        fail("Requested AAB not found")
    published = []
    for i, x in enumerate(sorted(candidates), 1):
        dest = out / (f"{i:02d}-" + x.name)
        shutil.copyfile(x, dest)
        if x.suffix == ".apk":
            run([tool("apksigner"), "verify", "--verbose", dest])
        elif release:
            run([tool("jarsigner"), "-verify", dest])
        published.append(dest)
    return published


def build(p, out, args, mode):
    trusted(args.trusted)
    release = args.release or mode == "secure-build"
    bundle = args.bundle or mode in ("package", "secure-build")
    variant = "release" if release else "debug"
    log = out / "build.log"
    if mode == "package":
        zip_create(p, out / (p.name + ".zip"))
    if mode == "secure-build":
        encode(p, out, password(True))
        print("[OK] Authenticated source backup saved")
    with tempfile.TemporaryDirectory(prefix="nexcore-build-") as td:
        temp = Path(td)
        kind = detect(p)
        if kind == "zip":
            unpacked = zip_extract(p, temp / "extracted")
            items = list(unpacked.iterdir())
            if len(items) == 1 and items[0].is_file() and detect(items[0]) == "source:HTML":
                root = web_project(items[0], temp / "project")
            else:
                root = copy_project(build_root(unpacked), temp / "project")
        elif kind == "nxc":
            restored = decode(p, temp, password())
            items = list(restored.iterdir())
            if len(items) == 1 and items[0].is_file() and detect(items[0]) == "source:HTML":
                root = web_project(items[0], temp / "project")
            else:
                root = copy_project(build_root(restored), temp / "project")
        elif p.is_dir():
            root = copy_project(build_root(p), temp / "project")
        elif kind == "source:HTML":
            root = web_project(p, temp / "webproject")
        else:
            fail("Single-file APK adapter supports HTML. Java/Kotlin/Python need an Android-compatible project.")
        kind = detect(root)
        if kind == "web":
            root = web_project(root, temp / "webproject")
            kind = "gradle"
        if kind == "flutter":
            cmd = tool("flutter")
            run([cmd, "pub", "get"], root, log)
            run([cmd, "build", "apk", "--" + variant], root, log)
            if bundle:
                run([cmd, "build", "appbundle", "--" + variant], root, log)
        elif kind in ("gradle", "android-subproject"):
            if kind == "android-subproject" and (root / "package.json").is_file():
                if not (root / "package-lock.json").is_file():
                    fail("npm project requires package-lock.json; prepare trusted dependencies first")
                run([tool("npm"), "ci"], root, log)
                # Capacitor/React Native project must already contain its Android integration.
                if (root / "capacitor.config.ts").exists() or (root / "capacitor.config.json").exists():
                    fail("Capacitor needs prepared native assets. Build/sync with its project instructions first.")
            gradle_build(root if kind == "gradle" else root / "android", variant, bundle, log)
        elif kind == "buildozer":
            if not sys.platform.startswith("linux") or release or bundle:
                fail("Buildozer adapter supports Linux debug APK only")
            run([tool("buildozer"), "android", "debug"], root, log)
        else:
            fail("Unsupported build project: " + kind)
        artifacts = publish_artifacts(root, out, release, bundle)
    (out / "checksums.sha256").write_text(
        "".join(digest(x) + "  " + x.name + "\n" for x in artifacts), encoding="utf-8")
    print("[OK] Build artifacts verified. R8 and release signing follow project configuration.")
    return out


def sign_apk(p, out, args):
    if detect(p) != "apk":
        fail("APK required")
    key = source(args.keystore or input("Keystore path: "))
    aligned = out / "aligned-unsigned.apk"
    final = out / (p.stem + "-signed.apk")
    run([tool("zipalign"), "-f", "-p", "4", p, aligned])
    cmd = [tool("apksigner"), "sign", "--ks", key, "--out", final]
    if args.alias:
        cmd += ["--ks-key-alias", args.alias]
    run(cmd + [aligned])  # apksigner prompts for passwords itself.
    run([tool("apksigner"), "verify", "--verbose", "--print-certs", final])
    aligned.unlink()
    return final


def analyze(p):
    result = {"path": str(p), "type": detect(p)}
    if p.is_file():
        result.update(bytes=p.stat().st_size, sha256=digest(p))
    else:
        result["files"] = sum(1 for x, _ in entries(p) if x.is_file())
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return result["type"]


def manifest(p):
    if p.is_file():
        return {p.name: digest(p)}
    return {name: (digest(x) if x.is_file() else "<directory>") for x, name in entries(p)}


def decode_text(p, out, kind):
    if p.stat().st_size > 64 * 1024**2:
        fail("Base64/hex input limited to 64 MiB")
    raw = p.read_bytes()
    if kind == "base64-decode":
        data = base64.b64decode(b"".join(raw.split()), validate=True)
    elif kind == "hex-decode":
        data = bytes.fromhex(raw.decode("ascii"))
    elif kind == "base64-encode":
        data = base64.b64encode(raw)
    else:
        data = raw.hex().encode("ascii")
    dest = out / (p.name + ".out")
    dest.write_bytes(data)
    return dest


def gzip_op(p, out, operation):
    dest = out / (p.name + ".gz" if operation == "gzip" else p.stem + ".out")
    if operation == "gzip":
        with p.open("rb") as src, gzip.open(dest, "wb") as dst:
            shutil.copyfileobj(src, dst, CHUNK)
    else:
        total = 0
        with gzip.open(p, "rb") as src, dest.open("xb") as dst:
            for b in iter(lambda: src.read(CHUNK), b""):
                total += len(b)
                if total > MAX_EXPANDED:
                    fail("GZIP expansion limit exceeded")
                dst.write(b)
    return dest


def auto_decode(p):
    kind = detect(p)
    extra = {"encrypted-zip": "unzip-password", "7z": "sevenzip-extract", "rar": "sevenzip-extract",
             "age": "age-decrypt", "openpgp-candidate": "gpg-decrypt", "pdf": "pdf-unlock",
             "office-ole-candidate": "office-unlock", "tar": "untar", "bzip2": "bunzip2", "xz": "unxz"}
    if kind in extra:
        return extra[kind]
    if kind == "openssl-candidate":
        fail("OpenSSL header does not identify cipher/KDF. Use openssl-decrypt with known settings.")
    if kind == "nxc":
        return "decode"
    if kind in ("apk", "aab", "dex", "jar", "class"):
        return "decompile"
    if kind == "zip":
        return "extract"
    if kind == "gzip":
        return "gunzip"
    if kind == "pyc":
        return "pyc"
    fail("No unambiguous decoder. Base64/hex require explicit selection; unknown encryption needs its original key/algorithm.")


def action(command, p, args):
    if command == "auto-decode":
        command = auto_decode(p)
        print("Selected:", command)
    if command in EXTRA_COMMANDS:
        return extra_action(command, p, args)
    if command in ("detect", "analyze"):
        return analyze(p)
    if command == "checksum":
        print(json.dumps(manifest(p), indent=2, ensure_ascii=False))
        return
    if command == "compare":
        other = source(args.other or input("Other file/folder: "))
        a, b = manifest(p), manifest(other)
        print(json.dumps({"identical": a == b,
                          "added": sorted(b.keys()-a.keys()),
                          "removed": sorted(a.keys()-b.keys()),
                          "changed": sorted(k for k in a.keys() & b.keys() if a[k] != b[k])}, indent=2))
        return
    if command == "verify":
        if detect(p) != "nxc":
            fail("NXC archive required")
        return print(decode(p, None, password(), True))
    if command == "verify-apk":
        return run([tool("apksigner"), "verify", "--verbose", "--print-certs", p])
    if command == "prepare-web":
        if detect(p) not in ("web", "source:HTML"):
            fail("HTML file or folder containing index.html required")
    out = new_output(p.stem + "-" + command, p)
    try:
        if command == "encode":
            result = encode(p, out, password(True))
        elif command == "decode":
            result = decode(p, out, password())
        elif command == "rekey":
            old = password()
            result = rekey(p, out, old, password(True))
        elif command == "zip":
            result = zip_create(p, out / (p.name + ".zip"))
        elif command == "extract":
            result = zip_extract(p, out / "extracted")
        elif command == "apk-to-zip":
            if detect(p) != "apk":
                fail("APK required")
            result = out / (p.stem + ".zip")
            shutil.copyfile(p, result)
        elif command == "zip-to-apk":
            if detect(p) != "apk":
                fail("ZIP must already contain an APK structure, not source code; use build for source ZIP")
            result = out / (p.stem + ".apk")
            shutil.copyfile(p, result)
            run([tool("apksigner"), "verify", result])
        elif command in ("build", "package", "secure-build"):
            result = build(p, out, args, command)
        elif command == "prepare-web":
            result = web_project(p, out / "project")
        elif command == "sign":
            result = sign_apk(p, out, args)
        elif command == "decompile":
            if detect(p) not in ("apk", "aab", "dex", "jar", "class"):
                fail("JADX requires APK/AAB/DEX/JAR/CLASS")
            result = out / "java"
            run([tool("jadx"), "-d", result, p], log=out / "decompile.log")
            print("Decompiled representation, not original source.")
        elif command == "smali":
            result = out / "smali"
            run([tool("apktool"), "d", "-o", result, p], log=out / "apktool.log")
        elif command == "rebuild":
            trusted(args.trusted)
            if detect(p) != "apktool-project":
                fail("Provide a decoded apktool project directory")
            with tempfile.TemporaryDirectory(prefix="nexcore-rebuild-") as td:
                root = copy_project(p, Path(td) / "project")
                result = out / "rebuilt-unsigned.apk"
                run([tool("apktool"), "b", root, "-o", result], log=out / "build.log")
            print("Unsigned APK; use sign with your own keystore.")
        elif command == "pyc":
            if detect(p) != "pyc":
                fail("PYC file required")
            name = args.engine or "uncompyle6"
            if name not in ("uncompyle6", "decompyle3"):
                fail("Unsupported PYC engine")
            run([tool(name), "-o", out, p], log=out / "decompile.log")
            result = out
            print("PYC support depends on bytecode version.")
        elif command == "native":
            result = out / "analysis.txt"
            run([tool("objdump"), "-x", p], log=result)
        elif command in ("base64-encode", "base64-decode", "hex-encode", "hex-decode"):
            result = decode_text(p, out, command)
        elif command in ("gzip", "gunzip"):
            result = gzip_op(p, out, command)
        else:
            fail("Unknown action")
    except BaseException:
        # Preserve diagnostic logs only; never present partial files as results.
        for x in out.iterdir():
            if x.name.endswith(".log") or (command == "secure-build" and x.suffix == ".nxc"):
                continue
            if x.is_dir():
                shutil.rmtree(x, ignore_errors=True)
            else:
                x.unlink(missing_ok=True)
        print("[FAILED] Diagnostics/verified backup (if any):", out, file=sys.stderr)
        raise
    print("[OK]", result)
    return result


def keygen():
    print("Random recovery password (save OFFLINE; cannot be recovered):")
    print(secrets.token_urlsafe(32))



# ---- Extended offline formats (NXC v1 remains compatible) ----

EXTRA_MENU = [
    ("zip-aes", "Create AES-256 password ZIP"),
    ("unzip-password", "Open AES / ZipCrypto ZIP with password"),
    ("sevenzip", "Create encrypted 7z archive"),
    ("sevenzip-extract", "Extract trusted 7z / RAR archive"),
    ("gpg-encrypt", "OpenPGP symmetric encryption"),
    ("gpg-decrypt", "OpenPGP decrypt with local key / password"),
    ("age-encrypt", "age passphrase encryption"),
    ("age-decrypt", "age decrypt with passphrase / identity"),
    ("fernet-encrypt", "Fernet encrypt file with key"),
    ("fernet-decrypt", "Fernet decrypt with key"),
    ("fernet-keygen", "Generate Fernet key"),
    ("openssl-decrypt", "OpenSSL AES-256-CBC PBKDF2 recovery"),
    ("pdf-unlock", "Open password-protected PDF"),
    ("office-unlock", "Open password-protected Office file"),
    ("tar", "Create TAR archive"),
    ("untar", "Extract TAR archive safely"),
    ("bzip2", "BZIP2 compress file"),
    ("bunzip2", "BZIP2 decompress file"),
    ("xz", "XZ compress file"),
    ("unxz", "XZ decompress file"),
    ("archive-list", "List ZIP-compatible / TAR archive"),
    ("archive-test", "Verify ZIP CRC / AES authentication"),
    ("verify-checksum", "Verify expected SHA-256"),
    ("apk-info", "Inspect APK package / manifest"),
    ("aab-to-apks", "Build universal APK set with bundletool"),
]
EXTRA_COMMANDS = {name for name, _ in EXTRA_MENU}


def need_module(name, distribution):
    try:
        return __import__(name)
    except ImportError:
        fail("Missing " + distribution + "; run install-python or pip install -r requirements.txt")


def encrypted_zip(p):
    with zipfile.ZipFile(p) as z:
        return any(x.flag_bits & 1 for x in z.infolist())


def open_zip(p, secret=None):
    if secret is None:
        return zipfile.ZipFile(p)
    mod = need_module("pyzipper", "pyzipper")
    z = mod.AESZipFile(str(p), "r")
    z.setpassword(secret.encode("utf-8"))
    return z


def aes_zip(p, dest, secret):
    mod = need_module("pyzipper", "pyzipper")
    count = total = 0
    seen = set()
    with mod.AESZipFile(str(dest), "x", compression=mod.ZIP_DEFLATED,
                        encryption=mod.WZ_AES, allowZip64=True) as z:
        z.setpassword(secret.encode("utf-8"))
        z.setencryption(mod.WZ_AES, nbits=256)
        for x, name in entries(p):
            safe_name(name)
            k = name.rstrip("/").casefold()
            if k in seen:
                fail("Archive name collision")
            seen.add(k)
            count += 1
            total += x.stat().st_size if x.is_file() else 0
            if count > MAX_ENTRIES or total > MAX_EXPANDED:
                fail("Archive safety limit exceeded")
            z.write(str(x), name)
    with open_zip(dest, secret) as z:
        validate_zip(z, allow_encrypted=True)
        if z.testzip():
            fail("ZIP verification failed")
    return dest


def external_archive(p, dest, args, create=False):
    # External archivers run with the current user's permissions, not in a sandbox.
    # Only extract archives you own and trust; use a VM for unknown inputs.
    if not sys.stdin.isatty():
        fail("Interactive terminal required for 7-Zip password prompts")
    seven = tool("7z")
    if create:
        for x, name in entries(p):
            safe_name(name)
        run([seven, "a", "-t7z", "-mhe=on", "-p", "--", dest, p.name], cwd=p.parent)
        run([seven, "t", "-p", "--", dest])
        return dest
    if detect(p) not in ("7z", "rar"):
        fail("7z or RAR archive required")
    if not args.trusted and input("Only extract your own trusted archive. Type YES: ") != "YES":
        fail("Cancelled")
    run([seven, "t", "--", p])
    dest.mkdir()
    run([seven, "x", "-aos", "-o" + str(dest), "--", p])
    # Post-check is not a sandbox; it rejects unsupported files in the returned tree.
    total = count = 0
    for x, name in entries(dest):
        safe_name(name)
        count += 1
        total += x.stat().st_size if x.is_file() else 0
        if total > MAX_EXPANDED or count > MAX_ENTRIES:
            fail("Output exceeds NexCore safety limit")
    return dest


def gpg_file(p, dest, encrypt):
    cmd = [tool("gpg"), "--no-options", "--no-auto-key-retrieve",
           "--no-auto-key-locate", "--no-symkey-cache", "--output", dest]
    cmd += ["--symmetric", "--cipher-algo", "AES256"] if encrypt else ["--decrypt"]
    run(cmd + ["--", p])
    return dest


def age_file(p, dest, args, encrypt):
    cmd = [tool("age"), "-p" if encrypt else "-d", "-o", dest]
    if not encrypt:
        identity = args.identity
        if identity is None and sys.stdin.isatty():
            identity = input("Age identity file (blank for passphrase): ").strip()
        if identity:
            cmd += ["-i", source(identity)]
    run(cmd + [p])
    return dest


def fernet_file(p, dest, encrypt, secret):
    from cryptography.fernet import Fernet, InvalidToken
    if p.stat().st_size > 64 * 1024**2:
        fail("Fernet input limited to 64 MiB")
    try:
        box = Fernet(secret.encode("ascii"))
        data = box.encrypt(p.read_bytes()) if encrypt else box.decrypt(p.read_bytes())
    except (ValueError, InvalidToken) as exc:
        raise NexError("Invalid Fernet key or authentication failed") from exc
    with dest.open("xb") as f:
        f.write(data)
    return dest


def openssl_file(p, dest, args):
    print("Recovery only: AES-256-CBC / PBKDF2 / SHA256. CBC does NOT authenticate plaintext.")
    print("Use the exact parameters used by the original encryption.")
    n = args.iterations
    if n is None:
        n = int(input("Known PBKDF2 iterations (e.g. 10000): "))
    if not 1 <= n <= 10000000:
        fail("Unsupported iteration count")
    cmd = [tool("openssl"), "enc", "-d", "-aes-256-cbc", "-pbkdf2",
           "-md", "sha256", "-iter", str(n), "-in", p, "-out", dest]
    with p.open("rb") as f:
        is_base64 = f.read(10).startswith(b"U2FsdGVkX1")
    if args.openssl_base64 or is_base64:
        cmd += ["-a"]
    run(cmd)
    print("WARNING: verify recovered data independently; CBC success does not prove authenticity.")
    return dest


def pdf_unlock(p, dest):
    mod = need_module("pypdf", "pypdf")
    with p.open("rb") as f:
        reader = mod.PdfReader(f)
        if not reader.is_encrypted:
            fail("PDF is not encrypted")
        if not reader.decrypt(password()):
            fail("Incorrect PDF password")
        writer = mod.PdfWriter(clone_from=reader)
        with dest.open("xb") as out:
            writer.write(out)
    return dest


def office_unlock(p, dest):
    mod = need_module("msoffcrypto", "msoffcrypto-tool")
    with p.open("rb") as f:
        office = mod.OfficeFile(f)
        if not office.is_encrypted():
            fail("Office document is not encrypted")
        # Standard/Agile OOXML only; do not claim all legacy algorithms work.
        if p.suffix.lower() not in (".docx", ".xlsx", ".pptx"):
            fail("This adapter supports password-encrypted OOXML (.docx/.xlsx/.pptx)")
        office.load_key(password=password(), verify_password=True)
        with dest.open("xb") as out:
            office.decrypt(out, verify_integrity=True)
    if not zipfile.is_zipfile(dest):
        fail("Decryption did not produce an OOXML ZIP container")
    return dest


def tar_create(p, dest):
    count = total = 0
    seen = set()
    with tarfile.open(dest, "x", format=tarfile.PAX_FORMAT) as t:
        for x, name in entries(p):
            safe_name(name)
            key = name.rstrip("/").casefold()
            if key in seen:
                fail("Archive name collision")
            seen.add(key)
            count += 1
            total += x.stat().st_size if x.is_file() else 0
            if count > MAX_ENTRIES or total > MAX_EXPANDED:
                fail("Archive safety limit exceeded")
            info = t.gettarinfo(str(x), arcname=name)
            if x.is_file():
                # gettarinfo may turn hardlinks into references; archive file bytes.
                info.type = tarfile.REGTYPE
                info.linkname = ""
                info.size = x.stat().st_size
                with x.open("rb") as f:
                    t.addfile(info, f)
            else:
                t.addfile(info)
    return dest


def tar_members(t):
    seen = {}
    members = []
    total = 0
    for m in t:
        if not (m.isfile() or m.isdir()) or getattr(m, "sparse", None):
            fail("TAR link, sparse or special entry refused")
        key = "/".join(safe_name(m.name)).casefold()
        if key in seen:
            fail("Duplicate TAR entry")
        seen[key] = m.isdir()
        members.append(m)
        total += m.size
        if len(members) > MAX_ENTRIES or total > MAX_EXPANDED:
            fail("TAR safety limit exceeded")
    for key in seen:
        for parent in PurePosixPath(key).parents:
            if str(parent) in seen and not seen[str(parent)]:
                fail("TAR path conflicts with file")
    return members


def tar_extract(p, dest):
    dest.mkdir(mode=0o700)
    with tarfile.open(p, "r:*") as t:
        for m in tar_members(t):
            target = dest.joinpath(*safe_name(m.name))
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                stream = t.extractfile(m)
                if stream is None:
                    fail("Unreadable TAR member")
                with stream, target.open("xb") as f:
                    shutil.copyfileobj(stream, f, CHUNK)
                if target.stat().st_size != m.size:
                    fail("TAR member size mismatch")
                if os.name != "nt" and m.mode & 0o111:
                    target.chmod(0o700)
    return dest


def stream_codec(p, dest, name):
    module = bz2 if name in ("bzip2", "bunzip2") else lzma
    compress = name in ("bzip2", "xz")
    total = 0
    if compress:
        src, dst = p.open("rb"), module.open(dest, "xb")
    else:
        src, dst = module.open(p, "rb"), dest.open("xb")
    with src, dst:
        for data in iter(lambda: src.read(CHUNK), b""):
            total += len(data)
            if not compress and total > MAX_EXPANDED:
                fail("Expansion limit exceeded")
            dst.write(data)
    return dest


def extra_available(kind, p):
    actions = []
    if p.is_file():
        actions += ["zip-aes", "sevenzip", "gpg-encrypt", "age-encrypt",
                    "fernet-encrypt", "fernet-decrypt", "verify-checksum", "bzip2", "xz"]
    else:
        actions += ["zip-aes", "sevenzip", "tar"]
    actions += {
        "zip": ["archive-list", "archive-test"], "encrypted-zip": ["unzip-password", "archive-list", "archive-test"],
        "7z": ["sevenzip-extract"], "rar": ["sevenzip-extract"], "age": ["age-decrypt"],
        "openpgp-candidate": ["gpg-decrypt"], "openssl-candidate": ["openssl-decrypt"],
        "pdf": ["pdf-unlock"], "office-ole-candidate": ["office-unlock"], "tar": ["untar", "archive-list"],
        "bzip2": ["bunzip2"], "xz": ["unxz"], "apk": ["apk-info"], "aab": ["aab-to-apks"],
    }.get(kind, [])
    return actions


def extra_action(command, p, args):
    kind = detect(p)
    if command == "verify-checksum":
        expected = (args.expected or input("Expected SHA-256: ")).strip().lower()
        if not p.is_file() or not re.fullmatch("[0-9a-f]{64}", expected):
            fail("Regular file and 64 hexadecimal SHA-256 digits required")
        if not secrets.compare_digest(digest(p), expected):
            fail("SHA-256 mismatch")
        print("[OK] SHA-256 match")
        return
    if command in ("archive-list", "archive-test"):
        if kind == "tar" and command == "archive-list":
            with tarfile.open(p, "r:*") as t:
                for item in tar_members(t):
                    print(item.size, repr(item.name))
            return
        if not zipfile.is_zipfile(p):
            fail("ZIP-compatible archive required")
        secret = password() if kind == "encrypted-zip" and command == "archive-test" else None
        with open_zip(p, secret) as z:
            infos = validate_zip(z, allow_encrypted=True)
            if command == "archive-list":
                for item in infos:
                    print(item.file_size, repr(item.filename))
            else:
                bad = z.testzip()
                if bad:
                    fail("Archive verification failed")
                print("[OK] ZIP CRC / password authentication check completed")
        return
    if command == "apk-info":
        if kind != "apk":
            fail("APK required")
        return run([tool("aapt2"), "dump", "badging", p])
    if not p.is_file() and command not in ("zip-aes", "sevenzip", "tar"):
        fail("Regular file required")
    out = new_output(p.stem + "-" + command, p)
    try:
        dest = out / (p.name + ".out")
        if command == "zip-aes":
            dest = aes_zip(p, out / (p.name + ".zip"), password(True))
        elif command == "unzip-password":
            dest = zip_extract(p, out / "extracted", password())
        elif command == "sevenzip":
            dest = external_archive(p, out / (p.name + ".7z"), args, True)
        elif command == "sevenzip-extract":
            dest = external_archive(p, out / "extracted", args)
        elif command in ("gpg-encrypt", "gpg-decrypt"):
            dest = gpg_file(p, out / (p.name + ".gpg" if command.endswith("encrypt") else p.name + ".out"), command.endswith("encrypt"))
        elif command in ("age-encrypt", "age-decrypt"):
            dest = age_file(p, out / (p.name + ".age" if command.endswith("encrypt") else p.name + ".out"), args, command.endswith("encrypt"))
        elif command in ("fernet-encrypt", "fernet-decrypt"):
            dest = fernet_file(p, out / (p.name + ".fernet" if command.endswith("encrypt") else p.name + ".out"), command.endswith("encrypt"), password())
        elif command == "openssl-decrypt":
            dest = openssl_file(p, dest, args)
        elif command == "pdf-unlock":
            dest = pdf_unlock(p, out / (p.stem + "-unlocked.pdf"))
        elif command == "office-unlock":
            dest = office_unlock(p, out / (p.stem + "-unlocked" + p.suffix))
        elif command == "tar":
            dest = tar_create(p, out / (p.name + ".tar"))
        elif command == "untar":
            dest = tar_extract(p, out / "extracted")
        elif command in ("bzip2", "bunzip2", "xz", "unxz"):
            suffix = {"bzip2": ".bz2", "xz": ".xz"}.get(command, ".out")
            dest = stream_codec(p, out / (p.name + suffix), command)
        elif command == "aab-to-apks":
            if kind != "aab":
                fail("AAB required")
            jar = source(args.bundletool or os.environ.get("NEXCORE_BUNDLETOOL") or input("Local bundletool JAR path: "))
            if jar.suffix.lower() != ".jar":
                fail("bundletool JAR required")
            if not args.trusted and input("Only run official trusted bundletool JAR. Type YES: ") != "YES":
                fail("Cancelled")
            # bundletool defaults to debug signing when no key is supplied.
            dest = out / (p.stem + "-debug.apks")
            run([tool("java"), "-jar", jar, "build-apks", "--bundle=" + str(p),
                 "--output=" + str(dest), "--mode=universal"])
            extracted = zip_extract(dest, out / "apk-set")
            apk = extracted / "universal.apk"
            if not apk.is_file():
                fail("No universal APK in bundletool output")
            run([tool("apksigner"), "verify", "--verbose", apk])
            print("Testing APK set. Not a production release signing flow.")
        else:
            fail("Unknown extended action")
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)
        raise
    print("[OK]", dest)
    return dest


def extra_tests():
    class ExtendedTests(unittest.TestCase):
        def setUp(self):
            self.t = tempfile.TemporaryDirectory()
            self.addCleanup(self.t.cleanup)
            self.root = Path(self.t.name)
            self.p = self.root / "original.py"
            self.p.write_bytes(b"print('hello')\n" + bytes(range(256)))

        def test_aes_zip(self):
            key = "test-password-only-1234"
            z = aes_zip(self.p, self.root / "encrypted.zip", key)
            self.assertEqual(detect(z), "encrypted-zip")
            recovered = zip_extract(z, self.root / "restored", key) / self.p.name
            self.assertEqual(recovered.read_bytes(), self.p.read_bytes())
            with self.assertRaises((RuntimeError, ValueError)):
                zip_extract(z, self.root / "bad", "wrong")

        def test_fernet(self):
            from cryptography.fernet import Fernet
            key = Fernet.generate_key().decode()
            cipher = fernet_file(self.p, self.root / "enc", True, key)
            result = fernet_file(cipher, self.root / "dec", False, key)
            self.assertEqual(result.read_bytes(), self.p.read_bytes())
            with self.assertRaises(NexError):
                fernet_file(cipher, self.root / "bad", False, Fernet.generate_key().decode())

        def test_tar(self):
            z = tar_create(self.p, self.root / "archive.tar")
            self.assertEqual(detect(z), "tar")
            result = tar_extract(z, self.root / "restored") / self.p.name
            self.assertEqual(result.read_bytes(), self.p.read_bytes())
            with tarfile.open(self.root / "bad.tar", "w") as t:
                info = tarfile.TarInfo("../escape")
                info.size = 1
                t.addfile(info, io.BytesIO(b"x"))
            with self.assertRaises(NexError):
                tar_extract(self.root / "bad.tar", self.root / "bad")
            self.assertFalse((self.root / "escape").exists())

        def test_codecs(self):
            for enc, dec, suffix in (("bzip2", "bunzip2", ".bz2"), ("xz", "unxz", ".xz")):
                z = stream_codec(self.p, self.root / ("data" + suffix), enc)
                result = stream_codec(z, self.root / ("out" + suffix), dec)
                self.assertEqual(result.read_bytes(), self.p.read_bytes())

    return unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(ExtendedTests)).wasSuccessful()


MENU = [
    ("detect", "Universal Auto Detect"), ("encode", "Universal Encode: file/folder"),
    ("auto-decode", "Universal Auto Decode"), ("build", "Universal APK Build"),
    ("secure-build", "Full Secure Release Build + NXC + AAB"),
    ("batch", "Batch process multiple inputs"), ("decode", "NXC Decode / restore"),
    ("verify", "Verify NXC authentication"), ("rekey", "Change encryption password"),
    ("keygen", "Generate random recovery password"), ("zip", "File/folder to ZIP"),
    ("extract", "Extract ZIP/APK/AAB/JAR"), ("package", "ZIP + APK + AAB"),
    ("apk-to-zip", "APK to ZIP container"), ("zip-to-apk", "ZIP APK container to APK"),
    ("decompile", "JADX: APK/AAB/DEX/JAR/CLASS to Java"), ("smali", "Apktool decode"),
    ("rebuild", "Apktool rebuild unsigned APK"), ("pyc", "PYC to Python"),
    ("native", "Native binary headers (objdump)"), ("sign", "Align and sign APK"),
    ("verify-apk", "Verify APK signature"), ("base64-encode", "Base64 encode"),
    ("base64-decode", "Base64 decode"), ("hex-encode", "Hex encode"),
    ("hex-decode", "Hex decode"), ("gzip", "GZIP compress"), ("gunzip", "GZIP decompress"),
    ("prepare-web", "Generate Android project from static HTML"), ("checksum", "SHA-256 manifest"),
    ("compare", "Compare file/folder"), ("doctor", "Dependency diagnostics"),
    ("install-python", "Install Python dependencies"), ("self-test", "Core self-test"),
    ("history", "Output folders / build logs")]
MENU += EXTRA_MENU
COMMANDS = [x[0] for x in MENU] + ["analyze"]


def special(command):
    if command == "doctor":
        doctor()
    elif command == "keygen":
        keygen()
    elif command == "fernet-keygen":
        from cryptography.fernet import Fernet
        print("Save this key offline; never share or commit it:")
        print(Fernet.generate_key().decode("ascii"))
    elif command == "self-test":
        if not self_test() or not extra_tests():
            fail("Self-test failed")
    elif command == "history":
        if OUTPUT.is_dir():
            for p in sorted(OUTPUT.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
                print(p)
        else:
            print("No output yet")
    elif command == "install-python":
        req = Path(__file__).resolve().parent / "requirements.txt"
        run([sys.executable, "-m", "pip", "install", "-r", req])
    else:
        return False
    return True


def dispatch(cmd, paths, args):
    if special(cmd):
        return
    if not paths:
        fail("Input required")
    if cmd == "batch":
        cmd = args.operation or input("Batch action (encode/decode/auto-decode/zip/extract/build): ")
        if cmd not in ("encode", "decode", "auto-decode", "zip", "extract", "build"):
            fail("Invalid batch operation")
    errors = []
    for val in paths:
        try:
            p = source(val)
            action(cmd, p, args)
        except (NexError, OSError, ValueError, RuntimeError, zipfile.BadZipFile,
                subprocess.CalledProcessError) as exc:
            print("[ERROR]", val, ":", exc, file=sys.stderr)
            errors.append(val)
    if errors:
        fail(f"{len(errors)} input(s) failed")


def menu(args):
    while True:
        print("\n" + "="*55)
        print("NEXCORE | Universal Development Engine | v" + VERSION)
        print("="*55)
        for i, (_, label) in enumerate(MENU, 1):
            print(f"{i:02d}. {label}")
        print("00. Exit")
        try:
            choice = int(input("Select: "))
            if choice == 0:
                return
            if not 1 <= choice <= len(MENU):
                continue
            cmd = MENU[choice-1][0]
            if special(cmd):
                continue
            if cmd == "batch":
                paths = []
                print("Enter one input per line; blank to finish")
                while True:
                    item = input("Path: ").strip()
                    if not item:
                        break
                    paths.append(item)
            else:
                paths = [input("File/folder path: ")]
            if cmd == "detect":
                p = source(paths[0])
                kind = analyze(p)
                available = ["encode", "zip", "checksum"]
                if kind == "nxc":
                    available += ["decode", "verify", "rekey", "build"]
                if kind in ("zip", "apk", "aab", "jar"):
                    available += ["extract"]
                if kind in ("apk", "aab", "jar", "dex", "class"):
                    available += ["decompile"]
                if kind == "apk":
                    available += ["smali", "apk-to-zip", "sign", "verify-apk"]
                if kind in ("gradle", "flutter", "android-subproject", "web", "buildozer", "source:HTML", "zip"):
                    available += ["build", "package", "secure-build"]
                if kind == "pyc":
                    available += ["pyc"]
                if kind == "gzip":
                    available += ["gunzip"]
                available += extra_available(kind, p)
                print("Available:", ", ".join(available))
                cmd = input("Action (blank = back): ").strip()
                if not cmd:
                    continue
                if cmd not in available:
                    fail("Invalid action")
            dispatch(cmd, paths, args)
        except (KeyboardInterrupt, EOFError):
            print("\nExiting")
            return
        except (NexError, OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as e:
            print("[ERROR]", e)


def self_test():
    class CoreTests(unittest.TestCase):
        def setUp(self):
            self.tmp = tempfile.TemporaryDirectory()
            self.root = Path(self.tmp.name)
            self.addCleanup(self.tmp.cleanup)

        def test_zip_roundtrip(self):
            p = self.root / "project"
            p.mkdir()
            (p / "empty").mkdir()
            (p / "main.py").write_bytes(b"print('hello')\n")
            (p / "data.bin").write_bytes(bytes(range(256)))
            z = zip_create(p, self.root / "file.zip")
            extracted = zip_extract(z, self.root / "restored") / p.name
            self.assertEqual(manifest(p), manifest(extracted))

        def test_path_traversal(self):
            z = self.root / "malicious.zip"
            with zipfile.ZipFile(z, "w") as a:
                a.writestr("../escape.txt", "bad")
            with self.assertRaises(NexError):
                zip_extract(z, self.root / "restore")
            self.assertFalse((self.root / "escape.txt").exists())

        def test_crypto_roundtrip_tamper(self):
            p = self.root / "Main.java"
            p.write_bytes(b"class Main {} // original\n")
            out = self.root / "encoded"
            out.mkdir()
            key = "test-only-strong-password-1234"
            enc = encode(p, out, key)
            self.assertEqual(detect(enc), "nxc")
            target = self.root / "decoded"
            target.mkdir()
            restored = decode(enc, target, key) / p.name
            self.assertEqual(p.read_bytes(), restored.read_bytes())
            with self.assertRaises(NexError):
                decode(enc, target, "incorrect-password", True)
            changed = bytearray(enc.read_bytes())
            changed[-20] ^= 1
            bad = self.root / "bad.nxc"
            bad.write_bytes(changed)
            with self.assertRaises(NexError):
                decode(bad, target, key, True)

        def test_detection(self):
            p = self.root / "renamed.bin"
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("AndroidManifest.xml", b"demo")
                z.writestr("classes.dex", b"dex\n")
            self.assertEqual(detect(p), "apk")
            self.assertEqual(auto_decode(p), "decompile")

        def test_web_template(self):
            p = self.root / "index.html"
            p.write_text("<h1>Hello</h1>", encoding="utf-8")
            dest = web_project(p, self.root / "project")
            self.assertEqual(detect(dest), "gradle")
            self.assertEqual((dest / "app/src/main/assets/index.html").read_bytes(), p.read_bytes())

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CoreTests)
    return unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()


def main():
    parser = argparse.ArgumentParser(description="NexCore local universal development CLI")
    parser.add_argument("command", nargs="?", choices=COMMANDS)
    parser.add_argument("paths", nargs="*")
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--trusted", action="store_true", help="I reviewed and trust project build scripts")
    parser.add_argument("--release", action="store_true", help="Use project release build configuration")
    parser.add_argument("--bundle", action="store_true", help="Also request AAB")
    parser.add_argument("--keystore", help="Local APK signing keystore path (never password)")
    parser.add_argument("--alias", help="Signing alias")
    parser.add_argument("--engine", choices=["uncompyle6", "decompyle3"])
    parser.add_argument("--operation", help="Batch operation")
    parser.add_argument("--other", help="Comparison path")
    parser.add_argument("--identity", help="Local age private identity file path")
    parser.add_argument("--iterations", type=int, help="Known OpenSSL PBKDF2 iteration count")
    parser.add_argument("--openssl-base64", action="store_true", help="OpenSSL base64-wrapped ciphertext")
    parser.add_argument("--expected", help="Expected SHA-256 hex digest")
    parser.add_argument("--bundletool", help="Local bundletool JAR path")
    args = parser.parse_args()
    try:
        if args.command is None:
            menu(args)
        else:
            dispatch(args.command, args.paths, args)
        return 0
    except (NexError, OSError, ValueError, RuntimeError, zipfile.BadZipFile, tarfile.TarError, subprocess.CalledProcessError) as e:
        print("[ERROR]", e, file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("Cancelled", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
