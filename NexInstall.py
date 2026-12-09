"""NexCore 3.3.3 Windows installer. No project, APK, key or engine changes.
Use INSTALL.bat, which obtains consent before any third-party installations.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.parse
import zipfile

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT / ".nexcore-tools"
VENV = ROOT / ".venv" / "Scripts" / "python.exe"
SDK_PACKAGES = ("platform-tools", "platforms;android-35", "build-tools;34.0.0", "build-tools;35.0.0")
# The versions below are compatible baseline tools, not promises of universal support.
# Publisher release digests / Android Developers published checksum.
APKTOOL = ("https://github.com/iBotPeaches/Apktool/releases/download/v2.12.1/apktool_2.12.1.jar",
           "66cf4524a4a45a7f56567d08b2c9b6ec237bcdd78cee69fd4a59c8a0243aeafa")
JADX = ("https://github.com/skylot/jadx/releases/download/v1.5.2/jadx-1.5.2.zip",
        "5a8b480839c9c61527895d81d5572182279d973abe112047417f237df958a3aa")
ANDROID_CLI = ("https://dl.google.com/android/repository/commandlinetools-win-15859902_latest.zip",
               "90ae805d20434428bffcb699c290860f19bb5f66a67e6b330067e3de801fb04a")
GRADLE_URL = "https://services.gradle.org/distributions/gradle-8.9-bin.zip"
MAX_DOWNLOAD = 2 * 1024**3
MAX_EXTRACT = 4 * 1024**3
REQ_CHECK = """import importlib.metadata as m, re, sys
bounds = [('cryptography',(44,),(47,)), ('argon2-cffi',(23,1),(26,)), ('pyzipper',(0,3,6),(0,4)), ('pypdf',(5,),(7,)), ('msoffcrypto-tool',(5,),(6,)), ('zstandard',(0,23),(1,)), ('brotli',(1,1),(2,)), ('msgpack',(1,),(2,)), ('lz4',(4,3),(5,)), ('PyYAML',(6,),(7,))]
def version(n):
    return tuple(map(int,re.match(r'\\d+(?:\\.\\d+)*',m.version(n)).group().split('.')))
try:
    import cryptography, argon2, pyzipper, pypdf, msoffcrypto, zstandard, brotli, msgpack, lz4.frame, yaml
    sys.exit(0 if all(lo <= version(n) < hi for n,lo,hi in bounds) else 1)
except (m.PackageNotFoundError,AttributeError,ValueError,ImportError,OSError): sys.exit(1)
"""

class InstallError(Exception):
    pass

def run(args, env=None, timeout=90, input_text=None):
    return subprocess.run([str(x) for x in args], cwd=ROOT, env=env,
                          input=input_text, text=True, encoding="utf-8", errors="replace",
                          capture_output=True, timeout=timeout, check=False)

def probe(path, args, regex=None, allow_codes=(0,), env=None):
    if not path or not Path(path).is_file():
        return False
    try:
        p = run([path, *args], env=env, timeout=45)
        return p.returncode in allow_codes and (not regex or bool(re.search(regex, p.stdout+p.stderr, re.I)))
    except (OSError, subprocess.SubprocessError):
        return False

def prepend(env, paths):
    paths = [str(Path(p).resolve()) for p in paths if p and Path(p).is_dir()]
    original = env.get("PATH", "").split(os.pathsep)
    env["PATH"] = os.pathsep.join(dict.fromkeys(paths + original))

def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def valid_hash(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{64}", value) is not None

def read_remote(url, max_size=2*1024*1024):
    if urllib.parse.urlparse(url).scheme != "https":
        raise InstallError("HTTPS is required")
    req = urllib.request.Request(url, headers={"User-Agent":"NexCore/3.3.3"})
    with urllib.request.urlopen(req, timeout=45) as response:
        if urllib.parse.urlparse(response.geturl()).scheme != "https":
            raise InstallError("Unexpected non-HTTPS redirect")
        data = response.read(max_size+1)
    if len(data) > max_size:
        raise InstallError("Remote metadata exceeds limit")
    return data

def download(url, expected, cache, max_download=MAX_DOWNLOAD):
    if not valid_hash(expected):
        raise InstallError("Missing/invalid publisher SHA-256; download refused")
    expected = expected.lower()
    cache.mkdir(parents=True, exist_ok=True)
    dest = cache / (expected + "-" + Path(urllib.parse.urlparse(url).path).name)
    if dest.is_file() and sha256(dest) == expected:
        return dest
    if urllib.parse.urlparse(url).scheme != "https":
        raise InstallError("HTTPS is required")
    for attempt in range(3):
        tmp = None
        try:
            req = urllib.request.Request(url, headers={"User-Agent":"NexCore/3.3.3"})
            with urllib.request.urlopen(req, timeout=60) as response, tempfile.NamedTemporaryFile(dir=cache, delete=False) as f:
                tmp = Path(f.name)
                if urllib.parse.urlparse(response.geturl()).scheme != "https":
                    raise InstallError("Unexpected non-HTTPS redirect")
                total = 0
                while True:
                    block = response.read(1024*1024)
                    if not block:
                        break
                    total += len(block)
                    if total > max_download:
                        raise InstallError("Download exceeds limit")
                    f.write(block)
            if sha256(tmp) != expected:
                raise InstallError("SHA-256 mismatch; refusing to execute artifact")
            tmp.replace(dest)
            return dest
        except (OSError, InstallError) as e:
            if attempt == 2:
                raise InstallError("Verified download failed: " + str(e)) from e
            time.sleep(2*(attempt+1))
        finally:
            if tmp is not None:
                tmp.unlink(missing_ok=True)
    raise InstallError("Download failed")

def safe_extract(archive, dest, max_extract=MAX_EXTRACT):
    with zipfile.ZipFile(archive) as z:
        infos = z.infolist()
        if len(infos) > 100000 or sum(i.file_size for i in infos) > max_extract:
            raise InstallError("Archive limits exceeded")
        seen = set()
        for i in infos:
            # Windows ZipInfo normalizes separators in filename; orig_filename retains them.
            original = i.orig_filename
            if "\\" in original or "\x00" in original:
                raise InstallError("Unsafe archive name")
            parts = original.rstrip("/").split("/")
            if (not all(parts) or any(x in (".","..") or x.endswith((" ",".")) or
                    any(c in x for c in '\\:<>"|?*') or any(ord(c)<32 for c in x) or
                    re.fullmatch(r"(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?",x) for x in parts)):
                raise InstallError("Unsafe archive path")
            key = "/".join(parts).casefold()
            if key in seen:
                raise InstallError("Duplicate archive path")
            seen.add(key)
            mode = stat.S_IFMT(i.external_attr >> 16)
            if mode not in (0, stat.S_IFREG, stat.S_IFDIR) or i.flag_bits & 1:
                raise InstallError("Archive link/special/encrypted entry refused")
        z.extractall(dest)

def put_zip(archive, dest, relative_probe, max_extract=MAX_EXTRACT):
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Extract into a fresh staging directory; never overwrite an existing tool tree.
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix="install-") as td:
        staged = Path(td) / "tree"
        staged.mkdir()
        safe_extract(archive, staged, max_extract=max_extract)
        candidates = [staged] + [p for p in staged.iterdir() if p.is_dir()]
        matches = [p for p in candidates if (p / relative_probe).is_file()]
        if len(matches) != 1:
            raise InstallError("Unexpected verified archive layout")
        if dest.exists():
            backup = dest.with_name(dest.name + "-previous-" + str(time.time_ns()))
            dest.rename(backup)
        shutil.move(str(matches[0]), str(dest))

def version_file(path, pattern, env):
    return probe(path, ["--version"], pattern, env=env)

class Installer:
    def __init__(self, args):
        self.args = args
        self.can_install = not (args.check_only or args.offline)
        self.env = os.environ.copy()
        self.paths = []
        self.rows = []
        self.cache = TOOLS / "downloads"
        self.java = None
        self.sdk = None
        self.selected = {}
        self.core_only = getattr(args, "core_only", False)
        self.extra_env = {}
        self.core_ready = False

    def mark(self, name, status, detail="", required=True):
        self.rows.append(dict(tool=name,status=status,detail=str(detail),required=required))
        print(f"[{status:13}] {name}" + (f" : {detail}" if detail else ""), flush=True)

    def use(self, path):
        p = str(Path(path).parent.resolve())
        if p not in self.paths:
            self.paths.insert(0,p)
        prepend(self.env, [p])

    def find(self, name, candidates, args, regex=None, codes=(0,)):
        from_path = shutil.which(name, path=self.env.get("PATH"))
        for p in [*candidates, from_path]:
            if p and probe(p, args, regex, codes, self.env):
                return Path(p).resolve()
        return None

    def step(self, name, find, install_fn, required=True):
        try:
            path = find()
            if path:
                self.mark(name, "ALREADY_READY", path, required)
                return path
            if not self.can_install:
                self.mark(name, "MISSING", "no external installation in this mode", required)
                return None
            self.mark(name + " action", "INSTALLING", required=False)
            install_fn()
            path = find()
            if not path:
                raise InstallError("post-install validation failed")
            self.mark(name, "INSTALLED", path, required)
            return path
        except (OSError, ValueError, KeyError, InstallError, subprocess.SubprocessError, zipfile.BadZipFile) as e:
            self.mark(name, "FAILED", str(e), required)
            return None

    def python_env(self):
        # Reuse valid venv, never delete user environments automatically.
        def compatible():
            return probe(VENV, ["-c","import sys;sys.exit(0 if sys.version_info[:2] in ((3,11),(3,12)) else 1)"])
        existed = compatible()
        if not existed:
            if self.args.check_only or self.args.offline:
                self.mark("Python environment", "MISSING")
                return False
            if VENV.parent.parent.exists():
                backup = ROOT / (".venv-previous-" + str(time.time_ns()))
                VENV.parent.parent.rename(backup)
            p = run([sys.executable,"-m","venv",ROOT/".venv"], timeout=180)
            if p.returncode or not compatible():
                self.mark("Python environment", "FAILED", "venv creation failed")
                return False
        self.mark("Python environment", "ALREADY_READY" if existed else "INSTALLED", VENV)
        def deps_ok():
            return probe(VENV,["-c",REQ_CHECK]) and probe(VENV,["-m","pip","check"])
        if not deps_ok():
            if self.args.check_only:
                self.mark("Python dependencies","MISSING")
                return False
            if self.args.offline:
                self.mark("Python dependencies","MISSING","offline: existing packages required")
                return False
            p = run([VENV,"-m","pip","install","--disable-pip-version-check","--retries","3",
                     "--cache-dir",TOOLS/"pip-cache","-r",ROOT/"requirements.txt"],timeout=900)
            if p.returncode or not deps_ok():
                self.mark("Python dependencies","FAILED","pip install/check failed; check internet and package requirements")
                return False
            self.mark("Python dependencies","INSTALLED")
        else:
            self.mark("Python dependencies","ALREADY_READY")
        return True

    def jdk(self):
        dest = TOOLS / "jdk17"
        def find():
            candidates = [dest/"bin/java.exe"]
            if self.env.get("JAVA_HOME"):
                candidates.append(Path(self.env["JAVA_HOME"])/"bin/java.exe")
            for parent in [Path(os.environ.get("ProgramFiles","C:/Program Files"))/"Eclipse Adoptium",
                           Path(os.environ.get("ProgramFiles","C:/Program Files"))/"Java"]:
                if parent.is_dir():
                    candidates.extend(sorted(parent.glob("*/bin/java.exe"), reverse=True))
            for p in candidates+[shutil.which("java",path=self.env.get("PATH"))]:
                if p and probe(p,["-version"],r'version\s+"17(?:[.\-"]|$)',env=self.env) and probe(Path(p).parent/"javac.exe",["-version"],r"javac 17",env=self.env) and (Path(p).parent/"keytool.exe").is_file():
                    return Path(p).resolve()
            return None
        def fetch():
            url = "https://api.adoptium.net/v3/assets/latest/17/hotspot?architecture=x64&image_type=jdk&os=windows&vendor=eclipse"
            data = json.loads(read_remote(url))
            choices = [x["binary"]["package"] for x in data if x.get("binary",{}).get("package",{}).get("name","").endswith(".zip")]
            if not choices:
                raise InstallError("No official Windows x64 JDK 17 ZIP found")
            pkg = choices[0]
            link = pkg["link"]
            if not link.startswith("https://github.com/adoptium/temurin17-binaries/releases/download/"):
                raise InstallError("Unexpected Adoptium download origin")
            put_zip(download(link,pkg["checksum"],self.cache),dest,"bin/java.exe")
        p = self.step("JDK 17 / Java / Javac / Keytool",find,fetch)
        if p:
            self.java = p.parent.parent
            self.env["JAVA_HOME"] = str(self.java)
            self.use(p)

    def android(self):
        dest = TOOLS / "android-sdk"
        candidates = [dest]
        for key in ("ANDROID_HOME","ANDROID_SDK_ROOT"):
            if self.env.get(key):
                candidates.append(Path(self.env[key]))
        candidates.append(Path(os.environ.get("LOCALAPPDATA",str(Path.home())))/"Android/Sdk")
        def manager(root):
            for p in [root/"cmdline-tools/latest/bin/sdkmanager.bat", *sorted(root.glob("cmdline-tools/*/bin/sdkmanager.bat"),reverse=True)]:
                if p.is_file():
                    return p
            return None
        def verified(root):
            b = root/"build-tools/35.0.0"
            return (manager(root) and probe(manager(root),["--version"],r"\d+",env=self.env) and (root/"platforms/android-35/android.jar").is_file()
                    and (root/"build-tools/34.0.0/aapt2.exe").is_file()
                    and probe(b/"aapt2.exe",["version"],r"aapt",env=self.env)
                    and probe(b/"apksigner.bat",["version"],r"\d+\.\d+",env=self.env)
                    and probe(b/"zipalign.exe",["-h"],r"zipalign",allow_codes=(0,1,2),env=self.env)
                    and probe(root/"platform-tools/adb.exe",["version"],r"Android Debug Bridge",env=self.env))
        def find():
            return next((p.resolve() for p in candidates if p.is_dir() and verified(p)),None)
        def fetch():
            if not self.java:
                raise InstallError("JDK required before Android SDK")
            sm = manager(dest)
            if not sm:
                put_zip(download(*ANDROID_CLI,self.cache),dest/"cmdline-tools/latest","bin/sdkmanager.bat")
                sm = manager(dest)
            local = self.env.copy()
            local["ANDROID_HOME"] = local["ANDROID_SDK_ROOT"] = str(dest)
            args = [sm,"--sdk_root="+str(dest)]
            # INSTALL.ps1 has obtained explicit consent before entering this path.
            p = run(args+["--licenses"],env=local,input_text="y\n"*100,timeout=300)
            if p.returncode:
                raise InstallError("SDK license acceptance failed; review official license terms")
            p = run(args+list(SDK_PACKAGES),env=local,timeout=1800)
            if p.returncode:
                raise InstallError("SDK manager failed to install required packages")
        root = self.step("Android SDK / API 35 / Build Tools 34+35 / ADB",find,fetch)
        if root:
            self.sdk = root
            self.env["ANDROID_HOME"] = self.env["ANDROID_SDK_ROOT"] = str(root)
            for p in (manager(root),root/"build-tools/35.0.0/aapt2.exe",root/"platform-tools/adb.exe"):
                self.use(p)

    def apktool(self):
        dest = TOOLS/"apktool"
        jar = dest/"apktool.jar"
        cmd = dest/"apktool.bat"
        def find():
            return self.find("apktool",[cmd],["--version"],r"(?m)^\s*(?:2\.(?:1[1-9]|[2-9]\d)|3\.)[\d.]*")
        def fetch():
            if not self.java:
                raise InstallError("JDK required")
            dest.mkdir(parents=True,exist_ok=True)
            src = download(*APKTOOL,self.cache)
            shutil.copy2(src,jar)
            cmd.write_text('@echo off\r\n"%JAVA_HOME%\\bin\\java.exe" -jar "%~dp0apktool.jar" %*\r\nexit /b %errorlevel%\r\n',encoding="ascii")
        p=self.step("Apktool",find,fetch)
        if p: self.use(p)

    def jadx(self):
        dest = TOOLS/"jadx"
        def find():
            return self.find("jadx",[dest/"bin/jadx.bat"],["--version"],r"(?m)^\s*1\.[5-9]\.\d+")
        def fetch():
            put_zip(download(*JADX,self.cache),dest,"bin/jadx.bat")
        p=self.step("JADX",find,fetch)
        if p: self.use(p)

    def gradle(self):
        dest = TOOLS/"gradle-8.9"
        def find():
            return self.find("gradle",[dest/"bin/gradle.bat"],["--version"],r"(?m)^\s*Gradle 8\.9(?:\s|$)")
        def fetch():
            expected=read_remote(GRADLE_URL+".sha256",1024).decode("ascii").strip()
            put_zip(download(GRADLE_URL,expected,self.cache),dest,"bin/gradle.bat")
        p=self.step("Gradle 8.9 (WebView template)",find,fetch)
        if p: self.use(p)

    def sevenzip(self):
        candidates=[Path(os.environ.get("ProgramFiles","C:/Program Files"))/"7-Zip/7z.exe",
                    Path(os.environ.get("ProgramFiles(x86)","C:/Program Files (x86)"))/"7-Zip/7z.exe"]
        def find():
            return self.find("7z",candidates,["i"],r"7-Zip")
        def fetch():
            winget=shutil.which("winget.exe")
            if not winget: raise InstallError("WinGet unavailable; install 7-Zip manually for legacy archive features")
            p=run([winget,"install","--id","7zip.7zip","--exact","--source","winget","--silent",
                   "--accept-package-agreements","--accept-source-agreements","--disable-interactivity"],timeout=600)
            if p.returncode: raise InstallError("WinGet 7-Zip installation failed")
        p=self.step("7-Zip",find,fetch,required=not self.core_only)
        if p: self.use(p)

    def tests(self):
        for name in ("NexCore.py","NexCoreV3.py"):
            try:
                p=run([VENV,ROOT/name,"self-test"],env=self.env,timeout=300)
                self.mark(name+" self-test","PASSED" if p.returncode==0 else "FAILED")
            except (OSError,subprocess.SubprocessError) as e:
                self.mark(name+" self-test","FAILED",e)

    def save(self):
        bad=[x for x in self.rows if x["required"] and x["status"] in {"MISSING","FAILED"}]
        status=("READY_CORE_FULL_INCOMPLETE" if self.core_ready and bad and not self.core_only else
                "NOT_READY" if bad or not self.core_ready else "READY_CORE" if self.core_only else "READY_FULL_WINDOWS")
        report={"status":status,"mode":"CHECK_ONLY" if self.args.check_only else "OFFLINE" if self.args.offline else "REPAIR" if self.args.repair else "AUTO",
                "profile":"CORE" if self.core_only else "FULL_WINDOWS", "core_ready":self.core_ready,
                "tools":self.rows,"limitations":["READY_FULL_WINDOWS verifies supported Windows tool probes, not every adapter or project.",
                "Buildozer requires Linux; WSL is not enabled by this installer.",
                "Gradle, Flutter and Node project dependencies may need first-build internet; project-specific SDK/NDK versions vary.",
                "A real APK build/device test remains necessary."]}
        TOOLS.mkdir(parents=True,exist_ok=True)
        (TOOLS/"INSTALL_REPORT.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
        (TOOLS/"INSTALL_REPORT.txt").write_text("NEXCORE 3.3.3 - "+status+"\n"+report["mode"]+"\n"+
            "\n".join(f"{x['status']:13} {x['tool']} : {x['detail']}" for x in self.rows)+"\n"+"\n".join(report["limitations"])+"\n",encoding="utf-8")
        # Check-only never modifies launcher settings. Successful core probes
        # remain usable even if an extended Windows adapter fails. No partial
        # unverified core configuration replaces a prior working one.
        if self.core_ready and not self.args.check_only:
            target=TOOLS/"environment.json"
            tmp=target.with_suffix(".tmp")
            tmp.write_text(json.dumps({"paths":self.paths,"JAVA_HOME":str(self.java),"ANDROID_HOME":str(self.sdk),**self.extra_env},indent=2),encoding="utf-8")
            tmp.replace(target)
        print("\n"+status+" - "+str(TOOLS/"INSTALL_REPORT.txt"),flush=True)
        if status == "READY_CORE_FULL_INCOMPLETE":
            print("Core Android tools are ready. Full profile incomplete; review failed tools and retry Repair.")
        return 1 if bad or not self.core_ready else 0

    def execute(self):
        self.mark("Python 64-bit 3.11/3.12","ALREADY_READY",sys.version.split()[0])
        if self.python_env():
            self.jdk()
            self.android()
            self.apktool()
            self.jadx()
            self.gradle()
            self.tests()
            self.core_ready = bool(self.java and self.sdk and not any(
                x["required"] and x["status"] in {"MISSING","FAILED"} for x in self.rows))
            if not self.core_only:
                self.sevenzip()
                from NexToolchain import install_extended
                install_extended(self)
        return self.save()

def main():
    p=argparse.ArgumentParser(description="NexCore Windows installer")
    p.add_argument("--check-only",action="store_true")
    p.add_argument("--offline",action="store_true")
    p.add_argument("--repair",action="store_true")
    p.add_argument("--core-only",action="store_true",help="Optional minimal baseline; default installs full Windows toolchain")
    p.add_argument("--approved",action="store_true",help=argparse.SUPPRESS)
    args=p.parse_args()
    if not args.check_only and not args.offline and not args.approved:
        p.error("Run INSTALL.bat and explicitly authorize the required package/SDK licenses.")
    if os.name!="nt" or sys.version_info[:2] not in ((3,11),(3,12)) or sys.maxsize<=2**32:
        p.error("Windows x64 Python 3.11/3.12 required")
    i=Installer(args)
    try:
        return i.execute()
    except (OSError,ValueError,TypeError,KeyError,InstallError,subprocess.SubprocessError) as e:
        i.mark("Installation","FAILED",e)
        return i.save()

if __name__=="__main__":
    # Preserve the same exception class for the extended installer.
    sys.modules["NexInstall"] = sys.modules[__name__]
    raise SystemExit(main())
