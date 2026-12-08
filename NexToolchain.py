"""Additional supported native Windows tools. Only official releases or WinGet.
All probes/installs are for local authorized development; no project changes."""
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import sys
from NexInstall import (TOOLS, VENV, InstallError, run, probe, download,
                        read_remote, put_zip, valid_hash, sha256, prepend)
AGE = ("https://github.com/FiloSottile/age/releases/download/v1.3.1/age-v1.3.1-windows-amd64.zip",
       "c56e8ce22f7e80cb85ad946cc82d198767b056366201d3e1a2b93d865be38154")
BUNDLETOOL = ("https://github.com/google/bundletool/releases/download/1.18.2/bundletool-all-1.18.2.jar",
              "378b5434cd1378bef6b2bc527b8c7f0ff2584b273830335bce54d6d0813c8584")
FLUTTER_MANIFEST = "https://storage.googleapis.com/flutter_infra_release/flutter/releases/releases_windows.json"

def program_roots():
    return list(dict.fromkeys(Path(os.environ.get(k, default)) for k,default in (
        ("ProgramFiles","C:/Program Files"), ("ProgramFiles(x86)","C:/Program Files (x86)"),
        ("LOCALAPPDATA",str(Path.home())))))

def refresh_path(i):
    if os.name != "nt":
        return
    import winreg
    keys = [(winreg.HKEY_LOCAL_MACHINE,r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
            (winreg.HKEY_CURRENT_USER,"Environment")]
    for root,key in keys:
        try:
            with winreg.OpenKey(root,key) as k:
                val,_ = winreg.QueryValueEx(k,"Path")
            for path in os.path.expandvars(val).split(os.pathsep):
                if path and path not in i.env.get("PATH","").split(os.pathsep):
                    i.env["PATH"] += os.pathsep+path
        except OSError:
            pass

def winget(i, package):
    exe = shutil.which("winget.exe",path=i.env.get("PATH"))
    if not exe:
        raise InstallError("WinGet unavailable: " + package)
    result=run([exe,"install","--id",package,"--exact","--source","winget","--silent",
                "--accept-package-agreements","--accept-source-agreements","--disable-interactivity"],
               env=i.env,timeout=1200)
    refresh_path(i)
    if result.returncode:
        raise InstallError("WinGet failed for " + package + " (exit " + str(result.returncode)+")")

def packaged(i,label,name,relative,package,args,regex):
    candidates=[root/rel for root in program_roots() for rel in relative]
    p=i.step(label,lambda:i.find(name,candidates,args,regex),lambda:winget(i,package))
    if p:
        i.use(p)
    return p

def git_tool(i):
    return packaged(i,"Git","git",("Git/cmd/git.exe","Programs/Git/cmd/git.exe"),
                    "Git.Git",["--version"],r"git version")

def node_tool(i):
    def find():
        candidates=[r/"nodejs/node.exe" for r in program_roots()]
        p=i.find("node",candidates,["--version"],r"(?m)^v(?:2[02468]|[3-9]\d)\.")
        if p and probe(p.parent/"npm.cmd",["--version"],r"\d+\.\d+",env=i.env):
            return p
        return None
    p=i.step("Node.js LTS / npm",find,lambda:winget(i,"OpenJS.NodeJS.LTS"))
    if p: i.use(p)

def gpg_tool(i):
    def find():
        candidates=[r/rel for r in program_roots() for rel in (
            "GnuPG/bin/gpg.exe","Gpg4win/bin/gpg.exe","Programs/GnuPG/bin/gpg.exe")]
        # Prefer a complete GnuPG installation. Git's gpg without pinentry
        # is insufficient for the legacy interactive encryption adapter.
        for p in candidates+[shutil.which("gpg",path=i.env.get("PATH"))]:
            if not p or not probe(p,["--version"],r"gpg \(GnuPG\) 2\.",env=i.env):
                continue
            parent=Path(p).parent
            if any((parent/x).is_file() for x in ("pinentry.exe","pinentry-basic.exe","pinentry-qt.exe","pinentry-w32.exe")) or any(
                    (r/"Gpg4win/bin/pinentry.exe").is_file() or (r/"Gpg4win/bin/pinentry-qt.exe").is_file() for r in program_roots()):
                return Path(p).resolve()
        return None
    p=i.step("GnuPG / Gpg4win / pinentry",find,lambda:winget(i,"GnuPG.Gpg4win"))
    if p: i.use(p)

def openssl_tool(i):
    candidates=[r/rel for r in program_roots() for rel in (
        "OpenSSL-Win64/bin/openssl.exe","OpenSSL-Win64-LTS/bin/openssl.exe",
        "Git/usr/bin/openssl.exe","Programs/Git/usr/bin/openssl.exe")]
    # Do not add Git usr/bin to PATH: that directory can shadow Windows commands.
    def find():
        return i.find("openssl",candidates,["version"],r"OpenSSL 3\.")
    p=i.step("OpenSSL 3",find,lambda:winget(i,"ShiningLight.OpenSSL.Light"))
    if p:
        i.extra_env["NEXCORE_OPENSSL"]=str(p)

def age_tool(i):
    dest=TOOLS/"age"
    def find():
        return i.find("age",[dest/"age.exe"],["--version"],r"v?1\.\d+\.\d+")
    def fetch():
        put_zip(download(*AGE,i.cache),dest,"age.exe")
    p=i.step("age",find,fetch)
    if p: i.use(p)

def bundle_tool(i):
    dest=TOOLS/"bundletool"/"bundletool.jar"
    def find():
        if not i.java or not dest.is_file() or sha256(dest)!=BUNDLETOOL[1]:
            return None
        p=run([i.java/"bin/java.exe","-jar",dest,"version"],env=i.env,timeout=60)
        return dest.resolve() if p.returncode==0 and re.search(r"\b1\.18\.2\b",p.stdout+p.stderr) else None
    def fetch():
        dest.parent.mkdir(parents=True,exist_ok=True)
        src=download(*BUNDLETOOL,i.cache)
        shutil.copy2(src,dest)
    p=i.step("Bundletool 1.18.2",find,fetch)
    if p: i.extra_env["NEXCORE_BUNDLETOOL"]=str(p)

def native_tool(i):
    candidates=[r/"LLVM/bin/llvm-objdump.exe" for r in program_roots()]
    def find():
        return (i.find("objdump",[],["--version"],r"(GNU objdump|LLVM)") or
                i.find("llvm-objdump",candidates,["--version"],r"LLVM"))
    p=i.step("Native binary reader / objdump",find,lambda:winget(i,"LLVM.LLVM"))
    if p: i.extra_env["NEXCORE_OBJDUMP"]=str(p)

def decompilers(i):
    def find():
        for name in ("uncompyle6","decompyle3"):
            if not probe(VENV.parent/(name+".exe"),["--version"],r"\d+\.\d+",env=i.env):
                return None
        return VENV
    def fetch():
        p=run([VENV,"-m","pip","install","--disable-pip-version-check","--retries","3",
               "--cache-dir",TOOLS/"pip-cache","uncompyle6>=3.9,<4","decompyle3>=3.9,<4"],
              env=i.env,timeout=900)
        if p.returncode or not probe(VENV,["-m","pip","check"],env=i.env):
            raise InstallError("Python decompiler installation failed")
    i.step("Python decompilers (supported PYC versions only)",find,fetch)

def stable_flutter(data):
    current=data["current_release"]["stable"]
    rel=next((x for x in data["releases"] if x.get("hash")==current and
             x.get("channel")=="stable" and x.get("dart_sdk_arch","x64")=="x64"),None)
    if not rel:
        raise InstallError("Flutter manifest has no matching stable Windows x64 release")
    archive=rel["archive"]
    if not re.fullmatch(r"stable/windows/flutter_windows_[A-Za-z0-9_.+-]+-stable\.zip",archive):
        raise InstallError("Unexpected Flutter stable Windows archive")
    if not valid_hash(rel.get("sha256")):
        raise InstallError("Missing publisher Flutter SHA-256")
    return "https://storage.googleapis.com/flutter_infra_release/flutter/"+archive,rel["sha256"]

def flutter_tool(i):
    dest=TOOLS/"flutter"
    candidates=[dest/"bin/flutter.bat",Path.home()/"flutter/bin/flutter.bat",Path("C:/src/flutter/bin/flutter.bat")]
    if i.env.get("FLUTTER_ROOT"):
        candidates.append(Path(i.env["FLUTTER_ROOT"])/"bin/flutter.bat")
    def find():
        # Existing initialized SDKs can be checked without invoking Flutter,
        # which may otherwise download engine/cache files even for --version.
        for p in candidates+[shutil.which("flutter",path=i.env.get("PATH"))]:
            if not p: continue
            p=Path(p)
            root=p.parent.parent
            dart=root/"bin/cache/dart-sdk/bin/dart.exe"
            if (p.is_file() and probe(dart,["--version"],r"Dart SDK version",env=i.env) and
                    (root/"bin/cache/flutter.version.json").is_file()):
                return p.resolve()
        return None
    def fetch():
        if not i.java or not i.sdk or not shutil.which("git",path=i.env.get("PATH")):
            raise InstallError("Flutter requires ready Git, JDK and Android SDK")
        url,h=stable_flutter(json.loads(read_remote(FLUTTER_MANIFEST,16*1024*1024)))
        put_zip(download(url,h,i.cache,max_download=8*1024**3),dest,
                "bin/flutter.bat",max_extract=16*1024**3)
        local=i.env.copy()
        local["CI"]="true"
        local["FLUTTER_SUPPRESS_ANALYTICS"]="true"
        p=run([dest/"bin/flutter.bat","--suppress-analytics","--no-version-check","--version"],env=local,timeout=900)
        if p.returncode:
            raise InstallError("Flutter initialization failed")
        p=run([dest/"bin/flutter.bat","--suppress-analytics","--no-version-check","precache","--android"],env=local,timeout=1800)
        if p.returncode:
            raise InstallError("Flutter Android precache failed")
    p=i.step("Flutter stable / Dart SDK",find,fetch)
    if p:
        i.use(p)
        i.extra_env["FLUTTER_ROOT"]=str(p.parent.parent)
        # Preserve existing SDK's settings; only request Android cache if
        # needed in an online install. Offline/check-only never runs it.
        stamp=p.parent.parent/"bin/cache/artifacts/engine/android-arm64"
        if not stamp.is_dir():
            if not i.can_install:
                i.mark("Flutter Android cache","MISSING","precache required")
            else:
                local=i.env.copy()
                local["CI"]="true"
                local["FLUTTER_SUPPRESS_ANALYTICS"]="true"
                result=run([p,"--suppress-analytics","--no-version-check","precache","--android"],env=local,timeout=1800)
                i.mark("Flutter Android cache","INSTALLED" if result.returncode==0 and stamp.is_dir() else "FAILED")
        else:
            i.mark("Flutter Android cache","ALREADY_READY")

def install_extended(i):
    git_tool(i)
    node_tool(i)
    gpg_tool(i)
    openssl_tool(i)
    age_tool(i)
    bundle_tool(i)
    native_tool(i)
    decompilers(i)
    flutter_tool(i)
    i.mark("Buildozer / Linux-only","NOT_APPLICABLE","Requires separate Linux environment; no automatic WSL or system changes.",required=False)
