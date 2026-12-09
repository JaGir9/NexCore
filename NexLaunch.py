"""Load the installer-selected process environment; never change global PATH."""
import json
import os
from pathlib import Path
import subprocess
import sys
ROOT=Path(__file__).resolve().parent

def environment(root=ROOT, original=None):
    env=dict(os.environ if original is None else original)
    config=root/".nexcore-tools/environment.json"
    if config.is_file():
        data=json.loads(config.read_text(encoding="utf-8"))
        paths=data.get("paths",[])
        if not isinstance(paths,list) or not all(isinstance(x,str) and Path(x).is_absolute() for x in paths):
            raise ValueError("Invalid installer environment; rerun INSTALL.bat")
        if not all(Path(x).is_dir() for x in paths):
            raise ValueError("Installer tool directory missing; run INSTALL.bat -Repair")
        for k in ("JAVA_HOME","ANDROID_HOME"):
            value=data.get(k)
            if not isinstance(value,str) or not Path(value).is_dir():
                raise ValueError("Installer environment incomplete; rerun INSTALL.bat")
            env[k]=value
        env["ANDROID_SDK_ROOT"]=env["ANDROID_HOME"]
        for key in ("NEXCORE_OPENSSL","NEXCORE_OBJDUMP","NEXCORE_BUNDLETOOL","FLUTTER_ROOT"):
            value=data.get(key)
            if value is not None:
                if not isinstance(value,str) or not Path(value).is_absolute() or not Path(value).exists():
                    raise ValueError("Managed tool missing: "+key+"; run INSTALL.bat -Repair")
                env[key]=value
        env["PATH"]=os.pathsep.join(dict.fromkeys(paths+env.get("PATH","").split(os.pathsep)))
    else:
        print("WARNING: no managed tool environment. Run INSTALL.bat -Repair (or -CoreOnly -Repair for APK tools). Using existing PATH.",file=sys.stderr)
    env["PATH"]=str(Path(sys.executable).parent)+os.pathsep+env.get("PATH","")
    return env

def main():
    try:
        return subprocess.call([sys.executable,str(ROOT/"NexCoreV3.py"),*sys.argv[1:]],cwd=ROOT,env=environment())
    except (OSError,ValueError) as e:
        print("NEXCORE START FAILED:",e)
        return 1

if __name__=="__main__":
    raise SystemExit(main())
