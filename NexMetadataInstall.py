"""Install official Kotlin metadata JARs only after checksum verification."""
from pathlib import Path
import json
import shutil
from NexInstall import TOOLS, InstallError, download, read_remote, valid_hash, sha256, run
from NexDecode import META_NAMES, META_VERSION

MAVEN="https://repo.maven.apache.org/maven2/org/jetbrains/kotlin/"

def official_hash(name):
    base=MAVEN+name+"/"+META_VERSION+"/"+name+"-"+META_VERSION
    filename=name+"-"+META_VERSION+".jar"
    try:
        h=read_remote(base+".jar.sha256",4096).decode("ascii").strip().split()[0]
        if valid_hash(h): return h.lower()
    except (OSError,ValueError,IndexError,InstallError):
        pass
    # Gradle module metadata from the same official Maven artifact.
    module=json.loads(read_remote(base+".module",1024*1024))
    values={f["sha256"].lower() for v in module.get("variants",[]) for f in v.get("files",[])
            if f.get("name")==filename and f.get("url")==filename and valid_hash(f.get("sha256"))}
    if len(values)!=1:
        raise InstallError("Official SHA-256 unavailable for "+name)
    return values.pop()

def install_metadata(i):
    dest=TOOLS/"kotlin-metadata"
    lock=dest/"checksums.json"
    def find():
        if not lock.is_file() or not i.java: return None
        try:
            hashes=json.loads(lock.read_text(encoding="utf-8"))
            if not all(valid_hash(hashes.get(n)) and (dest/(n+"-"+META_VERSION+".jar")).is_file()
                       and sha256(dest/(n+"-"+META_VERSION+".jar"))==hashes[n] for n in META_NAMES):
                return None
        except (ValueError,OSError,AttributeError): return None
        return dest
    def fetch():
        if not i.java: raise InstallError("JDK 17 is required for Kotlin metadata")
        hashes={}
        dest.mkdir(parents=True,exist_ok=True)
        for n in META_NAMES:
            h=official_hash(n)
            fn=n+"-"+META_VERSION+".jar"
            src=download(MAVEN+n+"/"+META_VERSION+"/"+fn,h,i.cache,max_download=16*1024**2)
            tmp=dest/(fn+".tmp")
            shutil.copy2(src,tmp)
            tmp.replace(dest/fn)
            hashes[n]=h
        tmp=lock.with_suffix(".tmp")
        tmp.write_text(json.dumps(hashes,indent=2),encoding="utf-8")
        tmp.replace(lock)
    p=i.step("Kotlin metadata JVM reader",find,fetch)
    if p:
        # Verify actual parsing of the public synthetic annotation fixture,
        # using only the selected JDK and the just-verified libraries.
        result=run([i.venv_python if hasattr(i,"venv_python") else __import__("NexInstall").VENV,
                    "-m","unittest","tests.test_decoder.MetadataIntegrationTests"],env=i.env,timeout=180)
        i.mark("Kotlin metadata reader self-test","PASSED" if result.returncode==0 else "FAILED")
