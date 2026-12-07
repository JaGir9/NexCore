"""Owned synthetic Android fixture: build -> recover -> baseline -> edit -> sign.
No client APK, private production key, emulator or runtime test is used.
"""
import base64
import gzip
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "NexCoreV3.py"

def run(*args, env=None):
    subprocess.run([str(x) for x in args], check=True, env=env)

def latest(root, pattern):
    matches = sorted(root.glob(pattern), key=lambda p: p.stat().st_mtime_ns)
    assert matches, pattern
    return matches[-1]

def encode(data):
    return base64.b64encode(gzip.compress(data.hex().encode("ascii"), mtime=0))

def main():
    with tempfile.TemporaryDirectory(prefix="nexcore-fixture-") as td:
        p = Path(td)
        env = dict(os.environ, NEXCORE_HOME=str(p / "home"),
                   NEXCORE_KS_PASS="fixture-only-password", NEXCORE_KEY_PASS="fixture-only-password")
        output = p / "home" / "output"
        sdk = Path(os.environ["ANDROID_HOME"])
        android = sdk / "platforms" / "android-35" / "android.jar"
        manifest = p / "AndroidManifest.xml"
        manifest.write_text("""<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="local.nexcore.fixture" android:versionCode="1" android:versionName="1.0">
<uses-sdk android:minSdkVersion="23" android:targetSdkVersion="35"/>
<application android:label="NexCore Fixture"><activity android:name=".MainActivity" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity></application></manifest>""", encoding="utf-8")
        assets = p / "assets"
        assets.mkdir()
        (assets / "opaque.bin").write_bytes(encode(b'{"message":"before"}'))
        java = p / "MainActivity.java"
        java.write_text("""package local.nexcore.fixture;
public class MainActivity extends android.app.Activity {
  @Override public void onCreate(android.os.Bundle state) {
    super.onCreate(state);
    android.widget.TextView view = new android.widget.TextView(this);
    view.setText("ORIGINAL_MARKER");
    setContentView(view);
  }
}""", encoding="utf-8")
        classes, dex = p / "classes", p / "dex"
        classes.mkdir()
        dex.mkdir()
        run("javac", "-source", "8", "-target", "8", "-classpath", android, "-d", classes, java)
        run("d8", "--lib", android, "--min-api", "23", "--output", dex,
            classes / "local/nexcore/fixture/MainActivity.class")
        raw = p / "fixture-raw.apk"
        run("aapt2", "link", "-I", android, "--manifest", manifest, "-A", assets, "-o", raw)
        with zipfile.ZipFile(raw, "a") as z:
            z.write(dex / "classes.dex", "classes.dex")
        aligned, original, key = p / "aligned.apk", p / "original.apk", p / "test.jks"
        run("zipalign", "-P", "16", "-f", "4", raw, aligned)
        run("keytool", "-genkeypair", "-keystore", key, "-alias", "fixture",
            "-keyalg", "RSA", "-keysize", "2048", "-validity", "30", "-dname", "CN=NexCore Fixture",
            "-storepass", "fixture-only-password", "-keypass", "fixture-only-password", "-noprompt")
        run("apksigner", "sign", "--ks", key, "--ks-key-alias", "fixture",
            "--ks-pass", "env:NEXCORE_KS_PASS", "--key-pass", "env:NEXCORE_KEY_PASS",
            "--out", original, aligned, env=env)
        run(sys.executable, CLI, "recover", original, "--trusted", env=env)
        ws = latest(output, "original-workspace-*")
        assert (ws / "RECOVERY_MAP.json").is_file()
        run(sys.executable, CLI, "baseline", ws, "--trusted", env=env)
        assert (ws / "REPORTS/BASELINE_RESULT.txt").is_file()
        decoded = ws / "DECODED/assets/opaque.bin.decoded.json"
        assert decoded.read_bytes() == b'{"message":"before"}'
        decoded.write_bytes(b'{"message":"after"}')
        smali = list((ws / "PROJECT").rglob("MainActivity.smali"))
        assert len(smali) == 1
        text = smali[0].read_text(encoding="utf-8")
        assert "ORIGINAL_MARKER" in text
        smali[0].write_text(text.replace("ORIGINAL_MARKER", "UPDATED_MARKER"), encoding="utf-8")
        run(sys.executable, CLI, "rebuild", ws, "--trusted", "--signing", "original",
            "--keystore", key, "--alias", "fixture", "--signing-env", env=env)
        rebuilt = latest(output, "*-build-*") / "Original_Signed.apk"
        run("apksigner", "verify", "--verbose", rebuilt)
        with zipfile.ZipFile(rebuilt) as z:
            assert bytes.fromhex(gzip.decompress(base64.b64decode(z.read("assets/opaque.bin"))).decode("ascii")) == b'{"message":"after"}'
            assert b"UPDATED_MARKER" in z.read("classes.dex")
        print("PASS: synthetic APK recovery, baseline, decoded asset edit, Smali edit, original signing, APK verification.")
        print("Runtime installation/launch is not covered by this test.")

if __name__ == "__main__":
    main()
