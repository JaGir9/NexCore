"""Owned synthetic Android fixture: build -> recover -> baseline -> edit -> sign.
No client APK, private production key, emulator or runtime test is used.
"""
import base64
import gzip
import json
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

def fixture(online):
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
        if online:
            text = manifest.read_text(encoding="utf-8").replace("<application ", '<uses-permission android:name="android.permission.INTERNET"/><application ')
            manifest.write_text(text, encoding="utf-8")
        assets = p / "assets"
        assets.mkdir()
        (assets / "opaque.bin").write_bytes(encode(b'{"message":"before"}'))
        if not online:
            # Harmless marker, not a working keystore or production secret.
            (assets / "synthetic.jks").write_bytes(b"fixture-only-not-a-key")
        config_bytes = encode(b'{"endpoint":"https://api.example.invalid/v1/submit","method":"POST","schema":{"field":"value"}}')
        if online:
            (assets / "network.bin").write_bytes(config_bytes)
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
        assert (ws / "REPORTS/PACKAGE_STRUCTURE.json").is_file()
        assert (ws / "REPORTS/FORMAT_SURVEY.json").is_file()
        assert (ws / "REPORTS/KOTLIN_METADATA_SUMMARY.json").is_file()
        assert (ws / "REPORTS/SMART_RECOVERY_STATUS.json").is_file()
        assert (ws / "REPORTS/SECURITY_BEFORE.json").is_file()
        security_before = json.loads((ws / "REPORTS/SECURITY_BEFORE.json").read_text(encoding="utf-8"))
        assert security_before["schema"] == 2 and security_before["scope"] == "APK"
        assert security_before["manifest"]["status"] == "COMPILED_EXPLICIT_FLAGS_REVIEWED", security_before
        assert (ws / "REPORTS/SECURITY_BEFORE_COVERAGE.txt").is_file()
        if not online:
            assert "KEYSTORE_FILE" in security_before["summary"]
        assert (ws / "REPORTS/SECURITY_WORKSPACE.json").is_file()
        mapping = json.loads((ws / "RECOVERY_MAP.json").read_text(encoding="utf-8"))
        assert mapping["original_apk_network"]["internet"] == online, mapping["original_apk_network"]
        audit = mapping["network_baseline"]
        assert audit["mode"] == ("NETWORK_INDICATORS_FOUND" if online else "NO_NETWORK_INDICATORS_FOUND"), audit["mode"]
        if online:
            assert ["https", "api.example.invalid"] in audit["hosts"]
        run(sys.executable, CLI, "baseline", ws, "--trusted", "--strict-network", env=env)
        assert (ws / "REPORTS/BASELINE_RESULT.txt").is_file()
        baseline = latest(output, "*-build-*")
        assert (baseline / "BINARY_PRESERVATION.json").is_file()
        assert (baseline / "SECURITY_AFTER_Release_Unsigned.json").is_file()
        decoded = ws / "DECODED/assets/opaque.bin.decoded.json"
        assert decoded.read_bytes() == b'{"message":"before"}'
        decoded.write_bytes(b'{"message":"after"}')
        smali = list((ws / "PROJECT").rglob("MainActivity.smali"))
        assert len(smali) == 1
        text = smali[0].read_text(encoding="utf-8")
        assert "ORIGINAL_MARKER" in text
        smali[0].write_text(text.replace("ORIGINAL_MARKER", "UPDATED_MARKER"), encoding="utf-8")
        run(sys.executable, CLI, "rebuild", ws, "--trusted", "--signing", "original",
            "--keystore", key, "--alias", "fixture", "--signing-env", "--strict-network", env=env)
        rebuilt = latest(output, "*-build-*") / "Original_Signed.apk"
        run("apksigner", "verify", "--verbose", rebuilt)
        assert (rebuilt.parent / "SECURITY_AFTER_Original_Signed.json").is_file()
        assert (rebuilt.parent / "SECURITY_COMPARISON_Original_Signed.json").is_file()
        assert (rebuilt.parent / "SECURITY_PREVIOUS_Original_Signed.json").is_file()
        assert "REPORT_ONLY" in (rebuilt.parent / "SECURITY_POLICY.txt").read_text(encoding="utf-8")
        assert (ws / "REPORTS/SECURITY_LAST_SUCCESS.json").is_file()
        report = json.loads((rebuilt.parent / "BINARY_PRESERVATION.json").read_text(encoding="utf-8"))
        assert "classes.dex" in report["dex_reassembled"], report
        with zipfile.ZipFile(rebuilt) as z:
            assert bytes.fromhex(gzip.decompress(base64.b64decode(z.read("assets/opaque.bin"))).decode("ascii")) == b'{"message":"after"}'
            assert b"UPDATED_MARKER" in z.read("classes.dex")
            if online:
                assert z.read("assets/network.bin") == config_bytes
            else:
                assert z.read("assets/synthetic.jks") == b"fixture-only-not-a-key"
        if not online:
            rejected = subprocess.run([sys.executable, str(CLI), "rebuild", str(ws), "--trusted", "--signing", "unsigned", "--strict-security"], env=env)
            assert rejected.returncode != 0
            assert not list(latest(output, "*-build-*").glob("*.apk"))
        audit = json.loads((rebuilt.parent / "NETWORK_COMPARISON.json").read_text(encoding="utf-8"))
        assert audit["status"] == "NO_DETECTED_CHANGES", audit
        assert audit["compiled_apk_after"]["internet"] == online
        signer = json.loads((rebuilt.parent / "SIGNATURE_COMPATIBILITY.txt").read_text(encoding="utf-8"))
        assert signer["outputs"][rebuilt.name] == "MATCH"
        if online:
            different = p / "different.jks"
            run("keytool", "-genkeypair", "-keystore", different, "-alias", "fixture", "-keyalg", "RSA", "-keysize", "2048", "-validity", "30", "-dname", "CN=Different Fixture", "-storepass", "fixture-only-password", "-keypass", "fixture-only-password", "-noprompt")
            run(sys.executable, CLI, "rebuild", ws, "--trusted", "--signing", "custom", "--keystore", different, "--alias", "fixture", "--signing-env", "--strict-network", env=env)
            custom = latest(output, "*-build-*") / "Custom_Signed.apk"
            with zipfile.ZipFile(custom) as z:
                assert z.read("assets/network.bin") == config_bytes
            result = json.loads((custom.parent / "SIGNATURE_COMPATIBILITY.txt").read_text(encoding="utf-8"))
            assert result["outputs"][custom.name] == "DIFFERENT"
            assert result["server_acceptance"] == "NOT_TESTED"
            # An intentional endpoint edit is stopped by default; no traffic.
            (ws / "DECODED/assets/network.bin.decoded.json").write_bytes(b'{"endpoint":"https://changed.example.invalid/v2"}')
            failed = subprocess.run([sys.executable, str(CLI), "rebuild", str(ws), "--trusted", "--signing", "unsigned"], env=env)
            assert failed.returncode != 0
            blocked = latest(output, "*-build-*")
            assert not list(blocked.glob("*.apk"))
            delta = json.loads((blocked / "NETWORK_COMPARISON.json").read_text(encoding="utf-8"))
            assert delta["review"] and ["https", "changed.example.invalid"] in delta["added_hosts"]
        print("PASS: online configuration unchanged with original/custom signer" if online else "PASS: offline fixture retains no INTERNET permission")
        print("PASS: synthetic APK recovery, baseline, decoded asset edit, Smali edit, original signing, APK verification.")
        print("Runtime installation/launch is not covered by this test.")

if __name__ == "__main__":
    fixture(False)
    fixture(True)
