"""NexCore 3: conservative two-stage recovery and build workspace.
Only use on projects you own or are authorized to modify.
"""
from __future__ import annotations
import argparse
import base64
import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
import zlib
from pathlib import Path
import NexCore as core

VERSION = "3.0.0"
LIMIT = 8 * 1024 * 1024
MAX_DEPTH = 12
MAX_SCAN = 20000
SCHEMA = 1
# Only automatically transform standalone, explicitly named encoded assets.
# Content heuristics alone cannot distinguish an ordinary string from Base64.
SUFFIXES = {".b64": "base64", ".base64": "base64", ".b32": "base32",
            ".hex": "hex", ".gz": "gzip", ".bz2": "bzip2", ".xz": "xz",
            ".zlib": "zlib", ".b85": "base85", ".a85": "ascii85"}
KEY_SUFFIXES = {".jks", ".keystore", ".p12", ".pfx"}
TEXT_SUFFIXES = {".java", ".kt", ".py", ".js", ".ts", ".html", ".css", ".xml", ".json", ".txt", ".smali", ".dart", ".c", ".cpp", ".cs"}

def stop(message):
    raise core.NexError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def within(root, rel):
    if not isinstance(rel, str):
        stop("Invalid mapping path")
    parts = core.safe_name(rel)
    p = root.joinpath(*parts)
    if any(x.is_symlink() for x in (p, *p.parents) if x != root.parent):
        stop("Symbolic link refused")
    if root.resolve() not in p.resolve().parents:
        stop("Mapping escapes workspace")
    return p

def bounded(reader):
    with reader as f:
        result = f.read(LIMIT + 1)
    if len(result) > LIMIT:
        stop("Decoded data exceeds per-layer limit")
    return result

def decode_layer(data, kind):
    if kind == "base64":
        result = base64.b64decode(b"".join(data.split()), validate=True)
    elif kind == "base32":
        result = base64.b32decode(b"".join(data.split()), casefold=False)
    elif kind == "hex":
        result = bytes.fromhex(data.decode("ascii"))
    elif kind == "base85":
        result = base64.b85decode(data)
    elif kind == "ascii85":
        result = base64.a85decode(data, adobe=data.startswith(b"<~"))
    elif kind == "gzip":
        return bounded(gzip.GzipFile(fileobj=io.BytesIO(data)))
    elif kind == "bzip2":
        return bounded(bz2.BZ2File(io.BytesIO(data)))
    elif kind == "xz":
        return bounded(lzma.LZMAFile(io.BytesIO(data)))
    elif kind == "zlib":
        obj = zlib.decompressobj()
        result = obj.decompress(data, LIMIT + 1)
        if not obj.eof or obj.unused_data or obj.unconsumed_tail:
            stop("Invalid or oversized zlib stream")
    else:
        stop("Unsupported codec")
    if len(result) > LIMIT:
        stop("Decoded data exceeds limit")
    return result

def encode_layer(data, kind):
    fn = {"base64": base64.b64encode, "base32": base64.b32encode,
          "hex": lambda b: b.hex().encode("ascii"), "base85": base64.b85encode,
          "ascii85": base64.a85encode, "gzip": lambda b: gzip.compress(b, mtime=0),
          "bzip2": bz2.compress, "xz": lzma.compress, "zlib": zlib.compress}.get(kind)
    if fn is None:
        stop("Unsupported restore codec")
    result = fn(data)
    if len(result) > LIMIT:
        stop("Encoded data exceeds limit")
    return result

def magic(data):
    for prefix, kind in [(b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz")]:
        if data.startswith(prefix):
            return kind
    return None

def peel(data, filename):
    layers = []
    name = filename
    for _ in range(MAX_DEPTH):
        ext = Path(name).suffix.lower()
        kind = SUFFIXES.get(ext) or magic(data)
        if not kind:
            break
        new = decode_layer(data, kind)
        if new == data:
            stop("Codec made no progress")
        # Refuse transformations whose original textual envelope cannot be reproduced.
        if kind in ("base64", "base32", "hex", "base85", "ascii85") and encode_layer(new, kind) != data:
            stop("Noncanonical textual encoding: preserve original; manual review")
        layers.append(kind)
        if ext in SUFFIXES:
            name = name[:-len(ext)]
        data = new
    else:
        if SUFFIXES.get(Path(name).suffix.lower()) or magic(data):
            stop("Layer limit exceeded")
    return data, layers, name

def restore(data, layers):
    if len(layers) > MAX_DEPTH:
        stop("Layer limit exceeded")
    for kind in reversed(layers):
        data = encode_layer(data, kind)
    return data

def files(root):
    n = 0
    for p, _ in core.entries(root):
        if p.is_file():
            n += 1
            if n > MAX_SCAN:
                stop("Workspace file limit exceeded")
            yield p

def scan(root, edit):
    records, warnings = [], []
    for p in files(root):
        rel = p.relative_to(root).as_posix()
        if p.suffix.lower() not in SUFFIXES:
            continue
        if p.stat().st_size > LIMIT:
            warnings.append(rel + ": exceeds codec limit")
            continue
        try:
            raw = p.read_bytes()
            data, layers, name = peel(raw, p.name)
            if not layers:
                continue
            # Only expose recognized text source as editable; binary stays untouched.
            if Path(name).suffix.lower() not in TEXT_SUFFIXES:
                warnings.append(rel + ": decoded format not recognized as editable text")
                continue
            data.decode("utf-8")
            target = within(edit, rel + ".decoded" + Path(name).suffix)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            records.append({"original": rel, "editable": target.relative_to(edit).as_posix(),
                            "layers": layers, "original_sha256": sha(raw), "decoded_sha256": sha(data)})
        except (ValueError, OSError, EOFError, lzma.LZMAError, zlib.error, core.NexError) as exc:
            warnings.append(rel + ": " + type(exc).__name__)
    return records, warnings

def archive_root(p, dest, args):
    for _ in range(5):
        kind = core.detect(p)
        if kind == "zip":
            p = core.zip_extract(p, dest)
        elif kind == "encrypted-zip":
            p = core.zip_extract(p, dest, core.password())
        elif kind in ("rar", "7z"):
            p = core.external_archive(p, dest, args)
        elif kind == "nxc":
            dest.mkdir()
            p = core.decode(p, dest, core.password())
        else:
            return p
        children = list(p.iterdir())
        if len(children) == 1 and children[0].is_file() and core.detect(children[0]) in ("zip", "encrypted-zip", "rar", "7z", "nxc", "apk"):
            p = children[0]
            dest = dest.parent / (dest.name + "-nested")
            continue
        return p
    stop("Archive nesting limit exceeded")

def signer_fingerprints(p):
    proc = subprocess.run([core.tool("apksigner"), "verify", "--print-certs", str(p)],
                          capture_output=True, text=True, check=True)
    return sorted(re.findall(r"certificate SHA-256 digest:\s*([0-9a-fA-F]+)", proc.stdout))

def recover(p, args):
    core.trusted(args.trusted)
    ws = core.new_output(p.stem + "-workspace", p)
    original, project, edit, reports = [ws / x for x in ("ORIGINAL", "PROJECT", "DECODED", "REPORTS")]
    original.mkdir()
    edit.mkdir()
    reports.mkdir()
    backup = original / p.name
    if p.is_dir():
        # Validate before copying; preserve entire input locally, including metadata.
        list(files(p))
        shutil.copytree(p, backup)
    else:
        shutil.copy2(p, backup)
    with tempfile.TemporaryDirectory(prefix="nexcore-recovery-") as td:
        q = archive_root(backup, Path(td) / "unpacked", args)
        kind = core.detect(q)
        certs, warnings = [], []
        if kind == "apk":
            # APK is authoritative; JADX output is analysis-only.
            core.run([core.tool("apktool"), "d", "-o", project, q], log=reports / "apktool.log")
            try:
                certs = signer_fingerprints(q)
            except (OSError, core.NexError, subprocess.CalledProcessError):
                warnings.append("Original APK certificate could not be verified")
            try:
                core.run([core.tool("jadx"), "-d", ws / "ANALYSIS_ONLY", q], log=reports / "jadx.log")
            except (OSError, core.NexError, subprocess.CalledProcessError):
                warnings.append("JADX missing or partial; analysis-only output is not build input")
            original_apk = original / "verified-baseline.apk"
            if original_apk != backup:
                shutil.copy2(q, original_apk)
            kind = "apktool-project"
        elif q.is_dir():
            root = core.build_root(q)
            core.copy_project(root, project)
            # Source handoff may include an original APK for signer comparison.
            references = [x for x in files(q) if x.suffix.lower() == ".apk" and x.name.lower() in ("original.apk", "baseline.apk")]
            if len(references) == 1:
                try:
                    certs = signer_fingerprints(references[0])
                except (OSError, core.NexError, subprocess.CalledProcessError):
                    warnings.append("Reference APK signer unavailable")
            kind = core.detect(project)
        elif kind == "source:HTML":
            core.web_project(q, project)
            kind = "gradle"
        else:
            stop("No supported Android project or APK; use legacy tools for standalone analysis")
    rec, warn = scan(project, edit)
    analysis_hashes = {x.relative_to(ws / "ANALYSIS_ONLY").as_posix(): core.digest(x) for x in files(ws / "ANALYSIS_ONLY")} if (ws / "ANALYSIS_ONLY").is_dir() else {}
    warnings += warn
    mapping = {"schema": SCHEMA, "kind": kind, "original_certificates": certs,
               "files": rec, "warnings": warnings, "analysis_hashes": analysis_hashes}
    (ws / "RECOVERY_MAP.json").write_text(json.dumps(mapping, indent=2), encoding="utf-8")
    lines = ["NEXCORE 3 RECOVERY / RIWAYAT PEMULIHAN", "Project type: " + kind,
             "Edit PROJECT/ for buildable files; DECODED/ for mapped codec assets.",
             "ANALYSIS_ONLY/ is not compiled. Do not edit it expecting APK changes.",
             "Server configuration is not rewritten.", ""]
    for x in rec:
        lines += [x["original"] + " -> " + x["editable"],
                  "Decode: " + " > ".join(x["layers"]),
                  "Restore: " + " > ".join(reversed(x["layers"])),
                  "SHA256: " + x["original_sha256"], ""]
    lines += ["WARNINGS / PERINGATAN"] + warnings
    (reports / "RECOVERY_HISTORY.txt").write_text("\n".join(lines), encoding="utf-8")
    print("WORKSPACE:", ws)
    print("Edit PROJECT or DECODED, then run stage 02. / Edit lalu jalankan tahap 02.")
    return ws

def apply_changes(ws, stage, mapping):
    for item in mapping["files"]:
        target = within(stage, item["original"])
        edited = within(ws / "DECODED", item["editable"])
        if not edited.is_file() or not target.is_file():
            stop("Mapped file missing; review deletions manually")
        if edited.stat().st_size > LIMIT or target.stat().st_size > LIMIT:
            stop("Mapped file too large")
        data = edited.read_bytes()
        if sha(data) == item["decoded_sha256"]:
            continue
        if core.digest(target) != item["original_sha256"]:
            stop("Conflicting edits in PROJECT and DECODED: " + item["original"])
        encoded = restore(data, item["layers"])
        check = encoded
        for layer in item["layers"]:
            check = decode_layer(check, layer)
        if check != data:
            stop("Round-trip check failed")
        target.write_bytes(encoded)

def key_candidates(root):
    return [p for p in files(root) if p.suffix.lower() in KEY_SUFFIXES]

def align(p, out):
    core.run([core.tool("zipalign"), "-P", "16", "-f", "4", p, out])

def sign(p, out, key, alias=None):
    # apksigner securely prompts for credentials. Never log passwords.
    cmd = [core.tool("apksigner"), "sign", "--ks", key, "--out", out]
    if alias:
        cmd += ["--ks-key-alias", alias]
    core.run(cmd + [p])
    if not signer_fingerprints(out):
        stop("No signer fingerprint reported")
    return out

def test_key():
    root = core.HOME / "keys"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    p = root / "nexcore-test.jks"
    if not p.exists():
        print("Create LOCAL TEST key (not production). Enter a password and retain it.")
        core.run([core.tool("keytool"), "-genkeypair", "-keystore", p, "-alias", "nexcore-test",
                  "-keyalg", "RSA", "-keysize", "2048", "-validity", "3650", "-dname", "CN=NexCore Local Test"])
    return p

def build(ws, args):
    core.trusted(args.trusted)
    mapping = json.loads((ws / "RECOVERY_MAP.json").read_text(encoding="utf-8"))
    if mapping.get("schema") != SCHEMA or not isinstance(mapping.get("files"), list):
        stop("Unsupported workspace schema")
    analysis = ws / "ANALYSIS_ONLY"
    if analysis.is_dir():
        current = {x.relative_to(analysis).as_posix(): core.digest(x) for x in files(analysis)}
        if current != mapping.get("analysis_hashes", {}):
            stop("ANALYSIS_ONLY changed: edit buildable PROJECT or mapped DECODED files instead")
    out = core.new_output(ws.name + "-build", ws)
    mode = args.signing or input("Signing / TTD [original/test/custom/unsigned/dual/debug]: ").strip().lower()
    if mode not in ("original", "test", "custom", "unsigned", "dual", "debug"):
        stop("Invalid signing mode")
    with tempfile.TemporaryDirectory(prefix="nexcore-stage-") as td:
        stage = core.copy_project(ws / "PROJECT", Path(td) / "project")
        apply_changes(ws, stage, mapping)
        kind = core.detect(stage)
        if kind == "apktool-project":
            raw = Path(td) / "rebuilt.apk"
            core.run([core.tool("apktool"), "b", stage, "-o", raw], log=out / "build.log")
        elif kind in ("gradle", "android-subproject", "flutter", "buildozer", "web"):
            # Existing Gradle signing configuration is used only when explicitly selected.
            # Other modes require a genuinely unsigned release output; fail on signed input.
            if kind in ("gradle", "android-subproject"):
                variant = "debug" if mode == "debug" else "release"
                core.gradle_build(stage if kind == "gradle" else stage / "android", variant, False, out / "build.log")
            elif kind == "flutter":
                core.run([core.tool("flutter"), "build", "apk", "--" + ("debug" if mode == "debug" else "release")], stage, out / "build.log")
            elif kind == "buildozer":
                if mode != "debug":
                    stop("Buildozer adapter supports debug only")
                core.run([core.tool("buildozer"), "android", "debug"], stage, out / "build.log")
            else:
                root = core.web_project(stage, Path(td) / "web")
                core.gradle_build(root, "debug" if mode == "debug" else "release", False, out / "build.log")
                stage = root
            candidates = [x for x in stage.rglob("*.apk") if "outputs" in x.parts or "bin" in x.parts]
            if len(candidates) != 1:
                stop("Expected exactly one APK; split/multiple outputs need manual selection")
            raw = candidates[0]
        else:
            stop("Unsupported project type: " + kind)
        try:
            actual = signer_fingerprints(raw)
        except subprocess.CalledProcessError:
            actual = []
        expected = mapping.get("original_certificates", [])
        if actual:
            if mode == "original":
                if expected and actual != expected:
                    stop("Original certificate mismatch")
            elif mode != "debug":
                stop("Project produced signed APK; configure an unsigned release build first")
            dest = out / ("Original_Signed.apk" if mode == "original" else "Debug.apk")
            shutil.copy2(raw, dest)
        else:
            aligned = Path(td) / "aligned.apk"
            align(raw, aligned)
            if mode in ("unsigned", "dual"):
                shutil.copy2(aligned, out / "Release_Unsigned.apk")
            if mode != "unsigned":
                if mode == "debug":
                    stop("APK recovery has no Gradle debug variant; use test or dual")
                if mode in ("test", "dual"):
                    key, alias = test_key(), "nexcore-test"
                else:
                    candidates = key_candidates(stage)
                    print("Candidate keystores (authorized project only):")
                    for k in candidates:
                        print(" -", k.relative_to(stage))
                    if mode == "original" and not expected:
                        stop("Original signer fingerprint unavailable; provide baseline.apk or use custom signing")
                    if args.keystore:
                        key = core.source(args.keystore)
                    elif mode == "original" and len(candidates) == 1:
                        key = candidates[0]
                    else:
                        key = core.source(input("Authorized keystore path: "))
                    alias = args.alias
                dest = sign(aligned, Path(td) / "signed.apk", key, alias)
                if mode == "original" and signer_fingerprints(dest) != expected:
                    stop("Certificate mismatch: signed output not published")
                shutil.copy2(dest, out / ("Original_Signed.apk" if mode == "original" else "Test_Signed.apk" if mode in ("test", "dual") else "Custom_Signed.apk"))
    apks = sorted(out.glob("*.apk"))
    (out / "SHA256.txt").write_text("".join(core.digest(p) + "  " + p.name + "\n" for p in apks), encoding="utf-8")
    (out / "BUILD_REPORT.txt").write_text("Build complete / Build selesai\nSigning: " + mode + "\nOriginal certificate comparison: " + ("available" if expected else "not available") +
        "\nSigned output verified cryptographically where applicable; runtime not tested.\nUnsigned APK is not installable.\n", encoding="utf-8")
    if mode == "original" and not expected:
        print("WARNING: project signing used; original certificate not independently matched.")
    print("OUTPUT:", out)
    return out

def tests():
    class CodecTests(unittest.TestCase):
        def test_layers(self):
            data = b'{"hello": "world"}'
            kinds = ["base64", "gzip", "hex"]
            raw = restore(data, kinds)
            self.assertEqual(peel(raw, "data.json.hex.gz.b64")[:2], (data, kinds))
        def test_noncanonical(self):
            with self.assertRaises(core.NexError):
                peel(b"YQ==\n", "test.txt.b64")
        def test_all_codecs(self):
            for kind in SUFFIXES.values():
                data = b"hello world"
                self.assertEqual(decode_layer(encode_layer(data, kind), kind), data)
        def test_mapping(self):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                project, edit = root / "PROJECT", root / "DECODED"
                project.mkdir()
                edit.mkdir()
                p = project / "x.json.b64"
                p.write_bytes(base64.b64encode(b"{}"))
                rec, warnings = scan(project, edit)
                self.assertFalse(warnings)
                self.assertEqual(len(rec), 1)
                (edit / rec[0]["editable"]).write_bytes(b'{"x":1}')
                apply_changes(root, project, {"files": rec})
                self.assertEqual(base64.b64decode(p.read_bytes()), b'{"x":1}')
        def test_traversal(self):
            with tempfile.TemporaryDirectory() as td:
                with self.assertRaises(core.NexError):
                    within(Path(td), "../escape")
    return unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(CodecTests)).wasSuccessful()

def main():
    parser = argparse.ArgumentParser(description="NexCore 3 reversible workspace")
    parser.add_argument("command", nargs="?", choices=["recover", "rebuild", "doctor", "self-test", "legacy"])
    parser.add_argument("path", nargs="?")
    parser.add_argument("--trusted", action="store_true")
    parser.add_argument("--signing", choices=["original", "debug", "test", "custom", "unsigned", "dual"])
    parser.add_argument("--keystore")
    parser.add_argument("--alias")
    args = parser.parse_args()
    try:
        if args.command == "self-test":
            return 0 if tests() else 1
        if args.command == "doctor":
            core.doctor()
            return 0
        if args.command == "legacy":
            return subprocess.call([os.sys.executable, str(Path(__file__).with_name("NexCore.py"))])
        if args.command:
            p = core.source(args.path or input("Input path / Lokasi file: "))
            (recover if args.command == "recover" else build)(p, args)
            return 0
        while True:
            print("\nNEXCORE 3.0 | UNIVERSAL REVERSIBLE ENGINE")
            print("01. Full Auto Recovery / Bongkar")
            print("02. Full Auto Rebuild / Build ulang")
            print("03. Doctor / Cek alat")
            print("04. Self-test / Uji codec")
            print("05. Advanced tools / 60 fitur lama")
            print("00. Exit / Keluar")
            choice = input("Select / Pilih: ").strip()
            try:
                if choice == "00":
                    return 0
                if choice in ("01", "02"):
                    p = core.source(input("Input path / Lokasi file: "))
                    (recover if choice == "01" else build)(p, args)
                elif choice == "03":
                    core.doctor()
                elif choice == "04":
                    tests()
                elif choice == "05":
                    subprocess.call([os.sys.executable, str(Path(__file__).with_name("NexCore.py"))])
            except (core.NexError, OSError, ValueError, subprocess.CalledProcessError) as exc:
                print("[FAILED]", type(exc).__name__, str(exc))
    except (core.NexError, OSError, ValueError, subprocess.CalledProcessError) as exc:
        print("[FAILED]", type(exc).__name__, str(exc))
        return 1
    except (KeyboardInterrupt, EOFError):
        return 130

if __name__ == "__main__":
    raise SystemExit(main())
