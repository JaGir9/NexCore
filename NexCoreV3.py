"""NexCore 3: conservative two-stage recovery and build workspace.
Only use on projects you own or are authorized to modify.
"""
from __future__ import annotations
import argparse
import ast
import urllib.parse
import zipfile
import xml.etree.ElementTree as ET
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
import NexNetwork as network
import NexAudit as audit
import NexHybrid as hybrid
import NexProduct as product
import NexJadx as jadx
import NexDecode as decoder
import NexSmart as smart

VERSION = "3.3.3"
LIMIT = 32 * 1024 * 1024
MAX_DEPTH = 24
MAX_SCAN = 50000
TOTAL_DECODED = 256 * 1024 * 1024
SCHEMA = 1
# Only automatically transform standalone, explicitly named encoded assets.
# Content heuristics alone cannot distinguish an ordinary string from Base64.
SUFFIXES = {".b64": "base64", ".base64": "base64", ".b32": "base32",
            ".hex": "hex", ".gz": "gzip", ".bz2": "bzip2", ".xz": "xz",
            ".zlib": "zlib", ".b85": "base85", ".a85": "ascii85",
            ".b64url": "base64url", ".urlenc": "url", ".lzma": "lzma", ".hexupper": "hex-upper"}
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
    elif kind == "base64url":
        result = base64.b64decode(data, altchars=b"-_", validate=True)
    elif kind == "url":
        result = urllib.parse.unquote_to_bytes(data.decode("ascii"))
    elif kind == "base32":
        result = base64.b32decode(b"".join(data.split()), casefold=False)
    elif kind in ("hex", "hex-upper"):
        result = bytes.fromhex(data.decode("ascii"))
    elif kind == "base85":
        result = base64.b85decode(data)
    elif kind == "ascii85":
        result = base64.a85decode(data, adobe=data.startswith(b"<~"))
    elif kind == "gzip":
        return bounded(gzip.GzipFile(fileobj=io.BytesIO(data)))
    elif kind == "bzip2":
        return bounded(bz2.BZ2File(io.BytesIO(data)))
    elif kind in ("xz", "lzma"):
        obj = lzma.LZMADecompressor(format=lzma.FORMAT_AUTO, memlimit=128*1024*1024)
        result = obj.decompress(data, max_length=LIMIT + 1)
        if not obj.eof or obj.unused_data:
            stop("Invalid, oversized or concatenated LZMA stream")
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
          "hex": lambda b: b.hex().encode("ascii"), "hex-upper": lambda b: b.hex().upper().encode("ascii"),
          "base64url": base64.urlsafe_b64encode, "url": lambda b: urllib.parse.quote_from_bytes(b, safe="").encode("ascii"),
          "lzma": lambda b: lzma.compress(b, format=lzma.FORMAT_ALONE), "base85": base64.b85encode,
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
        if kind in ("base64", "base32", "hex", "hex-upper", "base85", "ascii85", "base64url", "url") and encode_layer(new, kind) != data:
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

def text_format(data):
    """Positive structural evidence, not just printable text."""
    if len(data) > LIMIT or b"\x00" in data:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        return None
    t = text.strip()
    if not t:
        return None
    if t.startswith(("{", "[")):
        try:
            if isinstance(json.loads(t), (dict, list)):
                return ".json"
        except (ValueError, RecursionError):
            pass
    if t.startswith("<") and "<!DOCTYPE" not in t.upper() and "<!ENTITY" not in t.upper():
        try:
            ET.fromstring(t)
            return ".xml"
        except (ET.ParseError, RecursionError):
            if re.match(r"(?is)<!doctype html|<html\b", t):
                return ".html"
    if re.search(r"(?m)^\s*(?:package\s+[\w.]+\s*;|(?:public\s+)?class\s+\w+\s*\{)", t):
        return ".java"
    if re.search(r"(?m)^\s*(?:def\s+\w+\s*\(|from\s+[\w.]+\s+import\s+|import\s+\w+)", t):
        try:
            ast.parse(t)
            return ".py"
        except (SyntaxError, ValueError, RecursionError):
            pass
    if re.search(r"(?m)^\s*(?:function\s+\w+\s*\(|(?:const|let|var)\s+\w+\s*=|export\s+(?:const|function|class)\s+)", t):
        return ".js"
    return None

def probable_binary(data):
    for prefix, label in [(b"dex\n", "DEX"), (b"\xca\xfe\xba\xbe", "JVM_CLASS"),
                          (b"\x7fELF", "ELF_NATIVE"), (b"MZ", "PE_CANDIDATE"),
                          (b"\x00asm", "WASM"), (b"PK\x03\x04", "ZIP_CONTAINER")]:
        if data.startswith(prefix):
            return label
    return None

def deep_peel(data, filename):
    """Use content evidence for opaque assets only. Never guess encryption keys.
    Ambiguous textual encodings are left untouched unless a recognized
    terminal format is reached. The user must edit the separate decoded copy
    before any original bytes are replaced in the staging tree.
    """
    explicit = Path(filename).suffix.lower() in SUFFIXES
    if explicit:
        raw, layers, name = peel(data, filename)
        if Path(name).suffix.lower() in TEXT_SUFFIXES:
            raw.decode("utf-8")
            return raw, layers, Path(name).suffix.lower()
        ext = text_format(raw)
        if ext:
            return raw, layers, ext
        # An explicit outer layer may conceal additional, unnamed layers.
        tail = deep_peel(raw, "opaque.bin")
        if tail:
            if len(layers) + len(tail[1]) > MAX_DEPTH:
                stop("Layer limit exceeded")
            return tail[0], layers + tail[1], tail[2]
        return None
    if Path(filename).suffix.lower() not in ("", ".bin", ".dat", ".blob", ".enc", ".raw", ".payload"):
        return None
    solutions = []
    budget = [64, 0]
    def visit(raw, layers, seen):
        budget[0] -= 1
        budget[1] += len(raw)
        if budget[0] < 0 or budget[1] > TOTAL_DECODED:
            stop("Content detection budget exceeded")
        ext = text_format(raw)
        if ext:
            if layers:
                solutions.append((raw, layers, ext))
            return
        if len(layers) >= MAX_DEPTH:
            return
        kind = magic(raw)
        candidates = [kind] if kind else []
        if not kind and len(raw) >= 2 and raw[0] == 0x78 and (raw[0]*256 + raw[1]) % 31 == 0:
            candidates.append("zlib")
        if not kind and 8 <= len(raw) <= LIMIT:
            if len(raw) % 2 == 0 and re.fullmatch(rb"[0-9a-f]+", raw):
                candidates.append("hex")
            elif len(raw) % 2 == 0 and re.fullmatch(rb"[0-9A-F]+", raw):
                candidates.append("hex-upper")
            if len(raw) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", raw):
                candidates.append("base64")
            if len(raw) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9_-]+={0,2}", raw) and (b"-" in raw or b"_" in raw):
                candidates.append("base64url")
            if len(raw) % 8 == 0 and re.fullmatch(rb"[A-Z2-7]+={0,6}", raw):
                candidates.append("base32")
        for codec in candidates:
            try:
                decoded = decode_layer(raw, codec)
                if codec not in ("gzip", "bzip2", "xz", "zlib", "lzma") and encode_layer(decoded, codec) != raw:
                    continue
            except (ValueError, OSError, EOFError, lzma.LZMAError, zlib.error, core.NexError):
                continue
            fingerprint = sha(decoded)
            if fingerprint in seen:
                continue
            visit(decoded, layers + [codec], seen | {fingerprint})
    visit(data, [], {sha(data)})
    if len(solutions) > 1:
        stop("Ambiguous codec chain; original preserved")
    return solutions[0] if solutions else None

def sensitive_path(p):
    n = p.name.lower()
    return p.suffix.lower() in KEY_SUFFIXES or n.startswith(".env") or n in (
        "key.properties", "keystore.properties", "gradle.properties", "local.properties") or p.suffix.lower() in (".pem", ".key")

def scan(root, edit):
    records, warnings = [], []
    total = 0
    for p in files(root):
        rel = p.relative_to(root).as_posix()
        if sensitive_path(p):
            continue
        if p.suffix.lower() not in SUFFIXES and p.suffix.lower() not in ("", ".bin", ".dat", ".blob", ".enc", ".raw", ".payload"):
            continue
        if p.stat().st_size > LIMIT:
            warnings.append(rel + ": exceeds codec limit; original retained")
            continue
        try:
            raw = p.read_bytes()
            result = deep_peel(raw, p.name)
            if not result:
                if p.suffix.lower() in SUFFIXES:
                    warnings.append(rel + ": no unambiguous editable text; original retained")
                continue
            data, layers, ext = result
            if total + len(data) > TOTAL_DECODED:
                warnings.append(rel + ": workspace decoded budget exceeded")
                continue
            target = within(edit, rel + ".decoded" + ext)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            total += len(data)
            records.append({"original": rel, "editable": target.relative_to(edit).as_posix(),
                            "layers": layers, "original_sha256": sha(raw), "decoded_sha256": sha(data),
                            "terminal_format": ext, "detection": "explicit" if p.suffix.lower() in SUFFIXES else "content-validated"})
        except (ValueError, OSError, EOFError, lzma.LZMAError, zlib.error, core.NexError, RecursionError) as exc:
            warnings.append(rel + ": " + type(exc).__name__ + "; original retained")
    return records, warnings

def inventory(root):
    result = {}
    for p in files(root):
        rel = p.relative_to(root).as_posix()
        with p.open("rb") as f:
            head = f.read(32)
        role = "source-or-resource" if p.suffix.lower() in TEXT_SUFFIXES else "preserve"
        fmt = probable_binary(head) or p.suffix.lower() or "unknown"
        if sensitive_path(p):
            role = "local-signing-or-config"
        elif probable_binary(head):
            role = "compiled-or-container"
        result[rel] = {"sha256": core.digest(p), "bytes": p.stat().st_size, "format": fmt, "role": role}
    return result

def inventory_delta(before, after):
    return {"added": sorted(after.keys() - before.keys()),
            "removed": sorted(before.keys() - after.keys()),
            "modified": sorted(k for k in before.keys() & after.keys() if before[k]["sha256"] != after[k]["sha256"])}

def package_id(p):
    proc = subprocess.run([core.tool("aapt2"), "dump", "badging", str(p)], capture_output=True, text=True, check=True)
    m = re.search(r"(?m)^package:\s+name='([^']+)'", proc.stdout)
    if not m:
        stop("APK package identity unavailable")
    return m.group(1)

def project_report(ws, project, mapping):
    report = ws / "REPORTS"
    snapshot = mapping.get("project_inventory", {})
    lines = ["NEXCORE 3.1 / PROJECT INVENTORY", "No credentials or file contents are logged."]
    for path, meta in sorted(snapshot.items()):
        lines.append(meta["role"] + " | " + meta["format"] + " | " + str(meta["bytes"]) + " | " + meta["sha256"] + " | " + path)
    (report / "FILE_INVENTORY.txt").write_text("\n".join(lines), encoding="utf-8")

def find_project(root):
    supported = {"gradle", "flutter", "android-subproject", "buildozer", "web", "apktool-project"}
    if core.detect(root) in supported:
        return root
    queue = [(root, 0)]
    matches = []
    inspected = 0
    while queue:
        parent, depth = queue.pop(0)
        if depth >= 5:
            continue
        for child in sorted(parent.iterdir()):
            if child.is_symlink() or not child.is_dir() or child.name.startswith(".") or child.name in ("build", "node_modules", "__MACOSX"):
                continue
            inspected += 1
            if inspected > 5000:
                stop("Project root search limit exceeded")
            if core.detect(child) in supported:
                matches.append(child)
            else:
                queue.append((child, depth + 1))
    if len(matches) != 1:
        stop("Expected exactly one supported project root; select the desired project directory")
    return matches[0]

def archive_root(p, dest, args):
    for _ in range(5):
        package_info=smart.package_summary(p)
        if package_info and package_info["report_only"]:
            return p
        kind = core.detect(p)
        if kind == "zip":
            p = core.zip_extract(p, dest)
        elif kind == "encrypted-zip":
            p = core.zip_extract(p, dest, core.password())
        elif kind in ("rar", "7z"):
            p = core.external_archive(p, dest, args)
        elif kind == "tar":
            p = core.tar_extract(p, dest)
        elif kind == "nxc":
            dest.mkdir()
            p = core.decode(p, dest, core.password())
        else:
            return p
        children = list(p.iterdir())
        if len(children) == 1 and children[0].is_file() and core.detect(children[0]) in ("zip", "encrypted-zip", "rar", "7z", "nxc", "apk", "tar", "aab"):
            p = children[0]
            dest = dest.parent / (dest.name + "-nested")
            continue
        return p
    stop("Archive nesting limit exceeded")

def supplementary_analysis(project, target, reports):
    """Optional local decompilers; never used as compiler input."""
    warnings = []
    count = 0
    for p in files(project):
        if sensitive_path(p):
            continue
        ext = p.suffix.lower()
        if ext not in (".jar", ".class", ".dex", ".pyc", ".so", ".elf", ".wasm"):
            continue
        if p.stat().st_size > LIMIT:
            warnings.append(p.relative_to(project).as_posix() + ": analysis size limit")
            continue
        count += 1
        if count > 100:
            warnings.append("Additional analysis limited to 100 compiled files")
            break
        rel = p.relative_to(project).as_posix()
        out = within(target, rel + ".analysis")
        out.mkdir(parents=True, exist_ok=True)
        try:
            if ext in (".jar", ".class", ".dex"):
                core.run([core.tool("jadx"), "-d", out, p], log=out / "jadx.log")
            elif ext == ".pyc":
                try:
                    engine = core.tool("uncompyle6")
                except core.NexError:
                    engine = core.tool("decompyle3")
                core.run([engine, "-o", out, p], log=out / "python.log")
            elif ext == ".wasm":
                core.run([core.tool("wasm2wat"), p, "-o", out / "module.wat"], log=out / "wasm.log")
            else:
                core.run([core.tool("objdump"), "-x", p], log=out / "headers.txt")
        except (core.NexError, OSError, subprocess.CalledProcessError):
            warnings.append(rel + ": optional analysis tool missing or failed")
    return warnings

def signer_fingerprints(p):
    proc = subprocess.run([core.tool("apksigner"), "verify", "--print-certs", str(p)],
                          capture_output=True, text=True, check=True)
    return sorted(x.lower() for x in re.findall(r"(?m)^Signer #\d+ certificate SHA-256 digest:\s*([0-9a-fA-F]{64})", proc.stdout))

def decoded_network_inputs(project, mapping):
    # Inspect the effective source bytes in the staged project, including
    # edited mapped data after reverse encoding. Never execute scripts.
    for item in mapping["files"]:
        rel = item["original"]
        label = "decoded::" + rel
        p = within(project, rel)
        if not p.is_file() or p.stat().st_size > LIMIT:
            yield label, None
            continue
        try:
            raw = p.read_bytes()
            for layer in item["layers"]:
                raw = decode_layer(raw, layer)
            yield label, raw
        except (ValueError, OSError, EOFError, lzma.LZMAError, zlib.error, core.NexError):
            yield label, None

def network_snapshot(project, mapping):
    return network.snapshot(project, decoded_network_inputs(project, mapping))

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
        package_info=smart.package_summary(q)
        if package_info:
            smart.write_report(reports,"PACKAGE_STRUCTURE",package_info)
        if package_info and package_info["report_only"]:
            smart.write_report(reports,"SMART_RECOVERY_STATUS",{"status":"REPORT_ONLY_PACKAGE",
                "package_kind":package_info["kind"],"rebuild_available":False,"original_preserved":True,
                "note":package_info["note"]})
            print("PACKAGE:", package_info["kind"], "| REPORT_ONLY; original retained")
            print("WORKSPACE:", ws)
            print("See REPORTS/PACKAGE_STRUCTURE.txt. No rebuild workspace was created.")
            return ws
        kind = core.detect(q)
        certs, warnings = [], []
        package = None
        apk_network = None
        apk_security = None
        apk_reference_sha = None
        analysis_result = None
        if kind == "apk":
            apk_security = audit.apk(q)
            apk_reference_sha = core.digest(q)
            audit.write(reports, "SECURITY_BEFORE", apk_security)
            try:
                apk_network = network.apk_snapshot(q)
            except (OSError, core.NexError, subprocess.CalledProcessError):
                warnings.append("Original compiled permissions could not be verified")
            try:
                package = package_id(q)
            except (OSError, core.NexError, subprocess.CalledProcessError):
                warnings.append("Original package identity could not be verified")
            # APK is authoritative; JADX output is analysis-only.
            core.run([core.tool("apktool"), "d", "-o", project, q], log=reports / "apktool.log")
            try:
                certs = signer_fingerprints(q)
            except (OSError, core.NexError, subprocess.CalledProcessError):
                warnings.append("Original APK certificate could not be verified")
            analysis_result = jadx.analyze(q, ws, reports)
            if analysis_result["status"] != "AUTO_OK":
                warnings.append("JADX " + analysis_result["status"] + "; analysis-only output is not build input. See REPORTS/JADX_STATUS.txt")
            original_apk = original / "verified-baseline.apk"
            if original_apk != backup:
                shutil.copy2(q, original_apk)
            kind = "apktool-project"
        elif q.is_dir():
            root = find_project(q)
            core.copy_project(root, project)
            # Source handoff may include an original APK for signer comparison.
            references = [x for x in files(q) if x.suffix.lower() == ".apk" and x.name.lower() in ("original.apk", "baseline.apk")]
            if len(references) == 1:
                try:
                    certs = signer_fingerprints(references[0])
                    package = package_id(references[0])
                    apk_network = network.apk_snapshot(references[0])
                except (OSError, core.NexError, subprocess.CalledProcessError):
                    warnings.append("Reference APK signer unavailable")
            kind = core.detect(project)
        elif kind == "source:HTML":
            core.web_project(q, project)
            kind = "gradle"
        else:
            stop("No supported Android project or APK; use legacy tools for standalone analysis")
    rec, warn = scan(project, edit)
    if getattr(args, "extra_analysis", False):
        extra = ws / "ANALYSIS_ONLY" / "EXTRA"
        extra.mkdir(parents=True, exist_ok=True)
        warn += supplementary_analysis(project, extra, reports)
    analysis_hashes = {x.relative_to(ws / "ANALYSIS_ONLY").as_posix(): core.digest(x) for x in files(ws / "ANALYSIS_ONLY")} if (ws / "ANALYSIS_ONLY").is_dir() else {}
    warnings += warn
    mapping = {"schema": SCHEMA, "kind": kind, "original_certificates": certs,
               "files": rec, "warnings": warnings, "analysis_hashes": analysis_hashes,
               "project_inventory": inventory(project), "original_package": package, "engine_version": VERSION,
               "original_apk_network": apk_network}
    decoder.workspace_coverage(mapping, reports)
    mapping["jadx_analysis"] = analysis_result
    mapping["apk_security_baseline"] = apk_security
    mapping["original_apk_sha256"] = apk_reference_sha
    audit.write(reports, "SECURITY_WORKSPACE", audit.project(project, decoded_network_inputs(project, mapping)))
    mapping["network_baseline"] = network_snapshot(project, mapping)
    network.write_snapshot(reports, mapping["network_baseline"])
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
    project_report(ws, project, mapping)
    smart.recovery_reports(ws, project, mapping)
    print("SMART RECOVERY: see REPORTS/SMART_RECOVERY_STATUS.txt")
    print("NETWORK:", mapping["network_baseline"]["mode"], "(static indicators only)")
    print("SECURITY: REPORT_ONLY; see REPORTS/SECURITY_*.txt")
    print("WORKSPACE:", ws)
    if analysis_result:
        print("JADX:", analysis_result["status"], "(analysis only; see REPORTS/JADX_STATUS.txt)")
    print("Edit PROJECT or DECODED, then run stage 02. / Edit lalu jalankan tahap 02.")
    return ws

def apply_changes(ws, stage, mapping):
    changed = {}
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
        # Validate common editable formats without executing the source.
        ext = item.get("terminal_format", edited.suffix.lower())
        try:
            text = data.decode("utf-8")
            if ext == ".json":
                json.loads(text)
            elif ext == ".xml":
                if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
                    stop("DTD/entity declaration requires manual review")
                ET.fromstring(text)
            elif ext == ".py":
                ast.parse(text)
        except (ValueError, SyntaxError, ET.ParseError, RecursionError):
            stop("Edited decoded file has invalid syntax: " + item["editable"])
        if core.digest(target) != item["original_sha256"]:
            stop("Conflicting edits in PROJECT and DECODED: " + item["original"])
        encoded = restore(data, item["layers"])
        check = encoded
        for layer in item["layers"]:
            check = decode_layer(check, layer)
        if check != data:
            stop("Round-trip check failed")
        target.write_bytes(encoded)
        changed[item["original"]] = sha(encoded)
    return changed

def key_candidates(root):
    return [p for p in files(root) if p.suffix.lower() in KEY_SUFFIXES]

def align(p, out):
    core.run([core.tool("zipalign"), "-P", "16", "-f", "4", p, out])

def sign(p, out, key, alias=None, credentials=False):
    # apksigner securely prompts for credentials. Never log passwords.
    cmd = [core.tool("apksigner"), "sign", "--ks", key, "--out", out]
    if alias:
        cmd += ["--ks-key-alias", alias]
    if credentials:
        if not os.environ.get("NEXCORE_KS_PASS") or not os.environ.get("NEXCORE_KEY_PASS"):
            stop("Explicit credential environment variables not set")
        cmd += ["--ks-pass", "env:NEXCORE_KS_PASS", "--key-pass", "env:NEXCORE_KEY_PASS"]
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
    if mapping.get("analysis_hashes") and not analysis.is_dir():
        stop("ANALYSIS_ONLY folder missing; restore workspace")
    if analysis.is_dir():
        current = {x.relative_to(analysis).as_posix(): core.digest(x) for x in files(analysis)}
        if current != mapping.get("analysis_hashes", {}):
            stop("ANALYSIS_ONLY changed: edit buildable PROJECT or mapped DECODED files instead")
    out = core.new_output(ws.name + "-build", ws)
    mode = args.signing or input("Signing / TTD [auto/original/test/custom/unsigned/dual/debug] (auto): ").strip().lower() or "auto"
    if mode == "auto":
        candidate_count = len(key_candidates(ws / "PROJECT")) if mapping.get("kind") != "apktool-project" else 0
        expected_cert = mapping.get("original_certificates", [])
        if expected_cert and (args.keystore or candidate_count == 1):
            print("Original signing candidate found; final certificate must match. Password may be required.")
            mode = "original"
        else:
            print("No uniquely identified original key. Choose an alternative explicitly.")
            mode = input("Signing / TTD [original/test/custom/unsigned/dual/debug]: ").strip().lower()
    baseline = getattr(args, "baseline", False)
    before = mapping.get("project_inventory")
    current = inventory(ws / "PROJECT")
    delta = inventory_delta(before, current) if before is not None else None
    if baseline and (delta is None or any(delta.values())):
        stop("Baseline requires unmodified V3.1 PROJECT")
    if baseline and any(core.digest(within(ws / "DECODED", item["editable"])) != item["decoded_sha256"] for item in mapping["files"]):
        stop("Baseline requires unmodified DECODED files")
    if delta is not None:
        (out / "CHANGE_REPORT.json").write_text(json.dumps(delta, indent=2), encoding="utf-8")
    if mapping.get("fork_target_package") and mode != "custom":
        stop("Product fork requires independent custom signing")
    if mode not in ("original", "test", "custom", "unsigned", "dual", "debug"):
        stop("Invalid signing mode")
    print("BUILD OUTPUT:", out)
    with tempfile.TemporaryDirectory(prefix="nexcore-stage-") as td:
        pending = Path(td) / "pending-output"
        pending.mkdir()
        stage = core.copy_project(ws / "PROJECT", Path(td) / "project")
        mapped_changes = apply_changes(ws, stage, mapping)
        network_after = network_snapshot(stage, mapping)
        network_delta = network.compare(mapping.get("network_baseline"), network_after)
        network.write_compare(out, network_delta)
        if network_delta["review"]:
            print("NETWORK REVIEW: " + network_delta["status"] + ". See SERVER_COMPARISON.txt.")
            endpoints = network_delta.get("endpoint_literal_changes", {})
            if any(endpoints.values()) and not getattr(args, "allow_network_changes", False):
                stop("Endpoint literals changed; build blocked. Restore configuration or explicitly authorize changes with --allow-network-changes.")
            if getattr(args, "strict_network", False):
                stop("Network review required; original untouched")
        audit.write(out, "SECURITY_STAGED", audit.project(stage, decoded_network_inputs(stage, mapping)))
        kind = core.detect(stage)
        preservation = {"original_reference": "UNAVAILABLE", "runtime": "NOT_TESTED"}
        if kind == "apktool-project":
            raw = Path(td) / "rebuilt.apk"
            core.run([core.tool("apktool"), "b", stage, "-o", raw], log=out / "build.log")
            reference = ws / "ORIGINAL/verified-baseline.apk"
            if mapping.get("original_apk_sha256"):
                if not reference.is_file() or core.digest(reference) != mapping["original_apk_sha256"]:
                    stop("Original APK backup missing or changed")
                preservation = hybrid.preserve(reference, raw, mapping["project_inventory"], inventory(stage),
                    allow_dex=not bool(mapping.get("fork_target_package")) and not getattr(args, "full_rebuild", False))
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
        (out / "BINARY_PRESERVATION.json").write_text(json.dumps(preservation, indent=2), encoding="utf-8")
        observed_package = package_id(raw)
        compiled_network = network.apk_snapshot(raw)
        original_network = mapping.get("original_apk_network")
        network_delta["compiled_apk_before"] = original_network
        network_delta["compiled_apk_after"] = compiled_network
        if original_network:
            network_delta["compiled_permissions_added"] = sorted(set(compiled_network["permissions"]) - set(original_network["permissions"]))
            network_delta["compiled_permissions_removed"] = sorted(set(original_network["permissions"]) - set(compiled_network["permissions"]))
            if network_delta["compiled_permissions_added"] or network_delta["compiled_permissions_removed"]:
                network_delta["status"] = "REVIEW_REQUIRED"
                network_delta["review"] = True
            if original_network["internet"] != compiled_network["internet"]:
                network_delta["internet_permission_changed"] = True
        if kind == "apktool-project":
            network_delta["network_assets"] = network.verify_assets(raw, stage, network_after)
            if network_delta["network_assets"]["mismatch"]:
                network_delta["status"] = "REVIEW_REQUIRED"
                network_delta["review"] = True
                network.write_compare(out, network_delta)
                stop("Network-related asset mismatch in APK; output not published")
        network.write_compare(out, network_delta)
        if network_delta.get("internet_permission_changed") and not getattr(args, "allow_network_changes", False):
            stop("INTERNET permission changed; APK not published. Restore configuration or explicitly authorize changes.")
        if network_delta["review"] and getattr(args, "strict_network", False):
            stop("Compiled network review required; APK not published")
        if network_delta["review"]:
            print("WARNING: review network report before installation or server testing.")
        target_package = mapping.get("fork_target_package") or mapping.get("original_package")
        if target_package and observed_package != target_package:
            stop("Package identity differs from declared target; review before building")
        raw_security = audit.apk(raw)
        audit.write(out, "SECURITY_AFTER_UNSIGNED", raw_security)
        security_delta = audit.compare(mapping.get("apk_security_baseline"), raw_security)
        audit.write(out, "SECURITY_COMPARISON", security_delta)
        security_mode = "STRICT" if getattr(args, "strict_security", False) else "REPORT_ONLY"
        (out / "SECURITY_POLICY.txt").write_text("Mode: " + security_mode + "\nAudit does not modify source or APK contents.\n" + "Review findings before distribution. Runtime not tested.\n", encoding="utf-8")
        print("SECURITY:", security_mode, raw_security["status"], "(static indicators only)")
        if getattr(args, "strict_security", False) and audit.strict_reasons(mapping.get("apk_security_baseline"), raw_security):
            stop("Security review required; output not published")
        if kind == "apktool-project":
            with zipfile.ZipFile(raw) as z:
                for rel, expected_hash in mapped_changes.items():
                    if rel.startswith("assets/"):
                        try:
                            with z.open(rel) as stream:
                                h = hashlib.sha256()
                                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                                    h.update(chunk)
                        except KeyError:
                            stop("Modified asset missing in rebuilt APK: " + rel)
                        if h.hexdigest() != expected_hash:
                            stop("Modified asset mismatch in rebuilt APK: " + rel)
        try:
            actual = signer_fingerprints(raw)
        except subprocess.CalledProcessError:
            actual = []
        expected = mapping.get("original_certificates", [])
        if actual:
            if mapping.get("fork_target_package"):
                stop("Fork requires an unsigned project before independent custom signing")
            if mode == "original":
                if expected and actual != expected:
                    stop("Original certificate mismatch")
            elif mode != "debug":
                stop("Project produced signed APK; configure an unsigned release build first")
            dest = pending / ("Original_Signed.apk" if mode == "original" and expected else "Project_Signed.apk" if mode == "original" else "Debug.apk")
            shutil.copy2(raw, dest)
        else:
            aligned = Path(td) / "aligned.apk"
            align(raw, aligned)
            if mode in ("unsigned", "dual"):
                unsigned_ready = aligned
            if mode != "unsigned":
                if mode == "debug":
                    stop("APK recovery has no Gradle debug variant; use test or dual")
                if mode in ("test", "dual"):
                    key, alias = test_key(), "nexcore-test"
                else:
                    candidates = key_candidates(stage) if mapping.get("kind") != "apktool-project" else []
                    print("Candidate keystores (authorized source handoff only; embedded APK material is not auto-selected):")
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
                dest = sign(aligned, Path(td) / "signed.apk", key, alias, getattr(args, "signing_env", False) and mode in ("original", "custom"))
                if mapping.get("fork_target_package") and signer_fingerprints(dest) == expected:
                    stop("Fork requires independent signing certificate")
                if mode == "original" and signer_fingerprints(dest) != expected:
                    stop("Certificate mismatch: signed output not published")
                shutil.copy2(dest, pending / ("Original_Signed.apk" if mode == "original" else "Test_Signed.apk" if mode in ("test", "dual") else "Custom_Signed.apk"))
            if mode in ("unsigned", "dual"):
                shutil.copy2(unsigned_ready, pending / "Release_Unsigned.apk")
        verified_signers = {}
        final_reports = {}
        candidates = sorted(pending.glob("*.apk"))
        if not candidates:
            stop("No APK produced")
        for apk in candidates:
            verified_signers[apk.name] = [] if apk.name == "Release_Unsigned.apk" else signer_fingerprints(apk)
            final_audit = audit.apk(apk)
            final_reports[apk.name] = final_audit
            audit.write(out, "SECURITY_AFTER_" + apk.stem, final_audit)
            audit.write(out, "SECURITY_COMPARISON_" + apk.stem, audit.compare(mapping.get("apk_security_baseline"), final_audit))
            audit.write(out, "SECURITY_PREVIOUS_" + apk.stem, audit.compare(audit.previous(ws / "REPORTS", apk.name), final_audit))
            if getattr(args, "strict_security", False) and audit.strict_reasons(mapping.get("apk_security_baseline"), final_audit):
                stop("Final APK security review required; output not published")
        # Publish only once all selected APKs have passed structure/signature checks
        # and optional strict policy. Report Only never changes application content.
        for apk in candidates:
            shutil.copy2(apk, out / apk.name)
    apks = sorted(out.glob("*.apk"))
    network.signing_report(out, mapping.get("original_certificates", []), verified_signers, mode)
    (out / "SHA256.txt").write_text("".join(core.digest(p) + "  " + p.name + "\n" for p in apks), encoding="utf-8")
    (out / "BUILD_REPORT.txt").write_text("Build complete / Build selesai\nNetwork audit: " + network_delta["status"] + "\nServer acceptance: NOT_TESTED\nPackage: " + observed_package + "\nBaseline: " + str(baseline) + "\nMapped changed assets: " + str(len(mapped_changes)) + "\nSigning: " + mode + "\nOriginal certificate comparison: " + ("available" if expected else "not available") +
        "\nSigned output verified cryptographically where applicable; runtime not tested.\nUnsigned APK is not installable.\n", encoding="utf-8")
    if mode == "original" and not expected:
        print("WARNING: project signing used; original certificate not independently matched.")
    try:
        audit.remember(ws / "REPORTS", out.name, final_reports)
    except (OSError, ValueError, TypeError):
        print("WARNING: audit history could not be saved; version reports remain in build output.")
    print("OUTPUT:", out)
    if baseline:
        (ws / "REPORTS" / "BASELINE_RESULT.txt").write_text("Build passed (static checks only)\nOutput: " + str(out) + "\n", encoding="utf-8")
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
        def test_opaque_layers(self):
            data = b'{"hello": "world"}'
            layers = ["base64", "gzip", "hex"]
            result = deep_peel(restore(data, layers), "data.bin")
            self.assertEqual(result, (data, layers, ".json"))
        def test_ordinary_text_is_not_decoded(self):
            self.assertIsNone(deep_peel(b"abcdef0123456789", "data.dat"))
            self.assertIsNone(deep_peel(b'{"value":123}', "config.dat"))
        def test_inventory_delta(self):
            with tempfile.TemporaryDirectory() as td:
                p = Path(td)
                (p / "a.txt").write_text("one")
                first = inventory(p)
                (p / "a.txt").write_text("two")
                (p / "b.txt").write_text("new")
                self.assertEqual(inventory_delta(first, inventory(p)), {"added": ["b.txt"], "removed": [], "modified": ["a.txt"]})
        def test_project_root_search(self):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                (root / "docs").mkdir()
                app = root / "nested" / "app"
                app.mkdir(parents=True)
                (app / "settings.gradle").touch()
                self.assertEqual(find_project(root), app)
        def test_conflicting_edits(self):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                p, d = root / "PROJECT", root / "DECODED"
                p.mkdir()
                d.mkdir()
                original = p / "data.json.b64"
                original.write_bytes(base64.b64encode(b"{}"))
                records, _ = scan(p, d)
                (d / records[0]["editable"]).write_bytes(b'{"a":1}')
                original.write_bytes(base64.b64encode(b'{"b":2}'))
                with self.assertRaises(core.NexError):
                    apply_changes(root, p, {"files": records})
        def test_invalid_json_edit(self):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                p, d = root / "PROJECT", root / "DECODED"
                p.mkdir()
                d.mkdir()
                original = p / "data.json.b64"
                original.write_bytes(base64.b64encode(b"{}"))
                records, _ = scan(p, d)
                (d / records[0]["editable"]).write_bytes(b'{"broken":')
                with self.assertRaises(core.NexError):
                    apply_changes(root, p, {"files": records})
                self.assertEqual(original.read_bytes(), base64.b64encode(b"{}"))
        def test_simple_name_selection(self):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                inputs = root / "INPUT"
                inputs.mkdir()
                app = inputs / "Demo.apk"
                app.write_bytes(b"fixture")
                self.assertEqual(select_path("demo", False, root, root / "out"), app.resolve())
                (root / "Demo.zip").write_bytes(b"fixture")
                with self.assertRaises(core.NexError):
                    select_path("demo", False, root, root / "out")
        def test_workspace_selection(self):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                output = root / "out"
                p = output / "demo-workspace-123"
                (p / "PROJECT").mkdir(parents=True)
                (p / "RECOVERY_MAP.json").write_text("{}")
                self.assertEqual(select_path("demo", True, root, output), p.resolve())
        def test_traversal(self):
            with tempfile.TemporaryDirectory() as td:
                with self.assertRaises(core.NexError):
                    within(Path(td), "../escape")
    suite = unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromTestCase(CodecTests)])
    from tests import test_network, test_v33, test_v331, test_jadx_recovery, test_decoder, test_smart
    suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(test_v331))
    suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(test_v33))
    suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(test_network))
    suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(test_jadx_recovery))
    suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(test_decoder.DecoderTests))
    suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(test_smart))
    return unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()

def candidate_inputs(workspace, base=None, output=None):
    base = Path(base or Path(__file__).resolve().parent)
    output = Path(output or core.OUTPUT)
    roots = [output, base / "PROJECTS", base] if workspace else [base / "INPUT", base / "APK", base / "APKS", base]
    candidates = {}
    excluded = {".git", ".venv", "docs", "tests", "input", "projects", "output",
                "tools", "backup", "logs", "cache", "__pycache__", "apk", "apks"}
    accepted = {"apk", "zip", "encrypted-zip", "rar", "7z", "tar", "nxc",
                "gradle", "flutter", "android-subproject", "buildozer", "web", "apktool-project"}
    for root in roots:
        if not root.is_dir() or root.is_symlink():
            continue
        for p in sorted(root.iterdir(), key=lambda x: x.name.casefold()):
            if p.is_symlink() or p.name.startswith(".") or p.name.lower() in excluded:
                continue
            if len(candidates) >= 500:
                stop("Too many input candidates; provide a specific path")
            if workspace:
                ok = p.is_dir() and (p / "RECOVERY_MAP.json").is_file() and (p / "PROJECT").is_dir()
            elif p.is_dir():
                # Allow an explicitly placed source folder even if project root
                # is nested. Recovery will require a unique supported root.
                ok = root == base / "INPUT" or core.detect(p) in accepted
            elif p.is_file():
                ok = p.suffix.lower() in (".apk", ".apks", ".xapk", ".apkm", ".aab", ".zip", ".rar", ".7z", ".tar", ".nxc", ".html", ".htm", ".tgz") or (root == base / "INPUT" and core.detect(p) in accepted)
            else:
                ok = False
            if ok:
                candidates[str(p.resolve())] = p.resolve()
    return sorted(candidates.values(), key=lambda p: (p.name.casefold(), str(p).casefold()))

def select_path(value, workspace=False, base=None, output=None):
    token = value.strip().strip('"')
    # Direct explicit paths are accepted, including existing relative folders.
    # For simple names, detect ambiguity across search roots first.
    typed = Path(token).expanduser()
    simple = token and not typed.is_absolute() and "/" not in token and "\\" not in token
    if token and not simple:
        p = core.source(token)
        if workspace and not (p / "RECOVERY_MAP.json").is_file():
            stop("Not a recovery workspace")
        return p
    candidates = candidate_inputs(workspace, base, output)
    def matches(p):
        key = token.casefold()
        return p.name.casefold() == key or (p.is_file() and p.stem.casefold() == key) or (
            workspace and p.name.casefold().startswith(key + "-workspace-"))
    found = [p for p in candidates if simple and matches(p)]
    if simple and typed.exists() and not typed.is_symlink():
        direct = typed.resolve()
        if direct not in found and (not workspace or (direct / "RECOVERY_MAP.json").is_file()):
            found.append(direct)
    if len(found) == 1:
        return core.source(str(found[0]))
    if len(found) > 1:
        stop("Ambiguous name; select number from menu or supply explicit path")
    if token:
        p = core.source(token)
        if workspace and not (p / "RECOVERY_MAP.json").is_file():
            stop("Not a recovery workspace")
        return p
    stop("Select a file or workspace")

def prompt_path(workspace=False):
    candidates = candidate_inputs(workspace)
    if candidates:
        print("\nAVAILABLE WORKSPACES / PROYEK:" if workspace else "\nAVAILABLE INPUT / FILE:")
        for i, p in enumerate(candidates, 1):
            print(f"{i:03d}. {p.name} [{p.parent}]")
    token = input("Number, name or path / Nomor, nama atau lokasi: ").strip()
    if token.isdecimal() and candidates:
        i = int(token)
        if 1 <= i <= len(candidates):
            return candidates[i-1]
        stop("Selection out of range")
    return select_path(token, workspace)

def main():
    parser = argparse.ArgumentParser(description="NexCore 3 reversible workspace")
    parser.add_argument("command", nargs="?", choices=["recover", "rebuild", "baseline", "doctor", "self-test", "legacy", "audit", "fork", "create", "backup", "new-key", "inspect-format", "metadata"])
    parser.add_argument("path", nargs="?")
    parser.add_argument("--format",choices=decoder.FORMATS,default="auto",help="Explicit standalone format inspection")
    parser.add_argument("--trusted", action="store_true")
    parser.add_argument("--signing", choices=["auto", "original", "debug", "test", "custom", "unsigned", "dual"])
    parser.add_argument("--keystore")
    parser.add_argument("--target-package")
    parser.add_argument("--strict-security", action="store_true", help="Optional: stop on critical indicators, incomplete scan or non-comparable APK baseline; default Report Only")
    parser.add_argument("--full-rebuild", action="store_true", help="Disable original DEX reuse")
    parser.add_argument("--alias")
    parser.add_argument("--signing-env", action="store_true", help="Use explicitly provided NEXCORE_KS_PASS and NEXCORE_KEY_PASS; never logged")
    parser.add_argument("--extra-analysis", action="store_true", help="Optional analysis-only adapters for compiled assets")
    parser.add_argument("--strict-network", action="store_true", help="Stop build on static network changes or absent baseline; never changes auth")
    parser.add_argument("--allow-network-changes", action="store_true", help="Explicitly authorize intended endpoint or INTERNET permission changes; does not disable strict mode or security checks")
    args = parser.parse_args()
    try:
        if args.command == "self-test":
            return 0 if tests() else 1
        if args.command == "doctor":
            core.doctor()
            return 0
        if args.command in ("inspect-format","metadata"):
            p=core.source(args.path or input("Owned standalone file: "))
            decoder.save_report(p,args.format,metadata=args.command=="metadata")
            return 0
        if args.command == "legacy":
            return subprocess.call([os.sys.executable, str(Path(__file__).with_name("NexCore.py"))])
        if args.command in ("audit", "fork", "create", "backup", "new-key"):
            core.trusted(args.trusted)
            if args.command == "audit":
                p = core.source(args.path or input("APK or project path: "))
                out = core.new_output(p.stem + "-audit", p)
                audit.write(out, "SECURITY_AUDIT", audit.project(p) if p.is_dir() else audit.apk(p))
            elif args.command == "fork":
                out = product.fork_workspace(select_path(args.path, True) if args.path else prompt_path(True), args.target_package or input("New package: "))
            elif args.command == "create":
                out = product.create_web(args.target_package or input("New package: "))
            elif args.command == "backup":
                out = product.backup(select_path(args.path, True) if args.path else prompt_path(True))
            else:
                out = product.generate_key(args.alias or input("Alias: "), input("Certificate DN (e.g. CN=My Studio,C=ID): "))
            print("OUTPUT:", out)
            return 0
        if args.command:
            p = select_path(args.path, args.command != "recover") if args.path else prompt_path(args.command != "recover")
            if args.command == "baseline":
                args.baseline = True
                args.signing = args.signing or "unsigned"
            (recover if args.command == "recover" else build)(p, args)
            return 0
        while True:
            print("\nNEXCORE " + VERSION + " | UNIVERSAL REVERSIBLE ENGINE")
            print("01. Full Auto Smart Recovery + Report Only Audit / Bongkar")
            print("02. Full Auto Rebuild + Report Only Audit / Build ulang")
            print("03. Product fork / Salin produk independen")
            print("04. Create offline web app / Buat source baru")
            print("05. Security audit / Audit lokal")
            print("06. Baseline rebuild / Uji sebelum edit")
            print("07. Backup workspace / Cadangkan proyek")
            print("08. Generate signing key / Buat TTD")
            print("09. Advanced tools / 60 fitur lama")
            print("10. Doctor / Cek alat")
            print("11. Self-test / Uji sistem")
            print("12. Smart format inspector / Cek format data")
            print("13. Kotlin metadata / Baca deklarasi")
            print("00. Exit / Keluar")
            choice = input("Select / Pilih: ").strip().zfill(2)
            try:
                if choice == "00":
                    return 0
                if choice in ("01", "02", "06"):
                    p = prompt_path(choice != "01")
                    args.baseline = choice == "06"
                    if args.baseline:
                        args.signing = "unsigned"
                    try:
                        (recover if choice == "01" else build)(p, args)
                    finally:
                        args.signing = None
                        args.baseline = False
                elif choice in ("03", "04", "05", "07", "08"):
                    core.trusted(args.trusted)
                    if choice == "03":
                        print("OUTPUT:", product.fork_workspace(prompt_path(True), input("New package: ")))
                    elif choice == "04":
                        print("SOURCE:", product.create_web(input("New package: ")))
                    elif choice == "05":
                        p = core.source(input("APK or project path: "))
                        out = core.new_output(p.stem + "-audit", p)
                        audit.write(out, "SECURITY_AUDIT", audit.project(p) if p.is_dir() else audit.apk(p))
                        print("OUTPUT:", out)
                    elif choice == "07":
                        print("BACKUP:", product.backup(prompt_path(True)))
                    else:
                        print("KEYSTORE:", product.generate_key(input("Alias: "), input("Certificate DN: ")))
                elif choice == "09":
                    subprocess.call([os.sys.executable, str(Path(__file__).with_name("NexCore.py"))])
                elif choice == "10":
                    core.doctor()
                elif choice == "11":
                    tests()
                elif choice in ("12","13"):
                    p=core.source(input("Owned standalone file / File milik sendiri: "))
                    mode="auto" if choice=="13" else input("Format ("+", ".join(decoder.FORMATS)+") [auto]: ").strip().lower() or "auto"
                    if mode not in decoder.FORMATS:
                        stop("Unsupported decoder format")
                    decoder.save_report(p,mode,metadata=choice=="13")
            except (core.NexError, OSError, ValueError, subprocess.CalledProcessError) as exc:
                print("[FAILED]", type(exc).__name__, str(exc))
    except (core.NexError, OSError, ValueError, subprocess.CalledProcessError) as exc:
        print("[FAILED]", type(exc).__name__, str(exc))
        return 1
    except (KeyboardInterrupt, EOFError):
        return 130

if __name__ == "__main__":
    raise SystemExit(main())
