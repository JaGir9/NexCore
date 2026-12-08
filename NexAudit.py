"""Bounded, local, defensive static audit for authorized applications.
Never exports credential values, token payloads, source snippets or byte offsets.
No requests, credential validation, payment bypass or authentication changes.
"""
import io
import json
import re
import zipfile
from pathlib import Path
import NexCore as core

MAX_ENTRY = 16 * 1024 * 1024
MAX_TOTAL = 256 * 1024 * 1024
MAX_ENTRIES = 50000
MAX_DEPTH = 2
KEY_SUFFIXES = {".jks", ".keystore", ".p12", ".pfx", ".key"}
TEXT_SUFFIXES = {".xml", ".json", ".yaml", ".yml", ".properties", ".ini", ".conf",
                 ".txt", ".env", ".gradle", ".kts", ".java", ".kt", ".smali",
                 ".js", ".ts", ".py", ".html", ".dart", ".plist"}
# Indicators only. No value capture, JWT decoding, or active validation.
RULES = {
    "PRIVATE_KEY_MATERIAL": re.compile(rb"-----BEGIN (?:ENCRYPTED |RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    "CREDENTIAL_CONFIGURATION": re.compile(rb"(?i)\b(?:password|passwd|api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|secret[_-]?key)\b[\"']?\s*[:=]\s*[\"'][^\"'\r\n]{4,}"),
    "TOKEN_LIKE_MATERIAL": re.compile(rb"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    "PUBLIC_CERTIFICATE": re.compile(rb"-----BEGIN CERTIFICATE-----"),
    "PAYMENT_REVIEW": re.compile(rb"(?i)(?:com[./]android[./]billingclient|BillingClient|PurchaseToken|inAppPurchase|purchase[ _-]?verification)"),
    "DEBUG_CONFIGURATION": re.compile(rb'android:debuggable\s*=\s*"true"'),
    "CLEARTEXT_CONFIGURATION": re.compile(rb'android:usesCleartextTraffic\s*=\s*"true"'),
}
LEVEL = {"PRIVATE_KEY_MATERIAL": "CRITICAL", "KEYSTORE_FILE": "CRITICAL",
         "CREDENTIAL_CONFIGURATION": "HIGH", "TOKEN_LIKE_MATERIAL": "HIGH",
         "PAYMENT_REVIEW": "REVIEW", "DEBUG_CONFIGURATION": "REVIEW",
         "CLEARTEXT_CONFIGURATION": "REVIEW", "PUBLIC_CERTIFICATE": "PUBLIC"}

def fresh():
    return {"schema": 1, "findings": [], "coverage": {"entries": 0, "bytes": 0,
            "skipped": 0, "nested": 0, "limited": False}, "runtime": "NOT_TESTED"}

def inspect(result, path, data):
    name = Path(path.split("::")[-1])
    kinds = set()
    if name.suffix.lower() in KEY_SUFFIXES or data.startswith(b"\xfe\xed\xfe\xed"):
        kinds.add("KEYSTORE_FILE")
    for key, rule in RULES.items():
        if rule.search(data):
            kinds.add(key)
    for kind in sorted(kinds):
        # Never reveal a value or a credential-bearing filename for token or
        # credential matches. Location is a coarse file category for remediation.
        location = path if kind in {"KEYSTORE_FILE", "PRIVATE_KEY_MATERIAL",
                  "PUBLIC_CERTIFICATE", "DEBUG_CONFIGURATION", "CLEARTEXT_CONFIGURATION"} else (
                  "compiled-code" if name.suffix.lower() in {".dex", ".so", ".smali", ".java", ".kt"}
                  else "packaged-configuration-or-asset")
        # Private key markers are reported by category; no secret extraction.
        if kind in {"KEYSTORE_FILE", "PRIVATE_KEY_MATERIAL"}:
            location = "packaged-key-material" if name.suffix.lower() in KEY_SUFFIXES else "packaged-file"
        result["findings"].append({"category": kind, "severity": LEVEL[kind], "location": location})

def room(result, size):
    c = result["coverage"]
    if c["entries"] >= MAX_ENTRIES or size > MAX_ENTRY or c["bytes"] + size > MAX_TOTAL:
        c["skipped"] += 1
        c["limited"] = True
        return False
    c["entries"] += 1
    c["bytes"] += size
    return True

def scan_zip(result, archive, prefix="", depth=0):
    seen = set()
    for item in archive.infolist():
        if item.is_dir():
            continue
        name = item.filename
        try:
            core.safe_name(name)
        except core.NexError:
            result["coverage"]["skipped"] += 1
            result["coverage"]["limited"] = True
            continue
        if name in seen or item.flag_bits & 1:
            result["coverage"]["skipped"] += 1
            result["coverage"]["limited"] = True
            continue
        seen.add(name)
        if not room(result, item.file_size):
            continue
        try:
            with archive.open(item) as stream:
                data = stream.read(MAX_ENTRY + 1)
            if len(data) != item.file_size or len(data) > MAX_ENTRY:
                raise ValueError("size mismatch")
        except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, NotImplementedError):
            result["coverage"]["skipped"] += 1
            result["coverage"]["limited"] = True
            continue
        rel = prefix + name
        inspect(result, rel, data)
        if data.startswith(b"PK\x03\x04"):
            if depth >= MAX_DEPTH:
                result["coverage"]["limited"] = True
                result["coverage"]["skipped"] += 1
            else:
                try:
                    with zipfile.ZipFile(io.BytesIO(data)) as sub:
                        result["coverage"]["nested"] += 1
                        scan_zip(result, sub, rel + "::", depth + 1)
                except (OSError, zipfile.BadZipFile):
                    result["coverage"]["limited"] = True
                    result["coverage"]["skipped"] += 1

def finish(result):
    result["findings"].sort(key=lambda x: (x["category"], x["location"]))
    result["limitations"] = ["Static indicators only; no token or password values stored.",
        "Encoded, encrypted, dynamic and runtime/server-only data can be missed.",
        "Payment indicators do not establish an exploitable vulnerability; use official sandbox tests.",
        "No result proves the absence of sensitive information."]
    return result

def apk(path):
    result = fresh()
    with zipfile.ZipFile(path) as archive:
        scan_zip(result, archive)
    return finish(result)

def project(root, decoded=()):
    result = fresh()
    for p, _ in core.entries(root):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if any(x in {".git", ".venv", ".gradle", "build", "node_modules"} for x in Path(rel).parts):
            result["coverage"]["skipped"] += 1
            result["coverage"]["limited"] = True
            continue
        if room(result, p.stat().st_size):
            inspect(result, rel, p.read_bytes())
    for rel, data in decoded:
        if data is None:
            result["coverage"]["limited"] = True
            result["coverage"]["skipped"] += 1
        elif room(result, len(data)):
            inspect(result, rel, data)
    return finish(result)

def counts(data):
    result = {}
    for finding in data["findings"]:
        key = finding["category"]
        result[key] = result.get(key, 0) + 1
    return result

def compare(before, after):
    a = counts(after)
    if not before:
        return {"status": "NO_COMPARABLE_BASELINE", "after": a, "runtime": "NOT_TESTED"}
    b = counts(before)
    changes = []
    for key in sorted(set(a) | set(b)):
        old, new = b.get(key, 0), a.get(key, 0)
        status = "INCREASED" if new > old else "DECREASED" if new < old else "SAME_COUNT"
        if new < old and (before["coverage"]["limited"] or after["coverage"]["limited"]):
            status = "UNVERIFIED_DECREASE"
        changes.append({"category": key, "before": old, "after": new, "status": status})
    return {"status": "STATIC_COMPARISON_ONLY", "changes": changes,
            "new_critical_indicators": any(x["status"] == "INCREASED" and LEVEL[x["category"]] == "CRITICAL" for x in changes),
            "coverage_before": before["coverage"], "coverage_after": after["coverage"],
            "runtime": "NOT_TESTED", "note": "Same count is not proof of identical values; no credentials are retained."}

def write(folder, name, report):
    folder.mkdir(parents=True, exist_ok=True)
    text = json.dumps(report, indent=2, ensure_ascii=True, sort_keys=True) + "\n"
    (folder / (name + ".json")).write_text(text, encoding="utf-8")
    (folder / (name + ".txt")).write_text("NEXCORE DEFENSIVE SECURITY AUDIT / AUDIT KEAMANAN LOKAL\n" + text, encoding="utf-8")
