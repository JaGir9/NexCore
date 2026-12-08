"""Bounded, local, defensive static audit for authorized applications.
Never exports credential values, token payloads, source snippets or byte offsets.
No requests, credential validation, payment bypass or authentication changes.
"""
import io
import json
import re
import zipfile
import subprocess
import xml.etree.ElementTree as ET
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
    "ADVERTISING_REVIEW": re.compile(rb"(?i)(?:com[./]google[./]android[./]gms[./]ads|MobileAds|RewardedAd)"),
    "PRIVACY_REVIEW": re.compile(rb"(?i)(?:android\.permission\.(?:ACCESS_FINE_LOCATION|READ_CONTACTS|RECORD_AUDIO|CAMERA)|AdvertisingIdClient)"),
    "AUTHENTICATION_REVIEW": re.compile(rb"(?i)(?:OAuth|OpenIDConnect|BiometricPrompt|CredentialManager)"),
    "CRYPTOGRAPHY_REVIEW": re.compile(rb"(?i)(?:javax[./]crypto|AndroidKeyStore|KeyGenParameterSpec)"),
    "PAYMENT_REVIEW": re.compile(rb"(?i)(?:com[./]android[./]billingclient|BillingClient|PurchaseToken|inAppPurchase|purchase[ _-]?verification)"),
    "DEBUG_CONFIGURATION": re.compile(rb'android:debuggable\s*=\s*"true"'),
    "CLEARTEXT_CONFIGURATION": re.compile(rb'android:usesCleartextTraffic\s*=\s*"true"'),
}
LEVEL = {"PRIVATE_KEY_MATERIAL": "CRITICAL", "KEYSTORE_FILE": "CRITICAL",
         "CREDENTIAL_CONFIGURATION": "HIGH", "TOKEN_LIKE_MATERIAL": "HIGH",
         "PAYMENT_REVIEW": "REVIEW", "DEBUG_CONFIGURATION": "REVIEW",
         "CLEARTEXT_CONFIGURATION": "REVIEW", "PUBLIC_CERTIFICATE": "PUBLIC",
         "ADVERTISING_REVIEW": "REVIEW", "PRIVACY_REVIEW": "REVIEW",
         "AUTHENTICATION_REVIEW": "REVIEW", "CRYPTOGRAPHY_REVIEW": "REVIEW",
         "BACKUP_CONFIGURATION": "REVIEW", "EXPORTED_COMPONENT_REVIEW": "REVIEW"}

def fresh():
    return {"schema": 2, "findings": [], "coverage": {"entries": 0, "bytes": 0,
            "skipped": 0, "nested": 0, "limited": False, "reasons": {}}, "runtime": "NOT_TESTED"}

# Public platform configuration can be mapped to its standard manifest file.
# Credential/token/payment indicators remain aggregated; no value, path,
# line, offset, snippet, token decoding or live validation is exported.
REMEDIATION = {
    "PRIVATE_KEY_MATERIAL": "Treat suspected key exposure as compromised; rotate using the authorized key-management process.",
    "KEYSTORE_FILE": "Review release packaging; keep signing material outside distributed APKs and Git.",
    "CREDENTIAL_CONFIGURATION": "Review trusted source and remove embedded credentials; rotate exposed credentials.",
    "TOKEN_LIKE_MATERIAL": "Review token storage and expiration; revoke exposed sessions through the official service.",
    "PUBLIC_CERTIFICATE": "Public certificate is not a private key; verify intended certificate.",
    "PAYMENT_REVIEW": "Review server-side purchase verification and entitlement handling using the provider's official sandbox.",
    "ADVERTISING_REVIEW": "Review SDK privacy, consent and reward integrity in an authorized test environment.",
    "PRIVACY_REVIEW": "Review purpose, minimization, consent and retention of personal information.",
    "AUTHENTICATION_REVIEW": "Review server-side authentication and authorization in a controlled environment.",
    "CRYPTOGRAPHY_REVIEW": "Review cryptographic design, key storage and supported algorithms.",
    "DEBUG_CONFIGURATION": "Review release build flags; production builds normally disable debuggable.",
    "CLEARTEXT_CONFIGURATION": "Review transport security policy and use authenticated encrypted transport where required.",
    "BACKUP_CONFIGURATION": "Review backup rules and exclude sensitive application data as appropriate.",
    "EXPORTED_COMPONENT_REVIEW": "Review whether explicitly exported components require access controls.",
}
def skip(result, reason):
    c = result["coverage"]
    c["skipped"] += 1
    c["limited"] = True
    c["reasons"][reason] = c["reasons"].get(reason, 0) + 1

def add(result, category, location):
    result["findings"].append({"category": category, "severity": LEVEL[category],
        "location": location, "recommendation": REMEDIATION[category]})

def inspect(result, path, data):
    name = Path(path.split("::")[-1])
    kinds = set()
    if name.suffix.lower() in KEY_SUFFIXES or data.startswith(b"\xfe\xed\xfe\xed"):
        kinds.add("KEYSTORE_FILE")
    for key, rule in RULES.items():
        if key in {"DEBUG_CONFIGURATION", "CLEARTEXT_CONFIGURATION"}:
            continue
        if rule.search(data):
            kinds.add(key)
    for kind in sorted(kinds):
        location = ("compiled-or-source-code" if name.suffix.lower() in
                    {".dex", ".so", ".smali", ".java", ".kt"} else "packaged-configuration-or-asset")
        if kind in {"KEYSTORE_FILE", "PRIVATE_KEY_MATERIAL"}:
            location = "packaged-key-material"
        add(result, kind, location)

ANDROID = "{http://schemas.android.com/apk/res/android}"
PLATFORM_ATTRIBUTES = {"debuggable": "DEBUG_CONFIGURATION",
                       "usesCleartextTraffic": "CLEARTEXT_CONFIGURATION",
                       "allowBackup": "BACKUP_CONFIGURATION"}

def inspect_manifest_xml(result, data, location):
    try:
        root = ET.fromstring(data)
    except (ET.ParseError, ValueError):
        skip(result, "MANIFEST_PARSE_UNVERIFIED")
        return
    if root.tag != "manifest":
        skip(result, "MANIFEST_PARSE_UNVERIFIED")
        return
    app = root.find("application")
    if app is None:
        skip(result, "MANIFEST_APPLICATION_UNVERIFIED")
        return
    for key, category in PLATFORM_ATTRIBUTES.items():
        value = app.get(ANDROID + key)
        if value == "true":
            add(result, category, location)
        elif value is not None and value != "false":
            skip(result, "MANIFEST_FLAG_UNRESOLVED")
    for child in app:
        if child.tag in {"activity", "activity-alias", "service", "receiver", "provider"}:
            if child.get(ANDROID + "exported") == "true":
                add(result, "EXPORTED_COMPONENT_REVIEW", location)
    result["manifest"] = {"status": "EXPLICIT_FLAGS_REVIEWED", "location": location,
        "note": "Defaults, resource references and effective permissions require further review."}

def inspect_compiled_manifest(result, path):
    # aapt2 output is consumed locally, never persisted. Only fixed boolean
    # attribute names are parsed, not component identifiers or arbitrary values.
    try:
        with zipfile.ZipFile(path) as archive:
            entry = archive.getinfo("AndroidManifest.xml")
            if entry.file_size > MAX_ENTRY or entry.flag_bits & 1:
                skip(result, "MANIFEST_LIMIT_OR_ENCRYPTED")
                return
            raw = archive.read(entry)
        if raw.lstrip().startswith(b"<"):
            inspect_manifest_xml(result, raw, "AndroidManifest.xml")
            return
        p = subprocess.run([core.tool("aapt2"), "dump", "xmltree", "--file",
                            "AndroidManifest.xml", str(path)], capture_output=True,
                            text=True, encoding="utf-8", errors="replace", check=True, timeout=30)
        text = p.stdout
        if not re.search(r"(?m)^\s*E: application(?:\s|$)", text):
            skip(result, "MANIFEST_TOOL_UNVERIFIED")
            return
        for key, category in PLATFORM_ATTRIBUTES.items():
            if re.search(r"(?m)^\s*A: android:" + key + r"(?:\([^)]+\))?\s*=\s*(?:\(type 0x12\))?(?:0xffffffff|0x1|true)(?:\s|$)", text):
                add(result, category, "AndroidManifest.xml")
        if re.search(r"(?m)^\s*A: android:exported(?:\([^)]+\))?\s*=\s*(?:\(type 0x12\))?(?:0xffffffff|0x1|true)(?:\s|$)", text):
            add(result, "EXPORTED_COMPONENT_REVIEW", "AndroidManifest.xml")
        result["manifest"] = {"status": "COMPILED_EXPLICIT_FLAGS_REVIEWED", "location": "AndroidManifest.xml",
            "note": "Only explicit recognizable flags; defaults, resources and effective permissions not established."}
    except (KeyError, OSError, ValueError, RuntimeError, zipfile.BadZipFile, core.NexError, subprocess.SubprocessError):
        skip(result, "MANIFEST_TOOL_UNVERIFIED")

def room(result, size):
    c = result["coverage"]
    if c["entries"] >= MAX_ENTRIES or size > MAX_ENTRY or c["bytes"] + size > MAX_TOTAL:
        skip(result, "SCAN_BUDGET_LIMIT")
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
            skip(result, "UNSAFE_ARCHIVE_NAME")
            continue
        if name in seen or item.flag_bits & 1:
            skip(result, "DUPLICATE_OR_ENCRYPTED_ENTRY")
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
            skip(result, "ARCHIVE_READ_ERROR")
            continue
        rel = prefix + name
        inspect(result, rel, data)
        if data.startswith(b"PK\x03\x04"):
            if depth >= MAX_DEPTH:
                skip(result, "NESTED_ARCHIVE_LIMIT")
            else:
                try:
                    with zipfile.ZipFile(io.BytesIO(data)) as sub:
                        result["coverage"]["nested"] += 1
                        scan_zip(result, sub, rel + "::", depth + 1)
                except (OSError, zipfile.BadZipFile):
                    skip(result, "NESTED_ARCHIVE_READ_ERROR")

def finish(result):
    result["findings"].sort(key=lambda x: (x["category"], x["location"]))
    # Counts are file-level indicators (not secret count or verified exploits).
    result["summary"] = counts(result)
    result["status"] = ("INCOMPLETE_REVIEW_REQUIRED" if result["coverage"]["limited"] else
                        "INDICATORS_REVIEW_REQUIRED" if any(x["severity"] != "PUBLIC" for x in result["findings"])
                        else "NO_INDICATORS_DETECTED")
    result.setdefault("manifest", {"status": "NOT_REVIEWED"})
    result["limitations"] = [
        "Static indicators only; no secret values, sensitive file paths, token payloads or offsets exported.",
        "Counts represent indicator occurrences per inspected component; not verified credential or vulnerability counts.",
        "Encoded, encrypted, dynamic and runtime/server-only data can be missed.",
        "Payment, SDK, privacy, authentication and crypto markers are review prompts, not proven vulnerabilities.",
        "Use authorized source review and official sandbox tests. No active network requests or credential validation.",
        "No result proves absence of sensitive information; no MASVS certification or dependency CVE database included."]
    return result

def apk(path):
    result = fresh()
    result["scope"] = "APK"
    try:
        with zipfile.ZipFile(path) as archive:
            scan_zip(result, archive)
        inspect_compiled_manifest(result, path)
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, NotImplementedError):
        skip(result, "APK_READ_ERROR")
    return finish(result)

def project(root, decoded=()):
    result = fresh()
    result["scope"] = "WORKSPACE"
    try:
        for p, _ in core.entries(root):
            if not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            if any(x in {".git", ".venv", ".gradle", "build", "node_modules"} for x in Path(rel).parts):
                skip(result, "EXCLUDED_DIRECTORY")
                continue
            try:
                if not room(result, p.stat().st_size):
                    continue
                data = p.read_bytes()
                if len(data) > MAX_ENTRY:
                    skip(result, "FILE_GREW_DURING_SCAN")
                    continue
                inspect(result, rel, data)
                if rel in {"AndroidManifest.xml", "app/src/main/AndroidManifest.xml", "src/main/AndroidManifest.xml"}:
                    inspect_manifest_xml(result, data, rel)
            except (OSError, ValueError):
                skip(result, "WORKSPACE_READ_ERROR")
        for rel, data in decoded:
            if data is None:
                skip(result, "DECODED_CONTENT_UNAVAILABLE")
            elif room(result, len(data)):
                inspect(result, rel, data)
    except (OSError, ValueError, core.NexError):
        skip(result, "WORKSPACE_TRAVERSAL_ERROR")
    return finish(result)

def counts(data):
    result = {}
    for finding in data["findings"]:
        key = finding["category"]
        result[key] = result.get(key, 0) + 1
    return result

def compare(before, after):
    a = counts(after)
    if not before or before.get("schema") != after.get("schema") or before.get("scope") != after.get("scope"):
        return {"status": "NO_COMPARABLE_BASELINE", "after": a, "runtime": "NOT_TESTED",
                "note": "Recover original again for the current audit schema; do not compare different scopes."}
    b = counts(before)
    changes = []
    for key in sorted(set(a) | set(b)):
        old, new = b.get(key, 0), a.get(key, 0)
        status = "INCREASED" if new > old else "DECREASED" if new < old else "SAME_COUNT"
        if new < old and (before["coverage"]["limited"] or after["coverage"]["limited"]):
            status = "UNVERIFIED_DECREASE"
        changes.append({"category": key, "before": old, "after": new, "status": status})
    return {"status": "STATIC_COMPARISON_ONLY", "changes": changes,
            "new_critical_indicators": any(x["status"] == "INCREASED" and LEVEL.get(x["category"]) == "CRITICAL" for x in changes),
            "coverage_before": before["coverage"], "coverage_after": after["coverage"],
            "runtime": "NOT_TESTED", "note": "Same count is not proof of identical values; no credentials are retained."}

def strict_reasons(before, after):
    delta = compare(before, after)
    reasons = []
    if delta["status"] == "NO_COMPARABLE_BASELINE":
        reasons.append("NO_COMPARABLE_BASELINE")
    if after["coverage"]["limited"] or (before and before["coverage"]["limited"]):
        reasons.append("INCOMPLETE_COVERAGE")
    if any(x["severity"] == "CRITICAL" for x in after["findings"]):
        reasons.append("CRITICAL_INDICATORS_REQUIRE_REVIEW")
    return reasons

def write(folder, name, report):
    folder.mkdir(parents=True, exist_ok=True)
    text = json.dumps(report, indent=2, ensure_ascii=True, sort_keys=True) + "\n"
    (folder / (name + ".json")).write_text(text, encoding="utf-8")
    (folder / (name + ".txt")).write_text("NEXCORE DEFENSIVE SECURITY AUDIT / AUDIT KEAMANAN LOKAL\n" + text, encoding="utf-8")
    if "findings" not in report:
        return
    sections = {
        "SUMMARY": {"status": report["status"], "scope": report["scope"], "summary": report["summary"],
                    "runtime": report["runtime"], "limitations": report["limitations"]},
        "CRITICAL": [x for x in report["findings"] if x["severity"] == "CRITICAL"],
        "PLATFORM": [x for x in report["findings"] if x["category"] in
                      set(PLATFORM_ATTRIBUTES.values()) | {"EXPORTED_COMPONENT_REVIEW"}],
        "REVIEW": [x for x in report["findings"] if x["severity"] in {"HIGH", "REVIEW"}],
        "COVERAGE": report["coverage"],
    }
    for section, data in sections.items():
        (folder / (name + "_" + section + ".txt")).write_text(
            "NEXCORE LOCAL AUDIT / " + section + "\n" +
            json.dumps(data, indent=2, ensure_ascii=True, sort_keys=True) + "\n", encoding="utf-8")

def previous(folder, artifact):
    p = folder / "SECURITY_LAST_SUCCESS.json"
    try:
        if p.is_file() and not p.is_symlink() and p.stat().st_size <= MAX_ENTRY:
            data = json.loads(p.read_text(encoding="utf-8"))
            report = data.get(artifact, {}).get("report")
            if isinstance(report, dict) and report.get("schema") == 2 and report.get("scope") == "APK":
                return report
    except (OSError, ValueError, AttributeError, TypeError):
        pass
    return None

def remember(folder, build_id, reports):
    p = folder / "SECURITY_LAST_SUCCESS.json"
    old = {}
    try:
        if p.is_file() and not p.is_symlink() and p.stat().st_size <= MAX_ENTRY:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                old = data
    except (OSError, ValueError):
        pass
    # Keep at most the fixed output variants from the build, not arbitrary history.
    allowed = {"Original_Signed.apk", "Project_Signed.apk", "Debug.apk",
               "Test_Signed.apk", "Custom_Signed.apk", "Release_Unsigned.apk"}
    old = {k: v for k, v in old.items() if k in allowed}
    for name, report in reports.items():
        if name in allowed:
            old[name] = {"build_id": build_id, "report": report}
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=folder,
                                     prefix=".audit-", delete=False) as stream:
        tmp = Path(stream.name)
        try:
            json.dump(old, stream, indent=2, ensure_ascii=True, sort_keys=True)
        except Exception:
            stream.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        tmp.replace(p)
    finally:
        tmp.unlink(missing_ok=True)
