"""Local static network audit. No sockets, requests, DNS, or authentication changes.

Indicators are not proof of reachability or offline behavior. Reports never
include URL paths, queries, headers, credentials, request bodies or source text.
"""
from __future__ import annotations
import hashlib
import ipaddress
import json
import re
import subprocess
import urllib.parse
import zipfile
from pathlib import Path
import NexCore as core

VERSION = 1
MAX_FILE = 4 * 1024 * 1024
MAX_BYTES = 128 * 1024 * 1024
MAX_RECORDS = 10000
MAX_MATCHES = 1000
TEXT_EXT = {".java", ".kt", ".kts", ".smali", ".py", ".js", ".ts", ".dart",
            ".cs", ".c", ".cpp", ".h", ".xml", ".json", ".yaml", ".yml",
            ".ini", ".properties", ".gradle", ".html", ".htm", ".conf",
            ".toml", ".plist", ".txt", ".env"}
IGNORE_DIRS = {".git", ".gradle", ".venv", "node_modules", "build", ".idea"}
URL = re.compile(r"""(?i)\b(?:https?|wss?|mqtts?|ftps?)://[^\s"'<>\\\x00-\x20]{1,2048}""")
# Schema declarations and tool documentation are not server evidence.
SCHEMA_HOSTS = {"schemas.android.com", "www.w3.org", "www.w3.org.", "schemas.microsoft.com",
                "xml.org", "www.xml.org", "json-schema.org", "schema.org", "www.schema.org"}
PATTERNS = {
    "internet_permission": r"android\.permission\.INTERNET",
    "network_state_permission": r"android\.permission\.ACCESS_NETWORK_STATE",
    "http_client": r"(?i)\b(?:OkHttpClient|HttpURLConnection|HttpsURLConnection|Retrofit|URLSession|XMLHttpRequest|HttpClient|requests\.(?:get|post|put|request)|fetch\s*\()",
    "socket_client": r"(?i)\b(?:WebSocket|SocketChannel|java[./]net[./]Socket|socket\.connect|MQTT|grpc)\b",
    "http_method": r"(?i)(?:@(?:GET|POST|PUT|DELETE|PATCH)\s*\(|\.requestMethod\s*=|\.setRequestMethod\s*\(|\b(?:GET|POST|PUT|PATCH|DELETE)\b\s*['\"])",
    "request_body": r"(?i)\b(?:RequestBody|FormBody|MultipartBody|JSONObject|application/json|multipart/form-data|application/x-www-form-urlencoded|setDoOutput|requestBody)\b",
    "auth": r"(?i)\b(?:Authorization|Bearer|OAuth|api[_-]?key|access[_-]?token|client[_-]?secret|refresh[_-]?token)\b",
    "firebase": r"(?i)\b(?:firebase|google-services\.json|firebaseio\.com|firebasedatabase\.app)\b",
    "integrity": r"(?i)\b(?:PlayIntegrity|IntegrityManager|IntegrityToken|SafetyNet|certificateFingerprint|signingCertificateHistory|GET_SIGNING_CERTIFICATES|checkSignatures)\b",
    "tls_policy": r"(?i)(?:CertificatePinner|TrustManager|HostnameVerifier|networkSecurityConfig|pin-set|trust-anchors|usesCleartextTraffic|KeyStore)",
}
PATTERNS = {k: re.compile(v) for k, v in PATTERNS.items()}
NETWORK_MARKERS = {"internet_permission", "network_state_permission", "http_client",
                   "socket_client", "firebase", "tls_policy", "integrity"}
CONTROL_NAMES = {"androidmanifest.xml", "google-services.json", "network_security_config.xml",
                 "network-security-config.xml", "firebase_options.dart"}
SECRET_NAMES = {"key.properties", "keystore.properties", "local.properties",
                "gradle.properties", ".npmrc", ".pypirc"}
SECRET_EXT = {".jks", ".keystore", ".p12", ".pfx", ".pem", ".key"}

def digest(data):
    return hashlib.sha256(data).hexdigest()

def control(rel):
    n = Path(rel).name.lower()
    return n in CONTROL_NAMES or ("network" in n and "security" in n and n.endswith(".xml"))

def private(rel):
    p = Path(rel)
    return p.name.lower().startswith(".env") or p.name.lower() in SECRET_NAMES or p.suffix.lower() in SECRET_EXT

def indicators(data):
    """Return only host, scheme, count and evidence categories; never URL paths."""
    text = data.decode("utf-8", errors="replace")
    signals = sorted(k for k, pattern in PATTERNS.items() if pattern.search(text))
    endpoints = set()
    limited = False
    for index, match in enumerate(URL.finditer(text)):
        if index >= MAX_MATCHES:
            limited = True
            break
        value = match.group(0).rstrip("),.;]}")
        try:
            u = urllib.parse.urlsplit(value)
            host = (u.hostname or "").lower().rstrip(".")
            # Allow IP literals or syntactically plausible DNS names. Never report
            # userinfo or query data. Hosts themselves may be sensitive; local only.
            try:
                ipaddress.ip_address(host)
            except ValueError:
                if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", host):
                    continue
                if any(not part or len(part) > 63 for part in host.split(".")):
                    continue
            if host in SCHEMA_HOSTS:
                continue
            # A URL may contain credentials even in the hostname. Reports keep a
            # fingerprint of the literal, never its raw path/query/userinfo.
            endpoints.add((u.scheme.lower(), host, digest(value.encode("utf-8"))))
        except (ValueError, UnicodeError):
            continue
    return signals, sorted(endpoints), limited

def snapshot(project, decoded_iter=()):
    """Scan buildable source and mapped decoded data, not analysis-only output."""
    report = {"version": VERSION, "files": {}, "coverage": {"scanned": 0, "skipped": 0,
                "bytes": 0, "limited": False}, "mode": "UNKNOWN"}
    records = report["files"]
    coverage = report["coverage"]
    def add(rel, data, protected=False):
        coverage["scanned"] += 1
        coverage["bytes"] += len(data)
        if protected:
            signals, urls, limited = ["configuration_file"], [], False
        else:
            signals, urls, limited = indicators(data)
            if control(rel):
                signals = sorted(set(signals) | {"configuration_file"})
        if limited:
            coverage["limited"] = True
        if signals or urls:
            if len(records) >= MAX_RECORDS:
                coverage["limited"] = True
                return
            records[rel] = {"sha256": digest(data), "signals": signals,
                            "endpoints": [list(x) for x in urls]}
    for p, _ in core.entries(project):
        if not p.is_file():
            continue
        rel = p.relative_to(project).as_posix()
        if any(x in IGNORE_DIRS for x in Path(rel).parts):
            continue
        if private(rel):
            # Do not scan or hash passwords/private keys into network reports.
            coverage["skipped"] += 1
            continue
        if p.suffix.lower() not in TEXT_EXT and not control(rel):
            coverage["skipped"] += 1
            continue
        size = p.stat().st_size
        if size > MAX_FILE or coverage["bytes"] + size > MAX_BYTES:
            coverage["skipped"] += 1
            coverage["limited"] = True
            continue
        add(rel, p.read_bytes())
    for rel, data in decoded_iter:
        if data is None:
            coverage["skipped"] += 1
            coverage["limited"] = True
            continue
        if private(rel.split("::", 1)[-1]):
            coverage["skipped"] += 1
            continue
        if len(data) > MAX_FILE or coverage["bytes"] + len(data) > MAX_BYTES:
            coverage["skipped"] += 1
            coverage["limited"] = True
            continue
        add(rel, data)
    markers = {signal for record in records.values() for signal in record["signals"]}
    hosts = {tuple(endpoint[:2]) for record in records.values() for endpoint in record["endpoints"]}
    report["mode"] = "NETWORK_INDICATORS_FOUND" if hosts or markers & NETWORK_MARKERS else "NO_NETWORK_INDICATORS_FOUND"
    report["hosts"] = [list(h) for h in sorted(hosts)]
    report["indicators"] = sorted(markers)
    return report

def compare(before, after):
    if not before or before.get("version") != VERSION:
        return {"status": "NO_BASELINE", "review": True}
    b, a = before["files"], after["files"]
    def endpoint_set(records):
        return {tuple(endpoint) for meta in records.values() for endpoint in meta["endpoints"]}
    old_urls, new_urls = endpoint_set(b), endpoint_set(a)
    added, removed = sorted(a.keys()-b.keys()), sorted(b.keys()-a.keys())
    changed = sorted(k for k in a.keys() & b.keys() if a[k]["sha256"] != b[k]["sha256"])
    old_signals, new_signals = set(before["indicators"]), set(after["indicators"])
    # Any changed file with network indicators is review-worthy even if the
    # endpoint text is unchanged: payload/auth logic may have changed.
    relevant = lambda record: bool(record["endpoints"] or set(record["signals"]) & (NETWORK_MARKERS | {"http_method", "request_body", "auth", "configuration_file"}))
    relevant_changes = sorted(k for k in set(added+removed+changed)
                              if (k in b and relevant(b[k])) or (k in a and relevant(a[k])))
    review = bool(relevant_changes or old_urls != new_urls or old_signals != new_signals or
                  before["coverage"]["limited"] or after["coverage"]["limited"])
    return {"status": "REVIEW_REQUIRED" if review else "NO_DETECTED_CHANGES",
            "review": review, "mode_before": before["mode"], "mode_after": after["mode"],
            "added_files": added, "removed_files": removed, "modified_files": changed,
            "network_related_changed_files": relevant_changes,
            "added_hosts": [list(x) for x in sorted(set(map(tuple, after["hosts"]))-set(map(tuple, before["hosts"])))],
            "removed_hosts": [list(x) for x in sorted(set(map(tuple, before["hosts"]))-set(map(tuple, after["hosts"])))],
            "endpoint_literal_changes": {"added": len(new_urls-old_urls), "removed": len(old_urls-new_urls)},
            "added_indicators": sorted(new_signals-old_signals), "removed_indicators": sorted(old_signals-new_signals),
            "runtime_test": "NOT_RUN"}

def apk_snapshot(apk):
    """Actual compiled manifest permission evidence. No device/network interaction."""
    cmd = [core.tool("aapt2"), "dump", "permissions", str(apk)]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=True)
    perms = sorted(set(re.findall(r"(?:uses-permission(?:-sdk-\d+)?):\s+name='([^']+)'", proc.stdout)))
    # aapt2 versions may use uses-permission: android.permission.X without name=.
    perms = sorted(set(perms) | set(re.findall(r"(?m)^\s*uses-permission:\s+(android\.permission\.[A-Z0-9_]+)", proc.stdout)))
    with zipfile.ZipFile(apk) as z:
        names = z.namelist()
        abis = sorted({x.split("/")[1] for x in names if x.startswith("lib/") and x.endswith(".so") and len(x.split("/")) > 2})
    return {"permissions": perms, "internet": "android.permission.INTERNET" in perms,
            "abis": abis, "dex_count": sum(bool(re.fullmatch(r"classes\d*\.dex", n)) for n in names)}

def verify_assets(apk, stage, snapshot):
    """For Apktool projects, ensure each detected network asset's staged bytes
    match the packaged entry; decoded records refer to the encoded originals.
    This does not validate dynamic requests or compiled Java/Smali behavior.
    """
    paths = {rel.split("::", 1)[-1] for rel in snapshot["files"]}
    paths = sorted(rel for rel in paths if rel.startswith("assets/"))
    mismatch, checked = [], []
    with zipfile.ZipFile(apk) as z:
        for rel in paths:
            parts = core.safe_name(rel)
            p = stage.joinpath(*parts)
            if not p.is_file() or p.is_symlink() or stage.resolve() not in p.resolve().parents:
                mismatch.append(rel)
                continue
            try:
                with z.open(rel) as f:
                    h = hashlib.sha256()
                    for chunk in iter(lambda: f.read(1024*1024), b""):
                        h.update(chunk)
            except KeyError:
                mismatch.append(rel)
                continue
            if h.hexdigest() != core.digest(p):
                mismatch.append(rel)
            else:
                checked.append(rel)
    return {"checked": checked, "mismatch": mismatch}

def write_snapshot(folder, data):
    (folder / "NETWORK_BASELINE.json").write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    lines = ["NEXCORE NETWORK AUDIT / ANALISIS JARINGAN", "Static indicators only; no traffic sent.",
             "Mode: " + data["mode"], "Coverage: " + json.dumps(data["coverage"]),
             "Hosts (local, may include non-runtime references):"]
    lines += [scheme + "://" + host for scheme, host in data["hosts"]]
    lines += ["Indicators: " + ", ".join(data["indicators"]),
              "No raw URLs, query strings, credentials or payloads are recorded.",
              "No indicators does NOT establish that the application is offline.",
              "Runtime behavior and server acceptance remain untested."]
    (folder / "SERVER_INFO.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

def write_compare(folder, delta):
    (folder / "NETWORK_COMPARISON.json").write_text(json.dumps(delta, indent=2, sort_keys=True), encoding="utf-8")
    lines = ["NEXCORE NETWORK COMPARISON / PERBANDINGAN JARINGAN", "Status: " + delta["status"],
             "Static analysis only. No HTTP requests or DNS lookups performed.",
             "Network configuration and authentication are not rewritten.",
             "Runtime test: NOT RUN",
             "No detected changes does not prove identical payloads or server acceptance."]
    lines += [key + ": " + json.dumps(value) for key, value in delta.items() if key != "status"]
    (folder / "SERVER_COMPARISON.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

def signing_report(folder, original, outputs, mode):
    signed = {name: fingerprints for name, fingerprints in outputs.items() if fingerprints}
    result = {"signing_mode": mode, "original_fingerprint_available": bool(original),
              "outputs": {name: ("UNSIGNED_OR_UNVERIFIED" if not certs else
                       "MATCH" if original and sorted(certs) == sorted(original) else
                       "DIFFERENT" if original else "NO_REFERENCE") for name, certs in outputs.items()},
              "server_acceptance": "NOT_TESTED",
              "guidance": "A different certificate may be rejected. Use authorized test credentials and owner-approved certificate registration; do not bypass integrity or authentication."}
    (folder / "SIGNATURE_COMPATIBILITY.txt").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
