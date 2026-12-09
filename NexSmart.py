"""Safe automatic recovery inventory and metadata declaration summaries.
No credential collection, executable loading, hidden string extraction,
key guessing, or changes to build inputs. All results are report-only.
"""
from __future__ import annotations
from collections import Counter
from pathlib import Path
import json
import os
import re
import zipfile
import NexCore as core
import NexDecode as dec

HEADER_BYTES=4096
MAX_SCAN=50000
MAX_HEADER_TOTAL=64*1024*1024
MAX_JAVA_BYTES=512*1024
MAX_JAVA_TOTAL=64*1024*1024
MAX_JAVA_FILES=10000

def write_report(reports,name,result):
    reports.mkdir(parents=True,exist_ok=True)
    (reports/(name+".json")).write_text(json.dumps(result,indent=2),encoding="utf-8")
    lines=["NEXCORE - "+name,"REPORT ONLY / LOCAL"]
    for key,value in result.items():
        lines.append(key+": "+(json.dumps(value,ensure_ascii=True,sort_keys=True) if isinstance(value,(list,dict)) else str(value)))
    (reports/(name+".txt")).write_text("\n".join(lines)+"\n",encoding="utf-8")

def package_summary(path):
    """Identify containers by central-directory structure, never by extension alone.
    Do not unpack, combine or install split packages. A root manifest is an APK
    candidate, not proof that it is installable or is not a split APK.
    """
    if not path.is_file(): return None
    try:
        with path.open("rb") as f: head=f.read(4)
        if not zipfile.is_zipfile(path):
            if head.startswith(b"PK"):
                return {"kind":"INVALID_ZIP","report_only":True,"note":"ZIP signature present; central directory invalid."}
            return None
        with zipfile.ZipFile(path) as z:
            infos=z.infolist()
            if len(infos)>core.MAX_ENTRIES:
                return {"kind":"ARCHIVE_LIMIT","report_only":True,"note":"Entry limit exceeded."}
            names={i.filename for i in infos}
            apks=sum(1 for i in infos if not i.is_dir() and i.filename.lower().endswith(".apk"))
            obbs=sum(1 for i in infos if not i.is_dir() and i.filename.lower().endswith(".obb"))
            encrypted=sum(1 for i in infos if i.flag_bits&1)
            source_markers=any(Path(n).name in ("settings.gradle","settings.gradle.kts","build.gradle","build.gradle.kts","pubspec.yaml","apktool.yml") for n in names)
            root_manifest="AndroidManifest.xml" in names
            report={"kind":"ZIP_ARCHIVE","report_only":False,"entry_count":len(infos),
                    "apk_entries":apks,"obb_entries":obbs,"encrypted_entries":encrypted,
                    "root_manifest":root_manifest,"payload_exported":False}
            if root_manifest:
                report.update(kind="APK_CANDIDATE",note="APK manifest present; installation/split status not established.")
            elif "BundleConfig.pb" in names and "base/manifest/AndroidManifest.xml" in names:
                report.update(kind="ANDROID_APP_BUNDLE",report_only=True,note="AAB inventory only. Build from authorized source with the project's official Gradle/bundletool workflow.")
            elif apks and ("toc.pb" in names or "manifest.json" in names or "info.json" in names or obbs or (apks>1 and not source_markers)):
                report.update(kind="ANDROID_APK_CONTAINER",report_only=True,note="APK set or multi-part package candidate. No automatic split merging, partial rebuild or signing. Use the owner's original source or official package workflow.")
            elif apks==1 and len([i for i in infos if not i.is_dir()])==1:
                report.update(kind="SINGLE_APK_WRAPPER",note="Single APK archive; existing validated archive recovery may proceed.")
            return report
    except (OSError,ValueError,zipfile.BadZipFile):
        return {"kind":"ARCHIVE_UNREADABLE","report_only":True,"note":"Container inventory unavailable; input retained."}

def header_kind(raw):
    signatures=(
        (b"dex\n","DEX"),(b"cdex","COMPACT_DEX_CANDIDATE"),(b"\xca\xfe\xba\xbe","JVM_OR_MACHO_FAT_CANDIDATE"),
        (b"\x7fELF","ELF"),(b"MZ","PE_CANDIDATE"),(b"\x00asm","WASM"),
        (b"\xfe\xed\xfa\xce","MACHO"),(b"\xce\xfa\xed\xfe","MACHO"),
        (b"\xfe\xed\xfa\xcf","MACHO"),(b"\xcf\xfa\xed\xfe","MACHO"),
        (b"SQLite format 3\0","SQLITE"),(b"PK\x03\x04","ZIP"),(b"PK\x05\x06","ZIP"),
        (b"7z\xbc\xaf\x27\x1c","7Z"),(b"Rar!","RAR"),
        (b"\x1f\x8b","GZIP"),(b"BZh","BZIP2"),(b"\xfd7zXZ\x00","XZ"),
        (b"\x28\xb5\x2f\xfd","ZSTANDARD"),(b"\x04\x22\x4d\x18","LZ4"),
        (b"\xd9\xd9\xf7","CBOR_SELF_DESCRIBED"),(b"\x89PNG\r\n\x1a\n","PNG"),
        (b"\xff\xd8\xff","JPEG"),(b"%PDF-","PDF"),(b"GIF87a","GIF"),(b"GIF89a","GIF"),
        (b"NEXCORE\x01","KNOWN_PROTECTED_ENVELOPE"),(b"Salted__","KNOWN_PROTECTED_ENVELOPE"),
        (b"age-encryption.org/v1","KNOWN_PROTECTED_ENVELOPE"),(b"-----BEGIN PGP MESSAGE-----","KNOWN_PROTECTED_ENVELOPE"))
    for prefix,label in signatures:
        if raw.startswith(prefix): return label
    if raw.startswith((b"\xff\xfe\x00\x00",b"\x00\x00\xfe\xff")): return "UTF32_BOM"
    if raw.startswith((b"\xff\xfe",b"\xfe\xff")): return "UTF16_BOM"
    if raw.startswith(b"\xef\xbb\xbf"): return "UTF8_BOM"
    if raw.startswith(b"RIFF") and raw[8:12]==b"WEBP": return "WEBP"
    return "NO_KNOWN_SIGNATURE"

def iter_regular(root):
    if not root.is_dir() or root.is_symlink(): return
    for parent,dirs,names in os.walk(root,followlinks=False):
        dirs[:]=sorted(d for d in dirs if not (Path(parent)/d).is_symlink())
        for n in sorted(names):
            p=Path(parent)/n
            if not p.is_symlink() and p.is_file():
                yield p

def format_survey(project,mapping):
    counts=Counter(); seen=0; total=0; errors=0; limited=False
    # Inventory already validated by the core engine. This survey reads only
    # a small header, not embedded strings, configuration values or keys.
    for p in iter_regular(project):
        if seen>=MAX_SCAN or total>=MAX_HEADER_TOTAL:
            limited=True; break
        seen+=1
        try:
            with p.open("rb") as f:
                allowance=min(HEADER_BYTES,MAX_HEADER_TOTAL-total)
                raw=f.read(allowance)
            total+=len(raw)
            if allowance<HEADER_BYTES and len(raw)==allowance: limited=True
            counts[header_kind(raw)]+=1
        except OSError: errors+=1
    return {"status":"LIMITED" if limited or errors else "SURVEY_COMPLETE",
            "headers_examined":seen,"header_bytes_read":total,"read_errors":errors,
            "signature_counts":dict(counts),"inventory_files":len(mapping.get("project_inventory",{})),
            "payload_exported":False,"note":"Header candidates only, not full-file validation. Unknown signature does not imply encryption."}

def metadata_survey(root):
    """Inspect Kotlin declaration annotation only, on Java analysis references.
    Aggregate counts, no file paths, class names, arbitrary strings or metadata values.
    """
    seen=0; total=0; skipped=0; errors=0; limited=False
    statuses=Counter(); versions=Counter(); kinds=Counter(); declarations=Counter()
    available=root.is_dir()
    for p in iter_regular(root):
        if p.suffix.lower()!=".java": continue
        if seen>=MAX_JAVA_FILES or total>=MAX_JAVA_TOTAL:
            limited=True; break
        seen+=1
        try:
            size=p.stat().st_size
            if size>MAX_JAVA_BYTES or size>MAX_JAVA_TOTAL-total:
                skipped+=1
                if size>MAX_JAVA_TOTAL-total: limited=True
                continue
            with p.open("rb") as f: raw=f.read(size+1)
            total+=len(raw)
            if len(raw)>size:
                skipped+=1; limited=True; continue
            if b"@Metadata(" not in raw and b"@kotlin.Metadata(" not in raw and not re.search(rb"@(?:kotlin\.)?Metadata\s+\(",raw):
                continue
            try:
                r=dec.kotlin_summary(raw.decode("utf-8"))
            except (ValueError,UnicodeError,RecursionError):
                statuses["UNSUPPORTED_OR_MALFORMED"]+=1; continue
            statuses[r["status"]]+=1
            versions[".".join(map(str,r.get("metadata_version",[])))]+=1
            kinds[r.get("declaration_kind",r.get("metadata_kind","Unknown"))]+=1
            for k in ("constructor_count","function_count","property_count","type_alias_count"):
                if k in r: declarations[k]+=r[k]
        except OSError: errors+=1
    return {"status":"UNAVAILABLE" if not available else "LIMITED" if limited or skipped or errors else "NO_JAVA_FILES" if not seen else "SURVEY_COMPLETE",
            "java_files_examined":seen,"bytes_read":total,"skipped_files":skipped,"read_errors":errors,
            "metadata_status_counts":dict(statuses),"version_counts":dict(versions),
            "declaration_kind_counts":dict(kinds),"declaration_totals":dict(declarations),
            "payload_exported":False,"note":"Kotlin metadata structural subset; first literal annotation per file. No claim of complete semantic source recovery."}

def recovery_reports(ws,project,mapping):
    reports=ws/"REPORTS"
    survey=format_survey(project,mapping)
    metadata=metadata_survey(ws/"ANALYSIS_ONLY"/"sources")
    # JADX can be missing/partial. Do not double-count its retry output.
    if metadata["status"] in ("UNAVAILABLE","NO_JAVA_FILES"):
        metadata=metadata_survey(ws/"ANALYSIS_RETRY"/"sources")
        metadata["source"]="ANALYSIS_RETRY"
    else: metadata["source"]="ANALYSIS_ONLY"
    write_report(reports,"FORMAT_SURVEY",survey)
    write_report(reports,"KOTLIN_METADATA_SUMMARY",metadata)
    result={"status":"RECOVERY_WORKSPACE_READY","rebuild_tested":False,"runtime_tested":False,
            "format_survey_status":survey["status"],"metadata_survey_status":metadata["status"],
            "jadx_status":(mapping.get("jadx_analysis") or {}).get("status","NOT_APPLICABLE"),
            "mapped_codec_assets":len(mapping.get("files",[])),"warnings_count":len(mapping.get("warnings",[])),
            "payload_exported":False,
            "next_step":"Menu 06 baseline before editing. Use menu 02 only on authorized projects.",
            "limitations":["No universal source reconstruction or decryption.",
                           "Format survey is identification only; unsupported and protected data are retained.",
                           "Analysis files are not build inputs. Reports do not establish runtime compatibility."]}
    write_report(reports,"SMART_RECOVERY_STATUS",result)
    return result
