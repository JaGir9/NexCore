"""Conservative byte-preservation checks for Apktool builds.
Do not patch signing, authentication, licensing, or integrity checks.
"""
import copy
import hashlib
import re
import shutil
import zipfile
from pathlib import Path
import NexCore as core

DEX = re.compile(r"classes(?:[2-9]|[1-9][0-9]+)?\.dex\Z")
def digest_entry(z, name):
    with z.open(name) as stream:
        h = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
        return h.hexdigest()

def unique_files(z):
    names = [x.filename for x in z.infolist() if not x.is_dir()]
    if len(names) != len(set(names)):
        raise core.NexError("Duplicate APK entries; preservation verification refused")
    return set(names)

def group(name):
    if name == "classes.dex":
        return "smali/"
    return "smali_classes" + name[len("classes"):-len(".dex")] + "/"

def group_hashes(inventory, prefix):
    return {k: v["sha256"] for k, v in inventory.items() if k.startswith(prefix)}

def stable_resource_table(a, b):
    ar, br = unique_files(a), unique_files(b)
    name = "resources.arsc"
    return (name not in ar and name not in br) or (
        name in ar and name in br and digest_entry(a, name) == digest_entry(b, name))

def preserve(original, rebuilt, before, after, allow_dex=True):
    report = {"original_reference": "AVAILABLE", "dex_reused": [], "dex_reassembled": [],
              "preserved_assets_and_libraries": [], "unverified": [], "runtime": "NOT_TESTED"}
    replacements = set()
    with zipfile.ZipFile(original) as a, zipfile.ZipFile(rebuilt) as b:
        an, bn = unique_files(a), unique_files(b)
        stable = stable_resource_table(a, b)
        report["resource_table_byte_identical"] = stable
        for name in sorted(n for n in an if DEX.fullmatch(n)):
            prefix = group(name)
            old, new = group_hashes(before, prefix), group_hashes(after, prefix)
            if name not in bn:
                report["unverified"].append(name + ": missing from rebuilt APK")
            elif allow_dex and stable and old and old == new:
                replacements.add(name)
                report["dex_reused"].append(name)
            else:
                report["dex_reassembled"].append(name)
        for name in sorted(n for n in an if n.startswith(("assets/", "lib/"))):
            old, new = before.get(name), after.get(name)
            if not old or not new or old["sha256"] != new["sha256"]:
                continue
            if name not in bn or digest_entry(a, name) != digest_entry(b, name):
                raise core.NexError("Unedited original asset/library changed during build: " + name)
            report["preserved_assets_and_libraries"].append(name)
        if report["unverified"]:
            raise core.NexError("Original DEX missing from rebuilt APK; review project")
        if replacements and any(digest_entry(a, n) != digest_entry(b, n) for n in replacements):
            target = rebuilt.with_name("hybrid-unsigned.apk")
            with zipfile.ZipFile(target, "w", allowZip64=True) as out:
                out.comment = b.comment
                for item in b.infolist():
                    if item.is_dir():
                        out.writestr(copy.copy(item), b"")
                        continue
                    source = a if item.filename in replacements else b
                    info = source.getinfo(item.filename)
                    with source.open(info) as src, out.open(copy.copy(info), "w", force_zip64=info.file_size >= 2**31) as dst:
                        shutil.copyfileobj(src, dst, 1024*1024)
            with zipfile.ZipFile(target) as check:
                for name in replacements:
                    if digest_entry(a, name) != digest_entry(check, name):
                        raise core.NexError("Preserved DEX verification failed")
        else:
            target = rebuilt
    if target != rebuilt:
        target.replace(rebuilt)
    return report
