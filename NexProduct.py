"""Explicit authorized project fork, source template and local signing profiles."""
import json
import re
import shutil
from pathlib import Path
import NexCore as core

def valid_package(value):
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+", value):
        raise core.NexError("Use an independent Android application ID (e.g. com.example.product)")
    return value

def fork_workspace(ws, target):
    target = valid_package(target)
    data = json.loads((ws / "RECOVERY_MAP.json").read_text(encoding="utf-8"))
    if not data.get("original_package") or target == data["original_package"]:
        raise core.NexError("Fork requires a verified original package and a different target package")
    list(core.entries(ws))
    out = core.new_output(target + "-workspace", ws)
    shutil.copytree(ws, out, dirs_exist_ok=True)
    data["fork_target_package"] = target
    (out / "RECOVERY_MAP.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    (out / "REPORTS" / "FORK_INSTRUCTIONS.txt").write_text(
        "Authorized independent product only.\nTarget application ID: " + target +
        "\nEdit the buildable PROJECT application ID and component references manually.\n"
        "Review manifest components, provider authorities, resources, native libraries and dependencies.\n"
        "Original signing is not allowed for forks. Use your own independent key.\n"
        "No automatic package rewriting or bypass of licensing/authentication/integrity.\n"
        "Rebuild requires the exact declared target package; runtime remains untested.\n", encoding="utf-8")
    return out

def create_web(name):
    name = valid_package(name)
    out = core.new_output(name + "-source")
    html = out / "index.html"
    html.write_text("<!doctype html><html><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>New App</title><body><h1>New App</h1><p>Edit this local page.</p></body></html>\n", encoding="utf-8")
    root = out / "android"
    core.web_project(html, root)
    gradle = root / "app/build.gradle"
    data = gradle.read_text(encoding="utf-8")
    data = re.sub(r"applicationId '[^']+'", "applicationId '" + name + "'", data)
    gradle.write_text(data, encoding="utf-8")
    return root

def backup(ws):
    list(core.entries(ws))
    out = core.new_output(ws.name + "-backup", ws)
    shutil.copytree(ws, out, dirs_exist_ok=True)
    return out

def generate_key(alias, dname):
    # Explicit one-time creation, keytool prompts for the password. No secret
    # capture or password guessing. A separate encrypted backup is the owner's job.
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", alias):
        raise core.NexError("Invalid local key alias")
    root = core.HOME / "keys"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.is_symlink():
        raise core.NexError("Key directory must not be a symlink")
    key = root / (alias + ".jks")
    if key.exists() or key.is_symlink():
        raise core.NexError("Existing key protected; select a different alias")
    core.run([core.tool("keytool"), "-genkeypair", "-storetype", "JKS", "-keystore", key,
              "-alias", alias, "-keyalg", "RSA", "-keysize", "2048",
              "-validity", "10950", "-dname", dname])
    return key
