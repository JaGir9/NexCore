import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import NexInstall as installer
import NexLaunch

class InstallerTests(unittest.TestCase):
    def test_cached_verified_download(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            raw=b"synthetic release"
            h=hashlib.sha256(raw).hexdigest()
            cached=root/(h+"-tool.zip")
            cached.write_bytes(raw)
            with patch("urllib.request.urlopen",side_effect=AssertionError("network prohibited")):
                self.assertEqual(installer.download("https://example.invalid/tool.zip",h,root),cached)
            with self.assertRaises(installer.InstallError):
                installer.download("https://example.invalid/tool.zip","invalid",root)
    def test_archive_validation(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for entry in ("../escape.txt","a/../../escape.txt","CON.txt","x\\bad.txt"):
                archive=root/"bad.zip"
                with zipfile.ZipFile(archive,"w") as z:
                    z.writestr(entry.replace("\\","/"),b"x")
                if "\\" in entry:
                    archive.write_bytes(archive.read_bytes().replace(entry.replace("\\","/").encode(),entry.encode()))
                with self.assertRaises(installer.InstallError):
                    installer.safe_extract(archive,root/"out")
            archive=root/"good.zip"
            with zipfile.ZipFile(archive,"w") as z:
                z.writestr("tool/bin/ok.bat","fixture")
            installer.put_zip(archive,root/"tool","bin/ok.bat")
            self.assertTrue((root/"tool/bin/ok.bat").is_file())
    def test_environment_is_process_local(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            config=root/".nexcore-tools"
            config.mkdir()
            java=root/"java"
            sdk=root/"sdk"
            java.mkdir()
            sdk.mkdir()
            (config/"environment.json").write_text(json.dumps({"paths":[str(java),str(sdk)],"JAVA_HOME":str(java),"ANDROID_HOME":str(sdk)}))
            original={"PATH":"old"}
            env=NexLaunch.environment(root,original)
            self.assertEqual(original,{"PATH":"old"})
            self.assertEqual(env["ANDROID_SDK_ROOT"],str(sdk))
            self.assertIn(str(java),env["PATH"].split(os.pathsep))
    def test_missing_check_does_not_install(self):
        args=type("Args",(),{"check_only":True,"offline":False,"repair":False})()
        i=installer.Installer(args)
        self.assertIsNone(i.step("missing",lambda:None,lambda:self.fail("unexpected install")))
        self.assertEqual(i.rows[-1]["status"],"MISSING")
    def test_ready_existing_not_reinstalled(self):
        args=type("Args",(),{"check_only":False,"offline":False,"repair":False})()
        i=installer.Installer(args)
        self.assertEqual(i.step("found",lambda:Path("tool"),lambda:self.fail("unexpected install")),Path("tool"))
        self.assertEqual(i.rows[-1]["status"],"ALREADY_READY")
    def test_core_environment_saved_on_full_profile_failure(self):
        args=type("Args",(),{"check_only":False,"offline":False,"repair":True,"core_only":False})()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            i=installer.Installer(args)
            i.java=root/"java"
            i.sdk=root/"sdk"
            i.java.mkdir()
            i.sdk.mkdir()
            tool=root/"apktool"
            tool.mkdir()
            i.paths=[str(tool)]
            i.core_ready=True
            i.mark("Apktool","INSTALLED")
            i.mark("Flutter","FAILED","synthetic network failure")
            with patch.object(installer,"TOOLS",root/"managed"):
                self.assertEqual(i.save(),1)
                report=json.loads((root/"managed/INSTALL_REPORT.json").read_text())
                self.assertEqual(report["status"],"READY_CORE_FULL_INCOMPLETE")
                self.assertTrue(report["core_ready"])
                config=json.loads((root/"managed/environment.json").read_text())
                self.assertIn(str(tool),config["paths"])
                i.core_ready=False
                i.paths=[]
                self.assertEqual(i.save(),1)
                self.assertEqual(json.loads((root/"managed/environment.json").read_text()),config)

    def test_start_preflight_requires_no_download(self):
        from types import SimpleNamespace
        with patch.object(NexLaunch,"environment",return_value={"PATH":"fixture"}),patch("NexLaunch.subprocess.run",side_effect=[SimpleNamespace(returncode=0),SimpleNamespace(returncode=0)]) as run:
            self.assertEqual(NexLaunch.check_ready(),0)
            self.assertEqual(run.call_count,2)
        with patch.object(NexLaunch,"environment",return_value={"PATH":"fixture"}),patch("NexLaunch.subprocess.run",return_value=SimpleNamespace(returncode=1)) as run:
            self.assertEqual(NexLaunch.check_ready(),1)
            self.assertEqual(run.call_count,1)

    def test_flutter_manifest_validation(self):
        from NexToolchain import stable_flutter
        h="a"*64
        data={"current_release":{"stable":"id"},"releases":[{"hash":"id","channel":"stable","dart_sdk_arch":"x64","archive":"stable/windows/flutter_windows_3.35.7-stable.zip","sha256":h}]}
        self.assertEqual(stable_flutter(data)[1],h)
        data["releases"][0]["archive"]="../evil.zip"
        with self.assertRaises(installer.InstallError): stable_flutter(data)
        data["releases"]=[]
        with self.assertRaises(installer.InstallError): stable_flutter(data)

if __name__=="__main__":
    unittest.main()
