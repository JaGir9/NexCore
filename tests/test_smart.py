import gzip
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile
import NexCore as core
import NexCoreV3 as v3
import NexDecode as dec
import NexSmart as smart
from tests.test_decoder import FIXTURE

class SmartTests(unittest.TestCase):
    def test_additional_readers(self):
        import lz4.frame
        raw=b'{"fixture":1}'
        encoded=lz4.frame.compress(gzip.compress(raw))
        r=dec.inspect(encoded,"auto")
        self.assertEqual(r["compression_chain"],["lz4","gzip"])
        self.assertEqual(r["terminal_detected"],"json")
        self.assertFalse(r["payload_exported"])
        self.assertEqual(dec.inspect(b"\xd9\xd9\xf7\xa1\x61x\x01")["structure"]["item_count"],4)
        with self.assertRaises(ValueError): dec.cbor_summary(b"\x9f\xff")
        self.assertEqual(dec.inspect(b"x: 1\n","yaml")["structure"]["documents"],1)
        hdr=b"SQLite format 3\0"+b"\x10\x00"+b"\0"*82
        self.assertEqual(dec.inspect(hdr)["structure"]["page_size"],4096)
    def test_package_detection_by_content(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            split=root/"renamed.apk"
            with zipfile.ZipFile(split,"w") as z:
                z.writestr("base.apk","fixture")
                z.writestr("split_config.apk","fixture")
                z.writestr("toc.pb","fixture")
            self.assertEqual(smart.package_summary(split)["kind"],"ANDROID_APK_CONTAINER")
            out=root/"out"
            with patch.object(core,"OUTPUT",out):
                ws=v3.recover(split,SimpleNamespace(trusted=True))
            self.assertFalse((ws/"RECOVERY_MAP.json").exists())
            self.assertFalse((ws/"PROJECT").exists())
            self.assertEqual((ws/"ORIGINAL"/split.name).read_bytes(),split.read_bytes())
            report=json.loads((ws/"REPORTS/SMART_RECOVERY_STATUS.json").read_text())
            self.assertEqual(report["status"],"REPORT_ONLY_PACKAGE")
            self.assertFalse(report["rebuild_available"])
            apk=root/"plain.apk"
            with zipfile.ZipFile(apk,"w") as z:
                z.writestr("AndroidManifest.xml","fixture")
            self.assertFalse(smart.package_summary(apk)["report_only"])
            aab=root/"bundle.aab"
            with zipfile.ZipFile(aab,"w") as z:
                z.writestr("BundleConfig.pb","fixture")
                z.writestr("base/manifest/AndroidManifest.xml","fixture")
            self.assertEqual(smart.package_summary(aab)["kind"],"ANDROID_APP_BUNDLE")
    def test_metadata_and_header_reports(self):
        with tempfile.TemporaryDirectory() as td:
            ws=Path(td)
            project=ws/"PROJECT"; project.mkdir()
            (project/"sample.bin").write_bytes(b"\x7fELFPRIVATE_FIXTURE_MARKER")
            source=ws/"ANALYSIS_ONLY/sources"; source.mkdir(parents=True)
            java=source/"Sample.java"
            java.write_text(FIXTURE,encoding="utf-8")
            (source/"Other.java").write_text("class Other {}",encoding="utf-8")
            mapping={"project_inventory":{"sample.bin":{}},"files":[],"warnings":[]}
            smart.recovery_reports(ws,project,mapping)
            result=json.loads((ws/"REPORTS/KOTLIN_METADATA_SUMMARY.json").read_text())
            self.assertEqual(result["metadata_status_counts"],{"STRUCTURE_READ":1})
            self.assertEqual(result["declaration_kind_counts"],{"ANNOTATION_CLASS":1})
            self.assertNotIn("AnimatorRes",json.dumps(result))
            survey=json.loads((ws/"REPORTS/FORMAT_SURVEY.json").read_text())
            self.assertEqual(survey["signature_counts"],{"ELF":1})
            self.assertNotIn("PRIVATE_FIXTURE_MARKER",json.dumps(survey))
            self.assertEqual(java.read_text(encoding="utf-8"),FIXTURE)
    def test_input_folder_selection(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            folder=root/"APK"; folder.mkdir()
            p=folder/"Demo app.apks";p.write_bytes(b"fixture")
            self.assertEqual(v3.select_path("Demo app",False,root,root/"OUTPUT"),p.resolve())

if __name__=="__main__":
    unittest.main()
