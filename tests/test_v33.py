import json
import tempfile
import unittest
import zipfile
from pathlib import Path
import NexAudit as audit
import NexHybrid as hybrid
import NexProduct as product
import NexCore as core

class V33Tests(unittest.TestCase):
    def test_redacted_audit_comparison(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            a, b = p / "a.apk", p / "b.apk"
            sentinel = b"fixture-not-a-real-credential"
            with zipfile.ZipFile(a, "w") as z:
                z.writestr("AndroidManifest.xml", b"<manifest><application/></manifest>")
                z.writestr("assets/config.json", b'{"password":"' + sentinel + b'"}')
                z.writestr("assets/fixture.jks", b"\xfe\xed\xfe\xed synthetic")
            with zipfile.ZipFile(b, "w") as z:
                z.writestr("AndroidManifest.xml", b"<manifest><application/></manifest>")
                z.writestr("assets/config.json", b'{"message":"safe"}')
            before, after = audit.apk(a), audit.apk(b)
            self.assertIn("CREDENTIAL_CONFIGURATION", audit.counts(before))
            self.assertIn("KEYSTORE_FILE", audit.counts(before))
            self.assertNotIn(sentinel.decode(), json.dumps(before))
            self.assertNotIn("fixture.jks", json.dumps(before))
            delta = audit.compare(before, after)
            self.assertEqual(delta["status"], "STATIC_COMPARISON_ONLY")
            self.assertTrue(all(x["status"] == "DECREASED" for x in delta["changes"]))
            self.assertTrue(audit.compare(after, before)["new_critical_indicators"])

    def test_hybrid_reuses_only_unchanged_groups(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            a, b = p / "a.apk", p / "b.apk"
            for path, marker in ((a, b"original"), (b, b"rebuilt")):
                with zipfile.ZipFile(path, "w") as z:
                    z.writestr("classes.dex", marker)
                    z.writestr("classes2.dex", marker)
                    z.writestr("resources.arsc", b"same")
                    z.writestr("assets/keep.bin", b"same asset")
            before = {"smali/a.smali":{"sha256":"one"}, "smali_classes2/b.smali":{"sha256":"two"}, "assets/keep.bin":{"sha256":"same"}}
            after = {**before, "smali_classes2/b.smali":{"sha256":"changed"}}
            result = hybrid.preserve(a, b, before, after)
            self.assertEqual(result["dex_reused"], ["classes.dex"])
            with zipfile.ZipFile(b) as z:
                self.assertEqual(z.read("classes.dex"), b"original")
                self.assertEqual(z.read("classes2.dex"), b"rebuilt")

    def test_new_identity_validation(self):
        self.assertEqual(product.valid_package("com.example.product"), "com.example.product")
        with self.assertRaises(core.NexError):
            product.valid_package("../bad")
