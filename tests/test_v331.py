import json
import tempfile
import unittest
import zipfile
from pathlib import Path
import NexAudit as audit

MANIFEST = b'<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:debuggable="true" android:allowBackup="true"/></manifest>'

class Audit331Tests(unittest.TestCase):
    def test_platform_location_and_redaction(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk = p / "fixture.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("AndroidManifest.xml", MANIFEST)
                z.writestr("assets/fixture-private-config.json", b'{"api_key":"synthetic-not-a-credential"}')
                z.writestr("assets/review.txt", b"BillingClient")
            before = apk.read_bytes()
            result = audit.apk(apk)
            self.assertEqual(apk.read_bytes(), before)
            self.assertEqual(result["scope"], "APK")
            self.assertFalse(result["coverage"]["limited"])
            self.assertIn("PAYMENT_REVIEW", result["summary"])
            self.assertIn("BACKUP_CONFIGURATION", result["summary"])
            self.assertTrue(any(x["location"] == "AndroidManifest.xml" and x["category"] == "DEBUG_CONFIGURATION" for x in result["findings"]))
            audit.write(p, "SECURITY_BEFORE", result)
            for report in p.glob("SECURITY_BEFORE*"):
                content = report.read_text(encoding="utf-8")
                self.assertNotIn("synthetic-not-a-credential", content)
                self.assertNotIn("fixture-private-config.json", content)
            self.assertTrue((p / "SECURITY_BEFORE_COVERAGE.txt").is_file())
            self.assertTrue((p / "SECURITY_BEFORE_PLATFORM.txt").is_file())

    def test_malformed_archive_and_old_schema(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.apk"
            p.write_bytes(b"not an apk")
            report = audit.apk(p)
            self.assertEqual(report["status"], "INCOMPLETE_REVIEW_REQUIRED")
            self.assertIn("APK_READ_ERROR", report["coverage"]["reasons"])
            self.assertEqual(audit.compare({"schema": 1}, report)["status"], "NO_COMPARABLE_BASELINE")
            self.assertIn("NO_COMPARABLE_BASELINE", audit.strict_reasons(None, report))

    def test_strict_remaining_critical_and_history(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk = p / "fixture.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("AndroidManifest.xml", MANIFEST)
                z.writestr("assets/example.jks", b"\xfe\xed\xfe\xed synthetic")
            report = audit.apk(apk)
            self.assertIn("CRITICAL_INDICATORS_REQUIRE_REVIEW", audit.strict_reasons(report, report))
            audit.remember(p, "build-a", {"Custom_Signed.apk": report})
            self.assertEqual(audit.previous(p, "Custom_Signed.apk"), report)
            self.assertIsNone(audit.previous(p, "Original_Signed.apk"))
