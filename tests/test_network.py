import json
import tempfile
import unittest
from pathlib import Path

import NexNetwork as net

class NetworkTests(unittest.TestCase):
    def test_schema_not_server(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "AndroidManifest.xml").write_text('<manifest xmlns:android="http://schemas.android.com/apk/res/android"/>')
            (root / "app.py").write_text("print('offline example')")
            report = net.snapshot(root)
            self.assertEqual(report["mode"], "NO_NETWORK_INDICATORS_FOUND")
            self.assertEqual(report["hosts"], [])
            self.assertEqual(net.compare(report, net.snapshot(root))["status"], "NO_DETECTED_CHANGES")

    def test_host_and_sensitive_value_redaction(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Api.java").write_text('String url = "https://username:privatepass@api.example.invalid/v1/privatepath?token=secret123"; OkHttpClient client;')
            (root / ".env").write_text("https://hidden.example.invalid/secret")
            report = net.snapshot(root)
            self.assertEqual(report["hosts"], [["https", "api.example.invalid"]])
            raw = json.dumps(report)
            for value in ["username", "privatepass", "privatepath", "secret123", "hidden.example.invalid"]:
                self.assertNotIn(value, raw)
            self.assertEqual(report["mode"], "NETWORK_INDICATORS_FOUND")

    def test_endpoint_change_and_payload_review(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = root / "Api.java"
            p.write_text('String url = "https://api.example.invalid/v1"; RequestBody body;')
            first = net.snapshot(root)
            p.write_text('String url = "https://api.example.invalid/v1"; RequestBody body; int schemaVersion = 2;')
            delta = net.compare(first, net.snapshot(root))
            self.assertTrue(delta["review"])
            self.assertEqual(delta["endpoint_literal_changes"], {"added": 0, "removed": 0})
            p.write_text('String url = "https://other.example.invalid/v2"; RequestBody body;')
            delta = net.compare(first, net.snapshot(root))
            self.assertEqual(delta["added_hosts"], [["https", "other.example.invalid"]])
            self.assertEqual(delta["removed_hosts"], [["https", "api.example.invalid"]])

    def test_mapped_decoded_data_and_missing_baseline(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            first = net.snapshot(root, [("decoded::assets/config.bin", b'{"url":"https://api.example.invalid/submit"}')])
            second = net.snapshot(root, [("decoded::assets/config.bin", b'{"url":"https://api.example.invalid/new"}')])
            self.assertEqual(first["hosts"], second["hosts"])
            self.assertTrue(net.compare(first, second)["review"])
            self.assertEqual(net.compare(None, first)["status"], "NO_BASELINE")

    def test_permission_and_signer_report(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "AndroidManifest.xml").write_text('<manifest><uses-permission android:name="android.permission.INTERNET"/></manifest>')
            report = net.snapshot(root)
            self.assertEqual(report["mode"], "NETWORK_INDICATORS_FOUND")
            result = net.signing_report(root, ["a"], {"original.apk": ["a"], "test.apk": ["b"], "unsigned.apk": []}, "test")
            self.assertEqual(result["outputs"], {"original.apk": "MATCH", "test.apk": "DIFFERENT", "unsigned.apk": "UNSIGNED_OR_UNVERIFIED"})
            self.assertEqual(result["server_acceptance"], "NOT_TESTED")
