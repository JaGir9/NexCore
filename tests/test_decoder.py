import base64
import gzip
import json
import os
from pathlib import Path
import tempfile
import unittest
import NexDecode as d

FIXTURE = r'''package androidx.annotation;
import kotlin.Metadata;
@Metadata(d1 = {"\u0000\n\n\u0002\u0018\u0002\n\u0002\u0010\u001b\n\u0000\b\u0087\u0002\u0018\u00002\u00020\u0001B\u0000¨\u0006\u0002"}, d2 = {"Landroidx/annotation/AnimatorRes;", "", "annotation"}, k = 1, mv = {1, 9, 0}, xi = 48)
public @interface AnimatorRes {}
'''

class DecoderTests(unittest.TestCase):
    def test_codecs(self):
        raw=b"hello world"
        for mode,data in (("base16",base64.b16encode(raw)),("base32",base64.b32encode(raw)),
                          ("base32hex",base64.b32hexencode(raw)),("base64",base64.b64encode(raw)),
                          ("base64url",base64.urlsafe_b64encode(raw)),("base85",base64.b85encode(raw)),
                          ("ascii85",base64.a85encode(raw)),("gzip",gzip.compress(raw)),
                          ("url",b"hello%20world"),("unicode",br"hello\u0020world"),
                          ("html",b"hello&#32;world"),("quoted-printable",b"hello=20world"),
                          ("utf16",raw.decode().encode("utf-16")),("utf32",raw.decode().encode("utf-32"))):
            self.assertEqual(d.decode_bytes(data,mode),raw,mode)
        self.assertEqual(d.decode_bytes(b"12","base58"),b"\x00\x01")
    def test_metadata_header(self):
        h=d.java_metadata(FIXTURE)
        self.assertEqual(h["version"],[1,9,0])
        self.assertEqual(h["d1"][0][0],"\0")
        self.assertEqual(h["d2"][0],"Landroidx/annotation/AnimatorRes;")
        self.assertEqual(h["xi"],48)
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(d.kotlin_summary(FIXTURE,Path(td))["status"],"HEADER_ONLY")
    def test_structure_privacy(self):
        raw=b'{"example":"PRIVATE_FIXTURE_VALUE"}'
        result=d.inspect(raw,"auto")
        self.assertEqual(result["status"],"STRUCTURE_READ")
        self.assertNotIn("PRIVATE_FIXTURE_VALUE",json.dumps(result))
        self.assertFalse(result["payload_exported"])
        self.assertEqual(d.inspect(b"cGFzcw==","auto")["status"],"REVIEW_REQUIRED")
        self.assertEqual(d.inspect(b"Salted__not-real","auto")["detected"],"protected")
        self.assertEqual(d.protobuf_summary(b"\x08\x01\x12\x02ab")["field_count"],2)
        with self.assertRaises(ValueError): d.protobuf_summary(b"\x12\x06a")
    def test_compression_and_msgpack(self):
        import brotli, zstandard, msgpack
        raw=b"fixture"
        self.assertEqual(d.decode_bytes(brotli.compress(raw),"brotli"),raw)
        self.assertEqual(d.decode_bytes(zstandard.ZstdCompressor().compress(raw),"zstd"),raw)
        self.assertEqual(d.inspect(msgpack.packb({"x":1}),"msgpack")["structure"]["top_level_items"],1)
    def test_reject_large_and_xml_entities(self):
        with self.assertRaises(ValueError): d.decode_bytes(gzip.compress(b"x"*(d.MAX_OUTPUT+1)),"gzip")
        with self.assertRaises(ValueError): d.structure_summary(b'<!DOCTYPE x [<!ENTITY y SYSTEM "file:///x">]><x>&y;</x>',"xml")

class MetadataIntegrationTests(unittest.TestCase):
    def test_official_kotlin_reader(self):
        self.assertTrue(all(p.is_file() for p in d.metadata_jars()),"Kotlin metadata dependencies not installed")
        result=d.kotlin_summary(FIXTURE)
        self.assertEqual(result["status"],"PARSED",result)
        self.assertEqual(result["function_count"],0)
        self.assertEqual(result["property_count"],0)
        self.assertFalse(result["payload_exported"])

if __name__=="__main__":
    unittest.main()
