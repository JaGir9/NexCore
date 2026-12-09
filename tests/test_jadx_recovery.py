import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import NexCore as core
import NexJadx as jadx

class JadxRecoveryTests(unittest.TestCase):
    def run_case(self, first, second=None, unavailable=False):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            apk=root/"fixture.apk"
            apk.write_bytes(b"fixture original")
            project=root/"PROJECT"
            project.mkdir()
            marker=project/"keep.txt"
            marker.write_text("keep")
            reports=root/"REPORTS"
            reports.mkdir()
            responses=iter([first,second])
            def fake_run(args,log):
                response=next(responses)
                if response is None:
                    self.fail("Unexpected retry")
                msg,failed=response
                dest=Path(args[-2])
                dest.mkdir()
                (dest/"reference.txt").write_text("analysis")
                log.write_text(msg,encoding="utf-8")
                if failed: raise core.NexError("synthetic decompiler error")
            tool=patch.object(core,"tool",side_effect=core.NexError("missing")) if unavailable else patch.object(core,"tool",return_value="jadx")
            with tool,patch.object(core,"run",side_effect=fake_run) as runner:
                result=jadx.analyze(apk,root,reports)
                self.assertEqual(runner.call_count,len(result["attempts"]))
            self.assertEqual(apk.read_bytes(),b"fixture original")
            self.assertEqual(marker.read_text(),"keep")
            self.assertEqual(json.loads((reports/"JADX_STATUS.json").read_text()),result)
            self.assertFalse(result["build_input"])
            return result

    def test_auto_success(self):
        result=self.run_case(("INFO - done",False))
        self.assertEqual(result["status"],"AUTO_OK")
        self.assertEqual(len(result["attempts"]),1)

    def test_simple_retry(self):
        result=self.run_case(("ERROR - finished with errors, count: 9",True),("INFO - done",False))
        self.assertEqual(result["status"],"RETRY_NO_REPORTED_FAILURE")
        self.assertEqual(result["attempts"][0]["reported_errors"],9)
        self.assertEqual(result["attempts"][1]["mode"],"simple")
        self.assertEqual(result["attempts"][1]["output"],"ANALYSIS_RETRY")

    def test_retry_still_partial(self):
        result=self.run_case(("ERROR - finished with errors, count: 9",True),("ERROR - finished with errors, count: 2",True))
        self.assertEqual(result["status"],"PARTIAL_OR_FAILED")
        self.assertEqual(result["attempts"][1]["reported_errors"],2)

    def test_memory_retry(self):
        result=self.run_case(("OutOfMemoryError: Java heap space",True),("INFO - done",False))
        self.assertEqual(result["attempts"][1]["mode"],"auto")
        self.assertEqual(result["attempts"][1]["threads"],1)

    def test_unavailable_and_unknown_failure(self):
        self.assertEqual(self.run_case(None,unavailable=True)["status"],"UNAVAILABLE")
        result=self.run_case(("Unexpected external error",True))
        self.assertEqual(result["status"],"PARTIAL_OR_FAILED")
        self.assertEqual(len(result["attempts"]),1)

    def test_output_default_and_override(self):
        import os
        import subprocess
        import sys
        with tempfile.TemporaryDirectory() as td:
            env=os.environ.copy()
            env.pop("NEXCORE_HOME",None)
            command=[sys.executable,"-c","import NexCore; print(NexCore.OUTPUT)"]
            actual=Path(subprocess.check_output(command,env=env,text=True).strip())
            self.assertEqual(actual,Path(core.__file__).resolve().parent/"OUTPUT")
            env["NEXCORE_HOME"]=td
            actual=Path(subprocess.check_output(command,env=env,text=True).strip())
            self.assertEqual(actual,Path(td)/"output")
