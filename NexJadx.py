"""Best-effort analysis-only JADX retry; never substitutes analysis for APK build input."""
from pathlib import Path
import json
import re
import subprocess
import NexCore as core

MAX_LOG_READ = 32 * 1024 * 1024
ERROR_COUNT = re.compile(r"finished with errors,\s*count:\s*(\d+)", re.I)
MEMORY_ERROR = re.compile(r"OutOfMemoryError|Java heap space|GC overhead limit exceeded", re.I)

def log_result(log):
    count = None
    memory = False
    limited = False
    if log.is_file():
        with log.open("rb") as f:
            # Only inspect a bounded tail; JADX emits its error count at completion.
            if log.stat().st_size > MAX_LOG_READ:
                f.seek(-MAX_LOG_READ, 2)
                limited = True
            data = f.read(MAX_LOG_READ).decode("utf-8", errors="replace")
        matches = ERROR_COUNT.findall(data)
        if matches:
            count = int(matches[-1])
        memory = bool(MEMORY_ERROR.search(data))
    return count, memory, limited

def attempt(tool, apk, directory, log, mode, threads=None):
    args = [tool, "--decompilation-mode", mode]
    if threads is not None:
        args += ["--threads-count", str(threads)]
    args += ["-d", directory, apk]
    success = False
    try:
        core.run(args, log=log)
        success = True
    except (OSError, core.NexError, subprocess.CalledProcessError):
        pass
    count, memory, limited = log_result(log)
    ok = success and not memory and (count is None or count == 0)
    # A successful command is not proof that source is complete or correct.
    return {"mode":mode,"threads":threads,"exit_ok":success,
            "reported_errors":count,"memory_error":memory,"log_tail_limited":limited,
            "output":directory.name,"output_present":directory.is_dir(),
            "log":log.name,"status":"NO_REPORTED_FAILURE" if ok else "PARTIAL_OR_FAILED"}

def analyze(apk, workspace, reports):
    """Run normal analysis and at most one retry into an independent folder.
    Preserve original analysis, PROJECT, ORIGINAL and all security settings.
    """
    attempts = []
    try:
        tool = core.tool("jadx")
    except (OSError, core.NexError):
        status = "UNAVAILABLE"
    else:
        first = attempt(tool, apk, workspace/"ANALYSIS_ONLY", reports/"jadx.log", "auto")
        attempts.append(first)
        if first["status"] == "NO_REPORTED_FAILURE" and first["output_present"]:
            status = "AUTO_OK"
        elif first["memory_error"] or (first["reported_errors"] or 0)>0:
            # Memory errors: retry normal mode with fewer workers.
            # Decompilation errors: simpler representation, not a Java source repair.
            mode = "auto" if first["memory_error"] else "simple"
            retry = attempt(tool, apk, workspace/"ANALYSIS_RETRY", reports/"jadx_retry.log", mode, 1 if first["memory_error"] else 2)
            attempts.append(retry)
            status = ("RETRY_NO_REPORTED_FAILURE" if retry["status"]=="NO_REPORTED_FAILURE" and retry["output_present"]
                      else "PARTIAL_OR_FAILED")
        else:
            status = "PARTIAL_OR_FAILED"
    result = {"status":status,"attempts":attempts,"build_input":False,
              "limitations":["JADX is an analysis tool; error-free output does not prove complete or correct Java source.",
                             "Retry output uses an independent directory and may be lower level.",
                             "No modification to the APK, application logic or signing is made.",
                             "Use the Apktool PROJECT for authorized rebuild; do not compile JADX output."]}
    (reports/"JADX_STATUS.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
    lines = ["NEXCORE - JADX ANALYSIS ONLY", "Status: "+status]
    for row in attempts:
        count = row["reported_errors"]
        lines += ["", "Mode: "+row["mode"],"Status: "+row["status"],
                  "Reported errors: "+(str(count) if count is not None else "NOT_REPORTED"),
                  "Command exit OK: "+str(row["exit_ok"]),
                  "Output present: "+str(row["output_present"]),
                  "Output: "+row["output"],"Log: "+row["log"]]
    (reports/"JADX_STATUS.txt").write_text("\n".join(lines+[""]+result["limitations"])+"\n",encoding="utf-8")
    return result
