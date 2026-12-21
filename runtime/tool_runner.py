#!/usr/bin/env python3
"""JoData: drei vorhandene Open-Source-Werkzeuge ausschließlich für sichere Vorschauen.

Feste Befehlslisten, keine Shell, kein Datenmove, kein Löschverfahren.
"""
import argparse
from datetime import datetime, timezone
import gzip
import json
import os
from pathlib import Path
import subprocess
import tempfile

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

BASE = Path(__file__).resolve().parent
REPORTS = BASE / "berichte"
TOOLS = BASE / "werkzeuge"
DOWNLOADS = Path((_SITE["source_roots"]["NVMe_OS"][-1]))
PRIVAT = Path((_WORKER["private_origin"]))
CZKAWKA = TOOLS / "czkawka/czkawka_cli"
ORGANIZE = Path((_SITE["organize_tool"]))
RULES = TOOLS / "organize-preview.yaml"
QDIR = TOOLS / "qdirstat/unpack/usr/bin/qdirstat-cache-writer"
POLICY = "SAFE_PREVIEW_ONLY_NO_DELETE_NO_MOVE_NO_WRITE_TO_SOURCE"


def run_bounded(args, *, timeout):
    """Never evaluate arguments in a shell; return bounded process evidence."""
    try:
        result = subprocess.run(list(map(str,args)), stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=timeout,
                                check=False, cwd=str(BASE))
        return {"ok":result.returncode==0,
                "returncode":result.returncode,
                "stdout":result.stdout[:512*1024].decode("utf-8","replace"),
                "stderr":result.stderr[:4096].decode("utf-8","replace")}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok":False,"reason":type(exc).__name__}


def atomic_text(path, data):
    tmp = path.with_name(path.name+".tmp")
    with tmp.open("w",encoding="utf-8") as fh:
        os.fchmod(fh.fileno(),0o600)
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp,path)


def organize_preview():
    if not ORGANIZE.is_file() or not RULES.is_file() or not DOWNLOADS.is_dir():
        return {"status":"SKIPPED_NOT_AVAILABLE"}
    config=run_bounded([ORGANIZE,"check",RULES],timeout=12)
    if not config["ok"]:
        return {"status":"FAILED_CHECK","detail":config}
    result=run_bounded([ORGANIZE,"sim",RULES],timeout=25)
    if not result["ok"]:
        return {"status":"FAILED_SIM","detail":result}
    target=REPORTS/"autopilot_organize_preview.txt"
    atomic_text(target,result["stdout"])
    return {"status":"SIMULATION_ONLY","output":str(target),
            "bytes_saved":target.stat().st_size,"no_actions_executed":True}


def czkawka_preview():
    if not CZKAWKA.is_file() or not DOWNLOADS.is_dir():
        return {"status":"SKIPPED_NOT_AVAILABLE"}
    with tempfile.TemporaryDirectory(prefix="jodata-cz-",dir=REPORTS) as tmp:
        output=Path(tmp)/"duplikate.json"
        cmd=[CZKAWKA,"dup","-d",DOWNLOADS,"-R","-X","-T","1",
             "-m","1024","-i",str(16*1024*1024),
             "-D","NONE","-Q","-H","-N","-M","-W","-p",output]
        result=run_bounded(cmd,timeout=45)
        if not result["ok"]:
            return {"status":"FAILED_OR_TIMED_OUT","detail":{
                    "returncode":result.get("returncode"),
                    "reason":result.get("reason")}}
        if not output.is_file():
            return {"status":"FAILED_NO_JSON"}
        data=json.loads(output.read_text(encoding="utf-8"))
        target=REPORTS/"autopilot_czkawka_duplikate.json"
        atomic_text(target,json.dumps(data,ensure_ascii=False,indent=2))
        groups=(sum(len(g) for g in data.values()) if isinstance(data,dict)
                else 0)
        return {"status":"HASH_CANDIDATES_ONLY","output":str(target),
                "group_count":groups,"no_deletion":True,
                "max_file_size_mib":16,"nonrecursive":True}


def qdirstat_preview():
    if not QDIR.is_file() or not PRIVAT.is_dir():
        return {"status":"SKIPPED_NOT_AVAILABLE"}
    with tempfile.TemporaryDirectory(prefix="jodata-qdir-",dir=REPORTS) as tmp:
        output=Path(tmp)/"qdirstat.cache.gz"
        result=run_bounded(["perl",QDIR,PRIVAT,output],timeout=75)
        if not result["ok"] or not output.is_file():
            return {"status":"FAILED_OR_TIMED_OUT","detail":{
                    "returncode":result.get("returncode"),
                    "reason":result.get("reason")}}
        with gzip.open(output,"rb") as fh:
            if len(fh.read(8192))<1000:
                return {"status":"FAILED_CACHE_TOO_SMALL"}
        target=REPORTS/"autopilot_qdirstat.cache.gz"
        os.chmod(output,0o600)
        os.replace(output,target)
        return {"status":"CACHE_CREATED_READ_ONLY_SCAN","output":str(target),
                "compressed_bytes":target.stat().st_size}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=["preview","weekly"],nargs="?",
                        default="preview")
    args=parser.parse_args(argv)
    REPORTS.mkdir(mode=0o700,parents=True,exist_ok=True)
    os.chmod(REPORTS,0o700)
    result={"created":datetime.now(timezone.utc).isoformat(),
            "policy":POLICY,"changes_to_source_files":0,
            "organize":organize_preview(),
            "czkawka":czkawka_preview()}
    if args.action=="weekly":
        result["qdirstat"]=qdirstat_preview()
    atomic_text(REPORTS/"autopilot_tools.json",
                json.dumps(result,ensure_ascii=False,indent=2))
    print(json.dumps({"policy":POLICY,
                      "statuses":{k:v.get("status") for k,v in result.items()
                                  if isinstance(v,dict)},
                      "report":str(REPORTS/"autopilot_tools.json")},
                     ensure_ascii=False))
    return 0 if all(v.get("status") not in
        {"FAILED_CHECK","FAILED_SIM","FAILED_OR_TIMED_OUT",
         "FAILED_NO_JSON","FAILED_CACHE_TOO_SMALL"}
        for v in result.values() if isinstance(v,dict)) else 1


if __name__=="__main__":
    raise SystemExit(main())
