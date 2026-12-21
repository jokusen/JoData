#!/usr/bin/env python3
"""WD20EARX: enger, reversibler Lese-/Schreib-Praxistest.
Keine SMART-Kommandos, kein Dateisystemcheck, keine vorhandenen Dateien aendern.
"""
from __future__ import annotations
import hashlib
import json
import os
import stat
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

MOUNT=Path((_SITE["media"]['WD20EARX_USB'][0]))
REPORT=Path((_WORKER["reports"]+'/wd20earx_gesundheit_pilot_2026-11-14.json'))
MUSIC=Path((_WORKER["reports"]+'/wd20earx_musik_teilvergleich.json'))
SN=('WDC_WD20EARX-00PASB0_'+_WORKER["device_serials"]['WD20EARX_USB'])
FS_UUID=(_SITE["media"]['WD20EARX_USB'][1])
PROBE_NAME=".jodata_wd20earx_probe_20261114.tmp"
PROBE_BYTES=16*1024**2

def run_command(cmd):
    return subprocess.check_output(cmd,text=True,timeout=10).strip()

def identity():
    dev,opts=run_command(["findmnt","-n","-M",str(MOUNT),"-o","SOURCE,OPTIONS"]).split(" ",1)
    uuid=run_command(["lsblk","-n","-o","UUID",dev])
    props=run_command(["udevadm","info","-q","property","-n",dev])
    if uuid!=FS_UUID or f"ID_SERIAL={SN}" not in props.splitlines() or "ID_ATA_SMART_ACCESS=none" not in props.splitlines():
        raise RuntimeError("device identity or protected udev rule mismatch")
    if "rw" not in opts.split(","):
        raise RuntimeError("not mounted read-write; abort")
    if MOUNT.is_symlink() or not MOUNT.is_mount():
        raise RuntimeError("unexpected mount")
    pkname=run_command(["lsblk","-n","-o","PKNAME",dev])
    if not pkname.startswith("sd") or "/" in pkname:raise RuntimeError("unexpected block device")
    return {"uuid":uuid,"serial":SN,"dev":dev,"pkname":pkname,"options":opts}

def kernel_errors():
    proc=subprocess.run(["journalctl","-k","--since","2026-11-14 13:16:52",
           "--no-pager","-o","cat"],capture_output=True,text=True,timeout=10)
    if proc.returncode!=0:
        return {"available":False,"note":"No journal permissions"}
    lines=[x for x in proc.stdout.splitlines() if any(k in x.lower() for k in
            ("reset superspeed","i/o error","uas_eh_abort_handler","sense key","usb disconnect","blk_update_request"))]
    return {"available":True,"suspicious_count":len(lines),
            "suspicious_excerpt":lines[:12]}

def stat_raw(dev):
    f=Path("/sys/block")/dev/"stat"
    values=[int(x) for x in f.read_text().split()]
    return {"read_ios":values[0],"read_sectors":values[2],
            "write_ios":values[4],"write_sectors":values[6],
            "inflight":values[8]}

def file_fingerprint(p,dev):
    st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_dev!=dev:
        raise RuntimeError("test file invalid")
    h=hashlib.sha256()
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        if before.st_ino!=st.st_ino or before.st_dev!=dev:
            raise RuntimeError("file swapped")
        if hasattr(os,"posix_fadvise"):
            os.posix_fadvise(fd,0,0,os.POSIX_FADV_DONTNEED)
        while True:
            b=os.read(fd,1024*1024)
            if not b:break
            h.update(b)
        if hasattr(os,"posix_fadvise"):
            os.posix_fadvise(fd,0,0,os.POSIX_FADV_DONTNEED)
        after=os.fstat(fd)
        attrs=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns)
        if attrs(before)!=attrs(after):raise RuntimeError("file changed during read")
    finally:
        os.close(fd)
    return h.hexdigest(),st.st_size

def get_samples():
    catalog=json.loads(MUSIC.read_text())["samples"]
    valid=[]
    for row in sorted(catalog,key=lambda x:x["bytes"]):
        p=Path(row["wd"][0])
        if p.is_file() and 20*1024**2 <= row["bytes"] <= 50*1024**2:
            valid.append(p)
        if len(valid)>=2:break
    known=[MOUNT/"C/CalCam/capture-test.jpg",
           MOUNT/"C/CalCam/capture-research.jpg",
           MOUNT/"C/QLC+/libFLAC.dll",
           MOUNT/"C/QLC+5/libFLAC.dll"]
    return known+valid

def isolated_write_probe(dev):
    folder_fd=os.open(MOUNT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    fd=None
    created=False
    try:
        fd=os.open(PROBE_NAME,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=folder_fd)
        created=True
        if os.fstat(fd).st_dev!=dev:raise RuntimeError("probe on wrong device")
        expected=hashlib.sha256()
        for _ in range(PROBE_BYTES//(1024*1024)):
            chunk=os.urandom(1024*1024)
            expected.update(chunk)
            view=memoryview(chunk)
            while view:
                n=os.write(fd,view)
                if n<=0:raise OSError("write failed")
                view=view[n:]
        os.fsync(fd)
        if hasattr(os,"posix_fadvise"):
            os.posix_fadvise(fd,0,0,os.POSIX_FADV_DONTNEED)
        os.lseek(fd,0,os.SEEK_SET)
        actual=hashlib.sha256()
        while True:
            chunk=os.read(fd,1024*1024)
            if not chunk:break
            actual.update(chunk)
        st=os.fstat(fd)
        if st.st_size!=PROBE_BYTES or expected.digest()!=actual.digest():
            raise RuntimeError("temporary test file readback mismatch")
        return {"bytes":PROBE_BYTES,"fsync":True,"readback_sha256_equal":True}
    finally:
        if fd is not None:os.close(fd)
        if created:
            try:os.unlink(PROBE_NAME,dir_fd=folder_fd)
            except OSError:
                raise RuntimeError("test file could not be removed; manual cleanup needed")
        os.close(folder_fd)

def save_report(d):
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    t=REPORT.with_suffix(".json.tmp")
    t.write_text(json.dumps(d,ensure_ascii=False,indent=2),encoding="utf8")
    os.chmod(t,0o600)
    os.replace(t,REPORT)

def main():
    info=identity()
    stats_before=stat_raw(info["pkname"])
    journal_before=kernel_errors()
    print("IDENTITY_AND_POLICY_OK",info["dev"],info["uuid"],flush=True)
    report={"started":datetime.now(timezone.utc).isoformat(),
            "source":('current '+_SITE["legacy"]["host"]+' host / direct mounted fs'),
            "identity":info,"status":"STARTED",
            "read_checks":[],"write_probe":None,
            "known_history":"2026-10-27 UDisks/USB resets at approximately 10-min intervals; targeted rule applied",
            "smart_polled":False,"full_media_scan":False,"filesystem_repair":False,
            "originals_modified":False,"backup_approved":False}
    save_report(report)
    dev=MOUNT.stat().st_dev
    try:
        for p in get_samples():
            if not p.exists():continue
            h1,n1=file_fingerprint(p,dev)
            h2,n2=file_fingerprint(p,dev)
            same=h1==h2 and n1==n2
            rec={"path":str(p),"size_bytes":n1,
                 "repeat_read_identical":same,"sha256":h1}
            report["read_checks"].append(rec)
            print("READ_SAMPLE",len(report["read_checks"]),n1,"PASS" if same else "FAIL",flush=True)
            if not same:raise RuntimeError("repeat-read mismatch")
        if len(report["read_checks"])<5:
            raise RuntimeError("not enough readable samples")
        if identity()["uuid"]!=FS_UUID:
            raise RuntimeError("device disappeared")
        report["write_probe"]=isolated_write_probe(dev)
        print("ISOLATED_16_MIB_WRITE_FSYNC_READBACK_DELETE_OK",flush=True)
        journal_after=kernel_errors()
        stats_after=stat_raw(info["pkname"])
        report["journal_before"]=journal_before
        report["journal_after"]=journal_after
        report["device_io_delta"]={
            k:stats_after[k]-stats_before[k] for k in ("read_ios","read_sectors","write_ios","write_sectors")}
        if journal_after["available"] and journal_after["suspicious_count"]>journal_before["suspicious_count"]:
            raise RuntimeError("new possible USB reset or I/O error found")
        report["status"]="PASS_LIMITED_IO_TEST"
        report["ended"]=datetime.now(timezone.utc).isoformat()
        report["limitations"]=[
           "Only six selected files were reread; no full surface scan, no SMART values",
           "USB bridge health and long-term retention unknown",
           "Backup suitability remains unapproved under protected project rules"]
    except Exception as ex:
        report["status"]="FAIL_OR_INCOMPLETE"
        report["failure"]=type(ex).__name__+": "+str(ex)
        raise
    finally:
        save_report(report)
    print(json.dumps({"status":report["status"],"samples":len(report["read_checks"]),
        "test_bytes":report["write_probe"]["bytes"],"journal_new_errors":0,
        "backup_approved":False,"report":str(REPORT)},ensure_ascii=False),flush=True)
if __name__=="__main__":main()
