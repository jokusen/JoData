"""Read-only surviving-workload observation for cooperative scheduling.

Use only while holding the existing JoData tick lock. Never stop or grant
work. A negative observation is not proof of isolation or authorization.
"""
from contextlib import closing
import os
from pathlib import Path
import re
import sqlite3
import subprocess

UNIT=re.compile(r"jotasks-project-[0-9a-f]{32}\.service\Z")
DB=Path.home()/".local/share/jotasks/jobs.sqlite3"
UNKNOWN="JOTASKS_WORKLOAD_UNKNOWN"
BUSY="JOTASKS_WORKLOAD_PRESENT"

def listed_units(raw, *, jobs=False):
    if len(raw)>65536:raise ValueError("LIST_LIMIT")
    for line in raw.splitlines():
        fields=line.split()
        if not fields:continue
        if jobs:
            if len(fields)!=4 or not fields[0].isdigit():raise ValueError("JOB_LIST")
            name=fields[1]
        else:
            if len(fields)<4:raise ValueError("UNIT_LIST")
            name=fields[0]
        if name.startswith("jotasks-project-"):
            if not UNIT.fullmatch(name):raise ValueError("UNIT_NAME")
            return True
        if not jobs:raise ValueError("UNIT_FILTER")
    return False

def command(*args):
    return subprocess.check_output(("/usr/bin/systemctl","--user",*args),
        stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL,text=True,timeout=2,
        env={**os.environ,"LC_ALL":"C","SYSTEMD_COLORS":"0","SYSTEMD_PAGER":"cat"})

def reason():
    try:
        uid=os.getuid()
        if uid==0:return UNKNOWN
        group=Path(f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice")
        if not group.is_dir() or group.is_symlink():return UNKNOWN
        if not DB.is_file() or DB.is_symlink():return UNKNOWN
        with closing(sqlite3.connect(DB.as_uri()+"?mode=ro",uri=True,timeout=.2)) as c:
            c.execute("PRAGMA query_only=ON")
            row=c.execute("""SELECT EXISTS(SELECT 1 FROM project_development_jobs p
              JOIN jobs j ON j.id=p.job_id WHERE p.unit IS NOT NULL
              AND j.status IN ('running','paused'))""").fetchone()
        if row!=(0,):return BUSY
        if listed_units(command("list-units","--all","--type=service","--plain",
            "--no-legend","--no-pager","jotasks-project-*.service")):return BUSY
        if listed_units(command("list-jobs","--no-legend","--no-pager"),jobs=True):return BUSY
        for p in group.iterdir():
            if p.name.startswith("jotasks-project-"):
                return BUSY if UNIT.fullmatch(p.name) else UNKNOWN
        return None
    except (OSError,ValueError,TypeError,AttributeError,sqlite3.Error,subprocess.SubprocessError):
        return UNKNOWN
