"""Fresh bounded reference proof. Read-only, no authority or persisted reuse."""
import time,stat
from pathlib import Path
import duplicate_reference_v4 as scanner
from jodata_core import reference_checks as core
MAX_BYTES=512*1024**2
MAX_SECONDS=30

def db_identity(home):
    return core.db_identity(home/".mixxx/mixxxdb.sqlite")

def fresh(entries,deadline,home=None):
    home=Path(home or Path.home())
    return core.fresh(entries,deadline,inventory=lambda d:scanner.inventory(home,d),
        match_file=scanner.match_file,mixxx=lambda p,d:scanner.mixxx(home,p,d),
        db_identity=lambda:db_identity(home),max_files=scanner.MAX_FILES,
        max_bytes=MAX_BYTES,max_seconds=MAX_SECONDS)

def current(proof,entries,deadline,home=None):
    home=Path(home or Path.home())
    return core.current(proof,entries,deadline,inventory=lambda d:scanner.inventory(home,d),
        db_identity=lambda:db_identity(home))
