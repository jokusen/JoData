"""Read-only planning audit; never grants authority or changes source files.
Metadata snapshot binds bounded slices. Existing destructive execution is unchanged.
"""
import codecs,hashlib,json,os,sqlite3,stat,time
from pathlib import Path
from contextlib import closing
import genehmigte_dublettencharge as old
import backup_verify as bv
from jodata_core import reference_checks as core
MAX_FILES=40000
SMALL_FILE=2*1024**2
MAX_FILE=64*1024**2
CHUNK=256*1024
SLICE_BYTES=96*1024**2
SLICE_FILES=8000
from jodata_core.reference_checks import need
from jodata_core.reference_checks import fp
def roots(home):
    return [p for p in (home/"JoStage",home/"JoTasks",home/"JoHome",home/".config/vlc",home/".local/share/vlc",home/".config/QLC+",home/".mixxx") if p.is_dir()]
from jodata_core.reference_checks import digest
def inventory(home,deadline):
    return core.inventory(roots(home),deadline,skip_dirs=old.SKIP_DIRS,
        suffixes=old.REFERENCE_SUFFIXES,max_files=MAX_FILES,
        max_file=MAX_FILE,small_file=SMALL_FILE)
from jodata_core.reference_checks import match_patterns
def match_file(row,patterns,deadline=None):
    return core.match_file(row,patterns,deadline,chunk=CHUNK,max_file=MAX_FILE)
def mixxx(home,patterns,deadline):
    return core.mixxx(home/".mixxx/mixxxdb.sqlite",patterns,deadline)
def step(home,entries,state=None,seconds=25):
    return core.step(entries,state,seconds,inventory=lambda d:inventory(home,d),
        match_file=match_file,mixxx=lambda p,d:mixxx(home,p,d),
        max_files=MAX_FILES,slice_files=SLICE_FILES,slice_bytes=SLICE_BYTES)
