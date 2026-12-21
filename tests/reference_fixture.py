"""Synthetic test adapter. No installed application or live data."""
from pathlib import Path
from jodata import reference_checks as c
MAX_FILES=40000
SMALL_FILE=2*1024**2
MAX_FILE=64*1024**2
CHUNK=256*1024
SLICE_BYTES=96*1024**2
SLICE_FILES=8000
MAX_BYTES=512*1024**2
MAX_SECONDS=30
digest=c.digest
def inventory(home,deadline):
    return c.inventory([home/"refs",home/"music-index"],deadline,
        skip_dirs={".git"},suffixes={".json"},max_files=MAX_FILES,
        max_file=MAX_FILE,small_file=SMALL_FILE)
def match_file(row,patterns,deadline=None):
    return c.match_file(row,patterns,deadline,chunk=CHUNK,max_file=MAX_FILE)
def mixxx(home,patterns,deadline):
    return c.mixxx(home/"music-index"/"tracks.sqlite",patterns,deadline)
def step(home,entries,state=None,seconds=25):
    return c.step(entries,state,seconds,inventory=lambda d:inventory(home,d),
        match_file=match_file,mixxx=lambda p,d:mixxx(home,p,d),
        max_files=MAX_FILES,slice_files=SLICE_FILES,slice_bytes=SLICE_BYTES)
def db_identity(home):
    return c.db_identity(home/"music-index"/"tracks.sqlite")
def fresh(entries,deadline,home):
    return c.fresh(entries,deadline,inventory=lambda d:inventory(home,d),
        match_file=match_file,mixxx=lambda p,d:mixxx(home,p,d),
        db_identity=lambda:db_identity(home),max_files=MAX_FILES,
        max_bytes=MAX_BYTES,max_seconds=MAX_SECONDS)
def current(proof,entries,deadline,home):
    return c.current(proof,entries,deadline,inventory=lambda d:inventory(home,d),
        db_identity=lambda:db_identity(home))
