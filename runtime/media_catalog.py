#!/usr/bin/env python3
"""Continue JoData metadata scans on known data volumes without reading file contents."""

import argparse
from contextlib import closing
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import time

import autopilot
import backup_verify


from jodata_core.site_config import local as _site_config
SERIALS = dict(_site_config()["worker"]["device_serials"])
DEFAULT_ROLES = tuple(role for role in SERIALS if role != 'WD20EARX_USB')


def mounted_identity(role):
    mount, uuid, _ = backup_verify.MEDIA[role]
    checked = backup_verify.verify_media({role: backup_verify.MEDIA[role]}).get(role)
    if checked is None:
        return None
    try:
        source = subprocess.check_output(['/usr/bin/findmnt', '-n', '-M', mount, '-o', 'SOURCE'],
                                         text=True, timeout=3).strip()
        if role == 'WD30_RO':
            loop = Path('/sys/class/block') / Path(source).name
            if not Path(source).name.startswith('loop') or (loop/'ro').read_text().strip() != '1':
                return None
            source = (loop/'loop'/'backing_file').read_text().strip()
        if not source.startswith('/dev/') or not stat.S_ISBLK(os.stat(source).st_mode):
            return None
        props = subprocess.check_output(['/usr/bin/udevadm','info','-q','property','-n',source],
                                        text=True, timeout=3)
        values=dict(line.split('=',1) for line in props.splitlines() if '=' in line)
        if values.get('ID_SERIAL_SHORT') != SERIALS[role]:
            return None
        if role == 'WD20EARX_USB' and values.get('ID_ATA_SMART_ACCESS') != 'none':
            # Volume properties may inherit the device flag at the next partition event.
            parent = subprocess.check_output(['/usr/bin/lsblk','-nro','PKNAME',source],text=True,timeout=3).strip()
            if not parent or '/' in parent:
                return None
            inherited = subprocess.check_output(['/usr/bin/udevadm','info','-q','property','-n','/dev/'+parent],
                                                 text=True,timeout=3)
            if 'ID_ATA_SMART_ACCESS=none' not in inherited.splitlines():
                return None
    except (OSError, subprocess.SubprocessError):
        return None
    return (Path(mount), uuid, checked['device'])


def disjoint_roots(root, reserved):
    """Reuse established scope owners and split only ancestors of reserved roots."""
    if any(root.is_relative_to(other) for other in reserved):
        return []
    if not any(other.is_relative_to(root) for other in reserved):
        return [root]
    out = []
    with os.scandir(root) as stream:
        for entry in stream:
            if entry.is_dir(follow_symlinks=False):
                out.extend(disjoint_roots(Path(entry.path), reserved))
    return sorted(out)


def scope_plan(mount, reserved, device):
    """Partition a confirmed volume into recursive trees and direct-file roots.

    Reserved paths retain their existing recursive owner. Ancestors are
    scanned for direct regular files only, never for descendant files.
    """
    mount=Path(mount);reserved=set(map(Path,reserved));plan={}
    if any(mount!=r and mount.is_relative_to(r) for r in reserved):
        raise ValueError("Reserved ancestor outside volume")
    def visit(root):
        if root in reserved or not any(r.is_relative_to(root) for r in reserved):
            plan[root]=False
            return
        plan[root]=True
        with autopilot.scoped_directory(mount,root,device) as fd, os.scandir(fd) as stream:
            for entry in stream:
                info=entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode) and info.st_dev==device:
                    visit(root/entry.name)
    visit(mount)
    return plan


def plan_compatible(db, plan):
    existing={Path(row[0]):autopilot.scope_is_shallow(db,row[0])
              for row in db.execute('SELECT root FROM scopes')}
    return not any((root==old and shallow!=old_shallow) or
                   (root!=old and ((root.is_relative_to(old) and not old_shallow) or
                                   (old.is_relative_to(root) and not shallow)))
                   for root,shallow in plan.items() for old,old_shallow in existing.items())


def coverage_complete(db, plan, device):
    return bool(plan) and plan_compatible(db,plan) and all(
        db.execute("SELECT 1 FROM scopes WHERE root=? AND device=? AND state='COMPLETE' AND errors=0",
                   (str(root),device)).fetchone() is not None
        and db.execute("SELECT 1 FROM dirs WHERE root=? LIMIT 1",(str(root),)).fetchone() is None
        and autopilot.scope_is_shallow(db,root)==shallow
        for root,shallow in plan.items())


def scan_volume(db, role, *, max_files, max_seconds):
    medium = mounted_identity(role)
    if medium is None:
        return {'role':role,'state':'IDENTITY_UNCONFIRMED','indexed':0}
    mount, uuid, device = medium
    try:
        plan=scope_plan(mount,autopilot.DEFAULT_ROOTS,device)
    except (OSError,ValueError):
        return {'role':role,'state':'SCOPE_PLAN_UNAVAILABLE','indexed':0}
    roots=sorted(plan)
    # Only direct-file ancestors may coexist with a descendant. Never
    # silently change an established scope's mode or overwrite its rows.
    if not plan_compatible(db,plan):
        return {'role':role,'state':'SCOPE_OVERLAP','indexed':0}
    if mounted_identity(role) != medium:
        return {'role':role,'state':'IDENTITY_CHANGED','indexed':0}
    result=autopilot.scan(db, list(map(str,roots)), max_files=max_files,
                          max_seconds=max_seconds, rescan_days=30,
                          shallow_roots=[str(root) for root in roots if plan[root]],
                          refresh_changed=role in {"Toshiba_SATA","WD1003"})
    current=set(map(str,roots))
    scope_counts={}
    total=0
    errors=0
    for path,generation,state,read_errors in db.execute('SELECT root,generation,state,errors FROM scopes'):
        if path not in current:
            continue
        scope_counts[state]=scope_counts.get(state,0)+1
        errors+=read_errors
        total+=db.execute('SELECT count(*) FROM files WHERE root=? AND generation=?',(path,generation)).fetchone()[0]
    identity_state='OK' if mounted_identity(role)==medium else 'IDENTITY_CHANGED'
    try:
        stable=identity_state=='OK' and scope_plan(mount,autopilot.DEFAULT_ROOTS,device)==plan
    except (OSError,ValueError):
        stable=False
    complete=stable and not result['warnings'] and coverage_complete(db,plan,device)
    return {'role':role,'state':identity_state,'uuid':uuid,'indexed':result['new_metadata_entries'],
            'coverage_complete':complete,'direct_file_scopes':sum(plan.values()),
            'catalog_files':total,'scope_counts':scope_counts,'planned_scopes':len(roots),
            'scan_warnings':len(result['warnings']),'metadata_errors':errors}


def scheduled_slice(db):
    """Give one registered data volume a short turn on each AutoPilot run."""
    db.execute('CREATE TABLE IF NOT EXISTS media_schedule (id INTEGER PRIMARY KEY, next_role INTEGER NOT NULL)')
    current=db.execute('SELECT next_role FROM media_schedule WHERE id=1').fetchone()
    index=(current[0] if current else 0) % len(DEFAULT_ROLES)
    db.execute('INSERT INTO media_schedule VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET next_role=excluded.next_role',
               ((index+1)%len(DEFAULT_ROLES),))
    db.commit()
    return scan_volume(db,DEFAULT_ROLES[index],max_files=300,max_seconds=5)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--role',choices=tuple(SERIALS),action='append')
    parser.add_argument('--max-files',type=int,default=1500,help='Limit per volume')
    parser.add_argument('--max-seconds',type=int,default=10,help='Limit per volume')
    options=parser.parse_args()
    if not 1<=options.max_files<=10000 or not 1<=options.max_seconds<=20:
        parser.error('Limits per volume: 1–10000 files and 1–20 seconds')
    with autopilot.LOCK.open('rb') as log_lock:
        try:
            fcntl.flock(log_lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            print(json.dumps({'state':'AUTOPILOT_RUNNING'}))
            return 1
        with closing(autopilot.database(autopilot.DATABASE)) as db:
            started=time.monotonic()
            for role in dict.fromkeys(options.role or DEFAULT_ROLES):
                print(json.dumps(scan_volume(db,role,max_files=options.max_files,
                                             max_seconds=options.max_seconds)),flush=True)
            print(json.dumps({'state':'BATCH_FINISHED','elapsed_seconds':round(time.monotonic()-started,2),
                              'scope':'metadata only'}),flush=True)
    return 0


if __name__=='__main__':
    raise SystemExit(main())
