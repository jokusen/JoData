"""Execute the exact operator-approved NVMe batch while retaining both existing copies."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
PROJECT = Path(_SITE["legacy"]["project"])
import autopilot
import backup_verify
import media_catalog


ROOT = Path(_SITE["legacy"]["root"])
REPORT=PROJECT/'berichte/NVMe_Freigabeliste_2026-11-27.json'
RECEIPT=PROJECT/'berichte/NVMe_Bereinigung_Ausfuehrung_2026-11-27.jsonl'
PIN = _SITE["legacy"]["pin"]
KEEPERS=('SanDisk_RO','WD1003')
GOAL=90*1024**3


def free_bytes():
    current=os.statvfs(ROOT)
    return current.f_bavail*current.f_frsize


from jodata_core.file_proof import inode_fields


def assert_identity():
    media=backup_verify.verify_media()
    roles=('NVMe_OS',*KEEPERS)
    if any(role not in media for role in roles) or len({media[role]['device'] for role in roles})!=3:
        raise RuntimeError('Datenträger sind nicht in den erwarteten getrennten Rollen eingehängt.')
    if any(media_catalog.mounted_identity(role) is None for role in KEEPERS):
        raise RuntimeError('Seriennummer und UUID eines Aufbewahrungsmediums weichen ab.')
    source=subprocess.check_output(['/usr/bin/findmnt','-n','-M','/','-o','SOURCE'],text=True,timeout=4).strip()
    properties=subprocess.check_output(['/usr/bin/udevadm','info','-q','property','-n',source],text=True,timeout=4)
    if ('ID_SERIAL_SHORT='+_SITE['nvme_serial']) not in properties.splitlines():
        raise RuntimeError('NVMe-Seriennummer weicht ab.')
    return {k:media[k] for k in roles}


from jodata_core.approval_io import audit


def run_batch(entries, stream):
    before=free_bytes()
    baseline=assert_identity()
    removed=0
    audit(stream,'START',available_bytes=before,pinned_manifest_sha256=PIN,goal_bytes=GOAL)
    for index,entry in enumerate(entries,1):
        if free_bytes()>=GOAL:
            break
        if assert_identity()!=baseline:
            raise RuntimeError('Datenträger oder Mount änderte sich.')
        source=Path(entry['source'])
        expected=entry['sha256']
        size=entry['bytes']
        if not source.is_relative_to(ROOT) or not backup_verify.no_link_dir(source.parent):
            raise RuntimeError('Datei liegt außerhalb der gebundenen NVMe-Quelle.')
        if set(entry['copy_paths'])!=set(KEEPERS):
            raise RuntimeError('Die erwarteten Aufbewahrungsrollen fehlen.')
        deadline=time.monotonic()+170
        for role,path in (('NVMe_OS',str(source)),*entry['copy_paths'].items()):
            current=baseline[role]
            digest,_=backup_verify.checked_digest(path,current['root'],size,deadline,current['device'],
                                                  max_single_bytes=size)
            if digest!=expected:
                raise RuntimeError('Erneuter Vollhash weicht ab.')
        if assert_identity()!=baseline:
            raise RuntimeError('Aufbewahrungsmedien änderten sich nach der Rücklesung.')
        with autopilot.scoped_directory(ROOT,source.parent,baseline['NVMe_OS']['device']) as parent:
            use=subprocess.run(['/usr/bin/fuser','-s',str(source)],capture_output=True,timeout=4)
            if use.returncode!=1 or use.stderr:
                raise RuntimeError('Die Datei ist in Verwendung oder der Prozessnachweis ist unklar.')
            current=os.stat(source.name,dir_fd=parent,follow_symlinks=False)
            if (not stat.S_ISREG(current.st_mode) or current.st_uid!=os.getuid() or current.st_nlink!=1
                    or inode_fields(current)!=tuple(entry['observed_source_fingerprint'])
                    or inode_fields(source.lstat())!=inode_fields(current)):
                raise RuntimeError('Die gebundene Dateiidentität änderte sich.')
            audit(stream,'INTENT',ordinal=index,path=str(source),sha256=expected)
            os.unlink(source.name,dir_fd=parent)
            os.fsync(parent)
        removed+=1
        audit(stream,'REMOVED',ordinal=index,path=str(source),size=size,available_bytes=free_bytes())
        print(json.dumps({'removed':removed,'available_bytes':free_bytes(),'goal_bytes':GOAL}),flush=True)
    after=free_bytes()
    audit(stream,'COMPLETE' if after>=GOAL else 'BELOW_GOAL',files_removed=removed,
          available_bytes=after,actual_delta_available_bytes=after-before)
    return 0 if after>=GOAL else 1


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute',action='store_true')
    parser.add_argument('--approved-manifest-sha256')
    args=parser.parse_args()
    raw=REPORT.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=PIN:
        raise RuntimeError('Abweichende NVMe-Freigabeliste.')
    approved=[e for e in json.loads(raw)['entries'] if e['proposed'] and all(e['checks'].values())]
    if len(approved)!=27 or len({e['source'] for e in approved})!=27:
        raise RuntimeError('Umfang der Liste weicht ab.')
    if not args.execute:
        print(json.dumps({'state':'PREVIEW','prepared_files':len(approved),'manifest_sha256':PIN}))
        return 0
    if args.approved_manifest_sha256!=PIN or os.uname().nodename!=_SITE['legacy']['host'] or os.getuid()!=_SITE['legacy']['uid']:
        raise RuntimeError('Freigabe, Host oder Benutzer stimmt nicht überein.')
    if not backup_verify.no_link_dir(RECEIPT.parent):
        raise RuntimeError('Berichtverzeichnis nicht bestätigt.')
    flags=os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY
    fd=os.open(RECEIPT,flags,0o600)
    with os.fdopen(fd,'w',encoding='utf-8') as stream:
        try:
            return run_batch(approved,stream)
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as error:
            audit(stream,'STOP',error_type=type(error).__name__,available_bytes=free_bytes())
            print(f'Abbruch: {type(error).__name__}',file=sys.stderr)
            return 2


if __name__=='__main__':
    raise SystemExit(main())
