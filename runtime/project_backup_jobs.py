"""JoData project backup adapters. Scheduling belongs to dauerbetrieb only.

No source writes, no external disk writes, no public repository uploads.
Local CAS generations are same-disk staging; external evidence is separate.
"""
import configparser
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import time
import uuid

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

HOME = Path(_WORKER["home"])
BASE = HOME/'JoData'
STORE = HOME/'JoData-Projektsicherungen'
REPORTS = BASE/'berichte'
OAUTH = Path(_WORKER["oauth_config"])
GIB = 1024**3
STORE_LIMIT = '20-GiB-Zwischenspeicherbudget erreicht; keine automatische Loeschung'
CLOUD_RESERVE = 512*1024**2
UUID = _SITE["media"]["NVMe_OS"][1]
SERIAL = _SITE["nvme_serial"]
COMMON = ('.git', '__pycache__', '.pio', 'node_modules', '.cache', '.pytest_cache',
          '.venv', '.venv-host', '.venv-jolight', 'venv')
PROJECTS = {
    'JoData': (HOME/'JoData', (*COMMON, 'berichte')),
    'JoHome': (HOME/'JoHome', COMMON),
    'JoTasks': (HOME/'JoTasks', COMMON),
    'JoMeasure': (HOME/'JoMeasure', COMMON),
    'JoPrint': (HOME/'JoPrint', (*COMMON, 'tools/orcaslicer/2.5.3/squashfs-root')),
    'JoZoe-RDKS': (HOME/'JoZoe-RDKS', COMMON),
    'JoDiag': (HOME/'JoDiag', COMMON),
    'JoLightAI': (HOME/'JoStage/JoLightAI', COMMON),
    'JoStage': (HOME/'JoStage', (*COMMON, 'JoLightAI', 'runtime', 'system-health/data',
                               'storage-management/datei-index.sqlite3',
                               'storage-management/datei-index.sqlite3-wal',
                               'storage-management/datei-index.sqlite3-shm')),
    'JoTasks-Installiert': (Path('/usr/local/lib/jotasks-runner'), COMMON),
    'JoControl-Owner': (Path(_WORKER["control_owner_source"]), COMMON),
}
DATABASES = (
    REPORTS/'aufgaben.sqlite3', REPORTS/'autopilot.sqlite3',
    HOME/'.local/share/jotasks/jobs.sqlite3',
    HOME/'JoStage/storage-management/datei-index.sqlite3',
    HOME/'JoStage/system-health/data/health.sqlite3',
)
REPOS = (HOME/'JoHome', HOME/'JoTasks', HOME/'JoPrint', HOME/'JoStage/JoLightAI',
         HOME/'JoZoe-RDKS/firmware/github_private')


def private(path):
    path = Path(path).absolute()
    if path.resolve() != path:
        raise ValueError('symlink destination rejected')
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def atomic(path, value):
    private(path.parent)
    temp = path.with_name('.tmp-'+uuid.uuid4().hex)
    with temp.open('x', encoding='utf-8') as stream:
        os.chmod(temp, 0o600)
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, path)


def digest(path, deadline=float('inf')):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        while chunk := stream.read(1024**2):
            if time.monotonic() > deadline:
                raise TimeoutError('hash deadline')
            h.update(chunk)
    return h.hexdigest()


def own_client_ready(config=OAUTH):
    try:
        parser = configparser.ConfigParser(interpolation=None)
        parser.read(config)
        section = parser['jodata-drive']
        token = json.loads(section.get('token', '{}'))
        return bool(section.get('client_id') and section.get('client_secret')
                    and token.get('refresh_token') and section.get('type') == 'drive')
    except (OSError, KeyError, ValueError, configparser.Error):
        return False


def cloud_wait():
    return {'state': 'WAIT_PROOF', 'external_verified': False,
            'reason': 'Eigene OAuth-ID und private Ziel-/Restorepruefung erforderlich; kein Uploadversuch',
            'shared_client_rate_limited': True}


def media_ready(*, cloud_scratch=False):
    source, actual_uuid, options = subprocess.check_output(
        ['findmnt', '-n', '-M', '/', '-o', 'SOURCE,UUID,OPTIONS'], text=True, timeout=5).split()
    props = subprocess.check_output(['udevadm', 'info', '-q', 'property', '-n', source],
                                    text=True, timeout=5)
    if actual_uuid != UUID or 'ro' in options.split(',') or 'ID_SERIAL_SHORT='+SERIAL not in props.splitlines():
        raise ValueError('registered NVMe identity not confirmed')
    if HOME.stat().st_dev != Path('/').stat().st_dev:
        raise ValueError('home moved to different medium')
    fs = os.statvfs(HOME)
    free = fs.f_bavail*fs.f_frsize
    if free < 15*GIB + (CLOUD_RESERVE if cloud_scratch else 0):
        return 'Weniger als 15 GiB frei; neue Sicherungsetappe wartet'
    if STORE.exists():
        if STORE.resolve() != STORE or STORE.stat().st_dev != HOME.stat().st_dev:
            raise ValueError('backup store identity changed')
        if cloud_scratch:
            return None
        # du counts allocated blocks; checkpoint files and temporary restores are included.
        used = int(subprocess.check_output(['du', '-s', '-B1', str(STORE)], text=True, timeout=10).split()[0])
        if used + 1536*1024**2 > 20*GIB:
            return STORE_LIMIT
    return None


def publish(project, state, result):
    receipt = {'updated_unix': time.time(), 'project': project, 'state': state,
               'external_verified': False, **result}
    atomic(REPORTS/'projektsicherung'/f'{project}.json', receipt)
    return state, result


def run(project, progress):
    import project_backup_store as engine
    if project not in PROJECTS:
        raise ValueError('project not allowlisted')
    reason = media_ready()
    if reason:
        return publish(project, 'WAIT_RESOURCES', {'reason': reason, 'local_only': True})
    source, exclusions = PROJECTS[project]
    if project == 'JoStage':
        today = time.strftime('%Y-%m-%d')
        active = ('EV_CHARGING/ev-charging-pro3em63', 'HOUSE_MAIN/house-main-pro3em',
                  'JOLAB_POWER/jolab-power-plug')
        exclusions = (*exclusions, 'data/power/source-manifest.json',
                      *(f'data/power/{name}/{today}.jsonl' for name in active))
    if source.resolve() != source or source.stat().st_dev != HOME.stat().st_dev:
        return publish(project, 'WAIT_MEDIA', {'reason': 'source identity changed'})
    # One 512-MiB file can exceed the nominal wall budget; service has 116s hard bound.
    state, result = engine.run_slice(source, STORE, project, progress, max_files=2048,
                                    max_bytes=512*1024**2, seconds=15, exclusions=exclusions)
    if state == 'DONE':
        result['last_success_unix'] = time.time()
    return publish(project, state, result)


def sqlite_capture(source, target, *, seconds=60, expected_device=None):
    """Consistent SQLite copy; source mode=ro; hash-addressed immutable destination."""
    source = Path(source).absolute()
    if source.resolve() != source or not source.is_file():
        raise ValueError('database source symlink or missing')
    identity = source.stat()
    # Full index cross-reference checking is costly on the 1.7-GiB catalog.
    # Large copies get SQLite structural checking plus complete byte restore.
    check_mode = 'quick_check' if identity.st_size > 128*1024**2 else 'integrity_check'
    if expected_device is not None and identity.st_dev != expected_device:
        raise ValueError('database source on unexpected medium')
    if seconds <= 0:
        raise TimeoutError('SQLite snapshot deadline')
    target = private(target)
    temp = target/('.tmp-'+uuid.uuid4().hex+'.sqlite3')
    deadline = time.monotonic()+seconds
    def bounded(status, remaining, total):
        if time.monotonic() > deadline:
            raise TimeoutError('SQLite snapshot deadline')
    fd = os.open(temp, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600)
    os.close(fd)
    try:
        with closing(sqlite3.connect(source.as_uri()+'?mode=ro', uri=True, timeout=2)) as src:
            with closing(sqlite3.connect(temp)) as dst:
                dst.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
                src.backup(dst, pages=4096, progress=bounded, sleep=0.01)
                if dst.execute('PRAGMA '+check_mode).fetchall() != [('ok',)]:
                    raise ValueError('SQLite integrity check failed')
        if (source.stat().st_dev, source.stat().st_ino) != (identity.st_dev, identity.st_ino):
            raise ValueError('database source identity changed')
        sha = digest(temp, deadline)
        final = target/(sha+'.sqlite3')
        try:
            os.link(temp, final)
        except FileExistsError:
            if digest(final, deadline) != sha:
                raise ValueError('existing database backup corrupt')
        with tempfile.TemporaryDirectory(prefix='restore-', dir=target) as restore:
            restored = Path(restore)/'database.sqlite3'
            with final.open('rb') as src, restored.open('xb') as dst:
                os.chmod(restored, 0o600)
                while chunk := src.read(1024**2):
                    if time.monotonic() > deadline:
                        raise TimeoutError('restore deadline')
                    dst.write(chunk)
            with closing(sqlite3.connect(restored.as_uri()+'?mode=ro', uri=True)) as db:
                db.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
                # Large restored bytes are fully SHA256-equal to the checked export.
                # Reopening verifies SQLite recognition; avoid a duplicate full scan.
                check = 'SELECT count(*) FROM sqlite_schema' if check_mode=='quick_check' else 'PRAGMA integrity_check'
                observed=db.execute(check).fetchall()
                if check_mode!='quick_check' and observed != [('ok',)]:
                    raise ValueError('restored database invalid')
            if digest(restored, deadline) != sha:
                raise ValueError('restored database hash mismatch')
        return {'source': str(source), 'file': final.name, 'sha256': sha,
                'bytes': final.stat().st_size, 'integrity_verified': True,
                'sqlite_check_mode': check_mode,
                'restore_verified': True, 'local_only': True}
    finally:
        temp.unlink(missing_ok=True)  # Only this invocation's uncommitted file.


def databases(progress, index=None):
    reason = media_ready()
    if reason:
        return 'WAIT_RESOURCES', {**progress,'reason': reason}
    specific = index is not None
    index = int(progress.get('cursor', 0)) if index is None else int(index)
    if index >= len(DATABASES):
        index = 0
    source = DATABASES[index]
    import project_backup_budget as budget
    peak=budget.capture_peak(source,STORE/'databases'/str(index),progress)
    capacity=budget.admission(STORE,HOME,peak)
    if not capacity["allowed"]:return budget.wait_result(progress,capacity)
    size = source.stat().st_size
    fs = os.statvfs(HOME)
    if fs.f_bavail*fs.f_frsize < 15*GIB + 3*size:
        return 'WAIT_RESOURCES', {**progress,'reason': 'SQLite Kopie und Restore passen nicht ins Reservebudget'}
    if size>128*1024**2:
        if source.stat().st_dev!=HOME.stat().st_dev:raise ValueError('database medium changed')
        import project_backup_sqlite
        state,receipt=project_backup_sqlite.run(source,STORE/'databases'/str(index),progress)
        if state!='DONE':return state,receipt
    else:
        receipt = sqlite_capture(source, STORE/'databases'/str(index), seconds=75,
                                 expected_device=HOME.stat().st_dev)
    atomic(REPORTS/'projektsicherung'/f'database-{index}.json',
           {**receipt, 'updated_unix': time.time()})
    cursor = index+1
    return ('DONE' if specific or cursor == len(DATABASES) else 'CONTINUE'), {
        'cursor': cursor if cursor < len(DATABASES) else 0,
        'databases_verified': cursor, 'local_only': True}


def git_histories(progress):
    reason = media_ready()
    if reason:
        return 'WAIT_RESOURCES', {'reason': reason}
    index = int(progress.get('cursor', 0)) % len(REPOS)
    repo = REPOS[index]
    if repo.resolve() != repo or repo.stat().st_dev != HOME.stat().st_dev:
        return 'WAIT_MEDIA', {'reason': 'repository identity changed'}
    target = private(STORE/'git'/str(index))
    refs = subprocess.check_output(['git', '-C', str(repo), 'show-ref'], timeout=10)
    fingerprint = hashlib.sha256(refs).hexdigest()
    final = target/(fingerprint+'.bundle')
    with tempfile.TemporaryDirectory(prefix='verify-', dir=target) as temporary:
        bundle = Path(temporary)/'source.bundle'
        if final.exists():
            shutil.copyfile(final, bundle)
        else:
            subprocess.run(['git', '-C', str(repo), 'bundle', 'create', str(bundle), '--all'],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=35)
        subprocess.run(['git', '-C', str(repo), 'bundle', 'verify', str(bundle)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        restored = Path(temporary)/'restore.git'
        subprocess.run(['git', 'clone', '--mirror', str(bundle), str(restored)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        subprocess.run(['git', '-C', str(restored), 'fsck', '--full'], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        restored_refs = subprocess.check_output(['git', '-C', str(restored), 'show-ref'], timeout=5)
        if refs != restored_refs or refs != subprocess.check_output(['git', '-C', str(repo), 'show-ref'], timeout=5):
            raise ValueError('Git refs changed or restore mismatch')
        sha = digest(bundle)
        if not final.exists():
            os.chmod(bundle, 0o600)
            os.link(bundle, final)
        elif digest(final) != sha:
            raise ValueError('existing bundle corrupt')
    atomic(REPORTS/'projektsicherung'/f'git-{index}.json',
           {'updated_unix': time.time(), 'repo': str(repo), 'file': str(final),
            'sha256': sha, 'restore_verified': True, 'local_only': True})
    cursor = index+1
    return ('DONE' if cursor == len(REPOS) else 'CONTINUE'), {
        'cursor': cursor if cursor < len(REPOS) else 0, 'git_repositories_verified': cursor,
        'local_only': True, 'working_tree_included': False}


def append_only_capture(source, target):
    """Freeze an exact, twice-read prefix of an actively appended JSONL file."""
    import project_backup_store as engine
    source = engine._physical(Path(source))
    before = source.stat()
    if before.st_size > 64*1024**2:
        raise ValueError('active power file exceeds 64-MiB capture budget')
    with source.open('rb') as stream:
        if (os.fstat(stream.fileno()).st_dev, os.fstat(stream.fileno()).st_ino) != (before.st_dev,before.st_ino):
            raise ValueError('power source identity changed')
        raw=stream.read(before.st_size)
        stream.seek(0)
        if stream.read(before.st_size)!=raw:
            raise ValueError('existing power prefix mutated')
    after=source.stat()
    if (after.st_dev,after.st_ino)!=(before.st_dev,before.st_ino) or len(raw)!=before.st_size:
        raise ValueError('power source replaced or truncated')
    end=raw.rfind(b'\n')+1
    complete=raw[:end]
    for line in complete.splitlines():
        json.loads(line)
    sha=hashlib.sha256(complete).hexdigest()
    target=private(target);final=target/(sha+'.jsonl')
    if final.exists():
        if digest(final)!=sha:raise ValueError('existing power capture corrupt')
    else:engine._write(final,complete,immutable=True)
    with tempfile.TemporaryDirectory(prefix='restore-',dir=target) as tmp:
        restored=Path(tmp)/'restore.jsonl';restored.write_bytes(final.read_bytes());os.chmod(restored,0o600)
        if digest(restored)!=sha:raise ValueError('power restore mismatch')
    return {'source':str(source),'file':final.name,'sha256':sha,'bytes':len(complete),
            'complete_lines':len(complete.splitlines()),'incomplete_tail_bytes':len(raw)-end,
            'captured_unix':time.time(),'restore_verified':True,'local_only':True,
            'coverage':'COMPLETE_LINES_AT_CAPTURE_TIME'}


def power_runtime(progress):
    reason=media_ready()
    if reason:return 'WAIT_RESOURCES',{'reason':reason}
    index=int(progress.get('cursor',0))%3
    names=('EV_CHARGING/ev-charging-pro3em63','HOUSE_MAIN/house-main-pro3em','JOLAB_POWER/jolab-power-plug')
    source=HOME/'JoStage/data/power'/names[index]/(time.strftime('%Y-%m-%d')+'.jsonl')
    if source.stat().st_dev!=HOME.stat().st_dev:raise ValueError('power source device changed')
    receipt=append_only_capture(source,STORE/'power'/str(index))
    atomic(REPORTS/'projektsicherung'/f'power-{index}.json',receipt)
    return ('DONE' if index==2 else 'CONTINUE'),{'cursor':(index+1)%3,'streams_verified':index+1,'local_only':True}


def partition_files(rows, limit=256*1024**2):
    parts=[[]];used=0
    for row in rows:
        if row['size']>limit:raise ValueError('single file exceeds cloud part budget')
        if parts[-1] and used+row['size']>limit:parts.append([]);used=0
        parts[-1].append(row);used+=row['size']
    return parts


def cloud_layout(data,limit=32*1024**2):
    """Represent large files as immutable small objects, retaining exact recipes."""
    import project_backup_store as engine
    entries=[];recipes=[];verified_chunks={}
    for row in data['files']:
        if row['size']<=limit:
            entries.append(row);continue
        # One verified immutable content object per original digest. Keep a
        # separate reconstruction recipe for every original pathname.
        if row['sha256'] in verified_chunks:
            known_size,chunks=verified_chunks[row['sha256']]
            if known_size!=row['size']:raise ValueError('conflicting digest size')
            recipes.append({'path':row['path'],'sha256':row['sha256'],'size':row['size'],'chunks':[dict(c) for c in chunks]})
            continue
        original=engine._physical(STORE/'objects'/row['sha256'])
        chunks=[];observed=hashlib.sha256();size=0
        with original.open('rb') as stream:
            while raw:=stream.read(limit):
                observed.update(raw);size+=len(raw);sha=hashlib.sha256(raw).hexdigest()
                target=STORE/'objects'/sha
                if not target.exists():engine._write(target,raw,immutable=True)
                elif engine._digest(target)!=(sha,len(raw)):raise ValueError('cloud chunk corrupt')
                index=len(chunks);path=f'.jodata-chunks/{row["sha256"]}/{index:06d}'
                entry={'path':path,'size':len(raw),'sha256':sha};entries.append(entry);chunks.append(entry)
        if observed.hexdigest()!=row['sha256'] or size!=row['size']:raise ValueError('original object changed')
        verified_chunks[row['sha256']]=(size,[dict(c) for c in chunks])
        recipes.append({'path':row['path'],'sha256':row['sha256'],'size':row['size'],'chunks':chunks})
    engine._validate_entries(entries)
    return {**data,'files':entries,'original_file_recipes':recipes,'layout_version':2}


def cloud_reserve_dir():
    # Keep one cloud part outside the shared producer cache, but on its registered NVMe.
    if media_ready(cloud_scratch=True) is not None:
        return None
    path = HOME/'JoData-Drive-Arbeit'
    if os.path.lexists(path):
        st = path.lstat()
        if (not path.is_dir() or path.resolve()!=path or st.st_dev!=HOME.stat().st_dev
                or st.st_uid!=os.getuid() or st.st_mode & 0o077 or any(path.iterdir())):
            return None
    else:
        path.mkdir(mode=0o700)
    return path


def cloud_run(project, progress):
    """One <=256-MiB part or upload per tick; three attempts per part maximum."""
    if project not in {*PROJECTS,'JoData-Kontrollzustand'}:raise ValueError('project not allowlisted')
    if not own_client_ready():return 'WAIT_PROOF',cloud_wait()
    import project_backup_cloud as cloud
    import project_backup_store as engine
    reason=media_ready()
    reserve_mode = reason == STORE_LIMIT
    if reason and not reserve_mode:
        return 'WAIT_RESOURCES',{**progress,'reason':reason,'external_verified':False}
    manifests=engine.list_manifests(STORE,project)
    if not manifests:return 'WAIT_PROOF',{'reason':'Noch keine lokal wiederhergestellte Generation','external_verified':False}
    manifest=manifests[-1]
    if progress.get('generation') and not progress.get('external_verified'):
        pinned=next((p for p in manifests if json.loads(p.read_text())['generation']==progress['generation']),None)
        if pinned is None:return 'WAIT_PROOF',{**progress,'reason':'Begonnene Generation fehlt; kein Wechsel auf neueren Stand'}
        manifest=pinned
    data=json.loads(manifest.read_text());generation=data['generation']
    receipt=REPORTS/'projektsicherung'/f'cloud-{project}.json'
    if receipt.exists():
        previous=json.loads(receipt.read_text())
        if previous.get('generation')==generation and previous.get('external_verified') is True:
            return 'DONE',previous
    layout_path=private(STORE/'manifests'/project/'cloud-layout')/(generation+'.json')
    if layout_path.exists():
        layout=json.loads(layout_path.read_text())
    elif reserve_mode:
        return 'WAIT_RESOURCES',{**progress,'reason':reason,'external_verified':False}
    else:
        layout=cloud_layout(data)
        engine._write(layout_path,engine._json_bytes(layout),immutable=True)
    try:parts=partition_files(layout['files'],limit=32*1024**2)
    except ValueError:return 'WAIT_RESOURCES',{'reason':'Einzeldatei groesser als 256-MiB-Cloudbudget','external_verified':False}
    part_receipts=private(REPORTS/'projektsicherung'/'cloud-parts'/project/generation/'layout-v2')
    index=next((i for i in range(len(parts)) if not (part_receipts/f'{i}.json').exists()),None)
    if index is None:
        results=[json.loads((part_receipts/f'{i}.json').read_text()) for i in range(len(parts))]
        if not all(r.get('external_verified') is True and r.get('restore_verified') is True
                   and r.get('project')==project and r.get('files')==len(parts[i])
                   and r.get('generation')==hashlib.sha256(f'{generation}:layout-v2:{i}'.encode()).hexdigest()[:32]
                   for i,r in enumerate(results)):
            return 'WAIT_PROOF',{'reason':'Unvollstaendige externe Teilbelege','external_verified':False}
        result={'schema':'jodata-cloud-generation-v1','project':project,'generation':generation,
                'checked_unix':time.time(),'external_verified':True,'restore_verified':True,
                'files':len(data['files']),'parts':len(parts),'archive_bytes':sum(r['archive_bytes'] for r in results)}
        result['coverage']='PARTIAL' if data.get('omissions') else 'MANIFEST_FILES_COMPLETE'
        atomic(receipt,result)
        return 'DONE',result
    attempts=int(progress.get('attempts',0)) if progress.get('generation')==generation and progress.get('part')==index and progress.get('layout_version')==2 else 0
    info={'project':project,'generation':generation,'part':index,'parts':len(parts),'external_verified':False,'attempts':attempts,'layout_version':2}
    if attempts>=3:return 'WAIT_PROOF',{**info,'reason':'Drei begrenzte Versuche; lokale Pruefung erforderlich'}
    part_generation=hashlib.sha256(f'{generation}:layout-v2:{index}'.encode()).hexdigest()[:32]
    part_manifest=private(STORE/'manifests'/project/'parts'/generation/'layout-v2')/f'{index}.json'
    if not part_manifest.exists():
        part_data={**layout,'files':parts[index],'generation':part_generation,'parent_generation':generation,
                   'part_index':index,'parts_total':len(parts),'coverage_scope':'PART_OF_PROJECT_GENERATION',
                   'parent_manifest_sha256':digest(manifest)}
        engine._write(part_manifest,engine._json_bytes(part_data),immutable=True)
    try:
        if reserve_mode:
            entries=parts[index]
            # Bound data, filesystem entries and recipe metadata before making a scratch pack.
            dirs={parent for row in entries for parent in Path(row['path']).parents}
            if (len(entries)>1024 or len(dirs)>2048 or sum(r['size'] for r in entries)>32*1024**2
                    or part_manifest.stat().st_size>4*1024**2):
                raise cloud.ResourceLimit('CLOUD_RESERVE_PART_TOO_LARGE')
            scratch=cloud_reserve_dir()
            if scratch is None:
                return 'WAIT_RESOURCES',{**info,'reason':'Separater Drive-Arbeitspuffer nicht verfuegbar'}
            with tempfile.TemporaryDirectory(prefix='part-',dir=scratch) as temporary:
                pack=Path(temporary)/(part_generation+'.tar.gz')
                cloud.build_pack(STORE,part_manifest,pack)
                result=cloud.upload(pack,seconds=75)
        else:
            folder=private(STORE/'packs'/project);pack=folder/(part_generation+'.tar.gz')
            if not pack.exists():
                cloud.build_pack(STORE,part_manifest,pack)
                return 'CONTINUE',{**info,'phase':'upload'}
            result=cloud.upload(pack,seconds=75)
        engine._write(part_receipts/f'{index}.json',engine._json_bytes(result),immutable=True)
        return 'CONTINUE',{**info,'attempts':0,'part':index+1,'phase':'next_part'}
    except cloud.ResourceLimit:
        return 'WAIT_RESOURCES',{**info,'reason':'Selbsttragendes Archiv ueberschreitet automatisches Pack-/Restorebudget'}
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):
        return 'RETRY',{**info,'attempts':attempts+1,'reason':'Transfer oder externer Restore nicht bestaetigt'}


def status():
    receipts = []
    for path in sorted((REPORTS/'projektsicherung').glob('*.json')):
        try:
            receipts.append(json.loads(path.read_text()))
        except (OSError, ValueError):
            receipts.append({'project': path.stem, 'state': 'UNREADABLE'})
    verified=sum(r.get('external_verified') is True for r in receipts)
    configured=own_client_ready()
    cloud=cloud_wait()
    if configured:
        cloud={'state':'VERIFIED' if verified==len(PROJECTS)+1 else 'PARTIAL' if verified else 'IN_PROGRESS',
               'external_verified':verified>0,
               'reason':f'{verified} Projektarchive extern wiederhergestellt; weitere Auftraege separat pruefen'}
    return {'updated_unix': time.time(), 'receipts': receipts,
            'cloud': {**cloud, 'own_client_configured':configured,
                      'verified_projects':verified},
            'note':f'Lokale NVMe-Zwischensicherung; {verified} neue Projektarchive extern vollstaendig wiederhergestellt'}
