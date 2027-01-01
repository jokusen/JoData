"""Private archive of verified SQLite exports, Git bundles and live prefixes.

No controller restore is ever executed. Generated artifacts only enter CAS.
"""
import gzip
import hashlib
import json
import os
import re
import stat
from pathlib import Path
import tempfile
import time
import uuid
import project_backup_jobs as jobs
import project_backup_store as cas

PROJECT='JoData-Kontrollzustand'


def compress_object(source,objects,seconds=75):
    source=cas._physical(Path(source));objects=cas._private_dir(objects)
    deadline=time.monotonic()+seconds
    temp=objects/('.compress-'+uuid.uuid4().hex)
    initial=source.stat()
    original=hashlib.sha256();written=0
    try:
        with temp.open('xb') as target:
            os.chmod(temp,0o600)
            with gzip.GzipFile(fileobj=target,mode='wb',filename='',mtime=0,compresslevel=1) as output,source.open('rb') as stream:
                while chunk:=stream.read(1024**2):
                    if time.monotonic()>deadline:raise TimeoutError('compression budget')
                    written+=len(chunk)
                    if written>initial.st_size:raise ValueError('export grew past admitted size')
                    original.update(chunk);output.write(chunk)
            target.flush();os.fsync(target.fileno())
        if cas._identity(initial)!=cas._identity(source.stat()):raise ValueError('verified export changed')
        checked=hashlib.sha256();restored_bytes=0
        with gzip.open(temp,'rb') as stream:
            while chunk:=stream.read(1024**2):
                if time.monotonic()>deadline:raise TimeoutError('decompression budget')
                checked.update(chunk);restored_bytes+=len(chunk)
        if checked.digest()!=original.digest() or restored_bytes!=initial.st_size:raise ValueError('database compression restore mismatch')
        sha,size=cas._digest(temp)
        final=objects/sha
        if final.exists():
            if cas._digest(final)!=(sha,size):raise ValueError('compressed object corrupt')
        else:os.link(temp,final)
        return {'sha256':sha,'size':size,'original_sha256':original.hexdigest(),'original_bytes':initial.st_size}
    finally:temp.unlink(missing_ok=True)


def database_object(index,progress):
    # A previous observation is never a checkpoint or a fresh proof.
    if "db_history" in progress or "db_history_preview" in progress:
        progress = dict(progress)
        progress.pop("db_history",None)
        progress.pop("db_history_preview",None)
    return _archive_database(index, progress)


def _archive_database(index, progress):
    reason=jobs.media_ready()
    # The store ceiling constrains additional allocation, not verification
    # of a previously materialized archive. All other media/reserve failures
    # still prevent work. No new archive, receipt or scratch file is written
    # in the store-full branch.
    if reason and reason!=jobs.STORE_LIMIT:
        return 'WAIT_RESOURCES',{**progress,'reason':reason}
    receipt=jobs.REPORTS/'projektsicherung'/f'database-{index}.json'
    if not receipt.exists():return 'WAIT_PROOF',{'reason':'Konsistenter SQLite-Export fehlt'}
    row=json.loads(receipt.read_text())
    if row.get('restore_verified') is not True:return 'WAIT_PROOF',{'reason':'SQLite-Restorebeleg fehlt'}
    import project_backup_stream_job as stream_job
    import project_backup_budget as budget
    source,ident=stream_job.source_for(jobs,index,row)
    def observe_history():
        import retention_evidence
        try:
            review = retention_evidence.database_history(jobs, index, row, source, ident)
        except (OSError, ValueError, RuntimeError, TypeError, KeyError, IndexError):
            review = {"decision": "NEEDS_PROOF", "reason": "OBSERVATION_UNAVAILABLE",
                      "approved_bytes": 0}
        return review

    def completed(outcome):
        state, result = outcome
        if state != "DONE":
            return outcome
        return state, {**result, "db_history": observe_history()}

    reused=stream_job.reuse_existing(jobs,index,row,source,ident)
    if reused is not None:
        # The previous reuse routine verifies all compressed and original
        # bytes. Also bind the current producer receipt before reporting DONE.
        if json.loads(cas._physical(receipt).read_text())!=row:
            raise ValueError('EXPORT_RECEIPT_CHANGED')
        if reason==jobs.STORE_LIMIT:
            return completed((reused[0],{**reused[1],'additional_archive_bytes':0,
                              'store_full_read_only_reuse':True}))
        return completed(reused)
    if reason:
        # Distinguish current diagnostic metadata from a completed archive.
        return 'WAIT_RESOURCES',{**progress,'reason':reason,'db_history_preview':observe_history()}
    if stream_job.select_method(source.stat().st_size)=='gzip-members-v1':
        return completed(stream_job.tick(jobs,index,row,progress))
    capacity=budget.admission(jobs.STORE,jobs.HOME,budget.archive_peak(source.stat().st_size))
    if not capacity['allowed']:return budget.wait_result(progress,capacity)
    if cas._digest(source)[0]!=row['sha256']:raise ValueError('database export hash changed')
    result=compress_object(source,jobs.STORE/'objects')
    # Split large compressed objects into portable parts that fit one transfer.
    chunks=[]
    if result['size']>128*1024**2:
        with (jobs.STORE/'objects'/result['sha256']).open('rb') as stream:
            while raw:=stream.read(64*1024**2):
                sha=hashlib.sha256(raw).hexdigest();obj=jobs.STORE/'objects'/sha
                if not obj.exists():cas._write(obj,raw,immutable=True)
                elif cas._digest(obj)!=(sha,len(raw)):raise ValueError('compressed chunk corrupt')
                chunks.append({'sha256':sha,'size':len(raw)})
    else:chunks=[{'sha256':result['sha256'],'size':result['size']}]
    import project_backup_role as role
    if jobs.STORE == role.STORE:
        role.require(jobs.STORE)
    jobs.atomic(jobs.REPORTS/'projektsicherung'/f'compressed-database-{index}.json',
                {**result,'chunks':chunks,'source_export_sha256':row['sha256'],'restore_verified':True})
    return completed(('DONE',{'compressed_bytes':result['size'],'restore_verified':True,'local_only':True}))


RESTORE_BLOCK=8*1024**2

def restore_large_entry(store,root,entry,deadline):
    """Physically write, fsync and independently reread each ordered block.
    No full materialized file claim; the aggregate reread SHA binds all bytes.
    """
    src=cas._physical(store/"objects"/entry["sha256"])
    st=src.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_size!=entry["size"]:
        raise ValueError("control source identity")
    ident=cas._identity(st)
    raw_hash=hashlib.sha256();restored_hash=hashlib.sha256();total=0
    fd=os.open(src,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as source:
        if cas._identity(os.fstat(source.fileno()))!=ident:raise ValueError("control source changed")
        while raw:=source.read(RESTORE_BLOCK):
            if time.monotonic()>=deadline:raise TimeoutError("control block restore budget")
            raw_hash.update(raw)
            # Unique private directory; only our own temporary block is removed.
            with tempfile.TemporaryDirectory(prefix="block-",dir=root) as tmp:
                target=Path(tmp)/"restored.block"
                with target.open("xb") as out:
                    os.fchmod(out.fileno(),0o600);out.write(raw);out.flush();os.fsync(out.fileno())
                if target.stat().st_size!=len(raw):raise ValueError("control block size")
                with target.open("rb") as inp:
                    readback=inp.read(len(raw)+1)
                if readback!=raw:raise ValueError("control block restore mismatch")
                restored_hash.update(readback);total+=len(readback)
                if {p.name for p in Path(tmp).iterdir()}!={"restored.block"}:raise ValueError("control block file set")
        if cas._identity(os.fstat(source.fileno()))!=ident:raise ValueError("control source changed")
    if cas._identity(src.lstat())!=ident:raise ValueError("control source changed")
    if total!=entry["size"] or raw_hash.hexdigest()!=entry["sha256"] or restored_hash.hexdigest()!=entry["sha256"]:
        raise ValueError("control aggregate restore mismatch")
    if time.monotonic()>=deadline:raise TimeoutError("control block restore budget")


def verify_control_sequential(store,manifest,*,seconds=65):
    """Bounded physical readback, full files or ordered blocks, with exact hashes.
    Neither a simultaneously materialized generation nor a full large-file restore
    is claimed. Independent external pack restore remains unchanged.
    """
    import project_backup_budget as budget
    entries=json.loads(cas._physical(manifest).read_text())["files"]
    cas._validate_entries(entries)
    paths={cas._safe_relative(e["path"]) for e in entries}
    for path in paths:
        if any(parent in paths for parent in path.parents):
            raise ValueError("control file/ancestor collision")
    deadline=time.monotonic()+seconds
    checked=0;total=0;block_files=0
    for entry in entries:
        if time.monotonic()>=deadline:raise TimeoutError("control restore budget")
        cap=budget.admission(store,jobs.HOME,min(entry["size"],RESTORE_BLOCK)+budget.OVERHEAD)
        if not cap["allowed"]:
            return None,cap
        with tempfile.TemporaryDirectory(prefix="verify-control-",dir=cas._private_dir(store/"staging")) as tmp:
            root=Path(tmp)
            if entry["size"]>RESTORE_BLOCK:
                restore_large_entry(store,root,entry,deadline);block_files+=1
                if list(root.iterdir()):raise ValueError("control scratch not empty")
            else:
                cas._restore_file(store,root,entry)
                cas._restore_set(root,[entry])
        checked+=1;total+=entry["size"]
    if time.monotonic()>=deadline:raise TimeoutError("control restore budget")
    return {"files":checked,"bytes":total,"verified":True,
            "verification_mode":"sequential_physical_block_readback" if block_files else "sequential_exact_file_restore",
            "block_files":block_files},None


def cloud_database_updates(store,reports,recipes):
    """Compare only with the latest completed, locally verified cloud receipt.
    This is scheduling metadata, not a new external restore proof.
    """
    receipt=reports/f"cloud-{PROJECT}.json"
    if not receipt.exists():return {}
    r=json.loads(cas._physical(receipt).read_text())
    g=r.get("generation")
    if (r.get("schema")!="jodata-cloud-generation-v1" or r.get("project")!=PROJECT
            or r.get("external_verified") is not True or r.get("restore_verified") is not True
            or not isinstance(g,str) or not re.fullmatch("[0-9a-f]{32}",g)):return {}
    paths=list((store/"manifests"/PROJECT).glob("*-"+g+".json"))
    if len(paths)!=1:return {}
    previous=json.loads(cas._physical(paths[0]).read_text())
    if previous.get("generation")!=g or previous.get("project")!=PROJECT or previous.get("restore_verified") is not True:return {}
    def hashes(rows):
        result={}
        for x in rows:
            i=x["database_index"];h=x["decompressed_sha256"]
            if type(i) is not int or not 0<=i<len(jobs.DATABASES) or i in result or not isinstance(h,str) or not re.fullmatch("[0-9a-f]{64}",h):
                raise ValueError("control recipe identity")
            result[i]=h
        return result
    old=hashes(previous.get("database_restore_recipes",[]));new=hashes(recipes)
    return {"cloud_reference_generation":g,"cloud_database_updates":sorted(i for i,h in new.items() if old.get(i)!=h)}


def publish(progress):
    reason=jobs.media_ready()
    if reason:return 'WAIT_RESOURCES',{'reason':reason}
    import project_backup_role as role
    hdd = jobs.STORE == role.STORE
    if hdd:
        import project_backup_budget as budget
        cap = budget.admission(jobs.STORE, jobs.HOME, 96*1024**2)
        if not cap['allowed']:
            return budget.wait_result(progress, cap)
    entries=[];missing=[];recipes=[]
    reports=jobs.REPORTS/'projektsicherung'
    for kind,count in [('compressed-database',len(jobs.DATABASES)),('git',len(jobs.REPOS)),('power',3)]:
        for index in range(count):
            p=reports/f'{kind}-{index}.json'
            if not p.exists():missing.append(f'{kind}-{index}');continue
            row=json.loads(p.read_text())
            if row.get('restore_verified') is not True:missing.append(f'{kind}-{index}');continue
            if kind=='compressed-database':
                dbreceipt=reports/f'database-{index}.json'
                if json.loads(dbreceipt.read_text())['sha256']!=row['source_export_sha256']:missing.append(f'{kind}-{index}-stale');continue
                names=[]
                for part,chunk in enumerate(row['chunks']):
                    name=f'sqlite/{index}.sqlite3.gz.part{part:05d}'
                    entries.append({'path':name,**chunk});names.append(name)
                recipes.append({'database_index':index,'concatenate_in_order':names,'compressed_sha256':row['sha256'],
                                'decompressed_sha256':row['original_sha256'],'decompressed_bytes':row['original_bytes']})
                continue
            else:
                if kind == 'git' and hdd:
                    source = role.legacy_git(jobs.STORE, index, row)
                else:
                    source=Path(row['file']) if kind=='git' else jobs.STORE/'power'/str(index)/row['file']
                if hdd and kind == 'power' and (not isinstance(row['file'], str)
                        or row['file'] != row['sha256']+'.jsonl' or not re.fullmatch('[0-9a-f]{64}', row['sha256'])):
                    raise ValueError('power receipt identity')
                source=cas._physical(source);source.relative_to(jobs.STORE)
                if hdd and source.stat().st_dev != jobs.STORE.stat().st_dev:
                    raise ValueError('auxiliary store device')
                sha,size=cas._digest(source)
                if sha!=row['sha256']:raise ValueError('verified auxiliary artifact changed')
                final=cas._private_dir(jobs.STORE/'objects')/sha
                if not final.exists():os.link(source,final)
                elif cas._digest(final)!=(sha,size):raise ValueError('auxiliary CAS object corrupt')
                name=f'{kind}/{index}'+('.bundle' if kind=='git' else '.jsonl')
            entries.append({'path':name,'sha256':sha,'size':size})
    if not entries:return 'WAIT_PROOF',{'reason':'Noch keine Kontrollzustandsbelege'}
    data={'schema':'jodata-project-cas-v1','project':PROJECT,'generation':uuid.uuid4().hex,
          'created_unix':time.time(),'files':entries,'omissions':[{'path':x,'reason':'missing_verified_artifact'} for x in missing],
          'exclusions':[],'restore_verified':True,'local_only':True,'restore_rule':'Never automatically restore jobs/grants/tombstones. Decompress SQLite copies, verify original hashes and use reviewed recovery procedure.'}
    data['database_restore_recipes']=recipes
    existing=cas.list_manifests(jobs.STORE,PROJECT)
    unchanged=next((p for p in reversed(existing) if (lambda d:d['files']==entries and d['omissions']==data['omissions'] and d.get('database_restore_recipes',[])==recipes)(json.loads(p.read_text()))),None)
    path=unchanged or jobs.STORE/'manifests'/PROJECT/(str(time.time_ns())+'-'+data['generation']+'.json')
    raw = cas._json_bytes(data)
    if hdd and len(raw) > 32*1024**2:
        return 'WAIT_RESOURCES', {**progress, 'reason': 'HDD_CONTROL_MANIFEST_LIMIT'}
    temporary=cas._private_dir(jobs.STORE/'staging')/('control-'+uuid.uuid4().hex+'.json')
    try:
        cas._write(temporary,raw,immutable=True)
        verified,cap=verify_control_sequential(jobs.STORE,temporary)
        if verified is None:
            import project_backup_budget as budget
            return budget.wait_result(progress,cap)
        if not unchanged:cas._write(path,raw,immutable=True)
    finally:temporary.unlink(missing_ok=True)
    result={'project':PROJECT,'state':'DONE','files':len(entries),'restore_verified':verified['files'],
            'coverage':'PARTIAL' if missing else 'VERIFIED_ARTIFACTS_COMPLETE','missing':missing,
            'local_only':True,'updated_unix':time.time(),'manifest':str(path.relative_to(jobs.STORE)),
            'verification_mode':verified['verification_mode'],'block_files':verified['block_files'],
            **cloud_database_updates(jobs.STORE,reports,recipes)}
    if hdd:
        role.require(jobs.STORE)
    jobs.atomic(reports/'control.json',result)
    return 'DONE',result
