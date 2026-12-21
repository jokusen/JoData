#!/usr/bin/env python3
"""JoData v1.2: echte Platzfresser und Duplikate – niemals automatisch löschen.

Stufe A: nur Metadaten und gleiche Größe/Name.
Stufe B: wenige Stichproben der Dateibytes. Ungleiche Samples widerlegen
identischen Inhalt; gleiche Samples sind KEIN Duplikatbeweis.
Stufe C: voller SHA-256 auf allen für die Gruppe geprüften Dateien.
Eine technische Doppelung ist KEINE Lösch-, Backup- oder Umzugsfreigabe.
"""
import argparse
import csv
import io
from collections import Counter,defaultdict
from datetime import datetime,timezone,timedelta
import hashlib
import heapq
import html
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import time

import backup_verify as bv
import enrich
import protection

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

BASE=Path(__file__).resolve().parent
REPORTS=BASE/"berichte"
DB=REPORTS/"autopilot.sqlite3"
POLICY="READ_ONLY_DUPLICATE_CONTENT_PROOF_NO_DELETE_OR_MOVE"
GIB=1024**3
MIB=1024**2
SAMPLE=4096
MAX_HASH_SIZE=256*MIB
TOSHIBA_MUSIC_ROOTS=tuple(_WORKER["music_roots"])
FILE_REFS=("NVMe_OS","Toshiba_SATA")
PHYSICAL_DU_ROOTS=tuple(_WORKER["du_roots"])
PHYSICAL_DETAIL=tuple(_WORKER["du_detail"])


def stamp():
    return datetime.now(timezone.utc).isoformat()


def setup(db):
    db.execute("""CREATE TABLE IF NOT EXISTS space_hash_evidence(
       path TEXT PRIMARY KEY, root TEXT NOT NULL, device INTEGER NOT NULL,
       inode INTEGER NOT NULL, size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL,
       ctime_ns INTEGER NOT NULL, allocated_bytes INTEGER NOT NULL,
       link_count INTEGER NOT NULL, sampled_sha256 TEXT,
       full_sha256 TEXT, full_checked_utc TEXT)""")
    db.commit()


def identity(st):
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)


def current_record(db, path, root, size, mtime, device):
    if not bv.within(path,root):
        return None
    try:
        st=os.lstat(path)
        if (not stat.S_ISREG(st.st_mode) or st.st_dev!=device or
            st.st_size!=size or st.st_mtime_ns!=mtime or
            not bv.no_link_dir(root)):
            return None
        return {"path":path,"root":root,"dev":st.st_dev,"inode":st.st_ino,
                "size":st.st_size,"mtime":st.st_mtime_ns,"ctime":st.st_ctime_ns,
                "allocated":st.st_blocks*512,"links":st.st_nlink}
    except OSError:
        return None


def indexed_groups(db, media):
    permitted=_WORKER["indexed_roots"]
    rows=db.execute("""SELECT f.path,f.root,f.size,f.mtime_ns,s.device
       FROM files f JOIN scopes s ON s.root=f.root AND s.generation=f.generation
       WHERE f.size>0 AND f.size IN (
           SELECT size FROM files WHERE size>0
           GROUP BY size HAVING COUNT(*)>1)
       ORDER BY f.size DESC,f.path""").fetchall()
    groups=defaultdict(list)
    missing=0
    for path,root,size,mtime,dev in rows:
        role=permitted.get(root)
        if role not in media or dev!=media[role]["device"]:
            missing+=1;continue
        checked=current_record(db,path,media[role]["root"],size,mtime,dev)
        if checked is not None:
            groups[("indexed_size",size)].append(checked)
        else:
            missing+=1
    return [("indexed",size,items) for (kind,size),items in groups.items()
            if len(items)>=2],{"indexed_size_candidate_paths":len(rows),
                                "missing_changed_or_wrong_mount":missing}


def scan_tree(folder, dev, deadline, max_items=170000):
    files=[]
    stack=[str(folder)]
    errors=0
    entries=0
    stopped=False
    while stack and not stopped and time.monotonic()<deadline and entries<max_items:
        directory=stack.pop()
        try:
            with os.scandir(directory) as stream:
                while entries<max_items and time.monotonic()<deadline:
                    f=next(stream,None)
                    if f is None:
                        break
                    if time.monotonic()>=deadline:
                        stopped=True
                        break
                    try:
                        if f.is_symlink():
                            continue
                        st=f.stat(follow_symlinks=False)
                        if st.st_dev!=dev:continue
                        if stat.S_ISDIR(st.st_mode):
                            stack.append(f.path)
                        elif stat.S_ISREG(st.st_mode):
                            entries+=1
                            files.append({"path":f.path,"root":str(folder),
                                "dev":st.st_dev,"inode":st.st_ino,
                                "size":st.st_size,"mtime":st.st_mtime_ns,
                                "ctime":st.st_ctime_ns,
                                "allocated":st.st_blocks*512,"links":st.st_nlink,
                                "name_fold":f.name.casefold()})
                    except OSError:errors+=1
                else:
                    stopped=True
        except OSError:
            errors+=1
    return files,{"files":len(files),"read_errors":errors,
                  "incomplete":bool(stopped or stack),
                  "unreadable":errors>0}


def toshiba_groups(media,deadline):
    if "Toshiba_SATA" not in media:
        return [],[],{"state":"TOSHIBA_OFFLINE_OR_IDENTITY_CHANGED"}
    dev=media["Toshiba_SATA"]["device"]
    candidates=[]
    report={"state":"METADATA_SCAN_ONLY","roots":[]}
    all_files=[]
    for folder in TOSHIBA_MUSIC_ROOTS:
        if not bv.within(folder,media["Toshiba_SATA"]["root"]) or not bv.no_link_dir(folder):
            report["roots"].append({"root":folder,"state":"ROOT_UNAVAILABLE"})
            continue
        found,stats=scan_tree(folder,dev,deadline)
        all_files.extend(found)
        report["roots"].append({"root":folder,**stats})
    keys=defaultdict(list)
    for item in all_files:
        if item["size"]>0:
            keys[(item["name_fold"],item["size"])].append(item)
    for (name,size),items in keys.items():
        if len(items)>=2:
            # Exakte Dateinamen sind vertraulich und bleiben lokal.
            candidates.append(("toshiba_name_size",size,items))
    report["name_and_size_candidate_groups"]=len(candidates)
    report["group_members"]=sum(len(x[2]) for x in candidates)
    report["metadata_coverage_complete"]=all(
        not r.get("incomplete",True) and r.get("read_errors")==0
        for r in report["roots"]) and len(report["roots"])==len(TOSHIBA_MUSIC_ROOTS)
    return candidates,all_files,report


def load_cached(db, info):
    prev=db.execute("""SELECT root,device,inode,size,mtime_ns,ctime_ns,
        allocated_bytes,link_count,sampled_sha256,full_sha256,full_checked_utc
        FROM space_hash_evidence WHERE path=?""",(info["path"],)).fetchone()
    if not prev:return (None,None)
    same=prev[:8]==(info["root"],info["dev"],info["inode"],info["size"],
                    info["mtime"],info["ctime"],info["allocated"],info["links"])
    if not same:return (None,None)
    sample,full,when=prev[8:]
    if not when or not full:
        return (sample,None)
    try:
        dt=datetime.fromisoformat(when)
        if dt.tzinfo is None or not timedelta(0)<=datetime.now(timezone.utc)-dt<timedelta(days=30):
            return (sample,None)
    except (ValueError,TypeError):
        return (sample,None)
    return (sample,full)


def save_cached(db, info, sample, full=None):
    db.execute("""INSERT INTO space_hash_evidence
        (path,root,device,inode,size,mtime_ns,ctime_ns,
        allocated_bytes,link_count,sampled_sha256,full_sha256,full_checked_utc)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(path) DO UPDATE SET
        root=excluded.root,device=excluded.device,inode=excluded.inode,
        size=excluded.size,mtime_ns=excluded.mtime_ns,
        ctime_ns=excluded.ctime_ns,allocated_bytes=excluded.allocated_bytes,
        link_count=excluded.link_count,
        sampled_sha256=excluded.sampled_sha256,
        full_sha256=excluded.full_sha256,
        full_checked_utc=excluded.full_checked_utc""",
        (info["path"],info["root"],info["dev"],info["inode"],info["size"],
         info["mtime"],info["ctime"],info["allocated"],info["links"],
         sample,full,stamp() if full else None))


def sampled_digest(info, deadline):
    if not bv.within(info["path"],info["root"]) or not bv.no_link_dir(info["root"]):
        raise ValueError("NOT_ALLOWED_SCOPE")
    if time.monotonic()>=deadline:
        raise TimeoutError("SAMPLE_BUDGET")
    fd=None
    try:
        fd,before=enrich.open_checked(
            info["root"],info["path"],info["dev"],info["size"],info["mtime"])
        if identity(before)!=(info["dev"],info["inode"],info["size"],
                              info["mtime"],info["ctime"]):
            raise ValueError("SOURCE_CHANGED")
        size=info["size"]
        positions=sorted({0,max(0,size//2-SAMPLE//2),max(0,size-SAMPLE)})
        h=hashlib.sha256()
        h.update(str(size).encode())
        for position in positions:
            if time.monotonic()>=deadline:
                raise TimeoutError("SAMPLE_BUDGET")
            os.lseek(fd,position,os.SEEK_SET)
            block=os.read(fd,min(SAMPLE,size-position))
            if len(block)!=min(SAMPLE,size-position):
                raise ValueError("SHORT_SAMPLE")
            h.update(position.to_bytes(8,"big"))
            h.update(block)
        if identity(os.fstat(fd))!=identity(before):
            raise ValueError("CHANGED_DURING_SAMPLE")
        return h.hexdigest(),sum(min(SAMPLE,size-p) for p in positions)
    finally:
        if fd is not None:os.close(fd)


def full_digest(info, deadline, *, max_size=MAX_HASH_SIZE):
    digest, current = bv.checked_digest(
        info["path"],info["root"],info["size"],deadline,info["dev"],
        max_single_bytes=max_size)
    expected = (info["dev"], info["inode"], info["size"], info["mtime"], info["ctime"])
    fingerprint = (current["device"], current["inode"], current["size"],
                   current["mtime_ns"], current["ctime_ns"])
    if fingerprint != expected:
        raise ValueError("SOURCE_CHANGED")
    return digest


def groups_ranked(group_list):
    # Prioritize possible significant savings; don't mistake matching size for content.
    return sorted(group_list,key=lambda g:(
        -(g[1]*(len(g[2])-1)),g[0],min(x["path"] for x in g[2])))


def evaluate(db, groups, *, seconds=100, full_mib=1024,
             max_samples=16000,max_file_mib=256):
    if not 10<=seconds<=240 or not 64<=full_mib<=4096 or not (
            1<=max_samples<=50000) or not 1<=max_file_mib<=256:
        raise ValueError("Safety budget exceeded")
    deadline=time.monotonic()+seconds
    max_bytes=full_mib*MIB
    used_full=0
    reserved_full=0
    used_samples=0
    sample_files=0
    full_files=0
    failed=0
    sample_group_count=0
    sampled_different_groups=0
    possible_bytes=0
    verified=[]
    pending=0
    pending_full_hash=0
    warnings=Counter()
    for source,size,items in groups_ranked(groups):
        # Work only on distinct inodes; multiple names of one hardlink do not save space.
        if len(items)<2:continue
        distinct={}
        for x in items:
            distinct.setdefault((x["dev"],x["inode"]),x)
        if len(distinct)<2:continue
        items=list(distinct.values())
        possible_bytes+=size*(len(items)-1)
        if time.monotonic()>=deadline:
            pending+=1;continue
        sampled=defaultdict(list)
        for x in items:
            if time.monotonic()>=deadline:
                break
            try:
                sample,full=load_cached(db,x)
                if sample is None:
                    if sample_files>=max_samples:
                        break
                    sample,got=sampled_digest(x,deadline)
                    sample_files+=1;used_samples+=got
                    save_cached(db,x,sample)
                sampled[sample].append((x,full))
            except (OSError,ValueError,TimeoutError) as exc:
                failed+=1
                warnings[type(exc).__name__]+=1
        if sum(len(v) for v in sampled.values())!=len(items):
            pending+=1;continue
        sample_group_count+=1
        collisions=[(sample,members) for sample,members in sampled.items() if len(members)>1]
        if not collisions:
            sampled_different_groups+=1
            continue
        fully_hashed=True
        for sample,members in collisions:
            if time.monotonic()>=deadline:
                fully_hashed=False
                break
            by_hash=defaultdict(list)
            for x,prev_full in members:
                if prev_full is not None:
                    by_hash[prev_full].append(x)
                    continue
                if (x["size"]>max_file_mib*MIB or x["size"]>MAX_HASH_SIZE or
                    reserved_full+x["size"]>max_bytes or time.monotonic()>=deadline):
                    warnings["FULL_HASH_BUDGET_OR_FILE_CAP"]+=1
                    fully_hashed=False
                    continue
                # Failed or interrupted attempts may already have read source bytes.
                reserved_full+=x["size"]
                try:
                    digest=full_digest(x,deadline)
                    used_full+=x["size"]
                    full_files+=1
                    save_cached(db,x,sample,digest)
                    by_hash[digest].append(x)
                except (OSError,ValueError,TimeoutError) as exc:
                    failed+=1;warnings["FULL_"+type(exc).__name__]+=1
                    fully_hashed=False
            for digest,selected in by_hash.items():
                if len(selected)<2:continue
                by_dev=defaultdict(list)
                for x in selected:
                    by_dev[x["dev"]].append(x)
                for dev,physical in by_dev.items():
                    if len(physical)<2:continue
                    # Blocks are a technical maximum estimate, NOT guaranteed reclaim.
                    # Never count two links to the same inode twice.
                    maximum=sum(x["allocated"] for x in physical) - max(
                        x["allocated"] for x in physical)
                    if maximum<=0:continue
                    dates=[db.execute("SELECT full_checked_utc FROM space_hash_evidence WHERE path=?",
                              (x["path"],)).fetchone()[0] for x in physical]
                    verified.append({
                        "source":source,"bytes_each":size,"sha256":digest,
                        "filesystem_device":dev,"copies":len(physical),
                        "paths":[x["path"] for x in physical[:30]],
                        "estimated_max_allocated_saving_bytes":maximum,
                        "reclaimable_now_bytes":0,
                        "deletion_approved":False,
                        "current_source_fingerprint_checked":True,
                        "oldest_full_sha256_evidence_utc":min(dates),
                        "proof_fingerprints_checked_this_run":True,
                        "hardlinks_excluded":True})
        if not fully_hashed:
            pending_full_hash+=1
        if sample_group_count%25==0:
            db.commit()
    db.commit()
    # Different candidate routes can present same files: de-duplicate verified proofs.
    uniques={}
    for x in verified:
        key=(x["filesystem_device"],x["sha256"],
             tuple(sorted(x["paths"])))
        uniques.setdefault(key,x)
    verified=list(uniques.values())
    verified.sort(key=lambda x:-x["estimated_max_allocated_saving_bytes"])
    return {"created_utc":stamp(),"policy":POLICY,
        "size_only_possible_overlap_bytes":possible_bytes,
        "sampled_groups":sample_group_count,
        "groups_disproved_by_different_sample_bytes":sampled_different_groups,
        "groups_not_fully_sampled":pending,
        "groups_not_fully_hashed":pending_full_hash,
        "sampled_new_file_count":sample_files,
        "sample_bytes_read":used_samples,
        "full_new_hash_files":full_files,
        "full_file_bytes_read":used_full,
        "groups_verified_exact_content_same_filesystem":len(verified),
        "verified_groups":verified[:200],
        "verified_group_report_truncated":len(verified)>200,
        "same_filesystem_technical_max_savings_bytes":sum(
            x["estimated_max_allocated_saving_bytes"] for x in verified),
        "actual_reclaimable_now_bytes":0,
        "read_errors":failed,"warnings":dict(warnings),
        "scan_complete":pending==0 and pending_full_hash==0 and failed==0,
        "max_cached_full_hash_age_days_with_unchanged_fingerprint":30,
        "no_delete":True,"no_move":True,"no_copy":True,
        "no_automatic_cleanup_authorized":True}


def physical_du(*, seconds=125):
    """du -x measures allocated blocks; no mount crossings, no symlink follow."""
    targets=[*PHYSICAL_DU_ROOTS,*PHYSICAL_DETAIL]
    output=[]
    errors=[]
    for index,targets_set in enumerate((PHYSICAL_DU_ROOTS,PHYSICAL_DETAIL)):
        try:
            run=subprocess.run(
                ["du","-x","-B1","--max-depth=1",*targets_set],
                capture_output=True,text=True,timeout=seconds,check=False)
            if run.returncode:
                errors.append({"phase":index,"returncode":run.returncode})
            if run.stderr.strip():
                errors.append({"phase":index,"error_line_count":
                               len(run.stderr.strip().splitlines())})
            for line in run.stdout.splitlines():
                try:
                    allocated,path=line.split("\t",1)
                    output.append({"path":path,"allocated_bytes":int(allocated),
                                  "phase":index})
                except (ValueError,TypeError):continue
        except (OSError,subprocess.SubprocessError) as exc:
            errors.append({"phase":index,"exception":type(exc).__name__})
    # Duplicate folder entries from multiple -d scans are one physical folder,
    # not two distinct sources of savings.
    unique={}
    for item in output:unique[item["path"]]=item
    cache=[v for v in unique.values() if v["path"].startswith(
           _WORKER["cache_root"]+"/")]
    return {"measured_utc":stamp(),
            "method":"DU_ALLOCATED_BLOCKS_NO_FOLLOW_SAME_FILESYSTEM",
            "errors":errors,"complete":not errors,
            "cache_candidates_only_no_delete_authorization":sorted(cache,
                key=lambda x:-x["allocated_bytes"])[:15],
            "top20_folders":sorted(unique.values(),
                key=lambda x:-x["allocated_bytes"])[:20]}


def candidate_overview(db,media,*,seconds=130):
    indexed,n=indexed_groups(db,media)
    deadline=time.monotonic()+seconds
    tosh,all_files,tosh_stats=toshiba_groups(media,deadline)
    tops={}
    for path,root,size in db.execute("""SELECT f.path,f.root,f.size
        FROM files f JOIN scopes s ON f.root=s.root AND f.generation=s.generation
        ORDER BY f.size DESC LIMIT 30"""):
        tops[path]={"path":path,"size_bytes":size,"source":"four_indexed_scopes"}
    for item in heapq.nlargest(25,all_files,key=lambda x:x["size"]):
        tops[item["path"]]={"path":item["path"],"size_bytes":item["size"],
                            "source":"toshiba_music_subset"}
    top20=sorted(tops.values(),key=lambda x:-x["size_bytes"])[:20]
    return [*indexed,*tosh],{
        "indexed":n,"toshiba_music":tosh_stats,
        "top20_individual_files_in_scanned_subsets":top20,
        "file_scope_note":"Only existing four JoData scopes plus two large Toshiba music trees; not all drives",
        "candidate_group_count":len(indexed)+len(tosh),
        "inventory_metadata_only_until_sha256":True
    }


def write(data,du,overview,*,reports=REPORTS):
    root=Path(reports)
    combined={"created_utc":stamp(),"policy":POLICY,
        "analysis":data,"coverage":overview,
        "physical_space":du,
        "actions_not_authorized":True,
        "known_protected_media_not_scanned_for_cleanup":(
            "WD30EZRX RO, SanDisk RO, WD1003 Rettung, WD20EARX USB, Seagate Rettung"),
        "main_cautions":[
            "Gleicher Name oder gleiche Größe sind KEIN Identitätsnachweis",
            "Große mehrteilige RAR-Archive können absichtlich identische Teilgrößen haben",
            "Verifizierte identische Bytes sind keine Löschfreigabe; Restores/Abhängigkeiten beachten",
            "Geschützte Backups und Rettungsbestände werden nicht als Aufräumziele behandelt",
            "Angaben zu Blöcken sind maximal mögliche, nicht garantierte Rückgewinnung",
            "Keine automatische Löschung, kein Umzug, keine Neuformatierung"
        ]}
    protection.atomic_private(root/"aufraeum_analyse.json",
        json.dumps(combined,ensure_ascii=False,indent=2))
    # Die vollständige Liste lässt sich lokal öffnen und prüfen, aber
    # enthält ausdrücklich weder Löschkommandos noch Löschfreigaben.
    rows_csv=io.StringIO()
    review=csv.writer(rows_csv)
    review.writerow(("Gruppe","SHA256","Quelle","Datei","Groesse_Bytes",
                     "Max_technische_Gruppeneinsparung_Bytes","Freigegeben_zum_Loeschen"))
    for idx,proof in enumerate(data["verified_groups"],1):
        for path in proof["paths"]:
            review.writerow((idx,proof["sha256"],proof["source"],path,
                             proof["bytes_each"],
                             proof["estimated_max_allocated_saving_bytes"],"NEIN"))
    protection.atomic_private(root/"duplikate_pruefliste.csv",rows_csv.getvalue())
    folders=du.get("top20_folders",[])
    rows="".join("<tr><td>"+html.escape(v["path"])+"</td><td>"+
       f'{v["allocated_bytes"]/GIB:.2f}'+" GiB</td></tr>" for v in folders)
    cache_rows="".join("<tr><td>"+html.escape(v["path"])+"</td><td>"+
       f'{v["allocated_bytes"]/GIB:.2f}' + " GiB</td></tr>"
       for v in du.get("cache_candidates_only_no_delete_authorization",[]))
    files="".join("<tr><td>"+html.escape(v["path"])+"</td><td>"+
       f'{v["size_bytes"]/GIB:.2f}'+" GiB</td></tr>"
       for v in overview["top20_individual_files_in_scanned_subsets"])
    proofs="".join("<tr><td>"+str(v["copies"])+"</td><td>"+
        f'{v["bytes_each"]/MIB:.2f} MiB'+"</td><td>"+
        f'{v["estimated_max_allocated_saving_bytes"]/MIB:.2f} MiB'+"</td><td>"+
        html.escape(" · ".join(v["paths"]))+"</td></tr>" for v in data["verified_groups"][:200])
    note="Vollständig" if data["scan_complete"] else "Teilweise"
    page=("""<!doctype html><html lang="de"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>JoData – Speicherplatz und echte Duplikate</title>
    <style>body{font:15px/1.5 system-ui;max-width:1200px;margin:2em auto;padding:0 1em}
    table{width:100%;border-collapse:collapse}td,th{padding:9px;text-align:left;
    border-bottom:1px solid #8886;word-break:break-word}
    .summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}
    .metric{padding:12px;border:1px solid #8886;border-radius:8px}
    .metric b{display:block;font-size:22px}</style>
    <h1>JoData – Platzfresser, Dubletten und Aufräumplan</h1>
    <p><strong>Noch keine Lösch- oder Verschiebefreigabe.</strong>
    Dieser Bericht unterscheidet Größenkandidaten von echten SHA256-Belegen.
    Schutz- und Rettungsmedien bleiben unangetastet.</p>"""+
    "<p>Stand UTC "+html.escape(combined["created_utc"])+
    " · Status der Inhaltsprüfung: "+html.escape(note)+"</p>"+
    "<div class='summary'>"+
    "<div class='metric'><b>"+str(overview["candidate_group_count"])+
    "</b>Metadaten-Kandidatengruppen</div>"+
    "<div class='metric'><b>"+str(data["groups_verified_exact_content_same_filesystem"])+
    "</b>Gleicher SHA256 auf demselben Dateisystem</div>"+
    "<div class='metric'><b>"+f'{data["same_filesystem_technical_max_savings_bytes"]/GIB:.3f} GiB'+
    "</b>Technische Obergrenze bestätigter Mehrfachkopien</div>"+
    "<div class='metric'><b>0 GiB</b>Zur sofortigen Löschung freigegeben</div>"+
    "</div><p>Gleiche Dateigröße ist nur ein Kandidat: "+
    f'{data["size_only_possible_overlap_bytes"]/GIB:.2f} GiB'+
    " Überschneidung rechnerisch vor Byteprüfung. "+
    str(data["groups_disproved_by_different_sample_bytes"])+
    " Gruppen anhand unterschiedlicher Stichproben widerlegt; "+
    str(data["full_new_hash_files"])+
    " Dateien neu vollständig gehasht. Gruppen mit unvollständigen Stichproben: "+
    str(data["groups_not_fully_sampled"])+
    ".</p><p>Gruppen mit ausstehenden vollständigen SHA256-Prüfungen: "+
    str(data.get("groups_not_fully_hashed","nicht erfasst"))+
    ".</p><h2>20 größte gemessene Ordner</h2>"+
    "<p>Belegter Platz nach Dateisystemblöcken (du -x);"+
    " überwiegend nur NVMe-Home und Toshiba;"+
    " überlappende übergeordnete Ordner sind KEINE addierbaren Potenziale.</p>"+
    "<table><tr><th>Ordner</th><th>Belegt</th></tr>"+rows+"</table>"+
    "<h2>Cache-Verzeichnisse als mögliche schnelle Kandidaten</h2>"+
    "<p>Verwendung und aktive Prozesse vor Löschfreigabe prüfen. Nicht alle Cache-Daten "
    "sind ohne Nebenwirkungen entfernbar.</p>"+
    "<table><tr><th>Cache-Unterordner</th><th>Belegt</th></tr>"+
    cache_rows+"</table>"+
    "<h2>20 größte einzelne Dateien in den geprüften Teilbereichen</h2>"+
    "<table><tr><th>Datei</th><th>Größe</th></tr>"+files+"</table>"+
    "<h2>Vollständig per SHA256 bestätigte gleiche Inhalte</h2>"+
    "<p>Nur technische Mehrfachbelegung, noch keine Aussage welche Kopie gefahrlos entfallen darf.</p>"+
    "<table><tr><th>Exemplare</th><th>Je Datei</th><th>Max. Blockeinsparung</th><th>Lokale Pfade</th></tr>"+
    proofs+"</table><p><a href='duplikate_pruefliste.csv'>Vollständige, nur zur Prüfung bestimmte CSV-Liste</a> · "
    "<a href='zentrale.html'>Zur JoData-Datenzentrale</a></p></html>")
    protection.atomic_private(root/"aufraeum_analyse.html",page)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--seconds",type=int,default=105)
    p.add_argument("--hash-mib",type=int,default=1536)
    p.add_argument("--max-samples",type=int,default=25000)
    p.add_argument("--du",action="store_true")
    args=p.parse_args(argv)
    if not 10<=args.seconds<=240 or not 64<=args.hash_mib<=4096 or not 1<=args.max_samples<=50000:
        p.error("Safety bounds")
    REPORTS.mkdir(parents=True,mode=0o700,exist_ok=True)
    # Entire duplicate operation shares a single lock. Writes only local reports
    # and evidence rows; source data and external media are never changed.
    import fcntl
    lock=REPORTS/"aufraeum_analyse.lock"
    with lock.open("a+") as f:
        os.fchmod(f.fileno(),0o600)
        try:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            print(json.dumps({"state":"ALREADY_RUNNING"}))
            return 0
        with sqlite3.connect(REPORTS/"autopilot.sqlite3") as db:
            setup(db)
            media=bv.verify_media()
            groups,overview=candidate_overview(db,media,seconds=140)
            data=evaluate(db,groups,seconds=args.seconds,
                full_mib=args.hash_mib,max_samples=args.max_samples)
        if args.du or not (REPORTS/"aufraeum_analyse.json").exists():
            du=physical_du()
        else:
            try:
                du=json.loads((REPORTS/"aufraeum_analyse.json").read_text())["physical_space"]
            except (OSError,ValueError,TypeError,KeyError):
                du=physical_du()
        write(data,du,overview)
    print(json.dumps({
        "state":"OK","candidate_groups":overview["candidate_group_count"],
        "sampled_groups":data["sampled_groups"],
        "unequal_sample_groups":data["groups_disproved_by_different_sample_bytes"],
        "new_full_sha256_files":data["full_new_hash_files"],
        "verified_same_fs_groups":data["groups_verified_exact_content_same_filesystem"],
        "estimated_technical_ceiling_gib":round(
            data["same_filesystem_technical_max_savings_bytes"]/GIB,3),
        "currently_approved_to_delete_gib":0,"scan_complete":data["scan_complete"],
        "errors":data["read_errors"]},ensure_ascii=False))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
