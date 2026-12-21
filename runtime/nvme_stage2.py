#!/usr/bin/env python3
"""JoData NVMe-Stufe 2 – nur Ergebnis-/Freigabeplan; KEINE Dateiverlagerung."""
import json,os
from pathlib import Path
from datetime import datetime,timezone

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

ROOT=Path((_SITE["legacy"]["project"]))
REPORTS=ROOT/"berichte"
GIB=1024**3
TARGET=90*GIB

def data(name):return json.loads((REPORTS/name).read_text(encoding="utf8"))

def report():
    before=data("triple_copy_proofs.json")
    triple=data("archiv_grosse_dreifachkopie_2026-11-14.json")
    firefox=data("firefox_cache_freigabe_2026-11-14.json")
    npm=data("npm_cache_freigabe_2026-11-14.json")
    groups={}
    for category,filename in [
        ("small","czkawka_nvme_kleindateien_dubletten_2026-11-14.json"),
        ("medium","czkawka_nvme_archiv_dubletten_2026-11-14.json"),
        ("large","czkawka_nvme_grossarchive_dubletten_2026-11-14.json")]:
        raw=data(filename)
        groups[category]=sum(1 for val in raw.values() for g in val if len(g)>1)
    if not triple["all_three_sha256_identical"] or not triple["three_physical_filesystems"]:
        raise RuntimeError("large triple SHA256 evidence invalid")
    if triple["safe_to_delete"] is not False or any(groups.values()):
        raise RuntimeError("unexpected approval or internal duplicate discovery")
    paths={k:Path(triple[k]) for k in ("NVMe","SanDisk","WD1003")}
    if any(not p.is_file() for p in paths.values()):
        raise RuntimeError("a triple candidate disappeared")
    st=paths["NVMe"].lstat()
    if st.st_size!=triple["bytes"] or st.st_nlink!=1:
        raise RuntimeError("NVMe data or hardlink count changed")
    if len({p.stat().st_dev for p in paths.values()})!=3:
        raise RuntimeError("not 3 different filesystems")
    current=os.statvfs((_WORKER["home"]))
    bytes_available=current.f_bavail*current.f_frsize
    result={
      "created_utc":datetime.now(timezone.utc).isoformat(),
      "drive":('NVMe '+_SITE["media"]['NVMe_OS'][1]),
      "goal_available_gib":90,
      "current_available_bytes":bytes_available,
      "current_available_gib":round(bytes_available/GIB,3),
      "remaining_to_goal_bytes":max(0,TARGET-bytes_available),
      "remaining_to_goal_gib":round(max(0,TARGET-bytes_available)/GIB,3),
      "real_freed_cache_bytes":firefox["actual_free_bytes"]+npm["freed_bytes"],
      "real_freed_cache_gib":round((firefox["actual_free_bytes"]+npm["freed_bytes"])/GIB,3),
      "firefox_only_cache":firefox["target_is_absent"],
      "npm_only_cache":npm["utility"]=="npm cache clean --force",
      "czkawka_duplicate_groups_inside_nvme_private_archive":groups,
      "original_archive_internal_duplicates_found":False,
      "triple_copy_old_samples_count":before["equal_samples_count"],
      "triple_copy_old_samples_bytes":before["equal_bytes"],
      "new_large_fresh_sha256_verified":True,
      "new_large_fresh_sha256_bytes":triple["bytes"],
      "new_large_path_private":triple["NVMe"],
      "copies":{"NVMe":triple["NVMe"],"SanDisk":triple["SanDisk"],"WD1003":triple["WD1003"]},
      "source_hardlinks":st.st_nlink,
      "source_allocated_bytes":st.st_blocks*512,
      "hypothetical_available_if_deleted_gib":round((bytes_available+st.st_blocks*512)/GIB,3),
      "source_deleted":False,
      "candidate_released":False,
      "requires_explicit_source_retirement_approval":True,
      "keeper_requirements":["independent backups actually restorable",
                             "retention purpose verified",
                             "references / playlists / applications reviewed",
                             "user approval for specifically this NVMe source"],
      "protected_roles":["SanDisk currently RO with history of NTFS warnings",
                         "WD1003 recovery sources not expendable",
                         "WD30EZRX 3TB still RO, incomplete backup"],
      "changes":{"cache_only_deleted":True,"archive_originals_deleted":0,
                 "archive_files_moved":0,"backup_role_changed":False,
                 "usb_smart_policy_changed":False}
    }
    target=REPORTS/"nvme_stufe2_freigabeplan_2026-11-14.json"
    tmp=target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf8")
    os.chmod(tmp,0o600);tmp.replace(target)
    print(json.dumps({k:result[k] for k in
        ("current_available_gib","remaining_to_goal_gib",
         "real_freed_cache_gib","new_large_fresh_sha256_bytes",
         "hypothetical_available_if_deleted_gib",
         "candidate_released")},ensure_ascii=False))
if __name__=="__main__":report()
