"""JoData's scoped ZIP working-copy job. No delete, overwrite, or source writes."""
import collections
from contextlib import contextmanager
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
import unicodedata
import uuid
import zipfile

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

GIB=2**30
MIB=2**20
SOURCE_ROLE="SEAGATE_RETTUNG"
TARGET_ROLE="WD20EARX_USB"
SOURCE_UUID=_SITE["media"][SOURCE_ROLE][1]
TARGET_UUID=_SITE["media"][TARGET_ROLE][1]
SCOPE=tuple(Path(_SITE["media"][role][0]) for role in (SOURCE_ROLE,TARGET_ROLE))
POLICY_FILE="seagate_arbeitskopien_dauerfreigabe.json"
STATE="seagate_arbeitskopien_checkpoint.json"
INVENTORY="SEAGATE_Archiv_und_Sortiervorschau_20261203T051422Z.json"
POLICY={"schema":1,"approval":_WORKER["seagate_approval"],"enabled":True,
        "source_uuid":SOURCE_UUID,"target_uuid":TARGET_UUID,"operation":"new_verified_zip_workcopies_only",
        "max_expanded_bytes":10*GIB,"min_free_bytes":100*GIB}
# Deliberately conservative execution limits below the approval ceiling. Deferred
# archives remain in the rescue catalog; the next eligible archive can proceed.
MAX_PACKED=96*MIB
MAX_EXPANDED=128*MIB
MAX_MEMBER=32*MIB
MAX_ENTRIES=400

class Block(Exception):
 def __init__(self,state,code):
  self.state=state;self.code=code
class Budget(Exception):pass

def encode(value):
 return (json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"))+"\n").encode()
def sha(blob):
 return hashlib.sha256(blob).hexdigest()
def load(path):
 return json.loads(path.read_bytes())
def fingerprint(s):
 return [s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def free(path):
 v=os.statvfs(path);return v.f_bavail*v.f_frsize
def atomic(path,obj):
 tmp=path.with_name(path.name+"."+uuid.uuid4().hex)
 with os.fdopen(os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as w:
  w.write(encode(obj));w.flush();os.fsync(w.fileno())
 os.replace(tmp,path) # Own private checkpoint only; never used for user data.
 fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
 try:os.fsync(fd)
 finally:os.close(fd)
def unique(path,obj):
 raw=encode(obj)
 try:
  with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"wb") as w:
   w.write(raw);w.flush();os.fsync(w.fileno())
 except FileExistsError:
  if path.is_symlink() or path.read_bytes()!=raw:raise Block("WAIT_PROOF","RECEIPT_OR_MANIFEST_COLLISION")
 if path.read_bytes()!=raw:raise Block("WAIT_PROOF","RECEIPT_READBACK")
def rename_new(source,target):
 func=ctypes.CDLL(None,use_errno=True).renameat2
 if func(-100,os.fsencode(source),-100,os.fsencode(target),1)!=0:
  err=ctypes.get_errno()
  raise OSError(err,os.strerror(err))
def policy(reports):
 try:
  fd=os.open(reports/POLICY_FILE,os.O_RDONLY|os.O_NOFOLLOW)
  with os.fdopen(fd,"rb") as f:
   s=os.fstat(f.fileno())
   return (stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and not (s.st_mode&0o077)
           and s.st_size<=4096 and json.load(f)==POLICY)
 except (FileNotFoundError,PermissionError,ValueError,OSError):return False
def category(name):
 ext=Path(name).suffix.lower()
 groups={"Fotos":{".jpg",".jpeg",".png",".tif",".tiff",".heic",".gif",".bmp",".webp"},
         "Audio":{".mp3",".wav",".aiff",".flac",".ogg",".aac",".m4a",".wma"},
         "Video":{".mp4",".mkv",".avi",".mov",".mpeg",".mpg",".wmv"},
         "Dokumente":{".pdf",".doc",".docx",".odt",".txt",".csv",".xls",".xlsx"}}
 return next((k for k,v in groups.items() if ext in v),"Sonstiges")
def rel(source,value):
 q=Path(value); q=q if q.is_absolute() else source/q
 if not q.is_relative_to(source) or q.resolve(strict=True)!=q:raise Block("WAIT_PROOF","SOURCE_PATH")
 return q
def member_path(name):
 parts=name.split("/")
 if len(name.encode("utf-8"))>3000 or any(not x or x in (".","..") or x[-1:] in ("."," ") or
    len(x.encode("utf-16-le"))>510 or any(ord(ch)<32 or ch in '<>:"/\\|?*' for ch in x) or
    re.fullmatch(r"CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]",x.split(".")[0],re.I) for x in parts):
  raise Block("WAIT_PROOF","UNSAFE_MEMBER")
 return parts
def ensure_dirs(folder,parts,device):
 for n in parts:
  folder=folder/n
  try:folder.mkdir()
  except FileExistsError:pass
  s=folder.lstat()
  if not stat.S_ISDIR(s.st_mode) or s.st_dev!=device:raise Block("WAIT_PROOF","STAGING_DIRECTORY")
 return folder
def check_dir(folder,device):
 s=folder.lstat()
 if not stat.S_ISDIR(s.st_mode) or s.st_dev!=device:raise Block("WAIT_PROOF","STAGING_DIRECTORY")
def check_zip_directory(f):
 end=zipfile._EndRecData(f)
 if not end or end[zipfile._ECD_DISK_NUMBER] or end[zipfile._ECD_DISK_START]:
  raise Block("WAIT_PROOF","ZIP_HEADER_OR_MULTIVOLUME")
 if end[zipfile._ECD_ENTRIES_TOTAL]>MAX_ENTRIES or end[zipfile._ECD_SIZE]>2*MIB:
  raise Block("WAIT_PROOF","ZIP_DIRECTORY_BOUND")
 f.seek(0)
@contextmanager
def verified_zip(f):
 check_zip_directory(f)
 with zipfile.ZipFile(f) as z:yield z
def find_prior(reports):
 names=[
 ("SEAGATE_Entpackpilot_Stufe01_2026-12-03.json","SEAGATE_Entpackpilot_Stufe01_Abnahme_2026-12-03.json"),
 ("SEAGATE_Entpackcharge_Stufe02_Exakter_Umfang_2026-12-03.json","SEAGATE_Entpackcharge_Stufe02_Abnahme_2026-12-03.json"),
 *[(f"SEAGATE_Entpackcharge_Stufe{i}_Exakter_Umfang_2026-12-04.json",f"SEAGATE_Entpackcharge_Stufe{i}_Abnahme_2026-12-04.json") for i in ("03","04","05_06")]]
 paths=set();digests=set()
 for mn,rn in names:
  if not (reports/rn).exists():continue
  proof=load(reports/rn); raw=(reports/mn).read_bytes()
  if proof.get("status")!="PASS" or proof.get("manifest_sha256")!=sha(raw):raise Block("WAIT_PROOF","PRIOR_RECEIPT_MISMATCH")
  plan=json.loads(raw)
  for a in plan["archives"]+plan.get("duplicate_archive_aliases",[]):
   paths.add(a["source"]);digests.add(a["archive_sha256"])
 return paths,digests

def run(reports,mounted,progress,*,scope=SCOPE,same_device_for_fixture=False,
        free_bytes=free,steps=40,interrupt=None,seconds=58):
 """One native queue tick; its private checkpoint survives scheduler recovery."""
 reports=Path(reports); source,target=scope
 until=time.monotonic()+seconds
 def budget():
  if time.monotonic()>=until:raise Budget
 def check_media():
  a,b=mounted(SOURCE_ROLE),mounted(TARGET_ROLE)
  if not a or not b or a[:2]!=(source,SOURCE_UUID) or b[:2]!=(target,TARGET_UUID) or (a[2]==b[2] and not same_device_for_fixture):
   raise Block("WAIT_MEDIA","MOUNT_IDENTITY")
  return a,b
 def check_policy():
  if not policy(reports):raise Block("WAIT_APPROVAL","POLICY_DISABLED")
 def check_space(path,marg=0):
  if free_bytes(path)<POLICY["min_free_bytes"]+marg:raise Block("WAIT_RESOURCES","TARGET_RESERVE")
 def results(s,label,**kw):
  return s,{"result":label,"published_total":len(st["published"]),"review_count":len(st["review"]),**kw}
 def save():atomic(reports/STATE,st)
 def digest(f,n,output=None,guard=None):
  size=0;hs=hashlib.sha256()
  while True:
   budget()
   chunk=f.read(2**20)
   if not chunk:break
   size+=len(chunk)
   if size>n:raise Block("WAIT_PROOF","CONTENT_SIZE")
   if guard and (size-1)//(8*MIB)!=(size-len(chunk)-1)//(8*MIB):guard()
   hs.update(chunk)
   if output is not None and output.write(chunk)!=len(chunk):raise Block("WAIT_PROOF","SHORT_WRITE")
  if size!=n:raise Block("WAIT_PROOF","CONTENT_SIZE")
  return hs.hexdigest()
 def open_source(path,expected=None):
  fd=os.open(path,os.O_NOFOLLOW|os.O_NOATIME|os.O_RDONLY)
  f=os.fdopen(fd,"rb")
  try:
   s=os.fstat(fd)
   if not stat.S_ISREG(s.st_mode) or s.st_dev!=a[2] or (expected is not None and fingerprint(s)!=expected):raise Block("WAIT_PROOF","SOURCE_CHANGED")
   return f,s
  except BaseException:f.close();raise
 def good_source(path,s,f):
  if fingerprint(os.fstat(f.fileno()))!=fingerprint(s) or fingerprint(path.lstat())!=fingerprint(s):raise Block("WAIT_PROOF","SOURCE_CHANGED")
 def read_member(q,e):
  parent=q.parent
  while parent!=root:
   check_dir(parent,b[2]);parent=parent.parent
  with os.fdopen(os.open(q,os.O_NOFOLLOW|os.O_RDONLY),"rb") as f:
   s=os.fstat(f.fileno())
   if not stat.S_ISREG(s.st_mode) or s.st_dev!=b[2] or s.st_size!=e["size"] or digest(f,e["size"])!=e["sha256"] or fingerprint(s)!=fingerprint(os.fstat(f.fileno())):
    raise Block("WAIT_PROOF","READBACK_MISMATCH")
   return fingerprint(s)
 def plan_candidate(rec,seen_hash):
  q=rel(source,rec["path"])
  handle,s=open_source(q)
  with handle as f:
   if s.st_size!=rec["size"] or s.st_mtime_ns!=rec["mtime_ns"]:raise Block("WAIT_PROOF","INVENTORY_CHANGED")
   packed=digest(f,s.st_size);f.seek(0)
   if packed in seen_hash:return None,packed
   check_zip_directory(f)
   with zipfile.ZipFile(f) as z:
    info=z.infolist();total=sum(x.file_size for x in info)
    if len(info)>MAX_ENTRIES or total>min(MAX_EXPANDED,POLICY["max_expanded_bytes"]) or any(x.file_size>MAX_MEMBER for x in info):raise Block("WAIT_PROOF","WORK_SLICE_LIMIT")
    names={};members=[];root_marker=False
    for x in info:
     budget()
     kind=stat.S_IFMT(x.external_attr>>16) if x.create_system==3 else 0
     if x.flag_bits&1 or kind not in (0,stat.S_IFDIR if x.is_dir() else stat.S_IFREG):raise Block("WAIT_PROOF","ENCRYPTED_OR_SPECIAL")
     if x.orig_filename=="/" and x.is_dir() and x.file_size==0 and x.CRC==0 and not root_marker:
      root_marker=True
      continue
     parts=member_path(x.orig_filename.removesuffix("/"))
     for i in range(1,len(parts)+1):
      value="/".join(parts[:i]);key=unicodedata.normalize("NFC",value.upper());d=i<len(parts) or x.is_dir()
      if key in names and (names[key]!=(value,d) or not d):raise Block("WAIT_PROOF","NAME_COLLISION")
      names[key]=(value,d)
     if x.is_dir():
      if x.file_size:raise Block("WAIT_PROOF","DIRECTORY_PAYLOAD")
      continue
     with z.open(x) as m:
      members.append(dict(name=x.orig_filename,size=x.file_size,crc=x.CRC,sha256=digest(m,x.file_size),category=category(x.orig_filename)))
    if not members:raise Block("WAIT_PROOF","NO_FILES")
   good_source(q,s,f)
  return dict(schema=1,policy_sha256=sha(encode(POLICY)),source=str(q),fingerprint=fingerprint(s),
              archive_sha256=packed,members=members,total=total,target="JoData_Seagate_Auto_"+packed[:24]),packed
 try:
  check_policy();a,b=check_media();check_space(target)
 except Block as e:return e.state,{"result":e.code,**{k:v for k,v in progress.items() if k.endswith("_total")}}
 with (reports/"seagate_arbeitskopien.lock").open("a") as local_lock:
  try:fcntl.flock(local_lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:return "WAIT_RESOURCES",{"result":"ALREADY_RUNNING"}
  state_path=reports/STATE
  st=load(state_path) if state_path.exists() else {"review":{},"published":{},"current":None}
  fd=os.open(target,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
  root=Path(f"/proc/self/fd/{fd}")
  try:
   if os.fstat(fd).st_dev!=b[2]:raise Block("WAIT_MEDIA","TARGET_CHANGED")
   def guard(need=0):
    check_policy()
    if check_media()!=(a,b):raise Block("WAIT_MEDIA","MOUNT_CHANGED")
    check_space(root,need)
   guard()
   if not st["current"]:
    prior,pins=find_prior(reports)
    pinned={x["archive_sha256"] for x in st["published"].values()}|pins
    files=load(reports/INVENTORY)["archives"]
    def key(r):return r["size"],r["path"]
    for rec in sorted(files,key=key):
     if rec["type"].lower()!="zip" or rec["path"] in prior or rec["path"] in st["review"]:continue
     budget()
     if not 0<rec["size"]<=MAX_PACKED:continue
     try:
      guard()
      manifest,packed=plan_candidate(rec,pinned)
     except (zipfile.BadZipFile,UnicodeError,NotImplementedError,FileNotFoundError,ValueError):
      st["review"][rec["path"]]="ARCHIVE_UNCONFIRMED";save();return results("CONTINUE","CANDIDATE_DEFERRED")
     except Budget:
      st["review"][rec["path"]]="PREPARATION_TIME_LIMIT";save();return results("CONTINUE","CANDIDATE_DEFERRED")
     except Block as err:
      if err.state!="WAIT_PROOF":raise
      st["review"][rec["path"]]=err.code;save();return results("CONTINUE","CANDIDATE_DEFERRED")
     if manifest is None:
      st["review"][rec["path"]]={"alias":packed};save();return results("CONTINUE","ALIAS_CATALOGED")
     mpin=sha(encode(manifest));unique(reports/("seagate_manifest_"+mpin+".json"),manifest)
     st["current"]={"pin":mpin,"candidate":rec["path"],"target":manifest["target"],"phase":"COPY","copy_index":0,"verify_index":0,"verified":[],"timeouts":0}
     save();return results("CONTINUE","MANIFEST_READY",manifest_files=len(manifest["members"]))
    return results("DONE","NO_MORE_ELIGIBLE_ZIPS")
   cur=st["current"]
   if not re.fullmatch(r"[a-f0-9]{64}",cur["pin"]):raise Block("WAIT_PROOF","MANIFEST_PIN")
   mp=reports/("seagate_manifest_"+cur["pin"]+".json")
   raw=mp.read_bytes();m=json.loads(raw)
   if sha(raw)!=cur["pin"] or m["policy_sha256"]!=sha(encode(POLICY)) or m["target"]!=cur["target"] or not re.fullmatch(r"JoData_Seagate_Auto_[a-f0-9]{24}",cur["target"]):raise Block("WAIT_PROOF","MANIFEST_CHANGED")
   q=rel(source,m["source"])
   if fingerprint(q.lstat())!=m["fingerprint"]:raise Block("WAIT_PROOF","SOURCE_CHANGED")
   guard()
   target_folder=root/cur["target"];members=m["members"]
   proof={"status":"PASS","manifest_sha256":cur["pin"],"verified_files":len(members),"logical_bytes":m["total"],
          "source_fingerprint_unchanged":True,"overwritten":0,"deleted":0,"categories":dict(collections.Counter(e["category"] for e in members))}
   if os.path.lexists(target_folder):
    if cur["phase"]!="PUBLISH":raise Block("WAIT_PROOF","EXISTING_TARGET")
    check_dir(target_folder,b[2])
    if not (target_folder/"JoData_Abnahme.json").is_file() or (target_folder/"JoData_Abnahme.json").read_bytes()!=encode(proof):raise Block("WAIT_PROOF","EXISTING_TARGET")
   work=root/(".JoData_Seagate_Auto_"+cur["pin"][:24])
   if not os.path.lexists(target_folder):
    guard(m["total"]+32*MIB)
    ensure_dirs(root,[work.name,"files","Daten"],b[2]);ensure_dirs(root,[work.name,"tmp"],b[2])
    tree=work/"files";data=tree/"Daten"
    if cur["phase"]=="COPY":
     f,s=open_source(q,m["fingerprint"])
     with f,verified_zip(f) as z:
      names={x.orig_filename:x for x in z.infolist() if not x.is_dir()}
      for _ in range(steps):
       budget()
       if cur["copy_index"]>=len(members):break
       e=members[cur["copy_index"]];x=names.get(e["name"])
       if x is None or x.file_size!=e["size"] or x.CRC!=e["crc"] or x.flag_bits&1:raise Block("WAIT_PROOF","MEMBER_CHANGED")
       parts=member_path(e["name"]);parent=ensure_dirs(data,parts[:-1],b[2]); dest=parent/parts[-1]
       guard(e["size"]+MIB)
       if os.path.lexists(dest):read_member(dest,e)
       else:
        temp=work/"tmp"/uuid.uuid4().hex
        with z.open(x) as member,os.fdopen(os.open(temp,os.O_WRONLY|os.O_NOFOLLOW|os.O_CREAT|os.O_EXCL,0o600),"wb") as w:
         if digest(member,e["size"],w,lambda:guard(MIB))!=e["sha256"]:raise Block("WAIT_PROOF","MEMBER_HASH_CHANGED")
         w.flush();os.fsync(w.fileno())
        if interrupt:interrupt()
        guard();rename_new(temp,dest)
        dfd=os.open(parent,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
        try:os.fsync(dfd)
        finally:os.close(dfd)
       good_source(q,s,f);cur["copy_index"]+=1;cur["timeouts"]=0;save()
     if cur["copy_index"]==len(members):cur["phase"]="VERIFY";save()
     return results("CONTINUE","COPY_CHECKPOINT",copied=cur["copy_index"])
    if cur["phase"]=="VERIFY":
     for _ in range(steps):
      budget()
      if cur["verify_index"]>=len(members):break
      e=members[cur["verify_index"]];f=data.joinpath(*member_path(e["name"]))
      cur["verified"].append(read_member(f,e));cur["verify_index"]+=1;cur["timeouts"]=0;save()
     if cur["verify_index"]==len(members):cur["phase"]="PUBLISH";save()
     return results("CONTINUE","READBACK_CHECKPOINT",verified=cur["verify_index"])
    if cur["phase"]!="PUBLISH":raise Block("WAIT_PROOF","STATE_UNKNOWN")
    actual=set()
    for folder,dirs,files in os.walk(data,followlinks=False):
     for d in dirs:check_dir(Path(folder)/d,b[2])
     actual.update(str((Path(folder)/f).relative_to(data)) for f in files)
    if actual!={e["name"] for e in members} or len(cur["verified"])!=len(members):raise Block("WAIT_PROOF","TARGET_TREE")
    for e,v in zip(members,cur["verified"]):
     f=data.joinpath(*member_path(e["name"]));s=f.lstat()
     if not stat.S_ISREG(s.st_mode) or fingerprint(s)!=v:raise Block("WAIT_PROOF","READBACK_STALE")
    guard()
    if fingerprint(q.lstat())!=m["fingerprint"]:raise Block("WAIT_PROOF","SOURCE_CHANGED")
    unique(tree/"JoData_Abnahme.json",proof)
    guard()
    rename_new(tree,target_folder)
    if ctypes.CDLL(None,use_errno=True).syncfs(fd)!=0:raise OSError(ctypes.get_errno(),"sync staging")
   local_receipt={"output":cur["target"],"archive_sha256":m["archive_sha256"],**proof}
   unique(reports/("seagate_abnahme_"+cur["pin"]+".json"),local_receipt)
   st["published"][cur["candidate"]]=local_receipt
   st["review"][cur["candidate"]]="PUBLISHED";st["current"]=None;save()
   return results("CONTINUE","PUBLISHED",verified=proof["verified_files"],logical_bytes=proof["logical_bytes"])
  except Budget:
   if st["current"]:
    cur=st["current"];cur["timeouts"]+=1
    if cur["timeouts"]>=3:st["review"][cur["candidate"]]="EXCEEDED_3_SLICE_BUDGETS";st["current"]=None
    save()
   return results("CONTINUE","SLICE_TIME_LIMIT")
  except Block as e:
   if e.state=="WAIT_PROOF" and st["current"]:
    st["review"][st["current"]["candidate"]]=e.code;st["current"]=None;save()
   return results(e.state,e.code)
  except (zipfile.BadZipFile,FileNotFoundError,UnicodeError,ValueError,NotImplementedError):
   if st["current"]:
    st["review"][st["current"]["candidate"]]="ARCHIVE_OR_PATH_UNCONFIRMED";st["current"]=None;save()
   return results("WAIT_PROOF","ARCHIVE_OR_PATH_UNCONFIRMED")
  finally:os.close(fd)
