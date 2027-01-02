import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import daueraufgaben as t
import genehmigte_dublettencharge as b

class LargeNvmeReviewTests(unittest.TestCase):
    def setUp(self):
        tmp=self.enterContext(tempfile.TemporaryDirectory())
        self.reports=Path(tmp)
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE scopes(root TEXT,generation INTEGER,state TEXT,device INTEGER);
            CREATE TABLE files(path TEXT,root TEXT,size INTEGER,mtime_ns INTEGER,generation INTEGER,category TEXT);
            CREATE INDEX dauer_size ON files(size);
        """)
        t.space_optimizer.setup(self.db)
        self.live={r:(self.reports/r,"synthetic-"+r,i) for i,r in enumerate(
            ("NVMe_OS","WD1003","SanDisk_RO","WD30_RO"),1)}
        self.roots={str(x[0]):r for r,x in self.live.items()}
        for root,role in self.roots.items():
            self.db.execute("INSERT INTO scopes VALUES (?,1,'COMPLETE',?)",(root,self.live[role][2]))
        self.enterContext(patch.object(b,"SOURCES",{"NVMe_OS":(self.live["NVMe_OS"][0],)}))
        self.enterContext(patch.object(b.bv,"MEDIA",{r:(str(x[0]),x[1],"synthetic") for r,x in self.live.items()}))
        self.protected=set()
        self.enterContext(patch.object(t.dubletten_zyklen,"context",return_value=(self.reports,self.protected,0,0)))
        self.inodes={}
        self.changed=set()
        self.enterContext(patch.object(t.enrich,"open_checked",side_effect=self.open_fixture))
    def add(self,name,mib,roles):
        size=mib*1024**2
        digest=f"{mib:064x}"
        for role in roles:
            root,uuid,device=self.live[role]
            path=str(root/name);inode=len(self.inodes)+1
            self.inodes[path]=inode
            self.db.execute("INSERT INTO files VALUES (?,?,?,?,1,'Videos')",(path,str(root),size,1))
            self.db.execute("""INSERT INTO space_hash_evidence
                VALUES (?,?,?,?,1,1,1,1,1,NULL,NULL,NULL)""",(path,str(root),device,inode))
            self.db.execute("""UPDATE space_hash_evidence SET size=?,allocated_bytes=?,full_sha256=?,
                 full_checked_utc=datetime('now') WHERE path=?""",(size,size,digest,path))
        self.db.commit()
    def open_fixture(self,root,path,device,size,mtime):
        if path in self.changed:raise OSError("fixture changed")
        fd=os.open("/dev/null",os.O_RDONLY)
        return fd,SimpleNamespace(st_ino=self.inodes[path],st_ctime_ns=1,
                                  st_blocks=size//512,st_nlink=1)
    def test_priority_list_keeps_large_current_two_keeper_candidates_only(self):
        all_roles=("NVMe_OS","WD1003","SanDisk_RO")
        self.add("large",250,all_roles)
        self.add("medium",180,all_roles)
        self.add("protected",300,all_roles)
        self.add("changed",400,all_roles)
        self.add("unqualified",500,("NVMe_OS","WD1003","WD30_RO"))
        self.add("tiny",1,all_roles)
        self.protected.add(str(self.live["NVMe_OS"][0]/"protected"))
        self.changed.add(str(self.live["SanDisk_RO"][0]/"changed"))
        batches=t.large_nvme_review_batches(self.db,self.roots,self.live,self.reports)
        rows=[e for group in batches for e in group["entries"]]
        self.assertEqual([Path(e["source"]).name for e in rows],["large","medium"])
        self.assertTrue(all(not e["delete_approved"] and e["fresh_full_hash_required"] for e in rows))
        self.assertTrue(all(not group["approval"] and group["data_action"]=="NONE" for group in batches))
        self.assertFalse(b.approval_path(self.reports).exists())
        self.changed.add(str(self.live["NVMe_OS"][0]/"large"))
        rows=[e for group in t.large_nvme_review_batches(self.db,self.roots,self.live,self.reports) for e in group["entries"]]
        self.assertEqual([Path(e["source"]).name for e in rows],["medium"])
