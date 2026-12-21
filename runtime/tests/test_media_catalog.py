from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import autopilot
import media_catalog


class MediaCatalogTest(unittest.TestCase):
    def test_subdivision_preserves_old_owner(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            mount=base/'disk'
            older=mount/'parent'/'legacy'
            sibling=mount/'parent'/'sibling'
            separate=mount/'different'
            for folder in (older,sibling,separate):
                folder.mkdir(parents=True)
                (folder/'document.txt').write_text('Beispiel')
            db=autopilot.database(base/'index.sqlite3')
            self.addCleanup(db.close)
            autopilot.scan(db,[str(older)])
            roots=media_catalog.disjoint_roots(mount,{older})
            self.assertEqual([separate,sibling],roots)
            autopilot.scan(db,list(map(str,roots)))
            got=dict(db.execute('SELECT path,root FROM files'))
            self.assertEqual(str(older),got[str(older/'document.txt')])
            self.assertEqual(3,len(got))

    def test_conflicting_ancestor_cannot_be_claimed(self):
        with tempfile.TemporaryDirectory() as d:
            parent=Path(d)
            child=parent/'root'
            child.mkdir()
            self.assertEqual([],media_catalog.disjoint_roots(child,{parent}))

    def test_scheduled_cursor_advances_past_offline_volume(self):
        import sqlite3
        db=sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        with patch.object(media_catalog,'scan_volume',side_effect=lambda db,role,**kw:{'role':role,'state':'IDENTITY_UNCONFIRMED'}):
            first=media_catalog.scheduled_slice(db)
            second=media_catalog.scheduled_slice(db)
        self.assertEqual(media_catalog.DEFAULT_ROLES[:2],(first['role'],second['role']))
