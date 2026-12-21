import sqlite3, unittest
from unittest.mock import patch
import dauerbetrieb as s
import daueraufgaben as t

class QueuePath(unittest.TestCase):
 def test_registered_in_native_queue_and_resumes(self):
  k='seagate-arbeitskopien'
  db=sqlite3.connect(':memory:'); db.row_factory=sqlite3.Row
  self.addCleanup(db.close); db.executescript(s.SCHEMA)
  s.register(db,{k:t.SPECS[k]},100)
  with patch.object(t,'background_load_reason',return_value=None),patch.object(t.seagate_auto,'run',return_value=('CONTINUE',{'result':'MANIFEST_READY'})) as adapter:
   self.assertEqual(s.tick(db,t.dispatch,now=lambda:100),(k,'CONTINUE'))
   self.assertIs(adapter.call_args.args[1],t.mounted)
  j=db.execute('SELECT state,due FROM jobs WHERE name=?',(k,)).fetchone()
  self.assertEqual(tuple(j),('CONTINUE',101))
 def test_host_load_blocks_adapter(self):
  with patch.object(t,'background_load_reason',return_value='busy'),patch.object(t.seagate_auto,'run') as adapter:
   self.assertEqual(t.dispatch('seagate-arbeitskopien',{})[0],'WAIT_RESOURCES')
   adapter.assert_not_called()
