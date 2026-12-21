import tempfile
import unittest
from pathlib import Path
import project_backup_jobs as jobs

class PowerCheckpoint(unittest.TestCase):
    def test_exact_complete_json_lines_and_trailing_fragment(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'live.jsonl'
            p.write_bytes(b'{"v":1}\n{"v":2}\n{"v":')
            value=jobs.append_only_capture(p,Path(tmp)/'copies')
            self.assertEqual(value['complete_lines'],2)
            self.assertEqual(value['incomplete_tail_bytes'],5)
            self.assertEqual((Path(tmp)/'copies'/value['file']).read_bytes(),b'{"v":1}\n{"v":2}\n')
            p.write_bytes(b'{"v":1}\n{"v":2}\n{"v":3}\n')
            second=jobs.append_only_capture(p,Path(tmp)/'copies')
            self.assertNotEqual(second['sha256'],value['sha256'])
            self.assertEqual(len(list((Path(tmp)/'copies').glob('*.jsonl'))),2)

    def test_invalid_complete_line_never_publishes(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'live.jsonl';p.write_bytes(b'broken\n')
            with self.assertRaises(ValueError):
                jobs.append_only_capture(p,Path(tmp)/'copies')
            self.assertEqual(list((Path(tmp)/'copies').glob('*.jsonl')),[])

if __name__=='__main__':unittest.main()
