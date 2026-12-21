import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import tool_runner as runner


class ToolRunnerTests(unittest.TestCase):
    def test_czkawka_is_explicitly_non_destructive(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            root.joinpath("Downloads").mkdir()
            root.joinpath("czkawka_cli").write_text("")
            with patch.object(runner,"REPORTS",root), \
                 patch.object(runner,"DOWNLOADS",root/"Downloads"), \
                 patch.object(runner,"CZKAWKA",root/"czkawka_cli"):
                calls=[]
                def stub(command, **kwargs):
                    calls.append([str(x) for x in command])
                    output=Path(command[command.index("-p")+1])
                    output.write_text("{}",encoding="utf8")
                    return {"ok":True,"returncode":0}
                with patch.object(runner,"run_bounded",side_effect=stub):
                    out=runner.czkawka_preview()
                self.assertEqual("HASH_CANDIDATES_ONLY",out["status"])
                self.assertIn("-Q",calls[0])
                self.assertIn("-D",calls[0])
                self.assertEqual("NONE",calls[0][calls[0].index("-D")+1])
                self.assertNotIn("-y",calls[0])
                self.assertIn("-X",calls[0])
                self.assertIn("-T",calls[0])

    def test_failed_organize_check_never_runs_simulation(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for name in ("organize","rules.yaml"):
                (root/name).write_text("")
            (root/"downloads").mkdir()
            with patch.object(runner,"ORGANIZE",root/"organize"), \
                 patch.object(runner,"RULES",root/"rules.yaml"), \
                 patch.object(runner,"DOWNLOADS",root/"downloads"):
                with patch.object(runner,"run_bounded",
                                  return_value={"ok":False,"returncode":2}) as cmd:
                    out=runner.organize_preview()
                self.assertEqual("FAILED_CHECK",out["status"])
                cmd.assert_called_once()

    def test_atomic_report_is_private(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"preview.json"
            runner.atomic_text(path,'{"safe":true}')
            self.assertEqual(0o600,path.stat().st_mode & 0o777)
            self.assertTrue(json.loads(path.read_text())["safe"])


if __name__=="__main__":
    unittest.main()
