"""Run portable application tests on an isolated synthetic site.

No private reports or host configuration are loaded. The parent test process
checks subprocess and network audit events. This is a test policy, not a
complete OS security sandbox.
"""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(REPO/"tests"))
from worker_fixture import fixture


def flatten(suite):
    for item in suite:
        if isinstance(item,unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item


def main():
    original_cwd=Path.cwd()
    original_home=os.environ.get("HOME")
    with tempfile.TemporaryDirectory(prefix="jodata-ci-") as directory:
        root=Path(directory)
        stage=root/"application"
        shutil.copytree(REPO/"runtime",stage)
        shutil.copytree(REPO/"jodata",stage/"jodata_core")
        shutil.copyfile(REPO/"LICENSE",stage/"jodata_core"/"LICENSE")
        for source in sorted(stage.rglob("*.py")):
            compile(source.read_bytes(),str(source),"exec")
        config=fixture(root)
        reports=stage/"berichte";reports.mkdir(mode=0o700)
        policy=reports/"site-config.local.json"
        policy.write_text(json.dumps(config),encoding="utf-8");policy.chmod(0o600)
        home=Path(config["worker"]["home"]);home.mkdir()
        os.environ["HOME"]=str(home)
        os.environ["PYTHONPATH"]=str(stage)
        os.environ["PYTHONDONTWRITEBYTECODE"]="1"
        os.chdir(stage)
        sys.path.insert(0,str(stage))
        sys.path.insert(0,str(stage/"tests"))
        from jodata_core import site_config
        assert site_config.local()==config
        active=[None]
        commands=[]
        def guard(event,args):
            if event in ("os.system","socket.connect","socket.getaddrinfo"):
                raise RuntimeError("UNEXPECTED_EXTERNAL_IO:"+event)
            if event=="subprocess.Popen":
                exe,argv,cwd,env=args
                name=Path(exe).name
                test=active[0] or ""
                if test.startswith("test_media.") and name in {
                        "pdftotext","pdftoppm","tesseract","ffmpeg","ffprobe"}:
                    pass
                elif (test.startswith("test_topic_catalog.") and exe==sys.executable
                      and len(argv)==5 and argv[1]==str(stage/"topic_catalog.py")
                      and argv[2]=="--read-fd"):
                    pass
                elif (test=="test_jodata_export.ExportHousekeepingTests.test_killed_export_preserves_last_complete_csv"
                      and exe==sys.executable and argv[1:3]==["-B","-c"]
                      and "os.kill(os.getpid(), signal.SIGKILL)" in argv[3]):
                    pass
                else:
                    raise RuntimeError("UNEXPECTED_PROCESS:"+name+":"+test)
                commands.append(name)
        sys.addaudithook(guard)
        class Result(unittest.TextTestResult):
            def startTest(self,test):
                active[0]=test.id()
                super().startTest(test)
            def stopTest(self,test):
                super().stopTest(test)
                active[0]=None
        try:
            suite=unittest.defaultTestLoader.discover(str(stage/"tests"))
            suite=unittest.TestSuite(test for test in flatten(suite)
                if not test.id().endswith(".test_actual_german_image_ocr"))
            if suite.countTestCases()!=540:
                raise RuntimeError("UNEXPECTED_RUNTIME_TEST_COUNT")
            result=unittest.TextTestRunner(verbosity=2,resultclass=Result).run(suite)
            wrong=[name for name,module in list(sys.modules.items())
                if getattr(module,"__file__",None) and (stage/(name+".py")).is_file()
                and Path(module.__file__).parent!=stage]
            if wrong:
                raise RuntimeError("NON_STAGED_IMPORT:"+",".join(wrong))
            print("ALLOWED_TEST_PROCESSES",sorted(set(commands)),len(commands))
            print("HOST_ONLY_TESTS_EXCLUDED",27)
            return 0 if result.wasSuccessful() else 1
        finally:
            os.chdir(original_cwd)
            if original_home is not None:
                os.environ["HOME"]=original_home
            else:
                os.environ.pop("HOME",None)


if __name__=="__main__":
    sys.exit(main())
