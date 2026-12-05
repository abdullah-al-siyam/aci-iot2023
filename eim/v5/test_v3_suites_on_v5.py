"""Readiness: run the frozen v3 synthetic and negative test suites with reduce_v3 replaced by reduce_v5 (C2 and D1 on).
The v3 files are executed from temporary copies whose only change is the output path (eim/v5/out/), so v3 records
are not overwritten.   python3 -m eim.v5.test_v3_suites_on_v5"""
import os, sys, runpy, json, shutil, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
import eim.v3.reduce_v3 as R3
from eim.v5.reduce_v5 import reduce_v5 as reduce_v4
R3.reduce_v3 = reduce_v4
res = {}
for name in ("test_synthetic", "test_negative"):
    src = open(os.path.join(ROOT, "eim", "v3", f"{name}.py")).read()
    src = src.replace('os.path.join(ROOT, "eim", "v3", "out"', 'os.path.join(ROOT, "eim", "v5", "out", "v3suite"')
    src = "\n".join((f"ROOT = {ROOT!r}" if l.startswith("ROOT = ") else l) for l in src.split("\n"))
    d = tempfile.mkdtemp(); p = os.path.join(d, f"{name}_on_v4.py"); open(p, "w").write(src)
    os.makedirs(os.path.join(ROOT, "eim", "v5", "out", "v3suite"), exist_ok=True)
    try:
        runpy.run_path(p, run_name="__main__"); res[name] = "ran"
    except SystemExit as e:
        res[name] = f"exit {e.code}"
    shutil.rmtree(d)
print(json.dumps(res))
