"""Freeze manifest for EIM v4 (PREREGISTRATION_v4 sec. 8). Same mechanism as eim/v3/freeze.py: an accidental-
execution guard, not a security boundary; the public record is the manifest's hash posted before the first run.

  python3 -m eim.v4.freeze_v4 --make      # ONLY at freeze time
  python3 -m eim.v4.freeze_v4 --verify"""
import os, sys, json, datetime, argparse
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim.v3 import freeze as F3

MANIFEST = "eim/PREREGISTRATION_v4.sha256"
DOCS = ["eim/PREREGISTRATION_v4.md", "eim/v4/audit/labels_author.json", "eim/v4/audit/audit_items_full.json", "eim/v4/audit/labels_author.sha256",
        "eim/out/v4/speed/IDENTITY_CHECK.json", "eim/v4/kaggle_lab_v4.ipynb"]
ENTRIES = ["eim/v4/run_v4.py", "eim/v4/lab_v4.py", "eim/v4/freeze_v4.py", "eim/v4/test_semantic.py",
           "eim/v4/audit/kappa.py", "eim/v4/score_baselines_v4.py",
           "eim/v4/test_v3_suites_on_v4.py", "eim/v4/audit/label_validity.py"]
DATA = {"cse2018thu": ["data/raw/CSE-CIC-IDS2018/Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv"],
        "aci": F3.DATA["aci"], "aseados": F3.DATA["aseados"]}


def frozen_files():
    from eim.v3.deps import closure
    return DOCS + closure(ROOT, ENTRIES)[0]


def make(root=ROOT):
    FROZEN = frozen_files(); dfiles = [p for ps in DATA.values() for p in ps]
    missing = [p for p in FROZEN + dfiles if not os.path.exists(os.path.join(root, p))]
    if missing: raise SystemExit(f"cannot freeze, missing: {missing}")
    man = dict(created_utc=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
               environment=F3.environment(), v3_manifest_sha256=F3.sha(os.path.join(root, F3.MANIFEST)),
               files={p: F3.sha(os.path.join(root, p)) for p in FROZEN},
               data={ds: {p: F3.sha(os.path.join(root, p)) for p in ps} for ds, ps in DATA.items()})
    json.dump(man, open(os.path.join(root, MANIFEST), "w"), indent=1)
    return man


def verify(root=ROOT, datasets=()):
    path = os.path.join(root, MANIFEST)
    if not os.path.exists(path): raise SystemExit("v4 not frozen: no manifest")
    man = json.load(open(path)); files = man.get("files") or {}
    if not man.get("created_utc") or not files: raise SystemExit("v4 manifest empty")
    absent = [p for p in frozen_files() if p not in files]
    if absent: raise SystemExit(f"v4 manifest incomplete: {absent}")
    for p, h in files.items():
        fp = os.path.join(root, p)
        if not os.path.exists(fp) or F3.sha(fp) != h: raise SystemExit(f"frozen file missing or changed: {p}")
    for ds in datasets:
        dm = (man.get("data") or {}).get(ds)
        if not dm: raise SystemExit(f"dataset not in v4 manifest: {ds}")
        for p, h in dm.items():
            fp = os.path.join(root, p)
            if not os.path.exists(fp) or F3.sha(fp) != h: raise SystemExit(f"frozen data file missing or changed: {p}")
    return man


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--make", action="store_true"); ap.add_argument("--verify", action="store_true")
    a = ap.parse_args()
    print(json.dumps(make() if a.make else verify(), indent=1)[:3000])
