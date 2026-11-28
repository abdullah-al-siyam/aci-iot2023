"""Freeze manifest for EIM v3 (PREREGISTRATION_v3 draft, section 8).

An accidental pre-freeze execution guard, NOT an enforced restriction or security boundary: the entry points
(run_v3.py, lab_v3.py) refuse to run unless a manifest exists that lists every frozen code file AND every study
input data file with its SHA-256, and every hash still matches. Calling mine_v3 / reduce_v3 directly bypasses it;
what makes the record trustworthy is the manifest hash posted publicly before the first run.

  python3 -m eim.v3.freeze --make     # ONLY at freeze time, after the protocol is final
  python3 -m eim.v3.freeze --verify
"""
import os, sys, json, hashlib, datetime, argparse
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

MANIFEST = "eim/PREREGISTRATION_v3.sha256"
DOCS = ["eim/PREREGISTRATION_v3.md",          # protocol (renamed from the draft at freeze time)
        "eim/BASELINE_PROTOCOL_v3.md",        # fair-baseline protocol
        "eim/v3/kaggle_baselines.ipynb",      # Daikon/PySR runner executed on Kaggle (B1, B2, B4)
        "eim/THIRD_DATASET_SELECTION.md", "eim/CSE2018_GROUND_TRUTH.md", "eim/UNIT_MAP_REVIEW.md"]


def frozen_files():
    """Protocol documents + the repository-internal import closure of every v3 entry point (eim/v3/deps.py): data
    loading and splits (eim/mine.py), META columns (src/common.py), lab extractor (eim/lab.py, which imports
    eim/reduce.py), traffic generators (pcap_val/validate_mutator.py -> src/mutation.py), reference extractor,
    all v3 modules, the tests and the package __init__ files. Computed on this repository, so a new import makes
    an older manifest incomplete and the gate refuses."""
    from eim.v3.deps import closure
    return DOCS + closure(ROOT)[0]


EXTERNAL = ["numpy", "pandas", "scapy", "sympy", "torch"]     # versions recorded in the manifest


def environment():
    import platform, importlib
    env = dict(python=platform.python_version(), platform=platform.platform())
    for m in EXTERNAL:
        try: env[m] = importlib.import_module(m).__version__
        except Exception as e: env[m] = f"unavailable: {type(e).__name__}"
    return env


# Study input data, by dataset (exact files the loaders read). CSE-CIC-IDS2018 and the third-extractor dataset are
# added here before the freeze (open items); their files are hashed without being opened for analysis.
DATA = {
    "aci": ["data/clean/aci_clean.parquet"],
    "aseados": ["data/clean/aseados_clean.parquet"],
    "unsw": ["data/raw/UNSW/unsw_test.csv"],
    "ciciot": ["data/raw/CICIoT2023/Merged01.csv"],
    # same-tool generalisation (eim/CSE2018_GROUND_TRUTH.md): first capture day, processed CSV
    "cse2018": ["data/raw/CSE-CIC-IDS2018/Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv"],
    # third extractor (eim/THIRD_DATASET_SELECTION.md): UWF-ZeekData22, earliest week, Zeek conn log
    "uwf": ["data/raw/UWF-ZeekData22/part-00000-7c2e9adb-5430-4792-a42b-10ff5bbd46e8-c000.snappy.parquet"],
}


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    return h.hexdigest()


def make(root=ROOT, data=None):
    data = DATA if data is None else data
    dfiles = [p for ps in data.values() for p in ps]
    FROZEN = frozen_files()
    missing = [p for p in FROZEN + dfiles if not os.path.exists(os.path.join(root, p))]
    if missing: raise SystemExit(f"cannot freeze, missing: {missing}")
    man = dict(created_utc=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
               environment=environment(),
               files={p: sha(os.path.join(root, p)) for p in FROZEN},
               data={ds: {p: sha(os.path.join(root, p)) for p in ps} for ds, ps in data.items()})
    json.dump(man, open(os.path.join(root, MANIFEST), "w"), indent=1)
    return man


def verify(root=ROOT, datasets=()):
    """Raise SystemExit unless the manifest exists, is complete and every code hash matches; for each dataset in
    `datasets`, its input files must be in the manifest and unchanged."""
    path = os.path.join(root, MANIFEST)
    if not os.path.exists(path): raise SystemExit("v3 not frozen: no manifest")
    try:
        man = json.load(open(path))
    except Exception:
        raise SystemExit("v3 manifest unreadable")
    files = man.get("files") or {}
    if not man.get("created_utc") or not files: raise SystemExit("v3 manifest empty")
    absent = [p for p in frozen_files() if p not in files]
    if absent: raise SystemExit(f"v3 manifest incomplete: {absent}")
    for p, h in files.items():
        fp = os.path.join(root, p)
        if not os.path.exists(fp): raise SystemExit(f"frozen file missing: {p}")
        if sha(fp) != h: raise SystemExit(f"frozen file changed since freeze: {p}")
    for ds in datasets:
        dm = (man.get("data") or {}).get(ds)
        if not dm: raise SystemExit(f"dataset not in manifest: {ds}")
        for p, h in dm.items():
            fp = os.path.join(root, p)
            if not os.path.exists(fp): raise SystemExit(f"frozen data file missing: {p}")
            if sha(fp) != h: raise SystemExit(f"frozen data file changed since freeze: {p}")
    return man


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--make", action="store_true"); ap.add_argument("--verify", action="store_true")
    a = ap.parse_args()
    print(json.dumps(make() if a.make else verify(), indent=1))
