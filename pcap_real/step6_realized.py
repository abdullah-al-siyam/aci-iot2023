"""Realized attack: step 6 of step56_replay.py, rerun after a fix in realpipe.mutate_records (knobs returned by PS-BB are
float32, which rounded the 16-digit microsecond timestamps; the first step-6 run was affected, step 5 was not).
STEP6_VERSION=v2.3 (default): PS-BB draws its knobs inside the timeout-safe limits computed from each flow's official
record; STEP6_VERSION=v2.2: the original knob limits (corrected rerun of step 6)."""
import os, sys, json, pickle
VER = os.environ.get("STEP6_VERSION", "v2.3")
os.environ["EXTRACTOR_CONVENTION"] = "r2"; os.environ["MUTATOR_VERSION"] = VER
sys.path.insert(0, os.path.abspath("ws"))
import numpy as np, pandas as pd, torch
from src import mutation as mu
from src.attacks import ps_blackbox
from src.defense import FusedDetector
from pcap_val.extractor import set_convention
from pcap_real.realpipe import mutate_records, split_records
from pcap_real.realconv import features_real
set_convention("r2"); mu.configure("ids2018", VER)
OUT = "ws/pcap_real_out"; DAYS = ["Wednesday-14-02-2018", "Thursday-15-02-2018", "Friday-16-02-2018"]
F = json.load(open("ws/results/cleaning_audit_ids2018.json"))["final_features"]
ATT = {"DoS attacks-Hulk", "SSH-Bruteforce", "DoS attacks-GoldenEye", "DoS attacks-Slowloris"}
att = []
for d in DAYS:
    fs = sorted(f for f in os.listdir(OUT) if f.startswith(f"flows_{d}") and f.endswith(".parquet"))
    rec = []
    for f in fs:
        rec += pickle.load(open(f"{OUT}/recs_{f[6:-8]}.pkl", "rb"))
    fl = pd.read_parquet(f"{OUT}/flows_all_{d}.parquet")
    m = pd.read_parquet(f"{OUT}/match_{d}.parquet"); m = m[m.matched].reset_index(drop=True)
    cr = pd.read_parquet(f"{OUT}/csvrows_{d}.parquet"); m["label"] = cr["label"].values
    for lab, g in m.groupby("label"):
        if lab not in ATT:
            continue
        for j in g.sample(min(250, len(g)), random_state=1).index:     # same flows as step 6
            i = int(m.loc[j, "i"])
            att.append(dict(day=d, label=lab, i=i, proto=int(fl.loc[i, "proto"]), x=cr.loc[j, F].to_numpy(float), rec=rec[i]))
# ---------------- step 6: end-to-end attack on packets
std = pickle.load(open("ws/models/ids2018_temporal_LGBM.pkl", "rb")); std._features = F
a = pickle.load(open("ws/models/arcade_ids2018_LGBM.pkl", "rb"))
arc = FusedDetector(a["rc"], a["inv"], a["inv_idx"], a["w"]); arc._features = F; cm = a["cm"]
X = np.stack([t["x"] for t in att]); names = [t["label"] for t in att]
out6 = {}
for nm, mdl, mon in (("Standard LightGBM", std, None), ("Full ARCADE (LightGBM)", arc, cm)):
    det0 = mdl.predict_proba(X).argmax(1) != 0
    if mon is not None:
        det0 |= mon.quarantine(mdl.predict_proba(X))
    Xadv, succ, kn, used = ps_blackbox(mdl, X, names, "high", queries=40, seed=0)
    pf = mdl.predict_proba(Xadv); det_feat = pf.argmax(1) != 0
    if mon is not None:
        det_feat |= mon.quarantine(pf)
    Xreal = []; split = []
    for t, (pad, k, al) in zip(att, kn):
        segs = split_records(mutate_records(t["rec"], pad, k, al, 0.0, t["proto"])); split.append(len(segs) > 1)
        Xreal.append([features_real(segs[0]).get(c, 0.0) for c in F])
    Xreal = np.array(Xreal); pr = mdl.predict_proba(Xreal); det_real = pr.argmax(1) != 0
    if mon is not None:
        det_real |= mon.quarantine(pr)
    agree = (det_feat == det_real).mean()
    out6[nm] = dict(flows=int(len(X)), clean_detection=float(det0.mean()), robust_detection_feature_level=float(det_feat.mean()),
                    robust_detection_realized=float(det_real.mean()), decision_agreement=float(agree), split_share=float(np.mean(split)),
                    by_label={l: dict(n=int((np.array(names) == l).sum()), feat=float(det_feat[np.array(names) == l].mean()),
                                      real=float(det_real[np.array(names) == l].mean())) for l in sorted(set(names))})
    print(nm, json.dumps(out6[nm]), flush=True)
json.dump(out6, open(f"{OUT}/step6_{VER.replace('.', '')}_summary.json", "w"), indent=1)
