"""Steps 5-6: mutation replay on real CSE-CIC-IDS2018 flows, and the black-box attack realized as packets.

Step 5. For matched flows (stratified by label and day), draw random in-budget knobs (high budget, family limits),
apply them to the packet records, rebuild the flow with the exporter's flow rules and re-extract. Two comparisons:
  A  mutation model applied to our extractor's record of the original packets  vs  our extractor on the mutated packets
     (the synthetic-replay check of Section 4.2, now on real traffic);
  B  mutation model applied to the official CSV record  vs  extractor with the conventions recovered from the official
     records (pcap_real/realconv.py) on the mutated packets (the closest available stand-in for the 2018 Java exporter).
Step 6. For matched attack flows, run PS-BB (high budget, 40 queries) on the official records against the seed-0
standard LightGBM and full ARCADE (LightGBM) models, realize each flow's chosen knobs as packets, re-extract with the
recovered conventions and score again."""
import os, sys, json, pickle, time
os.environ.setdefault("EXTRACTOR_CONVENTION", "r2"); os.environ.setdefault("MUTATOR_VERSION", "v2.2")
sys.path.insert(0, os.path.abspath("ws"))
import numpy as np, pandas as pd, torch
from src import mutation as mu
from src.attacks import ps_blackbox
from src.defense import FusedDetector
from pcap_val.extractor import features, set_convention
from pcap_real.realpipe import as_dicts, mutate_records, split_records
from pcap_real.realconv import features_real
set_convention("r2"); mu.configure("ids2018")
OUT = "ws/pcap_real_out"; DAYS = ["Wednesday-14-02-2018", "Thursday-15-02-2018", "Friday-16-02-2018"]
F = json.load(open("ws/results/cleaning_audit_ids2018.json"))["final_features"]
CLS = {"DoS attacks-Hulk", "SSH-Bruteforce", "DoS attacks-GoldenEye", "DoS attacks-Slowloris", "Benign"}  # classes in the cleaned data
rng = np.random.default_rng(2026)
PER = int(os.environ.get("PER_LABEL_DAY", 250))


def load_day(d):
    fs = sorted(f for f in os.listdir(OUT) if f.startswith(f"flows_{d}") and f.endswith(".parquet"))
    rec = []
    for f in fs:
        rec += pickle.load(open(f"{OUT}/recs_{f[6:-8]}.pkl", "rb"))
    fl = pd.read_parquet(f"{OUT}/flows_all_{d}.parquet")
    m = pd.read_parquet(f"{OUT}/match_{d}.parquet"); m = m[m.matched].reset_index(drop=True)
    cr = pd.read_parquet(f"{OUT}/csvrows_{d}.parquet")
    return rec, fl, m, cr


def rel(a, b):
    return np.abs(a - b) / np.maximum(np.abs(b), 1.0)


T = lambda a: torch.tensor(np.asarray(a, dtype=np.float64))
M = mu.Mutator(F, version=mu.v2_version())
rows5, att = [], []
for d in DAYS:
    rec, fl, m, cr = load_day(d)
    m["label"] = cr["label"].values
    for lab, g in m.groupby("label"):
        if lab not in CLS:          # FTP-BruteForce and DoS-SlowHTTPTest are not classes of the cleaned dataset
            continue
        pick = g.sample(min(PER, len(g)), random_state=1).index
        for j in pick:
            i = int(m.loc[j, "i"]); r = rec[i]; proto = int(fl.loc[i, "proto"])
            csvx = cr.loc[j, F].to_numpy(float)
            L = mu.limits([lab], "high")[0]
            u = rng.random(3); pad = np.floor(u[0] * L[0]); k = min(np.floor(u[1] * (L[1] + 1)), L[1])
            al = 1 + u[2] * (L[2] - 1); S = float(rng.choice([0.0, 40.0, 400.0]))
            mr = mutate_records(r, pad, k, al, S, proto); segs = split_records(mr)
            x0 = np.array([features(as_dicts(r), "first_fwd").get(c, 0.0) for c in F])
            x1 = np.array([features(as_dicts(segs[0]), "first_fwd").get(c, 0.0) for c in F])
            xr1 = np.array([features_real(segs[0]).get(c, 0.0) for c in F])
            X2 = np.stack([x0, csvx])
            Xh = M.apply(T(X2), T([pad, pad]), T([k, k]), T([al, al]), dummy_size=T([S, S])).numpy()
            eA = rel(Xh[0], x1); eB = rel(Xh[1], xr1)
            rows5.append(dict(day=d, label=lab, pad=pad, k=k, alpha=al, S=S, split=len(segs) > 1, n_pkts=len(r),
                              okA=bool((eA <= 0.01).all()), okB=bool((eB <= 0.01).all()),
                              **{f"eA_{c}": v for c, v in zip(F, eA)}, **{f"eB_{c}": v for c, v in zip(F, eB)}))
            if lab in CLS and lab != "Benign":
                att.append(dict(day=d, label=lab, i=i, proto=proto, x=csvx, rec=r))
    print(d, "done", len(rows5), flush=True)
R5 = pd.DataFrame(rows5); R5.to_parquet(f"{OUT}/replay_rows.parquet")
EA = R5[[f"eA_{c}" for c in F]].to_numpy(); EB = R5[[f"eB_{c}" for c in F]].to_numpy()
s5 = dict(flows=int(len(R5)), split_share=float(R5.split.mean()),
          A_all_within_1pct=float(R5.okA.mean()), A_all_within_1pct_unsplit=float(R5.okA[~R5.split].mean()),
          B_all_within_1pct=float(R5.okB.mean()), B_all_within_1pct_unsplit=float(R5.okB[~R5.split].mean()),
          A_cells=float((EA <= 0.01).mean()), B_cells=float((EB <= 0.01).mean()),
          A_by_label=R5.groupby("label").okA.mean().round(4).to_dict(), B_by_label=R5.groupby("label").okB.mean().round(4).to_dict(),
          n_by_label=R5.label.value_counts().to_dict(),
          A_worst=pd.Series((EA <= 0.01).mean(0), index=F).sort_values().head(8).round(4).to_dict(),
          B_worst=pd.Series((EB <= 0.01).mean(0), index=F).sort_values().head(8).round(4).to_dict())
json.dump(s5, open(f"{OUT}/step5_summary.json", "w"), indent=1); print(json.dumps(s5, indent=1), flush=True)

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
json.dump(out6, open(f"{OUT}/step6_summary.json", "w"), indent=1)
