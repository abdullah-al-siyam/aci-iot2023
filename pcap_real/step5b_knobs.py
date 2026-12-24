"""Step 5b: which knob the mutation model gets wrong on real flows. Same matched flows and draws as step 5 (seeded),
replayed with one knob at a time (padding only, dummies only, slow-down only) and with all three."""
import os, sys, json, pickle
os.environ.setdefault("EXTRACTOR_CONVENTION", "r2"); os.environ.setdefault("MUTATOR_VERSION", "v2.2")
sys.path.insert(0, os.path.abspath("ws"))
import numpy as np, pandas as pd, torch
from src import mutation as mu
from pcap_val.extractor import features, set_convention
from pcap_real.realpipe import as_dicts, mutate_records, split_records
set_convention("r2"); mu.configure("ids2018")
OUT = "ws/pcap_real_out"; DAYS = ["Wednesday-14-02-2018", "Thursday-15-02-2018", "Friday-16-02-2018"]
F = json.load(open("ws/results/cleaning_audit_ids2018.json"))["final_features"]
CLS = {"DoS attacks-Hulk", "SSH-Bruteforce", "DoS attacks-GoldenEye", "DoS attacks-Slowloris", "Benign"}
rng = np.random.default_rng(2026); M = mu.Mutator(F, version=mu.v2_version())
T = lambda a: torch.tensor(np.asarray(a, dtype=np.float64))
rel = lambda a, b: np.abs(a - b) / np.maximum(np.abs(b), 1.0)
rows = []
for d in DAYS:
    fs = sorted(f for f in os.listdir(OUT) if f.startswith(f"flows_{d}") and f.endswith(".parquet"))
    rec = []
    for f in fs:
        rec += pickle.load(open(f"{OUT}/recs_{f[6:-8]}.pkl", "rb"))
    fl = pd.read_parquet(f"{OUT}/flows_all_{d}.parquet")
    m = pd.read_parquet(f"{OUT}/match_{d}.parquet"); m = m[m.matched].reset_index(drop=True)
    m["label"] = pd.read_parquet(f"{OUT}/csvrows_{d}.parquet")["label"].values
    for lab, g in m.groupby("label"):
        if lab not in CLS:
            continue
        for j in g.sample(min(250, len(g)), random_state=1).index:
            i = int(m.loc[j, "i"]); r = rec[i]; proto = int(fl.loc[i, "proto"])
            L = mu.limits([lab], "high")[0]
            u = rng.random(3); pad = np.floor(u[0] * L[0]); k = min(np.floor(u[1] * (L[1] + 1)), L[1])
            al = 1 + u[2] * (L[2] - 1); S = float(rng.choice([0.0, 40.0, 400.0]))
            x0 = np.array([features(as_dicts(r), "first_fwd").get(c, 0.0) for c in F])
            for name, (p_, k_, a_) in {"padding": (pad, 0, 1.0), "dummies": (0, k, 1.0), "slowdown": (0, 0, al), "all": (pad, k, al)}.items():
                segs = split_records(mutate_records(r, p_, k_, a_, S, proto))
                x1 = np.array([features(as_dicts(segs[0]), "first_fwd").get(c, 0.0) for c in F])
                xh = M.apply(T(x0[None]), T([p_]), T([k_]), T([a_]), dummy_size=T([S])).numpy()[0]
                e = rel(xh, x1); bad = [c for c, v in zip(F, e) if v > 0.01]
                rows.append(dict(day=d, label=lab, knob=name, split=len(segs) > 1, ok=not bad, n_pkts=len(r), dur_s=x0[0] / 1e6,
                                 alpha=a_, k=k_, pad=p_, bad=",".join(bad)))
R = pd.DataFrame(rows); R.to_parquet(f"{OUT}/replay_knob_rows.parquet")
out = dict(ok_by_knob=R.groupby("knob").ok.mean().round(4).to_dict(),
           ok_by_knob_unsplit=R[~R.split].groupby("knob").ok.mean().round(4).to_dict(),
           split_by_knob=R.groupby("knob").split.mean().round(4).to_dict(),
           ok_by_knob_label=R.pivot_table(index="label", columns="knob", values="ok").round(3).to_dict(),
           top_bad_features={kn: pd.Series(",".join(g.bad[g.bad != ""]).split(",")).value_counts().head(8).to_dict()
                             for kn, g in R.groupby("knob")})
json.dump(out, open(f"{OUT}/step5b_knobs.json", "w"), indent=1); print(json.dumps(out, indent=1))
