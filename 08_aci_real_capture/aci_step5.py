"""ACI-IoT-2023 step 5: agreement of recovered conventions on all matched flows, then mutation replay on real flows.
A: mutation model on our extractor's record of the original packets vs our extractor (profile "count") on the mutated packets.
B: mutation model on the official CSV record vs the extractor with the recovered ACI conventions (aciconv) on the mutated
packets. Knobs drawn at random within the high-budget family limits, dummy size 0, 40 or 400 B (as for CSE-CIC-IDS2018)."""
import os, sys, json, pickle
os.environ["EXTRACTOR_CONVENTION"] = "r2"; os.environ["MUTATOR_VERSION"] = "v2.2"
W = os.environ["CS_WORKDIR"]; sys.path.insert(0, os.path.join(W, "ws"))
import numpy as np, pandas as pd, torch
from collections import defaultdict
from src import mutation as mu
from pcap_val.extractor import features, set_convention
from pcap_real.realpipe import as_dicts, mutate_records, split_records
from pcap_real.aciconv import features_aci_real
set_convention("r2"); mu.configure("aci")
O = os.path.join(W, "aci_real_out")
F = json.load(open(os.path.join(W, "arc/results/cleaning_audit_aci.json")))["final_features"]
MERGE = {"Port Scan": "Recon", "OS Scan": "Recon", "Ping Sweep": "Recon", "Vulnerability Scan": "Recon"}
R = pd.read_parquet(f"{O}/match.parquet"); fl = pd.read_parquet(f"{O}/flows_sel.parquet"); CR = pd.read_parquet(f"{O}/csvrows.parquet")
sel = fl[R.matched.values].reset_index(drop=True); lab = R[R.matched].label.map(lambda x: MERGE.get(x, x)).values
C = CR[F].to_numpy(float)
def rel(a, b): return np.abs(a - b) / np.maximum(np.abs(b), 1.0)
need = defaultdict(list)
for k in range(len(sel)): need[sel.file.iat[k]].append(k)
REC = {}
for f, ks in need.items():
    recs = pickle.load(open(f"{O}/recs_{f}.pkl", "rb"))
    for k in ks: REC[k] = recs[int(sel.pos.iat[k])]
    del recs
# (a) recovered conventions on every matched flow
Xr = np.array([[features_aci_real(REC[k]).get(c, 0.0) for c in F] for k in range(len(sel))])
okc = (rel(Xr, C) <= 0.01)
conv = dict(flows=int(len(sel)), all_within_1pct=float(okc.all(1).mean()), cells=float(okc.mean()),
            by_label={l: dict(n=int((lab == l).sum()), all=float(okc.all(1)[lab == l].mean())) for l in sorted(set(lab))},
            by_side={s: float(okc.all(1)[sel.file.str.contains("wireless").values == (s == "wireless")].mean()) for s in ("wired", "wireless")},
            worst=pd.Series(okc.mean(0), index=F).sort_values().head(8).round(4).to_dict())
print(json.dumps(conv, indent=1), flush=True)
# (b) mutation replay
T = lambda a: torch.tensor(np.asarray(a, dtype=np.float64))
M = mu.Mutator(F, version=mu.v2_version()); rng = np.random.default_rng(2026); PER = 300; rows = []
for l in sorted(set(lab)):
    idx = np.where(lab == l)[0]; idx = np.random.default_rng(1).choice(idx, min(PER, len(idx)), replace=False)
    for k in idx:
        r = REC[k]; proto = int(sel.proto.iat[k]); L = mu.limits([l], "high")[0]
        u = rng.random(3); pad = np.floor(u[0] * L[0]); kk = min(np.floor(u[1] * (L[1] + 1)), L[1])
        al = 1 + u[2] * (L[2] - 1); S = float(rng.choice([0.0, 40.0, 400.0]))
        segs = split_records(mutate_records(r, pad, kk, al, S, proto))
        x0 = np.array([features(as_dicts(r), "count").get(c, 0.0) for c in F])
        x1 = np.array([features(as_dicts(segs[0]), "count").get(c, 0.0) for c in F])
        xr1 = np.array([features_aci_real(segs[0]).get(c, 0.0) for c in F])
        Xh = M.apply(T(np.stack([x0, C[k]])), T([pad, pad]), T([kk, kk]), T([al, al]), dummy_size=T([S, S])).numpy()
        eA, eB = rel(Xh[0], x1), rel(Xh[1], xr1)
        rows.append(dict(label=l, pad=pad, k=kk, alpha=al, S=S, split=len(segs) > 1, n_pkts=len(r), wireless="wireless" in sel.file.iat[k],
                         conv_ok=bool(okc[k].all()), okA=bool((eA <= 0.01).all()), okB=bool((eB <= 0.01).all()),
                         **{f"eA_{c}": v for c, v in zip(F, eA)}, **{f"eB_{c}": v for c, v in zip(F, eB)}))
R5 = pd.DataFrame(rows); R5.to_parquet(f"{O}/replay_rows.parquet")
EA = R5[[f"eA_{c}" for c in F]].to_numpy(); EB = R5[[f"eB_{c}" for c in F]].to_numpy()
s5 = dict(conventions=conv, flows=int(len(R5)), split_share=float(R5.split.mean()),
          A_all_within_1pct=float(R5.okA.mean()), B_all_within_1pct=float(R5.okB.mean()),
          B_all_within_1pct_where_conventions_match=float(R5.okB[R5.conv_ok].mean()),
          A_cells=float((EA <= 0.01).mean()), B_cells=float((EB <= 0.01).mean()),
          A_by_label=R5.groupby("label").okA.mean().round(4).to_dict(), B_by_label=R5.groupby("label").okB.mean().round(4).to_dict(),
          n_by_label=R5.label.value_counts().to_dict(),
          A_worst=pd.Series((EA <= 0.01).mean(0), index=F).sort_values().head(8).round(4).to_dict(),
          B_worst=pd.Series((EB <= 0.01).mean(0), index=F).sort_values().head(8).round(4).to_dict())
json.dump(s5, open(f"{O}/step5_summary.json", "w"), indent=1); print(json.dumps(s5, indent=1), flush=True)
