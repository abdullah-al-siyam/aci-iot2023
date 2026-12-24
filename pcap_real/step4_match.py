"""Step 4: match extracted flows to the official TrafficForML CSV rows of the same day.

Key: destination port, protocol and start second (CSV Timestamp, after a whole-hour clock offset found on the data).
Among the candidate rows within +-1 s, the one with the smallest mean relative error over the 66 features is taken.
A flow counts as matched when the four count features (fwd/bwd packets and bytes) agree exactly.
The CSV timestamps are local time (UTC-4) written on a 12-hour clock without AM/PM, so afternoon flows appear 12 h
early: the two offsets -4 h and -16 h are used (the hit count of every whole-hour offset is kept for the record;
other offsets also hit because many attack flows share identical counts, so they are not used)."""
import os, sys, json
sys.path.insert(0, os.path.abspath("ws"))
import numpy as np, pandas as pd
from collections import defaultdict
from pcap_real.realpipe import load_day_csv
from src.common import CANON
F = json.load(open("ws/results/cleaning_audit_ids2018.json"))["final_features"]
OUT = "ws/pcap_real_out"
CSV = {"Wednesday-14-02-2018": "Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv",
       "Thursday-15-02-2018": "Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv",
       "Friday-16-02-2018": "Friday-16-02-2018_TrafficForML_CICFlowMeter.csv"}
TR = "/home/abdullah/Desktop/TEAM RESEARCH"
COUNTS = ["fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes"]


def relerr(a, b):
    return np.abs(a - b) / np.maximum(np.abs(b), 1.0)


res_rows, offsets = [], {}
for day, fn in CSV.items():
    flows = pd.concat([pd.read_parquet(os.path.join(OUT, f)) for f in sorted(os.listdir(OUT))
                       if f.startswith(f"flows_{day}") and f.endswith(".parquet")], ignore_index=True)
    csv = load_day_csv(os.path.join(TR, fn), CANON)
    idx = defaultdict(list)
    for i, (p, pr, s) in enumerate(zip(csv.dst_port.astype(int), csv.protocol.astype(int), csv.sec)):
        idx[(p, pr, s)].append(i)
    C = csv[F].to_numpy(float); Cc = csv[COUNTS].to_numpy(float)
    sec = (flows.start_us // 1_000_000).astype(int).to_numpy()
    X = flows[F].to_numpy(float); Xc = flows[COUNTS].to_numpy(float)
    dp, pr = flows.dport.astype(int).to_numpy(), flows.proto.astype(int).to_numpy()
    # whole-hour offset between capture clock (UTC) and CSV timestamps
    samp = np.random.default_rng(0).choice(len(flows), min(4000, len(flows)), replace=False)
    hits = {}
    for h in range(-28, 29):
        n = 0
        for i in samp:
            for d in (-1, 0, 1):
                c = idx.get((dp[i], pr[i], sec[i] + h * 3600 + d))
                if c and (Cc[c] == Xc[i]).all(1).any():
                    n += 1; break
        hits[h] = n
    use = [-4, -16]
    offsets[day] = dict(hours=use, sample_hits_by_offset=hits, sample=len(samp))
    print(day, offsets[day], flush=True)
    for i in range(len(flows)):
        cand = []
        for h in use:
            for d in (-1, 0, 1):
                cand += idx.get((dp[i], pr[i], sec[i] + h * 3600 + d), [])
        if not cand:
            res_rows.append(dict(i=i, day=day, matched=False, n_cand=0)); continue
        cand = np.array(sorted(set(cand))); ex = (Cc[cand] == Xc[i]).all(1)
        if ex.any():
            cand = cand[ex]
        e = relerr(X[i][None, :], C[cand]).mean(1); j = cand[e.argmin()]
        ok = bool(ex.any())
        r = dict(i=i, day=day, matched=ok, n_cand=len(cand), csv_row=int(j), label=csv.label.iloc[j])
        if ok:
            ee = relerr(X[i], C[j]); r.update({f"e_{c}": float(v) for c, v in zip(F, ee)})
        res_rows.append(r)
    flows.assign(**{"_i": range(len(flows))}).to_parquet(os.path.join(OUT, f"flows_all_{day}.parquet"))
    pd.DataFrame([r for r in res_rows if r["day"] == day]).to_parquet(os.path.join(OUT, f"match_{day}.parquet"))
    # keep matched CSV rows (for later comparison) without loading the CSV again
    m = pd.read_parquet(os.path.join(OUT, f"match_{day}.parquet"))
    csv.iloc[m.loc[m.matched, "csv_row"].astype(int)][F + ["label", "sec"]].reset_index().to_parquet(os.path.join(OUT, f"csvrows_{day}.parquet"))
    del csv, C, idx
json.dump(offsets, open(os.path.join(OUT, "clock_offsets.json"), "w"), indent=1)
R = pd.DataFrame(res_rows)
print("flows", len(R), "with candidate", round((R.n_cand > 0).mean(), 4), "count-exact matched", round(R.matched.mean(), 4))
print(R.groupby("day").matched.mean().round(4))
