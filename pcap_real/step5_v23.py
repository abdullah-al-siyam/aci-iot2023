"""v2.3 replay: step 5c with knobs drawn inside the v2.3 timeout-safe limits (src/mutation.safe_limits).
Original docstring of step 5c follows.
Step 5c (post hoc): the step-5 comparisons again, adding a criterion that allows for microsecond timestamps.
Strict (pre-specified): every feature within 1% (relative to max(|x|, 1)). Timestamp-aware (added after step 5):
a time feature (durations, inter-arrival, active and idle times) also matches when it is within 2 us, the most that
two timestamps rounded to 1 us can move; a rate feature also matches when it lies between the rates implied by the
flow duration +-2 us. Same flows and knob draws as step 5 (same seed)."""
import os, sys, json, pickle
os.environ.setdefault("EXTRACTOR_CONVENTION", "r2"); os.environ["MUTATOR_VERSION"] = "v2.3"
sys.path.insert(0, os.path.abspath("ws"))
import numpy as np, pandas as pd, torch
from src import mutation as mu
from pcap_val.extractor import features, set_convention
from pcap_real.realpipe import as_dicts, mutate_records, split_records
from pcap_real.realconv import features_real
set_convention("r2"); mu.configure("ids2018")
OUT = "ws/pcap_real_out"; DAYS = ["Wednesday-14-02-2018", "Thursday-15-02-2018", "Friday-16-02-2018"]
F = json.load(open("ws/results/cleaning_audit_ids2018.json"))["final_features"]
CLS = {"DoS attacks-Hulk", "SSH-Bruteforce", "DoS attacks-GoldenEye", "DoS attacks-Slowloris", "Benign"}
TIME = [c for c in F if c == "flow_duration" or "iat" in c or c.startswith("active_") or c.startswith("idle_")]
RATE = {"flow_byts_s": None, "flow_pkts_s": None, "fwd_pkts_s": None, "bwd_pkts_s": None}
iF = {c: i for i, c in enumerate(F)}
rng = np.random.default_rng(2026); M = mu.Mutator(F, version=mu.v2_version())
T = lambda a: torch.tensor(np.asarray(a, dtype=np.float64))


def ok_strict(pred, true):
    return np.abs(pred - true) / np.maximum(np.abs(true), 1.0) <= 0.01


def ok_tol(pred, true):
    ok = ok_strict(pred, true)
    for c in TIME:
        j = iF[c]; ok[j] |= abs(pred[j] - true[j]) <= 2.0
    dur = true[iF["flow_duration"]]
    for c in RATE:
        j = iF[c]
        if ok[j]:
            continue
        num = true[j] * max(dur, 1.0) / 1e6            # packets or bytes behind the rate
        lo = num / (max(dur + 2.0, 1.0) / 1e6); hi = num / (max(dur - 2.0, 1.0) / 1e6)
        ok[j] = lo * 0.99 <= pred[j] <= hi * 1.01
    return ok


rows = []
for d in DAYS:
    fs = sorted(f for f in os.listdir(OUT) if f.startswith(f"flows_{d}") and f.endswith(".parquet"))
    rec = []
    for f in fs:
        rec += pickle.load(open(f"{OUT}/recs_{f[6:-8]}.pkl", "rb"))
    fl = pd.read_parquet(f"{OUT}/flows_all_{d}.parquet")
    m = pd.read_parquet(f"{OUT}/match_{d}.parquet"); m = m[m.matched].reset_index(drop=True)
    cr = pd.read_parquet(f"{OUT}/csvrows_{d}.parquet"); m["label"] = cr["label"].values
    for lab, g in m.groupby("label"):
        if lab not in CLS:
            continue
        for j in g.sample(min(250, len(g)), random_state=1).index:
            i = int(m.loc[j, "i"]); r = rec[i]; proto = int(fl.loc[i, "proto"]); csvx = cr.loc[j, F].to_numpy(float)
            u = rng.random(3); S = float(rng.choice([0.0, 40.0, 400.0]))
            x0 = np.array([features(as_dicts(r), "first_fwd").get(c, 0.0) for c in F])
            L = mu.safe_limits(x0[None], F, mu.limits([lab], "high"), S)[0]
            pad = np.floor(u[0] * L[0]); k = min(np.floor(u[1] * (L[1] + 1)), L[1]); al = 1 + u[2] * (L[2] - 1)
            for name, (p_, k_, a_) in {"padding": (pad, 0, 1.0), "dummies": (0, k, 1.0), "slowdown": (0, 0, al), "all": (pad, k, al)}.items():
                segs = split_records(mutate_records(r, p_, k_, a_, S, proto))
                x1 = np.array([features(as_dicts(segs[0]), "first_fwd").get(c, 0.0) for c in F])
                xh = M.apply(T(np.stack([x0, csvx])), T([p_, p_]), T([k_, k_]), T([a_, a_]), dummy_size=T([S, S])).numpy()
                rr = dict(day=d, label=lab, knob=name, split=len(segs) > 1, pad=p_, k=k_, alpha=a_, kmax=L[1], amax=L[2],
                          A_strict=bool(ok_strict(xh[0], x1).all()), A_tol=bool(ok_tol(xh[0], x1).all()))
                if name == "all":
                    xr1 = np.array([features_real(segs[0]).get(c, 0.0) for c in F])
                    tb = ok_tol(xh[1], xr1)
                    rr.update(B_strict=bool(ok_strict(xh[1], xr1).all()), B_tol=bool(tb.all()),
                              B_bad=",".join(c for c, o in zip(F, tb) if not o))
                rows.append(rr)
R = pd.DataFrame(rows); R.to_parquet(f"{OUT}/replay_v23_rows.parquet")
A = R[R.knob == "all"]
out = dict(flows=int(len(A)), split_share=float(A.split.mean()),
           A_strict=float(A.A_strict.mean()), A_tol=float(A.A_tol.mean()), A_tol_unsplit=float(A.A_tol[~A.split].mean()),
           B_strict=float(A.B_strict.mean()), B_tol=float(A.B_tol.mean()), B_tol_unsplit=float(A.B_tol[~A.split].mean()),
           A_tol_by_knob=R.groupby("knob").A_tol.mean().round(4).to_dict(),
           A_strict_by_knob=R.groupby("knob").A_strict.mean().round(4).to_dict(),
           knobs_by_label=A.groupby("label")[["k", "alpha", "kmax", "amax"]].mean().round(3).to_dict(orient="index"),
           slowdown_off_share=float((A.amax <= 1.0).mean()), dummies_off_share=float((A.kmax <= 0).mean()),
           A_tol_by_label=A.groupby("label").A_tol.mean().round(4).to_dict(), B_tol_by_label=A.groupby("label").B_tol.mean().round(4).to_dict(),
           B_tol_unsplit_by_label=A[~A.split].groupby("label").B_tol.mean().round(4).to_dict(),
           split_by_label=A.groupby("label").split.mean().round(4).to_dict(),
           B_tol_top_bad=pd.Series(",".join(A.B_bad[A.B_bad != ""]).split(",")).value_counts().head(8).to_dict())
json.dump(out, open(f"{OUT}/step5_v23_summary.json", "w"), indent=1); print(json.dumps(out, indent=1))
