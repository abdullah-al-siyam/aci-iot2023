"""v4 data: the fresh CSE-CIC-IDS2018 day file, read with the frozen v3 reader (eim.mine._read_cse) and split exactly
as eim.mine.load (seeded permutation, halves, N_DISC cap). eim/mine.py itself is not edited (v3 stays verifiable)."""
import os, sys
import numpy as np, pandas as pd
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim import mine as MN

CSE_THU = os.path.join(ROOT, "data", "raw", "CSE-CIC-IDS2018", "Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv")


def load(ds, seed=0):
    if ds in ("aci", "aseados"): return MN.load(ds, seed=seed)
    if ds != "cse2018thu": raise SystemExit(f"unknown v4 dataset {ds}")
    df = MN._read_cse(CSE_THU)
    F = [c for c in df.columns if c not in MN.DROP and pd.api.types.is_numeric_dtype(df[c])]
    X = df[F].to_numpy(np.float64)
    X = X[np.isfinite(X).all(1)]
    rng = np.random.default_rng(seed); idx = rng.permutation(len(X)); h = len(X) // 2
    disc, hold = X[idx[:h]], X[idx[h:]]
    disc = disc[rng.choice(len(disc), min(MN.N_DISC, len(disc)), replace=False)]
    hold = hold[rng.choice(len(hold), min(MN.N_DISC, len(hold)), replace=False)]
    return F, disc, hold
