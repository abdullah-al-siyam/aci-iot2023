"""Server-side feature ablation on CSE-CIC-IDS2018.

Standard training and full ARCADE (M1+M2+M3) retrained without every feature computed only from server-to-client
(backward) packets: all bwd_* features, the backward subflow counts, init_bwd_win and down_up_ratio. Flow-level
aggregates (flow duration, flow IAT, packet-length statistics over both directions) are kept: they mix both
directions. The attacker and the mutation model still act on the full 66-feature record; the detectors only see the
kept columns. Same seeds, budgets, attack pool and evaluation as src/run_defense.py.
"""
import os, argparse, time
import numpy as np, pandas as pd
from sklearn.metrics import f1_score
from .common import *
from .data import load, Scaler
from .models import build
from .metrics import evaluate
from .attacks import ps_blackbox
from .defense import rcat_augment, invariant_features, FusedDetector, ConformalMonitor
from .run_adv import attack_pool

OUT = os.path.join(RESULTS, "serverside"); os.makedirs(OUT, exist_ok=True)


def server_side(features):
    return [f for f in features if f.startswith("bwd_") or f in
            ("subflow_bwd_pkts", "subflow_bwd_byts", "init_bwd_win", "down_up_ratio")]


class Sel:
    """Detector that sees only some columns of the full record."""
    needs_meta = False; differentiable = False

    def __init__(self, m, idx):
        self.m, self.idx = m, np.asarray(idx)

    def predict_proba(self, X, meta=None):
        return self.m.predict_proba(X[:, self.idx], meta)


def fit(name, X, y, Xv, yv, k, seed):
    sc = Scaler().fit(X)
    m = build(name, sc, k, seed, X.shape[1])
    m.fit(X, y, Xv, yv) if name == "MLP" else m.fit(X, y, Xv, yv)
    return m


def run(ds, backbone, seed):
    D = load(ds, "temporal"); Fe = D["features"]; C = D["classes"]; k = len(C)
    (Xtr, ytr, _), (Xva, yva, _), (Xte, yte, _) = D["train"], D["val"], D["test"]
    rng = np.random.default_rng(seed); seed_everything(seed)
    drop = server_side(Fe); keep = [i for i, f in enumerate(Fe) if f not in drop]
    Xa, ya, _ = attack_pool(D, seed=seed); names = [C[c] for c in ya]
    t0 = time.time()
    std = Sel(fit(backbone, Xtr[:, keep], ytr, Xva[:, keep], yva, k, seed), keep)
    Xr, yr = rcat_augment(Xtr, ytr, C, Fe, rng)
    rc = Sel(fit(backbone, Xr[:, keep], yr, Xva[:, keep], yva, k, seed), keep)
    Xvm, _ = rcat_augment(Xva, yva, C, Fe, np.random.default_rng(100 + seed), adv_frac=1.0, cond_frac=0.0)
    Xvm = Xvm[len(Xva):]
    inv_f = [f for f in invariant_features(Fe, Xtr) if f not in drop]; inv_idx = [Fe.index(f) for f in inv_f]
    inv = fit(backbone, Xr[:, inv_idx], yr, Xva[:, inv_idx], yva, k, seed)
    bw, bs = 1.0, -1
    for w in (0.5, 0.6, 0.7, 0.8, 0.9, 1.0):
        fd = FusedDetector(rc, inv, inv_idx, w)
        s_ = f1_score(yva, fd.predict_proba(Xva).argmax(1), average="macro") + (fd.predict_proba(Xvm).argmax(1) != 0).mean()
        if s_ > bs:
            bw, bs = w, s_
    fused = FusedDetector(rc, inv, inv_idx, bw)
    cm = ConformalMonitor().fit(fused, Xva, yva)
    tt = time.time() - t0
    rows = []
    for vname, m, cmv in (("Standard (no server-side features)", std, None),
                          ("ARCADE full (no server-side features)", fused, cm)):
        m._features = Fe
        r = dict(dataset=ds, backbone=backbone, seed=seed, variant=vname, n_features=len(keep),
                 n_dropped=len(drop), n_invariant=len(inv_f) if cmv is not None else np.nan, fusion_w=bw if cmv is not None else np.nan)
        p = m.predict_proba(Xte); e = evaluate(yte, p, C)
        r.update(clean_macro_f1=e["macro_f1"], clean_fpr=e["false_positive_rate"])
        if cmv is not None:
            q = cmv.quarantine(p); r["quarantine_rate_clean_benign"] = float(q[yte == 0].mean())
        det0 = m.predict_proba(Xa).argmax(1) != 0
        if cmv is not None:
            det0 = det0 | cmv.quarantine(m.predict_proba(Xa))
        r["attack_pool_clean_detection"] = float(det0.mean())
        for an, kw in (("PS-BB high", {}), ("PS-BB high unseen-dummy(400B)", {"dummy_size": 400.0})):
            Xadv = ps_blackbox(m, Xa, names, "high", queries=40, seed=seed, **kw)[0]
            pa = m.predict_proba(Xadv); ev = pa.argmax(1) != 0
            if cmv is not None:
                ev = ev | cmv.quarantine(pa)
            r[f"{an} robust_detection"] = float(ev.mean())
        r["train_time_s"] = tt
        rows.append(r)
        print(ds, backbone, seed, vname, {k_: round(v, 3) for k_, v in r.items() if isinstance(v, float)}, flush=True)
    pd.DataFrame(rows).to_csv(os.path.join(OUT, f"serverside_{ds}_{backbone}_s{seed}.csv"), index=False)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ds", default="ids2018")
    ap.add_argument("--backbones", nargs="+", default=["LGBM", "MLP"])
    ap.add_argument("--seeds", nargs="+", type=int, default=[0, 1, 2])
    a = ap.parse_args()
    for s in a.seeds:
        for b in a.backbones:
            if not os.path.exists(os.path.join(OUT, f"serverside_{a.ds}_{b}_s{s}.csv")):
                run(a.ds, b, s)
