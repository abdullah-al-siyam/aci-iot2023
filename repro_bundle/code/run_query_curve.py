"""Query budget of the black-box attack, and the cost of the defense.

For each dataset, backbone (LightGBM, MLP) and seed, trains the Standard model and full ARCADE
with the same code paths and seeds as run_defense_ext.py (both reproduce Table 8) and records:
  * training time of each model (seconds, two CPU threads);
  * inference time per flow on 10,000 test flows (median of five repeats; for ARCADE the fused
    M1+M2 classifier plus the conformal credibility);
  * the share of the attack pool still detected after k queries of PS-BB at the high budget,
    for k = 0, 8, 16, ..., 200. The search draws its 200 candidate knob settings in one array, so
    its first 40 queries are exactly those of the 40-query PS-BB used in the paper; the curve at
    k = 40 therefore equals the robust detection of Table 8 for that seed.
Writes results/query_curve/qc_<ds>_<bb>_s<seed>.csv (one row per k and model) and
results/query_curve/cost_<ds>_<bb>_s<seed>.csv.
"""
import os, argparse, time
import numpy as np, pandas as pd, torch
from sklearn.metrics import f1_score
from .common import *
from .data import load, Scaler
from .models import build
from .attacks import _knobs_random, limits, model_features, Mutator, _proba
from .defense import rcat_augment, invariant_features, FusedDetector, ConformalMonitor
from .run_adv import attack_pool
from .run_defense_ext import FusedTorch, fit_backbone

OUT = os.path.join(RESULTS, "query_curve"); os.makedirs(OUT, exist_ok=True)
KS = list(range(0, 201, 8))


def curve(model, mon, X, names, seed, queries=200):
    """PS-BB (high budget) with the detection share recorded after every 8 queries."""
    rng = np.random.default_rng(seed)
    M = Mutator(model_features(model, X)); L = limits(names, "high")
    Xt = torch.tensor(X, dtype=torch.float64)
    best_X = X.copy(); p0 = _proba(model, X, None); best_p = p0[:, 0]
    succ = p0.argmax(1) == 0
    cand = _knobs_random(L, queries, rng)

    def detected():
        p = model.predict_proba(best_X)
        ev = p.argmax(1) != 0
        if mon is not None:
            ev = ev | mon.quarantine(p)
        return float(ev.mean())

    out = {0: detected()}
    for q in range(queries):
        active = ~succ
        if active.any():
            kn = torch.tensor(cand[q])
            Xm = M.apply(Xt, kn[:, 0].double(), kn[:, 1].double(), kn[:, 2].double()).numpy()
            Xq = np.where(active[:, None], Xm, best_X)
            p = _proba(model, Xq, None); pb = p[:, 0]; is_ben = p.argmax(1) == 0
            improve = active & (pb > best_p)
            best_X[improve] = Xm[improve]; best_p[improve] = pb[improve]
            newly = active & is_ben
            best_X[newly] = Xm[newly]; succ |= newly
        if (q + 1) in KS:
            out[q + 1] = detected()
    return out


def timed_infer(fn, X, reps=5):
    ts = []
    for _ in range(reps):
        t0 = time.perf_counter(); fn(X); ts.append(time.perf_counter() - t0)
    return float(np.median(ts)) / len(X) * 1e6  # microseconds per flow


def run(ds, backbone, seed):
    D = load(ds, "temporal"); Fe = D["features"]; C = D["classes"]; k = len(C); d = len(Fe)
    (Xtr, ytr, _), (Xva, yva, _), (Xte, yte, _) = D["train"], D["val"], D["test"]
    rng = np.random.default_rng(seed); seed_everything(seed)
    Xa, ya, _ = attack_pool(D, seed=seed); names = [C[c] for c in ya]
    sc = D["scaler"]
    t0 = time.perf_counter()
    std = fit_backbone(backbone, Xtr, ytr, Xva, yva, sc, k, seed, d); std._features = Fe
    t_std = time.perf_counter() - t0
    _ = rng.choice(len(Xtr), int(0.5 * len(Xtr)), replace=False); _ = rng.normal(0, 0.1, (int(0.5 * len(Xtr)), d))
    if backbone != "MLP":
        att = np.where(ytr != 0)[0]; _ = rng.choice(att, len(att) // 2, replace=False)
    t0 = time.perf_counter()
    Xr, yr = rcat_augment(Xtr, ytr, C, Fe, rng)
    seed_everything(seed)
    rc = fit_backbone(backbone, Xr, yr, Xva, yva, sc, k, seed, d)
    Xvm, yvm = rcat_augment(Xva, yva, C, Fe, np.random.default_rng(100 + seed), adv_frac=1.0, cond_frac=0.0)
    Xvm = Xvm[len(Xva):]
    inv_f = invariant_features(Fe, Xtr); inv_idx = [Fe.index(f) for f in inv_f]
    sc_inv = Scaler().fit(Xr[:, inv_idx])
    inv_ = build(backbone, sc_inv, k, seed, len(inv_idx))
    inv_.fit(Xr[:, inv_idx], yr, Xva[:, inv_idx], yva) if backbone == "MLP" else inv_.fit(Xr[:, inv_idx], yr)
    bw, bs = 1.0, -1
    for w in (0.5, 0.6, 0.7, 0.8, 0.9, 1.0):
        fd = FusedDetector(rc, inv_, inv_idx, w)
        s_ = f1_score(yva, fd.predict_proba(Xva).argmax(1), average="macro") + (fd.predict_proba(Xvm).argmax(1) != 0).mean()
        if s_ > bs: bw, bs = w, s_
    arc = FusedTorch(rc, inv_, inv_idx, bw) if backbone == "MLP" else FusedDetector(rc, inv_, inv_idx, bw)
    arc._features = Fe
    cm = ConformalMonitor().fit(arc, Xva, yva)
    t_arc = time.perf_counter() - t0

    Xi = Xte[np.random.default_rng(0).choice(len(Xte), min(10000, len(Xte)), replace=False)]
    cost = dict(dataset=ds, backbone=backbone, seed=seed, n_train=len(Xtr), n_train_arcade=len(Xr),
                n_invariant=len(inv_idx), train_s_standard=t_std, train_s_arcade=t_arc,
                infer_us_standard=timed_infer(std.predict_proba, Xi),
                infer_us_arcade=timed_infer(lambda X: cm.credibility(arc.predict_proba(X)), Xi))
    pd.DataFrame([cost]).to_csv(os.path.join(OUT, f"cost_{ds}_{backbone}_s{seed}.csv"), index=False)
    rows = []
    for tag, m, mon in (("Standard", std, None), ("ARCADE", arc, cm)):
        cv = curve(m, mon, Xa, names, seed)
        rows += [dict(dataset=ds, backbone=backbone, seed=seed, model=tag, queries=q, detected=v) for q, v in cv.items()]
    pd.DataFrame(rows).to_csv(os.path.join(OUT, f"qc_{ds}_{backbone}_s{seed}.csv"), index=False)
    r40 = {r["model"]: round(r["detected"], 3) for r in rows if r["queries"] == 40}
    r200 = {r["model"]: round(r["detected"], 3) for r in rows if r["queries"] == 200}
    print(ds, backbone, seed, "k=40", r40, "k=200", r200, {k_: round(v, 1) for k_, v in cost.items() if isinstance(v, float)}, flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ds", nargs="+", default=["aci", "aseados"])
    ap.add_argument("--backbones", nargs="+", default=["LGBM", "MLP"])
    ap.add_argument("--seeds", nargs="+", type=int, default=[0, 1, 2])
    a = ap.parse_args()
    for s in a.seeds:
        for ds in a.ds:
            for b in a.backbones:
                if os.path.exists(os.path.join(OUT, f"qc_{ds}_{b}_s{s}.csv")):
                    continue
                run(ds, b, s)
