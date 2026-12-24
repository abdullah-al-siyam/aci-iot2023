"""Per-class robust detection and ROC under attack, standard training vs full ARCADE.

For each dataset, backbone (LightGBM, MLP) and seed, trains the Standard model and full ARCADE
with the same code paths and seeds as run_defense_ext.py / run_monitor_aware.py (both reproduce
Table 8), attacks each with PS-BB at the high budget (40 queries), and writes:
  results/roc_perclass/pc_<ds>_<bb>_s<seed>.csv   per-class robust detection of both models
  results/roc_perclass/scores_<ds>_<bb>_s<seed>.npz  attack scores (1 - P(Benign)) of every Benign
      test flow, of the clean attack pool and of the attacked pool, for both models (all seeds)
Robust detection of full ARCADE counts quarantined flows as detected; the ROC scores use the
fused classifier only (the conformal monitor is a separate decision and has no single score).
"""
import os, argparse, time
import numpy as np, pandas as pd
from sklearn.metrics import f1_score, roc_auc_score
from .common import *
from .data import load, Scaler
from .models import build
from .attacks import ps_blackbox
from .defense import rcat_augment, invariant_features, FusedDetector, ConformalMonitor
from .run_adv import attack_pool
from .run_defense_ext import FusedTorch, fit_backbone

OUT = os.path.join(RESULTS, "roc_perclass"); os.makedirs(OUT, exist_ok=True)


def run(ds, backbone, seed):
    D = load(ds, "temporal"); Fe = D["features"]; C = D["classes"]; k = len(C); d = len(Fe)
    (Xtr, ytr, _), (Xva, yva, _), (Xte, yte, _) = D["train"], D["val"], D["test"]
    rng = np.random.default_rng(seed); seed_everything(seed)
    Xa, ya, _ = attack_pool(D, seed=seed); names = [C[c] for c in ya]
    sc = D["scaler"]
    t0 = time.time()
    std = fit_backbone(backbone, Xtr, ytr, Xva, yva, sc, k, seed, d)  # same call as "Standard" in run_defense_ext
    std._features = Fe
    # ARCADE: replay the RNG draws of run_defense_ext before RCAT (as in run_monitor_aware)
    _ = rng.choice(len(Xtr), int(0.5 * len(Xtr)), replace=False); _ = rng.normal(0, 0.1, (int(0.5 * len(Xtr)), d))
    if backbone != "MLP":
        att = np.where(ytr != 0)[0]; _ = rng.choice(att, len(att) // 2, replace=False)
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
    train_s = time.time() - t0

    ben = Xte[yte == 0]
    r = dict(dataset=ds, backbone=backbone, seed=seed, pool_n=len(Xa), n_benign_test=len(ben), train_time_s=train_s)
    sc_out = {}
    for tag, m, mon in (("Standard", std, None), ("ARCADE", arc, cm)):
        Xb = ps_blackbox(m, Xa, names, "high", queries=40, seed=seed)[0]
        pb = m.predict_proba(Xb); p0 = m.predict_proba(Xa); pben = m.predict_proba(ben)
        ev = pb.argmax(1) != 0
        if mon is not None:
            ev = ev | mon.quarantine(pb)
        r[f"{tag} PS-BB high robust_detection"] = float(ev.mean())
        for c_ in np.unique(ya):
            r[f"{tag} PS-BB high robust_detection [{C[c_]}]"] = float(ev[ya == c_].mean())
        s_ben, s_clean, s_att = 1 - pben[:, 0], 1 - p0[:, 0], 1 - pb[:, 0]
        y_ = np.r_[np.zeros(len(s_ben)), np.ones(len(s_clean))]
        r[f"{tag} AUC clean"] = float(roc_auc_score(y_, np.r_[s_ben, s_clean]))
        r[f"{tag} AUC attacked"] = float(roc_auc_score(y_, np.r_[s_ben, s_att]))
        sc_out.update({f"{tag}_benign": s_ben, f"{tag}_pool_clean": s_clean, f"{tag}_pool_attacked": s_att})
    sc_out["pool_class"] = ya
    np.savez_compressed(os.path.join(OUT, f"scores_{ds}_{backbone}_s{seed}.npz"), **sc_out)
    print(ds, backbone, seed, {k_: round(v, 3) for k_, v in r.items() if isinstance(v, float) and "[" not in k_}, flush=True)
    pd.DataFrame([r]).to_csv(os.path.join(OUT, f"pc_{ds}_{backbone}_s{seed}.csv"), index=False)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ds", nargs="+", default=["aseados", "aci"])
    ap.add_argument("--backbones", nargs="+", default=["LGBM", "MLP"])
    ap.add_argument("--seeds", nargs="+", type=int, default=[0, 1, 2])
    a = ap.parse_args()
    for s in a.seeds:
        for ds in a.ds:
            for b in a.backbones:
                if os.path.exists(os.path.join(OUT, f"pc_{ds}_{b}_s{s}.csv")):
                    continue
                run(ds, b, s)
