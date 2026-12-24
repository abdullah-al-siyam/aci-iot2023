"""Monitor-aware adaptive attack against full ARCADE (M1+M2+M3).

The attacker of PS-BB sees only the defended classifier's P(Benign) and does not know the
conformal monitor (M3). Here the attacker also observes the monitor's credibility for each query
(an upper-bound assumption) and succeeds only if the mutated flow is classified Benign AND is
not quarantined. Search is the same score-based random search over the high-budget knobs as
PS-BB; candidates are ranked by P(Benign), plus the credibility once the flow is predicted Benign.

Only the ARCADE components are trained (same code paths and seeds as run_defense_ext.py), so the
PS-BB high robust detection of full ARCADE can be compared with Table 11 / defense_ext as a check.
"""
import os, argparse, time
import numpy as np, pandas as pd, torch
from sklearn.metrics import f1_score
from .common import *
from .data import load, Scaler
from .models import build
from .attacks import ps_blackbox, _knobs_random, limits, model_features, Mutator
from .defense import rcat_augment, invariant_features, FusedDetector, ConformalMonitor
from .run_adv import attack_pool
from .run_defense_ext import FusedTorch, fit_backbone

OUT = os.path.join(RESULTS, "monitor_aware"); os.makedirs(OUT, exist_ok=True)


def ps_blackbox_ma(model, cm, X, cls_names, budget, queries=40, seed=0):
    rng = np.random.default_rng(seed)
    M = Mutator(model_features(model, X))
    L = limits(cls_names, budget)
    Xt = torch.tensor(X, dtype=torch.float64)
    p0 = model.predict_proba(X)
    q0 = cm.quarantine(p0)
    succ = (p0.argmax(1) == 0) & ~q0
    best_X = X.copy(); best_s = p0[:, 0] + (p0.argmax(1) == 0) * cm.credibility(p0)
    rounds = max(1, queries // 8)
    cand = _knobs_random(L, rounds * 8, rng)
    for qi in range(rounds * 8):
        active = ~succ
        if not active.any():
            break
        kn = torch.tensor(cand[qi])
        Xm = M.apply(Xt, kn[:, 0].double(), kn[:, 1].double(), kn[:, 2].double()).numpy()
        Xq = np.where(active[:, None], Xm, best_X)
        p = model.predict_proba(Xq)
        cred = cm.credibility(p); quar = cred <= cm.tau
        s = p[:, 0] + (p.argmax(1) == 0) * cred   # credibility counts only once the flow is predicted Benign
        improve = active & (s > best_s)
        best_X[improve] = Xm[improve]; best_s[improve] = s[improve]
        newly = active & (p.argmax(1) == 0) & ~quar
        best_X[newly] = Xm[newly]; succ |= newly
    return best_X, succ


def run(ds, backbone, seed):
    D = load(ds, "temporal"); Fe = D["features"]; C = D["classes"]; k = len(C); d = len(Fe)
    (Xtr, ytr, _), (Xva, yva, _), (Xte, yte, _) = D["train"], D["val"], D["test"]
    # replay the RNG stream of run_defense_ext.run up to the RCAT draw, so M1 sees the same augmentation
    rng = np.random.default_rng(seed); seed_everything(seed)
    Xa, ya, _ = attack_pool(D, seed=seed); names = [C[c] for c in ya]
    sc = D["scaler"]
    t0 = time.time()
    _ = rng.choice(len(Xtr), int(0.5 * len(Xtr)), replace=False); _ = rng.normal(0, 0.1, (int(0.5 * len(Xtr)), d))  # gauss_aug draws
    if backbone != "MLP":
        att = np.where(ytr != 0)[0]; _ = rng.choice(att, len(att) // 2, replace=False)  # FS-AT draw for trees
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
    m = FusedTorch(rc, inv_, inv_idx, bw) if backbone == "MLP" else FusedDetector(rc, inv_, inv_idx, bw)
    m._features = Fe
    cm = ConformalMonitor().fit(m, Xva, yva)
    train_s = time.time() - t0

    p_pool = m.predict_proba(Xa)
    det0 = (p_pool.argmax(1) != 0) | cm.quarantine(p_pool)
    r = dict(dataset=ds, backbone=backbone, seed=seed, fusion_w=bw, pool_n=len(Xa),
             pool_clean_detection=float(det0.mean()), train_time_s=train_s)
    # reference: the monitor-unaware PS-BB high of run_defense_ext (should reproduce defense_ext / Table 11)
    Xb = ps_blackbox(m, Xa, names, "high", queries=40, seed=seed)[0]
    pb = m.predict_proba(Xb); qb = cm.quarantine(pb)
    r["PS-BB high robust_detection"] = float(((pb.argmax(1) != 0) | qb).mean())
    r["PS-BB high quarantined_share"] = float(qb.mean())
    r["PS-BB high classifier_only_detection"] = float((pb.argmax(1) != 0).mean())
    for qn in (40, 200):
        t1 = time.time()
        Xm, _ = ps_blackbox_ma(m, cm, Xa, names, "high", queries=qn, seed=seed)
        pm = m.predict_proba(Xm); qm = cm.quarantine(pm)
        ev = (pm.argmax(1) != 0) | qm
        tag = f"MA-PS-BB high q{qn}"
        r[f"{tag} robust_detection"] = float(ev.mean())
        r[f"{tag} ASR"] = float((~ev & det0).sum() / max(1, det0.sum()))
        r[f"{tag} quarantined_share"] = float(qm.mean())
        r[f"{tag} classifier_only_detection"] = float((pm.argmax(1) != 0).mean())
        r[f"{tag} time_s"] = time.time() - t1
        for c_ in np.unique(ya):
            r[f"{tag} robust_detection [{C[c_]}]"] = float(ev[ya == c_].mean())
    print(ds, backbone, seed, {k_: round(v, 3) for k_, v in r.items() if isinstance(v, float)}, flush=True)
    pd.DataFrame([r]).to_csv(os.path.join(OUT, f"ma_{ds}_{backbone}_s{seed}.csv"), index=False)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ds", nargs="+", default=["aseados", "aci"])
    ap.add_argument("--backbones", nargs="+", default=["LGBM", "MLP"])
    ap.add_argument("--seeds", nargs="+", type=int, default=[0, 1, 2])
    a = ap.parse_args()
    for s in a.seeds:
        for ds in a.ds:
            for b in a.backbones:
                if os.path.exists(os.path.join(OUT, f"ma_{ds}_{b}_s{s}.csv")):
                    continue
                run(ds, b, s)
