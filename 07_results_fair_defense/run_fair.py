"""Fair-monitor defense comparison (added 28 Dec 2026, supervisor review).

Every defense gets the SAME conformal quarantine (M3: class-conditional conformal monitor, threshold set on
validation for a 2% analyst budget) fitted on its own classifier, and is reported both without and with it.
New baselines: PS-AT (problem-space adversarial training, as run_psat.py) and PS-AT+M1 (PS-AT rounds on top of the
RCAT/M1-augmented training set). Every monitored defense also faces the monitor-aware attacker (run_monitor_aware.py)
with 40 and 200 queries. Seeds, splits, attack pool, budgets and the ARCADE code path are those of run_defense.py
(its RNG stream is replayed unchanged up to the ARCADE models), so ARCADE rows reproduce Table 6.
"""
import os, argparse, time
import numpy as np, pandas as pd
from sklearn.metrics import f1_score
from .common import *
from .data import load, Scaler
from .models import build
from .metrics import evaluate
from .attacks import ps_blackbox, ps_whitebox, fs_pgd
from .defense import rcat_augment, network_condition, invariant_features, FusedDetector, ConformalMonitor
from .run_adv import attack_pool
from .run_defense import gauss_aug, pgd_hook, fit_backbone, FusedTorch
from .run_monitor_aware import ps_blackbox_ma
from .run_psat import sample_train_attacks, ROUNDS, N_ADV

OUT = os.path.join(RESULTS, "fair"); os.makedirs(OUT, exist_ok=True)


def train_psat(backbone, Xbase, ybase, Xtr, ytr, Xva, yva, sc, k, seed, d, Fe, C):
    seed_everything(seed)
    m = fit_backbone(backbone, Xbase, ybase, Xva, yva, sc, k, seed, d); m._features = Fe
    Xacc, yacc = [Xbase], [ybase]
    for r_ in range(ROUNDS):
        sel = sample_train_attacks(ytr, N_ADV, np.random.default_rng(1000 * seed + r_))
        nm = [C[c] for c in ytr[sel]]
        Xadv = ps_blackbox(m, Xtr[sel], nm, "high", queries=40, seed=seed + 17 * (r_ + 1))[0]
        Xacc.append(Xadv); yacc.append(ytr[sel])
        m = fit_backbone(backbone, np.concatenate(Xacc), np.concatenate(yacc), Xva, yva, sc, k, seed, d); m._features = Fe
    return m


def run(ds, backbone, seed, ma=True):
    D = load(ds, "temporal"); Fe = D["features"]; C = D["classes"]; k = len(C); d = len(Fe)
    (Xtr, ytr, _), (Xva, yva, _), (Xte, yte, _) = D["train"], D["val"], D["test"]
    rng = np.random.default_rng(seed); seed_everything(seed)
    Xa, ya, _ = attack_pool(D, seed=seed); names = [C[c] for c in ya]
    sc = D["scaler"]
    models, ttime = {}, {}
    # ---- identical to run_defense.run up to the ARCADE models -------------------------------------------
    t0 = time.time(); models["Standard"] = fit_backbone(backbone, Xtr, ytr, Xva, yva, sc, k, seed, d); ttime["Standard"] = time.time() - t0
    t0 = time.time(); Xg, yg = gauss_aug(Xtr, ytr, rng)
    models["Gaussian-noise aug."] = fit_backbone(backbone, Xg, yg, Xva, yva, sc, k, seed, d); ttime["Gaussian-noise aug."] = time.time() - t0
    t0 = time.time()
    if backbone == "MLP":
        models["FS-AT (PGD adv. training)"] = fit_backbone(backbone, Xtr, ytr, Xva, yva, sc, k, seed, d, hook=pgd_hook())
    else:
        sur = fit_backbone("MLP", Xtr, ytr, Xva, yva, sc, k, seed, d)
        att = np.where(ytr != 0)[0]; pick = rng.choice(att, len(att) // 2, replace=False)
        Xf = fs_pgd(sur, Xtr[pick], ytr[pick], eps=0.1)
        models["FS-AT (PGD adv. training)"] = fit_backbone(backbone, np.concatenate([Xtr, Xf]), np.concatenate([ytr, ytr[pick]]), Xva, yva, sc, k, seed, d)
    ttime["FS-AT (PGD adv. training)"] = time.time() - t0
    t0 = time.time()
    Xr, yr = rcat_augment(Xtr, ytr, C, Fe, rng)
    rc = fit_backbone(backbone, Xr, yr, Xva, yva, sc, k, seed, d)
    models["ARCADE-M1 (RCAT)"] = rc; ttime["ARCADE-M1 (RCAT)"] = time.time() - t0
    Xvm, yvm = rcat_augment(Xva, yva, C, Fe, np.random.default_rng(100 + seed), adv_frac=1.0, cond_frac=0.0)
    Xvm = Xvm[len(Xva):]

    def arcade_m2(rc_, Xr_, yr_, Xvm_, inv_idx):
        sc_inv = Scaler().fit(Xr_[:, inv_idx])
        inv_ = build(backbone, sc_inv, k, seed, len(inv_idx))
        inv_.fit(Xr_[:, inv_idx], yr_, Xva[:, inv_idx], yva) if backbone == "MLP" else inv_.fit(Xr_[:, inv_idx], yr_)
        bw, bs = 1.0, -1
        for w in (0.5, 0.6, 0.7, 0.8, 0.9, 1.0):
            fd = FusedDetector(rc_, inv_, inv_idx, w)
            s_ = f1_score(yva, fd.predict_proba(Xva).argmax(1), average="macro") + (fd.predict_proba(Xvm_).argmax(1) != 0).mean()
            if s_ > bs: bw, bs = w, s_
        return (FusedTorch(rc_, inv_, inv_idx, bw) if backbone == "MLP" else FusedDetector(rc_, inv_, inv_idx, bw)), bw

    t0 = time.time()
    inv_f = invariant_features(Fe, Xtr); inv_idx = [Fe.index(f) for f in inv_f]
    fused, best_w = arcade_m2(rc, Xr, yr, Xvm, inv_idx)
    models["ARCADE (M1+M2)"] = fused; ttime["ARCADE (M1+M2)"] = ttime["ARCADE-M1 (RCAT)"] + time.time() - t0
    inv_s = invariant_features(Fe, Xtr, strict=True)
    if len(inv_s) < len(inv_f):
        t0 = time.time()
        idx_s = [Fe.index(f) for f in inv_s]
        Xr_s, yr_s = rcat_augment(Xtr, ytr, C, Fe, np.random.default_rng(seed + 50), flag_capable=True)
        rc_s = fit_backbone(backbone, Xr_s, yr_s, Xva, yva, sc, k, seed, d)
        Xvm_s, _ = rcat_augment(Xva, yva, C, Fe, np.random.default_rng(200 + seed), adv_frac=1.0, cond_frac=0.0, flag_capable=True)
        fused_s, _ = arcade_m2(rc_s, Xr_s, yr_s, Xvm_s[len(Xva):], idx_s)
        models["ARCADE-strict (M1+M2)"] = fused_s; ttime["ARCADE-strict (M1+M2)"] = time.time() - t0
    # ---- new baselines ------------------------------------------------------------------------------------
    t0 = time.time(); models["PS-AT"] = train_psat(backbone, Xtr, ytr, Xtr, ytr, Xva, yva, sc, k, seed, d, Fe, C); ttime["PS-AT"] = time.time() - t0
    t0 = time.time(); models["PS-AT+M1"] = train_psat(backbone, Xr, yr, Xtr, ytr, Xva, yva, sc, k, seed, d, Fe, C); ttime["PS-AT+M1"] = time.time() - t0

    rows = []
    Xc05 = network_condition(Xte, Fe, 0.5, np.random.default_rng(7)); Xc10 = network_condition(Xte, Fe, 1.0, np.random.default_rng(7))
    for vname, m in models.items():
        m._features = Fe
        cm = ConformalMonitor().fit(m, Xva, yva)
        p = m.predict_proba(Xte); e = evaluate(yte, p, C); pred = p.argmax(1)
        base = dict(dataset=ds, backbone=backbone, seed=seed, defense=vname, train_time_s=ttime[vname], n_features=d)
        common = dict(clean_macro_f1=e["macro_f1"])
        for tag, Xc in (("cond0.5", Xc05), ("cond1.0", Xc10)):
            common[f"{tag}_macro_f1"] = evaluate(yte, m.predict_proba(Xc), C)["macro_f1"]
        pa0 = m.predict_proba(Xa)
        atts = [("PS-BB medium", lambda: ps_blackbox(m, Xa, names, "medium", queries=40, seed=seed)[0]),
                ("PS-BB high", lambda: ps_blackbox(m, Xa, names, "high", queries=40, seed=seed)[0]),
                ("PS-BB high unseen-dummy(400B)", lambda: ps_blackbox(m, Xa, names, "high", queries=40, seed=seed, dummy_size=400.0)[0]),
                ("PS-BB high flag-capable", lambda: ps_blackbox(m, Xa, names, "high", queries=40, seed=seed, flag_capable=True)[0])]
        if getattr(m, "differentiable", False):
            atts.append(("PS-WB high", lambda: ps_whitebox(m, Xa, names, "high")[0]))
        padv = {an: m.predict_proba(fn()) for an, fn in atts}
        for mon in (False, True):
            r = dict(base, monitor=mon, **common)
            q_te = cm.quarantine(p) if mon else np.zeros(len(p), bool)
            r["clean_detection"] = float(((pred != 0) | q_te)[yte != 0].mean())
            r["clean_fpr"] = float(((pred != 0) | q_te)[yte == 0].mean())       # alerts on Benign incl. quarantine
            r["clean_fpr_classifier"] = e["false_positive_rate"]
            r["quarantine_rate_clean_benign"] = float(q_te[yte == 0].mean())
            det0 = (pa0.argmax(1) != 0) | (cm.quarantine(pa0) if mon else False)
            r["attack_pool_clean_detection"] = float(det0.mean())
            for an, pa in padv.items():
                ev = (pa.argmax(1) != 0) | (cm.quarantine(pa) if mon else False)
                r[f"{an} robust_detection"] = float(ev.mean())
                r[f"{an} ASR"] = float((~ev & det0).sum() / max(1, det0.sum()))
                if mon:
                    r[f"{an} quarantined_share"] = float(cm.quarantine(pa).mean())
            if mon and ma:
                for qn in (40, 200):
                    t1 = time.time()
                    Xm, _ = ps_blackbox_ma(m, cm, Xa, names, "high", queries=qn, seed=seed)
                    pm = m.predict_proba(Xm); ev = (pm.argmax(1) != 0) | cm.quarantine(pm)
                    r[f"MA-PS-BB high q{qn} robust_detection"] = float(ev.mean())
                    r[f"MA-PS-BB high q{qn} ASR"] = float((~ev & det0).sum() / max(1, det0.sum()))
                    r[f"MA-PS-BB high q{qn} time_s"] = time.time() - t1
            rows.append(r)
            print(ds, backbone, seed, vname, "monitor" if mon else "no-monitor",
                  {k_: round(v, 3) for k_, v in r.items() if isinstance(v, float) and ("robust" in k_ or "clean" in k_)}, flush=True)
    pd.DataFrame(rows).to_csv(os.path.join(OUT, f"fair_{ds}_{backbone}_s{seed}.csv"), index=False)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ds", nargs="+", default=["aci", "aseados", "ids2018"])
    ap.add_argument("--backbones", nargs="+", default=["LGBM", "MLP"])
    ap.add_argument("--seeds", nargs="+", type=int, default=[0, 1, 2])
    ap.add_argument("--no-ma", action="store_true")
    a = ap.parse_args()
    for s in a.seeds:
        for ds in a.ds:
            for b in a.backbones:
                if os.path.exists(os.path.join(OUT, f"fair_{ds}_{b}_s{s}.csv")):
                    continue
                t = time.time(); run(ds, b, s, ma=not a.no_ma); print("=== DONE", ds, b, s, round(time.time() - t), "s", flush=True)
