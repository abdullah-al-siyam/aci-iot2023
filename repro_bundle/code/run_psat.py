"""Baseline added Dec 2026 (reviewer-facing): problem-space adversarial training (PS-AT).

The strongest training-time alternative to ARCADE uses the attacker's own realizable attack: train a standard model,
run PS-BB (high budget, 40 queries) against it on a sample of TRAINING attack flows, add the resulting mutated flows
with their true labels, retrain from scratch, and repeat for R rounds (adversarial examples accumulate). It is then
evaluated exactly like the defences of run_defense.py: clean test metrics and ADAPTIVE attacks run against the PS-AT
model itself (PS-BB medium / high / unseen 400-B dummy / flag-capable, PS-WB high for the MLP) on the same attack pool.
Seeds, budgets, splits and the attack pool are those of run_defense.py.
"""
import os, argparse, time
import numpy as np, pandas as pd
from .common import *
from .data import load
from .metrics import evaluate
from .attacks import ps_blackbox, ps_whitebox
from .defense import network_condition
from .run_adv import attack_pool
from .run_defense import fit_backbone

OUT = os.path.join(RESULTS, "psat"); os.makedirs(OUT, exist_ok=True)
ROUNDS = 2          # adversarial rounds after the standard model
N_ADV = 5000        # training attack flows attacked per round (stratified by class, capped by availability)


def sample_train_attacks(ytr, n, rng):
    idx = np.where(ytr != 0)[0]; cls = np.unique(ytr[idx]); per = max(1, n // len(cls))
    return np.sort(np.concatenate([rng.choice(idx[ytr[idx] == c], min(per, (ytr[idx] == c).sum()), replace=False) for c in cls]))


def run(ds, backbone, seed):
    D = load(ds, "temporal"); Fe = D["features"]; C = D["classes"]; k = len(C); d = len(Fe)
    (Xtr, ytr, _), (Xva, yva, _), (Xte, yte, _) = D["train"], D["val"], D["test"]
    rng = np.random.default_rng(seed); seed_everything(seed)
    sc = D["scaler"]
    t0 = time.time()
    m = fit_backbone(backbone, Xtr, ytr, Xva, yva, sc, k, seed, d); m._features = Fe
    Xacc, yacc = [Xtr], [ytr]; n_added = 0; round_succ = []
    for r_ in range(ROUNDS):
        sel = sample_train_attacks(ytr, N_ADV, np.random.default_rng(1000 * seed + r_))
        nm = [C[c] for c in ytr[sel]]
        Xadv, succ = ps_blackbox(m, Xtr[sel], nm, "high", queries=40, seed=seed + 17 * (r_ + 1))[:2]
        round_succ.append(float(np.mean(succ)))
        Xacc.append(Xadv); yacc.append(ytr[sel]); n_added += len(sel)
        m = fit_backbone(backbone, np.concatenate(Xacc), np.concatenate(yacc), Xva, yva, sc, k, seed, d); m._features = Fe
    train_time = time.time() - t0

    Xa, ya, _ = attack_pool(D, seed=seed); names = [C[c] for c in ya]
    r = dict(dataset=ds, backbone=backbone, seed=seed, variant="PS-AT (problem-space adv. training)", rounds=ROUNDS,
             n_adv_added=n_added, train_round_attack_success=";".join(f"{v:.3f}" for v in round_succ), n_features=d)
    p = m.predict_proba(Xte); e = evaluate(yte, p, C)
    r.update(clean_macro_f1=e["macro_f1"], clean_detection=e["attack_detection_rate"], clean_fpr=e["false_positive_rate"])
    Xc05 = network_condition(Xte, Fe, 0.5, np.random.default_rng(7)); Xc10 = network_condition(Xte, Fe, 1.0, np.random.default_rng(7))
    for tag, Xc in (("cond0.5", Xc05), ("cond1.0", Xc10)):
        ec = evaluate(yte, m.predict_proba(Xc), C)
        r[f"{tag}_macro_f1"] = ec["macro_f1"]; r[f"{tag}_detection"] = ec["attack_detection_rate"]; r[f"{tag}_fpr"] = ec["false_positive_rate"]
    det0 = m.predict_proba(Xa).argmax(1) != 0
    r["attack_pool_clean_detection"] = float(det0.mean())
    atts = [("PS-BB medium", lambda: ps_blackbox(m, Xa, names, "medium", queries=40, seed=seed)[0]),
            ("PS-BB high", lambda: ps_blackbox(m, Xa, names, "high", queries=40, seed=seed)[0]),
            ("PS-BB high unseen-dummy(400B)", lambda: ps_blackbox(m, Xa, names, "high", queries=40, seed=seed, dummy_size=400.0)[0]),
            ("PS-BB high flag-capable", lambda: ps_blackbox(m, Xa, names, "high", queries=40, seed=seed, flag_capable=True)[0])]
    if m.differentiable:
        atts.append(("PS-WB high", lambda: ps_whitebox(m, Xa, names, "high")[0]))
    for an, fn in atts:
        ev = m.predict_proba(fn()).argmax(1) != 0
        r[f"{an} robust_detection"] = float(ev.mean())
        r[f"{an} ASR"] = float((~ev & det0).sum() / max(1, det0.sum()))
    r["train_time_s"] = train_time
    t1 = time.time(); m.predict_proba(Xte); r["infer_us_per_flow"] = (time.time() - t1) / len(Xte) * 1e6
    print(ds, backbone, seed, {k_: (round(v, 3) if isinstance(v, float) else v) for k_, v in r.items()}, flush=True)
    pd.DataFrame([r]).to_csv(os.path.join(OUT, f"psat_{ds}_{backbone}_s{seed}.csv"), index=False)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ds", nargs="+", default=["aci", "aseados", "ids2018"])
    ap.add_argument("--backbones", nargs="+", default=["LGBM", "MLP"])
    ap.add_argument("--seeds", nargs="+", type=int, default=[0, 1, 2])
    a = ap.parse_args()
    for s in a.seeds:
        for ds in a.ds:
            for b in a.backbones:
                if os.path.exists(os.path.join(OUT, f"psat_{ds}_{b}_s{s}.csv")):
                    continue
                run(ds, b, s)
