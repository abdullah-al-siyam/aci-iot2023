"""E2-E5: realistic adversarial evaluation and dynamic network conditions on the
seed-0 models of the temporal (realistic) protocol.

E2 attack realism  : FS-PGD (unconstrained) vs problem-space attacks; validity rate
E3 problem-space   : PS-BB (3 budgets, all models), PS-WB (DNN/GNN), PS-TR (MLP surrogate)
E4 network cond.   : jitter / retransmission / tunnel / mixed at 3 severities
E5 combined        : mixed conditions (sev 0.5) + PS-BB medium
"""
import os, sys, pickle, argparse, time
import numpy as np, pandas as pd, torch
from .common import *
from .data import load
from .metrics import evaluate
from .mutation import validity_report, extractor_consistency
from .attacks import fs_pgd, ps_blackbox, ps_whitebox, cost
from .defense import network_condition

MODEL_DIR = os.path.join(ROOT, "models")
OUT = os.path.join(RESULTS, "adv" + ("_v23" if os.environ.get("MUTATOR_VERSION") == "v2.3" else "")); os.makedirs(OUT, exist_ok=True)
N_ATT = 1500


def load_model(ds, name, feats, protocol="temporal"):
    with open(os.path.join(MODEL_DIR, f"{ds}_{protocol}_{name}.pkl"), "rb") as f:
        m = pickle.load(f)
    m._features = feats
    return m


def attack_pool(D, seed=0):
    """Stratified sample of malicious TEST flows (time-ordered for the GNN graph)."""
    X, y, _ = D["test"]; meta = D["test_meta"]
    rng = np.random.default_rng(seed)
    idx = np.where(y != 0)[0]
    per = max(1, N_ATT // len(np.unique(y[idx])))
    sel = np.concatenate([rng.choice(idx[y[idx] == c], min(per, (y[idx] == c).sum()), replace=False) for c in np.unique(y[idx])])
    sel = np.sort(sel)
    return X[sel], y[sel], {k: v[sel] for k, v in meta.items()}


def det_rate(model, X, meta):
    return model.predict_proba(X, meta).argmax(1) != 0


def run(ds, models):
    D = load(ds, "temporal"); F = D["features"]; C = D["classes"]
    Xa, ya, ma = attack_pool(D)
    names = [C[c] for c in ya]
    rows = []
    mlp = load_model(ds, "MLP", F)
    # surrogate examples (crafted once on the MLP)
    Xfs_mlp = fs_pgd(mlp, Xa, ya, eps=0.3)
    vfs, _ = validity_report(Xfs_mlp, F)
    Xtr_ps = {b: ps_whitebox(mlp, Xa, names, b)[0] for b in ("medium", "high")}
    for name in models:
        m = load_model(ds, name, F)
        meta = ma if m.needs_meta else None
        det0 = det_rate(m, Xa, meta)          # only originally-detected flows count
        base = dict(dataset=ds, model=name, n=int(det0.sum()), clean_detection=float(det0.mean()))
        def rec(attack, budget, Xadv, extra=None):
            ev = det_rate(m, Xadv, meta)
            asr = float((~ev & det0).sum() / max(1, det0.sum()))
            v, _ = validity_report(Xadv, F)
            ci, _ = extractor_consistency(Xadv, F, ds)
            r = dict(base, attack=attack, budget=budget, ASR=asr, robust_detection=float((ev & det0).sum() / max(1, det0.sum())),
                     validity=v["valid_rate"], extractor_consistency=ci["consistent_rate"])
            # per-class ASR
            for c in np.unique(ya):
                mk = (ya == c) & det0
                r[f"ASR_{C[c]}"] = float((~ev[mk]).mean()) if mk.any() else np.nan
            if extra: r.update(extra)
            rows.append(r); print(ds, name, attack, budget, f"ASR={asr:.3f} valid={v['valid_rate']:.3f}", flush=True)
        # E2: unconstrained feature-space
        if m.differentiable and not m.needs_meta:
            rec("FS-PGD (white-box, unconstrained)", "eps=0.3", fs_pgd(m, Xa, ya, eps=0.3))
            rec("FS-PGD (white-box, unconstrained)", "eps=0.1", fs_pgd(m, Xa, ya, eps=0.1))
        rec("FS-PGD transfer from MLP (unconstrained)", "eps=0.3", Xfs_mlp)
        # E3: problem space
        for b in ("low", "medium", "high"):
            t0 = time.time()
            Xb, s, kn, q = ps_blackbox(m, Xa, names, b, meta=meta, queries=40)
            rec("PS-BB (black-box, realistic)", b, Xb, dict(mean_queries=float(q[det0].mean()), attack_time_s=time.time() - t0,
                                                           **cost(kn[s & det0] if (s & det0).any() else kn[:1] * 0, Xa[s & det0] if (s & det0).any() else Xa[:1], F)))
        Xf, _, _, _ = ps_blackbox(m, Xa, names, "high", meta=meta, queries=40, flag_capable=True)
        rec("PS-BB flag-capable (black-box)", "high", Xf)
        if m.differentiable:
            for b in ("medium", "high"):
                Xw, s, kn = ps_whitebox(m, Xa, names, b, meta=meta)
                rec("PS-WB (white-box, realistic)", b, Xw)
        for b in ("medium", "high"):
            rec("PS-TR (transfer from MLP, realistic)", b, Xtr_ps[b])
        pd.DataFrame(rows).to_csv(os.path.join(OUT, f"attacks_{ds}.csv"), index=False)
    # E4/E5 network conditions on the full (capped) test set
    rows2 = []
    X, y, _ = D["test"]; meta_all = D["test_meta"]
    rng = np.random.default_rng(0)
    conds = {(k, s): network_condition(X, F, s, np.random.default_rng(1)) if k == "mixed" else None
             for k in ("jitter", "retrans", "tunnel", "mixed") for s in (0.25, 0.5, 1.0)}
    for (k, s) in list(conds):
        if conds[(k, s)] is None:
            conds[(k, s)] = network_condition(X, F, s, np.random.default_rng(1), kind=k)
    for name in models:
        m = load_model(ds, name, F); meta = meta_all if m.needs_meta else None
        r0 = evaluate(y, m.predict_proba(X, meta), C)
        rows2.append(dict(dataset=ds, model=name, condition="none", severity=0.0, macro_f1=r0["macro_f1"],
                          detection=r0["attack_detection_rate"], fpr=r0["false_positive_rate"]))
        for (k, s), Xc in conds.items():
            r = evaluate(y, m.predict_proba(Xc, meta), C)
            rows2.append(dict(dataset=ds, model=name, condition=k, severity=s, macro_f1=r["macro_f1"],
                              detection=r["attack_detection_rate"], fpr=r["false_positive_rate"]))
        # E5 combined: mixed 0.5 conditions on everything + PS-BB medium on the attack pool
        Xc_a = network_condition(Xa, F, 0.5, np.random.default_rng(2))
        det_c = det_rate(m, Xc_a, ma if m.needs_meta else None)
        Xb, s_, _, _ = ps_blackbox(m, Xc_a, names, "medium", meta=ma if m.needs_meta else None, queries=40)
        ev = det_rate(m, Xb, ma if m.needs_meta else None)
        rows2.append(dict(dataset=ds, model=name, condition="mixed+PS-BB(medium)", severity=0.5,
                          detection=float(ev.mean()), detection_before_attack=float(det_c.mean())))
        print(ds, name, "conditions done", flush=True)
        pd.DataFrame(rows2).to_csv(os.path.join(OUT, f"conditions_{ds}.csv"), index=False)
    cfs, _ = extractor_consistency(Xfs_mlp, F, ds); creal, _ = extractor_consistency(Xa, F, ds)
    save_json({"fs_pgd_mlp_validity": vfs, "fs_pgd_mlp_extractor_consistency": cfs,
               "real_attack_pool_extractor_consistency": creal}, os.path.join(OUT, f"validity_{ds}.json"))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--ds", nargs="+", default=["aseados", "aci"])
    ap.add_argument("--models", nargs="+", default=["LR", "RF", "XGB", "LGBM", "MLP", "CNN1D", "FTT", "GNN"])
    a = ap.parse_args()
    for ds in a.ds:
        run(ds, a.models)
