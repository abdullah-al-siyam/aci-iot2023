"""Experiment E1 - clean benchmark: 8 models x 2 datasets x 2 split protocols x seeds.
Saves metrics (json) and the seed-0 models (for the adversarial / drift experiments)."""
import os, sys, time, pickle, argparse
import numpy as np, torch
from .common import *
from .data import load
from .models import build, ALL_MODELS
from .metrics import evaluate

MODEL_DIR = os.path.join(ROOT, "models"); os.makedirs(MODEL_DIR, exist_ok=True)


def run(ds, protocol, model_names, seeds):
    D = load(ds, protocol)
    (Xtr, ytr, _), (Xva, yva, _), (Xte, yte, _) = D["train"], D["val"], D["test"]
    k, d = len(D["classes"]), Xtr.shape[1]
    for name in model_names:
        for seed in seeds:
            fn = os.path.join(RESULTS, "clean", f"{ds}_{protocol}_{name}_s{seed}.json")
            if os.path.exists(fn):
                continue
            if name == "FTT" and protocol == "random" and seed > 0:
                continue  # CPU budget: FT-Transformer gets 3 seeds on the primary (temporal) protocol only
            seed_everything(seed)
            m = build(name, D["scaler"], k, seed, d)
            t0 = time.time()
            if name == "GNN":
                m.fit(Xtr, ytr, Xva, yva, meta=D["train_meta"], meta_v=D["val_meta"])
            else:
                m.fit(Xtr, ytr, Xva, yva)
            ttrain = time.time() - t0
            t0 = time.time()
            p = m.predict_proba(Xte, D["test_meta"])
            tinf = (time.time() - t0) / len(Xte) * 1e6
            r = evaluate(yte, p, D["classes"])
            r.update(dataset=ds, protocol=protocol, model=name, seed=seed, train_time_s=ttrain,
                     infer_us_per_flow=tinf, n_train=len(Xtr), n_test=len(Xte), classes=D["classes"])
            os.makedirs(os.path.dirname(fn), exist_ok=True); save_json(r, fn)
            print(f"{ds:8s} {protocol:8s} {name:6s} s{seed} macroF1={r['macro_f1']:.4f} acc={r['accuracy']:.4f} "
                  f"DR={r['attack_detection_rate']:.4f} FPR={r['false_positive_rate']:.4f} t={ttrain:.0f}s", flush=True)
            if seed == 0:
                path = os.path.join(MODEL_DIR, f"{ds}_{protocol}_{name}.pkl")
                with open(path, "wb") as f:
                    pickle.dump(m, f)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ds", nargs="+", default=["aseados", "aci"])
    ap.add_argument("--protocol", nargs="+", default=["temporal", "random"])
    ap.add_argument("--models", nargs="+", default=ALL_MODELS)
    ap.add_argument("--seeds", nargs="+", type=int, default=[0, 1, 2])
    a = ap.parse_args()
    for ds in a.ds:
        for pr in a.protocol:
            run(ds, pr, a.models, a.seeds)
