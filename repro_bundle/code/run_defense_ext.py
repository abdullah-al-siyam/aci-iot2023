"""E6-ext (review 3): same protocol as run_defense.py, plus per-family robust detection, XGB/RF backbones, no pickles.
E6: ARCADE-NIDS vs. defence baselines (temporal protocol, 3 seeds, 2 backbones).

All attacks are ADAPTIVE: they are run against the defended model itself
(Tramer et al., NeurIPS 2020 guidance), never only against the undefended one.
"""
import os, argparse, time, pickle
import numpy as np, pandas as pd, torch, torch.nn.functional as F
from sklearn.metrics import f1_score
from .common import *
from .data import load, Scaler
from .models import build
from .metrics import evaluate
from .attacks import ps_blackbox, ps_whitebox, fs_pgd
from .defense import rcat_augment, network_condition, invariant_features, FusedDetector, ConformalMonitor
from .run_adv import attack_pool

OUT = os.path.join(RESULTS, "defense_ext"); os.makedirs(OUT, exist_ok=True)
EPS_Q = 0.02   # analyst budget: 2% of validation flows would be quarantined (threshold set on validation)


class FusedTorch:
    """Differentiable fusion for DNN backbones (so PS-WB can attack the whole defence)."""
    needs_meta = False; differentiable = True

    def __init__(self, full, inv, inv_idx, w):
        self.full, self.inv, self.inv_idx, self.w = full, inv, torch.tensor(inv_idx), w
        self.net = full.net; self.pre = full.pre

    def logits_raw(self, x):
        self.inv.net.eval()
        p = self.w * F.softmax(self.full.logits_raw(x), 1) + (1 - self.w) * F.softmax(self.inv.logits_raw(x[:, self.inv_idx]), 1)
        return torch.log(p + 1e-9)

    @torch.no_grad()
    def predict_proba(self, X, meta=None):
        self.full.net.eval(); self.inv.net.eval()
        out = []
        for i in range(0, len(X), 4096):
            out.append(torch.exp(self.logits_raw(torch.tensor(X[i:i + 4096], dtype=torch.float32))).numpy())
        return np.concatenate(out)


def gauss_aug(X, y, rng, frac=0.5, sigma=0.1):
    pick = rng.choice(len(X), int(frac * len(X)), replace=False)
    Xn = X[pick] * np.exp(rng.normal(0, sigma, X[pick].shape))
    return np.concatenate([X, Xn]), np.concatenate([y, y[pick]])


def pgd_hook(eps=0.1, steps=3):
    """Madry-style feature-space adversarial training hook (scaled space)."""
    def hook(xb, yb, model):
        model.net.eval()
        z0 = model.pre(xb).detach(); z = z0.clone()
        for _ in range(steps):
            z.requires_grad_(True)
            loss = F.cross_entropy(model.net(z), yb)
            g, = torch.autograd.grad(loss, z)
            z = torch.max(torch.min((z + eps / 2 * g.sign()).detach(), z0 + eps), z0 - eps)
        Z = z * model.pre.sd + model.pre.mu
        xadv = torch.sign(Z) * torch.expm1(torch.abs(Z))
        half = len(xb) // 2
        return torch.cat([xb[:half], xadv[half:]])
    return hook


def fit_backbone(name, X, y, Xv, yv, scaler, k, seed, d, hook=None):
    m = build(name, scaler, k, seed, d)
    if name == "MLP":
        m.fit(X, y, Xv, yv, extra=hook)
    else:
        m.fit(X, y, Xv, yv)
    return m


def run(ds, backbone, seed):
    D = load(ds, "temporal"); Fe = D["features"]; C = D["classes"]; k = len(C); d = len(Fe)
    (Xtr, ytr, _), (Xva, yva, _), (Xte, yte, _) = D["train"], D["val"], D["test"]
    rng = np.random.default_rng(seed); seed_everything(seed)
    Xa, ya, _ = attack_pool(D, seed=seed); names = [C[c] for c in ya]
    sc = D["scaler"]
    variants = {}
    t0 = time.time()
    variants["Standard"] = fit_backbone(backbone, Xtr, ytr, Xva, yva, sc, k, seed, d)
    Xg, yg = gauss_aug(Xtr, ytr, rng)
    variants["Gaussian-noise aug."] = fit_backbone(backbone, Xg, yg, Xva, yva, sc, k, seed, d)
    if backbone == "MLP":
        variants["FS-AT (PGD adv. training)"] = fit_backbone(backbone, Xtr, ytr, Xva, yva, sc, k, seed, d, hook=pgd_hook())
    else:  # trees: augment with FS-PGD examples transferred from a standard MLP
        sur = fit_backbone("MLP", Xtr, ytr, Xva, yva, sc, k, seed, d)
        att = np.where(ytr != 0)[0]; pick = rng.choice(att, len(att) // 2, replace=False)
        Xf = fs_pgd(sur, Xtr[pick], ytr[pick], eps=0.1)
        variants["FS-AT (PGD adv. training)"] = fit_backbone(backbone, np.concatenate([Xtr, Xf]), np.concatenate([ytr, ytr[pick]]), Xva, yva, sc, k, seed, d)
    Xr, yr = rcat_augment(Xtr, ytr, C, Fe, rng)
    rc = fit_backbone(backbone, Xr, yr, Xva, yva, sc, k, seed, d)
    variants["ARCADE-M1 (RCAT)"] = rc
    Xvm, yvm = rcat_augment(Xva, yva, C, Fe, np.random.default_rng(100 + seed), adv_frac=1.0, cond_frac=0.0)
    Xvm, yvm = Xvm[len(Xva):], yvm[len(Xva):]

    def arcade_m2(rc_, Xr_, yr_, Xvm_, inv_idx):
        # M2 invariant view; fusion weight on validation: clean macro-F1 + detection on mutated validation attacks
        sc_inv = Scaler().fit(Xr_[:, inv_idx])
        inv_ = build(backbone, sc_inv, k, seed, len(inv_idx))
        inv_.fit(Xr_[:, inv_idx], yr_, Xva[:, inv_idx], yva) if backbone == "MLP" else inv_.fit(Xr_[:, inv_idx], yr_)
        bw, bs = 1.0, -1
        for w in (0.5, 0.6, 0.7, 0.8, 0.9, 1.0):
            fd = FusedDetector(rc_, inv_, inv_idx, w)
            s_ = f1_score(yva, fd.predict_proba(Xva).argmax(1), average="macro") + (fd.predict_proba(Xvm_).argmax(1) != 0).mean()
            if s_ > bs: bw, bs = w, s_
        fz = FusedTorch(rc_, inv_, inv_idx, bw) if backbone == "MLP" else FusedDetector(rc_, inv_, inv_idx, bw)
        return fz, inv_, bw

    inv_f = invariant_features(Fe, Xtr); inv_idx = [Fe.index(f) for f in inv_f]
    fused, inv, best_w = arcade_m2(rc, Xr, yr, Xvm, inv_idx)
    variants["ARCADE-M1+M2 (RCAT+IVE)"] = fused
    cm = ConformalMonitor().fit(fused, Xva, yva)
    full = [("ARCADE (M1+M2+M3, full)", fused, cm, best_w)]
    inv_s = invariant_features(Fe, Xtr, strict=True)
    if len(inv_s) < len(inv_f):
        # flag-capable threat model reaches more features (ACI): every ARCADE component is re-derived
        # from it - flag-aware RCAT, strict invariant view, fusion weight on flag-aware mutated validation
        idx_s = [Fe.index(f) for f in inv_s]
        Xr_s, yr_s = rcat_augment(Xtr, ytr, C, Fe, np.random.default_rng(seed + 50), flag_capable=True)
        rc_s = fit_backbone(backbone, Xr_s, yr_s, Xva, yva, sc, k, seed, d)
        Xvm_s, _ = rcat_augment(Xva, yva, C, Fe, np.random.default_rng(200 + seed), adv_frac=1.0, cond_frac=0.0, flag_capable=True)
        Xvm_s = Xvm_s[len(Xva):]
        fused_s, _, w_s = arcade_m2(rc_s, Xr_s, yr_s, Xvm_s, idx_s)
        full.append(("ARCADE-strict (flag-aware M1+M2+M3)", fused_s, ConformalMonitor().fit(fused_s, Xva, yva), w_s))
    train_time = time.time() - t0
    rows = []
    Xc05 = network_condition(Xte, Fe, 0.5, np.random.default_rng(7)); Xc10 = network_condition(Xte, Fe, 1.0, np.random.default_rng(7))
    for vname, m, cm_v, w_v in [(n_, m_, None, best_w if "M2" in n_ else np.nan) for n_, m_ in variants.items()] + full:
        m._features = Fe
        use_cm = cm_v is not None; cm = cm_v
        r = dict(dataset=ds, backbone=backbone, seed=seed, variant=vname, fusion_w=w_v, n_invariant_features=len(inv_f) if "M2" in vname and "strict" not in vname else (len(inv_s) if "strict" in vname else np.nan),
                 n_features=d)
        p = m.predict_proba(Xte); e = evaluate(yte, p, C)
        r.update(clean_macro_f1=e["macro_f1"], clean_detection=e["attack_detection_rate"], clean_fpr=e["false_positive_rate"])
        if use_cm:
            q = cm.quarantine(p)
            r["quarantine_rate_clean"] = float(q.mean())
            r["quarantine_rate_clean_benign"] = float(q[yte == 0].mean())
            pred = p.argmax(1)
            # flows quarantined are reviewed -> counted as alerts; benign quarantined = analyst cost
            r["clean_detection"] = float(((pred != 0) | q)[yte != 0].mean())
            r["clean_fpr_incl_quarantine"] = float(((pred != 0) | q)[yte == 0].mean())
        for tag, Xc in (("cond0.5", Xc05), ("cond1.0", Xc10)):
            ec = evaluate(yte, m.predict_proba(Xc), C)
            r[f"{tag}_macro_f1"] = ec["macro_f1"]; r[f"{tag}_detection"] = ec["attack_detection_rate"]; r[f"{tag}_fpr"] = ec["false_positive_rate"]
        det0 = m.predict_proba(Xa).argmax(1) != 0
        if use_cm:
            det0 = det0 | cm.quarantine(m.predict_proba(Xa))
        r["attack_pool_clean_detection"] = float(det0.mean())
        for c_ in np.unique(ya):
            r[f"pool_n [{C[c_]}]"] = int((ya == c_).sum())
            r[f"pool_clean_detection [{C[c_]}]"] = float(det0[ya == c_].mean())
        atts = [("PS-BB medium", lambda: ps_blackbox(m, Xa, names, "medium", queries=40, seed=seed)[0]),
                ("PS-BB high", lambda: ps_blackbox(m, Xa, names, "high", queries=40, seed=seed)[0]),
                ("PS-BB high unseen-dummy(400B)", lambda: ps_blackbox(m, Xa, names, "high", queries=40, seed=seed, dummy_size=400.0)[0]),
                ("PS-BB high flag-capable", lambda: ps_blackbox(m, Xa, names, "high", queries=40, seed=seed, flag_capable=True)[0])]
        if m.differentiable:
            atts.append(("PS-WB high", lambda: ps_whitebox(m, Xa, names, "high")[0]))
        for an, fn in atts:
            Xadv = fn(); pa = m.predict_proba(Xadv); ev = pa.argmax(1) != 0
            if use_cm:
                ev = ev | cm.quarantine(pa)
            # robust detection over ALL attack-pool flows (undetected-at-start count as missed)
            r[f"{an} robust_detection"] = float(ev.mean())
            r[f"{an} ASR"] = float((~ev & det0).sum() / max(1, det0.sum()))
            for c_ in np.unique(ya):   # per-family logging (review 3): lets any family be excluded post hoc
                r[f"{an} robust_detection [{C[c_]}]"] = float(ev[ya == c_].mean())
        r["train_time_s"] = train_time
        t1 = time.time(); m.predict_proba(Xte); r["infer_us_per_flow"] = (time.time() - t1) / len(Xte) * 1e6
        rows.append(r)
        print(ds, backbone, seed, vname, {k_: round(v, 3) for k_, v in r.items() if isinstance(v, float)}, flush=True)
    fn = os.path.join(OUT, f"defense_{ds}_{backbone}_s{seed}.csv")
    pd.DataFrame(rows).to_csv(fn, index=False)
    pass

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ds", nargs="+", default=["aseados", "aci"])
    ap.add_argument("--backbones", nargs="+", default=["LGBM", "MLP"])
    ap.add_argument("--seeds", nargs="+", type=int, default=[0, 1, 2])
    a = ap.parse_args()
    for s in a.seeds:
        for ds in a.ds:
            for b in a.backbones:
                if os.path.exists(os.path.join(OUT, f"defense_{ds}_{b}_s{s}.csv")):
                    continue
                run(ds, b, s)
