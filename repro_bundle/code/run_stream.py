"""E7: streaming evaluation of adaptation policies under dynamic conditions.

Streams (windows of W flows, base mixture = shuffled temporal-protocol test set):
  S1 network-condition drift : gradual (w4-w9) then sudden (w10+) change in jitter/retransmission/tunnel severity
  S2 adversarial campaign   : from w5 an increasing share of attack flows is replaced by PS-BB(high)
                              evasive versions crafted against the deployed (static) model
  S3 new environment        : binary task, model trained on dataset A, stream gradually switches to dataset B
Policies (equal label budget B per triggered window, except Oracle):
  Static | Random-AL (every window) | Uncertainty-AL (every window) | ARCADE-SCA (severity-gated) | Oracle (all labels)
"""
import os, argparse, time
import numpy as np, pandas as pd
from sklearn.metrics import f1_score
from .common import *
from .data import load, Scaler
from .models import build
from .defense import network_condition, rcat_augment, ConformalMonitor, SeverityPolicy, em_prior_adjust
from .attacks import ps_blackbox

OUT = os.path.join(RESULTS, "stream"); os.makedirs(OUT, exist_ok=True)
W, NWIN, BUDGET = 2000, 16, 0.02
POLICIES = ("Static", "Random-AL", "Uncertainty-AL", "ARCADE-SCA", "ARCADE-SCA (no prior step)", "Oracle")


def make_model(Xtr, ytr, k, seed):
    m = build("LGBM", Scaler().fit(Xtr), k, seed, Xtr.shape[1])
    m.fit(Xtr, ytr); return m


def windows_base(X, y, rng):
    idx = rng.permutation(len(X))
    need = W * NWIN
    idx = np.resize(idx, need)  # (re)sample if test set smaller
    return [idx[i * W:(i + 1) * W] for i in range(NWIN)]


def stream_S1(X, y, F, wins, rng):
    out = []
    for w, idx in enumerate(wins):
        Xw = X[idx]
        if 4 <= w < 10:
            Xw = network_condition(Xw, F, 0.1 * (w - 3), rng, kind="jitter")
        elif w >= 10:
            Xw = network_condition(Xw, F, 1.0, rng, kind="mixed")
        out.append((Xw, y[idx]))
    return out


def stream_S2(X, y, F, C, wins, rng, static_model):
    out = []
    for w, idx in enumerate(wins):
        Xw, yw = X[idx].copy(), y[idx]
        if w >= 5:
            share = min(1.0, 0.25 * (w - 4))
            att = np.where(yw != 0)[0]; pick = rng.choice(att, int(share * len(att)), replace=False)
            if len(pick):
                Xadv, _, _, _ = ps_blackbox(static_model, Xw[pick], [C[c] for c in yw[pick]], "high", queries=24, seed=w)
                Xw[pick] = Xadv
        out.append((Xw, yw))
    return out


def run_policy(policy, base_model, Xtr, ytr, Xva, yva, stream, k, seed, binary=False):
    rng = np.random.default_rng(seed)
    m = base_model; m._features = None
    cm = ConformalMonitor().fit(m, Xva, yva)
    # severity thresholds from clean validation windows
    vw = [Xva[rng.choice(len(Xva), min(W, len(Xva)), replace=False)] for _ in range(20)]
    ref = Xva[rng.choice(len(Xva), min(5000, len(Xva)), replace=False)]
    sp = SeverityPolicy().fit(cm, [cm.credibility(m.predict_proba(v)) for v in vw], vw, ref, Scaler().fit(Xtr))
    prior = np.bincount(ytr, minlength=k) / len(ytr) + 1e-6
    rep = rng.choice(len(Xtr), min(20000, len(Xtr)), replace=False)
    bufX, bufy = [Xtr[rep]], [ytr[rep]]
    rows, labels, retrains = [], 0, 0
    for w, (Xw, yw) in enumerate(stream):
        p = m.predict_proba(Xw); cred = cm.credibility(p); sev = sp.severity(cm, cred, Xw)
        act = "none"
        if policy.startswith("ARCADE-SCA"):
            act = sp.action(sev)
            if policy == "ARCADE-SCA (no prior step)" and act == "prior":
                act = "none"
            if act == "prior":
                p = em_prior_adjust(p, prior)
        pred = p.argmax(1)
        avg = "binary" if binary else "macro"
        rows.append(dict(window=w, policy=policy, severity=sev, action=act,
                         f1=f1_score(yw, pred, average=avg, zero_division=0),
                         detection=float((pred[yw != 0] != 0).mean()) if (yw != 0).any() else np.nan,
                         fpr=float((pred[yw == 0] != 0).mean()) if (yw == 0).any() else np.nan,
                         labels_used=labels))
        # ---- adaptation after the window is scored (labels arrive with delay)
        B = int(BUDGET * len(Xw)); sel = None
        if policy == "Random-AL":
            sel = rng.choice(len(Xw), B, replace=False)
        elif policy == "Uncertainty-AL":
            sel = np.argsort(cred)[:B]
        elif policy.startswith("ARCADE-SCA") and act == "relabel":
            half = B // 2   # uncertainty + random half (avoids sampling bias)
            sel = np.unique(np.concatenate([np.argsort(cred)[:half], rng.choice(len(Xw), B - half, replace=False)]))
        elif policy == "Oracle":
            sel = np.arange(len(Xw))
        if sel is not None and len(sel):
            labels += len(sel)
            bufX.append(Xw[sel]); bufy.append(yw[sel])
            Xb = np.concatenate(bufX); yb = np.concatenate(bufy)
            m = build("LGBM", Scaler().fit(Xb), k, seed, Xb.shape[1])
            m.fit(Xb, yb, sample_weight=None)
            retrains += 1
            cm = ConformalMonitor().fit(m, Xva, yva)  # keep monitor in sync with deployed model
            sp.rebase(cm.credibility(m.predict_proba(Xw)), Xw)
    df = pd.DataFrame(rows); df["retrains"] = retrains; df["total_labels"] = labels
    return df


def run(ds, seed, streams):
    D = load(ds, "temporal"); F = D["features"]; C = D["classes"]; k = len(C)
    (Xtr, ytr, _), (Xva, yva, _), (Xte, yte, _) = D["train"], D["val"], D["test"]
    rng = np.random.default_rng(seed)
    base = make_model(Xtr, ytr, k, seed); base._features = F
    res = []
    wins = windows_base(Xte, yte, rng)
    S = {}
    if "S1" in streams: S["S1 network-condition drift"] = stream_S1(Xte, yte, F, wins, rng)
    if "S2" in streams: S["S2 adversarial campaign"] = stream_S2(Xte, yte, F, C, wins, rng, base)
    for sname, st in S.items():
        for pol in POLICIES:
            t0 = time.time()
            df = run_policy(pol, base, Xtr, ytr, Xva, yva, st, k, seed)
            df["stream"] = sname; df["dataset"] = ds; df["seed"] = seed; df["time_s"] = time.time() - t0
            res.append(df)
            print(ds, seed, sname, pol, f"meanF1={df.f1.mean():.4f} labels={df.total_labels.iloc[0]} retrains={df.retrains.iloc[0]}", flush=True)
    return res


def run_cross(src, dst, seed):
    """S3: binary model on common features, stream drifts from src to dst environment."""
    A, B = load(src, "temporal", binary=True), load(dst, "temporal", binary=True)
    from .mutation import configure
    configure(src)  # any augmentation acts on the source-environment training data
    common = [f for f in A["features"] if f in B["features"]]
    ia = [A["features"].index(f) for f in common]; ib = [B["features"].index(f) for f in common]
    Xtr, ytr = A["train"][0][:, ia], A["train"][1]
    Xva, yva = A["val"][0][:, ia], A["val"][1]
    rng = np.random.default_rng(seed)
    XA, yA = A["test"][0][:, ia], A["test"][1]; XB, yB = B["test"][0][:, ib], B["test"][1]
    stream = []
    for w in range(NWIN):
        frac = 0.0 if w < 4 else min(1.0, (w - 3) / 6)
        nb = int(frac * W); na = W - nb
        ia_ = rng.choice(len(XA), na, replace=False); ib_ = rng.choice(len(XB), nb, replace=False)
        stream.append((np.concatenate([XA[ia_], XB[ib_]]), np.concatenate([yA[ia_], yB[ib_]])))
    base = make_model(Xtr, ytr, 2, seed)
    res = []
    for pol in POLICIES:
        df = run_policy(pol, base, Xtr, ytr, Xva, yva, stream, 2, seed, binary=True)
        df["stream"] = f"S3 new environment ({src}->{dst})"; df["dataset"] = f"{src}->{dst}"; df["seed"] = seed
        res.append(df)
        print(src, dst, seed, pol, f"meanF1={df.f1.mean():.4f} labels={df.total_labels.iloc[0]}", flush=True)
    return res, len(common)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--seeds", nargs="+", type=int, default=[0, 1, 2])
    ap.add_argument("--ds", nargs="+", default=["aseados", "aci"])
    a = ap.parse_args()
    for s in a.seeds:
        out = []
        for ds in a.ds:
            out += run(ds, s, ["S1", "S2"])
        for src, dst in (("aseados", "aci"), ("aci", "aseados")):
            r, nc = run_cross(src, dst, s); out += r
        pd.concat(out).to_csv(os.path.join(OUT, f"stream_s{s}.csv"), index=False)
    save_json({"n_common_features": nc}, os.path.join(OUT, "cross_meta.json"))
