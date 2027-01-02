"""E0: how much of the 'near-perfect' accuracy reported on these datasets is an
artefact of the evaluation protocol? Progressive protocol ablation with LightGBM.

 L1 naive         : all numeric columns incl. ports, protocol and the timestamp-leaking Idle features; no dedup; random split
 L2 +dedup        : exact duplicates removed before the split
 L3 +no ids/ports : ports/protocol removed; dedup + label-conflict removal on that space
 L4 +no time leak : timestamp-leaking features removed (= our final behavioural feature set)
 L5 +temporal     : per-class temporal split (our primary protocol)
(ACI uses the merged 8-class scheme everywhere for comparability; one extra
 row reports L1 with the original 11 fine-grained labels.)
"""
import os, sys
import numpy as np, pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import f1_score, accuracy_score
from .common import *
from .prep import DATASETS, integrity_scan, read_valid, fix_aci_timestamp
from .data import Scaler
from .models import build

CAP = 30000


def base_frame(ds):
    cfg = DATASETS[ds]
    df = read_valid(cfg["raw"], None)
    df.columns = CANON + [c.lower().replace(" ", "_") for c in df.columns[83:]]
    df["label"] = df["label"].astype(str).str.strip()
    if cfg["label_map"]: df["label"] = df["label"].map(cfg["label_map"])
    if ds == "aci":
        df["timestamp"] = fix_aci_timestamp(df["timestamp"].astype(str))[0]
        df = df[df["label"] != "ARP Spoofing"]
        df["label_fine"] = df["label"]
        df["label"] = df["label"].map(lambda c: cfg["merge_map"].get(c, c))
    else:
        df["timestamp"] = pd.to_datetime(df["timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    feats = CANDIDATE_FEATURES + ["src_port", "dst_port", "protocol"]
    for c in feats: df[c] = pd.to_numeric(df[c], errors="coerce")
    df[feats] = df[feats].replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=feats + ["timestamp"])
    return df.reset_index(drop=True)


def capped(idx, y, rng):
    s = pd.Series(idx, index=idx)
    out = []
    for c in np.unique(y[idx]):
        ii = idx[y[idx] == c]; out.append(rng.choice(ii, min(len(ii), CAP), replace=False))
    return np.concatenate(out)


def evaluate_setting(df, feats, split, seed):
    rng = np.random.default_rng(seed)
    classes = sorted(df["label"].unique(), key=lambda c: (c != "Benign", c)); cmap = {c: i for i, c in enumerate(classes)}
    y = df["label"].map(cmap).to_numpy(); X = df[feats].to_numpy(float)
    if split == "random":
        tr, te = train_test_split(np.arange(len(df)), test_size=0.2, stratify=y, random_state=seed)
    else:
        tr, te = [], []
        for c in np.unique(y):
            ii = np.where(y == c)[0]; ii = ii[np.argsort(df["timestamp"].values[ii], kind="mergesort")]
            a = int(0.8 * len(ii)); tr.append(ii[:a]); te.append(ii[a:])
        tr, te = np.concatenate(tr), np.concatenate(te)
    tr, te = capped(tr, y, rng), capped(te, y, rng)
    m = build("LGBM", Scaler().fit(X[tr]), len(classes), seed, len(feats)); m.fit(X[tr], y[tr])
    p = m.predict_proba(X[te]).argmax(1)
    yb, pb = y[te] != 0, p != 0
    return dict(macro_f1=f1_score(y[te], p, average="macro"), accuracy=accuracy_score(y[te], p),
                detection=float(pb[yb].mean()), fpr=float(pb[~yb].mean()))


def run(ds, seeds=(0, 1, 2)):
    df = base_frame(ds)
    all_f = CANDIDATE_FEATURES + ["src_port", "dst_port", "protocol"]
    beh = load_json(os.path.join(RESULTS, f"cleaning_audit_{ds}.json"))["final_features"]
    leak = list(load_json(os.path.join(RESULTS, f"cleaning_audit_{ds}.json")).get("S4b_timestamp_leak_features_removed", {}).keys())
    def clean_on(d, f):
        k = pd.util.hash_pandas_object(d[f], index=False).values; d = d.assign(_k=k)
        nl = d.groupby("_k")["label"].nunique(); return d[~d["_k"].isin(nl[nl > 1].index)].drop_duplicates("_k")
    d2 = df.drop_duplicates(subset=all_f + ["label"])
    beh_leak = beh + [c for c in leak if c not in beh]
    d3 = clean_on(df, beh_leak); d4 = clean_on(df, beh)
    settings = [("L1 naive (ports+protocol+time-leak, no dedup, random)", df, all_f, "random"),
                ("L2 + deduplication", d2, all_f, "random"),
                ("L3 + remove ports/protocol", d3, beh_leak, "random"),
                ("L4 + remove timestamp-leak features", d4, beh, "random"),
                ("L5 + per-class temporal split (ours)", d4, beh, "temporal")]
    if ds == "aci":
        settings.insert(0, ("L0 naive, original 11 fine-grained labels", df.assign(label=df["label_fine"]), all_f, "random"))
    rows = []
    for name, d, f, sp in settings:
        for s in seeds:
            r = evaluate_setting(d, f, sp, s); r.update(dataset=ds, setting=name, seed=s, n_rows=len(d), n_features=len(f)); rows.append(r)
            print(ds, name, s, {k: round(v, 4) for k, v in r.items() if isinstance(v, float)}, flush=True)
    return rows


if __name__ == "__main__":
    rows = []
    for ds in (sys.argv[1:] or ["aseados", "aci"]):
        rows += run(ds)
    pd.DataFrame(rows).to_csv(os.path.join(RESULTS, "leakage_ablation.csv"), index=False)
