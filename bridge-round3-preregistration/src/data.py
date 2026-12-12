"""Load cleaned data + leakage-free splits; train-only fitted preprocessing."""
import os
import numpy as np, pandas as pd
from .common import *


class Scaler:
    """signed-log1p followed by z-score; statistics fitted on TRAIN only."""
    def fit(self, X):
        Z = np.sign(X) * np.log1p(np.abs(X))
        self.mu = Z.mean(0); self.sd = Z.std(0) + 1e-6
        return self

    def transform(self, X):
        Z = np.sign(X) * np.log1p(np.abs(X))
        return ((Z - self.mu) / self.sd).astype(np.float32)

    def inverse(self, Zs):
        Z = Zs * self.sd + self.mu
        return np.sign(Z) * np.expm1(np.abs(Z))


def load(ds, protocol="temporal", binary=False):
    from .mutation import configure
    configure(ds)  # extractor profile of this dataset for every Mutator built afterwards
    df = pd.read_parquet(os.path.join(DATA_CLEAN, f"{ds}_clean.parquet"))
    sp = load_json(os.path.join(DATA_CLEAN, f"{ds}_splits.json"))[protocol]
    audit = load_json(os.path.join(RESULTS, f"cleaning_audit_{ds}.json"))
    feats = audit["final_features"]
    classes = sorted(df["label"].unique().tolist(), key=lambda c: (c != "Benign", c))  # Benign = 0
    cmap = {c: i for i, c in enumerate(classes)}
    out = {"features": feats, "classes": classes, "df": df}
    hosts = pd.Index(pd.unique(pd.concat([df["src_ip"].astype(str), df["dst_ip"].astype(str)])))
    for part in ("train", "val", "test"):
        d = df.loc[sp[part]].sort_values("timestamp", kind="mergesort")
        X = d[feats].to_numpy(dtype=np.float64)
        y = d["label"].map(cmap).to_numpy()
        if binary:
            y = (y != 0).astype(int)
        out[part] = (X, y, d.index.to_numpy())
        # host ids for graph construction (structure only, never used as features)
        out[part + "_meta"] = {"src": hosts.get_indexer(d["src_ip"].astype(str)),
                               "dst": hosts.get_indexer(d["dst_ip"].astype(str))}
    if binary:
        out["classes"] = ["Benign", "Attack"]
    out["scaler"] = Scaler().fit(out["train"][0])
    return out
