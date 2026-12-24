"""Step 1 - integrity check, cleaning, shortcut audit and leakage-free splits.

Usage: python -m src.prep  (from the workspace root)
Every decision is logged with row counts to results/cleaning_audit_<ds>.json.
"""
import os, sys, collections
import numpy as np, pandas as pd
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import f1_score
from .common import *

DATASETS = {
    "aseados": dict(raw=os.path.join(DATA_RAW, "ASEADOS", "ASEADOS_SDN_IoT.csv"),
                    official_rows=457044, ncols=84,
                    label_map={"Dos": "DoS", "Prob": "Probe", "Benign": "Benign", "DDoS": "DDoS", "Bot": "Bot"}),
    "aci": dict(raw=os.path.join(DATA_RAW, "ACI IoT Network Traffic Dataset 2023", "ACI-IoT-2023.csv"),
                official_rows=1231411, ncols=85,
                label_map=None,
                merge_map={"Port Scan": "Recon", "OS Scan": "Recon", "Ping Sweep": "Recon", "Vulnerability Scan": "Recon"}),
    # CIC IoT-DIAD 2024 (AD_Flow-based-features, CICFlowMeter): 24 capture files, labels from the file name
    # (family = Label, sub-attack = Label Fine); files above 200,000 rows randomly sampled to 200,000
    # (data/raw/DIAD/DIAD_selected_manifest.json).
    "diad": dict(raw=os.path.join(DATA_RAW, "DIAD", "DIAD_selected.csv"),
                 official_rows=None, ncols=85, label_map=None),
    # CSE-CIC-IDS2018 (Wed 14, Thu 15, Fri 16 Feb 2018, "TrafficForML" CSVs): no address columns in the release, so
    # Flow ID / Src IP / Src Port / Dst IP are placeholders; Benign randomly sampled to 200,000 rows per day
    # (data/raw/IDS2018/manifest.json). No host structure -> the graph detector is not run on this dataset.
    "ids2018": dict(raw=os.path.join(DATA_RAW, "IDS2018", "CSE-CIC-IDS2018_Wed-Thu-Fri.csv"),
                    official_rows=None, ncols=84, label_map=None, ts_format="%d/%m/%Y %H:%M:%S", split_by_day=True),
}
MIN_CLASS = 100          # classes with fewer unique flows after dedup are excluded (documented)
TRAIN_CAP = 30000        # per-class cap on training rows (CPU budget; documented)
EVAL_CAP = 15000         # per-class cap on val/test rows


def integrity_scan(path, ncols):
    """Return byte offset where the first malformed/non-UTF8 line starts, plus stats."""
    good, bad, first_bad, off = 0, 0, None, 0
    with open(path, "rb") as f:
        for i, line in enumerate(f):
            ok = True
            try:
                s = line.decode("utf-8")
                ok = s.count(",") == ncols - 1
            except UnicodeDecodeError:
                ok = False
            if ok and first_bad is None:
                good += 1
            else:
                bad += 1
                if first_bad is None:
                    first_bad = (i, off)
            off += len(line)
    return dict(total_lines=good + bad, valid_lines_before_corruption=good, invalid_lines=bad,
                first_invalid_line=None if first_bad is None else first_bad[0],
                first_invalid_byte=None if first_bad is None else first_bad[1], file_bytes=off)


def read_valid(path, nbytes):
    import io
    with open(path, "rb") as f:
        buf = f.read(nbytes) if nbytes else f.read()
    return pd.read_csv(io.BytesIO(buf), low_memory=False)


def fix_aci_timestamp(s: pd.Series) -> pd.Series:
    """ACI mixes YYYY-MM-DD and YYYY-DD-MM (Excel locale bug). Experiment ran Oct 30 - Nov 3 2023."""
    valid = {(10, 30), (10, 31), (11, 1), (11, 2), (11, 3)}
    out = pd.Series(pd.NaT, index=s.index, dtype="datetime64[ns]")
    iso = s.str.match(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")
    parts = s[iso].str.extract(r"(\d{4})-(\d{2})-(\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d+)?)")
    a, b = parts[1].astype(int), parts[2].astype(int)
    keep = pd.Series([(x, y) in valid for x, y in zip(a, b)], index=parts.index)
    month = np.where(keep, a, b); day = np.where(keep, b, a)
    fixed = parts[0] + "-" + pd.Series(month, index=parts.index).astype(str).str.zfill(2) + "-" + \
        pd.Series(day, index=parts.index).astype(str).str.zfill(2) + " " + parts[3]
    out[iso] = pd.to_datetime(fixed, errors="coerce")
    # third format present for the Oct-31 benign capture: dd/mm/YYYY hh:mm:ss AM/PM
    out[~iso] = pd.to_datetime(s[~iso], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    n_swapped = int((~keep).sum())
    return out, {"iso_rows": int(iso.sum()), "iso_rows_day_month_swapped": n_swapped,
                 "ddmmyyyy_ampm_rows": int((~iso).sum())}


def shortcut_audit(df, label_col="label"):
    """How well can trivially-spurious metadata alone predict the label?"""
    out = {}
    y = df[label_col].astype(str).to_numpy()
    for name, cols in {"protocol_only": ["protocol"], "dst_port_only": ["dst_port"],
                       "protocol+dst_port": ["protocol", "dst_port"],
                       "timestamp_only(epoch)": ["_epoch"]}.items():
        X = df[cols].apply(pd.to_numeric, errors="coerce").fillna(-1).to_numpy(dtype=float)
        Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, stratify=y, random_state=0)
        clf = DecisionTreeClassifier(max_depth=4, random_state=0).fit(Xtr, ytr)
        out[name] = round(float(f1_score(yte, clf.predict(Xte), average="macro")), 4)
    return out


def per_class_temporal_split(df, seed, by_day=False):
    """Within every class: oldest 60% -> train, next 20% -> val, newest 20% -> test.
    Keeps every class in every split while forbidding 'training on the future'.
    by_day=True (CSE-CIC-IDS2018: Benign spans three capture days, each attack one): the same split within every
    (class, capture day), so every day's Benign traffic is represented in training."""
    idx = {"train": [], "val": [], "test": []}
    keys = ["label", df["timestamp"].dt.date.rename("_day")] if by_day else "label"
    for _, g in df.sort_values("timestamp", kind="mergesort").groupby(keys, sort=False):
        n = len(g); a, b = int(0.6 * n), int(0.8 * n)
        idx["train"] += list(g.index[:a]); idx["val"] += list(g.index[a:b]); idx["test"] += list(g.index[b:])
    return idx


def random_split(df, seed):
    tr, te = train_test_split(df.index, test_size=0.4, stratify=df["label"], random_state=seed)
    va, te = train_test_split(te, test_size=0.5, stratify=df.loc[te, "label"], random_state=seed)
    return {"train": list(tr), "val": list(va), "test": list(te)}


def cap(df, idx, n, seed):
    sub = df.loc[idx]
    parts = [g.sample(min(len(g), n), random_state=seed) for _, g in sub.groupby("label")]
    return list(pd.concat(parts).index)


def prepare(ds):
    cfg = DATASETS[ds]; audit = collections.OrderedDict(dataset=ds)
    scan = integrity_scan(cfg["raw"], cfg["ncols"]); audit["S0_integrity"] = scan
    audit["S0_integrity"]["official_rows"] = cfg["official_rows"]
    audit["S0_integrity"]["valid_rows"] = scan["valid_lines_before_corruption"] - 1
    df = read_valid(cfg["raw"], scan["first_invalid_byte"])
    df = df.convert_dtypes(dtype_backend="numpy_nullable") if False else df
    raw_cols = list(df.columns)
    extra = raw_cols[83:]
    df.columns = CANON + [c.lower().replace(" ", "_") for c in extra]
    audit["S0_integrity"]["rows_loaded"] = len(df)
    audit["S0_raw_label_counts"] = df["label"].value_counts().to_dict()

    # S1 labels
    df["label"] = df["label"].astype(str).str.strip()
    if cfg["label_map"]:
        df["label"] = df["label"].map(cfg["label_map"])
    # S2 timestamps
    if ds == "aci":
        df["timestamp"], info = fix_aci_timestamp(df["timestamp"].astype(str))
        audit["S2_timestamp_fix"] = info
    else:
        fmt = cfg.get("ts_format", "%d/%m/%Y %I:%M:%S %p")
        df["timestamp"] = pd.to_datetime(df["timestamp"], format=fmt, errors="coerce")
        audit["S2_timestamp_fix"] = {"format": fmt}
    audit["S2_timestamp_fix"]["unparseable"] = int(df["timestamp"].isna().sum())
    df = df[df["timestamp"].notna()].copy()
    df["_epoch"] = df["timestamp"].astype("int64") // 10**9
    audit["S2_time_range_per_class"] = {k: [str(v.min()), str(v.max())] for k, v in df.groupby("label")["timestamp"]}
    audit["S2_rows_per_day_class"] = {str(k): v for k, v in
                                      df.groupby([df.timestamp.dt.date.astype(str), "label"]).size().unstack(fill_value=0).to_dict(orient="index").items()}

    feats = CANDIDATE_FEATURES
    for c in feats:
        df[c] = pd.to_numeric(df[c], errors="coerce")
    # S3 inf / nan
    num = df[feats].to_numpy(dtype=float)
    audit["S3_inf_cells"] = int(np.isinf(num).sum()); audit["S3_nan_cells"] = int(np.isnan(num).sum())
    df[feats] = df[feats].replace([np.inf, -np.inf], np.nan)
    bad = df[feats].isna().any(axis=1)
    audit["S3_rows_dropped_nan_inf"] = {"total": int(bad.sum()), "by_class": df.loc[bad, "label"].value_counts().to_dict()}
    df = df[~bad]
    # S4 physically impossible negatives (init_win -1 is a legal 'absent' sentinel -> kept)
    neg_cols = [c for c in feats if c not in ("init_fwd_win", "init_bwd_win")]
    negmask = (df[neg_cols] < 0).any(axis=1)
    audit["S4_rows_dropped_negative_values"] = {"total": int(negmask.sum()),
        "cols": {c: int((df[c] < 0).sum()) for c in neg_cols if (df[c] < 0).any()},
        "by_class": df.loc[negmask, "label"].value_counts().to_dict()}
    df = df[~negmask]
    # S4b physically-impossible timing values = absolute timestamps leaking into flow features
    # (CICFlowMeter bug found in ACI-IoT-2023: Idle Max == flow start time in microseconds).
    # Any timing feature with values > 1e12 us (~11.6 days, longer than any capture) is removed.
    from .common import TIMING
    leak = [c for c in feats if c in TIMING + ["bwd_iat_tot", "bwd_iat_mean", "bwd_iat_std", "bwd_iat_max", "bwd_iat_min"]
            and (df[c] > 1e12).mean() > 0.001]
    from scipy.stats import spearmanr
    audit["S4b_timestamp_leak_features_removed"] = {c: {"share_rows_gt_1e12us": round(float((df[c] > 1e12).mean()), 4),
        "spearman_with_flow_start_time": round(float(spearmanr(df[c].sample(100000, random_state=0) if len(df) > 100000 else df[c],
                                                                  df["_epoch"].sample(100000, random_state=0) if len(df) > 100000 else df["_epoch"]).correlation), 4)}
        for c in leak}
    feats = [c for c in feats if c not in leak]
    # S4c label-ambiguity analysis on the leak-free feature space (fine-grained labels)
    k0 = pd.util.hash_pandas_object(df[feats], index=False).values
    lab_sets = pd.Series(df["label"].values).groupby(k0).agg(lambda s: tuple(sorted(set(s))))
    amb = pd.Series(k0).map(lab_sets)
    amb_rows = amb[amb.map(len) > 1]
    audit["S4c_label_ambiguity_fine_grained"] = {"rows_in_ambiguous_vectors": int(len(amb_rows)),
        "top_label_sets": {" | ".join(k): int(v) for k, v in amb_rows.value_counts().head(10).items()}}
    if cfg.get("merge_map"):
        df["label_fine"] = df["label"]
        df["label"] = df["label"].map(lambda c: cfg["merge_map"].get(c, c))
        audit["S4c_label_merge"] = {"map": cfg["merge_map"], "reason": "fine-grained subtypes share identical flow-feature vectors "
                                   "once the timestamp leak is removed (not identifiable from flow features)"}
    # S5 shortcut audit on metadata (before they are removed)
    audit["S5_shortcut_audit_macroF1_depth4_tree"] = shortcut_audit(df)
    audit["S5_protocol_by_class"] = {str(k): v for k, v in df.groupby("label")["protocol"].value_counts().unstack(fill_value=0).to_dict(orient="index").items()}
    audit["S5_dstport0_share_by_class"] = df.groupby("label")["dst_port"].apply(lambda s: round(float((s == 0).mean()), 4)).to_dict()
    # S6 duplicates & label conflicts on the model-input feature space
    df = df.sort_values("timestamp", kind="mergesort")
    key = pd.util.hash_pandas_object(df[feats], index=False)
    df["_key"] = key.values
    nlab = df.groupby("_key")["label"].nunique()
    conflict_keys = set(nlab[nlab > 1].index)
    conf = df["_key"].isin(conflict_keys)
    audit["S6_conflicting_label_rows_dropped"] = {"rows": int(conf.sum()), "unique_vectors": len(conflict_keys),
                                                   "by_class": df.loc[conf, "label"].value_counts().to_dict()}
    df = df[~conf]
    dup = df.duplicated(subset=["_key"], keep="first")
    audit["S6_duplicate_rows_dropped"] = {"rows": int(dup.sum()), "by_class": df.loc[dup, "label"].value_counts().to_dict()}
    df = df[~dup]
    # S7 rare classes
    vc = df["label"].value_counts()
    rare = vc[vc < MIN_CLASS].index.tolist()
    audit["S7_rare_classes_excluded"] = {r: int(vc[r]) for r in rare}
    df = df[~df["label"].isin(rare)]
    # S8 constant features (on the whole cleaned set: constant everywhere => constant in train)
    const = [c for c in feats if df[c].nunique() <= 1]
    audit["S8_constant_features_removed"] = const
    final_feats = [c for c in feats if c not in const]
    audit["final_feature_count"] = len(final_feats); audit["final_features"] = final_feats
    audit["final_label_counts"] = df["label"].value_counts().to_dict()
    audit["final_rows"] = len(df)
    df = df.reset_index(drop=True)
    keep_cols = final_feats + (["label_fine"] if "label_fine" in df.columns else []) + ["label", "timestamp", "_epoch", "src_ip", "dst_ip", "src_port", "dst_port", "protocol"]
    if "connection_type" in df.columns:
        keep_cols.append("connection_type")
    df[keep_cols].to_parquet(os.path.join(DATA_CLEAN, f"{ds}_clean.parquet"))
    # S9 splits (indices) - created AFTER dedup so no duplicate straddles train/test
    splits = {}
    for proto, fn in [("random", random_split), ("temporal", per_class_temporal_split)]:
        sp = fn(df, 0, by_day=True) if (proto == "temporal" and cfg.get("split_by_day")) else fn(df, 0)
        splits[proto] = {"train": cap(df, sp["train"], TRAIN_CAP, 0),
                         "val": cap(df, sp["val"], EVAL_CAP, 0),
                         "test": cap(df, sp["test"], EVAL_CAP, 0)}
        audit[f"S9_split_{proto}"] = {k: df.loc[v, "label"].value_counts().to_dict() for k, v in splits[proto].items()}
    save_json(splits, os.path.join(DATA_CLEAN, f"{ds}_splits.json"))
    save_json(audit, os.path.join(RESULTS, f"cleaning_audit_{ds}.json"))
    print(ds, "final rows", len(df), "features", len(final_feats))
    print(pd.Series(audit["final_label_counts"]))
    return audit


if __name__ == "__main__":
    for ds in (sys.argv[1:] or ["aseados", "aci"]):
        prepare(ds)
