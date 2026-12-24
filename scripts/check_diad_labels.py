"""Why CIC IoT-DIAD 2024 was not used: with file-level labels (attack captures contain background traffic) a random
forest (100 trees, seed 0) cannot separate the classes. Writes results/diad_label_check.json."""
import json, os
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score
from sklearn.model_selection import train_test_split

H = os.path.dirname(os.path.abspath(__file__))
d = pd.read_parquet(os.path.join(H, "data/clean/diad_clean.parquet"))
F = json.load(open(os.path.join(H, "results/cleaning_audit_diad.json")))["final_features"]
cap = lambda s, n: pd.concat([g.sample(min(len(g), n), random_state=0) for _, g in s.groupby("label")])
out = {}
sp = json.load(open(os.path.join(H, "data/clean/diad_splits.json")))["temporal"]
for name, (tr, te) in {"temporal": (d.loc[sp["train"]], d.loc[sp["test"]]),
                       "random": tuple(cap(d.loc[i], n) for i, n in zip(train_test_split(d.index, test_size=0.2, stratify=d.label, random_state=0), (30000, 15000)))}.items():
    m = RandomForestClassifier(100, n_jobs=1, random_state=0).fit(tr[F], tr.label); p = m.predict(te[F]); b = (te.label == "Benign").values
    out[name] = dict(macro_f1=round(f1_score(te.label, p, average="macro"), 4), fpr=round(float((p[b] != "Benign").mean()), 4))
    print(name, out[name])
pair = lambda x: np.where(x.src_ip < x.dst_ip, x.src_ip + "|" + x.dst_ip, x.dst_ip + "|" + x.src_ip)
bp = set(pair(d[d.label == "Benign"])); att = d.label != "Benign"
out["attack_rows_with_ip_pair_seen_in_benign_captures"] = round(float(np.isin(pair(d[att]), list(bp)).mean()), 4)
print(out)
json.dump(out, open(os.path.join(H, "results/diad_label_check.json"), "w"), indent=1)
