"""Why CSE-CIC-IDS2018 uses a per-day temporal split: a random forest (100 trees, seed 0) trained on the global
per-class temporal split (Benign train = oldest 60% of all three days) vs. the per-day split used in the paper.
Writes results/ids2018_split_check.json."""
import json, os
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score

H = os.path.dirname(os.path.abspath(__file__))
df = pd.read_parquet(os.path.join(H, "data/clean/ids2018_clean.parquet"))
F = json.load(open(os.path.join(H, "results/cleaning_audit_ids2018.json")))["final_features"]
out = {}
for name, f in [("global_temporal", "ids2018_splits_global_temporal.json"), ("per_day_temporal", "ids2018_splits.json")]:
    sp = json.load(open(os.path.join(H, "data/clean", f)))["temporal"]
    tr, te = df.loc[sp["train"]], df.loc[sp["test"]]
    m = RandomForestClassifier(100, n_jobs=1, random_state=0).fit(tr[F], tr.label)
    p = m.predict(te[F]); b = te.label == "Benign"
    out[name] = dict(macro_f1=round(f1_score(te.label, p, average="macro"), 4),
                     benign_recall=round(float((p[b.values] == "Benign").mean()), 4),
                     fpr=round(float((p[b.values] != "Benign").mean()), 4),
                     benign_test_days=sorted(map(str, te.loc[b, "timestamp"].dt.date.unique())))
    print(name, out[name])
json.dump(out, open(os.path.join(H, "results/ids2018_split_check.json"), "w"), indent=1)
