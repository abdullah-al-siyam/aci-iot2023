import glob, os, numpy as np, pandas as pd
from scipy import stats
d = pd.concat([pd.read_csv(f) for f in sorted(glob.glob("results/fair/fair_*.csv"))], ignore_index=True)
os.makedirs("results/tables", exist_ok=True)
d.to_csv("results/tables/T_fair_perseed.csv", index=False)
M = ["clean_macro_f1", "clean_fpr", "quarantine_rate_clean_benign", "PS-BB high robust_detection", "PS-BB high unseen-dummy(400B) robust_detection",
     "PS-BB high flag-capable robust_detection", "PS-WB high robust_detection", "MA-PS-BB high q40 robust_detection", "MA-PS-BB high q200 robust_detection", "cond1.0_macro_f1", "train_time_s"]
g = d.groupby(["dataset", "backbone", "defense", "monitor"])
mean = g[M].mean(); sd = g[M].std(); n = g.size().rename("n_seeds")
summ = mean.round(3).astype(str) + " ± " + sd.round(3).astype(str)
summ = summ.join(n); summ.to_csv("results/tables/T_fair_summary.csv")
mean.join(n).to_csv("results/tables/T_fair_mean.csv")
# paired tests: full ARCADE (M1+M2, monitor on) vs each other defense with monitor on, per attack; pairs = (dataset, backbone, seed)
ref = d[(d.defense == "ARCADE (M1+M2)") & d.monitor]
rows = []
for att in ["PS-BB high robust_detection", "PS-BB high unseen-dummy(400B) robust_detection", "MA-PS-BB high q200 robust_detection", "PS-BB high flag-capable robust_detection"]:
    for other in [x for x in d.defense.unique() if x not in ("ARCADE (M1+M2)",)]:
        for grp, dsl in [("IoT", ["aci", "aseados"]), ("ids2018", ["ids2018"])]:
            a = ref[ref.dataset.isin(dsl)].set_index(["dataset", "backbone", "seed"])[att]
            b = d[(d.defense == other) & d.monitor & d.dataset.isin(dsl)].set_index(["dataset", "backbone", "seed"])[att]
            j = pd.concat([a, b], axis=1, keys=["arcade", "other"]).dropna()
            if len(j) < 3: continue
            diff = j.arcade - j.other
            p = stats.wilcoxon(diff, zero_method="zsplit").pvalue if (diff != 0).any() else 1.0
            rows.append(dict(attack=att, other=other, group=grp, n_pairs=len(j), mean_diff=diff.mean(), arcade_better=int((diff > 0).sum()),
                             other_better=int((diff < 0).sum()), p=p))
T = pd.DataFrame(rows)
if len(T):
    def holm(p):
        p = np.asarray(p, float); o = np.argsort(p); m = len(p); adj = np.empty(m); run = 0.0
        for r, i in enumerate(o):
            run = max(run, min(1.0, (m - r) * p[i])); adj[i] = run
        return adj
    for (att, grp), s in T.groupby(["attack", "group"]):
        T.loc[s.index, "p_holm"] = holm(s.p)
T.round(4).to_csv("results/tables/T_fair_paired.csv", index=False)
print(len(d), "rows;", d.groupby(["dataset","backbone"]).seed.nunique().to_dict())
