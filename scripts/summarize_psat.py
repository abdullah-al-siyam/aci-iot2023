"""PS-AT baseline vs full ARCADE. PS-AT from results/psat; full ARCADE per seed from results/roc_perclass (PS-BB high,
same seeds, attack pool and attack code) and, for the other metrics, Table 8 means (T_defense.csv of the v2.2 rerun for
ACI/ASEADOS; results/defense for CSE-CIC-IDS2018). Writes results/tables/T_psat.csv and T_psat_paired.csv."""
import glob, os
import numpy as np, pandas as pd
from scipy.stats import wilcoxon
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
ps = pd.concat([pd.read_csv(f) for f in glob.glob(os.path.join(R, "psat", "psat_*.csv"))], ignore_index=True)
cols = ["clean_macro_f1", "clean_fpr", "cond1.0_macro_f1", "PS-BB medium robust_detection", "PS-BB high robust_detection",
        "PS-BB high unseen-dummy(400B) robust_detection", "PS-WB high robust_detection", "PS-BB high flag-capable robust_detection", "train_time_s"]
g = ps.groupby(["dataset", "backbone"])
t = g[cols].mean().round(3).join(g["PS-BB high robust_detection"].std().round(3).rename("PS-BB high SD")).join(g.size().rename("seeds"))
t.to_csv(os.path.join(R, "tables", "T_psat.csv")); pd.set_option("display.width", 250); print(t.to_string())
pc = pd.concat([pd.read_csv(f) for f in glob.glob(os.path.join(R, "roc_perclass", "pc_*.csv"))], ignore_index=True)
m = ps.merge(pc[["dataset", "backbone", "seed", "ARCADE PS-BB high robust_detection"]], on=["dataset", "backbone", "seed"])
m["diff"] = m["ARCADE PS-BB high robust_detection"] - m["PS-BB high robust_detection"]
m[["dataset", "backbone", "seed", "PS-BB high robust_detection", "ARCADE PS-BB high robust_detection", "diff"]].to_csv(os.path.join(R, "tables", "T_psat_paired.csv"), index=False)
print(m.groupby(["dataset", "backbone"])["diff"].agg(["mean", "min", "max", "size"]).round(3))
for name, s in [("IoT (aci+aseados)", m[m.dataset != "ids2018"]), ("ids2018", m[m.dataset == "ids2018"]), ("all", m)]:
    w = wilcoxon(s["diff"]) if (s["diff"] != 0).any() else None
    print(name, "n", len(s), "ARCADE higher in", int((s["diff"] > 0).sum()), "lower in", int((s["diff"] < 0).sum()),
          "mean diff", round(s["diff"].mean(), 3), "Wilcoxon p", None if w is None else round(w.pvalue, 4))
