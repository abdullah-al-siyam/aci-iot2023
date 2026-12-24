"""Summarize the monitor-aware attack runs (results/monitor_aware/ma_*.csv) into
results/tables/T_monitor_aware_v22.csv (mean, SD, min, max over seeds per setting) and
results/tables/T_monitor_aware_v22_perseed.csv, and compare PS-BB high with defense_ext / T_defense."""
import glob, os
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, "results")
rows = [pd.read_csv(f) for f in sorted(glob.glob(os.path.join(RES, "monitor_aware", "ma_*.csv")))]
df = pd.concat(rows, ignore_index=True)
cols = ["PS-BB high robust_detection", "PS-BB high quarantined_share", "PS-BB high classifier_only_detection",
        "MA-PS-BB high q40 robust_detection", "MA-PS-BB high q40 quarantined_share", "MA-PS-BB high q40 classifier_only_detection",
        "MA-PS-BB high q200 robust_detection", "MA-PS-BB high q200 quarantined_share", "MA-PS-BB high q200 classifier_only_detection"]
per = df[["dataset", "backbone", "seed", "pool_n"] + cols].sort_values(["dataset", "backbone", "seed"])
os.makedirs(os.path.join(RES, "tables"), exist_ok=True)
per.to_csv(os.path.join(RES, "tables", "T_monitor_aware_v22_perseed.csv"), index=False)
g = per.groupby(["dataset", "backbone"])
out = g[cols].agg(["mean", "std", "min", "max"])
out.columns = [f"{a} {b}" for a, b in out.columns]
out.insert(0, "seeds", g.size())
out.to_csv(os.path.join(RES, "tables", "T_monitor_aware_v22.csv"))
pd.set_option("display.width", 250)
print(per.round(3).to_string(index=False))
print()
print(out[[c for c in out.columns if c.endswith("mean") or c.endswith("min") or c == "seeds"]].round(3).to_string())
