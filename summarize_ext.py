import glob, pandas as pd, numpy as np, json, sys
fs = sorted(glob.glob("results/defense_ext/defense_*.csv"))
d = pd.concat([pd.read_csv(f) for f in fs], ignore_index=True)
FULL = [v for v in d.variant.unique() if "full" in v][0]
BASE = ["Standard", "Gaussian-noise aug.", "FS-AT (PGD adv. training)"]
m = "PS-BB high robust_detection"
out = {}
rows = []
for (ds, bb), g in d.groupby(["dataset", "backbone"]):
    piv = g.pivot_table(index="seed", columns="variant", values=m)
    full = piv[FULL]; best = piv[[b for b in BASE if b in piv]].max(axis=1)
    q = g[g.variant == FULL]
    rows.append(dict(dataset=ds, backbone=bb, n_seeds=len(piv), full_mean=round(full.mean(), 3), full_sd=round(full.std(ddof=1), 3) if len(full) > 1 else np.nan,
                     m12_mean=round(piv["ARCADE-M1+M2 (RCAT+IVE)"].mean(), 3),
                     base_min=round(piv[[b for b in BASE if b in piv]].mean().min(), 3), base_max=round(piv[[b for b in BASE if b in piv]].mean().max(), 3),
                     runs_full_gt_best=int((full > best).sum()), min_margin=round((full - best).min(), 3),
                     clean_f1_full=round(q.clean_macro_f1.mean(), 3), clean_fpr_full=round(q.clean_fpr.mean(), 3),
                     q_benign=round(q.quarantine_rate_clean_benign.mean(), 3) if "quarantine_rate_clean_benign" in q else np.nan,
                     fpr_incl_q=round(q.clean_fpr_incl_quarantine.mean(), 3) if "clean_fpr_incl_quarantine" in q else np.nan))
r = pd.DataFrame(rows); print(r.to_string(index=False))
r.to_csv("results/tables/T_defense_ext_v22.csv", index=False)
