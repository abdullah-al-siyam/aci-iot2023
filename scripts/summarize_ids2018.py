"""Aggregate the CSE-CIC-IDS2018 (third dataset) runs into the same tables as the paper reports for ACI-IoT-2023 and
ASEADOS-SDN-IoT. Writes results/tables/ids2018_*.csv and prints the paper rows. Every number in the manuscript for
this dataset comes from this script's output."""
import glob, json, os
import numpy as np, pandas as pd

R = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results"); T = os.path.join(R, "tables"); os.makedirs(T, exist_ok=True)
ds = "ids2018"
pd.set_option("display.width", 250)

# Table 6: clean benchmark (temporal mean +- SD over seeds, FPR mean; random macro-F1 mean)
cl = [json.load(open(f)) for f in glob.glob(os.path.join(R, "clean", f"{ds}_*_s*.json"))]
cl = pd.DataFrame(cl)
t6 = cl.groupby(["protocol", "model"]).agg(macro_f1_mean=("macro_f1", "mean"), macro_f1_sd=("macro_f1", "std"),
                                         fpr_mean=("false_positive_rate", "mean"), n=("seed", "size")).reset_index()
t6.to_csv(os.path.join(T, f"{ds}_T6_clean.csv"), index=False); print(t6.round(4).to_string(index=False))

# Table 7: ASR against seed-0 detectors
a = pd.read_csv(os.path.join(R, "adv", f"attacks_{ds}.csv"))
t7 = a.pivot_table(index=["attack", "budget"], columns="model", values="ASR")
t7.to_csv(os.path.join(T, f"{ds}_T7_asr.csv")); print(t7.round(3).to_string())
v = a.groupby("attack")[["validity", "extractor_consistency"]].mean(); print(v.round(3))
c = os.path.join(R, "adv", f"conditions_{ds}.csv")
if os.path.exists(c):
    cc = pd.read_csv(c); cc.to_csv(os.path.join(T, f"{ds}_conditions_raw.csv"), index=False)

# Table 8 / Fig. 6: defenses (LGBM, MLP from run_defense; RF, XGB from run_defense_ext)
dd = [pd.read_csv(f) for f in glob.glob(os.path.join(R, "defense", f"defense_{ds}_*_s*.csv"))]
dd += [pd.read_csv(f) for f in glob.glob(os.path.join(R, "defense_ext", f"defense_{ds}_*_s*.csv"))
       if os.path.basename(f).split("_")[2] in ("RF", "XGB")]
d = pd.concat(dd, ignore_index=True)
cols = ["clean_macro_f1", "clean_fpr", "cond1.0_macro_f1", "PS-BB medium robust_detection", "PS-BB high robust_detection",
        "PS-BB high unseen-dummy(400B) robust_detection", "PS-WB high robust_detection", "PS-BB high flag-capable robust_detection",
        "quarantine_rate_clean_benign"]
cols = [x for x in cols if x in d]
g = d.groupby(["backbone", "variant"])
t8 = g[cols].mean().join(g["PS-BB high robust_detection"].std().rename("PS-BB high SD")).join(g.size().rename("seeds"))
t8.to_csv(os.path.join(T, f"{ds}_T8_defense.csv")); print(t8.round(3).to_string())

# per-class / ROC
pc = pd.concat([pd.read_csv(f) for f in glob.glob(os.path.join(R, "roc_perclass", f"pc_{ds}_*_s*.csv"))], ignore_index=True)
pc.to_csv(os.path.join(T, f"{ds}_roc_perclass_perseed.csv"), index=False)
print(pc.groupby("backbone")[[x for x in pc if "AUC" in x or ("robust_detection" in x)]].agg(["mean", "min", "max"]).round(3).T.to_string())

# query curve and cost
qc = pd.concat([pd.read_csv(f) for f in glob.glob(os.path.join(R, "query_curve", f"qc_{ds}_*_s*.csv"))], ignore_index=True)
qc.to_csv(os.path.join(T, f"{ds}_query_curve_perseed.csv"), index=False)
print(qc[qc.queries.isin([0, 8, 40, 200])].groupby(["backbone", "model", "queries"]).detected.agg(["mean", "std"]).round(3).to_string())
co = pd.concat([pd.read_csv(f) for f in glob.glob(os.path.join(R, "query_curve", f"cost_{ds}_*_s*.csv"))], ignore_index=True)
co.to_csv(os.path.join(T, f"{ds}_cost_perseed.csv"), index=False)
print(co.groupby("backbone")[["train_s_standard", "train_s_arcade", "infer_us_standard", "infer_us_arcade"]].agg(["mean", "std"]).round(1).to_string())

# monitor-aware
mf = glob.glob(os.path.join(R, "monitor_aware", f"ma_{ds}_*_s*.csv"))
if mf:
    ma = pd.concat([pd.read_csv(f) for f in mf], ignore_index=True)
    ma.to_csv(os.path.join(T, f"{ds}_monitor_aware_perseed.csv"), index=False)
    mc = [x for x in ma if x.endswith("robust_detection") or x.endswith("quarantined_share") or x.endswith("classifier_only_detection")]
    print(ma.groupby("backbone")[mc].agg(["mean", "std", "min", "max"]).round(3).T.to_string())
