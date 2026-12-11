"""Aggregate every experiment into paper-ready tables (CSV + Markdown), statistical
tests and figures. Re-runnable at any time; missing experiments are skipped."""
import os, glob, json, itertools
import numpy as np, pandas as pd
from scipy.stats import friedmanchisquare, wilcoxon
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from .common import *

TAB = os.path.join(RESULTS, "tables"); os.makedirs(TAB, exist_ok=True)
PAL = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6", "#e34948"]
MODELS = ["LR", "RF", "XGB", "LGBM", "MLP", "CNN1D", "FTT", "GNN"]
DSN = {"aseados": "ASEADOS-SDN-IoT", "aci": "ACI-IoT-2023"}
plt.rcParams.update({"font.size": 9, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.grid": True, "grid.color": "#e6e6e3", "grid.linewidth": 0.6, "axes.edgecolor": "#8a8984",
                     "axes.labelcolor": "#0b0b0b", "xtick.color": "#52514e", "ytick.color": "#52514e", "figure.dpi": 110})


def ms(x, d=4):
    x = pd.Series(x).dropna()
    if len(x) == 0: return "-"
    return f"{x.mean():.{d}f} ± {x.std(ddof=1):.{d}f}" if len(x) > 1 else f"{x.mean():.{d}f}"


def holm(pvals):
    p = np.asarray(pvals, float); o = np.argsort(p); m = len(p); adj = np.empty(m); run = 0
    for r, i in enumerate(o):
        run = max(run, (m - r) * p[i]); adj[i] = min(1.0, run)
    return adj


def save(df, name, md=True):
    df.to_csv(os.path.join(TAB, name + ".csv"), index=False)
    if md:
        with open(os.path.join(TAB, name + ".md"), "w") as f:
            f.write(df.to_markdown(index=False))


# ------------------------------------------------------------- E1 clean
def clean():
    rs = [json.load(open(f)) for f in glob.glob(os.path.join(RESULTS, "clean", "*.json"))]
    if not rs: return None
    df = pd.DataFrame([{k: v for k, v in r.items() if not isinstance(v, (dict, list))} for r in rs])
    rows = []
    for (ds, pr, m), g in df.groupby(["dataset", "protocol", "model"]):
        rows.append(dict(dataset=DSN[ds], protocol=pr, model=m, seeds=len(g), macro_f1=ms(g.macro_f1), accuracy=ms(g.accuracy),
                         mcc=ms(g.mcc), macro_auc=ms(g.macro_auc_ovr), detection_rate=ms(g.attack_detection_rate),
                         fpr=ms(g.false_positive_rate), train_s=f"{g.train_time_s.mean():.0f}", infer_us_flow=f"{g.infer_us_per_flow.mean():.1f}",
                         _mf1=g.macro_f1.mean()))
    t = pd.DataFrame(rows)
    t["_o"] = t.model.map({m: i for i, m in enumerate(MODELS)})
    t = t.sort_values(["dataset", "protocol", "_o"]).drop(columns=["_o"])
    save(t.drop(columns=["_mf1"]), "T_clean_benchmark")
    # per-class recall (temporal, mean over seeds)
    pcr = []
    for r in rs:
        if r["protocol"] != "temporal": continue
        for c, v in r["per_class_recall"].items():
            pcr.append(dict(dataset=DSN[r["dataset"]], model=r["model"], cls=c, recall=v))
    if pcr:
        p = pd.DataFrame(pcr).groupby(["dataset", "cls", "model"]).recall.mean().unstack("model").reindex(columns=[m for m in MODELS])
        p.round(3).reset_index().to_csv(os.path.join(TAB, "T_per_class_recall_temporal.csv"), index=False)
        with open(os.path.join(TAB, "T_per_class_recall_temporal.md"), "w") as f: f.write(p.round(3).reset_index().to_markdown(index=False))
    # statistics: Friedman over models on temporal protocol, blocks=(dataset, seed)
    st = {}
    tp = df[df.protocol == "temporal"].pivot_table(index=["dataset", "seed"], columns="model", values="macro_f1")
    tp = tp.dropna(axis=0)[[m for m in MODELS if m in tp.columns]]
    if len(tp) >= 3 and tp.shape[1] >= 3:
        stat, p = friedmanchisquare(*[tp[c] for c in tp.columns])
        st["friedman_temporal_macro_f1"] = dict(chi2=float(stat), p=float(p), blocks=len(tp), models=list(tp.columns))
        st["mean_rank_temporal"] = tp.rank(axis=1, ascending=False).mean().sort_values().round(3).to_dict()
        best = tp.mean().idxmax(); others = [c for c in tp.columns if c != best]; ps = []
        for c in others:
            try: ps.append(wilcoxon(tp[best], tp[c]).pvalue)
            except Exception: ps.append(1.0)
        st["wilcoxon_best_vs_others_holm"] = {"best": best, **{c: float(a) for c, a in zip(others, holm(ps))}}
    gap = df.groupby(["dataset", "model", "protocol"]).macro_f1.mean().unstack("protocol")
    if {"random", "temporal"} <= set(gap.columns):
        gap["random_minus_temporal"] = gap["random"] - gap["temporal"]
        gap.round(4).reset_index().to_csv(os.path.join(TAB, "T_random_vs_temporal_gap.csv"), index=False)
    save_json(st, os.path.join(TAB, "S_clean_stats.json"))
    # figure: macro-F1 per model, temporal vs random, per dataset (dot plot)
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.2), sharey=False)
    for ax, ds in zip(axes, ["aseados", "aci"]):
        for j, (pr, col, mk) in enumerate([("random", PAL[1], "s"), ("temporal", PAL[0], "o")]):
            g = df[(df.dataset == ds) & (df.protocol == pr)].groupby("model").macro_f1.agg(["mean", "std"]).reindex(MODELS)
            x = np.arange(len(MODELS)) + (j - 0.5) * 0.18
            ax.errorbar(x, g["mean"], yerr=g["std"].fillna(0), fmt=mk, color=col, ms=6, capsize=2, lw=1,
                        label=f"{pr} split" + (" (our protocol)" if pr == "temporal" else ""))
        ax.set_xticks(range(len(MODELS))); ax.set_xticklabels(MODELS, rotation=30); ax.set_title(DSN[ds], fontsize=10)
        ax.set_ylabel("Macro-F1 (mean ± sd, seeds)")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, frameon=False, loc="upper center", ncol=2)
    fig.tight_layout(rect=(0, 0, 1, 0.9)); fig.savefig(os.path.join(FIGS, "F2_clean_macroF1.png"), dpi=200); plt.close(fig)
    return t


# ------------------------------------------------------------- E0 leakage
def leakage():
    f = os.path.join(RESULTS, "leakage_ablation.csv")
    if not os.path.exists(f): return
    d = pd.read_csv(f)
    t = d.groupby(["dataset", "setting"]).agg(macro_f1=("macro_f1", ms), accuracy=("accuracy", ms), detection=("detection", ms),
                                               fpr=("fpr", ms), rows=("n_rows", "first")).reset_index()
    t["dataset"] = t.dataset.map(DSN); save(t, "T_leakage_ablation")
    fig, ax = plt.subplots(figsize=(7.5, 3))
    sets = sorted(d.setting.unique())
    for i, ds in enumerate(["aseados", "aci"]):
        g = d[d.dataset == ds].groupby("setting").macro_f1.agg(["mean", "std"]).reindex(sets)
        x = np.arange(len(sets)) + (i - 0.5) * 0.36
        ax.bar(x, g["mean"], width=0.34, yerr=g["std"], color=PAL[i], label=DSN[ds], capsize=2, edgecolor="white", linewidth=1)
        for xx, v in zip(x, g["mean"]): ax.text(xx, v + 0.01, f"{v:.3f}", ha="center", fontsize=7, color="#52514e")
    ax.set_xticks(range(len(sets))); ax.set_xticklabels([s.split(" ")[0] for s in sets]); ax.set_ylim(0, 1.08)
    ax.set_ylabel("Macro-F1 (LightGBM)"); ax.legend(frameon=False, ncol=2, loc="upper right")
    ax.set_title("Evaluation-protocol ablation: L1 naive → L4 our protocol", fontsize=10)
    fig.tight_layout(); fig.savefig(os.path.join(FIGS, "F1_leakage_ablation.png"), dpi=200); plt.close(fig)


# ------------------------------------------------------------- E2-E5 attacks
def attacks():
    fs = glob.glob(os.path.join(RESULTS, "adv", "attacks_*.csv"))
    if not fs: return
    d = pd.concat([pd.read_csv(f) for f in fs])
    d["dataset"] = d.dataset.map(DSN)
    t = d.pivot_table(index=["dataset", "attack", "budget"], columns="model", values="ASR").reindex(columns=[m for m in MODELS if m in d.model.unique()])
    t = t.round(3).reset_index(); save(t, "T_attack_ASR")
    vc = ["validity"] + (["extractor_consistency"] if "extractor_consistency" in d else [])
    v = d.groupby(["dataset", "attack", "budget"])[vc].mean().round(3).reset_index(); save(v, "T_attack_validity")
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.2), sharey=True)
    for ax, ds in zip(axes, DSN.values()):
        g = d[(d.dataset == ds) & (d.attack == "PS-BB (black-box, realistic)")]
        for i, m in enumerate(MODELS):
            gg = g[g.model == m].set_index("budget").reindex(["low", "medium", "high"])
            if gg.ASR.notna().any():
                ax.plot(range(3), gg.ASR, marker="o", ms=5, lw=2, color=PAL[i], label=m)
        ax.set_xticks(range(3)); ax.set_xticklabels(["low", "medium", "high"]); ax.set_title(ds, fontsize=10)
        ax.set_xlabel("Attacker budget (problem-space)"); ax.set_ylim(0, 1)
    axes[0].set_ylabel("Evasion success rate (PS-BB)"); axes[1].legend(frameon=False, ncol=2, fontsize=7, loc="upper left")
    fig.tight_layout(); fig.savefig(os.path.join(FIGS, "F3_ASR_vs_budget.png"), dpi=200); plt.close(fig)
    fc = glob.glob(os.path.join(RESULTS, "adv", "conditions_*.csv"))
    if fc:
        c = pd.concat([pd.read_csv(f) for f in fc]); c["dataset"] = c.dataset.map(DSN)
        tc = c[c.condition != "mixed+PS-BB(medium)"].pivot_table(index=["dataset", "condition", "severity"], columns="model", values="macro_f1")
        save(tc.reindex(columns=[m for m in MODELS if m in tc.columns]).round(3).reset_index(), "T_network_conditions_macroF1")
        tdet = c[c.condition != "mixed+PS-BB(medium)"].pivot_table(index=["dataset", "condition", "severity"], columns="model", values="fpr")
        save(tdet.reindex(columns=[m for m in MODELS if m in tdet.columns]).round(3).reset_index(), "T_network_conditions_FPR")
        comb = c[c.condition == "mixed+PS-BB(medium)"][["dataset", "model", "detection_before_attack", "detection"]].round(3)
        save(comb, "T_combined_condition_attack")
        fig, axes = plt.subplots(1, 2, figsize=(9, 3.2), sharey=True)
        for ax, ds in zip(axes, DSN.values()):
            g = c[(c.dataset == ds) & (c.condition.isin(["none", "mixed"]))]
            for i, m in enumerate(MODELS):
                gg = g[g.model == m].sort_values("severity")
                if len(gg): ax.plot(gg.severity, gg.macro_f1, marker="o", ms=5, lw=2, color=PAL[i], label=m)
            ax.set_title(ds, fontsize=10); ax.set_xlabel("Network-condition severity (mixed)")
        axes[0].set_ylabel("Macro-F1"); axes[1].legend(frameon=False, ncol=2, fontsize=7)
        fig.tight_layout(); fig.savefig(os.path.join(FIGS, "F4_network_conditions.png"), dpi=200); plt.close(fig)


# ------------------------------------------------------------- E6 defence
def defense():
    fs = glob.glob(os.path.join(RESULTS, "defense", "defense_*.csv"))
    if not fs: return
    d = pd.concat([pd.read_csv(f) for f in fs])
    cols = ["clean_macro_f1", "clean_detection", "clean_fpr", "cond1.0_macro_f1", "cond1.0_fpr",
            "PS-BB medium robust_detection", "PS-BB high robust_detection", "PS-BB high unseen-dummy(400B) robust_detection",
            "PS-WB high robust_detection", "PS-BB high flag-capable robust_detection"]
    cols = [c for c in cols if c in d.columns]
    order = ["Standard", "Gaussian-noise aug.", "FS-AT (PGD adv. training)", "ARCADE-M1 (RCAT)", "ARCADE-M1+M2 (RCAT+IVE)", "ARCADE (M1+M2+M3, full)",
             "ARCADE-strict (flag-aware M1+M2+M3)"]
    rows = []
    for (ds, bb, v), g in d.groupby(["dataset", "backbone", "variant"]):
        r = dict(dataset=DSN[ds], backbone=bb, variant=v, seeds=len(g)); r.update({c: ms(g[c], 3) for c in cols}); rows.append(r)
    t = pd.DataFrame(rows); t["_o"] = t.variant.map({v: i for i, v in enumerate(order)})
    t = t.sort_values(["dataset", "backbone", "_o"]).drop(columns="_o"); save(t, "T_defense")
    # paired Wilcoxon: full ARCADE vs each baseline across (dataset, backbone, seed)
    st = []
    full = "ARCADE (M1+M2+M3, full)"
    for metric in [c for c in cols if "robust" in c or "macro_f1" in c]:
        ps, names, deltas = [], [], []
        for b in order[:3]:
            a = d[d.variant == full].set_index(["dataset", "backbone", "seed"])[metric]
            o = d[d.variant == b].set_index(["dataset", "backbone", "seed"])[metric]
            j = pd.concat([a, o], axis=1, keys=["a", "o"]).dropna()
            if len(j) >= 3:
                try: p = wilcoxon(j.a, j.o).pvalue
                except Exception: p = 1.0
                ps.append(p); names.append(b); deltas.append(float((j.a - j.o).mean()))
        for n_, p_, a_, dl in zip(names, ps, holm(ps) if ps else [], deltas):
            st.append(dict(metric=metric, baseline=n_, mean_delta_ARCADE_minus_baseline=round(dl, 4), wilcoxon_p=round(p_, 5), holm_p=round(a_, 5), n_pairs=len(j)))
    # flag-capable attacker: strict (flag-aware) ARCADE vs default ARCADE, where it exists (ACI)
    strict = "ARCADE-strict (flag-aware M1+M2+M3)"
    for metric in [c for c in cols if "robust" in c or "macro_f1" in c]:
        a = d[d.variant == strict].set_index(["dataset", "backbone", "seed"])[metric]
        o = d[d.variant == full].set_index(["dataset", "backbone", "seed"])[metric]
        j = pd.concat([a, o], axis=1, keys=["a", "o"]).dropna()
        if len(j) >= 3:
            try: p = wilcoxon(j.a, j.o).pvalue
            except Exception: p = 1.0
            st.append(dict(metric=metric, baseline="ARCADE (default threat model) vs strict", mean_delta_ARCADE_minus_baseline=round(float((j.a - j.o).mean()), 4),
                           wilcoxon_p=round(p, 5), holm_p=np.nan, n_pairs=len(j)))
    if st: save(pd.DataFrame(st), "S_defense_wilcoxon")
    # figure
    met = "PS-BB high robust_detection"
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.3), sharey=True)
    for ax, ds in zip(axes, ["aseados", "aci"]):
        for i, bb in enumerate(["LGBM", "MLP"]):
            g = d[(d.dataset == ds) & (d.backbone == bb)].groupby("variant")[met].agg(["mean", "std"]).reindex(order)
            x = np.arange(len(order)) + (i - 0.5) * 0.36
            ax.bar(x, g["mean"], 0.34, yerr=g["std"], color=PAL[i], label=bb + " backbone", capsize=2, edgecolor="white", linewidth=1)
        ax.set_xticks(range(len(order))); ax.set_xticklabels(["Std", "Gauss", "FS-AT", "M1", "M1+M2", "ARCADE", "strict"], rotation=0)
        ax.set_title(DSN[ds], fontsize=10); ax.set_ylim(0, 1.05)
    axes[0].set_ylabel("Robust detection, adaptive PS-BB (high)"); axes[0].legend(frameon=False, loc="upper left")
    fig.tight_layout(); fig.savefig(os.path.join(FIGS, "F5_defense_robust_detection.png"), dpi=200); plt.close(fig)


# ------------------------------------------------------------- E7 streams
def streams():
    fs = glob.glob(os.path.join(RESULTS, "stream", "stream_s*.csv"))
    if not fs: return
    d = pd.concat([pd.read_csv(f) for f in fs])
    pols = ["Static", "Random-AL", "Uncertainty-AL", "ARCADE-SCA", "ARCADE-SCA (no prior step)", "Oracle"]
    agg = d.groupby(["stream", "dataset", "policy", "seed"]).agg(f1=("f1", "mean"), labels=("total_labels", "first"),
                                                                retrains=("retrains", "first"), last_f1=("f1", lambda s: s.iloc[-4:].mean())).reset_index()
    rows = []
    for (s, ds, p), g in agg.groupby(["stream", "dataset", "policy"]):
        rows.append(dict(stream=s, dataset=DSN.get(ds, ds), policy=p, seeds=len(g), mean_window_f1=ms(g.f1), last4_window_f1=ms(g.last_f1),
                         labels=f"{g.labels.mean():.0f}", retrains=f"{g.retrains.mean():.1f}"))
    t = pd.DataFrame(rows); t["_o"] = t.policy.map({p: i for i, p in enumerate(pols)})
    save(t.sort_values(["stream", "dataset", "_o"]).drop(columns="_o"), "T_stream_adaptation")
    streams_ = sorted(d.stream.unique())
    fig, axes = plt.subplots(1, len(streams_), figsize=(3.4 * len(streams_), 3.1), sharey=False)
    axes = np.atleast_1d(axes)
    for ax, s in zip(axes, streams_):
        g = d[d.stream == s].groupby(["policy", "window"]).f1.mean().unstack("policy")
        for i, p in enumerate(pols):
            if p in g: ax.plot(g.index, g[p], lw=2 if "ARCADE" in p else 1.4, color=PAL[i], label=p, ls="--" if p == "Oracle" else "-")
        ax.set_title(s.replace(" (", "\n("), fontsize=8.5); ax.set_xlabel("Window")
    axes[0].set_ylabel("Window F1 (mean over seeds/datasets)"); axes[-1].legend(frameon=False, fontsize=6.5)
    fig.tight_layout(); fig.savefig(os.path.join(FIGS, "F6_stream_adaptation.png"), dpi=200); plt.close(fig)


# ------------------------------------------------------------- P1 PCAP-level fidelity of the Mutator
GROUPS = {"sizes & counts": ["fwd_pkts", "bwd_pkts", "fwd_bytes", "fwd_len_max", "fwd_len_min", "fwd_len_mean", "fwd_len_std",
                             "fwd_seg_avg", "fwd_act_data_pkts", "down_up_ratio"],
          "all-packet length stats": ["pkt_len_min", "pkt_len_max", "pkt_len_mean", "pkt_len_std", "pkt_len_var", "pkt_size_avg"],
          "rates": ["flow_byts_s", "flow_pkts_s", "fwd_pkts_s", "bwd_pkts_s"],
          "inter-arrival times": ["flow_duration", "flow_iat_mean", "flow_iat_std", "flow_iat_max", "flow_iat_min", "fwd_iat_tot",
                                  "fwd_iat_mean", "fwd_iat_std", "fwd_iat_max", "fwd_iat_min", "bwd_iat_tot", "bwd_iat_mean",
                                  "bwd_iat_std", "bwd_iat_max", "bwd_iat_min"],
          "active / idle": ["active_mean", "active_std", "active_max", "active_min", "idle_mean", "idle_std", "idle_max", "idle_min"],
          "headers & flags": ["fwd_hdr_len", "fwd_seg_min", "ack_cnt", "psh_cnt", "urg_cnt", "ece_cnt", "cwr_cnt", "fwd_psh", "fwd_urg"],
          "subflow fields": ["subflow_fwd_pkts", "subflow_fwd_byts", "subflow_bwd_pkts", "subflow_bwd_byts"]}


def fidelity():
    fp = os.path.join(ROOT, "pcap_val", "out", "fidelity_report.json")
    if not os.path.exists(fp): return
    r = json.load(open(fp)); rows, fam, grp = [], [], []
    for key, v in r["fidelity"].items():
        prof, model = key.split("/")
        rows.append(dict(extractor_profile=DSN[prof], mutator=model, flows=v["flows"], all_features_within_1pct=round(v["all_features_within_1pct"], 4),
                         all_features_within_5pct=round(v["all_features_within_5pct"], 4), feature_cells_within_1pct=round(v["feature_cells_within_1pct"], 4),
                         extractor_identities_satisfied=round(v["extractor_identities_satisfied"], 4)))
        for f_, a in v["by_family_all_within_1pct"].items():
            fam.append(dict(extractor_profile=DSN[prof], mutator=model, family=f_, flows_all_within_1pct=a))
        for gname, feats in GROUPS.items():
            fs_ = [f for f in feats if f in v["per_feature"]]
            if fs_:
                grp.append(dict(extractor_profile=DSN[prof], mutator=model, group=gname, n_features=len(fs_),
                                cells_within_1pct=round(float(np.mean([v["per_feature"][f]["within_1pct"] for f in fs_])), 4)))
    save(pd.DataFrame(rows), "T_mutation_fidelity")
    save(pd.DataFrame(fam).pivot_table(index=["extractor_profile", "family"], columns="mutator", values="flows_all_within_1pct").round(3).reset_index(), "T_mutation_fidelity_by_family")
    g = pd.DataFrame(grp); save(g.pivot_table(index=["extractor_profile", "group"], columns="mutator", values="cells_within_1pct").round(3).reset_index(), "T_mutation_fidelity_by_group")
    xc = r.get("cicflowmeter_crosscheck", {})
    save_json({"cicflowmeter_crosscheck": xc, "extractor_identities_on_synthetic": {k: v for k, v in r.items() if k.startswith("extractor_identities")}},
              os.path.join(TAB, "S_extractor_crosscheck.json"))
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.6), sharey=True)
    order = [k for k in GROUPS]
    for ax, prof in zip(axes, ["ASEADOS-SDN-IoT", "ACI-IoT-2023"]):
        gg = g[g.extractor_profile == prof].pivot_table(index="group", columns="mutator", values="cells_within_1pct").reindex(order).dropna(how="all")
        y = np.arange(len(gg))[::-1]
        ax.barh(y + 0.19, gg["v1"], 0.36, color="#b9b8b2", label="v1 (original model)")
        ax.barh(y - 0.19, gg["v2"], 0.36, color=PAL[0], label="v2 (extractor-faithful)")
        for yy, v in zip(y, gg["v2"]):
            ax.text(min(v, 1.0) + 0.01, yy - 0.19, f"{v:.1%}", va="center", fontsize=6.5, color="#0b0b0b")
        for yy, v in zip(y, gg["v1"]):
            ax.text(v + 0.01, yy + 0.19, f"{v:.1%}", va="center", fontsize=6.5, color="#52514e")
        ax.set_yticks(y); ax.set_yticklabels(gg.index, fontsize=7.5); ax.set_xlim(0, 1.12); ax.grid(axis="y", visible=False)
        ax.set_title(f"{prof} conventions", fontsize=9.5); ax.set_xlabel("Feature values within 1% of PCAP re-extraction", fontsize=8)
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, frameon=False, loc="upper center", ncol=2, fontsize=8)
    fig.tight_layout(rect=(0, 0, 1, 0.93)); fig.savefig(os.path.join(FIGS, "F7_mutation_fidelity.png"), dpi=200); plt.close(fig)


# ------------------------------------------------------------- v1 -> v2 sensitivity
def sensitivity():
    A1 = os.path.join(ROOT, "archive_v1", "results")
    rows = []
    for ds in ("aseados", "aci"):
        f1, f2 = os.path.join(A1, "adv", f"attacks_{ds}.csv"), os.path.join(RESULTS, "adv", f"attacks_{ds}.csv")
        if os.path.exists(f1) and os.path.exists(f2):
            a, b = pd.read_csv(f1), pd.read_csv(f2)
            for (att, bud), g in b.groupby(["attack", "budget"]):
                if not att.startswith("PS-"): continue
                g1 = a[(a.attack == att) & (a.budget == bud)].set_index("model").ASR
                g2 = g.set_index("model").ASR; j = pd.concat([g1, g2], axis=1, keys=["v1", "v2"]).dropna()
                if len(j): rows.append(dict(dataset=DSN[ds], experiment="E3 undefended models", setting=f"{att} {bud}", n_models=len(j),
                                            mean_v1=round(j.v1.mean(), 3), mean_v2=round(j.v2.mean(), 3), mean_abs_diff=round((j.v1 - j.v2).abs().mean(), 3)))
    d1 = glob.glob(os.path.join(A1, "defense", "defense_*.csv")); d2 = glob.glob(os.path.join(RESULTS, "defense", "defense_*.csv"))
    if d1 and d2:
        a, b = pd.concat([pd.read_csv(f) for f in d1]), pd.concat([pd.read_csv(f) for f in d2])
        for met in ["PS-BB high robust_detection", "PS-WB high robust_detection", "cond1.0_macro_f1", "clean_macro_f1"]:
            for v in ["Standard", "ARCADE (M1+M2+M3, full)"]:
                for ds in ("aseados", "aci"):
                    k = ["backbone", "seed"]
                    g1 = a[(a.variant == v) & (a.dataset == ds)].set_index(k)[met]; g2 = b[(b.variant == v) & (b.dataset == ds)].set_index(k)[met]
                    j = pd.concat([g1, g2], axis=1, keys=["v1", "v2"]).dropna()
                    if len(j): rows.append(dict(dataset=DSN[ds], experiment=f"E6 {v}", setting=met, n_models=len(j), mean_v1=round(j.v1.mean(), 3),
                                                mean_v2=round(j.v2.mean(), 3), mean_abs_diff=round((j.v1 - j.v2).abs().mean(), 3)))
    if rows: save(pd.DataFrame(rows), "T_v1_vs_v2_sensitivity")


if __name__ == "__main__":
    for fn in (leakage, clean, fidelity, attacks, defense, streams, sensitivity):
        try:
            fn(); print("ok", fn.__name__)
        except Exception as e:
            import traceback; traceback.print_exc()
