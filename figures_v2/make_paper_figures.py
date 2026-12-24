"""Draw Figures 1-5 of the ARCADE / EIM / bridge manuscript.

Usage:
    python make_paper_figures.py RESULTS_DIR DEFENSE_EXT_DIR BRIDGE_R3_MD [OUT_DIR]

RESULTS_DIR      folder with T_attack_ASR.csv, T_defense.csv, T_network_conditions_macroF1.csv (v2.2 tables)
DEFENSE_EXT_DIR  folder with the per-seed defense_<ds>_<RF|XGB>_s<k>.csv files of the v2.2 rerun
BRIDGE_R3_MD     RESULTS_bridge_round3.md written by the round 3 run
OUT_DIR          where to write the figures (default: figures/ next to this script)

Each figure is written twice: a 600-dpi PNG (for the Docs/Word draft) and a vector PDF (for submission).
"""
import glob
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.patches import FancyBboxPatch

RES, EXT, BRIDGE = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
OUT = Path(sys.argv[4]) if len(sys.argv) > 4 else Path(__file__).resolve().parent / "figures"
OUT.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.size": 9, "axes.titlesize": 9, "axes.labelsize": 9, "legend.fontsize": 8,
    "xtick.labelsize": 7, "ytick.labelsize": 7, "axes.spines.top": False, "axes.spines.right": False,
    "axes.titleweight": "normal", "axes.titlelocation": "left", "legend.frameon": False,
    "xtick.direction": "out", "ytick.direction": "out", "savefig.bbox": "tight",
    "pdf.fonttype": 42, "ps.fonttype": 42,
})


def letter(ax, s, dx, dy):
    ax.text(dx, dy, s, transform=ax.transAxes, fontsize=10, fontweight="bold", va="bottom", ha="left")


def save(fig, stem):
    fig.savefig(OUT / f"{stem}.png", dpi=600)
    fig.savefig(OUT / f"{stem}.pdf")
    plt.close(fig)


DET = ["LR", "RF", "XGB", "LGBM", "MLP", "CNN1D", "FTT", "GNN"]
NAMES = ["LR", "RF", "XGBoost", "LightGBM", "MLP", "1D-CNN", "FT-Trans.", "E-GraphSAGE"]
x = np.arange(8)

# ---------------- Figure 1: schematic (no data)
W, H, bw, bh = 7.2, 3.5, 1.42, 0.92
xs = [0.88, 2.44, 4.00, 5.56]
yA, yU, yD = 2.45, 1.30, 0.15
A_ = dict(fc="#EEF2F7", ec="#1F3B5C"); D_ = dict(fc="#FBEDE6", ec="#B4451F"); U_ = dict(fc="#F2F2F2", ec="#6B6B6B")
fig = plt.figure(figsize=(W, H)); ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, W); ax.set_ylim(0, H); ax.axis("off")


def box(x0, y0, w, h, title, body, fc, ec):
    ax.add_patch(FancyBboxPatch((x0, y0), w, h, boxstyle="round,pad=0,rounding_size=0.06", fc=fc, ec=ec, lw=0.9))
    ax.text(x0 + 0.08, y0 + h - 0.08, title, fontsize=8, fontweight="bold", va="top")
    ax.text(x0 + 0.08, y0 + h - 0.30, body, fontsize=7, va="top", color="#333333", linespacing=1.25)


def arrow(x0, y0, x1, y1, ls="-", c="#444444"):
    ax.annotate("", xy=(x1, y1), xytext=(x0, y0),
                arrowprops=dict(arrowstyle="-|>", lw=0.9, color=c, ls=ls, mutation_scale=8, shrinkA=0, shrinkB=0))


for y, t in [(yA, "Attack"), (yU, "Audit"), (yD, "Defense\n(ARCADE)")]:
    ax.text(0.04, y + bh / 2, t, fontsize=8, fontweight="bold", va="center", color="#1F3B5C")
box(xs[0], yA, bw, bh, "Threat model", "Attacker adds padding,\ndummy packets, delay;\nthree budgets", **A_)
box(xs[1], yA, bw, bh, "Mutation model", "Packet-level edits;\nflow features\nrecomputed (v2.2)", **A_)
box(xs[2], yA, bw, bh, "Attacks", "Black-box, white-box,\ntransfer (realizable);\nfeature-space PGD\n(reference only)", **A_)
box(xs[3], yA, bw, bh, "Detectors", "8 flow-based models\non two IoT datasets", **A_)
for i in range(3):
    arrow(xs[i] + bw, yA + bh / 2, xs[i + 1], yA + bh / 2)
box(xs[0], yU, 2 * bw + 0.14, bh, "Packet replay",
    "Mutated synthetic flows replayed as\npackets and re-extracted; features\ncompared with the mutation model", **U_)
box(xs[2], yU, bw, bh, "EIM and bridge",
    "Invariant rules from\nclean flows; preregistered\ntest on invalid and\nrealizable flows", **U_)
arrow(xs[1] + bw / 2, yU + bh, xs[1] + bw / 2, yA, ls=(0, (3, 2)), c="#6B6B6B")
arrow(xs[2] + bw / 2, yU + bh, xs[2] + bw / 2, yA, ls=(0, (3, 2)), c="#6B6B6B")
box(xs[0], yD, bw, bh, "M1", "Augmentation with\nrealizable mutations", **D_)
box(xs[1], yD, bw, bh, "M2", "Ensemble over\nmutation-invariant\nfeature views", **D_)
box(xs[2], yD, bw, bh, "M3", "Conformal monitor:\nquarantine unfamiliar\nflows for review", **D_)
box(xs[3], yD, bw, bh, "M4 (exploratory)", "Drift-triggered\nadaptation with a\nsmall label budget", **D_)
for i in range(3):
    arrow(xs[i] + bw, yD + bh / 2, xs[i + 1], yD + bh / 2)
arrow(xs[3] + bw / 2, yA, xs[3] + bw / 2, yD + bh)
ax.text(xs[3] + bw / 2 + 0.06, yU + bh / 2, "hardened\nby ARCADE", fontsize=7, va="center", color="#444444")
save(fig, "Fig1_overview")

# ---------------- Figure 2: attack success rate
asr = pd.read_csv(RES / "T_attack_ASR.csv")
sel = asr[asr.attack.str.startswith("PS-BB") & ~asr.attack.str.contains("flag")]
budcol = {"low": "#B9C6D6", "medium": "#6F8BAA", "high": "#1F3B5C"}
mk = {"low": "o", "medium": "s", "high": "D"}
fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.9), sharey=True); fig.subplots_adjust(wspace=0.06)
for ax, ds, t in zip(axes, ["ACI-IoT-2023", "ASEADOS-SDN-IoT"],
                     ["ACI-IoT-2023: most attacks evaded", "ASEADOS-SDN-IoT: trees evaded, neural nets not"]):
    for j, b in enumerate(["low", "medium", "high"]):
        r = sel[(sel.dataset == ds) & (sel.budget == b)][DET].values[0]
        ax.plot(x + (j - 1) * 0.18, r, ls="none", marker=mk[b], ms=4.5, color=budcol[b], mec="#1F3B5C", mew=0.5,
                label=f"Black-box, {b} budget", zorder=3)
    f = asr[(asr.dataset == ds) & asr.attack.str.startswith("FS-PGD (white") & (asr.budget == "eps=0.3")][
        ["MLP", "CNN1D", "FTT"]].values[0]
    ax.plot([4.36, 5.36, 6.36], f, ls="none", marker="x", ms=5, mew=1.2, color="#C0392B",
            label="Feature-space PGD (not realizable)", zorder=3)
    ax.set_xticks(x); ax.set_xticklabels(NAMES, rotation=35, ha="right")
    ax.set_ylim(-0.04, 1.06); ax.set_xlim(-0.6, 7.6); ax.set_title(t)
    ax.axhline(0, color="#BBBBBB", lw=0.6, zorder=1)
axes[0].set_ylabel("Attack success rate")
axes[0].legend(loc="lower left", handletextpad=0.3, borderaxespad=0.2)
letter(axes[0], "a", -0.16, 1.04); letter(axes[1], "b", -0.05, 1.04)
save(fig, "Fig2_attack_success")

# ---------------- Figure 3: network conditions heatmap
nc = pd.read_csv(RES / "T_network_conditions_macroF1.csv")
conds = ["none", "jitter", "retrans", "tunnel", "mixed"]
CLAB = ["Clean", "Jitter", "Retransmissions", "Tunnel overhead", "All combined"]
fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.6), sharey=True); fig.subplots_adjust(wspace=0.08)
for ax, ds, t in zip(axes, ["ACI-IoT-2023", "ASEADOS-SDN-IoT"],
                     ["ACI-IoT-2023: size changes hurt most", "ASEADOS-SDN-IoT: tunnel overhead hurts most"]):
    rows = []
    for c in conds:
        q = nc[(nc.dataset == ds) & (nc.condition == c)]
        if c != "none":
            q = q[q.severity == 1.0]
        rows.append(q[DET].values[0])
    M = np.array(rows)
    im = ax.imshow(M, cmap="cividis", vmin=0, vmax=1, aspect="auto")
    for i in range(M.shape[0]):
        for j in range(M.shape[1]):
            ax.text(j, i, f"{M[i, j]:.2f}", ha="center", va="center", fontsize=7,
                    color="white" if M[i, j] < 0.4 else "black")
    ax.set_xticks(range(8)); ax.set_xticklabels(NAMES, rotation=35, ha="right")
    ax.set_yticks(range(5)); ax.set_yticklabels(CLAB); ax.set_title(t, x=0.04)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.tick_params(length=0)
cb = fig.colorbar(im, ax=axes, fraction=0.025, pad=0.015); cb.set_label("Macro-F1"); cb.set_ticks([0, 0.5, 1])
letter(axes[0], "a", -0.30, 1.04); letter(axes[1], "b", -0.02, 1.04)
save(fig, "Fig3_network_conditions")

# ---------------- Figure 4: defense robust detection
col = "PS-BB high robust_detection"
VAR = ["Standard", "Gaussian-noise aug.", "FS-AT (PGD adv. training)", "ARCADE-M1+M2 (RCAT+IVE)", "ARCADE (M1+M2+M3, full)"]
dmap = {"ACI-IoT-2023": "aci", "ASEADOS-SDN-IoT": "aseados"}
dfn = pd.read_csv(RES / "T_defense.csv")
rows = []
for _, r in dfn.iterrows():
    if r.variant in VAR and r.backbone in ("LGBM", "MLP"):
        s = str(r[col]); m, sd = (s.split("±") + ["nan"])[:2]
        rows.append(dict(ds=dmap[r.dataset], bb=r.backbone, var=r.variant, mean=float(m), sd=float(sd), n=r.seeds))
ext = pd.concat([pd.read_csv(f) for f in glob.glob(str(EXT / "defense_*_RF_s*.csv")) + glob.glob(str(EXT / "defense_*_XGB_s*.csv"))])
for (ds, bb, v), g in ext.groupby(["dataset", "backbone", "variant"]):
    if v in VAR:
        rows.append(dict(ds=ds, bb=bb, var=v, mean=g[col].mean(), sd=g[col].std(ddof=1), n=len(g)))
D = pd.DataFrame(rows)
BBN = {"LGBM": "LightGBM", "MLP": "MLP", "RF": "RF", "XGB": "XGBoost"}
series = [("Standard", "Standard training", "#9AA5B1", "o"),
          ("Gaussian-noise aug.", "Gaussian-noise augmentation", "#7C8A99", "s"),
          ("FS-AT (PGD adv. training)", "PGD adversarial training", "#5E6B78", "^"),
          ("ARCADE-M1+M2 (RCAT+IVE)", "ARCADE M1+M2 (no quarantine)", "#E8A33D", "D"),
          ("ARCADE (M1+M2+M3, full)", "Full ARCADE (with quarantine)", "#B4451F", "D")]
fig, axes = plt.subplots(1, 2, figsize=(7.2, 3.1), sharey=True, gridspec_kw=dict(wspace=0.06))
fig.subplots_adjust(bottom=0.30)
for ax, ds, t in zip(axes, ["aci", "aseados"],
                     ["ACI-IoT-2023: ARCADE far above baselines", "ASEADOS-SDN-IoT: quarantine closes the gap"]):
    bbs = ["LGBM", "MLP", "RF", "XGB"]
    for k, (v, lb, c, m) in enumerate(series):
        sub = [D[(D.ds == ds) & (D.bb == b) & (D["var"] == v)].iloc[0] for b in bbs]
        ax.errorbar([i + (k - 2) * 0.14 for i in range(4)], [r["mean"] for r in sub], yerr=[r["sd"] for r in sub],
                    fmt=m, ms=5 if "ARCADE" in v else 4, color=c, mec=c,
                    mfc="white" if v == "ARCADE-M1+M2 (RCAT+IVE)" else c,
                    elinewidth=0.8, capsize=1.5, label=lb, zorder=3 if "ARCADE" in v else 2)
    ax.set_xticks(range(4))
    ax.set_xticklabels([f"{BBN[b]}\n(n={int(D[(D.ds == ds) & (D.bb == b)].n.max())})" for b in bbs])
    ax.set_xlim(-0.5, 3.5); ax.set_ylim(-0.03, 1.10); ax.set_yticks([0, 0.2, 0.4, 0.6, 0.8, 1.0]); ax.set_title(t)
axes[0].set_ylabel("Robust detection under\nblack-box attack (high budget)")
h, l = axes[0].get_legend_handles_labels()
fig.legend(h, l, loc="lower center", ncol=3, bbox_to_anchor=(0.5, 0.0), handletextpad=0.3, columnspacing=1.2)
letter(axes[0], "a", -0.17, 1.04); letter(axes[1], "b", -0.05, 1.04)
save(fig, "Fig4_defense")

# ---------------- Figure 5: bridge round 3, Claim A components
txt = BRIDGE.read_text()
rows = []
for ds in ["ASEADOS-SDN-IoT", "ACI-IoT-2023"]:
    a = txt.split("## " + ds)[1].split("### Claim A components")[1].split("###")[0]
    for line in a.splitlines():
        if line.startswith("| B"):
            c = [s.strip() for s in line.strip("|").split("|")]
            kind, b = c[6].split()
            rows.append(dict(ds=ds, comp=c[0], verdict=c[1], pairs=int(c[2]), diff=float(c[5]),
                             bound_kind=kind, bound=float(b), margin=float(c[7])))
BR = pd.DataFrame(rows)
A = BR[BR.bound_kind == "lower"].reset_index(drop=True); B = BR[BR.bound_kind == "upper"].reset_index(drop=True)
colv = {"pass": "#1F3B5C", "inconclusive": "#B4451F"}


def lab(r):
    d = "ACI" if r.ds.startswith("ACI") else "ASEADOS"
    return f"{d}: {r.comp.replace('B2 T2 ', '').replace('LGBM', 'LightGBM')} (n={r.pairs:,})"


fig, (axa, axb) = plt.subplots(2, 1, figsize=(7.2, 4.4), gridspec_kw=dict(height_ratios=[4, 10], hspace=0.75))
fig.subplots_adjust(left=0.40, right=0.97)
for ax, T, lo, hi in [(axa, A, 0.40, 1.04), (axb, B, -0.002, 0.056)]:
    y = np.arange(len(T))[::-1]
    for yi, (_, r) in zip(y, T.iterrows()):
        c = colv[r.verdict]
        ax.plot([r.bound, r["diff"]], [yi, yi], color=c, lw=1.6, solid_capstyle="butt", zorder=2)
        ax.plot(r.bound, yi, "|", ms=7, mew=1.3, color=c, zorder=3)
        ax.plot(r["diff"], yi, "o", ms=5, color=c, mfc="white" if r.verdict != "pass" else c, zorder=4)
    ax.axvline(T.margin.iloc[0], color="#6B6B6B", ls="--", lw=0.9, zorder=1)
    ax.set_yticks(y); ax.set_yticklabels([lab(r) for _, r in T.iterrows()])
    ax.set_xlim(lo, hi); ax.set_ylim(-0.7, len(T) - 0.3); ax.tick_params(axis="y", length=0)
axa.text(0.505, -0.55, "margin 0.5", fontsize=7, color="#6B6B6B", va="bottom")
axb.text(0.0495, -0.55, "margin 0.05", fontsize=7, color="#6B6B6B", ha="right", va="bottom")
i = B.index[B.verdict == "inconclusive"][0]
axb.annotate("inconclusive: only 59 changed flows", xy=(0.0012, len(B) - 1 - i), xytext=(0.010, len(B) - 1 - i),
             fontsize=7, color="#B4451F", va="center", arrowprops=dict(arrowstyle="-", color="#B4451F", lw=0.6))
axa.set_xlabel("Difference in rule-violation rate (dot) with lower 95% bound (tick)")
axb.set_xlabel("Difference in rule-violation rate (dot) with upper 95% bound (tick)")
axa.set_title("Invalid flows: the frozen rules fire (pass if lower bound > 0.5)")
axb.set_title("Realizable attacks: the rules stay silent (pass if upper bound < 0.05)")
letter(axa, "a", -0.62, 1.08); letter(axb, "b", -0.62, 1.03)
save(fig, "Fig5_bridge_round3")
print("written to", OUT)
