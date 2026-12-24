"""Draw Figures 2, 3, 7 and 8 of the manuscript (the other five come from make_paper_figures.py).

Usage:
    python make_extra_figures.py ACI_RAW_CSV REPO_DIR [OUT_DIR]

ACI_RAW_CSV  the raw ACI-IoT-2023.csv (for Fig. 3, the capture-clock leak)
REPO_DIR     repository root with src/prep.py, results/roc_perclass/ and results/defense_ext/
OUT_DIR      output folder (default: figures/ next to this script)
"""
import glob
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.dates as mdates
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
from sklearn.metrics import roc_curve

RAW, REPO = Path(sys.argv[1]), Path(sys.argv[2])
OUT = Path(sys.argv[3]) if len(sys.argv) > 3 else Path(__file__).resolve().parent / "figures"
OUT.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(REPO))
from src.prep import fix_aci_timestamp  # noqa: E402

plt.rcParams.update({"font.size": 9, "axes.titlesize": 9, "axes.labelsize": 9, "legend.fontsize": 8,
                     "xtick.labelsize": 7, "ytick.labelsize": 7, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.titlelocation": "left", "legend.frameon": False,
                     "savefig.bbox": "tight", "pdf.fonttype": 42})


def letter(ax, s, dx, dy):
    ax.text(dx, dy, s, transform=ax.transAxes, fontsize=10, fontweight="bold", va="bottom")


def save(fig, stem, raster_dpi=None):
    fig.savefig(OUT / f"{stem}.png", dpi=600)
    fig.savefig(OUT / f"{stem}.pdf", **({"dpi": raster_dpi} if raster_dpi else {}))
    plt.close(fig)


# ---------- Figure 2: mutation schematic (illustration, made-up packet sizes)
fwd = [(0.0, 0, "SYN"), (1.0, 0, "ACK"), (2.0, 300, "data"), (4.0, 300, "data"), (6.0, 300, "data")]
bwd = [(0.5, 0, "SYN-ACK"), (2.5, 800, "data"), (4.5, 600, "data"), (6.5, 0, "ACK")]
alpha, pad, dummies, HDR = 1.5, 200, [(0.15, 40), (0.30, 40)], 40
cF, cB, cP, cD = "#1F3B5C", "#6B6B6B", "#E8A33D", "#B4451F"
fig, axes = plt.subplots(2, 1, figsize=(7.2, 3.6), sharex=True, gridspec_kw=dict(hspace=0.45))
for t, b, _ in fwd:
    axes[0].bar(t, b + HDR, width=0.12, color=cF, lw=0)
for t, b, _ in bwd:
    axes[0].bar(t, -(b + HDR), width=0.12, color=cB, lw=0)
axes[0].set_title("Original flow")
for t, b, k in fwd:
    axes[1].bar(t * alpha, b + HDR, width=0.12, color=cF, lw=0)
    if k == "data":
        axes[1].bar(t * alpha, pad, bottom=b + HDR, width=0.12, color=cP, lw=0)
for t, b in dummies:
    axes[1].bar(t, b + HDR, width=0.12, facecolor="white", edgecolor=cD, hatch="////", lw=0.8)
for t, b, k in bwd:
    axes[1].bar(t * alpha if k != "SYN-ACK" else t, -(b + HDR), width=0.12, color=cB, lw=0)
axes[1].set_title("Mutated flow: padding, two dummy packets, slow-down \u03b1 = 1.5")
for ax in axes:
    ax.axhline(0, color="black", lw=0.6); ax.set_ylim(-1000, 820); ax.set_yticks([-800, -400, 0, 400])
    ax.set_yticklabels(["800", "400", "0", "400"]); ax.set_ylabel("Bytes"); ax.set_xlim(-0.4, 10.2)
    ax.text(-0.35, 780, "attacker \u2191", fontsize=7, va="top", color=cF)
    ax.text(-0.35, -980, "victim \u2193", fontsize=7, va="bottom", color=cB)
axes[1].set_xlabel("Time (arbitrary units)")
axes[1].annotate("dummies after the first packet:\nvictim discards, sensor counts", xy=(0.3, 90), xytext=(0.9, 640),
                 fontsize=7, color=cD, arrowprops=dict(arrowstyle="-", color=cD, lw=0.6), va="center")
axes[1].annotate("padding on data packets", xy=(6.0, 520), xytext=(6.35, 690), fontsize=7, color="#9A6A12",
                 arrowprops=dict(arrowstyle="-", color="#9A6A12", lw=0.6), va="center")
axes[1].annotate("replies follow the slower schedule", xy=(6.75, -440), xytext=(7.4, -800), fontsize=7, color=cB,
                 arrowprops=dict(arrowstyle="-", color=cB, lw=0.6), va="center")
axes[0].legend(handles=[Patch(color=cF, label="Attacker packet"), Patch(color=cB, label="Victim packet"),
                        Patch(color=cP, label="Padding"),
                        Patch(facecolor="white", edgecolor=cD, hatch="////", label="Dummy packet")],
               loc="lower right", ncol=2, handlelength=1.2, columnspacing=1.0)
letter(axes[0], "a", -0.09, 1.06); letter(axes[1], "b", -0.09, 1.06)
save(fig, "Fig2_mutation_schematic")

# ---------- Figure 3: capture clock in ACI-IoT-2023
raw = pd.read_csv(RAW, usecols=["Timestamp", "Idle Max", "Label"], low_memory=False)
raw["ts"], _ = fix_aci_timestamp(raw["Timestamp"].astype(str))
raw["Idle Max"] = pd.to_numeric(raw["Idle Max"], errors="coerce")
s = raw.dropna(subset=["ts", "Idle Max"]).sample(100000, random_state=0)
grp = {"OS Scan": "Recon", "Ping Sweep": "Recon", "Port Scan": "Recon", "Vulnerability Scan": "Recon"}
s["cls"] = s.Label.map(lambda x: grp.get(x, x))
s["idle_dt"] = pd.to_datetime(s["Idle Max"], unit="us")
order = ["Benign", "Recon", "ICMP Flood", "DNS Flood", "SYN Flood", "UDP Flood", "Slowloris", "Dictionary Attack"]
cols = {"Benign": "#1F3B5C", "Recon": "#E8A33D", "ICMP Flood": "#B4451F", "DNS Flood": "#7A5195",
        "SYN Flood": "#2A9D8F", "UDP Flood": "#8C564B", "Slowloris": "#D62728", "Dictionary Attack": "#6B6B6B"}
fig, (axa, axb) = plt.subplots(1, 2, figsize=(7.2, 3.0), gridspec_kw=dict(width_ratios=[1, 1.15], wspace=0.62))
for c in order:
    q = s[s.cls == c]
    axa.scatter(q.ts, q.idle_dt, s=1.5, color=cols[c], lw=0, rasterized=True)
lo, hi = s.ts.min(), s.ts.max()
axa.plot([lo, hi], [lo + pd.Timedelta(hours=4), hi + pd.Timedelta(hours=4)], ls="--", color="#999999", lw=0.8, zorder=0)
axa.text(0.04, 0.95, "Spearman 1.000\nIdle Max = start time + 4.000 h", transform=axa.transAxes, fontsize=7, va="top")
fmt = mdates.DateFormatter("%b %d")
for ax in (axa, axb):
    ax.xaxis.set_major_locator(mdates.DayLocator()); ax.xaxis.set_major_formatter(fmt)
axa.yaxis.set_major_locator(mdates.DayLocator()); axa.yaxis.set_major_formatter(fmt)
axa.set_xlabel("Flow start time (dataset timestamp)"); axa.set_ylabel("Idle Max read as Unix time (\u00b5s)")
axa.set_title("Idle Max is the capture clock")
for i, c in enumerate(order):
    q = s[s.cls == c]
    axb.scatter(q.ts, np.full(len(q), i) + np.random.default_rng(i).uniform(-0.3, 0.3, len(q)), s=1.0,
                color=cols[c], lw=0, rasterized=True)
axb.set_yticks(range(len(order))); axb.set_yticklabels(order); axb.invert_yaxis(); axb.tick_params(axis="y", length=0)
axb.set_xlabel("Flow start time (dataset timestamp)"); axb.set_title("Classes occupy separate time slots")
for ax in (axa, axb):
    plt.setp(ax.get_xticklabels(), rotation=30, ha="right")
letter(axa, "a", -0.30, 1.04); letter(axb, "b", -0.62, 1.04)
save(fig, "Fig3_leak_clock", raster_dpi=600)

# ---------- Figure 7: per-class robust detection on ACI-IoT-2023
CL = ["DNS Flood", "Dictionary Attack", "ICMP Flood", "Recon", "SYN Flood", "Slowloris", "UDP Flood"]
pc = pd.concat([pd.read_csv(f) for f in sorted(glob.glob(str(REPO / "results/roc_perclass/pc_*.csv")))], ignore_index=True)
ext = pd.concat([pd.read_csv(f) for f in glob.glob(str(REPO / "results/defense_ext/defense_aci_*_s*.csv"))])
vals = {}
for bb in ["LGBM", "MLP"]:
    q = pc[(pc.dataset == "aci") & (pc.backbone == bb)]
    for tag in ["Standard", "ARCADE"]:
        vals[(bb, tag)] = [q[f"{tag} PS-BB high robust_detection [{c}]"].mean() for c in CL]
for bb in ["RF", "XGB"]:
    q = ext[ext.backbone == bb]
    for tag, v in [("Standard", "Standard"), ("ARCADE", "ARCADE (M1+M2+M3, full)")]:
        vals[(bb, tag)] = [q[q.variant == v][f"PS-BB high robust_detection [{c}]"].mean() for c in CL]
bbs, BBL = ["LGBM", "MLP", "RF", "XGB"], {"LGBM": "LightGBM", "MLP": "MLP", "RF": "RF", "XGB": "XGBoost"}
fig, axes = plt.subplots(1, 2, figsize=(6.9, 2.9), sharey=True, gridspec_kw=dict(wspace=0.05))
for ax, tag, t in zip(axes, ["Standard", "ARCADE"], ["Standard training", "Full ARCADE"]):
    M = np.array([vals[(b, tag)] for b in bbs]).T
    im = ax.imshow(M, cmap="cividis", vmin=0, vmax=1, aspect="auto")
    for i in range(M.shape[0]):
        for j in range(M.shape[1]):
            ax.text(j, i, f"{M[i, j]:.2f}", ha="center", va="center", fontsize=7, color="white" if M[i, j] < 0.4 else "black")
    ax.set_xticks(range(4)); ax.set_xticklabels([BBL[b] for b in bbs])
    ax.set_yticks(range(len(CL))); ax.set_yticklabels(CL); ax.set_title(t, x=0.06)
    for sp in ax.spines.values():
        sp.set_visible(False)
    ax.tick_params(length=0)
cb = fig.colorbar(im, ax=axes, fraction=0.03, pad=0.015); cb.set_label("Robust detection"); cb.set_ticks([0, 0.5, 1])
letter(axes[0], "a", -0.47, 1.04); letter(axes[1], "b", -0.01, 1.04)
save(fig, "Fig7_perclass_aci")

# ---------- Figure 8: ROC under attack
cS, cA = "#5E6B78", "#B4451F"
fig, axes = plt.subplots(2, 2, figsize=(7.2, 5.2), sharex=True, sharey=True, gridspec_kw=dict(wspace=0.08, hspace=0.32))
names = {("aci", "LGBM"): "ACI-IoT-2023, LightGBM", ("aci", "MLP"): "ACI-IoT-2023, MLP",
         ("aseados", "LGBM"): "ASEADOS-SDN-IoT, LightGBM", ("aseados", "MLP"): "ASEADOS-SDN-IoT, MLP"}
for ax, key in zip(axes.flat, names):
    ds, bb = key
    z = np.load(REPO / f"results/roc_perclass/scores_{ds}_{bb}_s0.npz")
    q = pc[(pc.dataset == ds) & (pc.backbone == bb)]
    lines = []
    for tag, c in [("Standard", cS), ("ARCADE", cA)]:
        for st, ls in [("clean", "--"), ("attacked", "-")]:
            neg, pos = z[f"{tag}_benign"], z[f"{tag}_pool_{st}"]
            f_, t_, _ = roc_curve(np.r_[np.zeros(len(neg)), np.ones(len(pos))], np.r_[neg, pos])
            ax.plot(f_, t_, ls=ls, color=c, lw=1.2)
            lines.append(f"{tag}, {st}: {q[f'{tag} AUC {st}'].mean():.3f}")
    ax.plot([0, 1], [0, 1], color="#CCCCCC", lw=0.6, zorder=0)
    ax.text(0.97, 0.04, "AUC (mean over seeds)\n" + "\n".join(lines), transform=ax.transAxes, ha="right", va="bottom", fontsize=7)
    ax.set_title(names[key]); ax.set_xlim(0, 1); ax.set_ylim(0, 1.01)
for ax in axes[1]:
    ax.set_xlabel("False positive rate (Benign test flows)")
for ax in axes[:, 0]:
    ax.set_ylabel("True positive rate\n(attack pool)")
fig.legend(handles=[Line2D([], [], color=cS, ls="--", label="Standard, clean pool"),
                    Line2D([], [], color=cS, ls="-", label="Standard, attacked pool"),
                    Line2D([], [], color=cA, ls="--", label="Full ARCADE, clean pool"),
                    Line2D([], [], color=cA, ls="-", label="Full ARCADE, attacked pool")],
           loc="lower center", ncol=4, bbox_to_anchor=(0.5, -0.01), handlelength=2.2, columnspacing=1.2)
fig.subplots_adjust(bottom=0.16)
for ax, l in zip(axes.flat, "abcd"):
    letter(ax, l, -0.12 if l in "ac" else -0.05, 1.04)
save(fig, "Fig8_roc_attack")
print("written to", OUT)
