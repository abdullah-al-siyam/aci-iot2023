"""Draws Figure 1 (study overview) and Figure 4 (real-capture replay) of the manuscript.

Usage (from the repository root):
    python make_figures_v7.py results/pcap_real figures_v7

Inputs (written by pcap_real/step5b_knobs.py, step5c_tolerance.py, step5_v23.py and step6_realized.py):
    step5b_knobs.json, step5c_tolerance.json, step5_v23_summary.json,
    step6_v22_summary.json, step6_v23_summary.json
Outputs: Fig1_overview.{png,pdf}, Fig4_real_capture.{png,pdf} (PNG at 600 dpi).
"""
import json
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.lines import Line2D
from matplotlib.patches import FancyBboxPatch

plt.rcParams.update({"font.size": 9, "axes.labelsize": 9, "axes.titlesize": 9,
                     "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 7,
                     "pdf.fonttype": 42, "axes.spines.top": False, "axes.spines.right": False,
                     "legend.frameon": False, "axes.titlelocation": "left"})


def save(fig, out, name):
    fig.savefig(os.path.join(out, name + ".png"), dpi=600, bbox_inches="tight")
    fig.savefig(os.path.join(out, name + ".pdf"), bbox_inches="tight")
    plt.close(fig)


def panel_letter(ax, letter):
    ax.text(-0.18, 1.02, letter, transform=ax.transAxes, fontsize=10, fontweight="bold", va="bottom")


def figure1(out):
    W, H, bw, bh = 7.2, 3.5, 1.42, 0.92
    xs = [0.88, 2.44, 4.00, 5.56]
    yA, yU, yD = 2.45, 1.30, 0.15
    A_ = dict(fc="#EEF2F7", ec="#1F3B5C")
    D_ = dict(fc="#FBEDE6", ec="#B4451F")
    U_ = dict(fc="#F2F2F2", ec="#6B6B6B")
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, W)
    ax.set_ylim(0, H)
    ax.axis("off")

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
    box(xs[1], yA, bw, bh, "Mutation model", "Knobs applied to the\nflow record; features\nrecomputed (v2.2)", **A_)
    box(xs[2], yA, bw, bh, "Attacks", "Black-box, white-box,\ntransfer (realizable);\nfeature-space PGD\n(reference only)", **A_)
    box(xs[3], yA, bw, bh, "Detectors", "8 flow-based models;\n2 IoT datasets and\nCSE-CIC-IDS2018", **A_)
    for i in range(3):
        arrow(xs[i] + bw, yA + bh / 2, xs[i + 1], yA + bh / 2)
    box(xs[0], yU, 2 * bw + 0.14, bh, "Packet replay",
        "Mutations replayed as packets on synthetic\ntraces and real CSE-CIC-IDS2018 captures,\n"
        "re-extracted and compared with the model", **U_)
    box(xs[2], yU, bw, bh, "Mined-rule audit", "EIM rules from the\nflow tables, tested in\na pre-registered\nbridge study", **U_)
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
    save(fig, out, "Fig1_overview")


def figure4(res, out):
    load = lambda f: json.load(open(os.path.join(res, f)))
    s5b, s5c, s23 = load("step5b_knobs.json"), load("step5c_tolerance.json"), load("step5_v23_summary.json")
    s6 = {v: load(f"step6_{v}_summary.json") for v in ("v22", "v23")}
    K = ["padding", "dummies", "slowdown", "all"]
    v22s = [s5b["ok_by_knob"][k] for k in K]
    v22t = [s5c["A_tol_by_knob"][k] for k in K]
    v23s = [s23["A_strict_by_knob"][k] for k in K]
    v23t = [s23["A_tol_by_knob"][k] for k in K]
    print("within 1%:  v2.2", v22s, " v2.3", v23s)
    print("within 2 us: v2.2", v22t, " v2.3", v23t)

    fig, (a, b) = plt.subplots(1, 2, figsize=(7.2, 3.2), gridspec_kw=dict(width_ratios=[1.15, 1], wspace=0.30))
    xs = np.arange(4)
    C22, C23, CR = "#7A7A7A", "#1F3B5C", "#B4451F"
    for off, s, t, c, mk in [(-0.12, v22s, v22t, C22, "o"), (0.12, v23s, v23t, C23, "s")]:
        for i in range(4):
            a.plot([xs[i] + off] * 2, [s[i], t[i]], color=c, lw=1.0, zorder=2)
        a.plot(xs + off, s, ls="none", marker=mk, ms=5.5, color=c, mec=c, zorder=3)
        a.plot(xs + off, t, ls="none", marker=mk, ms=5.5, mfc="white", mec=c, mew=1.2, zorder=3)
    a.axhline(0.931, ls=(0, (3, 2)), lw=0.8, color=CR, zorder=1)
    a.set_xticks(xs)
    a.set_xticklabels(["Padding", "Dummies", "Slow-down", "All three"])
    a.set_xlim(-0.45, 3.45)
    a.set_ylim(0.38, 1.04)
    a.set_ylabel("Mutated real flows matching\non every feature")
    a.set_title("Mutation model against real captures")
    h = [Line2D([], [], marker="o", color=C22, ls="none", ms=5.5),
         Line2D([], [], marker="o", mfc="white", mec=C22, mew=1.2, ls="none", ms=5.5),
         Line2D([], [], color=CR, ls=(0, (3, 2)), lw=0.8),
         Line2D([], [], marker="s", color=C23, ls="none", ms=5.5),
         Line2D([], [], marker="s", mfc="white", mec=C23, mew=1.2, ls="none", ms=5.5)]
    a.legend(h, ["v2.2, within 1%", "v2.2, within 2 \u00b5s", "synthetic (0.931)", "v2.3, within 1%",
                 "v2.3, within 2 \u00b5s"], loc="upper left", bbox_to_anchor=(-0.02, -0.12), ncol=2,
             handletextpad=0.3, columnspacing=1.0)
    panel_letter(a, "a")

    keys = ["Standard LightGBM", "Full ARCADE (LightGBM)"]
    pos = {("v22", 0): 0, ("v23", 0): 1, ("v22", 1): 2.5, ("v23", 1): 3.5}
    for (v, j), xp in pos.items():
        d = s6[v][keys[j]]
        c = C22 if v == "v22" else C23
        mk = "o" if v == "v22" else "s"
        f_, r_ = d["robust_detection_feature_level"], d["robust_detection_realized"]
        print(v, keys[j], "feature level", f_, "realized", r_, "same decision", d["decision_agreement"])
        b.plot([xp, xp], [f_, r_], color=c, lw=1.0, zorder=2)
        b.plot(xp, f_, marker=mk, ms=6, mfc="white", mec=c, mew=1.2, ls="none", zorder=3)
        b.plot(xp, r_, marker=mk, ms=6, color=c, ls="none", zorder=3)
        b.text(xp, min(f_, r_) - 0.07, f"same\n{d['decision_agreement'] * 100:.1f}%", ha="center", va="top",
               fontsize=7, color="#333333")
    b.set_xticks([0, 1, 2.5, 3.5])
    b.set_xticklabels(["v2.2", "v2.3", "v2.2", "v2.3"])
    for xc, nm in [(0.5, "Standard\nLightGBM"), (3.0, "Full ARCADE\n(LightGBM)")]:
        b.text(xc, -0.11, nm, ha="center", va="top", fontsize=8, transform=b.get_xaxis_transform())
    b.set_xlim(-0.6, 4.1)
    b.set_ylim(0, 1.08)
    b.set_yticks([0, 0.25, 0.5, 0.75, 1.0])
    b.set_ylabel("Attacked flows detected")
    b.set_title("Black-box attack realized as packets")
    hb = [Line2D([], [], marker="o", mfc="white", mec="#333333", mew=1.2, ls="none", ms=6),
          Line2D([], [], marker="o", color="#333333", ls="none", ms=6)]
    b.legend(hb, ["feature level", "realized as packets"], loc="lower right", handletextpad=0.3)
    panel_letter(b, "b")
    save(fig, out, "Fig4_real_capture")


if __name__ == "__main__":
    res = sys.argv[1] if len(sys.argv) > 1 else "results/pcap_real"
    out = sys.argv[2] if len(sys.argv) > 2 else "figures_v7"
    os.makedirs(out, exist_ok=True)
    figure1(out)
    figure4(res, out)
    print("written to", out)
