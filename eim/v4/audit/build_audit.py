"""Blind second-labeller audit (v4 item 3). Builds (a) the blind item list for the second labeller and (b) the
first author's labels, which are hashed and recorded BEFORE the second labeller sees anything.
Items: every global-basis AND conditional-basis rule of the six v3 seed-0 dataset runs (129 rules).
Labels (same as v2 D3 / v3 V4): convention | definitional | artefact (coincidence or dataset artefact).
  python3 eim/v4/audit/build_audit.py
"""
import os, sys, json, re, random, hashlib, csv
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
OUT = os.path.dirname(os.path.abspath(__file__))
DS = ["aci", "aseados", "unsw", "ciciot", "cse2018", "uwf"]

def author_label(ds, rel):
    """First-author label + one-line reason. Rules are checked in order; every item must match one."""
    R = [
        (r"_std = \w*var\w*\^0\.5$|^std = variance\^0\.5$", "definitional", "std is the square root of the variance"),
        (r"^(fwd|bwd)_bytes = 1·\1_len_mean·g\(\1_pkts\), g = u$", "definitional", "total = mean x count"),
        (r"^(fwd|bwd)_iat_mean = 1·\1_iat_tot·g\(\1_pkts\), g = 1/\(u-1\)$", "definitional", "mean IAT = total IAT / (n-1)"),
        (r"^flow_byts_s = 1e\+06·\(fwd_bytes\+bwd_bytes\) / flow_duration$", "definitional", "byte rate = bytes / duration (us)"),
        (r"^pkt_len_mean = 1·pkt_size_avg·g\(fwd_pkts\+bwd_pkts\), g = u/\(u\+1\)$", "convention", "first packet counted twice in pkt_len_mean (G2)"),
        (r"^if fwd_pkts = 2: fwd_len_max = 1·\(fwd_bytes − fwd_len_min\)$", "definitional", "two packets: max = total - min"),
        (r"^if fwd_pkts = 2: fwd_len_std = (0\.707107·\(fwd_len_max − fwd_len_min\)|1\.41421·\(fwd_len_max − fwd_len_mean\))$", "convention", "sample (n-1) std (G1)"),
        (r"^if fwd_pkts = 2: (fwd_bytes = 1·\(fwd_len_max − fwd_len_min\)|fwd_bytes = 2·\(fwd_len_max − fwd_len_mean\)|fwd_len_max = 2·\(fwd_len_mean − fwd_len_min\))$", "artefact", "holds only when the smaller packet has length 0"),
        (r"g\(fwd_urg\+subflow_fwd_pkts\)", "definitional", "gate = 1 exactly on unidirectional flows, where flow IAT stats equal forward IAT stats"),
        (r"^(active|idle)_(max|min) = floor\((active|idle)_\w+ / \(", "artefact", "active/idle values mostly 0 or single-period; divisor is an unrelated count"),
        (r"^flow_iat_max = [0-9.]+·idle_max(·g\(\w+\+\w+\), g = (u|1/u))?$", "definitional", "an idle period is an IAT above the activity timeout, so max IAT = max idle"),
        (r"^fwd_iat_max = [0-9.]+·idle_max", "artefact", "forward IAT max equals idle max only on a traffic-specific subpopulation"),
        (r"^if bwd_(bytes|len_max) = 1: ", "artefact", "coefficient 1.5 on a small traffic-specific subpopulation"),
        (r"^if syn_cnt = 1: flow_iat_min", "artefact", "traffic-specific timing pattern"),
        (r"^if bwd_pkts = 1: pkt_len_std = 0\.57735", "artefact", "holds for a specific three-packet length pattern"),
        (r"^bwd_pkts = 1e-06·bwd_pkts_s·g\(flow_duration\), g = u$", "definitional", "packet rate x duration = packets"),
        (r"^flow_duration = 1e\+06·\((fwd_pkts|fwd_pkts\+bwd_pkts)\) / (fwd_pkts_s|flow_pkts_s)$", "definitional", "rate = packets / duration"),
        (r"^down_up_ratio = floor\(bwd_pkts(_s)? / \(fwd_pkts(_s)?\+0\)\)$", "definitional", "down/up ratio, integer division (rates share the duration)"),
        (r"^flow_pkts_s = fwd_pkts_s \+ bwd_pkts_s$", "definitional", "flow rate = sum of directional rates"),
        (r"^subflow_(fwd|bwd)_byts = floor\(\1_bytes / \(fwd_pkts\+bwd_pkts\+0\)\)$", "convention", "subflow bytes = bytes / total packets, integer (H3)"),
        (r"^flow_duration = 1·flow_iat_mean·g\(fwd_pkts\+bwd_pkts-1\), g = u$", "definitional", "duration = mean IAT x (n-1)"),
        (r"^rate = 1·\(spkts\+dpkts-1\) / dur$", "convention", "rate uses n-1 packets (implementation choice, undocumented)"),
        (r"^tcprtt = synack \+ ackdat$", "definitional", "documented: tcprtt = synack + ackdat"),
        (r"^avg = 1·\(tot_sum\) / number$", "definitional", "average = sum / number"),
        (r"^(number = 1·\(syn_count\) / syn_flag_number|(ack|rst|fin)_count = 1·\w+·g\(\w+\), g = u)$", "convention", "count = flag value x packet number: an aggregation choice of the extractor, not implied by the documented definitions"),
    ]
    for pat, lab, why in R:
        if re.search(pat, rel): return lab, why
    raise SystemExit(f"no label rule for {ds}: {rel}")

items = []
for ds in DS:
    d = json.load(open(os.path.join(ROOT, f"eim/out/v3/reduced_{ds}_d2_s0.json")))
    for part in ("global_basis", "conditional_basis"):
        for r in d[part]:
            items.append(dict(dataset=ds, basis=part.split("_")[0], relation=r["relation"], kind=r["kind"],
                              scope=r.get("scope"), support_rows=r.get("support"), hold_rate=round(r.get("hold_rate") or 0, 4)))
random.Random(2026).shuffle(items)
for i, it in enumerate(items, 1): it["id"] = f"R{i:03d}"
author = {it["id"]: dict(zip(("label", "reason"), author_label(it["dataset"], it["relation"]))) for it in items}

blind = [{k: it[k] for k in ("id", "dataset", "relation", "support_rows", "hold_rate")} for it in items]
json.dump(dict(items=items), open(os.path.join(OUT, "audit_items_full.json"), "w"), indent=1)
json.dump(dict(items=blind), open(os.path.join(OUT, "audit_items_blind.json"), "w"), indent=1)
p = os.path.join(OUT, "labels_author.json")
json.dump(dict(labeller="first author (Claude-assisted, against CICFlowMeter / dataset documentation)", labels=author), open(p, "w"), indent=1, sort_keys=True)
h = hashlib.sha256(open(p, "rb").read()).hexdigest()
open(os.path.join(OUT, "labels_author.sha256"), "w").write(f"{h}  labels_author.json\n")
with open(os.path.join(OUT, "audit_sheet_blind.csv"), "w", newline="") as f:
    w = csv.writer(f); w.writerow(["ID", "Dataset", "Rule", "Rows in support", "Hold rate", "Label", "Notes"])
    for b in blind: w.writerow([b["id"], b["dataset"], b["relation"], b["support_rows"], b["hold_rate"], "", ""])
from collections import Counter
print(len(items), "items;", Counter(a["label"] for a in author.values()), "; sha256", h)
print("global:", Counter((it["dataset"], author[it["id"]]["label"]) for it in items if it["basis"] == "global"))
