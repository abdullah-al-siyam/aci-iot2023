"""v3 predicates (PREREGISTRATION_v3 draft, criteria V1 and V2). Fixed before any v3 run.

Differences from eval_reduced.py (v2): the reduced output now has a `derived` list, and the v3 grammar can state
offset bounds. A hidden rule counts as present if it is in a basis OR derived from the basis. Flag predicates
accept `X_cnt <= fwd_pkts+bwd_pkts+k` with k <= 0 (k = 0 is the v2 form; k < 0 the tighter offset form).
"""
import re

LE_N = re.compile(r"^(\w+_cnt) ≤ fwd_pkts\+bwd_pkts([+-]\d+)?$")


ACI_H3 = {"subflow_fwd_byts": "fwd_bytes", "subflow_bwd_byts": "bwd_bytes", "subflow_fwd_pkts": "fwd_pkts"}
SUBFLOW_PAIRS = [{"subflow_fwd_pkts", "fwd_pkts"}, {"subflow_fwd_byts", "fwd_bytes"},
                 {"subflow_bwd_pkts", "bwd_pkts"}, {"subflow_bwd_byts", "bwd_bytes"}]


def _flag_bounds(order):
    out = []
    for r in order:
        m = LE_N.match(r)
        if m and int(m.group(2) or 0) <= 0: out.append(m.group(1))
    return out


def rules(R):
    eqs = [r["relation"] for r in R["global_basis"] + R["conditional_basis"]] + [d["relation"] for d in R.get("derived", [])]
    order = [r["relation"] for r in R["order_rules"]]
    copies = [set(c) for c in R["copies"]]
    return eqs, order, copies


def hidden_v3(ds, R, discoverable=None, detail=None):
    """discoverable: set of features with >= 5 distinct values on the discovery half (computed by the runner);
    detail: optional dict that receives the H3 instance bookkeeping."""
    eqs, order, copies = rules(R)
    H, H3_detail = {}, (detail if detail is not None else {})
    # H1: the condition count and the three length features must be of the SAME direction (backreference \1)
    H["H1 sample std (ddof=1)"] = any(re.match(r"^if (fwd|bwd)_pkts = 2: \1_len_std = 0\.70\d*·\(\1_len_max − \1_len_min\)$", e) for e in eqs)
    H["H2 first packet counted twice"] = any(e.startswith(("pkt_len_mean =", "pkt_size_avg =")) and "pkt_size_avg" in e and "pkt_len_mean" in e
                                             and "fwd_pkts+bwd_pkts" in e and re.search(r"g = u/\(u[+-]1\)", e) for e in eqs)
    if ds == "aci":
        # H3 (ACI): every documented instance subflow_x = floor(x / n), x in {fwd_bytes, bwd_bytes, fwd_pkts}, with the
        # target matched to ITS numerator. An instance whose target takes < MIN_DISTINCT (5) values on the discovery
        # half cannot be declared by the grammar (v1.1 rule): "not discoverable", not counted. If at least one
        # instance is discoverable, ALL discoverable instances must be recovered; if none is, H3 = None (not assessable).
        need = [t for t in ACI_H3 if discoverable is None or t in discoverable]
        got = [t for t in need if any(re.match(rf"^{t} = floor\({ACI_H3[t]} / \(fwd_pkts\+bwd_pkts\+0\)\)$", e) for e in eqs)]
        H["H3 subflow = floor(x / n)"] = (len(got) == len(need)) if need else None
        H3_detail.update(recovered=got, discoverable=need, not_discoverable=[t for t in ACI_H3 if t not in need])
        H["H4 per-packet flag counts"] = "ack_cnt" in _flag_bounds(order) and "ack_cnt ∈ {0, 1}" not in order
    else:
        # H3 (ASEADOS): all four documented pairs must be in copy classes (PREREGISTRATION.md ground truth)
        H["H3 subflow = copy of totals"] = all(any(pair <= c for c in copies) for pair in SUBFLOW_PAIRS)
        H["H4 first-packet flags"] = all(f"{f} ∈ {{0, 1}}" in order for f in ("syn_cnt", "fin_cnt")) and \
            any(o in order for o in ("fin_cnt·syn_cnt = 0", "syn_cnt·fin_cnt = 0"))
    return H


def summarize(H):
    """True = recovered, False = not recovered, None = not assessable. A criterion passes only if every rule was
    assessable AND recovered; any None makes it 'not passed (not assessable)'."""
    rec = [k for k, v in H.items() if v is True]; fail = [k for k, v in H.items() if v is False]
    na = [k for k, v in H.items() if v is None]
    status = "passed" if not fail and not na else ("not passed (not assessable)" if not fail else "not passed")
    return dict(recovered=rec, not_recovered=fail, not_assessable=na, score=f"{len(rec)}/{len(H)}", status=status)


def lab_flags_v3(R, value):
    """V2 flag predicates. count: some X_cnt <= n+k (k <= 0) and ack_cnt not binary.
    first: ack_cnt or syn_cnt binary, and no ack_cnt <= n+k (k <= 0) bound."""
    _, order, _ = rules(R)
    fb = _flag_bounds(order)
    if value == "count":
        return bool(fb) and "ack_cnt ∈ {0, 1}" not in order
    return any(o in order for o in ("ack_cnt ∈ {0, 1}", "syn_cnt ∈ {0, 1}")) and "ack_cnt" not in fb


# ------------------------------------------------------------------ CSE-CIC-IDS2018 (criterion V9, CSE2018_GROUND_TRUTH.md)
FLAG_COLS = ["fin_cnt", "syn_cnt", "rst_cnt", "psh_cnt", "ack_cnt", "urg_cnt", "cwr_cnt", "ece_cnt"]
DIRECT_TOL, DIRECT_SHARE = 1e-3, 0.999


def _close(a, b):
    import numpy as np
    return np.abs(a - b) <= DIRECT_TOL * np.maximum(1.0, np.maximum(np.abs(a), np.abs(b)))


def cse_direct(F, X):
    """Direct tests of the code-derived predictions G1-G5 on the HOLD-OUT half, independent of EIM. A prediction
    enters the V9 ground truth only if its direct test confirms it on this file; otherwise it is reported as
    'not confirmed in this file' (e.g. a different CICFlowMeter build) and is not counted."""
    import numpy as np
    c = {f: X[:, i] for i, f in enumerate(F)}
    has = lambda *fs: all(f in c for f in fs)
    out = {}
    if has("fwd_pkts", "fwd_len_std", "fwd_len_max", "fwd_len_min"):
        m = c["fwd_pkts"] == 2
        out["G1"] = bool(m.sum() >= 500 and _close(c["fwd_len_std"][m], (c["fwd_len_max"][m] - c["fwd_len_min"][m]) / np.sqrt(2)).mean() >= DIRECT_SHARE)
    if has("pkt_size_avg", "pkt_len_mean", "fwd_pkts", "bwd_pkts"):
        n = c["fwd_pkts"] + c["bwd_pkts"]; m = n > 0
        out["G2"] = bool(_close(c["pkt_size_avg"][m] * n[m], c["pkt_len_mean"][m] * (n[m] + 1)).mean() >= DIRECT_SHARE)
    pairs = [(t, x) for t, x in (("subflow_fwd_pkts", "fwd_pkts"), ("subflow_fwd_byts", "fwd_bytes"),
                                 ("subflow_bwd_pkts", "bwd_pkts"), ("subflow_bwd_byts", "bwd_bytes")) if has(t, x)]
    if pairs: out["G3"] = bool(all(_close(c[t], c[x]).mean() >= DIRECT_SHARE for t, x in pairs))
    flags = [f for f in FLAG_COLS if f in c]
    if flags: out["G4"] = bool(all(np.isin(c[f], (0.0, 1.0)).mean() >= DIRECT_SHARE for f in flags))
    if has("fwd_psh") and flags and len(np.unique(c["fwd_psh"])) > 1:
        out["G4b"] = bool(sum(_close(c["fwd_psh"], c[f]).mean() >= DIRECT_SHARE for f in flags) == 1)
    if has("fwd_act_data_pkts", "fwd_pkts"):
        d = c["fwd_pkts"] - 1 - c["fwd_act_data_pkts"]
        out["G5"] = bool((d >= 0).all() and (d == 0).mean() >= 0.01)
    return out


def cse_truth(R, direct):
    """V9 predicates on the reduced output; None = not assessable (prediction not confirmed by its direct test)."""
    eqs, order, copies = rules(R)
    cls = lambda f: next((c for c in copies if f in c), {f})
    H = {}
    H["G1 sample std (ddof=1)"] = hidden_v3("cse2018", R)["H1 sample std (ddof=1)"]
    H["G2 first packet counted twice"] = hidden_v3("cse2018", R)["H2 first packet counted twice"]
    H["G3 subflow = copy of totals"] = all(any(p <= c for c in copies) for p in SUBFLOW_PAIRS)
    flag_bin = lambda f: any(f"{g} ∈ {{0, 1}}" in order for g in cls(f))
    nonconst = R.get("discoverable_binary", FLAG_COLS)
    H["G4 first-packet flag columns binary"] = bool(nonconst) and all(flag_bin(f) for f in FLAG_COLS if f in nonconst)
    H["G4b Fwd PSH Flags = exactly one flag-count column"] = len(cls("fwd_psh") & set(FLAG_COLS)) == 1
    H["G5 fwd_act_data_pkts <= fwd_pkts - 1"] = "fwd_act_data_pkts ≤ fwd_pkts-1" in order
    key = {"G1": "G1 sample std (ddof=1)", "G2": "G2 first packet counted twice", "G3": "G3 subflow = copy of totals",
           "G4": "G4 first-packet flag columns binary", "G4b": "G4b Fwd PSH Flags = exactly one flag-count column",
           "G5": "G5 fwd_act_data_pkts <= fwd_pkts - 1"}
    return {key[g]: (H[key[g]] if direct.get(g) else None) for g in key}
