"""Synthetic acceptance tests for the v3 DRAFT code. Uses only generated data with known rules (no study data).

Planted rules (CICFlowMeter-style names, so the CICFlowMeter unit map applies):
  P1 flow_pkts_s = 1e6 * (n - 1) / flow_duration            -> needs the new offset term (inverse form)
  P2 flow_iat_mean = flow_duration / (n - 1)                  -> v1.1 ratio form
  P3 flow_iat_mean = 1e6 / flow_pkts_s follows from P1, P2 but is NOT expressible in the grammar (no constant term);
     kept as a check that no basis rule links the two without flow_duration
  P8 fwd_iat_tot = 0.5 * flow_duration                       -> with P2 implies fwd_iat_tot = 0.5*flow_iat_mean*(n-1),
                                                                 which IS expressible: must be DERIVED (depth 2), not in basis
  P4 ack_cnt <= n - 1, tight, never equal to n                -> offset inequality (lab flags=count failure)
  P5 subflow_fwd_pkts == fwd_pkts                             -> copy class; no output may use the non-representative
  P6 fwd_len_min = 0 on 99.6% of rows                         -> degenerate lhs: no rule may have it as lhs
  P7 bwd_pkts_blk: count, nonzero on 0.05% of rows            -> rate identities with (duration + bwd_pkts_blk) are
                                                                 unit-inconsistent and must not survive
Run: python3 -m eim.v3.test_synthetic
"""
import os, sys, json, time
import numpy as np, pandas as pd
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim.v3.units import unit_map
from eim.v3.mine_v3 import mine
from eim.v3.reduce_v3 import reduce_v3


def split(X, seed=0):
    """Same split as eim.lab.split (halves, seed 0); local copy so this test needs no lab/pcap_val code."""
    X = X[np.isfinite(X).all(1)]
    rng = np.random.default_rng(seed); idx = rng.permutation(len(X)); h = len(X) // 2
    return X[idx[:h]], X[idx[h:]]


def make(N=8000, seed=7):
    g = np.random.default_rng(seed)
    fwd = g.integers(1, 30, N); bwd = g.integers(1, 30, N); n = fwd + bwd
    dur = g.integers(2_000, 2_000_000, N).astype(float)
    df = pd.DataFrame(dict(
        flow_duration=dur, fwd_pkts=fwd, bwd_pkts=bwd, subflow_fwd_pkts=fwd,
        fwd_bytes=fwd * g.integers(40, 1500, N), bwd_bytes=bwd * g.integers(40, 1500, N),
        flow_pkts_s=1e6 * (n - 1) / dur, flow_iat_mean=dur / (n - 1), fwd_iat_tot=0.5 * dur,
        ack_cnt=np.maximum(0, n - 1 - g.binomial(3, 0.5, N)),
        fwd_len_min=np.where(g.random(N) < 0.996, 0, g.integers(1, 60, N)),
        fwd_len_max=g.integers(60, 1500, N),
        bwd_pkts_blk=np.where(g.random(N) < 0.0005, g.integers(1, 3, N), 0),
        syn_cnt=g.integers(0, 2, N)))
    return df


def main():
    df = make(); F = list(df.columns)
    disc, hold = split(df.to_numpy(np.float64))
    U = unit_map("aci", F)
    t0 = time.time(); M, inv, timing = mine("synthetic", F, disc, U)
    res = reduce_v3("aci", F, disc, hold, M, inv, np.random.default_rng(0), depth=2)
    rel = lambda part: [r["relation"] for r in res[part]]
    allrules = rel("global_basis") + rel("conditional_basis") + rel("order_rules")
    derived = [d["relation"] for d in res["derived"]]
    checks = {
        "P1 offset inverse rule present (basis or derived)": any(r.startswith("flow_pkts_s =") and "fwd_pkts+bwd_pkts-1" in r for r in allrules + derived),
        "P2 iat ratio rule present (basis or derived)": any(r.startswith("flow_iat_mean =") and "flow_duration" in r and "fwd_pkts+bwd_pkts" in r for r in allrules + derived),
        "P3 iat = c/pkts_s not in basis (derived or absent)": not any(set(["flow_iat_mean", "flow_pkts_s"]) <= set(r.replace("·", " ").replace("/", " ").replace("(", " ").replace(")", " ").split()) and "flow_duration" not in r for r in rel("global_basis")),
        "P8 fwd_iat_tot via flow_iat_mean is derived, not basis": any(d["relation"].startswith("fwd_iat_tot =") and "flow_iat_mean" in d["relation"] for d in res["derived"]) and not any(r.startswith("fwd_iat_tot =") and "flow_iat_mean" in r for r in rel("global_basis")),
        "P4 ack_cnt <= n-1 present": "ack_cnt ≤ fwd_pkts+bwd_pkts-1" in allrules,
        "P5 no non-representative feature in output": not any("subflow_fwd_pkts" in r for r in allrules + derived),
        "P5 copy class reported": any(set(c) == {"fwd_pkts", "subflow_fwd_pkts"} for c in res["copies"]),
        "P6 no rule with degenerate lhs fwd_len_min": not any(r.startswith("fwd_len_min ") for r in allrules),
        "P7 no duration+bwd_pkts_blk rule": not any("flow_duration+bwd_pkts_blk" in r or "bwd_pkts_blk+flow_duration" in r for r in allrules),
    }
    report = dict(checks=checks, all_pass=all(checks.values()), log=res["log"], dropped=res["dropped"], timing=timing,
                  runtime_s=round(time.time() - t0, 1), global_basis=rel("global_basis"), derived=res["derived"],
                  order_rules=rel("order_rules")[:40], conditional_basis=rel("conditional_basis")[:40])
    os.makedirs(os.path.join(ROOT, "eim", "v3", "out"), exist_ok=True)
    json.dump(report, open(os.path.join(ROOT, "eim", "v3", "out", "test_synthetic.json"), "w"), indent=1, ensure_ascii=False)
    for k, v in checks.items(): print("PASS" if v else "FAIL", k)
    print("log", res["log"]); print("dropped", res["dropped"])
    print("global basis", rel("global_basis")); print("derived", [(d["relation"], d["derived_from"]) for d in res["derived"]][:10])
    return report


if __name__ == "__main__":
    main()
