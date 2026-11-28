"""The ONLY entry point for v3 runs on study data. Verifies the freeze manifest (eim/v3/freeze.py) first.

  python3 -m eim.v3.run_v3 --ds aci aseados [--depth 2] [--seed 0]
"""
import os, sys, json, argparse
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim.v3 import freeze


def run(ds, depth=2, seed=0):
    man = freeze.verify(datasets=[ds])                 # raises unless code AND this dataset's files are frozen, unchanged
    from eim import mine as MN
    for d_, f_ in (("uwf", MN.UWF_FILE), ("cse2018", MN.CSE_FILE)):
        if ds == d_ and os.path.relpath(f_, ROOT) not in man["data"][ds]:
            raise SystemExit(f"{ds}: loader would read an unhashed file")
    if ds in MN.BLIND:                                 # the loader must read exactly the hashed file
        used = next(p for p in MN.BLIND[ds] if os.path.exists(p))
        if os.path.relpath(used, ROOT) not in man["data"][ds]: raise SystemExit(f"{ds}: loader would read an unhashed file {used}")
    from eim import mine as MN
    from eim.v3.units import unit_map
    from eim.v3.mine_v3 import mine
    from eim.v3.reduce_v3 import reduce_v3
    F, disc, hold = MN.load(ds, seed=seed)
    M, inv, timing = mine(ds, F, disc, unit_map(ds, F))
    res = reduce_v3(ds, F, disc, hold, M, inv, np.random.default_rng(0), depth)
    # audit evidence for the discoverability rule (V1 H3): distinct values of every feature on the discovery half
    res["distinct_counts"] = {F[i]: int(len(np.unique(disc[:, i]))) for i in range(len(F))}
    res["discoverable"] = [f for f, n in res["distinct_counts"].items() if n >= MN.MIN_DISTINCT]
    if ds in ("aci", "aseados"):                       # V1, scored from the saved evidence only
        from eim.v3.eval_reduced_v3 import hidden_v3, summarize
        det = {}; H = hidden_v3(ds, res, set(res["discoverable"]), det)
        res["V1"] = dict(rules=H, H3_instances=det, **summarize(H))
    if ds == "cse2018":                                # V9: direct tests on the hold-out half, then predicates
        from eim.v3.eval_reduced_v3 import cse_direct, cse_truth, summarize, FLAG_COLS
        res["discoverable_binary"] = [f for f in FLAG_COLS if f in F and len(np.unique(disc[:, F.index(f)])) > 1]
        direct = cse_direct(F, hold)
        H = cse_truth(res, direct)
        res["V9"] = dict(direct_tests=direct, rules=H, **summarize(H))
    res.update(timing=timing, dataset=ds, depth=depth, seed=seed, manifest_created_utc=man["created_utc"])
    out = os.path.join(ROOT, "eim", "out", "v3"); os.makedirs(out, exist_ok=True)
    abl = os.environ.get("EIM_ABLATE", "")
    res["ablation"] = abl or None
    tag = f"_abl-{abl.replace(',', '-')}" if abl else ""
    json.dump(res, open(os.path.join(out, f"reduced_{ds}_d{depth}_s{seed}{tag}.json"), "w"), indent=1, default=float)
    return res


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--ds", nargs="+", required=True)
    ap.add_argument("--depth", type=int, default=2); ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--ablate", default="", help="exploratory ablations A1,A2,A4,A5 (A3 = --depth 0); BASELINE_PROTOCOL_v3.md")
    a = ap.parse_args()
    if a.ablate: os.environ["EIM_ABLATE"] = a.ablate                   # read by mine_v3 / reduce_v3 at import
    for ds in a.ds:
        print(ds, run(ds, a.depth, a.seed)["log"])
