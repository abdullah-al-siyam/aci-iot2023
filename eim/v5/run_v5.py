"""The ONLY entry point for v5 dataset runs (PREREGISTRATION_v5). Verifies the v5 manifest and the data file.
  python3 -m eim.v5.run_v5 --ds cic2017"""
import os, sys, json, time, argparse
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim.v5 import freeze_v5 as FZ


def run(ds, depth=2, seed=0):
    man = FZ.verify(datasets=[ds])
    from eim import mine as MN
    from eim.v3.units import unit_map
    from eim.v3.mine_v3 import mine
    from eim.v5.reduce_v5 import reduce_v5
    from eim.v5.data_v5 import load
    from eim.v5 import eval_v5 as EV
    from eim.v3.eval_reduced_v3 import cse_direct, FLAG_COLS
    F, disc, hold = load(ds, seed=seed)
    M, inv, timing = mine("cse2018", F, disc, unit_map("cse2018", F))
    t1 = time.time()
    res = reduce_v5("cse2018", F, disc, hold, M, inv, np.random.default_rng(0), depth)
    timing["reduce"] = round(time.time() - t1, 1)
    res["distinct_counts"] = {F[i]: int(len(np.unique(disc[:, i]))) for i in range(len(F))}
    res["discoverable"] = [f for f, n in res["distinct_counts"].items() if n >= MN.MIN_DISTINCT]
    res["discoverable_binary"] = [f for f in FLAG_COLS if f in F and len(np.unique(disc[:, F.index(f)])) > 1]
    direct = cse_direct(F, hold)
    H, det, v3pred = EV.cic_v5(res, F, hold, disc, direct)
    res["Y3"] = dict(direct_tests=direct, rules=H, detail=det, v3_regex_predicates=v3pred, fresh=True, **EV.summarize(H))
    res.update(timing=timing, dataset=ds, depth=depth, seed=seed, n_rows_half=[len(disc), len(hold)], manifest_created_utc=man["created_utc"])
    out = os.path.join(ROOT, "eim", "out", "v5"); os.makedirs(out, exist_ok=True)
    json.dump(res, open(os.path.join(out, f"reduced_{ds}_d{depth}_s{seed}.json"), "w"), indent=1, default=float)
    return res


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--ds", nargs="+", required=True)
    a = ap.parse_args()
    for ds in a.ds:
        r = run(ds); print(ds, r["log"], r["Y3"]["status"], r["Y3"]["direct_tests"], flush=True)
