"""The ONLY entry point for v4 dataset runs (PREREGISTRATION_v4). Verifies the v4 manifest and the dataset's files.

  python3 -m eim.v4.run_v4 --ds cse2018thu aci aseados
cse2018thu is fresh (W3); aci and aseados are re-runs on v3 data, labelled NOT FRESH (W5)."""
import os, sys, json, time, argparse
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim.v4 import freeze_v4 as FZ


def run(ds, depth=2, seed=0):
    man = FZ.verify(datasets=[ds])
    from eim import mine as MN
    from eim.v3.units import unit_map
    from eim.v3.mine_v3 import mine
    from eim.v4.reduce_v4 import reduce_v4
    from eim.v4.data_v4 import load
    from eim.v4 import eval_v4 as EV
    F, disc, hold = load(ds, seed=seed)
    unit_ds = "cse2018" if ds == "cse2018thu" else ds
    M, inv, timing = mine(unit_ds, F, disc, unit_map(unit_ds, F))
    t1 = time.time()
    res = reduce_v4(unit_ds, F, disc, hold, M, inv, np.random.default_rng(0), depth)
    timing["reduce"] = round(time.time() - t1, 1)
    res["distinct_counts"] = {F[i]: int(len(np.unique(disc[:, i]))) for i in range(len(F))}
    res["discoverable"] = [f for f, n in res["distinct_counts"].items() if n >= MN.MIN_DISTINCT]
    if ds in ("aci", "aseados"):
        H, det, v3pred = EV.known_v4(ds, res, F, hold, disc)
        res["W5"] = dict(rules=H, detail=det, v3_regex_predicates=v3pred, fresh=False, **EV.summarize(H))
    else:
        from eim.v3.eval_reduced_v3 import cse_direct, FLAG_COLS
        res["discoverable_binary"] = [f for f in FLAG_COLS if f in F and len(np.unique(disc[:, F.index(f)])) > 1]
        direct = cse_direct(F, hold)
        H, det, v3pred = EV.cse_v4(res, F, hold, disc, direct)
        res["W3"] = dict(direct_tests=direct, rules=H, detail=det, v3_regex_predicates=v3pred, fresh=True, **EV.summarize(H))
    res.update(timing=timing, dataset=ds, depth=depth, seed=seed, manifest_created_utc=man["created_utc"])
    out = os.path.join(ROOT, "eim", "out", "v4"); os.makedirs(out, exist_ok=True)
    json.dump(res, open(os.path.join(out, f"reduced_{ds}_d{depth}_s{seed}.json"), "w"), indent=1, default=float)
    return res


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--ds", nargs="+", required=True)
    ap.add_argument("--depth", type=int, default=2); ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    for ds in a.ds:
        r = run(ds, a.depth, a.seed); print(ds, r["log"], r.get("W3", r.get("W5"))["status"], flush=True)
