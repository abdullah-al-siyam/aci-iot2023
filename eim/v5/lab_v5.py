"""v4 lab runner (PREREGISTRATION_v4 sec. 4-5): FRESH seeds 31 (discovery), 32 (check), 33 (random flows),
12,000 flows per family (v3: 8,000) so that the backward two-packet subpopulation is large enough to assess the std
convention. Mining: frozen v3 miner (eim/v3/mine_v3.py). Reduction: eim/v4/reduce_v4.py (v3 + C1 speed + C2 support).
Scoring: W1 recall (eim/v4/eval_v4.lab_v4) and W2 precision (as v3 V3).

  python3 -m eim.v5.lab_v5 run [--part 0 --of 2]   # refuses unless the v4 manifest verifies
  python3 -m eim.v5.lab_v5 score
  python3 -m eim.v5.lab_v5 smoke                   # seeds 911-913, small sets, mechanics only, no scores
"""
import os, sys, json, time, argparse
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim.v5 import freeze_v5 as FZ

SEED_DISC, SEED_CHECK, SEED_RAND = 41, 42, 43
STUDY_SEEDS = {SEED_DISC, SEED_CHECK, SEED_RAND}
N_PER_FAM, N_RAND = 12000, 20000
OUT = os.path.join(ROOT, "eim", "out", "v5", "lab")
SMOKE = os.path.join(ROOT, "eim", "out", "v5", "smoke")
CAP_S = 6 * 3600          # compute cap per variant on the analysis machine (reported; a variant over it is "not finished")


def traffic(sd, sc, sr, n_per_fam, n_rand):
    from eim.v3.lab_v3 import traffic as T3
    return T3(sd, sc, sr, n_per_fam, n_rand)


def run_variant(v, T, depth=2):
    from eim import lab as LB, mine as MN
    from eim.v3.units import unit_map
    from eim.v3.mine_v3 import mine
    from eim.v5.reduce_v5 import reduce_v5 as reduce_v4
    from eim.v3.lab_v3 import rate, xhash
    t0 = time.time()
    F, X = LB.extract(T["disc"], v)
    disc, hold = LB.split(X)
    M, inv, timing = mine("lab", F, disc, unit_map("lab", F))
    t1 = time.time()
    R = reduce_v4("lab", F, disc, hold, M, inv, np.random.default_rng(0), depth)
    timing["reduce"] = round(time.time() - t1, 1)
    R["distinct_counts"] = {F[i]: int(len(np.unique(disc[:, i]))) for i in range(len(F))}
    R["discoverable"] = [f for f, n in R["distinct_counts"].items() if n >= MN.MIN_DISTINCT]
    R["input_sha256"] = dict(disc=xhash(X))
    for key, name in (("rand", "v3_rate"), ("check", "check_rate")):
        F2, X2 = LB.extract(T[key], v); assert F2 == F
        X2 = X2[np.isfinite(X2).all(1)]; R["input_sha256"][key] = xhash(X2)
        for r in R["global_basis"]:
            q, ok = rate(r, M, X2); r[name], r[name + "_holds"] = q, ok
    from eim.v4.eval_v4 import lab_v4
    R["W1"], R["W1_detail"] = lab_v4(R, v, F, hold, disc)            # saved with the output; re-computed by `score`
    R.update(variant=v, F=F, n_rows=len(X), timing=dict(timing, total=round(time.time() - t0, 1)), depth=depth)
    return R


def vname(v):
    from eim.lab import vname as vn
    return vn(v)


def cmd_run(part=0, of=1, depth=2, order=None):
    man = FZ.verify()
    from eim.lab import VARIANTS
    os.makedirs(OUT, exist_ok=True)
    T = None
    for k in (order if order else range(len(VARIANTS))):
        if order is None and k % of != part: continue
        v = VARIANTS[k]; path = os.path.join(OUT, f"reduced_{vname(v)}_d{depth}.json"); lock = path + ".lock"
        if os.path.exists(path): continue
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY); os.write(fd, str(os.getpid()).encode()); os.close(fd)
        except FileExistsError:
            continue
        if T is None: T = traffic(SEED_DISC, SEED_CHECK, SEED_RAND, N_PER_FAM, N_RAND)
        R = run_variant(v, T, depth); R["manifest_created_utc"] = man["created_utc"]
        json.dump(R, open(path, "w"), indent=1, default=float); os.remove(lock)
        print(vname(v), R["log"], R["W1"], R["timing"]["total"], flush=True)


def precision(R):
    G = R["global_basis"]; good = sum(bool(r.get("v3_rate_holds")) for r in G)
    return dict(n=len(G), hold=good, share=round(good / len(G), 3) if G else None, pass_=bool(G) and good / len(G) >= 0.9)


def cmd_score(depth=2):
    FZ.verify()
    from eim.lab import VARIANTS
    from eim.v4.eval_v4 import summarize
    R, missing = {}, []
    for v in VARIANTS:
        p = os.path.join(OUT, f"reduced_{vname(v)}_d{depth}.json")
        if os.path.exists(p): R[vname(v)] = json.load(open(p))
        else: missing.append(vname(v))
    flat = {f"{n}:{k}": x for n, r in R.items() for k, x in r["W1"].items()}
    for n in missing:                                   # an unfinished variant counts as 4 not-recovered conventions
        for k in ("ddof", "dup", "subflow", "flags"): flat[f"{n}:{k}"] = False
    n_ass = sum(x is not None for x in flat.values()); n_rec = sum(x is True for x in flat.values())
    n_fail = sum(x is False for x in flat.values())
    over = [n for n, r in R.items() if r["timing"]["total"] > CAP_S]          # v5: the cap is applied by the scorer
    for n in over:
        for k in list(flat):
            if k.startswith(n + ":"): flat[k] = False
    n_ass = sum(x is not None for x in flat.values()); n_rec = sum(x is True for x in flat.values())
    n_fail = sum(x is False for x in flat.values())
    W1 = dict(recovered=n_rec, not_recovered=n_fail, not_assessable=64 - n_ass, assessable=n_ass, missing_variants=missing,
              over_cap=over, pass_=(n_fail == 0 and n_ass >= 56), detail=flat)
    W2 = {n: precision(r) for n, r in R.items()}
    rep = dict(W1=W1, W2=dict(per_variant=W2, pass_=(not missing) and all(x["pass_"] for x in W2.values())),
               runtime_s={n: r["timing"]["total"] for n, r in R.items()},
               secondary_check_seed32={n: sum(bool(g.get("check_rate_holds")) for g in r["global_basis"]) for n, r in R.items()})
    json.dump(rep, open(os.path.join(OUT, f"lab_score_v5_d{depth}.json"), "w"), indent=1)
    print("W1", n_rec, "/", 64, "assessable", n_ass, "pass", W1["pass_"], "| W2 pass", rep["W2"]["pass_"])


def cmd_smoke(n_per_fam=200, n_rand=1500):
    from eim.lab import VARIANTS
    seeds = (921, 922, 923); assert not STUDY_SEEDS & set(seeds) and not {21, 22, 23, 31, 32, 33} & set(seeds)
    os.makedirs(SMOKE, exist_ok=True)
    T = traffic(*seeds, n_per_fam, n_rand)
    out = dict(note="SMOKE: pipeline check on non-study seeds; mechanics only", seeds=seeds, variants={})
    for v in (VARIANTS[0], VARIANTS[-1]):
        R = run_variant(v, T)
        out["variants"][vname(v)] = dict(log=R["log"], timing=R["timing"], W1_computed=sorted(R["W1"]), keys=sorted(R))
    json.dump(out, open(os.path.join(SMOKE, "lab_smoke_v5.json"), "w"), indent=1, default=float)
    print(json.dumps({k: x["log"] for k, x in out["variants"].items()}, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("cmd", choices=["run", "score", "smoke"])
    ap.add_argument("--part", type=int, default=0); ap.add_argument("--of", type=int, default=1)
    ap.add_argument("--order", type=int, nargs="*"); ap.add_argument("--depth", type=int, default=2)
    a = ap.parse_args()
    {"run": lambda: cmd_run(a.part, a.of, a.depth, a.order), "score": lambda: cmd_score(a.depth), "smoke": cmd_smoke}[a.cmd]()
