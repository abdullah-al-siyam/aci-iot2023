"""V2 and V3 lab runner for EIM v3 (PREREGISTRATION_v3 draft, sections 2 and 6). Fixed before any v3 run.

V2  planted-convention recall: traffic seed 21 (pcap_val families), extracted by each of the 16 variants of the
    parameterised reference extractor (eim.lab.features), mined (eim/v3/mine_v3.py) and reduced (eim/v3/reduce_v3.py),
    scored with recovered_v3() below: 4 switch values per variant x 16 variants = 64.
V3  precision: every global-basis rule of a variant is evaluated on random-flow traffic (eim/v3/random_flows.py,
    seed 23) extracted by the SAME variant; a rule holds if it holds on >= 99.9% of its support (inequalities 100%).
    Pass per variant: >= 90% of global-basis rules hold; an empty global basis counts as NOT passed.
Secondary (reported, not a criterion): hold rate of every global-basis rule on fresh family traffic, seed 22.

  python3 -m eim.v3.lab_v3 run  [--part 0 --of 2]   # study seeds: refuses unless the freeze manifest verifies
  python3 -m eim.v3.lab_v3 score
  python3 -m eim.v3.lab_v3 smoke                    # pipeline check only: seeds 901-903, small sets, no scores

Smoke runs use seeds >= 900 that are never study seeds, write to eim/out/v3/smoke/, and record only mechanics (sizes,
logs, timing). They compute no V2/V3 score, so they cannot inform the protocol.
"""
import os, sys, json, time, hashlib, argparse, re
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim.v3 import freeze

SEED_DISC, SEED_CHECK, SEED_RAND = 21, 22, 23
STUDY_SEEDS = {SEED_DISC, SEED_CHECK, SEED_RAND}
N_PER_FAM, N_RAND = 8000, 20000                 # 7 families x 8,000 flows (as v2.2); 20,000 random flows
OUT = os.path.join(ROOT, "eim", "out", "v3", "lab")
SMOKE = os.path.join(ROOT, "eim", "out", "v3", "smoke")
SUBFLOW = {"subflow_fwd_byts": "fwd_bytes", "subflow_bwd_byts": "bwd_bytes",
           "subflow_fwd_pkts": "fwd_pkts", "subflow_bwd_pkts": "bwd_pkts"}


def xhash(X): return hashlib.sha256(np.ascontiguousarray(X).tobytes()).hexdigest()


def traffic(seed_disc, seed_check, seed_rand, n_per_fam, n_rand):
    from eim import lab as LB
    from eim.v3 import random_flows as RF
    fam, _ = LB.gen_traffic(seed_disc, n_per_fam)
    chk, _ = LB.gen_traffic(seed_check, n_per_fam)
    return dict(disc=fam, check=chk, rand=RF.gen(seed_rand, n_rand))


def rate(r, M, X):
    from eim.v3.reduce_v3 import rel_masks, need_of
    ok, sup = rel_masks(r["spec"], r["c"] if r["c"] is not None else 1.0, M, X)
    if not sup.sum(): return None, False
    q = float(ok.sum() / sup.sum())
    return q, q >= need_of(r["spec"])


def run_variant(v, T, depth=2):
    from eim import lab as LB, mine as MN
    from eim.v3.units import unit_map
    from eim.v3.mine_v3 import mine
    from eim.v3.reduce_v3 import reduce_v3
    t0 = time.time()
    F, X = LB.extract(T["disc"], v)
    disc, hold = LB.split(X)
    U = unit_map("lab", F)
    M, inv, timing = mine("lab", F, disc, U)
    R = reduce_v3("lab", F, disc, hold, M, inv, np.random.default_rng(0), depth)
    R["distinct_counts"] = {F[i]: int(len(np.unique(disc[:, i]))) for i in range(len(F))}
    R["discoverable"] = [f for f, n in R["distinct_counts"].items() if n >= MN.MIN_DISTINCT]
    R["input_sha256"] = dict(disc=xhash(X))
    for key, name in (("rand", "v3_rate"), ("check", "check_rate")):
        F2, X2 = LB.extract(T[key], v); assert F2 == F
        X2 = X2[np.isfinite(X2).all(1)]; R["input_sha256"][key] = xhash(X2)
        for r in R["global_basis"]:
            q, ok = rate(r, M, X2); r[name], r[name + "_holds"] = q, ok
    R.update(variant=v, F=F, n_rows=len(X), timing=dict(timing, total=round(time.time() - t0, 1)), depth=depth)
    return R


# ------------------------------------------------------------------ V2 predicates (fixed before any v3 run)
def recovered_v3(R, v):
    from eim.v3.eval_reduced_v3 import rules, lab_flags_v3
    eqs, order, copies = rules(R)
    disc = set(R.get("discoverable", SUBFLOW))
    res = {}
    lo, hi = (0.70, 0.71) if v["ddof"] == 1 else (0.495, 0.505)
    res[f"ddof={v['ddof']}"] = any(
        (m := re.match(r"^if (fwd|bwd)_pkts = 2: \1_len_std = ([0-9.]+)·\(\1_len_max − \1_len_min\)$", e)) and lo <= float(m.group(2)) <= hi
        for e in eqs)
    if v["dup"] == "yes":
        res["dup=yes"] = any(set(re.findall(r"[a-z][a-z0-9_]*_[a-z0-9_]+", e)) == {"pkt_len_mean", "pkt_size_avg", "fwd_pkts", "bwd_pkts"}
                             and re.search(r"g = u/\(u[+-]1\)", e) for e in eqs)
    else:
        res["dup=no"] = any({"pkt_len_mean", "pkt_size_avg"} <= c for c in copies)
    if v["subflow"] == "floor":
        need = [t for t in SUBFLOW if t in disc]          # instances the grammar can declare (>= 5 distinct values)
        res["subflow=floor"] = all(                         # None = not assessable (no discoverable instance)
            any(re.match(rf"^{t} = floor\({SUBFLOW[t]} / \(fwd_pkts\+bwd_pkts\+0\)\)$", e) for e in eqs) for t in need) if need else None
    else:
        res["subflow=total"] = all(any({t, x} <= c for c in copies) for t, x in SUBFLOW.items())
    res[f"flags={v['flags']}"] = lab_flags_v3(R, v["flags"])
    return res


def v3_precision(R):
    G = R["global_basis"]
    good = sum(bool(r.get("v3_rate_holds")) for r in G)
    return dict(n=len(G), hold=good, share=round(good / len(G), 3) if G else None, pass_=bool(G) and good / len(G) >= 0.9)


# ------------------------------------------------------------------ commands
def vname(v):
    from eim.lab import vname as vn
    return vn(v)


def cmd_run(part=0, of=1, depth=2):
    man = freeze.verify()                                     # study seeds only after the freeze
    from eim.lab import VARIANTS
    os.makedirs(OUT, exist_ok=True)
    T = traffic(SEED_DISC, SEED_CHECK, SEED_RAND, N_PER_FAM, N_RAND)
    for k, v in enumerate(VARIANTS):
        if k % of != part: continue
        abl = os.environ.get("EIM_ABLATE", "")
        path = os.path.join(OUT, f"reduced_{vname(v)}_d{depth}" + (f"_abl-{abl.replace(',', '-')}" if abl else "") + ".json")
        if os.path.exists(path): continue
        R = run_variant(v, T, depth); R["manifest_created_utc"] = man["created_utc"]
        json.dump(R, open(path, "w"), indent=1, default=float)
        print(vname(v), R["log"], flush=True)


def cmd_score(depth=2):
    freeze.verify()
    from eim.lab import VARIANTS
    R = {vname(v): json.load(open(os.path.join(OUT, f"reduced_{vname(v)}_d{depth}.json"))) for v in VARIANTS}
    from eim.v3.eval_reduced_v3 import summarize
    v2 = {n: recovered_v3(R[vname(v)], v) for v in VARIANTS for n in [vname(v)]}
    flat = {f"{n}:{k}": x for n, d in v2.items() for k, x in d.items()}
    v3 = {n: v3_precision(r) for n, r in R.items()}
    rep = dict(V2=dict(per_variant=v2, **summarize(flat)),
               V3=dict(per_variant=v3, pass_=all(x["pass_"] for x in v3.values())),
               secondary_check_seed22={n: sum(bool(g.get("check_rate_holds")) for g in r["global_basis"]) for n, r in R.items()})
    json.dump(rep, open(os.path.join(OUT, f"lab_score_v3_d{depth}.json"), "w"), indent=1)
    print("V2", rep["V2"]["score"], rep["V2"]["status"], "V3", rep["V3"]["pass_"])


def cmd_smoke(n_per_fam=200, n_rand=1500):
    """Pipeline check on non-study seeds. Records mechanics only; computes no V2/V3 score."""
    from eim.lab import VARIANTS
    seeds = (901, 902, 903); assert not STUDY_SEEDS & set(seeds)
    os.makedirs(SMOKE, exist_ok=True)
    T = traffic(*seeds, n_per_fam, n_rand)
    out = dict(note="SMOKE: pipeline check on non-study seeds; not evidence; no scores computed", seeds=seeds,
               n_per_fam=n_per_fam, n_rand=n_rand, variants={})
    for v in (VARIANTS[0], VARIANTS[-1]):
        R = run_variant(v, T)
        out["variants"][vname(v)] = dict(log=R["log"], timing=R["timing"], keys=sorted(R),
                                          rates_computed=all("v3_rate" in r and "check_rate" in r for r in R["global_basis"]),
                                          input_sha256=R["input_sha256"])
    json.dump(out, open(os.path.join(SMOKE, "lab_smoke.json"), "w"), indent=1, default=float)
    print(json.dumps({k: dict(log=x["log"], rates_computed=x["rates_computed"]) for k, x in out["variants"].items()}, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("cmd", choices=["run", "score", "smoke"])
    ap.add_argument("--part", type=int, default=0); ap.add_argument("--of", type=int, default=1)
    ap.add_argument("--depth", type=int, default=2)
    ap.add_argument("--ablate", default="", help="exploratory ablations A1,A2,A4,A5 (A3 = --depth 0)")
    a = ap.parse_args()
    if a.ablate: os.environ["EIM_ABLATE"] = a.ablate
    {"run": lambda: cmd_run(a.part, a.of, a.depth), "score": lambda: cmd_score(a.depth), "smoke": cmd_smoke}[a.cmd]()
