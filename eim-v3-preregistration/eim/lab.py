"""Controlled lab for EIM (PREREGISTRATION_v2 §4b as amended by v2.2).

Synthetic traffic (7 pcap_val families) is extracted by 16 variants of the reference extractor
(std ddof x first-packet duplication x subflow convention x flag convention). EIM (frozen miner + v2.1
reduction) runs on every variant; C1-C3 are scored with the predicates fixed in PREREGISTRATION_v2.2.

  python3 -m eim.lab gen                     # traffic sets (seed 11 discovery, seed 12 for C3) + header check
  python3 -m eim.lab run  --part 0 --of 2    # mine + reduce a share of the variants
  python3 -m eim.lab score [--tag _n150]
"""
import os, sys, json, time, pickle, argparse, itertools, re
import numpy as np, pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from eim import mine as MN
from eim.reduce import reduce as REDUCE, rel_masks
from pcap_val.extractor import ACTIVE_TIMEOUT_US, FLAGS

LAB = os.path.join(ROOT, "eim", "out", "lab"); os.makedirs(LAB, exist_ok=True)
FLAG_BITS = {"F": 1, "S": 2, "R": 4, "P": 8, "A": 16, "U": 32, "E": 64, "C": 128}
VARIANTS = [dict(ddof=d, dup=u, subflow=s, flags=f) for d in (0, 1) for u in ("no", "yes")
            for s in ("total", "floor") for f in ("first", "count")]
vname = lambda v: f"d{v['ddof']}-dup{v['dup']}-sf{v['subflow']}-fl{v['flags']}"
N_PER_FAM = 8000


# ------------------------------------------------------------------ traffic
def _records(f):
    """Packet records of one generated Flow, header lengths computed analytically."""
    out = []
    for r in f.pk:
        p = r["p"]
        if f.proto == "tcp":
            from scapy.all import TCP
            opts = p[TCP].options
            olen = {0: 0, 3: 12, 5: 20}[len(opts)]
            hdr, fl, win = 20 + olen, sum(FLAG_BITS[c] for c in r["flags"]), 64240
        else:
            hdr, fl, win = 8, 0, 0
        out.append(dict(t=float(r["t"]), dir=int(r["fwd"]), pay=int(r["pay"]), hdr=hdr, flags=fl, win=win))
    out.sort(key=lambda x: x["t"])
    first = out[0]["dir"]
    for x in out:
        x["dir"] = int(x["dir"] == first)
    return out


def gen_traffic(seed, n):
    import pcap_val.validate_mutator as V
    V.rng = np.random.default_rng(seed)
    flows, fam = [], []
    for fi, fname in enumerate(V.FAMILY_OF):
        for i in range(n):
            flows.append(_records(V.gen(fname, i))); fam.append(fname)
    return flows, fam


def header_check(n=100):
    """Analytic records == scapy-built records (pcap_val.extractor._pkt_record) on 7*n flows."""
    import pcap_val.validate_mutator as V
    from pcap_val.extractor import _pkt_record
    from scapy.all import Ether
    V.rng = np.random.default_rng(99); bad = tot = 0
    for fname in V.FAMILY_OF:
        for i in range(n):
            f = V.gen(fname, i); a = _records(f)
            b = []
            for r in f.pk:
                p = Ether(bytes(r["p"])); p.time = r["t"] / 1e6; q = _pkt_record(p); b.append(q)
            b.sort(key=lambda x: x["t"])
            for x, y in zip(a, b):
                tot += 1
                bad += (x["pay"], x["hdr"], x["flags"], x["win"]) != (y["pay"], y["hdr"], y["flags"], y["win"])
    return dict(packets=tot, mismatches=bad)


# ------------------------------------------------------------------ parameterised extractor
def _st(v, ddof):
    v = np.asarray(v, dtype=np.float64)
    if len(v) == 0:
        return 0.0, 0.0, 0.0, 0.0
    sd = float(v.std(ddof=ddof)) if len(v) > 1 else 0.0
    return float(v.mean()), sd, float(v.max()), float(v.min())


def features(pk, ddof, dup, subflow, flags):
    t = np.round(np.array([r["t"] for r in pk]) - pk[0]["t"])
    fw = [r for r in pk if r["dir"] == 1]; bw = [r for r in pk if r["dir"] == 0]
    tf = np.round(np.array([r["t"] for r in fw]) - pk[0]["t"]); tb = np.round(np.array([r["t"] for r in bw]) - pk[0]["t"])
    fl = [r["pay"] for r in fw]; bl = [r["pay"] for r in bw]; al = [r["pay"] for r in pk]
    S = lambda v: _st(v, ddof)
    o = {}; nf, nb = len(fw), len(bw); n = nf + nb
    dur = float(t[-1] - t[0])
    o["flow_duration"] = dur; o["fwd_pkts"] = nf; o["bwd_pkts"] = nb
    o["fwd_bytes"] = float(sum(fl)); o["bwd_bytes"] = float(sum(bl))
    o["fwd_len_mean"], o["fwd_len_std"], o["fwd_len_max"], o["fwd_len_min"] = S(fl)
    o["bwd_len_mean"], o["bwd_len_std"], o["bwd_len_max"], o["bwd_len_min"] = S(bl)
    sec = max(dur, 1.0) / 1e6
    o["flow_byts_s"] = (o["fwd_bytes"] + o["bwd_bytes"]) / sec; o["flow_pkts_s"] = n / sec
    o["fwd_pkts_s"] = nf / sec; o["bwd_pkts_s"] = nb / sec
    o["flow_iat_mean"], o["flow_iat_std"], o["flow_iat_max"], o["flow_iat_min"] = S(np.diff(t))
    fi, bi = np.diff(tf), np.diff(tb)
    o["fwd_iat_tot"] = float(fi.sum()); o["fwd_iat_mean"], o["fwd_iat_std"], o["fwd_iat_max"], o["fwd_iat_min"] = S(fi)
    o["bwd_iat_tot"] = float(bi.sum()); o["bwd_iat_mean"], o["bwd_iat_std"], o["bwd_iat_max"], o["bwd_iat_min"] = S(bi)
    o["fwd_hdr_len"] = float(sum(r["hdr"] for r in fw)); o["bwd_hdr_len"] = float(sum(r["hdr"] for r in bw))
    L = al + [al[0]] if dup == "yes" else al
    o["pkt_len_min"] = float(min(al)); o["pkt_len_max"] = float(max(al))
    o["pkt_len_mean"] = float(np.mean(L))
    o["pkt_len_var"] = float(np.var(L, ddof=ddof)) if len(L) > 1 else 0.0
    o["pkt_len_std"] = float(np.sqrt(o["pkt_len_var"]))
    o["pkt_size_avg"] = float(sum(L)) / n
    o["down_up_ratio"] = float(nb // nf) if nf > 0 else 0.0
    o["fwd_seg_avg"] = o["fwd_len_mean"]; o["bwd_seg_avg"] = o["bwd_len_mean"]
    o["fwd_act_data_pkts"] = float(sum(1 for x in fl if x >= 1))
    o["fwd_seg_min"] = float(min(r["hdr"] for r in fw)) if fw else 0.0
    o["init_fwd_win"] = float(fw[0]["win"]) if fw else 0.0; o["init_bwd_win"] = float(bw[0]["win"]) if bw else 0.0
    if flags == "count":
        for f, b in FLAGS.items():
            o[f"{f}_cnt"] = float(sum(1 for r in pk if r["flags"] & b))
        o["fwd_psh"] = float(any(r["flags"] & FLAGS["psh"] for r in fw)); o["bwd_psh"] = float(any(r["flags"] & FLAGS["psh"] for r in bw))
        o["fwd_urg"] = float(any(r["flags"] & FLAGS["urg"] for r in fw)); o["bwd_urg"] = float(any(r["flags"] & FLAGS["urg"] for r in bw))
    else:
        for f, b in FLAGS.items():
            o[f"{f}_cnt"] = float(bool(pk[0]["flags"] & b))
        o["fwd_psh"] = o["psh_cnt"]; o["bwd_psh"] = 0.0; o["fwd_urg"] = o["urg_cnt"]; o["bwd_urg"] = 0.0
    if subflow == "floor":
        dn = max(n, 1)
        o["subflow_fwd_pkts"] = float(nf // dn); o["subflow_fwd_byts"] = float(o["fwd_bytes"] // dn)
        o["subflow_bwd_pkts"] = float(nb // dn); o["subflow_bwd_byts"] = float(o["bwd_bytes"] // dn)
    else:
        o["subflow_fwd_pkts"] = float(nf); o["subflow_fwd_byts"] = o["fwd_bytes"]
        o["subflow_bwd_pkts"] = float(nb); o["subflow_bwd_byts"] = o["bwd_bytes"]
    act, idl = [], []; s = e = t[0]
    for x in t[1:]:
        if x - e > ACTIVE_TIMEOUT_US:
            if e - s > 0: act.append(e - s)
            idl.append(x - e); s = e = x
        else:
            e = x
    if e - s > 0: act.append(e - s)
    o["active_mean"], o["active_std"], o["active_max"], o["active_min"] = S(act)
    o["idle_mean"], o["idle_std"], o["idle_max"], o["idle_min"] = S(idl)
    return o


def extract(flows, v):
    df = pd.DataFrame([features(f, **v) for f in flows])
    return list(df.columns), df.to_numpy(np.float64)


# ------------------------------------------------------------------ mine + reduce (frozen code paths)
def split(X, seed=0):
    X = X[np.isfinite(X).all(1)]
    rng = np.random.default_rng(seed); idx = rng.permutation(len(X)); h = len(X) // 2
    disc, hold = X[idx[:h]], X[idx[h:]]
    disc = disc[rng.choice(len(disc), min(MN.N_DISC, len(disc)), replace=False)]
    hold = hold[rng.choice(len(hold), min(MN.N_DISC, len(hold)), replace=False)]
    return disc, hold


def mine_reduce(F, X):
    t0 = time.time()
    disc, hold = split(X)
    M = MN.Miner(F, disc)
    for fn in (M.linear_sum_power, M.ratio_family, M.ordering_pairs, M.conditional, M.inequalities, M.domains_exclusions):
        fn()
    inv = MN.dedupe(M.found)
    for i in inv:
        i["hold_rate"] = M.evaluate(i, hold, F)
        i["spec"] = [int(x) if isinstance(x, np.integer) else x for x in i["spec"]]
    inv = json.loads(json.dumps(inv, default=float))
    t_mine = time.time() - t0
    R = REDUCE(F, disc, hold, M, inv, np.random.default_rng(0))
    out = dict(F=F, n_rows=len(X), n_declared=len(inv), log=R["log"], copies=R["copies"],
               runtime=dict(mine=round(t_mine, 1), total=round(time.time() - t0, 1)),
               **{k: [dict(relation=r["relation"], kind=r["kind"], features=r["features"], c=r.get("c"), spec=r["spec"])
                      for r in R[k]] for k in ("global_basis", "conditional_basis", "order_rules")})
    return out, M


def l2_rate(r, M, X):
    ok, sup = rel_masks(r["spec"], r["c"] if r["c"] is not None else 1.0, M, X)
    return float(ok.sum() / sup.sum()) if sup.sum() else None


# ------------------------------------------------------------------ commands
def cmd_gen():
    hc = header_check(); print("header check", hc, flush=True)
    for seed in (11, 12):
        t = time.time(); flows, fam = gen_traffic(seed, N_PER_FAM)
        pickle.dump(dict(flows=flows, fam=fam), open(os.path.join(LAB, f"traffic_s{seed}.pkl"), "wb"))
        print("seed", seed, len(flows), "flows", round(time.time() - t, 1), "s", flush=True)
    json.dump(hc, open(os.path.join(LAB, "header_check.json"), "w"))


def cmd_run(part, of, n150=False):
    A = pickle.load(open(os.path.join(LAB, "traffic_s11.pkl"), "rb"))
    flows, fam = A["flows"], np.array(A["fam"])
    tag = ""
    if n150:
        keep = np.concatenate([np.where(fam == f)[0][:150] for f in dict.fromkeys(fam)])
        flows = [flows[i] for i in keep]; tag = "_n150"
    B = None if n150 else pickle.load(open(os.path.join(LAB, "traffic_s12.pkl"), "rb"))["flows"]
    for k, v in enumerate(VARIANTS):
        if k % of != part: continue
        name = vname(v); path = os.path.join(LAB, f"reduced_{name}{tag}.json")
        if os.path.exists(path): continue
        t = time.time(); F, X = extract(flows, v)
        out, M = mine_reduce(F, X); out["variant"] = v
        if B is not None:
            F2, X2 = extract(B, v); assert F2 == F
            for r in out["global_basis"]:
                r["l2_hold_rate"] = l2_rate(r, M, X2[np.isfinite(X2).all(1)])
        json.dump(out, open(path, "w"), indent=1, default=float)
        print(name + tag, out["log"], f"{time.time() - t:.0f}s", flush=True)


# ------------------------------------------------------------------ scoring (predicates of PREREGISTRATION_v2.2)
SWITCH_FEATS = {
    "ddof": lambda f: f.endswith("_std") or f.endswith("_var"),
    "dup": lambda f: f in ("pkt_len_mean", "pkt_size_avg", "pkt_len_std", "pkt_len_var"),
    "subflow": lambda f: f.startswith("subflow_"),
    "flags": lambda f: f.endswith("_cnt") or f in ("fwd_psh", "bwd_psh", "fwd_urg", "bwd_urg")}


def recovered(R, v):
    G, C, O = R["global_basis"], R["conditional_basis"], R["order_rules"]
    copies = [set(c) for c in R["copies"]]; fs = lambda r: set(r["features"])
    res = {}
    lo, hi = (0.70, 0.71) if v["ddof"] == 1 else (0.495, 0.505)
    res[f"ddof={v['ddof']}"] = any(r["kind"] == "conditional" and lo <= r["c"] <= hi and any(
        fs(r) == {f"{d}_len_std", f"{d}_len_max", f"{d}_len_min", f"{d}_pkts"} for d in ("fwd", "bwd")) for r in C)
    if v["dup"] == "yes":
        res["dup=yes"] = any(fs(r) == {"pkt_len_mean", "pkt_size_avg", "fwd_pkts", "bwd_pkts"} and
                             any(s in r["relation"] for s in ("u/(u+1)", "u/(u-1)")) for r in G + C)
    else:
        res["dup=no"] = any({"pkt_len_mean", "pkt_size_avg"} <= c for c in copies)
    if v["subflow"] == "floor":
        res["subflow=floor"] = any(r["kind"] == "floor" and r["relation"].startswith("subflow_") and "fwd_pkts+bwd_pkts+0" in r["relation"] for r in G + C)
    else:
        res["subflow=total"] = any({"subflow_fwd_pkts", "fwd_pkts"} <= c or {"subflow_fwd_byts", "fwd_bytes"} <= c for c in copies)
    le_flag = any(re.fullmatch(r"\w+_cnt ≤ fwd_pkts\+bwd_pkts", r["relation"]) for r in O)
    if v["flags"] == "count":
        res["flags=count"] = le_flag and not any(r["relation"] == "ack_cnt ∈ {0, 1}" for r in O)
    else:
        res["flags=first"] = any(r["relation"] in ("ack_cnt ∈ {0, 1}", "syn_cnt ∈ {0, 1}") for r in O) and not le_flag
    return res


def rule_set(R):
    S = {r["relation"] for k in ("global_basis", "conditional_basis", "order_rules") for r in R[k]}
    S |= {"copy:" + "=".join(sorted(c)) for c in R["copies"]}
    return S


def feats_of(rule):
    return set(re.findall(r"[a-z][a-z0-9_]*", rule))


def cmd_score(tag=""):
    R = {vname(v): json.load(open(os.path.join(LAB, f"reduced_{vname(v)}{tag}.json"))) for v in VARIANTS}
    # C1
    c1 = {}
    for v in VARIANTS:
        for key, ok in recovered(R[vname(v)], v).items():
            c1.setdefault(key, []).append(bool(ok))
    c1s = {k: f"{sum(x)}/{len(x)}" for k, x in c1.items()}
    c1_total = sum(sum(x) for x in c1.values()), sum(len(x) for x in c1.values())
    # C2
    c2 = []
    for a, b in itertools.combinations(VARIANTS, 2):
        diff = [s for s in ("ddof", "dup", "subflow", "flags") if a[s] != b[s]]
        if len(diff) != 1: continue
        sw = diff[0]; D = rule_set(R[vname(a)]) ^ rule_set(R[vname(b)])
        hit = [r for r in D if any(SWITCH_FEATS[sw](f) for f in feats_of(r))]
        c2.append(dict(a=vname(a), b=vname(b), switch=sw, sym_diff=len(D), switch_rules=len(hit), ok=bool(hit), example=hit[:2]))
    # C3
    c3 = {}
    if not tag:
        for n, r in R.items():
            rates = [g.get("l2_hold_rate") for g in r["global_basis"]]
            good = sum(x is not None and x >= 0.999 for x in rates)
            c3[n] = dict(n=len(rates), hold=good, share=round(good / len(rates), 3) if rates else None)
    pooled = (sum(x["hold"] for x in c3.values()), sum(x["n"] for x in c3.values())) if c3 else None
    rep = dict(tag=tag or "main (8,000/family)",
               C1=dict(per_convention=c1s, total=f"{c1_total[0]}/{c1_total[1]}", pass_=c1_total[0] == c1_total[1]),
               C2=dict(ok=f"{sum(x['ok'] for x in c2)}/{len(c2)}", pass_=all(x["ok"] for x in c2),
                       by_switch={s: f"{sum(x['ok'] for x in c2 if x['switch'] == s)}/{sum(x['switch'] == s for x in c2)}" for s in SWITCH_FEATS},
                       pairs=c2),
               C3=None if not c3 else dict(per_variant=c3, pooled=f"{pooled[0]}/{pooled[1]}",
                                           pass_=all(x["share"] is not None and x["share"] >= 0.9 for x in c3.values())),
               sizes={n: dict(global_=len(r["global_basis"]), conditional=len(r["conditional_basis"]), order=len(r["order_rules"]),
                              copies=len(r["copies"]), declared=r["n_declared"], runtime_s=r["runtime"]["total"]) for n, r in R.items()},
               failures={n: [k for k, ok in recovered(R[n], v).items() if not ok] for v in VARIANTS for n in [vname(v)]})
    json.dump(rep, open(os.path.join(LAB, f"lab_score{tag}.json"), "w"), indent=1, ensure_ascii=False)
    print(json.dumps({k: rep[k] for k in ("C1",)}, indent=1, ensure_ascii=False))
    print("C2", rep["C2"]["ok"], rep["C2"]["by_switch"])
    if c3: print("C3", rep["C3"]["pooled"], {n: x["share"] for n, x in c3.items()})
    print("failures", {n: f for n, f in rep["failures"].items() if f})


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("cmd"); ap.add_argument("--part", type=int, default=0)
    ap.add_argument("--of", type=int, default=1); ap.add_argument("--n150", action="store_true"); ap.add_argument("--tag", default="")
    a = ap.parse_args()
    {"gen": cmd_gen, "run": lambda: cmd_run(a.part, a.of, a.n150), "score": lambda: cmd_score(a.tag)}[a.cmd]()
