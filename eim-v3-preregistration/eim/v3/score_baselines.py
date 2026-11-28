"""Score baseline outputs under BASELINE_PROTOCOL_v3.md section 4. Study entry point: gated by the freeze.

Inputs: eim_baseline_outputs*.zip from eim/v3/kaggle_baselines.ipynb (Daikon B1/B2, PySR B4/B4all), unpacked into
eim/out/v3/baselines/outputs/. Hold-out rows come from the same frozen loaders as EIM.

Operational rules (fixed before any baseline result is seen):
* A baseline relation is evaluated on hold-out rows with the same tolerance as EIM: |lhs - rhs| <= 1e-3 * max(1, |rhs|)
  (equalities), lhs <= rhs + 1e-9 (inequalities), membership for "one of". It "holds" at >= 99.9% of its support.
* Recall: a ground-truth convention is recovered by a baseline if one of its relations has the convention's target
  as left-hand side (Daikon: either side of an equality), uses only variables allowed by the convention (same direction,
  matched numerator), and holds on >= 99.9% of the convention's support on the hold-out half (for the conditional H1/G1
  the support is the rows with D_pkts = 2). Inequality conventions (H4 ACI, G5) count only for methods whose output
  contains an inequality of the stated form; PySR cannot express them ("not expressible").
* Precision: share of parseable output relations that hold on the hold-out half. Unparseable relations are counted
  and reported; if fewer than half parse, precision and redundancy are "not measured" for that output.

  python3 -m eim.v3.score_baselines
"""
import os, sys, re, json, glob
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

TOL, SHARE = 1e-3, 0.999
OUTS = os.path.join(ROOT, "eim", "out", "v3", "baselines", "outputs")

# allowed variables per convention: (target, allowed-set). Same strictness as the EIM predicates.
def conventions(kind, F):
    C = {}
    for d in ("fwd", "bwd"):
        C.setdefault("H1/G1 sample std", []).append(dict(target=f"{d}_len_std", allowed={f"{d}_len_std", f"{d}_len_max", f"{d}_len_min"},
                                                        support=(f"{d}_pkts", 2)))
    C["H2/G2 first packet twice"] = [dict(target=t, allowed={"pkt_len_mean", "pkt_size_avg", "fwd_pkts", "bwd_pkts", "aug_n",
                                                             "aug_n_minus_1", "aug_n_plus_1"}, support=None)
                                     for t in ("pkt_size_avg", "pkt_len_mean")]
    num = {"subflow_fwd_byts": "fwd_bytes", "subflow_bwd_byts": "bwd_bytes", "subflow_fwd_pkts": "fwd_pkts", "subflow_bwd_pkts": "bwd_pkts"}
    C["H3/G3 subflow"] = [dict(target=t, allowed={t, x, "fwd_pkts", "bwd_pkts", "aug_n"}, support=None) for t, x in num.items() if t in F]
    return {k: [c for c in v if c["target"] in F] for k, v in C.items()}


def holds(f, X, support=None):
    """f(X) -> (ok mask, defined mask)."""
    with np.errstate(all="ignore"):
        ok, sup = f(X)
    if support is not None: sup = sup & support
    return bool(sup.sum() >= 1 and (ok & sup).sum() / sup.sum() >= SHARE), int(sup.sum())


# ------------------------------------------------------------------ Daikon text -> evaluators
NAME = r"[A-Za-z_][A-Za-z0-9_]*"


def daikon_relation(line, F):
    """Parse the Daikon invariant forms we score; return (kind, lhs-vars, evaluator) or None if unparseable."""
    import sympy as sp
    idx = {f: i for i, f in enumerate(F)}
    m = re.fullmatch(rf"({NAME}) one of \{{ (.+) \}}", line)
    if m and m.group(1) in idx:
        vals = [float(v) for v in m.group(2).split(",")]
        j = idx[m.group(1)]
        return "oneof", {m.group(1)}, lambda X: (np.isin(X[:, j], vals), np.ones(len(X), bool))
    m = re.fullmatch(r"(.+?)\s*(==|<=|>=|<|>|!=)\s*(.+)", line)
    if not m: return None
    a, op, b = m.groups()
    try:
        syms = {f: sp.Symbol(f) for f in F}
        ea, eb = sp.sympify(a.replace("**", "^").replace("^", "**"), locals=syms), sp.sympify(b, locals=syms)
    except Exception:
        return None
    vars_ = {str(s) for s in (ea.free_symbols | eb.free_symbols)}
    if not vars_ <= set(F): return None
    order = sorted(vars_)
    fa = sp.lambdify([syms[v] for v in order], ea, "numpy"); fb = sp.lambdify([syms[v] for v in order], eb, "numpy")
    cols = lambda X: [X[:, idx[v]] for v in order]
    def ev(X):
        A = np.broadcast_to(np.asarray(fa(*cols(X)), float), (len(X),)); B = np.broadcast_to(np.asarray(fb(*cols(X)), float), (len(X),))
        d = np.isfinite(A) & np.isfinite(B)
        if op == "==": ok = np.abs(A - B) <= TOL * np.maximum(1.0, np.abs(B))
        elif op in ("<=", "<"): ok = A <= B + 1e-9
        elif op in (">=", ">"): ok = A >= B - 1e-9
        else: ok = np.abs(A - B) > 0
        return ok, d
    return ("eq" if op == "==" else "ineq"), vars_, ev


def daikon_lines(path):
    skip = ("=", "Exiting", "Daikon", "Processing", "No return", "Warning")
    return [l.strip() for l in open(path) if l.strip() and not l.startswith(skip) and ":::" not in l]


# ------------------------------------------------------------------ PySR equations -> evaluators
def pysr_relations(csv, meta, F):
    import pandas as pd, sympy as sp
    idx = {f: i for i, f in enumerate(F)}
    var = meta["variables"]; t = meta["target"]
    rows = pd.read_csv(csv)
    out = []
    for _, r in rows.iterrows():
        try:
            e = sp.sympify(r["sympy_format"])
            names = sorted(str(s) for s in e.free_symbols)
            fe = sp.lambdify([sp.Symbol(n) for n in names], e, modules=["numpy", {"floor": np.floor}])
        except Exception:
            out.append(None); continue
        def ev(X, fe=fe, names=names):
            P = np.broadcast_to(np.asarray(fe(*[X[:, idx[var[n]]] for n in names]), float), (len(X),))
            y = X[:, idx[t]]; d = np.isfinite(P)
            return np.abs(P - y) <= TOL * np.maximum(1.0, np.abs(y)), d
        out.append(dict(loss=float(r["loss"]), vars={t} | {var[n] for n in names}, ev=ev, text=f"{t} = {r['sympy_format']}"))
    return out


def score_set(name, kind, F, hold, rel_list):
    """rel_list: [(kind, vars, evaluator, lhs_or_None, text)] parseable relations + count of unparseable."""
    parsed = [r for r in rel_list if r is not None]
    n_unp = len(rel_list) - len(parsed)
    good = sum(holds(r[2], hold)[0] for r in parsed)
    prec = round(good / len(parsed), 4) if parsed and len(parsed) >= len(rel_list) / 2 else "not measured"
    rec = {}
    for conv, items in conventions(kind, F).items():
        hit = False
        for c in items:
            supp = (hold[:, F.index(c["support"][0])] == c["support"][1]) if c["support"] and c["support"][0] in F else None
            for (k, vs, ev, lhs, txt) in parsed:
                if k != "eq" or c["target"] not in vs or not vs <= c["allowed"] or vs == {c["target"]}: continue
                if lhs is not None and lhs != c["target"]: continue
                if holds(ev, hold, supp)[0]: hit = True; break
            if hit: break
        rec[conv] = hit if items else None
    return dict(size=len(rel_list), unparseable=n_unp, precision=prec, recall=rec)


def main():
    from eim.v3 import freeze
    man = freeze.verify(datasets=["aci", "aseados", "cse2018"])
    from eim import mine as MN, lab as LB
    from eim.v3.lab_v3 import SEED_DISC, N_PER_FAM, vname
    meta = json.load(open(os.path.join(ROOT, "eim", "out", "v3", "baselines", "inputs", "manifest.json")))
    hold = {}
    for ds in ("aci", "aseados", "cse2018"):
        F, _, H = MN.load(ds, seed=0); hold[ds] = (F, H)
    flows, _ = LB.gen_traffic(SEED_DISC, N_PER_FAM)
    for v in LB.VARIANTS:
        F, X = LB.extract(flows, v); _, H = LB.split(X); hold["lab_" + vname(v).replace("-", "_")] = (F, H)
    rep = {}
    for name, s in meta["sets"].items():
        F, H = hold[name]
        for tag in ("B1", "B2"):
            p = os.path.join(OUTS, f"{tag}_{name}.inv.txt")
            if not os.path.exists(p): rep[f"{tag}:{name}"] = "not run"; continue
            Fa = F
            if tag == "B2":
                from eim.v3.export_baselines import augment
                Fa, H2 = augment(F, H)
            else:
                H2 = H
            rels = []
            for l in daikon_lines(p):
                r = daikon_relation(l, Fa)
                rels.append(None if r is None else (r[0], r[1], r[2], None, l))
            rep[f"{tag}:{name}"] = score_set(name, s["kind"], Fa, H2, rels)
        for tag in ("B4", "B4all"):
            rels = []
            for js in glob.glob(os.path.join(OUTS, f"{tag}_{name}__*.json")):
                m = json.load(open(js)); csv = js[:-5] + ".csv"
                if not os.path.exists(csv): continue
                for r in pysr_relations(csv, m, F):
                    rels.append(None if r is None else ("eq", r["vars"], r["ev"], m["target"], r["text"]))
            rep[f"{tag}:{name}"] = score_set(name, s["kind"], F, H, rels) if rels else "not run"
    out = os.path.join(ROOT, "eim", "out", "v3", "baselines", "baseline_scores.json")
    json.dump(dict(manifest_created_utc=man["created_utc"], scores=rep), open(out, "w"), indent=1, default=str)
    print(out)


if __name__ == "__main__":
    main()
