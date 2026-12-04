"""Witness-based semantic recovery predicates (PREREGISTRATION_v4, change C3). One scorer for EIM and baselines.

v3 recognised a recovered convention by the TEXT of a rule (regular expressions). That rejected algebraically
equivalent forms (v3 ASEADOS seed 2: `fwd_len_std = 1.41421·(fwd_len_max − fwd_len_mean)` is the sample-std rule).
v4 recognises it by what the rule SAYS: a relation expresses convention value `a` of switch `s` for target `t` iff

  (W1) it mentions t and at least one other feature;
  (W2) on witness flows extracted by the parameterised reference extractor `eim.lab.features` with s = a
       (all other switches at the dataset's setting), restricted to the convention's support S_t, it is defined on
       >= 50% of the rows and holds on >= 99.9% of the defined rows;
  (W3) on the SAME packets extracted with the alternative value s = b, it fails on >= 50% of its defined rows in S_t
       (it discriminates the convention from its alternative);
  (W4) on the real hold-out half, restricted to S_t, it holds on >= 99.9% of its defined rows (as the v3 scorer).

Witness traffic: `witness_packets()` (seed 4242, 6000 synthetic flows; no study seed; no data file is read).
Relations come as text in the baseline scorer's syntax; EIM output is converted by `eim_relations()` (as v3
`score_eim_same_scorer.to_scorer`): conditional prefixes dropped (S_t applies the condition), g-forms expanded, copy
classes as pairwise equalities. Evaluators: `eim.v3.score_baselines.daikon_relation` (tolerance 1e-3 relative).

Assessability (real hold-out half): ddof per direction needs >= 500 rows of S_t (d_pkts = 2 and d_len_max !=
d_len_min); the convention is recovered if some assessable direction is, None if no direction is assessable.
subflow: every DISCOVERABLE target (>= 5 distinct values on the discovery half, as v3) must be recovered; None if none.
dup: assessable whenever pkt_len_mean and pkt_size_avg are features.
Switches not covered here (flags / G4 / G4b / G5 / H4: order and domain rules) keep their v3 predicates.
"""
import os, sys, re, itertools
import numpy as np, pandas as pd
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

SHARE, DEFINED, DISCRIM, MIN_ASSESS = 0.999, 0.5, 0.5, 500
ALT = dict(ddof={0: 1, 1: 0}, dup={"no": "yes", "yes": "no"}, subflow={"floor": "total", "total": "floor"})
# dataset settings of the CICFlowMeter builds (ground truth: PREREGISTRATION_v3 V1 / CSE2018_GROUND_TRUTH.md)
SETTINGS = {"aci": dict(ddof=1, dup="yes", subflow="floor", flags="count"),
            "aseados": dict(ddof=1, dup="yes", subflow="total", flags="first"),
            "cse2018": dict(ddof=1, dup="yes", subflow="total", flags="first")}
SUBFLOW_TARGETS = {"aci": ["subflow_fwd_byts", "subflow_bwd_byts", "subflow_fwd_pkts"],
                   "default": ["subflow_fwd_pkts", "subflow_fwd_byts", "subflow_bwd_pkts", "subflow_bwd_byts"]}
_W = {}


def witness_packets(seed=4242, n=6000):
    """Synthetic packet lists in the record format of eim.lab.features (t in us, dir 1 = forward, payload, header,
    flag bits, window). Many flows have exactly two packets in a direction so that S_t is well covered."""
    from eim.lab import FLAG_BITS
    rng = np.random.default_rng(seed); bits = list(FLAG_BITS.values()); out = []
    for _ in range(n):
        nf = int(rng.choice([1, 2, 2, 2, 3, 4, 6])); nb = int(rng.choice([0, 1, 2, 2, 2, 3, 5]))
        dirs = [1] + list(rng.permutation([1] * (nf - 1) + [0] * nb))
        t = np.cumsum(np.r_[0, rng.integers(1, 20000, len(dirs) - 1) * np.where(rng.random(len(dirs) - 1) < 0.1, 400, 1)]).astype(float)
        pk = []
        for k, d in enumerate(dirs):
            pay = 0 if rng.random() < 0.15 else int(rng.integers(1, 1461))
            fl = int(sum(b for b in bits if rng.random() < 0.3))
            pk.append(dict(t=float(t[k]), dir=int(d), pay=pay, hdr=int(rng.choice([20, 32])), flags=fl, win=64240))
        out.append(pk)
    return out


def witness(F, setting):
    """Witness matrix with columns F (features the reference extractor does not produce are NaN)."""
    key = (tuple(F), tuple(sorted(setting.items())))
    if key not in _W:
        from eim.lab import features
        if "pk" not in _W: _W["pk"] = witness_packets()
        df = pd.DataFrame([features(p, **setting) for p in _W["pk"]])
        _W[key] = df.reindex(columns=list(F)).to_numpy(np.float64)
    return _W[key]


def support(target, F, X):
    if target.endswith("_len_std"):
        d = target.split("_")[0]
        if not {f"{d}_pkts", f"{d}_len_max", f"{d}_len_min"} <= set(F): return np.zeros(len(X), bool)
        i = F.index
        return (X[:, i(f"{d}_pkts")] == 2) & (X[:, i(f"{d}_len_max")] != X[:, i(f"{d}_len_min")])
    return np.ones(len(X), bool)


def _share(ev, X, S):
    with np.errstate(all="ignore"):
        ok, d = ev(X)
    d = d & S
    return (int(d.sum()), float((ok & d).sum() / d.sum()) if d.sum() else 0.0)


def expresses(rel, target, F, s, a, setting, H_real):
    """rel = (vars, evaluator, text). True iff W1-W4 hold for convention value a of switch s, target t."""
    vs, ev, _ = rel
    if target not in vs or vs == {target}: return False                                   # W1
    Wa = witness(F, dict(setting, **{s: a})); Wb = witness(F, dict(setting, **{s: ALT[s][a]}))
    Sa = support(target, F, Wa)
    if Sa.sum() == 0: return False
    na, ha = _share(ev, Wa, Sa)
    if na < DEFINED * Sa.sum() or ha < SHARE: return False                                 # W2
    nb, hb = _share(ev, Wb, Sa)
    if nb == 0 or (1 - hb) < DISCRIM: return False                                         # W3
    Sr = support(target, F, H_real); nr, hr = _share(ev, H_real, Sr)
    return nr > 0 and hr >= SHARE                                                          # W4


def parse(lines, F, augment=False):
    from eim.v3 import score_baselines as SB
    out = []
    for l in lines:
        r = SB.daikon_relation(l, F)
        out.append(None if r is None or r[0] != "eq" else (r[1], r[2], l))
    return out


def recovered(ds, F, H_real, disc_real, rels, setting=None):
    """Semantic recovery of ddof / dup / subflow for one output. rels: parsed list from parse(). Returns
    {switch: True | False | None (not assessable)} plus details."""
    setting = setting or SETTINGS[ds]
    rels = [r for r in rels if r is not None]
    res, det = {}, {}
    i = {f: k for k, f in enumerate(F)}
    # ddof
    dirs = []
    for d in ("fwd", "bwd"):
        t = f"{d}_len_std"
        if t not in i: continue
        n = int(support(t, F, H_real).sum())
        hit = [r[2] for r in rels if expresses(r, t, F, "ddof", setting["ddof"], setting, H_real)]
        dirs.append(dict(direction=d, informative_rows=n, assessable=n >= MIN_ASSESS, hits=hit[:3]))
    ass = [x for x in dirs if x["assessable"]]
    res["ddof"] = any(x["hits"] for x in ass) if ass else None; det["ddof"] = dirs
    # dup
    if {"pkt_len_mean", "pkt_size_avg"} <= set(F):
        hit = [r[2] for r in rels if any(expresses(r, t, F, "dup", setting["dup"], setting, H_real) for t in ("pkt_len_mean", "pkt_size_avg"))]
        res["dup"] = bool(hit); det["dup"] = hit[:3]
    else:
        res["dup"] = None
    # subflow
    tg = [t for t in SUBFLOW_TARGETS.get(ds, SUBFLOW_TARGETS["default"]) if t in i]
    disc_ok = [t for t in tg if len(np.unique(disc_real[:, i[t]])) >= 5]
    got = [t for t in disc_ok if any(expresses(r, t, F, "subflow", setting["subflow"], setting, H_real) for r in rels)]
    res["subflow"] = (len(got) == len(disc_ok)) if disc_ok else None
    det["subflow"] = dict(discoverable=disc_ok, recovered=got)
    return res, det


def to_scorer(rel):
    """EIM rendered relation -> scorer syntax (same conversion as v3 eim/out/v3/score_eim_same_scorer.py)."""
    r = re.sub(r"^if [^:]+: ", "", rel)
    m = re.match(r"^(\w+) ∈ \{0, 1\}$", r)
    if m: return f"{m.group(1)} one of {{ 0, 1 }}"
    g = re.search(r", g = (.+)$", r)
    if g:
        expr = g.group(1); r = r[:g.start()]
        r = re.sub(r"g\(([^()]+)\)", lambda mm: "(" + re.sub(r"\bu\b", "(" + mm.group(1) + ")", expr) + ")", r)
    r = r.replace("·", "*").replace("−", "-").replace("^", "**").replace("≤", "<=")
    r = re.sub(r"(?<![<>=!])=(?!=)", "==", r)
    return r


def eim_relations(R):
    """EIM output -> scorer lines: global + conditional basis, derived, order rules, copy classes as equalities."""
    rels = [g["relation"] for g in R["global_basis"] + R["conditional_basis"]] + [d["relation"] for d in R["derived"]]
    rels += [o["relation"] for o in R["order_rules"]]
    rels = [to_scorer(r) for r in rels]
    for c in R["copies"]:
        rels += [f"{a} == {b}" for a, b in itertools.combinations(c, 2)]
    return rels
