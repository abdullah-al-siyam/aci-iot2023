"""EIM v6 method step C (PREREGISTRATION_v6 sec. 3): cross-source confirmation.

Input: a frozen EIM rule set R (v4/v5 reduction output, unchanged code) and a CONFIRMATION table Xc produced by the same
extractor from independent traffic (lab: random flows of a new seed; real data: another day file of the same release).
  equations (global, conditional, derived; and indicator-gated): evaluated with score_v6's condition rules; a rule that is
      assessable on Xc (support >= 30) and holds on < 99.9% of its support is DROPPED; otherwise kept.
  order rules "x ≤ terms ± k": if violated on Xc, the offset is RELAXED to the smallest value that holds on every row of
      Xc where both sides are finite (rounded up to an integer when every involved column is integer-valued on Xc);
      the relaxed rule replaces the original (the tightest bound consistent with both sources).
  domain rules "x ∈ {0, 1}" and exclusions "x·y = 0": dropped if violated on Xc.
  copy classes: split into the connected components of pairs that hold on Xc (pairs with < 30 rows count as holding).
Nothing else changes: no re-mining, no re-reduction."""
import os, sys, re, math, copy
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim.v3 import score_baselines as SB
from eim.v4 import semantic as S
from eim.v6 import score_v6 as SC

LE = re.compile(r"^(\w+) ≤ (.+?)([+-]\d+(?:\.\d+)?)?$")


def _fails(line, cond, F, X):
    p = SB.daikon_relation(line, F); c = SC.cond_fn(cond, F) if cond else None
    if p is None or (cond is not None and c is None): return False          # cannot be evaluated -> not refuted
    with np.errstate(all="ignore"): ok, dm = p[2](X)
    sup = dm & c(X) if c is not None else dm; n = int(sup.sum())
    return n >= SC.MIN_SUPPORT and (ok & sup).sum() / n < SB.SHARE


def _one(g, typ):
    R1 = dict(global_basis=[], conditional_basis=[], derived=[], order_rules=[], copies=[])
    R1[{"global": "global_basis", "conditional": "conditional_basis", "derived": "derived"}[typ]] = [g]
    return SC.eim_items(R1)[0]


def _relax(rel, F, X):
    """-> (new relation text or None if unchanged, dropped flag)."""
    if "∈" in rel or "·" in rel or "*" in rel.split("≤")[0]:
        line = S.to_scorer(rel)
        return (None, _fails(line, None, F, X))
    m = LE.match(rel)
    if not m: return (None, _fails(S.to_scorer(rel), None, F, X))
    lhs, terms, off = m.group(1), m.group(2), float(m.group(3) or 0)
    names = re.findall(r"[A-Za-z_]\w*", terms)
    if lhs not in F or not set(names) <= set(F): return (None, False)
    cols = [lhs] + names
    try:
        signs = [1.0] + [(-1.0 if t.startswith("-") else 1.0) for t in re.findall(r"[+-]?[A-Za-z_]\w*", terms)]
    except Exception:
        return (None, False)
    V = np.stack([X[:, F.index(cname)] for cname in cols], 1)
    fin = np.isfinite(V).all(1)
    if fin.sum() == 0: return (None, False)
    rhs = sum(s * V[fin, j + 1] for j, s in enumerate(signs[1:]))
    slack = float(np.max(V[fin, 0] - (rhs + off)))
    if slack <= 1e-9: return (None, False)
    integer = bool(np.all(V[fin] == np.round(V[fin])))
    new = off + (math.ceil(slack - 1e-12) if integer else slack)
    k = int(new) if integer else round(new, 6)
    tail = "" if k == 0 else (f"+{k}" if k > 0 else f"{k}")
    return (f"{lhs} ≤ {terms}{tail}", False)


def confirm(R, F, Xc):
    R2 = copy.deepcopy(R); log = dict(dropped={}, relaxed=0, copies_split=0)
    for key, typ in (("global_basis", "global"), ("conditional_basis", "conditional"), ("derived", "derived")):
        keep = []
        for g in R[key]:
            line, cond, _ = _one(g, typ)
            if _fails(line, cond, F, Xc): log["dropped"][typ] = log["dropped"].get(typ, 0) + 1
            else: keep.append(g)
        R2[key] = keep
    order = []
    for o in R["order_rules"]:
        new, drop = _relax(o["relation"], F, Xc)
        if drop: log["dropped"]["order"] = log["dropped"].get("order", 0) + 1; continue
        if new is not None:
            o = dict(o, relation=new, relaxed_from=o["relation"]); log["relaxed"] += 1
        order.append(o)
    seen, ded = set(), []
    for o in order:                                   # relaxation can make two bounds identical
        if o["relation"] not in seen: seen.add(o["relation"]); ded.append(o)
    R2["order_rules"] = ded
    comps = []
    for c in R["copies"]:
        adj = {a: {a} for a in c}
        for i, a in enumerate(c):
            for b in c[i + 1:]:
                if not _fails(f"{a} == {b}", None, F, Xc): adj[a].add(b); adj[b].add(a)
        left = set(c); parts = []
        while left:
            st = [left.pop()]; comp = set(st)
            while st:
                x = st.pop()
                for y in adj[x]:
                    if y not in comp: comp.add(y); st.append(y); left.discard(y)
            parts.append(sorted(comp, key=c.index))
        if len(parts) > 1: log["copies_split"] += 1
        comps += [p for p in parts if len(p) > 1]
    R2["copies"] = comps
    R2["confirmation"] = log
    return R2, log


def confirm_daikon(items, F, Xc):
    """Daikon outputs get the same drop rule (no offsets to relax)."""
    return [it for it in items if not _fails(it[0], it[1], F, Xc)]
