"""EIM v6 scorer (PREREGISTRATION_v6): condition-aware precision of FROZEN rule sets on FRESH test data.

Definitions (fixed before any v6 test data exist):
  item      one output relation: every EIM global, conditional, derived and order rule and every pair inside a copy class
            (same conversion as eim/v4/semantic.eim_relations); Daikon: every printed invariant.
  condition the relation's own stated condition (identical to the exploratory re-score of 5 Dec, eim/out/v5/rescore):
            EIM "if v = m: x = c*(y - w)" -> rows with v == m and y != w; any other EIM equation -> rows where its
            right-hand side is finite and non-zero (floor rules: rows with a positive divisor); order rules and copies ->
            all rows; Daikon invariants under condition="v == m" / "not(v == m)" -> those rows; others all rows.
  support   rows of a test set where the relation is defined (evaluator's defined mask) AND its condition holds.
  assessable on a test set: support >= MIN_SUPPORT (30) rows.
  holds     on a test set: the relation is true (tolerance 1e-3, as eim/v3/score_baselines) on >= 99.9% of its support.
  TRUE      assessable on at least one test set and holds on EVERY test set where it is assessable.
  precision = TRUE / assessable items;  assessable share = assessable items / all items (unparseable items count as
            not assessable)."""
import os, sys, re
import numpy as np, sympy as sp
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim.v3 import score_baselines as SB
from eim.v4 import semantic as S

MIN_SUPPORT = 30


def cond_fn(cond, F):
    if cond is None: return None
    kind = cond[0]
    if kind in ("eq", "neq"):
        _, v, m = cond
        if v not in F: return lambda X: np.zeros(len(X), bool)
        i = F.index(v)
        return (lambda X: X[:, i] == m) if kind == "eq" else (lambda X: X[:, i] != m)
    if kind == "eqinf":
        _, v, m, y, w = cond
        if not {v, y, w} <= set(F): return lambda X: np.zeros(len(X), bool)
        i, j, k = F.index(v), F.index(y), F.index(w)
        return lambda X: (X[:, i] == m) & (X[:, j] != X[:, k])
    if kind == "rhs":
        try:
            e = sp.sympify(cond[1], locals={f: sp.Symbol(f) for f in F})
            names = sorted(str(s) for s in e.free_symbols)
            if not set(names) <= set(F): return None
            fe = sp.lambdify([sp.Symbol(n) for n in names], e, modules=["numpy", {"floor": np.floor}])
        except Exception:
            return None
        idx = [F.index(n) for n in names]
        def f(X, fe=fe, idx=idx):
            with np.errstate(all="ignore"):
                r = np.broadcast_to(np.asarray(fe(*[X[:, j] for j in idx]), float), (len(X),))
            return np.isfinite(r) & (r != 0)
        return f
    if kind == "floor":
        try:
            e = sp.sympify(cond[1], locals={f: sp.Symbol(f) for f in F}); nm = sorted(str(s) for s in e.free_symbols)
            if not set(nm) <= set(F): return None
            fe = sp.lambdify([sp.Symbol(n) for n in nm], e, modules=["numpy"])
        except Exception:
            return None
        idx = [F.index(n) for n in nm]
        def g(X, fe=fe, idx=idx):
            with np.errstate(all="ignore"):
                return np.broadcast_to(np.asarray(fe(*[X[:, j] for j in idx]), float), (len(X),)) > 0
        return g
    return None


def eim_items(R):
    """-> [(scorer line, condition, rule type)]."""
    out = []
    for typ, rows in (("global", R["global_basis"]), ("conditional", R["conditional_basis"]), ("derived", R["derived"])):
        for g in rows:
            rel = g["relation"]; line = S.to_scorer(rel)
            m = re.match(r"^if (\w+) = (-?[0-9.]+): ", rel)
            if m:
                yw = re.search(r"\*\((\w+) - (\w+)\)$", line)
                out.append((line, ("eqinf", m.group(1), float(m.group(2)), yw.group(1), yw.group(2)) if yw else ("eq", m.group(1), float(m.group(2))), typ))
                continue
            if " == " in line:
                rhs = line.split(" == ", 1)[1]
                fm = re.match(r"^floor\((.+) / \((.+)\)\)$", rhs)
                out.append((line, ("floor", fm.group(2)) if fm else ("rhs", rhs), typ))
            else:
                out.append((line, None, typ))
    out += [(S.to_scorer(o["relation"]), None, "order") for o in R["order_rules"]]
    for c in R["copies"]:
        out += [(f"{a} == {b}", None, "copy") for k, a in enumerate(c) for b in c[k + 1:]]
    return out


def daikon_items(path):
    out, cond = [], None
    skip = ("Exiting", "Daikon", "Processing", "No return", "Warning")
    for l in open(path):
        l = l.strip()
        if not l or l.startswith("=") or l.startswith(skip): continue
        if ":::" in l:
            m = re.search(r'condition="(not\()?(\w+) == (-?[0-9.]+)\)?"', l)
            cond = None if not m else (("neq" if m.group(1) else "eq"), m.group(2), float(m.group(3)))
            continue
        out.append((l, cond, "daikon"))
    return out


def evaluate(items, F, test_sets):
    """test_sets: {name: X (rows x len(F))}. Returns per-item verdicts and the summary."""
    per = []
    for line, cond, typ in items:
        p = SB.daikon_relation(line, F)
        c = cond_fn(cond, F) if cond else None
        if p is None or (cond is not None and c is None):
            per.append(dict(rule=line, type=typ, parsed=False, assessable=False, true=False, sets={})); continue
        sets = {}
        for name, X in test_sets.items():
            with np.errstate(all="ignore"):
                ok, dm = p[2](X)
            sup = dm & c(X) if c is not None else dm
            n = int(sup.sum())
            sets[name] = dict(support=n, assessable=n >= MIN_SUPPORT, share=(float((ok & sup).sum() / n) if n else None))
        ass = [v for v in sets.values() if v["assessable"]]
        per.append(dict(rule=line, type=typ, parsed=True, assessable=bool(ass),
                        true=bool(ass) and all(v["share"] >= SB.SHARE for v in ass), sets=sets))
    n = len(per); na = sum(r["assessable"] for r in per); nt = sum(r["true"] for r in per)
    by = {}
    for t in sorted({r["type"] for r in per}):
        rr = [r for r in per if r["type"] == t]; a = sum(r["assessable"] for r in rr)
        by[t] = dict(items=len(rr), assessable=a, true=sum(r["true"] for r in rr), precision=(sum(r["true"] for r in rr) / a if a else None))
    return dict(items=n, parsed=sum(r["parsed"] for r in per), assessable=na, true=nt,
                precision=(nt / na if na else None), assessable_share=(na / n if n else None), by_type=by), per
