"""EIM v2 reduction stage (eim/PREREGISTRATION_v2.md, section 2).

Turns the raw relations declared by the v1.1 miner into:
  copy rules, a global basis, a conditional basis, and order/domain/exclusion rules,
each with a provenance level L1 (held-out data).

Run:  python3 -m eim.reduce --ds aci aseados
"""
import os, sys, json, argparse, itertools, re
import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from eim.mine import load, Miner, OUT, close, G_FORMS

EQ = ("linear", "sum", "power", "ratio", "inverse", "floor", "conditional")
SIMPLE_C = [0.5, 2.0, 1 / np.sqrt(2), 8.0, 1e6, 1e-6]


# ------------------------------------------------------------------ evaluation with masks
RULE_A = os.environ.get("EIM_RULE_A", "v2.1")


def rel_masks(spec, c, M, X):
    """Return (ok, support) boolean masks of a relation on matrix X (same columns as M.F)."""
    col = lambda i: X[:, i]
    term = lambda t: sum(col(i) for i in M.terms[t][0])
    k = spec[0]
    with np.errstate(all="ignore"):
        if k == "lin":
            x, rhs = col(spec[1]), c * col(spec[2])
        elif k == "pow":
            x, rhs = col(spec[1]), np.where(col(spec[2]) >= 0, np.abs(col(spec[2])) ** spec[3], np.nan)
        elif k == "sum":
            x, rhs = col(spec[1]), col(spec[2]) + col(spec[3])
        elif k == "ratio":
            x, rhs = col(spec[1]), c * col(spec[2]) * G_FORMS[spec[4]](term(spec[3]))
        elif k == "inv":
            x, rhs = col(spec[1]), c * term(spec[3]) / col(spec[2])
        elif k == "floor":
            den = term(spec[3]) + spec[4]; x = col(spec[1])
            rhs = np.where(den > 0, np.floor(col(spec[2]) / den), np.nan)
            sup = np.isfinite(rhs)
            return sup & (x == rhs), sup
        elif k == "cond":
            xi, y, w, v, m = spec[1:]
            sup = (col(v) == m) & (col(y) != col(w))
            return sup & close(col(xi), c * (col(y) - col(w))), sup
        elif k == "le":
            x, u = col(spec[1]), term(spec[2])
            return x <= u + 1e-9, np.ones(len(X), bool)
        elif k == "bin":
            return np.isin(col(spec[1]), [0, 1]), np.ones(len(X), bool)
        elif k == "excl":
            return col(spec[1]) * col(spec[2]) == 0, np.ones(len(X), bool)
    sup = np.isfinite(rhs) & (rhs != 0)
    return sup & close(x, rhs), sup


def holds(spec, c, M, X, need=0.999):
    ok, sup = rel_masks(spec, c, M, X)
    return sup.sum() > 0 and ok.sum() / sup.sum() >= need


def variables(spec, M):
    k = spec[0]
    if k in ("lin", "pow"): return [spec[1], spec[2]]
    if k == "sum": return [spec[1], spec[2], spec[3]]
    if k in ("ratio", "inv", "floor"): return [spec[1], spec[2]] + list(M.terms[spec[3]][0])
    if k == "cond": return list(spec[1:5])
    if k == "le": return [spec[1]] + list(M.terms[spec[2]][0])
    if k == "bin": return [spec[1]]
    if k == "excl": return [spec[1], spec[2]]


def lhs_rhs(spec, M):
    v = variables(spec, M)
    return v[0], set(v[1:])


def DL(inv, M):
    sp = inv["spec"]; k = sp[0]
    cost = {"lin": 1, "sum": 1, "pow": 1, "ratio": 2, "inv": 2, "floor": 2, "cond": 3, "le": 1, "bin": 0, "excl": 1}[k]
    if k == "ratio" and sp[4] not in ("u", "1/u"): cost += 1
    if k == "floor" and sp[4] != 0: cost += 1
    c = inv.get("c", 1.0)
    if k in ("lin", "ratio", "inv", "cond"):
        cost += 0 if abs(c - 1) < 1e-9 else (1 if any(abs(c - s) <= 1e-6 * max(1, abs(s)) for s in SIMPLE_C) else 2)
    return len(set(variables(sp, M))) + cost


# ------------------------------------------------------------------ the stage
def reduce(F, disc, hold, M, inv, rng):
    rep = {}
    # 1. copy classes
    parent = list(range(len(F)))
    def find(a):
        while parent[a] != a:
            parent[a] = parent[parent[a]]; a = parent[a]
        return a
    for a, b in itertools.combinations(range(len(F)), 2):
        if close(disc[:, a], disc[:, b]).mean() >= 0.999 and close(hold[:, a], hold[:, b]).mean() >= 0.999:
            ra, rb = find(a), find(b); parent[max(ra, rb)] = min(ra, rb)
    classes = {}
    for i in range(len(F)): classes.setdefault(find(i), []).append(i)
    copies = [[F[i] for i in v] for v in classes.values() if len(v) > 1]
    nonrep = {i for v in classes.values() for i in v[1:]}
    log = dict(input=len(inv))
    R = [r for r in inv if not (set(variables(r["spec"], M)) & nonrep)]
    log["after_copy_merge"] = len(R)
    # 2. vacuity
    keep = []
    for r in R:
        sp, c = r["spec"], r.get("c", 1.0)
        ok, sup = rel_masks(sp, c, M, hold)
        if sup.sum() == 0 or ok.sum() / sup.sum() < (1.0 if sp[0] == "le" else 0.999):
            continue                                    # does not hold on held-out data (not L1)
        vac = False
        vs = set(variables(sp, M))
        if RULE_A == "v2":
            for j in vs:
                vals = hold[sup, j]
                if len(vals) and np.unique(vals, return_counts=True)[1].max() / len(vals) >= 0.99 and sp[0] not in ("bin", "excl"):
                    vac = True; break
        elif sp[0] not in ("bin", "excl"):                  # v2.1 rule (a'): degenerate support only
            cv = {sp[4]} if sp[0] == "cond" else set()
            dom = [np.unique(hold[sup, j], return_counts=True)[1].max() / max(sup.sum(), 1) >= 0.99 for j in vs - cv]
            vac = bool(dom) and all(dom)
        for j in ([] if vac else sorted(vs)):                       # rule (b): permutation necessity (unchanged)
            Hp = hold.copy(); Hp[:, j] = rng.permutation(Hp[:, j])
            if holds(sp, c, M, Hp, 1.0 if sp[0] == "le" else 0.999) and sp[0] not in ("bin",):
                vac = True; break
        if not vac:
            keep.append(r)
    log["after_vacuity_and_L1"] = len(keep)
    # 3-4. gating and scope
    glob, cond, order = [], [], []
    for r in keep:
        sp = r["spec"]
        if sp[0] in ("le", "bin", "excl"):
            order.append(r); continue
        if sp[0] == "cond":
            r["scope"] = "conditional"; cond.append(r); continue
        gated = False
        if sp[0] in ("ratio", "inv", "floor"):
            t = sp[3]; Hg = hold.copy()
            for i in M.terms[t][0]:
                Hg[:, i] = (Hg[:, i] != 0).astype(float)
            if len(M.terms[t][0]) == 1 and holds(sp, r.get("c", 1.0), M, Hg):
                gated = True
        ok, sup = rel_masks(sp, r.get("c", 1.0), M, hold)
        r["support_frac"] = float(sup.mean())
        if gated:
            r["scope"] = "indicator-gated"; cond.append(r)
        elif sup.mean() >= 0.95:
            r["scope"] = "global"; glob.append(r)
        else:
            r["scope"] = "conditional"; cond.append(r)
    log.update(global_candidates=len(glob), conditional_candidates=len(cond), order_candidates=len(order))
    # 5. minimal global basis
    def closure(S, rules):
        S = set(S); changed = True
        while changed:
            changed = False
            for l, rh in rules:
                if l not in S and rh <= S:
                    S.add(l); changed = True
        return S
    glob.sort(key=lambda r: (DL(r, M), -r["support"]))
    basis, det, sets = [], [], set()
    for r in glob:
        l, rh = lhs_rhs(r["spec"], M); fs = frozenset([l]) | frozenset(rh)
        if fs in sets or l in closure(rh, det):
            continue
        basis.append(r); det.append((l, rh)); sets.add(fs)
    # 6. conditional basis
    cond.sort(key=lambda r: (DL(r, M), -r["support"]))
    cbasis, csets = [], set()
    for r in cond:
        l, rh = lhs_rhs(r["spec"], M)
        key = (r["spec"][4], r["spec"][5]) if r["spec"][0] == "cond" else "support"
        fs = (key, frozenset([l]) | frozenset(rh))
        if fs in csets or l in closure(rh, det):
            continue
        cbasis.append(r); csets.add(fs)
    # 7. order rules: transitive reduction and non-negative-summand redundancy
    le = [r for r in order if r["spec"][0] == "le"]
    single = {(r["spec"][1], M.terms[r["spec"][2]][0][0]) for r in le if len(M.terms[r["spec"][2]][0]) == 1}
    nonneg = {i for i in range(len(F)) if (disc[:, i] >= 0).all()}
    ord_keep = []
    for r in le:
        x, t = r["spec"][1], M.terms[r["spec"][2]][0]
        if len(t) == 1:
            if any((x, b) in single and (b, t[0]) in single for b in range(len(F)) if b not in (x, t[0])):
                continue
        else:
            a, b = t
            if ((x, a) in single and b in nonneg) or ((x, b) in single and a in nonneg):
                continue
        ord_keep.append(r)
    ord_keep += [r for r in order if r["spec"][0] in ("bin", "excl")]
    log.update(copy_classes=len(copies), global_basis=len(basis), conditional_basis=len(cbasis), order_rules=len(ord_keep))
    for r in basis + cbasis + ord_keep:
        r["provenance"] = "L1"; r["DL"] = DL(r, M)
    return dict(log=log, copies=copies, global_basis=basis, conditional_basis=cbasis, order_rules=ord_keep)


def run(ds, tag=""):
    F, disc, hold = load(ds)
    M = Miner(F, disc)
    inv = json.load(open(os.path.join(OUT, f"invariants_{ds}{tag}.json")))["invariants"]
    res = reduce(F, disc, hold, M, inv, np.random.default_rng(0))
    out = dict(dataset=ds, log=res["log"], copies=res["copies"],
               **{k: [dict(relation=r["relation"], kind=r["kind"], features=r["features"], c=r.get("c"), DL=r["DL"],
                           support=r["support"], scope=r.get("scope"), spec=r["spec"], hold_rate=r.get("hold_rate"))
                      for r in res[k]] for k in ("global_basis", "conditional_basis", "order_rules")})
    json.dump(out, open(os.path.join(OUT, f"reduced_{ds}{tag}.json"), "w"), indent=1, default=float)
    print(ds, res["log"], flush=True)
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--ds", nargs="+", default=["aci", "aseados"])
    for ds in ap.parse_args().ds:
        run(ds)
