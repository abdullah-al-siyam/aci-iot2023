"""R-overlap / R-new classification (bridge protocol v1.12, section 4).

Step 1  trivial rules: if the domain D implies r, r -> R-overlap. D = per-feature [min, max] on the train split, plus
        integrality for features whose train values are all integers. Non-implication is shown by a counterexample
        point in D (seeded sampling, then z3 "sat"); implication by z3 "unsat" within 60 s. Undecided -> R-overlap.
Step 2  transformation witness: a train flow x (r assessable and holding on x) and in-budget knobs such that the frozen
        v2 Mutator output breaks r beyond the admission margin, both on the output and on its exact H+ projection, with
        the output satisfying H+ (hand tolerances), the projection satisfying H+ (strict rules) and moving no feature
        by more than 1e-6 relative. Fixed search: 2,000 train flows per dataset stratified by class (seed 0) x 81 grid
        settings + 20 random settings (seed 0).
Step 3  no verified witness -> R-overlap, labelled "not demonstrated breakable by the fixed search".
Descriptive label within R-overlap: z3 "implied by H+" (unsat in 60 s); this can never move a rule into R-new."""
import itertools, json
import numpy as np, torch, sympy as sp, z3
from src import mutation as mu
from bridge.hplus import HPlus

Z3_TIMEOUT_MS = 60_000
N_WITNESS_FLOWS, N_RANDOM_SETTINGS, DUMMY_SIZES = 2000, 20, (0.0, 40.0, 400.0)


# ------------------------------------------------------------------ domain D
def domain(X, F):
    lo, hi = np.nanmin(X, 0), np.nanmax(X, 0)
    integer = np.all(np.abs(X - np.round(X)) < 1e-9, 0)
    return dict(F=list(F), lo=lo.tolist(), hi=hi.tolist(), integer=integer.tolist())


def _sample_D(D, n, seed):
    rng = np.random.default_rng(seed); lo, hi = np.array(D["lo"]), np.array(D["hi"]); integ = np.array(D["integer"])
    U = lo + rng.random((n, len(lo))) * (hi - lo)
    U[:, integ] = np.round(U[:, integ])
    # a share of points on the box edges, where order rules are tightest
    E = rng.random((n, len(lo))) < 0.3
    U = np.where(E, np.where(rng.random((n, len(lo))) < 0.5, lo, hi), U)
    return U


# ------------------------------------------------------------------ sympy -> z3
class Z3Conv:
    def __init__(self, F, D=None):
        self.F = F; self.v = {f: z3.Real(f) for f in F}; self.side = []; self.aux = 0; self.D = D

    def conv(self, e):
        if e.is_Symbol: return self.v[str(e)]
        if e.is_Number: return z3.RealVal(str(sp.Rational(e))) if e.is_Rational else z3.RealVal(repr(float(e)))
        if e.is_Add: return z3.Sum([self.conv(a) for a in e.args])
        if e.is_Mul:
            r = self.conv(e.args[0])
            for a in e.args[1:]: r = r * self.conv(a)
            return r
        if e.is_Pow:
            b, p = e.args
            if p == -1:
                cb = self.conv(b); self.side.append(cb != 0); return 1 / cb
            if p == sp.Rational(1, 2):
                cb = self.conv(b); self.aux += 1; y = z3.Real(f"_sqrt{self.aux}")
                self.side += [cb >= 0, y >= 0, y * y == cb]; return y
            if p.is_Integer and p > 0:
                cb = self.conv(b); r = cb
                for _ in range(int(p) - 1): r = r * cb
                return r
            if p.is_Integer and p < 0:
                cb = self.conv(b); self.side.append(cb != 0); r = cb
                for _ in range(int(-p) - 1): r = r * cb
                return 1 / r
            raise ValueError(f"power {p}")
        if isinstance(e, sp.floor): return z3.ToReal(z3.ToInt(self.conv(e.args[0])))
        if isinstance(e, sp.Max): return self._fold(e.args, lambda a, b: z3.If(a >= b, a, b))
        if isinstance(e, sp.Min): return self._fold(e.args, lambda a, b: z3.If(a <= b, a, b))
        raise ValueError(f"unsupported {type(e).__name__}")

    def _fold(self, args, f):
        r = self.conv(args[0])
        for a in args[1:]: r = f(r, self.conv(a))
        return r

    def domain_constraints(self, names):
        D = self.D; out = []
        for nme in names:
            i = D["F"].index(nme); x = self.v[nme]
            out += [x >= z3.RealVal(repr(float(D["lo"][i]))), x <= z3.RealVal(repr(float(D["hi"][i])))]
            if D["integer"][i]: out.append(z3.IsInt(x))
        return out


def _parse_line(line, F):
    import re
    m = re.fullmatch(r"(\w+) one of \{ (.+) \}", line)
    if m: return ("oneof", sp.Symbol(m.group(1)), [float(v) for v in m.group(2).split(",")])
    m = re.fullmatch(r"(.+?)\s*(==|<=|>=|<|>)\s*(.+)", line)
    syms = {f: sp.Symbol(f) for f in F}
    a, op, b = m.groups()
    return (op, sp.sympify(a, locals=syms), sp.sympify(b, locals=syms))


def _cond_z3(cond, C, F):
    """condition of a rule -> list of z3 constraints (score_v6.cond_fn semantics)."""
    if cond is None: return []
    syms = {f: sp.Symbol(f) for f in F}; k = cond[0]
    if k == "eq": return [C.v[cond[1]] == cond[2]]
    if k == "neq": return [C.v[cond[1]] != cond[2]]
    if k == "eqinf": return [C.v[cond[1]] == cond[2], C.v[cond[3]] != C.v[cond[4]]]
    if k == "rhs": return [C.conv(sp.sympify(cond[1], locals=syms)) != 0]
    if k == "floor": return [C.conv(sp.sympify(cond[1], locals=syms)) > 0]
    raise ValueError(k)


def _negation(parsed, C):
    """not r, with the frozen tolerances (equalities 1e-3 * max(1,|rhs|), inequalities 1e-9)."""
    if parsed[0] == "oneof":
        x = C.conv(parsed[1]); return z3.And([x != v for v in parsed[2]])
    op, a, b = parsed; A, B = C.conv(a), C.conv(b)
    if op == "==":
        absB = z3.If(B >= 0, B, -B); sc = z3.If(absB >= 1, absB, 1); d = A - B
        return z3.If(d >= 0, d, -d) > z3.RealVal("0.001") * sc
    if op in ("<=", "<"): return A > B + z3.RealVal("1e-9")
    return A < B - z3.RealVal("1e-9")


def z3_check(constraints, timeout_ms=Z3_TIMEOUT_MS):
    s = z3.Solver(); s.set("timeout", timeout_ms); s.add(*constraints)
    r = s.check()
    return "sat" if r == z3.sat else ("unsat" if r == z3.unsat else "unknown")


def d_implied(rule, D, seed=0, n_samples=20000):
    """-> ('not_implied', evidence) | ('implied', 'z3 unsat') | ('undecided', reason)"""
    F = D["F"]
    U = _sample_D(D, n_samples, seed)
    _, viol = rule.evaluate(U)
    if viol.any():
        return "not_implied", "sampled counterexample in D"
    try:
        C = Z3Conv(F, D); parsed = _parse_line(rule.line, F)
        neg = _negation(parsed, C); cond = _cond_z3(rule.cond, C, F)
        names = sorted(set(rule.vars) | {str(s) for c in [rule.cond] if c and c[0] in ("rhs", "floor")
                                          for s in sp.sympify(c[1], locals={f: sp.Symbol(f) for f in F}).free_symbols}
                       | ({rule.cond[1]} if rule.cond and rule.cond[0] in ("eq", "neq", "eqinf") else set())
                       | ({rule.cond[3], rule.cond[4]} if rule.cond and rule.cond[0] == "eqinf" else set()))
        r = z3_check(C.domain_constraints(names) + cond + C.side + [neg])
    except Exception as e:
        return "undecided", f"encoding failed: {type(e).__name__}"
    return {"sat": ("not_implied", "z3 sat"), "unsat": ("implied", "z3 unsat")}.get(r, ("undecided", "z3 unknown/timeout"))


# ------------------------------------------------------------------ transformation witness search
def witness_flows(X, y, seed=0, n=N_WITNESS_FLOWS):
    """2,000 train flows stratified by class (equal share per class, capped by availability; seed 0)."""
    rng = np.random.default_rng(seed); cls = np.unique(y); per = max(1, n // len(cls)); sel = []
    for c in cls:
        idx = np.where(y == c)[0]; sel.append(rng.choice(idx, min(per, len(idx)), replace=False))
    sel = np.sort(np.concatenate(sel))
    if len(sel) < n:                                               # fill up from the remaining rows, same seed
        rest = np.setdiff1d(np.arange(len(y)), sel)
        sel = np.sort(np.concatenate([sel, rng.choice(rest, min(n - len(sel), len(rest)), replace=False)]))
    return sel


def knob_settings(L, seed=0):
    """-> list of (pad, k, alpha, S) arrays (one value per flow). 81 grid settings + 20 random (seed 0)."""
    out = []
    for fp, fk, fa, S in itertools.product((0, 0.5, 1), (0, 0.5, 1), (0, 0.5, 1), DUMMY_SIZES):
        pad = np.floor(fp * L[:, 0]); k = np.floor(fk * L[:, 1]); al = 1.0 + fa * (L[:, 2] - 1.0)
        out.append(("grid", pad, k, al, np.full(len(L), S)))
    rng = np.random.default_rng(seed)
    for _ in range(N_RANDOM_SETTINGS):
        u = rng.random((len(L), 3))
        pad = np.floor(u[:, 0] * L[:, 0]); k = np.floor(u[:, 1] * (L[:, 1] + 1)).clip(max=L[:, 1])
        al = 1.0 + u[:, 2] * (L[:, 2] - 1.0); S = rng.choice(DUMMY_SIZES, len(L))
        out.append(("random", pad, k, al, S))
    return out


def apply_v2(F, X, pad, k, al, S):
    T = lambda a: torch.tensor(np.asarray(a, float), dtype=torch.float64)
    return mu.Mutator(F, version=mu.v2_version()).apply(T(X), T(pad), T(k), T(al), dummy_size=T(S)).numpy()


def witness_conditions(rule, H, x, y_out):
    """All admission conditions for candidate witnesses (rows of x -> y_out). Every condition is evaluated;
    nothing short-circuits. -> dict of boolean arrays."""
    ass0, viol0 = rule.evaluate(x)
    P = H.project(y_out)
    hand_ok, _, _ = H.check(y_out, "hand")
    strict_ok, _, _ = H.check(P, "strict")
    return dict(a_holds_on_source=ass0 & ~viol0,
                b_breaks_output=rule.breaks_with_margin(y_out),
                b_breaks_projection=rule.breaks_with_margin(P),
                c_output_hand_Hplus=hand_ok,
                c_projection_strict_Hplus=strict_ok,
                c_projection_change_le_1e6=HPlus.projection_change_ok(y_out, P))


def search_witnesses(rules, F, ds, Xtr, ytr, class_names, todo, seed=0):
    """rules: [Rule]; todo: indices of rules to search (not D-implied). -> ({rule id: witness or None}, per-rule
    diagnostics, selected train rows, per-setting validity counts).

    Invalid outputs (protocol v1.18, section 4): a Mutator output row with any non-finite feature is invalid; it is never
    a candidate witness. Every one of the 101 settings is applied to all selected flows (even when every rule already has a
    witness), so that attempts / valid / invalid are reported for every setting. Per rule, candidates (rows on which r is
    assessable and holds on the source and is broken beyond the margin on a valid output) and the number of candidates
    failing each admission condition are counted over the settings searched until the first admitted witness."""
    mu.configure(ds); H = HPlus(F, ds)
    sel = witness_flows(Xtr, ytr, seed); X = Xtr[sel]
    L = mu.limits([class_names[c] for c in ytr[sel]], "high")
    found = {r: None for r in todo}
    diag = {r: dict(candidates=0, rejected_numerical_only=0, rejected_by_condition={}) for r in todo}
    per_setting = []
    for si, (kind, pad, k, al, S) in enumerate(knob_settings(L, seed)):
        Y = apply_v2(F, X, pad, k, al, S)
        valid = np.isfinite(Y).all(1)
        per_setting.append(dict(setting_index=si, kind=kind, attempts=int(len(Y)), valid=int(valid.sum()), invalid=int((~valid).sum())))
        left = [r for r in todo if found[r] is None]
        for r in left:
            rule = rules[r]
            cand = valid & rule.evaluate(X)[0] & rule.breaks_with_margin(Y)
            if not cand.any(): continue
            idx = np.where(cand)[0]; diag[r]["candidates"] += len(idx)
            cond = witness_conditions(rule, H, X[idx], Y[idx])
            for cn, cv in cond.items():
                diag[r]["rejected_by_condition"][cn] = diag[r]["rejected_by_condition"].get(cn, 0) + int((~cv).sum())
            allok = np.all(np.stack(list(cond.values()), 1), 1)
            numerical_only = (~allok) & cond["a_holds_on_source"] & cond["b_breaks_output"] & cond["b_breaks_projection"] \
                & cond["c_output_hand_Hplus"] & (~cond["c_projection_strict_Hplus"] | ~cond["c_projection_change_le_1e6"])
            diag[r]["rejected_numerical_only"] += int(numerical_only.sum())
            if allok.any():
                j = idx[np.argmax(allok)]
                found[r] = dict(rule_id=int(r), rule=rule.line, train_row=int(sel[j]), setting_index=si, setting_kind=kind,
                                pad=float(pad[j]), k=float(k[j]), alpha=float(al[j]), S=float(S[j]),
                                class_name=class_names[int(ytr[sel[j]])])
    return found, diag, sel, per_setting


def implied_by_hplus(rule, F, D, ds):
    """Descriptive z3 label within R-overlap (never moves a rule into R-new)."""
    try:
        C = Z3Conv(F, D); parsed = _parse_line(rule.line, F)
        cons = _hplus_z3(C, F, ds) + C.domain_constraints([f for f in F]) + _cond_z3(rule.cond, C, F)
        cons += [_negation(parsed, C)] + C.side
        r = z3_check(cons)
    except Exception as e:
        return f"undecided (encoding failed: {type(e).__name__})"
    return {"unsat": "implied by H+", "sat": "not implied by H+"}.get(r, "not demonstrated breakable, not shown implied")


def _hplus_z3(C, F, ds):
    """H+ equalities and inequalities as exact z3 constraints (Appendix C, n >= 1 flows)."""
    v = C.v; has = lambda *a: all(x in v for x in a)
    nf, nb = v["fwd_pkts"], v["bwd_pkts"]; n = nf + nb; S = v["fwd_bytes"] + v["bwd_bytes"]
    M = lambda a, b: z3.If(a >= b, a, b)
    out = [n >= 1, z3.IsInt(nf), z3.IsInt(nb), nf >= 0, nb >= 0]
    sec = M(v["flow_duration"], z3.RealVal(1)) / 1e6
    if has("pkt_size_avg"):
        first = v["pkt_size_avg"] * n - S; out.append(first >= 0)
        if has("pkt_len_mean"): out.append(v["pkt_len_mean"] * (n + 1) == S + first)
    out += [v["fwd_bytes"] == v["fwd_len_mean"] * nf, v["fwd_len_min"] <= v["fwd_len_mean"], v["fwd_len_mean"] <= v["fwd_len_max"],
            v["flow_iat_mean"] * M(n - 1, z3.RealVal(1)) == v["flow_duration"], v["flow_pkts_s"] * sec == n]
    sub = mu.PROFILES[ds]["subflow_mode"]
    for c, x in (("subflow_fwd_pkts", nf), ("subflow_fwd_byts", v["fwd_bytes"]), ("subflow_bwd_pkts", nb), ("subflow_bwd_byts", v["bwd_bytes"])):
        if has(c): out.append(v[c] == (x if sub == "total" else z3.ToReal(z3.ToInt(x / n))))
    if has("fwd_act_data_pkts"): out.append(v["fwd_act_data_pkts"] <= nf)
    if has("fwd_seg_avg"): out.append(v["fwd_seg_avg"] == v["fwd_len_mean"])
    if has("flow_byts_s"): out.append(v["flow_byts_s"] * sec == S)
    if has("fwd_pkts_s"): out.append(v["fwd_pkts_s"] * sec == nf)
    if has("bwd_pkts_s"): out.append(v["bwd_pkts_s"] * sec == nb)
    if has("pkt_len_std", "pkt_len_var"): out += [v["pkt_len_std"] >= 0, v["pkt_len_std"] * v["pkt_len_std"] == v["pkt_len_var"]]
    if has("down_up_ratio"): out.append(v["down_up_ratio"] == z3.If(nf > 0, z3.ToReal(z3.ToInt(nb / z3.If(nf > 0, nf, 1))), 0))
    if has("fwd_iat_mean", "fwd_iat_tot"): out.append(z3.Implies(nf >= 2, v["fwd_iat_mean"] * (nf - 1) == v["fwd_iat_tot"]))
    return out
