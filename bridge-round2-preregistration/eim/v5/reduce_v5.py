"""EIM v5 reduction = v4 reduction + two more memoisations (v5 change S1, output-identical to v4): memoised
sympy substitutions, and a node-memoised 40-digit evaluator for the numeric probe (instead of xreplace+evalf).
The search, its order and every decision are those of v4.

EIM v4 reduction = EIM v3 reduction with a faster derivation search (v4 item 2). The search, its order and every
decision are those of eim/v3/reduce_v3.py; only memoisation was added (sympy equations, free symbols, lambdified
functions and the per-(rule, ordered combo) outcome of the symbolic + numeric check). Outputs must be byte-identical
to v3 (checked by eim/out/v4/speed/check_identical.py).

Original v3 docstring follows.
EIM v3 reduction (PREREGISTRATION_v3 draft, section 5). DRAFT CODE — not to be run on study data before the
v3 protocol is frozen and hashed (see run()).

Steps
  1. Copy classes, then REWRITE every relation with class representatives (v2 code dropped them; DEVIATIONS.md 1).
  2. Admissibility: support (>= 500 rows and >= 5% of H), validity (h_r >= tau; 1.0 for inequalities),
     units (eim.v3.units; inconsistent -> drop, unknown -> flag), non-degeneracy (dominant lhs value < 99%),
     within-support permutation (vacuity), substitution test (flag only).
  3. epsilon-perturbation: drop r if deleting one summand or the offset of its term gives an admissible r' with
     the same form and a coefficient equal within TOL.
  4. Scope: global (support >= 95%), indicator-gated, conditional (as v2).
  5. Global basis: greedy over (DL, -support, text); a candidate joins B unless derivable from B by calculus D
     (depth <= d); then an irredundancy pass with coverage re-check.
  6. Conditional basis: same, with the global basis as prior; a conditional rule may use global rules and rules
     with the same condition.
  7. Order rules: tightest offset kept; v2 transitive reduction; x <= a+b dropped if x <= a holds and b >= 0.

Calculus D (D1 copy = step 1; D2 substitution; D3 field identities with domain guard; D4 floor atomic):
  r is derivable from B' (|B'| <= d) if, after solving each b in B' for one shared symbol and substituting,
  lhs/rhs of r reduces to a numeric constant q with |q - 1| <= (1+TOL)^(|B'|+1) - 1 (symbolic step), and the
  substituted relation holds numerically within that tolerance on at least max(0, 1 - sum(1 - h_i^(r))) of S_r,
  where h_i^(r) is b_i's hold share on S_r (T1 part b); every b must cover >= tau of S_r (support condition) and
  every divisor must stay >= delta_min on >= tau of S_r (domain guard: 1 for integer divisors, else 1e-9 x median).
  Implementation note: the code uses the uniform tolerance (1+TOL)^k - 1; per-row condition numbers (kappa) are
  part of theorem T1 and of the worked example, not of this check.
"""
import os, sys, json, itertools, re
import numpy as np
import sympy as sp
import mpmath
V3_COMPAT = os.environ.get("EIM_V3_COMPAT", "") == "1"      # 1 = v3 behaviour (identity checks of change C1)
V4_COMPAT = V3_COMPAT or os.environ.get("EIM_V4_COMPAT", "") == "1"   # 1 = v4 behaviour (identity checks of S1)
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim import mine as MN
from eim.mine import close, G_FORMS
from eim.v3 import units as UN

TOL, TAU = MN.TOL, 0.999
DOMINANT = 0.99
GLOBAL_SUPPORT = 0.95
SIMPLE_C = [0.5, 2.0, 1 / np.sqrt(2), 8.0, 1e6, 1e-6]


# ------------------------------------------------------------------ evaluation (v2 semantics + offsets)
def term_vals(M, X, t):
    v = sum(X[:, i] for i in M.terms[t][0]) + M.toff[t]
    return np.where(v > 0, v, np.nan) if M.toff[t] != 0 else v


def rel_masks(spec, c, M, X):
    col = lambda i: X[:, i]
    k = spec[0]
    with np.errstate(all="ignore"):
        if k == "lin": x, rhs = col(spec[1]), c * col(spec[2])
        elif k == "pow": x, rhs = col(spec[1]), np.where(col(spec[2]) >= 0, np.abs(col(spec[2])) ** spec[3], np.nan)
        elif k == "sum": x, rhs = col(spec[1]), col(spec[2]) + col(spec[3])
        elif k == "ratio": x, rhs = col(spec[1]), c * col(spec[2]) * G_FORMS[spec[4]](term_vals(M, X, spec[3]))
        elif k == "inv": x, rhs = col(spec[1]), c * term_vals(M, X, spec[3]) / col(spec[2])
        elif k == "floor":
            den = term_vals(M, X, spec[3]) + spec[4]; x = col(spec[1])
            rhs = np.where(den > 0, np.floor(col(spec[2]) / den), np.nan); sup = np.isfinite(rhs)
            return sup & (x == rhs), sup
        elif k == "cond":
            xi, y, w, v, m = spec[1:]
            sup = (col(v) == m) & (col(y) != col(w))
            return sup & close(col(xi), c * (col(y) - col(w))), sup
        elif k == "le":
            u = term_vals(M, X, spec[2]); sup = np.isfinite(u)
            return sup & (col(spec[1]) <= u + 1e-9), sup
        elif k == "bin": return np.isin(col(spec[1]), [0, 1]), np.ones(len(X), bool)
        elif k == "excl": return col(spec[1]) * col(spec[2]) == 0, np.ones(len(X), bool)
    sup = np.isfinite(rhs) & (rhs != 0)
    return sup & close(x, rhs), sup


def variables(spec, M):
    k = spec[0]
    if k in ("lin", "pow"): return [spec[1], spec[2]]
    if k == "sum": return [spec[1], spec[2], spec[3]]
    if k in ("ratio", "inv", "floor"): return [spec[1], spec[2]] + list(M.terms[spec[3]][0])
    if k == "cond": return list(spec[1:5])
    if k == "le": return [spec[1]] + list(M.terms[spec[2]][0])
    if k == "bin": return [spec[1]]
    if k == "excl": return [spec[1], spec[2]]


def need_of(spec): return 1.0 if spec[0] == "le" else TAU


def DL(r, M):
    s = r["spec"]; k = s[0]
    cost = {"lin": 1, "sum": 1, "pow": 1, "ratio": 2, "inv": 2, "floor": 2, "cond": 3, "le": 1, "bin": 0, "excl": 1}[k]
    if k == "ratio" and s[4] not in ("u", "1/u"): cost += 1
    if k == "floor" and s[4] != 0: cost += 1
    t = s[3] if k in ("ratio", "inv", "floor") else (s[2] if k == "le" else None)
    if t is not None and M.toff[t] != 0: cost += 1
    c = r.get("c", 1.0)
    if k in ("lin", "ratio", "inv", "cond"):
        cost += 0 if abs(c - 1) < 1e-9 else (1 if any(abs(c - q) <= 1e-6 * max(1, abs(q)) for q in SIMPLE_C) else 2)
    return len(set(variables(s, M))) + cost


def render(spec, c, M):
    F = M.F; k = spec[0]; tn = M.tname
    if k == "lin": return f"{F[spec[1]]} = {c:.6g}·{F[spec[2]]}"
    if k == "pow": return f"{F[spec[1]]} = {F[spec[2]]}^{spec[3]}"
    if k == "sum": return f"{F[spec[1]]} = {F[spec[2]]} + {F[spec[3]]}"
    if k == "ratio": return f"{F[spec[1]]} = {c:.6g}·{F[spec[2]]}·g({tn(spec[3])}), g = {spec[4]}"
    if k == "inv": return f"{F[spec[1]]} = {c:.6g}·({tn(spec[3])}) / {F[spec[2]]}"
    if k == "floor": return f"{F[spec[1]]} = floor({F[spec[2]]} / ({tn(spec[3])}{spec[4]:+d}))"
    if k == "cond": return f"if {F[spec[4]]} = {spec[5]}: {F[spec[1]]} = {c:.6g}·({F[spec[2]]} − {F[spec[3]]})"
    if k == "le": return f"{F[spec[1]]} ≤ {tn(spec[2])}"
    if k == "bin": return f"{F[spec[1]]} ∈ {{0, 1}}"
    if k == "excl": return f"{F[spec[1]]}·{F[spec[2]]} = 0"


# ------------------------------------------------------------------ step 1: copy classes and rewrite
def close_sym(a, b):
    """Symmetric closeness for copy matching: |a - b| <= TOL * max(1, |a|, |b|) (eim.mine.close scales by |b| only)."""
    return np.abs(a - b) <= MN.TOL * np.maximum(1.0, np.maximum(np.abs(a), np.abs(b)))


def unit_compatible(U, fa, fb):
    """Copy classes need equal dimensions when both units are known; an unknown unit does not block a match but
    the class is flagged `unit-unchecked` (section 5.1)."""
    ua, ub = U.get(fa, (None, False))[0], U.get(fb, (None, False))[0]
    return ua is None or ub is None or ua == ub


def copy_classes(F, disc, hold, U=None, flags=None):
    """Pairwise-consistent copy classes (approximate equality is not transitive, so no union-find).
    Features are taken in column order; a feature joins the first class whose EVERY member it matches
    (symmetric closeness within TOL on >= tau of both halves, and compatible units); otherwise it starts a new
    class. Representative = first member. `flags` (dict) receives {representative: ["unit-unchecked"]}."""
    U = U or {}
    match = lambda a, b: unit_compatible(U, F[a], F[b]) and close_sym(disc[:, a], disc[:, b]).mean() >= TAU \
        and close_sym(hold[:, a], hold[:, b]).mean() >= TAU
    classes = []
    for i in range(len(F)):
        for cl in classes:
            if all(match(i, j) for j in cl):
                cl.append(i); break
        else:
            classes.append([i])
    rep = [None] * len(F)
    for cl in classes:
        for i in cl: rep[i] = cl[0]
        if flags is not None and len(cl) > 1 and any(U.get(F[i], (None, False))[0] is None for i in cl):
            flags[F[cl[0]]] = ["unit-unchecked"]
    return rep


def rewrite(spec, rep, M, tindex):
    """Return (new_spec, None) or (None, reason)."""
    s = list(spec); k = s[0]
    def T(t):
        idx = tuple(sorted(rep[i] for i in M.terms[t][0]))
        if len(set(idx)) < len(idx): return None, "collapsed (two copies in one term)"
        t2 = tindex.get((idx, M.toff[t]))
        return (t2, None) if t2 is not None else (None, "term not in library after rewrite")
    if k in ("lin", "pow"): s[1], s[2] = rep[s[1]], rep[s[2]]
    elif k == "sum": s[1], s[2], s[3] = rep[s[1]], rep[s[2]], rep[s[3]]
    elif k in ("ratio", "inv", "floor"):
        s[1], s[2] = rep[s[1]], rep[s[2]]; s[3], why = T(s[3])
        if why: return None, why
    elif k == "cond": s[1], s[2], s[3], s[4] = (rep[x] for x in s[1:5])
    elif k == "le":
        s[1] = rep[s[1]]; s[2], why = T(s[2])
        if why: return None, why
    elif k == "bin": s[1] = rep[s[1]]
    elif k == "excl": s[1], s[2] = sorted((rep[s[1]], rep[s[2]]))
    if k == "excl" and s[1] == s[2]:
        return None, "self-referential after rewrite (exclusion of a feature with its own copy)"
    v = variables(s, M)
    if k not in ("bin", "excl") and (v[0] in v[1:] or (k == "sum" and s[2] == s[3])):
        return None, "self-referential after rewrite (copy rule or near-copy)"
    return s, None


# ------------------------------------------------------------------ calculus D (symbolic part)
class Calculus:
    def __init__(self, M, hold, depth):
        self.M, self.H, self.depth = M, hold, depth
        self.sym = {f: sp.Symbol(f, positive=False) for f in M.F}
        self.solved = {}
        self._eq, self._fs, self._lam, self._q, self._den, self.outcome = {}, {}, {}, {}, {}, {}
        self._sub, self._nv = {}, {}

    def eq(self, r):
        k = id(r)
        if k not in self._eq: self._eq[k] = self.equation(r)
        return self._eq[k]

    def fsyms(self, r):
        k = id(r)
        if k not in self._fs:
            e = self.eq(r); self._fs[k] = None if e is None else (e[0].free_symbols | e[1].free_symbols)
        return self._fs[k]

    def lam(self, e):
        if e not in self._lam:
            syms = sorted(e.free_symbols, key=str); self._lam[e] = (syms, sp.lambdify(syms, e, "numpy"))
        return self._lam[e]

    def den(self, e):
        if e not in self._den: self._room(self._den); self._den[e] = sp.fraction(sp.together(e))[1]
        return self._den[e]

    _PTS = [{}, {}, {}]                                  # probe points, filled per symbol on demand (fixed seed)
    _PRNG = np.random.default_rng(12345)

    def _probe(self, z, k):
        P = Calculus._PTS[k]
        if z not in P: P[z] = sp.Float(str(round(float(Calculus._PRNG.uniform(1.25, 9.75)), 6)), 40)
        return P[z]

    MEMO_MAX = 60000          # memo tables are cleared when they reach this size (pure caches: no effect on output)

    def _room(self, d):
        if len(d) >= self.MEMO_MAX: d.clear()

    def sub(self, e, sy, expr):
        k = (e, sy, expr)
        if k not in self._sub: self._room(self._sub); self._sub[k] = e.subs(sy, expr)
        return self._sub[k]

    def nv(self, e, k):
        """40-digit value of expression e at probe point k, memoised per node; raises on anything unsupported."""
        key = (e, k)
        if len(self._nv) >= 4 * self.MEMO_MAX: self._nv.clear()
        if key in self._nv:
            v = self._nv[key]
            if v is None: raise ValueError
            return v
        try:
            if e.is_Symbol: v = mpmath.mpf(str(self._probe(e, k)))
            elif e.is_Number: v = mpmath.mpf(e._to_mpmath(140))
            elif e.is_Add: v = mpmath.fsum(self.nv(a, k) for a in e.args)
            elif e.is_Mul:
                v = mpmath.mpf(1)
                for a in e.args: v *= self.nv(a, k)
            elif e.is_Pow:
                b, x = self.nv(e.base, k), self.nv(e.exp, k)
                if b < 0 and not e.exp.is_Integer: raise ValueError
                if b == 0 and x <= 0: raise ValueError
                v = b ** x
            elif isinstance(e, sp.floor): v = mpmath.floor(self.nv(e.args[0], k))
            else: raise ValueError
            if not mpmath.isfinite(v): raise ValueError
        except (ValueError, ZeroDivisionError, TypeError, OverflowError):
            self._nv[key] = None; raise ValueError
        self._nv[key] = v
        return v

    def nonconstant2(self, lhs, rhs):
        """Same question as nonconstant(lhs/rhs), answered by the node-memoised evaluator; any doubt -> False."""
        try:
          with mpmath.workdps(40):
            vals = []
            for k in range(3):
                d = self.nv(rhs, k)
                if d == 0: return False
                vals.append(self.nv(lhs, k) / d)
            return any(abs(a - vals[0]) > mpmath.mpf("1e-9") * max(abs(a), abs(vals[0])) for a in vals[1:])
        except ValueError:
            return False

    def nonconstant(self, e):
        """True only if e provably varies: its values at two probe points differ (40-digit arithmetic). Any doubt
        (non-real, infinite, undefined value) returns False, and the exact sympy path decides as in v3."""
        vals = []
        for k in range(3):
            try:
                v = e.xreplace({z: self._probe(z, k) for z in e.free_symbols})
                v = complex(v.evalf(40)) if not v.is_Float else complex(v)
            except Exception:
                return False
            if not (np.isfinite(v.real) and np.isfinite(v.imag)) or abs(v.imag) > 1e-20 * max(1.0, abs(v.real)): return False
            vals.append(v.real)
        return any(abs(a - vals[0]) > 1e-9 * max(abs(a), abs(vals[0])) for a in vals[1:])

    def ratio(self, lhs, rhs):
        """cancel(together(lhs/rhs)) as v3, or None when lhs/rhs provably varies (then v3's q is not a number)."""
        k = (lhs, rhs)
        if k not in self._q:
            self._room(self._q)
            self._q[k] = None if self.nonconstant2(lhs, rhs) else sp.cancel(sp.together(lhs / rhs))
        return self._q[k]

    def term_expr(self, t):
        return sp.Add(*[self.sym[self.M.F[i]] for i in self.M.terms[t][0]]) + self.M.toff[t]

    def const(self, c):
        return sp.Integer(1) if abs(c - 1) < 1e-12 else sp.Float(c, 15)

    def equation(self, r):
        """(lhs_symbol, rhs_expr) for equality kinds; None for floor (D4 atomic) and order kinds."""
        s, c, F, S = r["spec"], r.get("c", 1.0), self.M.F, self.sym
        k = s[0]; C = self.const(c)
        if k == "lin": return S[F[s[1]]], C * S[F[s[2]]]
        if k == "pow": return S[F[s[1]]], S[F[s[2]]] ** sp.nsimplify(s[3])
        if k == "sum": return S[F[s[1]]], S[F[s[2]]] + S[F[s[3]]]
        if k == "ratio":
            u = self.term_expr(s[3])
            g = {"u": u, "1/u": 1 / u, "1/(u+1)": 1 / (u + 1), "1/(u-1)": 1 / (u - 1), "u/(u+1)": u / (u + 1), "u/(u-1)": u / (u - 1)}[s[4]]
            return S[F[s[1]]], C * S[F[s[2]]] * g
        if k == "inv": return S[F[s[1]]], C * self.term_expr(s[3]) / S[F[s[2]]]
        if k == "cond": return S[F[s[1]]], C * (S[F[s[2]]] - S[F[s[3]]])
        return None

    def solve_for(self, r, s):
        key = (id(r), s)
        if key not in self.solved:
            lhs, rhs = self.eq(r)
            try:
                sol = sp.solve(sp.Eq(lhs, rhs), s, dict=False)
            except Exception:
                sol = []
            self.solved[key] = sol[0] if len(sol) == 1 else None
        return self.solved[key]

    def try_derive(self, r, combo):
        """Symbolic step for one ordered combo. Yields (lhs_sub, rhs_sub, q, divisors) for EVERY choice of
        elimination symbol (depth-first over the shared symbols of each rule), so a failed first choice does
        not hide a valid derivation. `divisors` collects the denominator of r's rhs, of every solved form used
        and of the final substituted relation (domain guard, section 5.5)."""
        eq = self.eq(r)
        if eq is None: return
        den = self.den
        def rec(i, lhs, rhs, divs):
            if i == len(combo):
                if rhs == 0: return
                q = self.ratio(lhs, rhs)
                if q is not None and q.is_number:
                    yield lhs, rhs, float(q), divs + [den(lhs), den(rhs)]
                return
            beq = self.eq(combo[i])
            if beq is None: return
            shared = (lhs.free_symbols | rhs.free_symbols) & (beq[0].free_symbols | beq[1].free_symbols)
            for sy in sorted(shared, key=lambda z: (z != beq[0], str(z))):
                expr = self.solve_for(combo[i], sy)
                if expr is None: continue
                yield from rec(i + 1, self.sub(lhs, sy, expr), self.sub(rhs, sy, expr), divs + [den(expr), den(beq[1])])
        yield from rec(0, eq[0], eq[1], [den(eq[1])])


def derivable(r, B, calc, support_of, hold_on, cond_of):
    """Return the list of rules used if r is derivable from B (depth <= calc.depth), else None."""
    if r["spec"][0] in ("floor", "le", "bin", "excl"): return None
    eq = calc.eq(r)
    if eq is None: return None
    syms_r = calc.fsyms(r)
    pool = [b for b in B if b is not r and calc.eq(b) is not None and (cond_of(b) is None or cond_of(b) == cond_of(r))]
    nb = [b for b in pool if calc.fsyms(b) & syms_r]
    Sr = support_of(r)
    if Sr.sum() == 0: return None
    for size in range(1, calc.depth + 1):
        lim = (1 + TOL) ** (size + 1) - 1            # r's own tolerance plus one per used rule
        cands = itertools.combinations(nb if size == 1 else pool, size)
        for combo in cands:
            if size > 1 and not any(b in nb for b in combo): continue      # as v3 (== on dicts)
            for order in itertools.permutations(combo):
                key = (id(r),) + tuple(id(b) for b in order)
                hit = calc.outcome.get(key)
                if hit is None:
                    hit = False
                    for lhs, rhs, q, divs in calc.try_derive(r, order):
                        if abs(q - 1) > lim: continue
                        if confirm_numeric(r, order, lhs, rhs, lim, divs, calc, support_of, hold_on):
                            hit = True; break
                    calc.outcome[key] = hit
                if hit: return list(order)
    return None


def guard_ok(D):
    """Domain guard on one divisor (values on S_r): positive lower bound on >= tau of rows.
    delta_min = 1 if the divisor is integer-valued, else 1e-9 x its median; a non-positive median fails."""
    D = np.asarray(D, float)
    if not np.isfinite(D).mean() >= TAU: return False
    Df = D[np.isfinite(D)]
    integral = np.all(np.abs(Df - np.round(Df)) < 1e-9)
    med = np.median(Df) if len(Df) else 0.0
    if integral: dmin = 1.0
    elif med > 0: dmin = 1e-9 * med
    else: return False
    return np.mean(np.isfinite(D) & (D >= dmin)) >= TAU


def confirm_numeric(r, combo, lhs, rhs, lim, divisors, calc, support_of, hold_on):
    Sr = support_of(r); rows = np.where(Sr)[0]; H = calc.H; F = calc.M.F
    for b in combo:                                                    # support condition: S_r within S_b
        if support_of(b)[rows].mean() < TAU: return False
    share = max(0.0, 1 - sum(1 - hold_on(b)[rows].mean() for b in combo))   # T1(b) with h_i^(r)
    def ev(e):
        if not e.free_symbols: return np.full(len(rows), float(e))
        syms, fn = calc.lam(e)
        with np.errstate(all="ignore"):
            v = fn(*[H[rows, F.index(str(z))] for z in syms])
        return np.broadcast_to(np.asarray(v, float), (len(rows),))
    for dv in divisors:                                                # every divisor, separately
        if dv.free_symbols and not guard_ok(ev(dv)): return False
        if not dv.free_symbols and float(dv) <= 0: return False
    L, R = ev(lhs), ev(rhs)
    ok = np.isfinite(L) & np.isfinite(R) & (np.abs(L - R) <= lim * np.maximum(1.0, np.abs(R)))   # no extra TOL
    return ok.mean() >= share


# ------------------------------------------------------------------ the stage
def reduce_v5(ds, F, disc, hold, M, inv, rng, depth=2):
    U = UN.unit_map(ds, F)
    log, dropped, flags = dict(input=len(inv)), {}, {}
    def drop(reason, n=1): dropped[reason] = dropped.get(reason, 0) + n

    # 1. copy classes + rewrite
    copy_flags = {}
    rep = copy_classes(F, disc, hold, U, copy_flags)
    copies = {}
    for i, r_ in enumerate(rep): copies.setdefault(r_, []).append(F[i])
    copies = [v for v in copies.values() if len(v) > 1]
    tindex = {(tuple(sorted(M.terms[t][0])), M.toff[t]): t for t in range(len(M.terms))}
    seen = {}
    ABL = set(filter(None, os.environ.get("EIM_ABLATE", "").split(",")))
    for r in inv:
        if "A2" in ABL and any(rep[i] != i for i in variables(r["spec"], M)):    # ablation A2: v2-style drop
            drop("rewrite: A2 non-representative dropped"); continue
        s, why = rewrite(r["spec"], rep, M, tindex)
        if why: drop("rewrite: " + why); continue
        key = json.dumps(s)
        if key not in seen or r.get("disc_rate", 0) > seen[key].get("disc_rate", 0):
            seen[key] = dict(r, spec=s)
    R = list(seen.values())
    drop("rewrite: duplicate after rewrite", len(inv) - len(R) - sum(v for k, v in dropped.items() if k.startswith("rewrite")))
    log["after_rewrite"] = len(R)

    # 2. admissibility
    minsup = max(MN.MIN_SUPPORT, MN.MIN_SUPPORT_FRAC * len(hold))
    adm = []
    for r in R:
        s, c = r["spec"], r.get("c", 1.0)
        ok, sup = rel_masks(s, c, M, hold)
        # v4 change C2 (PREREGISTRATION_v4 sec. 3): a conditional-difference rule ("cond") needs >= MIN_SUPPORT
        # INFORMATIVE rows (condition true and y != w, which is what rel_masks counts as its support), without the
        # 5%-of-H fraction; every other kind keeps the v3 threshold. EIM_V3_COMPAT=1 restores v3 exactly.
        need = MN.MIN_SUPPORT if (s[0] == "cond" and not V3_COMPAT) else minsup
        if sup.sum() < need: drop("support"); continue
        if ok.sum() / sup.sum() < need_of(s): drop("validity (hold-out)"); continue
        uc = None if "A4" in ABL else UN.check(s, M, U)
        if uc is False: drop("units inconsistent"); continue
        rflags = [] if uc else ["unit-unchecked"]
        vs = variables(s, M); cv = {s[4]} if s[0] == "cond" else set()
        if s[0] not in ("bin", "excl") and "A5" not in ABL:
            vals = np.round(hold[sup, vs[0]], 9)
            if np.unique(vals, return_counts=True)[1].max() / len(vals) >= DOMINANT: drop("degenerate lhs"); continue
        rows = np.where(sup)[0]; vac = False
        for j in sorted(set(vs) - cv):                                  # within-support permutation
            if s[0] == "bin" or "A5" in ABL: break
            orig = hold[rows, j].copy(); hold[rows, j] = rng.permutation(orig)
            ok2, sup2 = rel_masks(s, c, M, hold); hold[rows, j] = orig
            if (ok2 & sup2)[rows].mean() >= need_of(s): vac = True; break
        if vac: drop("vacuous (within-support permutation)"); continue
        if s[0] not in ("bin", "excl"):                                 # substitution test (flag only)
            for j in sorted(set(vs) - cv):
                col = hold[rows, j]
                if np.std(col) == 0: continue
                best, bk = 0.0, None
                for kk in range(len(F)):
                    if kk in vs or np.std(hold[rows, kk]) == 0: continue
                    cc = abs(np.corrcoef(col, hold[rows, kk])[0, 1])
                    if np.isfinite(cc) and cc > best: best, bk = cc, kk
                if bk is None: continue
                orig = hold[rows, j].copy(); hold[rows, j] = hold[rows, bk]
                ok3, sup3 = rel_masks(s, c, M, hold); hold[rows, j] = orig
                if (ok3 & sup3)[rows].mean() >= need_of(s): rflags.append(f"substitutable:{F[j]}->{F[bk]}")
        r["flags"] = rflags; r["support_n"] = int(sup.sum()); r["hold_rate"] = float(ok.sum() / sup.sum())
        adm.append(r)
    log["admissible"] = len(adm)

    # 3. epsilon-perturbation
    def form_key(s, t):
        k = s[0]
        if k == "ratio": return (k, s[1], s[2], s[4], t)
        if k in ("inv",): return (k, s[1], s[2], t)
        if k == "floor": return (k, s[1], s[2], s[4], t)
        return None
    index = {}
    for r in adm:
        s = r["spec"]
        if s[0] in ("ratio", "inv", "floor"): index[form_key(s, s[3])] = r
    nonneg = {i for i in range(len(F)) if (disc[:, i] >= 0).all()}
    le_index = {}
    for r in adm:
        s = r["spec"]
        if s[0] == "le":
            le_index.setdefault((s[1], tuple(sorted(M.terms[s[2]][0]))), []).append(M.toff[s[2]])
    def le_implied(s):
        """Inequality version of 5.3: x <= u+k is dropped when an admissible stronger bound implies it:
        x <= u+k' with k' < k, or x <= a+k' with k' <= k for one summand a of u = a+b and b >= 0."""
        x, idx, k = s[1], tuple(sorted(M.terms[s[2]][0])), M.toff[s[2]]
        if any(k2 < k for k2 in le_index.get((x, idx), [])): return True
        if len(idx) == 2:
            for a, b in (idx, idx[::-1]):
                if b in nonneg and any(k2 <= k for k2 in le_index.get((x, (a,)), [])): return True
        return False
    kept = []
    for r in adm:
        s = r["spec"]
        if s[0] == "le" and le_implied(s):
            drop("epsilon-perturbation (inequality implied by a stronger bound)"); continue
        if s[0] in ("ratio", "inv", "floor"):
            idx, off = M.terms[s[3]][0], M.toff[s[3]]
            simpler = [tindex.get(((i,), 0)) for i in idx] if len(idx) == 2 else []
            if off != 0: simpler.append(tindex.get((tuple(sorted(idx)), 0)))
            hit = None
            for t2 in simpler:
                if t2 is None: continue
                r2 = index.get(form_key(s, t2))
                if r2 is not None and abs(r.get("c", 1.0) - r2.get("c", 1.0)) <= TOL * max(abs(r2.get("c", 1.0)), 1e-300):
                    hit = r2; break
            if hit is not None: drop("epsilon-perturbation"); continue
        kept.append(r)
    log["after_perturbation"] = len(kept)

    # 4. scope
    glob, cond, order = [], [], []
    for r in kept:
        s = r["spec"]
        if s[0] in ("le", "bin", "excl"): order.append(r); continue
        if s[0] == "cond": r["scope"] = "conditional"; cond.append(r); continue
        gated = False
        if s[0] in ("ratio", "inv", "floor") and len(M.terms[s[3]][0]) == 1 and M.toff[s[3]] == 0:
            i = M.terms[s[3]][0][0]; orig = hold[:, i].copy()
            hold[:, i] = (orig != 0).astype(float); gated = holds_(s, r.get("c", 1.0), M, hold); hold[:, i] = orig
        ok, sup = rel_masks(s, r.get("c", 1.0), M, hold); r["support_frac"] = float(sup.mean())
        if gated: r["scope"] = "indicator-gated"; cond.append(r)
        elif sup.mean() >= GLOBAL_SUPPORT: r["scope"] = "global"; glob.append(r)
        else: r["scope"] = "conditional"; cond.append(r)
    log.update(global_candidates=len(glob), conditional_candidates=len(cond), order_candidates=len(order))

    # 5-6. bases via calculus D
    calc = Calculus(M, hold, depth)
    cache = {}
    def masks(r):
        if id(r) not in cache: cache[id(r)] = rel_masks(r["spec"], r.get("c", 1.0), M, hold)
        return cache[id(r)]
    support_of = lambda r: masks(r)[1]
    hold_on = lambda r: masks(r)[0]
    cond_of = lambda r: (r["spec"][4], r["spec"][5]) if r["spec"][0] == "cond" else None
    key = lambda r: (DL(r, M), -r.get("support_n", 0), render(r["spec"], r.get("c", 1.0), M))

    def build(cands, prior):
        B, deriv = [], {}
        for r in sorted(cands, key=key):
            used = derivable(r, prior + B, calc, support_of, hold_on, cond_of)
            if used is None: B.append(r)
            else: deriv[id(r)] = (r, used)
        for b in sorted(B, key=key, reverse=True):                     # irredundancy pass, highest DL first
            rest = [x for x in B if x is not b]
            used = derivable(b, prior + rest, calc, support_of, hold_on, cond_of)
            if used is None: continue
            dep = [(r, u) for r, u in deriv.values() if any(x is b for x in u)]
            new = {}
            for r, _ in dep:                                            # coverage re-check
                u2 = derivable(r, prior + rest, calc, support_of, hold_on, cond_of)
                if u2 is None: break
                new[id(r)] = (r, u2)
            else:
                B = rest; deriv.update(new); deriv[id(b)] = (b, used)
        return B, deriv

    gB, gd = build(glob, [])
    # v5 change D1 (PREREGISTRATION_v5 sec. 2): alternative forms. Two global-basis rules of the same kind (ratio, inv,
    # floor) with the same target and the same first operand that differ only in the term u are two forms of one
    # relation on these rows; the simpler u is kept (fewer features, then smaller |offset|, then term index) and the
    # other is reported under "alternative_forms", outside the basis. EIM_V4_COMPAT=1 turns D1 off.
    alt = []
    if not V4_COMPAT:
        def cx(r):
            t = r["spec"][3]; k = r["spec"][4] if r["spec"][0] == "floor" else 0
            return (len(M.terms[t][0]), abs(k) + abs(M.toff[t]), t)
        groups = {}
        for r in gB:
            if r["spec"][0] in ("ratio", "inv", "floor"): groups.setdefault((r["spec"][0], r["spec"][1], r["spec"][2]), []).append(r)
        for g in groups.values():
            if len(g) > 1:
                keep = min(g, key=cx); alt += [r for r in g if r is not keep]
        gB = [r for r in gB if not any(r is a for a in alt)]
    cB, cd = build(cond, gB)

    # 7. order rules: transitive reduction of single, offset-free bounds (offset and pair implications are in 5.3)
    le = [r for r in order if r["spec"][0] == "le"]
    single = {(r["spec"][1], M.terms[r["spec"][2]][0][0]) for r in le if len(M.terms[r["spec"][2]][0]) == 1 and M.toff[r["spec"][2]] == 0}
    ord_keep = []
    for r in le:
        s = r["spec"]; x, t = s[1], M.terms[s[2]][0]
        if len(t) == 1 and M.toff[s[2]] == 0 and any((x, b) in single and (b, t[0]) in single for b in range(len(F)) if b not in (x, t[0])):
            drop("order: transitive"); continue
        ord_keep.append(r)
    ord_keep += [r for r in order if r["spec"][0] in ("bin", "excl")]

    out = lambda rs: [dict(relation=render(r["spec"], r.get("c", 1.0), M), kind=r["kind"], spec=r["spec"], c=r.get("c"),
                           DL=DL(r, M), support=r.get("support_n"), hold_rate=r.get("hold_rate"), scope=r.get("scope"),
                           flags=r.get("flags", [])) for r in rs]
    der = lambda d: [dict(relation=render(r["spec"], r.get("c", 1.0), M),
                          derived_from=[render(b["spec"], b.get("c", 1.0), M) for b in u]) for r, u in d.values()]
    log.update(copy_classes=len(copies), global_basis=len(gB), conditional_basis=len(cB), order_rules=len(ord_keep))
    return dict(log=log, dropped=dropped, copies=copies, copy_flags=copy_flags, global_basis=out(gB), conditional_basis=out(cB),
                order_rules=out(ord_keep), derived=der(gd) + der(cd), depth=depth,
                **({} if V4_COMPAT else dict(alternative_forms=out(alt))))


def holds_(s, c, M, X):
    ok, sup = rel_masks(s, c, M, X)
    return sup.sum() > 0 and ok.sum() / sup.sum() >= need_of(s)


# Study-data runs: only through eim/v3/run_v3.py (verifies the freeze manifest first).
