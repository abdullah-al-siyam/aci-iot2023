"""Per-flow evaluation of EIM rules for the bridge (protocol v1.12, sections 4 and 6).

Items come from the frozen EIM v6 conversion (eim/v6/score_v6.eim_items): global, conditional, derived and order rules
and every pair of a copy class. A rule is ASSESSABLE on a flow when both sides are finite (the frozen evaluator's
defined mask) and its own condition holds (score_v6.cond_fn). A flow VIOLATES a rule when it is assessable and the
frozen tolerance fails (eim/v3/score_baselines: equalities 1e-3 * max(1, |rhs|), inequalities 1e-9).

Admission margin (witnesses only, section 4): equalities |lhs - rhs| > 1e-3 * max(1, |rhs|) (the frozen tolerance);
inequalities lhs > rhs + 1e-6 * max(1, |rhs|) (">=" mirrored); "one of" domain rules: value outside the set."""
import re
import numpy as np, sympy as sp
from eim.v3 import score_baselines as SB
from eim.v6 import score_v6 as SC

INEQ_MARGIN = 1e-6


class Rule:
    def __init__(self, line, cond, typ, F, rid):
        self.line, self.cond, self.typ, self.id = line, cond, typ, rid
        self.F = F
        self.p = SB.daikon_relation(line, F)
        self.c = SC.cond_fn(cond, F) if cond else None
        self.parsed = self.p is not None and not (cond is not None and self.c is None)
        self.vars = sorted(self.p[1]) if self.p else []
        self._margin = self._build_margin()

    def _build_margin(self):
        m = re.fullmatch(r"(\w+) one of \{ (.+) \}", self.line)
        if m:
            vals = [float(v) for v in m.group(2).split(",")]; j = self.F.index(m.group(1))
            return lambda X: ~np.isin(X[:, j], vals)
        m = re.fullmatch(r"(.+?)\s*(==|<=|>=|<|>|!=)\s*(.+)", self.line)
        if not m or not self.parsed: return None
        a, op, b = m.groups()
        syms = {f: sp.Symbol(f) for f in self.F}
        ea = sp.sympify(a.replace("**", "^").replace("^", "**"), locals=syms); eb = sp.sympify(b, locals=syms)
        order = sorted({str(s) for s in (ea.free_symbols | eb.free_symbols)})
        idx = [self.F.index(v) for v in order]
        fa = sp.lambdify([syms[v] for v in order], ea, "numpy"); fb = sp.lambdify([syms[v] for v in order], eb, "numpy")
        def sides(X):
            cols = [X[:, j] for j in idx]
            with np.errstate(all="ignore"):
                A = np.broadcast_to(np.asarray(fa(*cols), float), (len(X),)); B = np.broadcast_to(np.asarray(fb(*cols), float), (len(X),))
            return A, B
        if op == "==":
            return lambda X: (lambda A, B: np.abs(A - B) > SB.TOL * np.maximum(1.0, np.abs(B)))(*sides(X))
        if op in ("<=", "<"):
            return lambda X: (lambda A, B: A > B + INEQ_MARGIN * np.maximum(1.0, np.abs(B)))(*sides(X))
        if op in (">=", ">"):
            return lambda X: (lambda A, B: A < B - INEQ_MARGIN * np.maximum(1.0, np.abs(B)))(*sides(X))
        return None

    def evaluate(self, X):
        """-> (assessable, violated) boolean arrays, frozen score_v6 semantics."""
        if not self.parsed:
            z = np.zeros(len(X), bool); return z, z
        with np.errstate(all="ignore"):
            ok, dm = self.p[2](X)
        ass = dm & (self.c(X) if self.c is not None else True)
        return ass, ass & ~ok

    def breaks_with_margin(self, X):
        """assessable and violated beyond the admission margin."""
        ass, _ = self.evaluate(X)
        if self._margin is None: return np.zeros(len(X), bool)
        with np.errstate(all="ignore"):
            return ass & self._margin(X)


def rules_from(R, F):
    """EIM rule set (v6 confirmed basis) -> [Rule]"""
    return [Rule(line, cond, typ, F, i) for i, (line, cond, typ) in enumerate(SC.eim_items(R))]


def flow_matrix(rules, X):
    """-> (A, V): (rows x rules) assessable and violated matrices."""
    A = np.zeros((len(X), len(rules)), bool); V = np.zeros_like(A)
    for j, r in enumerate(rules):
        A[:, j], V[:, j] = r.evaluate(X)
    return A, V
