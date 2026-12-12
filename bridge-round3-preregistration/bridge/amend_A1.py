"""Amendment A1 to the bridge freeze (see bridge/AMENDMENT_A1.md). Crash-only fix, applied at run time; the frozen file
eim/v5/reduce_v5.py is not edited.

In the frozen `Calculus.try_derive`, a candidate derivation whose final coefficient q is a complex number made
`float(q)` raise TypeError and stopped EIM reduction on ASEADOS (study run, 2026-12-11 06:52 UTC). Under A1 such a
candidate is skipped (a relation with a complex coefficient is not a derivation of a real-valued rule). Wherever
float(q) succeeds, the behaviour is exactly the frozen one, so every earlier result of the frozen code is unchanged."""
from eim.v5 import reduce_v5 as _R


def _try_derive_A1(self, r, combo):
    eq = self.eq(r)
    if eq is None: return
    den = self.den
    def rec(i, lhs, rhs, divs):
        if i == len(combo):
            if rhs == 0: return
            q = self.ratio(lhs, rhs)
            if q is not None and q.is_number:
                try:
                    qf = float(q)                       # A1: the only change
                except TypeError:
                    return                              # complex coefficient: not a derivation
                yield lhs, rhs, qf, divs + [den(lhs), den(rhs)]
            return
        beq = self.eq(combo[i])
        if beq is None: return
        shared = (lhs.free_symbols | rhs.free_symbols) & (beq[0].free_symbols | beq[1].free_symbols)
        for sy in sorted(shared, key=lambda z: (z != beq[0], str(z))):
            expr = self.solve_for(combo[i], sy)
            if expr is None: continue
            yield from rec(i + 1, self.sub(lhs, sy, expr), self.sub(rhs, sy, expr), divs + [den(expr), den(beq[1])])
    yield from rec(0, eq[0], eq[1], [den(eq[1])])


def apply():
    _R.Calculus.try_derive = _try_derive_A1
    return "A1 applied: eim.v5.reduce_v5.Calculus.try_derive skips complex coefficients"
