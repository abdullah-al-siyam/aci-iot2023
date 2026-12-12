"""EIM v3 discovery (PREREGISTRATION_v3 draft, section 4.2): the frozen v1.1 grammar plus offset terms.

Change vs v1.1: for every term u whose summands are all integer counts (unit map: count=True), the shifted
terms u + k, k in OFFSETS, are added to the term library. Shifted terms are used only in
  * ratio forms with g in {u, 1/u}   (x = c*y*(u+k), x = c*y/(u+k); the other g-forms already contain +/-1),
  * inverse forms                     (x = c*(u+k)/y)       -> e.g. UNSW rate = (spkts+dpkts-1)/dur,
  * inequalities                      (x <= u+k, tight)     -> e.g. ack_cnt <= n-1.
They are NOT used in floor forms (those already carry their own offset k in {-1,0,1}).
A shifted term is defined only on rows where u + k > 0 (support rule).
Everything else (thresholds, screening, confirmation, dedupe) is unchanged.
"""
import os, sys, time, json, argparse
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim import mine as MN
from eim.mine import G_FORMS, N_SCREEN
from eim.v3.units import unit_map

OFFSETS = (-2, -1, 1, 2)
# Exploratory ablations (BASELINE_PROTOCOL_v3.md, A1-A5), selected by the entry points through EIM_ABLATE.
ABLATE = set(filter(None, os.environ.get("EIM_ABLATE", "").split(",")))


class MinerV3(MN.Miner):
    def __init__(self, F, D, units):
        super().__init__(F, D)
        self.units = units
        self.toff = [0] * len(self.terms)
        count = {i for i in self.integer if units.get(F[i], (None, False))[1]}
        base = list(range(len(self.terms)))
        for t in base:
            idx = self.terms[t][0]
            if all(i in count for i in idx):
                for k in (() if "A1" in ABLATE else OFFSETS):
                    v = self.terms[t][1] + k
                    self.terms.append((idx, np.where(v > 0, v, np.nan)))
                    self.toff.append(k)
        self.T = np.stack([t[1] for t in self.terms])
        self.shifted = np.array([o != 0 for o in self.toff])

    def tname(self, t):
        s = "+".join(self.F[i] for i in self.terms[t][0])
        k = self.toff[t]
        return s if k == 0 else f"{s}{k:+d}"

    def inequalities(self):
        D, F = self.D, self.F
        with np.errstate(invalid="ignore"):
            for xi in range(len(F)):
                x = D[:, xi]
                if len(np.unique(x)) < MN.MIN_DISTINCT: continue
                Tf = np.where(np.isfinite(self.T), self.T, np.inf)   # undefined shifted rows never bind
                le = (x[None, :] <= Tf + 1e-9).mean(1)
                eq = (np.abs(x[None, :] - self.T) <= 1e-9).mean(1)
                for t in np.where((le == 1.0) & (eq >= 0.01))[0]:
                    if xi in self.terms[t][0]: continue
                    self.add("inequality", [F[xi]] + [F[i] for i in self.terms[t][0]], f"{F[xi]} ≤ {self.tname(t)}",
                             1.0, 1.0, len(x), ("le", xi, int(t)))

    def ratio_family(self):
        D, F = self.D, self.F; d = len(F)
        S = D[:N_SCREEN]; TS = self.T[:, :N_SCREEN]
        with np.errstate(all="ignore"):
            GT = {gname: g(TS) for gname, g in G_FORMS.items()}
            FL = {k: np.where(TS + k > 0, TS + k, np.nan) for k in (-1, 0, 1)}
        for xi in range(d):
            xs = S[:, xi]
            if len(np.unique(xs)) < 3: continue
            for yi in range(d):
                if yi == xi: continue
                ys = S[:, yi]
                with np.errstate(all="ignore"):
                    for gname, g in G_FORMS.items():
                        m = self._screen_matrix(xs, ys[None, :] * GT[gname])
                        for t in np.where(m)[0]:
                            if xi in self.terms[t][0]: continue
                            if self.shifted[t] and gname not in ("u", "1/u"): continue
                            rhs = D[:, yi] * g(self.T[t])
                            r = self.confirm(D[:, xi], rhs)
                            if r:
                                self.add("ratio", [F[xi], F[yi]] + [F[i] for i in self.terms[t][0]],
                                         f"{F[xi]} = {r[0]:.6g}·{F[yi]}·g({self.tname(t)}), g = {gname}", *r, ("ratio", xi, yi, int(t), gname))
                    m = self._screen_matrix(xs, TS / ys[None, :])
                    for t in np.where(m)[0]:
                        if xi in self.terms[t][0]: continue
                        rhs = self.T[t] / D[:, yi]
                        r = self.confirm(D[:, xi], rhs)
                        if r:
                            self.add("inverse", [F[xi], F[yi]] + [F[i] for i in self.terms[t][0]],
                                     f"{F[xi]} = {r[0]:.6g}·({self.tname(t)}) / {F[yi]}", *r, ("inv", xi, yi, int(t)))
                    if xi in self.integer:
                        for k in (-1, 0, 1):
                            m = self._screen_matrix(xs, np.floor(ys[None, :] / FL[k]), fit_c=False, zero_ok=True)
                            for t in np.where(m)[0]:
                                if self.shifted[t]: continue
                                if xi in self.terms[t][0] or (len(self.terms[t][0]) == 1 and self.terms[t][0][0] == yi and k == 0): continue
                                den_f = self.T[t] + k
                                rhs = np.where(den_f > 0, np.floor(D[:, yi] / den_f), np.nan)
                                r = self._confirm_floor(D[:, xi], rhs)
                                if r:
                                    self.add("floor", [F[xi], F[yi]] + [F[i] for i in self.terms[t][0]],
                                             f"{F[xi]} = floor({F[yi]} / ({self.tname(t)}{k:+d}))", *r, ("floor", xi, yi, int(t), k))


def mine(ds, F, disc, units):
    M = MinerV3(F, disc, units)
    timing = {}
    for name, fn in (("linear/sum/power", M.linear_sum_power), ("ratio family", M.ratio_family), ("ordering", M.ordering_pairs),
                     ("conditional", M.conditional), ("inequalities", M.inequalities), ("domains/exclusions", M.domains_exclusions)):
        t = time.time(); fn(); timing[name] = round(time.time() - t, 1)
    inv = MN.dedupe(M.found)
    for i in inv:
        i["spec"] = [int(x) if isinstance(x, np.integer) else x for x in i["spec"]]
    return M, json.loads(json.dumps(inv, default=float)), timing
