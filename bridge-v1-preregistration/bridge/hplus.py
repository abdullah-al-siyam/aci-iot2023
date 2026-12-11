"""H+ : the hand set of the bridge protocol (v1.12, Appendix C).

(i)  H-1..H-10: the 10 hand-coded identities of src/mutation.py extractor_consistency (same formulas, same guarded
     denominators, same tolerances in mode "hand").
(ii) C-1..C-10: further relations that Mutator._apply_v2 writes by formula.
(iii) applicability: an item is evaluated only where all its features are present and its condition holds; a flow
     with n = fwd_pkts + bwd_pkts = 0 is excluded from relation evaluation as a whole.

Two validation modes:
  "hand"   tolerances of the hand-coded check (Appendix C (i)); (ii) items relative and absolute 1e-3,
           floor items compared exactly after the same tolerance.
  "strict" post-projection rules of section 4: floor items exact integer equality, other equalities
           residual <= 1e-9 * max(1, |rhs|), inequalities and integrality with no tolerance.

project(X): the exact H+ projection of section 4, in the fixed order of the protocol."""
import numpy as np
from src.mutation import PROFILES

EQ_STRICT = 1e-9


class HPlus:
    def __init__(self, F, ds):
        self.F = list(F); self.f = {n: i for i, n in enumerate(F)}; self.ds = ds
        self.sub_mode = PROFILES[ds]["subflow_mode"]           # "total" (ASEADOS) or "per_packet" (ACI)

    def has(self, *names):
        return all(n in self.f for n in names)

    def _cols(self, X):
        return {n: X[:, i] for n, i in self.f.items()}

    # ------------------------------------------------------------------ item definitions
    def items(self, X):
        """-> list of dicts: id, kind ('eq'|'floor'|'ineq'|'int'), lhs, rhs (arrays), app (bool array),
        hand tolerances (rtol, atol) for 'eq'/'floor', hand slack for 'ineq'."""
        g = self._cols(X); has = self.has; out = []
        nf, nb = g["fwd_pkts"], g["bwd_pkts"]; n = nf + nb
        S = g["fwd_bytes"] + g["bwd_bytes"]
        live = n > 0                                            # (iii) rule 2: n = 0 excluded as a whole
        sec = np.maximum(g["flow_duration"], 1.0) / 1e6
        T = lambda m: live & m
        allrows = np.ones(len(X), bool)
        def add(i, kind, lhs, rhs, app, rtol=1e-3, atol=1e-3, slack=1e-3):
            out.append(dict(id=i, kind=kind, lhs=np.asarray(lhs, float), rhs=np.asarray(rhs, float),
                            app=np.asarray(app, bool), rtol=rtol, atol=atol, slack=slack))
        with np.errstate(all="ignore"):
            first = g["pkt_size_avg"] * n - S if has("pkt_size_avg") else None
            if first is not None:
                # H-1: first >= -1e-3*max(1,S) in the hand check  ->  lhs=-first <= rhs=0, slack scaled by S
                add("H-1", "ineq", -first, np.zeros(len(X)), T(allrows), slack=1e-3 * np.maximum(1, S))
                if has("pkt_len_mean"):
                    add("H-2", "eq", g["pkt_len_mean"], (S + first) / (n + 1), T(allrows))
                if has("pkt_len_var"):
                    SS = (np.clip(nf - 1, 0, None) * g["fwd_len_std"] ** 2 + nf * g["fwd_len_mean"] ** 2 +
                          np.clip(nb - 1, 0, None) * g["bwd_len_std"] ** 2 + nb * g["bwd_len_mean"] ** 2 + first ** 2)
                    m = (S + first) / (n + 1)
                    add("H-3", "eq", g["pkt_len_var"], (SS - (n + 1) * m ** 2) / np.maximum(n, 1), T(allrows), 1e-2, 1e-2)
            add("H-4", "eq", g["fwd_bytes"], g["fwd_len_mean"] * nf, T(allrows))
            add("H-5a", "ineq", g["fwd_len_min"], g["fwd_len_mean"], T(allrows))
            add("H-5b", "ineq", g["fwd_len_mean"], g["fwd_len_max"], T(allrows))
            add("H-6a", "int", nf, np.round(nf), T(allrows)); add("H-6b", "int", nb, np.round(nb), T(allrows))
            add("H-7", "eq", g["flow_iat_mean"], g["flow_duration"] / np.maximum(n - 1, 1), T(allrows), 1e-2, 1.0)
            add("H-8", "eq", g["flow_pkts_s"], n / sec, T(allrows), 1e-2, 1e-8)
            sub = (("H-9", "subflow_fwd_pkts", nf), ("C-2a", "subflow_fwd_byts", g["fwd_bytes"]),
                   ("C-2b", "subflow_bwd_pkts", nb), ("C-2c", "subflow_bwd_byts", g["bwd_bytes"]))
            for i, c, x in sub:
                if has(c):
                    if self.sub_mode == "total": add(i, "eq", g[c], x, T(allrows))
                    else: add(i, "floor", g[c], np.floor(x / np.maximum(n, 1)), T(allrows))
            if has("fwd_act_data_pkts"):
                add("H-10", "ineq", g["fwd_act_data_pkts"], nf, T(allrows))
            if has("fwd_seg_avg"): add("C-1", "eq", g["fwd_seg_avg"], g["fwd_len_mean"], T(allrows))
            if has("flow_byts_s"): add("C-3", "eq", g["flow_byts_s"], S / sec, T(allrows))
            if has("fwd_pkts_s"): add("C-4a", "eq", g["fwd_pkts_s"], nf / sec, T(allrows))
            if has("bwd_pkts_s"): add("C-4b", "eq", g["bwd_pkts_s"], nb / sec, T(allrows))
            if has("pkt_size_avg", "pkt_len_mean"):
                add("C-5", "eq", g["pkt_len_mean"] * (n + 1), g["pkt_size_avg"] * n, T(n >= 1))
            if has("pkt_len_std", "pkt_len_var"):
                add("C-6", "eq", g["pkt_len_std"], np.sqrt(np.clip(g["pkt_len_var"], 0, None)), T(allrows))
            if has("pkt_len_max", "pkt_len_min", "bwd_len_max", "bwd_len_min"):
                emax, emin = self._c7(g)
                add("C-7a", "eq", g["pkt_len_max"], emax, T(allrows)); add("C-7b", "eq", g["pkt_len_min"], emin, T(allrows))
            if has("down_up_ratio"):
                add("C-8", "floor", g["down_up_ratio"], np.where(nf > 0, np.floor(nb / np.maximum(nf, 1)), 0.0), T(allrows))
            if has("fwd_iat_mean", "fwd_iat_tot"):
                add("C-9", "eq", g["fwd_iat_mean"], g["fwd_iat_tot"] / np.maximum(nf - 1, 1), T(nf >= 2))
            add("C-10", "eq", g["fwd_len_mean"], g["fwd_bytes"] / np.maximum(nf, 1), T(nf > 0))
        return out

    @staticmethod
    def _c7(g):
        nf, nb = g["fwd_pkts"], g["bwd_pkts"]
        emax = np.where(nf == 0, g["bwd_len_max"], np.where(nb == 0, g["fwd_len_max"], np.maximum(g["fwd_len_max"], g["bwd_len_max"])))
        emin = np.where(nf == 0, g["bwd_len_min"], np.where(nb == 0, g["fwd_len_min"], np.minimum(g["fwd_len_min"], g["bwd_len_min"])))
        return emax, emin

    # ------------------------------------------------------------------ validation
    @staticmethod
    def item_ok(it, mode):
        lhs, rhs, k = it["lhs"], it["rhs"], it["kind"]
        with np.errstate(all="ignore"):
            fin = np.isfinite(lhs) & np.isfinite(rhs)
            if mode == "hand":
                if k in ("eq", "floor"): ok = np.abs(lhs - rhs) <= it["atol"] + it["rtol"] * np.abs(rhs)
                elif k == "ineq": ok = lhs <= rhs + it["slack"]
                else: ok = np.abs(lhs - rhs) <= 1e-3 + 1e-3 * np.abs(rhs)
            else:                                                     # strict (post-projection), section 4
                if k == "floor": ok = (lhs == rhs) & (lhs == np.round(lhs))
                elif k == "eq": ok = np.abs(lhs - rhs) <= EQ_STRICT * np.maximum(1.0, np.abs(rhs))
                elif k == "ineq": ok = lhs <= rhs
                else: ok = lhs == rhs
        return np.where(it["app"], ok & fin, True)

    def check(self, X, mode="hand"):
        """-> (all_ok per row, {item id: per-row ok}, {item id: per-row applicable})"""
        its = self.items(X); per = {}; app = {}
        for it in its:
            per[it["id"]] = self.item_ok(it, mode); app[it["id"]] = it["app"]
        allok = np.all(np.stack(list(per.values()), 1), 1) if per else np.ones(len(X), bool)
        return allok, per, app

    # ------------------------------------------------------------------ exact projection (section 4)
    def project(self, X):
        """Recompute every derived feature on the left of an H+ equality from the others, in the protocol's fixed order.
        pkt_size_avg is a base feature (it defines first) and is never recomputed. Returns a new array."""
        Y = np.array(X, dtype=np.float64, copy=True); f = self.f; has = self.has
        c = lambda n: Y[:, f[n]]
        def setv(name, val, where):
            if name in f:
                Y[:, f[name]] = np.where(where, val, Y[:, f[name]])
        with np.errstate(all="ignore"):
            nf, nb = c("fwd_pkts").copy(), c("bwd_pkts").copy(); n = nf + nb; live = n > 0
            sec = np.maximum(c("flow_duration"), 1.0) / 1e6
            setv("fwd_len_mean", c("fwd_bytes") / np.maximum(nf, 1), live & (nf > 0))                  # C-10
            if has("fwd_seg_avg"): setv("fwd_seg_avg", c("fwd_len_mean"), live)                       # C-1
            for col, x in (("subflow_fwd_pkts", nf), ("subflow_fwd_byts", c("fwd_bytes")),             # H-9, C-2
                           ("subflow_bwd_pkts", nb), ("subflow_bwd_byts", c("bwd_bytes"))):
                if has(col):
                    setv(col, x if self.sub_mode == "total" else np.floor(x / np.maximum(n, 1)), live)
            S = c("fwd_bytes") + c("bwd_bytes")
            if has("flow_byts_s"): setv("flow_byts_s", S / sec, live)                                  # C-3
            setv("flow_pkts_s", n / sec, live)                                                         # H-8
            if has("fwd_pkts_s"): setv("fwd_pkts_s", nf / sec, live)                                   # C-4
            if has("bwd_pkts_s"): setv("bwd_pkts_s", nb / sec, live)
            if has("pkt_size_avg"):
                first = c("pkt_size_avg") * n - S
                if has("pkt_len_mean"): setv("pkt_len_mean", (S + first) / (n + 1), live)              # H-2
                if has("pkt_len_var"):                                                                 # H-3
                    SS = (np.clip(nf - 1, 0, None) * c("fwd_len_std") ** 2 + nf * c("fwd_len_mean") ** 2 +
                          np.clip(nb - 1, 0, None) * c("bwd_len_std") ** 2 + nb * c("bwd_len_mean") ** 2 + first ** 2)
                    m = (S + first) / (n + 1)
                    setv("pkt_len_var", (SS - (n + 1) * m ** 2) / np.maximum(n, 1), live)
            if has("pkt_len_std", "pkt_len_var"): setv("pkt_len_std", np.sqrt(np.clip(c("pkt_len_var"), 0, None)), live)  # C-6
            if has("pkt_len_max", "pkt_len_min", "bwd_len_max", "bwd_len_min"):                        # C-7
                emax, emin = self._c7({k: c(k) for k in ("fwd_pkts", "bwd_pkts", "fwd_len_max", "fwd_len_min", "bwd_len_max", "bwd_len_min")})
                setv("pkt_len_max", emax, live); setv("pkt_len_min", emin, live)
            if has("down_up_ratio"):                                                                   # C-8
                setv("down_up_ratio", np.where(nf > 0, np.floor(nb / np.maximum(nf, 1)), 0.0), live)
            setv("flow_iat_mean", c("flow_duration") / np.maximum(n - 1, 1), live)                     # H-7
            if has("fwd_iat_mean", "fwd_iat_tot"):                                                     # C-9
                setv("fwd_iat_mean", c("fwd_iat_tot") / np.maximum(nf - 1, 1), live & (nf >= 2))
        return Y

    @staticmethod
    def projection_change_ok(X, Y, rel=1e-6):
        """True where projection moved no feature by more than rel * max(1, |x|)."""
        with np.errstate(all="ignore"):
            d = np.abs(Y - X) <= rel * np.maximum(1.0, np.abs(X))
            d |= (~np.isfinite(X)) & (~np.isfinite(Y))
        return d.all(1)
