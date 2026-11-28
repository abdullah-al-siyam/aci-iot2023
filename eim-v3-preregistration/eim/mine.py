"""Extractor Invariant/Identity Mining (EIM) — feasibility prototype.

Searches a fixed, generic grammar of exact relations among flow features
(see eim/PREREGISTRATION.md), confirms candidates on a discovery half and
re-tests them, with constants frozen, on a held-out half.

Run:  python3 -m eim.mine --ds aci aseados
"""
import os, sys, json, time, argparse, itertools
import numpy as np, pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from src.common import META

OUT = os.path.join(ROOT, "eim", "out"); os.makedirs(OUT, exist_ok=True)
TOL = 1e-3          # |lhs - rhs| <= TOL * max(1, |rhs|)
HOLD = 0.999        # an equality must hold on >= 99.9% of its support rows
SCREEN_HOLD = 0.98  # looser bar on the small screening sample
MIN_SUPPORT, MIN_SUPPORT_FRAC, MIN_DISTINCT = 500, 0.05, 5
N_DISC, N_SCREEN = 50000, 512
DROP = set(META) | {"label", "label_fine", "label_orig", "connection_type", "_epoch"}

G_FORMS = {  # x = c * y * g(u)
    "u": lambda u: u, "1/u": lambda u: 1.0 / u, "1/(u+1)": lambda u: 1.0 / (u + 1),
    "1/(u-1)": lambda u: 1.0 / (u - 1), "u/(u+1)": lambda u: u / (u + 1), "u/(u-1)": lambda u: u / (u - 1)}


def close(a, b):
    return np.abs(a - b) <= TOL * np.maximum(1.0, np.abs(b))


BLIND = {  # phase-6 blind datasets (PREREGISTRATION_v2 §4c); loaders only, grammar/thresholds unchanged
    "unsw": [os.path.join(ROOT, "data", "raw", "UNSW", "unsw_test.csv")],   # = official TRAINING partition, 175,341 rows
    "ciciot": [os.path.join(ROOT, "data", "raw", "CICIoT2023", "Merged01.csv"),
               "/mnt/user-data/uploads/TEAM RESEARCH/DATASET/CICIoT2023/Merged01.csv"]}
BLIND_DROP = {"id", "label", "attack_cat"}

# v3 third-extractor dataset (eim/THIRD_DATASET_SELECTION.md), Zeek conn log. Not opened before the v3 freeze.
# Features = the documented numeric measurement fields of Zeek Conn::Info only (identifiers, ports, timestamps,
# nominal fields and labels are excluded by this whitelist, fixed from documentation before the data is seen).
UWF_FILE = os.path.join(ROOT, "data", "raw", "UWF-ZeekData22",
                        "part-00000-7c2e9adb-5430-4792-a42b-10ff5bbd46e8-c000.snappy.parquet")
ZEEK_FEATURES = ["duration", "orig_bytes", "resp_bytes", "missed_bytes", "orig_pkts", "orig_ip_bytes",
                 "resp_pkts", "resp_ip_bytes", "local_orig", "local_resp"]


def _read_uwf():
    df = pd.read_parquet(UWF_FILE)
    df.columns = [c.strip().lower().replace(".", "_").replace(" ", "_") for c in df.columns]
    for c in ("local_orig", "local_resp"):                  # Zeek bool (T/F) -> 1/0
        if c in df and not pd.api.types.is_numeric_dtype(df[c]):
            df[c] = df[c].map({"T": 1, "F": 0, True: 1, False: 0, "true": 1, "false": 0})
    missing = [c for c in ZEEK_FEATURES if c not in df]
    if missing: raise SystemExit(f"uwf: documented Zeek fields not found: {missing}")
    return df[ZEEK_FEATURES].apply(pd.to_numeric, errors="coerce")


# v3 same-tool dataset (eim/CSE2018_GROUND_TRUTH.md): CSE-CIC-IDS2018, first capture day, processed CSV.
CSE_FILE = os.path.join(ROOT, "data", "raw", "CSE-CIC-IDS2018", "Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv")
# CICFlowMeter (2018) header names, normalised (lower case, non-alphanumerics -> "_"), mapped to the ACI canonical
# names so that the unit map and the predicates are shared. Mapping is BY HEADER NAME, as documented; whether a
# column's content matches its name is exactly what the ground truth tests (CSE2018_GROUND_TRUTH.md, G4b).
CSE_RENAME = {
    "tot_fwd_pkts": "fwd_pkts", "tot_bwd_pkts": "bwd_pkts", "totlen_fwd_pkts": "fwd_bytes", "totlen_bwd_pkts": "bwd_bytes",
    **{f"{d}_pkt_len_{s}": f"{d}_len_{s}" for d in ("fwd", "bwd") for s in ("max", "min", "mean", "std")},
    "fwd_psh_flags": "fwd_psh", "bwd_psh_flags": "bwd_psh", "fwd_urg_flags": "fwd_urg", "bwd_urg_flags": "bwd_urg",
    "fwd_header_len": "fwd_hdr_len", "bwd_header_len": "bwd_hdr_len",
    "fin_flag_cnt": "fin_cnt", "syn_flag_cnt": "syn_cnt", "rst_flag_cnt": "rst_cnt", "psh_flag_cnt": "psh_cnt",
    "ack_flag_cnt": "ack_cnt", "urg_flag_cnt": "urg_cnt", "cwe_flag_count": "cwr_cnt", "ece_flag_cnt": "ece_cnt",
    "fwd_seg_size_avg": "fwd_seg_avg", "bwd_seg_size_avg": "bwd_seg_avg",
    "fwd_byts_b_avg": "fwd_byts_blk", "fwd_pkts_b_avg": "fwd_pkts_blk", "fwd_blk_rate_avg": "fwd_blk_rate",
    "bwd_byts_b_avg": "bwd_byts_blk", "bwd_pkts_b_avg": "bwd_pkts_blk", "bwd_blk_rate_avg": "bwd_blk_rate",
    "init_fwd_win_byts": "init_fwd_win", "init_bwd_win_byts": "init_bwd_win", "fwd_seg_size_min": "fwd_seg_min"}


def _norm(c):
    import re as _re
    return _re.sub(r"[^a-z0-9]+", "_", c.strip().lower()).strip("_")


def _read_cse(path=None):
    df = pd.read_csv(path or CSE_FILE, low_memory=False, dtype=str)
    df.columns = [CSE_RENAME.get(_norm(c), _norm(c)) for c in df.columns]
    df = df.drop(columns=[c for c in df.columns if c in DROP or c in ("flow_id", "label")])
    # repeated header lines inside some CIC CSVs and "Infinity"/"NaN" strings: coerce, non-finite rows dropped by load()
    return df.apply(pd.to_numeric, errors="coerce")


def _read(ds):
    if ds == "cse2018":
        return _read_cse()
    if ds == "uwf":
        return _read_uwf()
    if ds not in BLIND:
        return pd.read_parquet(os.path.join(ROOT, "data", "clean", f"{ds}_clean.parquet"))
    path = next(p for p in BLIND[ds] if os.path.exists(p))
    df = pd.read_csv(path, encoding="utf-8-sig", low_memory=False)
    df.columns = [c.strip().lower().replace(" ", "_") for c in df.columns]
    return df.drop(columns=[c for c in df.columns if c in BLIND_DROP])


def load(ds, seed=0):
    df = _read(ds)
    F = [c for c in df.columns if c not in DROP and pd.api.types.is_numeric_dtype(df[c])]
    X = df[F].to_numpy(np.float64)
    keep = np.isfinite(X).all(1); X = X[keep]
    rng = np.random.default_rng(seed); idx = rng.permutation(len(X)); h = len(X) // 2
    disc, hold = X[idx[:h]], X[idx[h:]]
    disc = disc[rng.choice(len(disc), min(N_DISC, len(disc)), replace=False)]
    hold = hold[rng.choice(len(hold), min(N_DISC, len(hold)), replace=False)]
    return F, disc, hold


class Miner:
    def __init__(self, F, D):
        self.F, self.D = F, D
        self.f = {n: i for i, n in enumerate(F)}
        col = lambda i: D[:, i]
        self.integer = [i for i in range(len(F)) if np.all(np.abs(col(i) - np.round(col(i))) < 1e-9)]
        self.binary = [i for i in range(len(F)) if set(np.unique(col(i))) <= {0.0, 1.0}]
        # term library T: single features and sums of two integer features
        self.terms = [((i,), col(i)) for i in range(len(F))]
        for a, b in itertools.combinations(self.integer, 2):
            self.terms.append(((a, b), col(a) + col(b)))
        self.T = np.stack([t[1] for t in self.terms])            # (|T|, rows)
        self.found = []

    def tname(self, t):
        return "+".join(self.F[i] for i in self.terms[t][0])

    # -------------------------------------------------- confirmation on the full discovery sample
    def confirm(self, x, rhs0, fit_c=True):
        valid = np.isfinite(rhs0) & (rhs0 != 0)
        n = valid.sum()
        if n < max(MIN_SUPPORT, MIN_SUPPORT_FRAC * len(x)):
            return None
        xv, rv = x[valid], rhs0[valid]
        if len(np.unique(xv)) < MIN_DISTINCT:
            return None
        c = float(np.dot(xv, rv) / np.dot(rv, rv)) if fit_c else 1.0
        if fit_c and abs(c) < 1e-12:
            return None
        rate = close(xv, c * rv).mean()
        return (c, float(rate), int(n)) if rate >= HOLD else None

    def add(self, kind, feats, desc, c, rate, n, spec):
        self.found.append(dict(kind=kind, features=sorted(set(feats)), relation=desc, c=c, disc_rate=rate, support=n, spec=spec))

    # -------------------------------------------------- grammar
    def linear_sum_power(self):
        D, F = self.D, self.F; d = len(F); S = D[:N_SCREEN]
        for xi in range(d):
            for yi in range(d):
                if xi == yi: continue
                r = self.confirm(D[:, xi], D[:, yi])
                if r:
                    self.add("linear", [F[xi], F[yi]], f"{F[xi]} = {r[0]:.6g}·{F[yi]}", *r, ("lin", xi, yi))
                for p in (0.5, 2.0):
                    rhs = np.where(D[:, yi] >= 0, np.abs(D[:, yi]) ** p, np.nan)
                    r = self.confirm(D[:, xi], rhs, fit_c=False)
                    if r: self.add("power", [F[xi], F[yi]], f"{F[xi]} = {F[yi]}^{p}", *r, ("pow", xi, yi, p))
            for yi, zi in itertools.combinations([i for i in range(d) if i != xi], 2):
                if not close(S[:, xi], S[:, yi] + S[:, zi]).mean() >= SCREEN_HOLD: continue
                r = self.confirm(D[:, xi], D[:, yi] + D[:, zi], fit_c=False)
                if r: self.add("sum", [F[xi], F[yi], F[zi]], f"{F[xi]} = {F[yi]} + {F[zi]}", *r, ("sum", xi, yi, zi))

    def _screen_ok(self, x, rhs0, c):
        v = np.isfinite(rhs0) & (rhs0 != 0)
        return v.sum() == 0 or close(x[v], c * rhs0[v]).mean() >= SCREEN_HOLD

    def _screen_matrix(self, x, R, fit_c=True, zero_ok=False):
        """x: (r,), R: (K, r) candidate right-hand sides -> boolean mask of plausible candidates."""
        with np.errstate(all="ignore"):
            V = np.isfinite(R) & ((R != 0) | zero_ok)
            R0 = np.where(V, R, 0.0)
            if fit_c:
                c = (R0 * x).sum(1) / np.maximum((R0 * R0).sum(1), 1e-300)
            else:
                c = np.ones(len(R))
            ok = (np.abs(x - c[:, None] * R0) <= TOL * np.maximum(1.0, np.abs(c[:, None] * R0))) & V
            nv = V.sum(1)
            return (nv >= 20) & (ok.sum(1) >= SCREEN_HOLD * nv) & ((np.abs(c) > 1e-12) | zero_ok)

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
                            with np.errstate(all="ignore"):
                                rhs = D[:, yi] * g(self.T[t])
                            r = self.confirm(D[:, xi], rhs)
                            if r:
                                self.add("ratio", [F[xi], F[yi]] + [F[i] for i in self.terms[t][0]],
                                         f"{F[xi]} = {r[0]:.6g}·{F[yi]}·g({self.tname(t)}), g = {gname}", *r, ("ratio", xi, yi, t, gname))
                    # inverse: x = c * u / y
                    m = self._screen_matrix(xs, TS / ys[None, :])
                    for t in np.where(m)[0]:
                        if xi in self.terms[t][0]: continue
                        with np.errstate(all="ignore"):
                            rhs = self.T[t] / D[:, yi]
                        r = self.confirm(D[:, xi], rhs)
                        if r:
                            self.add("inverse", [F[xi], F[yi]] + [F[i] for i in self.terms[t][0]],
                                     f"{F[xi]} = {r[0]:.6g}·({self.tname(t)}) / {F[yi]}", *r, ("inv", xi, yi, t))
                    # floor ratio: x = floor(y / (u + k))
                    if xi in self.integer:
                        for k in (-1, 0, 1):
                            m = self._screen_matrix(xs, np.floor(ys[None, :] / FL[k]), fit_c=False, zero_ok=True)
                            for t in np.where(m)[0]:
                                if xi in self.terms[t][0] or (len(self.terms[t][0]) == 1 and self.terms[t][0][0] == yi and k == 0): continue
                                den_f = self.T[t] + k
                                with np.errstate(all="ignore"):
                                    rhs = np.where(den_f > 0, np.floor(D[:, yi] / den_f), np.nan)
                                r = self._confirm_floor(D[:, xi], rhs)
                                if r:
                                    self.add("floor", [F[xi], F[yi]] + [F[i] for i in self.terms[t][0]],
                                             f"{F[xi]} = floor({F[yi]} / ({self.tname(t)}{k:+d}))", *r, ("floor", xi, yi, t, k))

    def _confirm_floor(self, x, rhs):
        v = np.isfinite(rhs)
        n = v.sum()
        if n < max(MIN_SUPPORT, MIN_SUPPORT_FRAC * len(x)) or len(np.unique(x[v])) < 2 or len(np.unique(rhs[v])) < 2:
            return None
        rate = (x[v] == rhs[v]).mean()
        return (1.0, float(rate), int(n)) if rate >= HOLD else None

    def ordering_pairs(self):
        D = self.D; d = len(self.F); P = []
        for y, w in itertools.permutations(range(d), 2):
            ge = (D[:, y] >= D[:, w] - 1e-9).mean()
            if ge == 1.0 and (D[:, y] != D[:, w]).mean() >= 0.05:
                P.append((y, w))
        self.pairs = P
        return P

    def conditional(self):
        D, F = self.D, self.F; d = len(F)
        for v in self.integer:
            for m in (1, 2):
                rows = D[:, v] == m
                if rows.sum() < MIN_SUPPORT: continue
                Dm = D[rows]
                for y, w in self.pairs:
                    diff = Dm[:, y] - Dm[:, w]
                    nz = diff != 0
                    if nz.sum() < MIN_SUPPORT or nz.mean() < MIN_SUPPORT_FRAC: continue
                    dz = diff[nz]
                    Xz = Dm[nz]                                   # (r, d)
                    c = (Xz * dz[:, None]).sum(0) / (dz * dz).sum()
                    ok = close(Xz, c[None, :] * dz[:, None]).mean(0)
                    for xi in np.where(ok >= HOLD)[0]:
                        if xi in (y, w, v) or abs(c[xi]) < 1e-9 or len(np.unique(Xz[:, xi])) < MIN_DISTINCT: continue
                        self.add("conditional", [F[xi], F[y], F[w], F[v]],
                                 f"if {F[v]} = {m}: {F[xi]} = {c[xi]:.6g}·({F[y]} − {F[w]})", float(c[xi]), float(ok[xi]), int(nz.sum()),
                                 ("cond", xi, y, w, v, m))

    def inequalities(self):
        D, F = self.D, self.F; d = len(F)
        for xi in range(d):
            x = D[:, xi]
            if len(np.unique(x)) < MIN_DISTINCT: continue
            le = (x[None, :] <= self.T + 1e-9).mean(1)
            eq = (np.abs(x[None, :] - self.T) <= 1e-9).mean(1)
            for t in np.where((le == 1.0) & (eq >= 0.01))[0]:
                if xi in self.terms[t][0]: continue
                self.add("inequality", [F[xi]] + [F[i] for i in self.terms[t][0]], f"{F[xi]} ≤ {self.tname(t)}",
                         1.0, 1.0, len(x), ("le", xi, t))

    def domains_exclusions(self):
        D, F = self.D, self.F
        for i in range(len(F)):
            vals = np.unique(D[:, i])
            if i in self.binary and len(vals) == 2:
                self.add("domain", [F[i]], f"{F[i]} ∈ {{0, 1}}", 1.0, 1.0, len(D), ("bin", i))
        for a, b in itertools.combinations(self.binary, 2):
            pa, pb = D[:, a].mean(), D[:, b].mean()
            if pa < 0.01 or pb < 0.01: continue
            rate = 1.0 - (D[:, a] * D[:, b]).mean()
            if rate >= HOLD:
                self.add("exclusion", [F[a], F[b]], f"{F[a]}·{F[b]} = 0", 1.0, float(rate), len(D), ("excl", a, b))

    # -------------------------------------------------- evaluation of a declared invariant on other data
    def evaluate(self, inv, X, Fx):
        g = {n: i for i, n in enumerate(Fx)}
        try:
            col = lambda name: X[:, g[name]]
        except KeyError:
            return None
        sp = inv["spec"]; F = self.F
        try:
            if sp[0] == "lin":
                x, rhs = col(F[sp[1]]), col(F[sp[2]]) * inv["c"]
            elif sp[0] == "pow":
                x, rhs = col(F[sp[1]]), np.abs(col(F[sp[2]])) ** sp[3]
            elif sp[0] == "sum":
                x, rhs = col(F[sp[1]]), col(F[sp[2]]) + col(F[sp[3]])
            elif sp[0] in ("ratio", "inv", "floor", "le"):
                u = sum(col(F[i]) for i in self.terms[sp[3] if sp[0] != "le" else sp[2]][0])
                with np.errstate(all="ignore"):
                    if sp[0] == "ratio":
                        x, rhs = col(F[sp[1]]), inv["c"] * col(F[sp[2]]) * G_FORMS[sp[4]](u)
                    elif sp[0] == "inv":
                        x, rhs = col(F[sp[1]]), inv["c"] * u / col(F[sp[2]])
                    elif sp[0] == "floor":
                        den = u + sp[4]; x = col(F[sp[1]]); rhs = np.where(den > 0, np.floor(col(F[sp[2]]) / den), np.nan)
                        v = np.isfinite(rhs); return float((x[v] == rhs[v]).mean()) if v.sum() else None
                    else:
                        x = col(F[sp[1]]); return float((x <= u + 1e-9).mean())
            elif sp[0] == "cond":
                xi, y, w, v, m = sp[1:]
                rows = col(F[v]) == m; diff = col(F[y])[rows] - col(F[w])[rows]; nz = diff != 0
                if nz.sum() == 0: return None
                return float(close(col(F[xi])[rows][nz], inv["c"] * diff[nz]).mean())
            elif sp[0] == "bin":
                return float(np.isin(col(F[sp[1]]), [0, 1]).mean())
            elif sp[0] == "excl":
                return float(1 - (col(F[sp[1]]) * col(F[sp[2]]) != 0).mean())
        except KeyError:
            return None
        v = np.isfinite(rhs) & (rhs != 0)
        return float(close(x[v], rhs[v]).mean()) if v.sum() else None


def dedupe(found):
    """v1.1: one invariant per (kind, relation structure with fitted constants removed)."""
    import re
    best = {}
    for f in found:
        key = (f["kind"], re.sub(r"[-+]?\d*\.?\d+(e[-+]?\d+)?·", "c·", f["relation"]))
        if key not in best or f["disc_rate"] > best[key]["disc_rate"]:
            best[key] = f
    return list(best.values())


def run(ds):
    t0 = time.time()
    F, disc, hold = load(ds)
    M = Miner(F, disc)
    print(ds, f"features={len(F)} integer={len(M.integer)} binary={len(M.binary)} terms={len(M.terms)}", flush=True)
    steps = [("linear/sum/power", M.linear_sum_power), ("ratio family", M.ratio_family), ("ordering", M.ordering_pairs),
             ("conditional", M.conditional), ("inequalities", M.inequalities), ("domains/exclusions", M.domains_exclusions)]
    timing = {}
    for name, fn in steps:
        t = time.time(); fn(); timing[name] = round(time.time() - t, 1)
        print(f"  {name}: {timing[name]} s, found so far {len(M.found)}", flush=True)
    inv = dedupe(M.found)
    for i in inv:
        i["hold_rate"] = M.evaluate(i, hold, F)
    other = {"aci": "aseados", "aseados": "aci"}.get(ds)
    if other:
        Fo, _, ho = load(other)
        for i in inv:
            i["transfer_rate_" + other] = M.evaluate(i, ho, Fo)
    for i in inv:
        i["spec"] = [x if not isinstance(x, (np.integer,)) else int(x) for x in i["spec"]]
        if i["spec"][0] in ("ratio", "inv", "floor", "le"):
            i["term"] = M.tname(i["spec"][3] if i["spec"][0] != "le" else i["spec"][2])
    meta = dict(dataset=ds, n_features=len(F), n_terms=len(M.terms), disc_rows=len(disc), hold_rows=len(hold),
                runtime_s=round(time.time() - t0, 1), step_seconds=timing, n_raw=len(M.found), n_declared=len(inv))
    with open(os.path.join(OUT, f"invariants_{ds}.json"), "w") as f:
        json.dump(dict(meta=meta, invariants=inv), f, indent=1, default=float)
    print(ds, "done", meta, flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--ds", nargs="+", default=["aci", "aseados"])
    for ds in ap.parse_args().ds:
        run(ds)
