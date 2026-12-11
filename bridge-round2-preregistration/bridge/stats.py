"""Bridge statistics (protocol v1.12, sections 6, 8 and 9).

V1  binary flow violation: a flow violates if it violates at least one rule of the set used for it.
V2  burden: mean over flows with >= 1 assessable rule of (violated assessable / assessable).
Paired differences: mean(treatment) - mean(control) over pairs; one-sided 95% bounds from a cluster bootstrap that
resamples source flows (10,000 resamples, seed 0, percentile). Supporting tests: exact McNemar (one pair per source
flow: B1, B2) and an exact sign test on source-flow level differences d_i (B3). Pass/fail is decided by the bounds."""
import numpy as np
from scipy.stats import binomtest

N_BOOT, SEED = 10_000, 0


def v1_own(A, V, cols=None):
    """Claim A: each flow judged on its own assessable rules (V already implies assessable)."""
    V = V if cols is None else V[:, cols]
    return V.any(1)


def v2_burden(A, V, cols=None):
    if cols is not None: A, V = A[:, cols], V[:, cols]
    na = A.sum(1); nv = (V & A).sum(1); m = na > 0
    return float((nv[m] / na[m]).mean()) if m.any() else None, int(m.sum())


def pair_common(As, Vs, At, Vt, cols=None, extra=None):
    """Rules assessable on BOTH members (and, if given, `extra` (pairs x rules) True). Returns (s, t, eligible)."""
    if cols is not None: As, Vs, At, Vt = As[:, cols], Vs[:, cols], At[:, cols], Vt[:, cols]
    E = As & At
    if extra is not None: E = E & (extra if cols is None else extra[:, cols])
    return (Vs & E).any(1), (Vt & E).any(1), E.any(1)


def cluster_bootstrap(t, s, cluster, n_boot=N_BOOT, seed=SEED):
    """paired difference mean(t) - mean(s) over pairs, resampling clusters. -> (estimate, lower95, upper95)."""
    t = np.asarray(t, float); s = np.asarray(s, float); cl = np.asarray(cluster)
    if len(t) == 0: return None, None, None
    u, inv = np.unique(cl, return_inverse=True); C = len(u)
    st = np.bincount(inv, t, C); ss = np.bincount(inv, s, C); n = np.bincount(inv, None, C)
    est = (st.sum() - ss.sum()) / n.sum()
    rng = np.random.default_rng(seed); out = np.empty(n_boot)
    for b0 in range(0, n_boot, 500):
        W = rng.multinomial(C, np.full(C, 1.0 / C), size=min(500, n_boot - b0)).astype(float)
        out[b0:b0 + len(W)] = (W @ st - W @ ss) / (W @ n)
    return float(est), float(np.percentile(out, 5)), float(np.percentile(out, 95))


def mcnemar_exact(t, s):
    t = np.asarray(t, bool); s = np.asarray(s, bool)
    b, c = int((t & ~s).sum()), int((~t & s).sum())
    p = binomtest(b, b + c, 0.5).pvalue if b + c else 1.0
    return dict(t_only=b, s_only=c, p_two_sided=float(p))


def sign_test_clusters(t, s, cluster):
    """B3: d_i = sum over the source flow's (eligible) draws of t - s; exact two-sided sign test on d_i != 0.
    Each source flow counts once (a source-flow-level directional check, not the bootstrap's estimand)."""
    t = np.asarray(t, int); s = np.asarray(s, int); u, inv = np.unique(np.asarray(cluster), return_inverse=True)
    d = np.bincount(inv, t - s, len(u)); pos, neg = int((d > 0).sum()), int((d < 0).sum())
    p = binomtest(pos, pos + neg, 0.5).pvalue if pos + neg else 1.0
    return dict(source_flows=int(len(u)), positive=pos, negative=neg, zero=int((d == 0).sum()), p_two_sided=float(p))


def compare(t, s, cluster, kind, margin, min_pairs=None, min_clusters=None):
    """One confirmatory component. kind: 'superiority' (lower bound >= margin) or 'noninferiority' (upper <= margin)."""
    t = np.asarray(t, bool); s = np.asarray(s, bool); cluster = np.asarray(cluster)
    n_pairs, n_cl = len(t), len(np.unique(cluster)) if len(t) else 0
    est, lo, hi = cluster_bootstrap(t, s, cluster)
    out = dict(pairs=n_pairs, source_flows=n_cl, V1_treatment=float(t.mean()) if n_pairs else None,
               V1_control=float(s.mean()) if n_pairs else None, difference=est, lower95=lo, upper95=hi, margin=margin, kind=kind,
               relative_change=(float(t.mean() / s.mean()) if n_pairs and s.mean() > 0 else None))
    if (min_pairs is not None and n_pairs < min_pairs) or (min_clusters is not None and n_cl < min_clusters) or est is None:
        out["verdict"] = "inconclusive"; return out
    out["verdict"] = "pass" if ((lo >= margin) if kind == "superiority" else (hi <= margin)) else "fail"
    return out


def sensitivity(comp, margins):
    lo, hi, kind = comp["lower95"], comp["upper95"], comp["kind"]
    if lo is None: return {str(m): None for m in margins}
    return {str(m): bool(lo >= m) if kind == "superiority" else bool(hi <= m) for m in margins}
