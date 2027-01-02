"""ARCADE-NIDS: Adversarially-Robust, Conformal, Adaptive Drift-aware Ensemble.

Four model-agnostic modules, each ablated separately in the experiments:

 M1 RCAT  Realism-Constrained Augmentation Training: the training set is
          augmented with (a) problem-space mutations of malicious flows drawn
          from the same physically-valid Mutator the attacker must use, and
          (b) benign network-condition perturbations (jitter/congestion,
          retransmissions, tunnel overhead) for every class.
 M2 IVE   Invariant-View Ensemble: a second detector trained only on features
          an external attacker cannot change (server-side/backward direction,
          flags, window sizes). Fused with the full-view detector.
 M3 CM    Conformal Monitor (Mondrian / class-conditional conformal evaluation,
          Transcend-style): per-flow credibility p-values; low-credibility flows
          are quarantined for analyst review instead of being trusted.
 M4 SCA   Severity-Calibrated Adaptation: window-level KS distance between live
          credibility p-values and the calibration distribution gives a drift
          severity score; thresholds learned on clean validation windows decide
          between no-op, label-free prior re-estimation, and budgeted active
          relabelling + replay retraining.
"""
import numpy as np, torch
from scipy.stats import ks_2samp
from .mutation import knob_limits, Mutator, limits, FAMILY_LIMITS, family, mutable_features, _STATE
from .common import MUTABLE


# ------------------------------------------------------------------ M1
def network_condition(X, features, severity, rng, kind="mixed"):
    """Benign, non-adversarial dynamic network conditions applied to ANY flow.
    severity in [0,1]. kinds: jitter (time dilation/compression, both dirs),
    retrans (extra packets both dirs from loss), tunnel (per-packet header
    overhead + MSS clamp), mixed (all)."""
    M = Mutator(features); n = len(X); Xt = torch.tensor(X, dtype=torch.float64)
    z = torch.zeros(n, dtype=torch.float64)
    alpha = torch.ones(n, dtype=torch.float64); k = z.clone(); bscale = None; hdr = 0.0; pad = z.clone()
    if kind in ("jitter", "mixed"):
        alpha = torch.tensor(np.exp(rng.normal(0, 0.8 * severity, n)).clip(0.25, 6.0))
    if kind in ("retrans", "mixed"):
        p = 0.3 * severity
        nf = Xt[:, features.index("fwd_pkts")].numpy()
        k = torch.tensor(rng.binomial(np.maximum(nf, 0).astype(int), p).astype(float))
        bscale = torch.tensor(rng.uniform(0, p, n))
    if kind in ("tunnel", "mixed"):
        hdr = 40.0 * severity  # e.g. IPsec/VXLAN-style encapsulation overhead
        pad = torch.full((n,), 40.0 * severity, dtype=torch.float64)
    fm = Xt[:, features.index("fwd_len_mean")]  # retransmissions repeat original-size packets
    # encapsulation overhead grows every packet (pad_mode='all'); retransmitted segments repeat data
    Xm = M.apply(Xt, pad, k, alpha, dummy_size=fm, extra_hdr=hdr, bwd_scale_pkts=bscale, pad_mode="all")
    return Xm.numpy()


def rcat_augment(X, y, classes, features, rng, adv_frac=0.5, cond_frac=0.5, budget="high", flag_capable=False):
    M = Mutator(features)
    idx_att = np.where(y != 0)[0]
    pick = rng.choice(idx_att, int(adv_frac * len(idx_att)), replace=False)
    names = [classes[c] for c in y[pick]]
    L = knob_limits(names, budget, X[pick], features, 40.0)   # = limits() except for v2.3
    u = rng.random((len(pick), 3))
    pad = torch.tensor(u[:, 0] * L[:, 0]); k = torch.tensor(np.floor(u[:, 1] * (L[:, 1] + 1)).clip(max=L[:, 1]))
    al = torch.tensor(1 + u[:, 2] * (L[:, 2] - 1))
    fl = None
    if flag_capable:  # threat-model-matched augmentation for an attacker that sets flags on dummies
        from .mutation import EXTRA_FLAGS
        fl = {f: torch.tensor((rng.random(len(pick)) < 0.5).astype(float)) for f in EXTRA_FLAGS}
    Xa = M.apply(torch.tensor(X[pick], dtype=torch.float64), pad, k, al,
                 dummy_size=float(rng.choice([0.0, 40.0])), dummy_flags=fl).numpy()
    pick2 = rng.choice(len(X), int(cond_frac * len(X)), replace=False)
    Xc = network_condition(X[pick2], features, rng.uniform(0.2, 1.0), rng)
    Xaug = np.concatenate([X, Xa, Xc]); yaug = np.concatenate([y, y[pick], y[pick2]])
    return Xaug, yaug


# ------------------------------------------------------------------ M2
def invariant_features(features, X=None, strict=False):
    """Attacker-invariant view. v2: derived empirically from the extractor-faithful Mutator
    (features no in-budget knob setting can change). strict=True also assumes a flag-capable
    attacker (dummy packets may carry PSH/URG/ECE/CWR)."""
    bad_time = {"bwd_iat_tot", "bwd_iat_mean", "bwd_iat_std", "bwd_iat_max", "bwd_iat_min"}
    if _STATE["version"] == "v1" or X is None:
        return [f for f in features if f not in MUTABLE and f not in bad_time]
    mut = set(mutable_features(features, X, flag_capable=strict)) | bad_time
    return [f for f in features if f not in mut]


class FusedDetector:
    """p = w * p_full + (1-w) * p_inv, w chosen on validation (max macro-F1 on
    clean + RCAT-mutated validation)."""
    needs_meta = False; differentiable = False

    def __init__(self, full, inv, inv_idx, w=0.5):
        self.full, self.inv, self.inv_idx, self.w = full, inv, inv_idx, w

    def predict_proba(self, X, meta=None):
        return self.w * self.full.predict_proba(X, meta) + (1 - self.w) * self.inv.predict_proba(X[:, self.inv_idx], meta)


# ------------------------------------------------------------------ M3
class ConformalMonitor:
    def fit(self, model, Xcal, ycal, meta=None):
        p = model.predict_proba(Xcal, meta)
        self.k = p.shape[1]
        a = 1 - p[np.arange(len(ycal)), ycal]
        self.cal = {c: np.sort(a[ycal == c]) for c in range(self.k)}
        self.cal_cred = self.credibility(p)
        # quarantine threshold calibrated on validation: a fixed analyst budget of q% of in-distribution
        # flows (a fixed p < 0.01 is never reached when classes overlap, e.g. ASEADOS Bot/DDoS/Probe)
        self.tau = float(np.quantile(self.cal_cred, self.q))
        return self

    q = 0.02

    def quarantine(self, p):
        return self.credibility(p) <= self.tau

    def credibility(self, p):
        pred = p.argmax(1); a = 1 - p.max(1)
        cred = np.empty(len(p))
        for c in range(self.k):
            m = pred == c
            if not m.any(): continue
            cal = self.cal.get(c, np.array([]))
            if len(cal) == 0: cred[m] = 0.0; continue
            ge = len(cal) - np.searchsorted(cal, a[m], side="left")
            cred[m] = (ge + 1) / (len(cal) + 1)
        return cred


# ------------------------------------------------------------------ M4
def em_prior_adjust(p, train_prior, iters=20):
    """Saerens et al. (2002) label-free prior re-estimation."""
    prior = train_prior.copy()
    for _ in range(iters):
        q = p * (prior / train_prior); q /= q.sum(1, keepdims=True)
        prior = q.mean(0) + 1e-6
    return q


class SeverityPolicy:
    """Two complementary, label-free drift signals, each normalised by its own
    95th-percentile on clean validation windows:
      s_pred = KS(window credibility p-values, calibration credibility)   (prediction space)
      s_feat = mean over features of KS(window, reference sample)         (input space)
    severity = max(s_pred/t_pred, s_feat/t_feat); <1 none, 1-2 prior re-estimation, >=2 relabel."""
    def fit(self, cm, val_window_creds, val_windows_X=None, ref_X=None, scaler=None):
        self.ref = None if ref_X is None else scaler.transform(ref_X); self.scaler = scaler
        dp = np.array([ks_2samp(c, cm.cal_cred).statistic for c in val_window_creds])
        self.t_pred = float(np.quantile(dp, 0.95)) + 1e-9
        if self.ref is not None:
            df = np.array([self._feat(v) for v in val_windows_X]); self.t_feat = float(np.quantile(df, 0.95)) + 1e-9
        return self

    def _feat(self, Xw):
        Z = self.scaler.transform(Xw)
        return float(np.mean([ks_2samp(Z[:, j], self.ref[:, j]).statistic for j in range(Z.shape[1])]))

    def rebase(self, cred, Xw):
        """After an adaptation the reference becomes the most recent (now
        learned) traffic, so severity measures change since the last update."""
        self.ref_cred = cred; self.ref = self.scaler.transform(Xw)

    def severity(self, cm, cred, Xw=None):
        refc = getattr(self, "ref_cred", None)
        sp = ks_2samp(cred, cm.cal_cred if refc is None else refc).statistic / self.t_pred
        sf = self._feat(Xw) / self.t_feat if (self.ref is not None and Xw is not None) else 0.0
        return float(max(sp, sf))

    def action(self, s):
        return "none" if s < 1.0 else ("prior" if s < 2.0 else "relabel")
