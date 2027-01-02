"""Problem-space traffic mutation model (the core of the *realistic* threat model).

An evading attacker does not edit CSV columns; it changes its packets. We model
three physically realisable knobs on the attacker->victim (forward) direction,
then RE-COMPUTE every dependent CICFlowMeter feature so that the mutated flow is
internally consistent (Vitorino et al. 2023 'validity'):

  pad    : extra payload bytes appended to each forward packet (<= MTU headroom)
  k      : number of injected forward dummy packets of size s bytes
  alpha  : time-dilation factor >= 1 (attacker slows its sending rate)

Per-class functional limits keep the attack *coherent* (it still works):
floods may not be slowed much, scans and brute force can be slowed more.

The same machinery, applied to ALL flows with random (non-adversarial) knobs,
simulates dynamic network conditions (jitter / congestion, retransmissions,
tunnel/encapsulation overhead).

Implemented in torch so it is differentiable in the knobs (for knob-space PGD)
and vectorised for black-box search.
"""
import os, numpy as np, torch

MTU_PAYLOAD = 1460.0

# functional (coherence) limits per attack family: (max pad, max k, max alpha)
FAMILY_LIMITS = {
    "flood": (MTU_PAYLOAD, 10, 1.5),   # DoS / DDoS / ICMP / SYN / UDP / DNS floods
    "slow": (256.0, 5, 2.0),           # Slowloris (timing is the attack)
    "scan": (MTU_PAYLOAD, 10, 5.0),    # Probe / port / OS / vuln scan / ping sweep
    "brute": (64.0, 5, 3.0),           # dictionary / brute force
    "bot": (MTU_PAYLOAD, 10, 3.0),
    "app": (64.0, 5, 3.0),             # application-layer requests (CIC IoT-DIAD 2024 Web-based: SQLi, XSS, upload);
                                       # same limits as brute force: requests must stay well-formed
}
BUDGETS = {  # attacker effort levels, intersected with family limits
    "low": (64.0, 2, 1.2),
    "medium": (256.0, 5, 1.5),
    "high": (MTU_PAYLOAD, 10, 5.0),
}


def family(cls_name: str) -> str:
    c = cls_name.lower()
    if "slowloris" in c: return "slow"
    if any(t in c for t in ("scan", "probe", "sweep", "recon")): return "scan"
    if any(t in c for t in ("dictionary", "brute")): return "brute"
    if any(t in c for t in ("web-based", "sql", "xss", "upload")): return "app"
    if "bot" in c: return "bot"
    return "flood"


def limits(cls_names, budget):
    b = BUDGETS[budget]
    L = np.array([[min(b[i], FAMILY_LIMITS[family(c)][i]) for i in range(3)] for c in cls_names], dtype=np.float32)
    return L  # (n, 3): pad_max, k_max, alpha_max


FLOW_TIMEOUT_US = 120_000_000
ACTIVITY_TIMEOUT_US = 5_000_000


def safe_limits(X, features, L, dummy_size=0.0):
    """v2.3: per-flow knob limits under which the exporter behaves as the mutation model assumes (real-capture replay,
    paper Section 4.2). The feature equations are those of v2.2; only the knobs are restricted, from the flow's own
    record (which the attacker knows):
      slow-down: the slowed flow stays shorter than the 120 s flow timeout; for a flow without idle periods no gap may
                 cross the 5 s activity timeout (alpha * flow_iat_max <= 5 s); a flow that already has idle periods is
                 not slowed, because its record does not say which gaps would cross;
      dummies  : all k dummies are captured before the flow's second packet (k * d < flow_iat_min, d the dummy gap),
                 so they cannot lengthen the flow; flows with a single packet are unchanged (the model covers them)."""
    f = {n: i for i, n in enumerate(features)}
    X = np.asarray(X, dtype=np.float64); L = np.array(L, dtype=np.float64, copy=True)
    g = lambda n: X[:, f[n]] if n in f else np.zeros(len(X))
    dur, imax, imin, idle = g("flow_duration"), g("flow_iat_max"), g("flow_iat_min"), g("idle_max")
    npk = g("fwd_pkts") + g("bwd_pkts")
    a = np.minimum(L[:, 2], np.where(dur > 0, (FLOW_TIMEOUT_US - 1) / np.maximum(dur, 1.0), L[:, 2]))
    a = np.where(idle > 0, 1.0, np.minimum(a, np.where(imax > 0, ACTIVITY_TIMEOUT_US / np.maximum(imax, 1.0), a)))
    L[:, 2] = np.maximum(a, 1.0)
    d = float(np.ceil(1.0 + 0.008 * float(np.max(dummy_size))))
    kfit = np.where(npk >= 2, np.maximum(np.ceil(imin / d) - 1.0, 0.0), L[:, 1])
    L[:, 1] = np.minimum(L[:, 1], kfit)
    return L.astype(np.float32)


def knob_limits(cls_names, budget, X=None, features=None, dummy_size=0.0):
    """limits() for v2, v2.1 and v2.2; for v2.3 also safe_limits() on each flow's record."""
    L = limits(cls_names, budget)
    if _STATE["version"] == "v2.3" and X is not None:
        L = safe_limits(X, features, L, dummy_size)
    return L


# ---------------------------------------------------------------- extractor profiles
# Exact conventions of the CICFlowMeter build that produced each dataset, recovered
# from identities that hold for 100% of rows (see pcap_val/extractor_identities.json):
#   * all std/var are sample (ddof=1) statistics
#   * the all-packet length statistics double-count the first packet:
#       pkt_size_avg = (S + L1)/n ,  pkt_len_mean = (S + L1)/(n+1),  var over n+1 values
#   * ASEADOS: flag fields are the flags of the FIRST packet (one-hot), subflow_x = x
#   * ACI    : flag fields are per-packet COUNTS,  subflow_x = floor(x / n_packets)
PROFILES = {
    "aseados": {"flag_mode": "first", "subflow_mode": "total"},
    "aci": {"flag_mode": "count", "subflow_mode": "per_packet"},
    # CIC IoT-DIAD 2024 (Dec 2026, third dataset): ACI conventions except the sub-flow fields, which follow the Java
    # CICFlowMeter definition subflow_x = x // sfc, where sfc counts the inter-packet gaps (all packets) above 1 s and
    # subflow_x = 0 when there is none. Holds on 100% of the testable training flows (no gap: 0; one gap: x;
    # all gaps > 1 s: x // (n-1); otherwise some sfc in [1, n-1] fits all four fields).
    "diad": {"flag_mode": "count", "subflow_mode": "gap"},
    # CSE-CIC-IDS2018 (third dataset): the conventions that EIM's pre-registered predictions G1-G5 state for the 2018
    # CICFlowMeter release (Supplementary S2), confirmed on 100% of the training flows: sample std, first packet counted
    # twice (a forward packet), sub-flow fields = totals, flag columns = flags of the first packet (one-hot; "Fwd PSH
    # Flags" copies "SYN Flag Cnt"), fwd_act_data_pkts excludes the first packet.
    "ids2018": {"flag_mode": "first", "subflow_mode": "total"},
}
# v2.1 (bridge round 2, Dec 2026): two conventions recovered from the training split after the bridge v1 result
# (B2 failures; see bridge/round2/). Used only when the version is "v2.1"; "v2" is unchanged.
#   * ACI: fwd_act_data_pkts does not count the first packet (all 40,787 train flows whose forward packets all carry
#     payload have fwd_act_data_pkts = fwd_pkts - 1); the double-counted packet is the first (forward) packet.
#   * ASEADOS: fwd_act_data_pkts counts the first packet (418 of 418 such flows have fwd_act_data_pkts = fwd_pkts);
#     the double-counted packet is a BACKWARD packet (its payload lies in [bwd_len_min, bwd_len_max] in 100% of flows;
#     it is 0 in all 4,406 flows without backward payload), so forward padding never changes it.
CONV_V21 = {"aci": {"act_excludes_first": True, "dup_is_backward": False},
            "diad": {"act_excludes_first": True, "dup_is_backward": False},      # as ACI: 79,568 / 78,902 train flows, 100%
            "ids2018": {"act_excludes_first": True, "dup_is_backward": False},   # 11,485 / 12,842 train flows, 100%
            "aseados": {"act_excludes_first": False, "dup_is_backward": True}}
_STATE = {"profile": None, "version": os.environ.get("MUTATOR_VERSION", "v2")}
EXTRA_FLAGS = ("psh", "urg", "ece", "cwr")   # flags a flag-capable attacker may set on dummies


def v2_version():
    """The v2-family model of this session: "v2.1" (round 2) or "v2.2" (round 3) if the session version is one of
    them, else the frozen "v2"."""
    return _STATE["version"] if _STATE["version"] in ("v2.1", "v2.2", "v2.3") else "v2"


def configure(ds=None, version=None):
    if ds is not None:
        _STATE["profile"] = ds
    if version is not None:
        _STATE["version"] = version


def _profile(features):
    p = _STATE["profile"]
    if p is None:  # fall back on schema fingerprint
        p = "aci" if ("urg_cnt" in features or "fwd_seg_min" in features) else "aseados"
    return PROFILES[p]


def subflow_count(g, ntot, has):
    """CIC IoT-DIAD 2024 convention: recover sfc (gaps > 1 s) from a flow record. 0 if the largest gap is <= 1 s;
    otherwise the smallest integer in [1, n-1] consistent with subflow_x = x // sfc for the four sub-flow fields."""
    one = torch.ones_like(ntot); m = torch.clamp(ntot - 1, min=1)
    lo = one.clone(); hi = m.clone()
    for x_, s_ in (("fwd_pkts", "subflow_fwd_pkts"), ("fwd_bytes", "subflow_fwd_byts"),
                   ("bwd_pkts", "subflow_bwd_pkts"), ("bwd_bytes", "subflow_bwd_byts")):
        if not has(s_):
            continue
        x, sv = g(x_), g(s_)
        lo = torch.maximum(lo, torch.floor(x / (sv + 1)) + 1)                      # x // sfc <= sv
        hi = torch.where(sv > 0, torch.minimum(hi, torch.floor(x / torch.clamp(sv, min=1))), hi)   # x // sfc >= sv
    sfc = torch.minimum(torch.maximum(lo, one), m)
    return torch.where(g("flow_iat_max") <= 1e6, torch.zeros_like(ntot), sfc).detach()


def _sfloor(v):
    """floor with straight-through gradient (keeps knob-space PGD differentiable)."""
    return v + (torch.floor(v) - v).detach()


def burst_gap_us(S):
    """capture-time gap of a dummy sent back-to-back after its anchor packet
    (1 us timestamp resolution + serialisation at 1 Gbit/s)."""
    return torch.ceil(1.0 + 0.008 * S) if torch.is_tensor(S) else float(np.ceil(1.0 + 0.008 * S))


class Mutator:
    def __init__(self, features, version=None):
        self.f = {n: i for i, n in enumerate(features)}
        self.features = features
        self.version = version or _STATE["version"]
        self.prof = _profile(features)

    def has(self, n):
        return n in self.f

    def g(self, cols, n, default=0.0):
        return cols[self.f[n]] if n in self.f else torch.full_like(cols[0], default)

    def s(self, cols, n, v):
        if n in self.f:
            cols[self.f[n]] = v

    def apply(self, X, pad, k, alpha, dummy_size=0.0, both_dirs_time=True, extra_hdr=0.0, bwd_scale_pkts=None,
              pad_mode="data", dummy_flags=None):
        if self.version == "v1":
            return self._apply_v1(X, pad, k, alpha, dummy_size, both_dirs_time, extra_hdr, bwd_scale_pkts)
        return self._apply_v2(X, pad, k, alpha, dummy_size, both_dirs_time, extra_hdr, bwd_scale_pkts, pad_mode, dummy_flags,
                              v21=(self.version in ("v2.1", "v2.2", "v2.3")), v22=(self.version in ("v2.2", "v2.3")))

    # ------------------------------------------------------------------ v2 (extractor-faithful)
    def _apply_v2(self, X, pad, k, alpha, dummy_size, both_dirs_time, extra_hdr, bwd_scale_pkts, pad_mode, dummy_flags, v21=False, v22=False):
        """Packet-level realisation (validated against PCAP re-extraction, pcap_val/):
          pad   : extra application bytes on every DATA-bearing forward packet (pad_mode='data');
                  pure ACK/SYN packets are left untouched (padding them would change TCP semantics).
                  pad_mode='all' (encapsulation overhead) pads every forward packet.
          k     : dummy forward packets of payload S sent back-to-back right after the first packet
                  (TCP: ACK flag, bad-checksum/TTL-limited insertion segments when S>0, so the victim
                  sends no extra ACKs - Ptacek & Newsham 1998); optional extra flags (flag-capable attacker).
          alpha : the attacker's sending schedule is dilated by alpha (responses follow).
        All dependent CICFlowMeter fields are recomputed with the dataset's own extractor conventions."""
        cols = [X[:, i] for i in range(X.shape[1])]
        g = lambda n: self.g(cols, n); s = lambda n, v: self.s(cols, n, v)
        has = self.has; eps = 1e-9
        one = torch.ones_like(cols[0]); zero = torch.zeros_like(cols[0])
        nf0, nb0 = g("fwd_pkts"), g("bwd_pkts"); ntot0 = nf0 + nb0
        fb0, bb0 = g("fwd_bytes"), g("bwd_bytes")
        if self.prof["subflow_mode"] == "gap":   # read before any field is rewritten
            sfc0_gap = subflow_count(g, ntot0, has)
            iat0 = (g("flow_iat_max"), g("flow_iat_min"), g("flow_iat_mean"))
        fmax, fmin, fmean, fstd = g("fwd_len_max"), g("fwd_len_min"), g("fwd_len_mean"), g("fwd_len_std")
        bmax, bmin, bmean, bstd = g("bwd_len_max"), g("bwd_len_min"), g("bwd_len_mean"), g("bwd_len_std")
        S = dummy_size.to(nf0.dtype) if torch.is_tensor(dummy_size) else torch.full_like(nf0, float(dummy_size))
        k = k.to(nf0.dtype); alpha = alpha.to(nf0.dtype)
        has_k = (k > 0).to(nf0.dtype)
        # first-packet payload (double-counted by the extractor) recovered exactly from pkt_size_avg
        if has("pkt_size_avg"):
            first = torch.clamp(g("pkt_size_avg") * ntot0 - (fb0 + bb0), min=0.0)
        else:
            first = fmean
        act0 = g("fwd_act_data_pkts") if has("fwd_act_data_pkts") else nf0
        hdr_per = torch.where(nf0 > 0, g("fwd_hdr_len") / torch.clamp(nf0, min=1), torch.full_like(nf0, 20.0))
        flag_sum = sum(g(c) for c in ("syn_cnt", "ack_cnt", "fin_cnt", "psh_cnt", "rst_cnt") if has(c)) if any(
            has(c) for c in ("syn_cnt", "ack_cnt")) else zero
        tcp = ((hdr_per >= 19.5) | (flag_sum > 0)).to(nf0.dtype)
        # forward sums of squares (sample-std convention)
        SSf = torch.clamp(nf0 - 1, min=0) * fstd ** 2 + nf0 * fmean ** 2
        SSb = torch.clamp(nb0 - 1, min=0) * bstd ** 2 + nb0 * bmean ** 2
        # ---- 1) padding
        pad = torch.minimum(pad.to(nf0.dtype), torch.clamp(MTU_PAYLOAD - fmax, min=0.0))
        conv = CONV_V21[_STATE["profile"] or ("aci" if self.prof["flag_mode"] == "count" else "aseados")] if v21 else None
        first_data = (first > 0.5).to(nf0.dtype)
        if v21 and conv["dup_is_backward"]:
            first_data = zero                              # the double-counted packet is backward: never padded
        if pad_mode == "data":
            a = torch.minimum(act0 + (first_data if (v21 and conv["act_excludes_first"]) else zero), nf0)
        else:
            a = nf0
        SSf = SSf + 2 * pad * fb0 + a * pad ** 2           # zero-payload packets contribute 0 to sum(x)
        fb = fb0 + pad * a
        fmax_p = fmax + pad * (a > 0).to(nf0.dtype)
        fmin_p = torch.where((a >= nf0) & (nf0 > 0), fmin + pad, fmin)
        if v21:
            first_p = first + pad * (first_data if pad_mode == "data" else (one if not conv["dup_is_backward"] else zero))
        else:
            first_p = first + pad * ((first > 0.5) | torch.tensor(pad_mode != "data")).to(nf0.dtype)
        # ---- 2) dummies
        nf = nf0 + k
        fb = fb + S * k; SSf = SSf + k * S ** 2
        fmean_n = fb / torch.clamp(nf, min=eps)
        fvar_n = torch.where(nf > 1, (SSf - nf * fmean_n ** 2) / torch.clamp(nf - 1, min=1), zero)
        fmax_n = torch.where(k > 0, torch.where(nf0 > 0, torch.maximum(fmax_p, S), S), fmax_p)
        fmin_n = torch.where(k > 0, torch.where(nf0 > 0, torch.minimum(fmin_p, S), S), fmin_p)
        # dummies carry an option-less L4 header (TCP 20 B, UDP 8 B; none for non-TCP/UDP flows)
        udp = ((hdr_per > 7.5) & (hdr_per < 8.5) & (tcp == 0)).to(nf0.dtype)
        hdr_dummy = 20.0 * tcp + 8.0 * udp
        s("fwd_hdr_len", g("fwd_hdr_len") + hdr_dummy * k + extra_hdr * nf)
        if has("fwd_seg_min"):
            s("fwd_seg_min", torch.where((k > 0) & (nf0 > 0), torch.minimum(g("fwd_seg_min"), hdr_dummy),
                                         torch.where(k > 0, hdr_dummy, g("fwd_seg_min"))))
        s("fwd_act_data_pkts", act0 + k * (S > 0).to(nf0.dtype) + (nf0 - act0) * float(pad_mode != "data") * (pad > 0).to(nf0.dtype))
        # optional backward retransmissions (network conditions only)
        nb, bb = nb0, bb0
        if bwd_scale_pkts is not None:
            add_b = torch.round(nb0 * bwd_scale_pkts.to(nf0.dtype))
            nb = nb0 + add_b; bb = bb0 + add_b * bmean; SSb = SSb + add_b * bmean ** 2
            bvar = torch.where(nb > 1, (SSb - nb * bmean ** 2) / torch.clamp(nb - 1, min=1), zero)
            s("bwd_pkts", nb); s("bwd_bytes", bb); s("bwd_len_std", torch.sqrt(torch.clamp(bvar, min=0)))
            s("bwd_hdr_len", g("bwd_hdr_len") * torch.where(nb0 > 0, nb / torch.clamp(nb0, min=1), one))
        else:
            add_b = zero
        s("fwd_pkts", nf); s("fwd_bytes", fb)
        s("fwd_len_max", fmax_n); s("fwd_len_min", fmin_n); s("fwd_len_mean", fmean_n)
        s("fwd_len_std", torch.sqrt(torch.clamp(fvar_n, min=0))); s("fwd_seg_avg", fmean_n)
        ntot = nf + nb
        # ---- subflow fields (extractor convention)
        if self.prof["subflow_mode"] == "total":
            s("subflow_fwd_pkts", nf); s("subflow_fwd_byts", fb); s("subflow_bwd_pkts", nb); s("subflow_bwd_byts", bb)
        elif self.prof["subflow_mode"] == "gap":
            # sfc = number of gaps > 1 s. Recovered from the record, then updated: alpha stretches every gap and the
            # dummies shorten the first one by k*d. Exact when the flow has one gap, when no stretched gap exceeds 1 s,
            # and when every original gap does; otherwise the gaps in (1 s / alpha, 1 s] that newly cross are unknown and
            # sfc is kept (at least 1 if the stretched largest gap crosses) - an approximation, like active/idle.
            sfc0 = sfc0_gap
            imax, imin, imean = iat0; m0g = torch.clamp(ntot0 - 1, min=0)
            one_gap = (m0g == 1)
            g1 = torch.clamp(imean * alpha - k * burst_gap_us(S), min=0)
            sfc = torch.where(imax * alpha <= 1e6, zero, torch.maximum(sfc0, one))
            sfc = torch.where((imin * alpha > 1e6) & (m0g >= 1), m0g, sfc)
            sfc = torch.where(one_gap, (g1 > 1e6).to(nf0.dtype), sfc)
            sfc = torch.where(m0g < 1, zero, sfc)
            dv = torch.clamp(sfc, min=1); on = (sfc > 0).to(nf0.dtype)
            s("subflow_fwd_pkts", on * _sfloor(nf / dv)); s("subflow_fwd_byts", on * _sfloor(fb / dv))
            s("subflow_bwd_pkts", on * _sfloor(nb / dv)); s("subflow_bwd_byts", on * _sfloor(bb / dv))
        else:
            dn = torch.clamp(ntot, min=1)
            s("subflow_fwd_pkts", _sfloor(nf / dn)); s("subflow_fwd_byts", _sfloor(fb / dn))
            s("subflow_bwd_pkts", _sfloor(nb / dn)); s("subflow_bwd_byts", _sfloor(bb / dn))
        # ---- flags of injected packets
        if self.prof["flag_mode"] == "count":
            s("ack_cnt", g("ack_cnt") + tcp * (k + add_b))
            if dummy_flags is not None:
                for fl in EXTRA_FLAGS:
                    if fl in dummy_flags:
                        v = dummy_flags[fl].to(nf0.dtype) * tcp * k
                        s(f"{fl}_cnt", g(f"{fl}_cnt") + v)
                        if fl in ("psh", "urg"):
                            s(f"fwd_{fl}", torch.maximum(g(f"fwd_{fl}"), (v > 0).to(nf0.dtype)))
        # flag_mode 'first': flags describe the first packet, which the attacker leaves untouched
        # ---- 3) timing: dilation, then back-to-back dummies after the first packet
        d = burst_gap_us(S)
        multi = (ntot0 >= 2).to(nf0.dtype)
        dur = torch.where(ntot0 >= 2, g("flow_duration") * alpha, k * d)
        def pooled(mu, sd, mx, mn, m0, kk, total):
            # original gaps (dilated) plus kk back-to-back gaps d; the first gap shrinks by kk*d
            # (known exactly when it is the only gap, m0 == 1)
            m = m0 + kk
            SS = torch.clamp(m0 - 1, min=0) * sd ** 2 + m0 * mu ** 2 + kk * d ** 2
            mean = torch.where(m > 0, total / torch.clamp(m, min=1), zero)
            mx_n = torch.where(m0 > 0, torch.maximum(mx, d * (kk > 0).to(mx.dtype)), torch.where(kk > 0, d, zero))
            mn_n = torch.where(kk > 0, torch.where(m0 > 0, torch.minimum(mn, d), d), mn)
            one_gap = (m0 == 1) & (kk > 0)
            g1 = torch.clamp(mu - kk * d, min=0)
            SS = torch.where(one_gap, g1 ** 2 + kk * d ** 2, SS)
            mx_n = torch.where(one_gap, torch.maximum(g1, d), mx_n)
            mn_n = torch.where(one_gap, torch.minimum(g1, d), mn_n)
            var = torch.where(m > 1, (SS - m * mean ** 2) / torch.clamp(m - 1, min=1), zero)
            return mean, torch.sqrt(torch.clamp(var, min=0)), mx_n, mn_n
        m0 = torch.clamp(ntot0 - 1, min=0)
        gap1_v22 = torch.clamp(g("flow_iat_mean") * alpha - k * d, min=0)   # v2.2: the shortened single gap (g1)
        fl = pooled(g("flow_iat_mean") * alpha, g("flow_iat_std") * alpha, g("flow_iat_max") * alpha,
                    g("flow_iat_min") * alpha, m0, k, dur)
        for c, v in zip(("flow_iat_mean", "flow_iat_std", "flow_iat_max", "flow_iat_min"), fl):
            s(c, v)
        q0 = torch.clamp(nf0 - 1, min=0); q = torch.clamp(nf - 1, min=0)
        ftot = torch.where(nf0 >= 2, g("fwd_iat_tot") * alpha, q * d)
        fw = pooled(g("fwd_iat_mean") * alpha, g("fwd_iat_std") * alpha, g("fwd_iat_max") * alpha,
                    g("fwd_iat_min") * alpha, q0, q - q0, ftot)
        s("fwd_iat_tot", ftot)
        for c, v in zip(("fwd_iat_mean", "fwd_iat_std", "fwd_iat_max", "fwd_iat_min"), fw):
            s(c, v)
        if both_dirs_time:
            for c in ("bwd_iat_tot", "bwd_iat_mean", "bwd_iat_std", "bwd_iat_max", "bwd_iat_min"):
                s(c, g(c) * alpha)
        for c in ("active_mean", "active_max", "active_min"):
            s(c, torch.where(ntot0 >= 2, g(c) * alpha, k * d))
        s("active_std", g("active_std") * alpha * multi)
        idle_on_v22 = g("idle_max") > 0
        for c in ("idle_mean", "idle_std", "idle_max", "idle_min"):
            s(c, g(c) * alpha)
        if v22:
            # v2.2 (round 3): a flow with one original gap that is an idle period (ASEADOS: in all 34,855 train flows with
            # two packets and an idle period, idle_mean = idle_min = idle_max = flow_iat_max) keeps that gap as its only
            # idle period; the dummies shorten it to g1 = alpha * gap - k * d, exactly as flow_iat_max above.
            if self.has("idle_max"):
                one = (m0 == 1) & (k > 0) & idle_on_v22
                for c in ("idle_mean", "idle_max", "idle_min"):
                    s(c, torch.where(one, gap1_v22, g(c)))
        s("flow_duration", dur)
        # ---- 4) rates and all-packet statistics (first packet double-counted)
        sec = torch.clamp(dur, min=1.0) / 1e6
        s("flow_byts_s", (fb + bb) / sec); s("flow_pkts_s", ntot / sec)
        s("fwd_pkts_s", nf / sec); s("bwd_pkts_s", nb / sec)
        Stot = fb + bb + first_p
        SStot = SSf + SSb + first_p ** 2
        mean_all = Stot / (ntot + 1)
        var_all = torch.clamp((SStot - (ntot + 1) * mean_all ** 2) / torch.clamp(ntot, min=1), min=0)
        s("pkt_len_mean", mean_all); s("pkt_len_var", var_all); s("pkt_len_std", torch.sqrt(var_all))
        s("pkt_size_avg", Stot / torch.clamp(ntot, min=1))
        s("pkt_len_max", torch.where(nb > 0, torch.maximum(fmax_n, bmax), fmax_n))
        s("pkt_len_min", torch.where(nb > 0, torch.minimum(fmin_n, bmin), fmin_n))
        s("down_up_ratio", torch.where(nf > 0, torch.floor(nb / torch.clamp(nf, min=1)), zero))
        return torch.stack(cols, 1)

    # ------------------------------------------------------------------ v1 (original study model)
    def _apply_v1(self, X, pad, k, alpha, dummy_size=0.0, both_dirs_time=True, extra_hdr=0.0, bwd_scale_pkts=None):
        """X: (n,d) RAW features (torch float). pad,k,alpha: (n,) tensors. Returns mutated copy."""
        cols = [X[:, i] for i in range(X.shape[1])]   # functional update: no in-place ops (autograd-safe)
        g = lambda n: self.g(cols, n); s = lambda n, v: self.s(cols, n, v)
        eps = 1e-9
        nf, nb = g("fwd_pkts"), g("bwd_pkts")
        fb, bb = g("fwd_bytes"), g("bwd_bytes")
        fmax, fmin, fmean, fstd = g("fwd_len_max"), g("fwd_len_min"), g("fwd_len_mean"), g("fwd_len_std")
        bmax, bmin, bmean, bstd = g("bwd_len_max"), g("bwd_len_min"), g("bwd_len_mean"), g("bwd_len_std")
        # ---- 1) padding: +pad bytes on every existing forward packet (bounded by MTU headroom)
        pad = torch.minimum(pad, torch.clamp(MTU_PAYLOAD - fmax, min=0.0))
        has_f = (nf > 0).float()
        fb = fb + pad * nf
        fmax = fmax + pad * has_f; fmin = fmin + pad * has_f; fmean = fmean + pad * has_f
        # ---- 2) k injected dummy forward packets of size dummy_size
        S = dummy_size.to(nf.dtype) if torch.is_tensor(dummy_size) else torch.full_like(nf, float(dummy_size))
        n_new = nf + k
        mean_new = (fmean * nf + S * k) / torch.clamp(n_new, min=eps)
        # pooled variance of the two groups
        var_new = (nf * (fstd ** 2 + (fmean - mean_new) ** 2) + k * (S - mean_new) ** 2) / torch.clamp(n_new, min=eps)
        has_k = (k > 0).float()
        fmax = torch.where(k > 0, torch.maximum(fmax, S), fmax)
        fmin = torch.where((k > 0) & (nf > 0), torch.minimum(fmin, S), torch.where(nf > 0, fmin, S * has_k))
        fb = fb + S * k
        hdr_per = torch.where(nf > 0, g("fwd_hdr_len") / torch.clamp(nf, min=1), torch.full_like(nf, 20.0))
        s("fwd_hdr_len", g("fwd_hdr_len") + hdr_per * k + extra_hdr * n_new)
        s("fwd_act_data_pkts", g("fwd_act_data_pkts") + k * (S > 0).to(nf.dtype))
        nf_old = nf; nf = n_new; fmean = mean_new; fstd = torch.sqrt(torch.clamp(var_new, min=0.0))
        s("fwd_pkts", nf); s("subflow_fwd_pkts", g("subflow_fwd_pkts") + k)
        s("fwd_bytes", fb); s("subflow_fwd_byts", g("subflow_fwd_byts") + pad * nf_old + S * k)
        s("fwd_len_max", fmax); s("fwd_len_min", fmin); s("fwd_len_mean", fmean); s("fwd_len_std", fstd)
        s("fwd_seg_avg", fmean)
        # optional backward retransmissions (network conditions only)
        if bwd_scale_pkts is not None:
            add_b = torch.round(nb * bwd_scale_pkts)
            bb = bb + add_b * bmean; nb = nb + add_b
            s("bwd_pkts", nb); s("bwd_bytes", bb)
            s("subflow_bwd_byts", g("subflow_bwd_byts") + add_b * bmean)
            s("bwd_hdr_len", g("bwd_hdr_len") * torch.where(nb - add_b > 0, nb / torch.clamp(nb - add_b, min=1), torch.ones_like(nb)))
        # ---- 3) time dilation
        dur = g("flow_duration") * alpha
        tcols = ["flow_iat_mean", "flow_iat_std", "flow_iat_max", "flow_iat_min", "fwd_iat_tot", "fwd_iat_mean",
                 "fwd_iat_std", "fwd_iat_max", "fwd_iat_min", "active_mean", "active_std", "active_max",
                 "active_min", "idle_mean", "idle_std", "idle_max", "idle_min"]
        if both_dirs_time:
            tcols += ["bwd_iat_tot", "bwd_iat_mean", "bwd_iat_std", "bwd_iat_max", "bwd_iat_min"]
        for c in tcols:
            s(c, g(c) * alpha)
        s("flow_duration", dur)
        # inserted packets shorten the mean inter-arrival times
        ntot_old = nf_old + nb; ntot = nf + nb
        s("flow_iat_mean", g("flow_iat_mean") * torch.clamp(ntot_old - 1, min=1) / torch.clamp(ntot - 1, min=1))
        s("fwd_iat_mean", g("fwd_iat_mean") * torch.clamp(nf_old - 1, min=1) / torch.clamp(nf - 1, min=1))
        s("fwd_iat_tot", torch.where(nf_old > 1, g("fwd_iat_tot"), dur * (k > 0).float()))
        # ---- 4) recompute all flow-level derived features
        sec = torch.clamp(dur, min=1.0) / 1e6
        s("flow_byts_s", (fb + bb) / sec); s("flow_pkts_s", ntot / sec)
        s("fwd_pkts_s", nf / sec); s("bwd_pkts_s", nb / sec)
        mean_all = (fb + bb) / torch.clamp(ntot, min=1)
        var_all = (nf * (fstd ** 2 + (fmean - mean_all) ** 2) + nb * (bstd ** 2 + (bmean - mean_all) ** 2)) / torch.clamp(ntot, min=1)
        s("pkt_len_mean", mean_all); s("pkt_len_std", torch.sqrt(torch.clamp(var_all, min=0))); s("pkt_len_var", torch.clamp(var_all, min=0))
        s("pkt_len_max", torch.maximum(fmax, bmax))
        s("pkt_len_min", torch.where(nb > 0, torch.minimum(fmin, bmin), fmin))
        s("pkt_size_avg", mean_all)
        s("down_up_ratio", torch.floor(nb / torch.clamp(nf, min=1)))
        return torch.stack(cols, 1)



# ---------------------------------------------------------------- validity
def validity_report(X, features, tol=0.02):
    """Fraction of flows satisfying CICFlowMeter invariants (used to show that
    unconstrained feature-space attacks produce impossible traffic)."""
    f = {n: i for i, n in enumerate(features)}
    g = lambda n: X[:, f[n]] if n in f else None
    checks = {}
    def rel(a, b):
        return np.abs(a - b) <= tol * np.maximum(1.0, np.abs(b))
    checks["non_negative"] = (X[:, [f[c] for c in features if c not in ("init_bwd_win", "init_fwd_win")]] >= -1e-6).all(1)
    if g("fwd_len_mean") is not None:
        checks["fwd_min<=mean<=max"] = (g("fwd_len_min") <= g("fwd_len_mean") + 1e-3) & (g("fwd_len_mean") <= g("fwd_len_max") + 1e-3)
        checks["fwd_bytes=mean*pkts"] = rel(g("fwd_bytes"), g("fwd_len_mean") * g("fwd_pkts"))
        checks["fwd_len_max<=MTU"] = g("fwd_len_max") <= 65535
    checks["pkts_integer"] = np.isclose(g("fwd_pkts"), np.round(g("fwd_pkts")), atol=1e-3) & np.isclose(g("bwd_pkts"), np.round(g("bwd_pkts")), atol=1e-3)
    if g("flow_pkts_s") is not None:
        dur = np.maximum(g("flow_duration"), 1.0) / 1e6
        checks["pkts_rate=pkts/dur"] = rel(g("flow_pkts_s"), (g("fwd_pkts") + g("bwd_pkts")) / dur) | (g("flow_duration") <= 1)
    checks["pkt_len_max>=fwd_len_max"] = g("pkt_len_max") >= g("fwd_len_max") - 1e-3
    allok = np.all(np.stack(list(checks.values()), 1), 1)
    return {"valid_rate": float(allok.mean()), **{k: float(v.mean()) for k, v in checks.items()}}, allok


# ---------------------------------------------------------------- extractor identities
def extractor_consistency(X, features, ds, tol=1e-3):
    """Identities that hold for 100% of the real flows of each dataset (CICFlowMeter
    conventions). A realistic mutated flow must satisfy them too."""
    f = {n: i for i, n in enumerate(features)}
    g = lambda n: X[:, f[n]]
    nf, nb = g("fwd_pkts"), g("bwd_pkts"); n = nf + nb; S = g("fwd_bytes") + g("bwd_bytes")
    close = lambda a, b: np.isclose(a, b, rtol=tol, atol=tol)
    chk = {}
    first = g("pkt_size_avg") * n - S if "pkt_size_avg" in f else None
    if first is not None:
        chk["first_pkt_nonneg"] = first >= -tol * np.maximum(1, S)
        if "pkt_len_mean" in f:
            chk["pkt_len_mean_rule"] = close(g("pkt_len_mean"), (S + first) / (n + 1))
        if "pkt_len_var" in f:
            SS = (np.clip(nf - 1, 0, None) * g("fwd_len_std") ** 2 + nf * g("fwd_len_mean") ** 2 +
                  np.clip(nb - 1, 0, None) * g("bwd_len_std") ** 2 + nb * g("bwd_len_mean") ** 2 + first ** 2)
            m = (S + first) / (n + 1)
            chk["pkt_len_var_rule"] = np.isclose(g("pkt_len_var"), (SS - (n + 1) * m ** 2) / np.maximum(n, 1), rtol=1e-2, atol=1e-2)
    chk["fwd_bytes=mean*pkts"] = close(g("fwd_bytes"), g("fwd_len_mean") * nf)
    chk["fwd_min<=mean<=max"] = (g("fwd_len_min") <= g("fwd_len_mean") + tol) & (g("fwd_len_mean") <= g("fwd_len_max") + tol)
    chk["pkts_integer"] = close(nf, np.round(nf)) & close(nb, np.round(nb))
    chk["iat_mean=dur/(n-1)"] = np.isclose(g("flow_iat_mean"), g("flow_duration") / np.maximum(n - 1, 1), rtol=1e-2, atol=1)
    dur = np.maximum(g("flow_duration"), 1.0) / 1e6
    chk["pkt_rate=n/dur"] = np.isclose(g("flow_pkts_s"), n / dur, rtol=1e-2)
    if "subflow_fwd_pkts" in f:
        if PROFILES[ds]["subflow_mode"] == "gap":
            T = lambda a: torch.tensor(a, dtype=torch.float64)
            gt = lambda c: T(g(c)); hs = lambda c: c in f
            sfc = subflow_count(gt, T(n), hs).numpy(); dv = np.maximum(sfc, 1)
            ok = np.ones(len(n), bool)
            for x_, s_ in (("fwd_pkts", "subflow_fwd_pkts"), ("fwd_bytes", "subflow_fwd_byts"),
                           ("bwd_pkts", "subflow_bwd_pkts"), ("bwd_bytes", "subflow_bwd_byts")):
                if s_ in f:
                    ok &= close(g(s_), np.where(sfc > 0, np.floor(g(x_) / dv), 0.0))
            chk["subflow_rule"] = ok
        else:
            exp = nf if PROFILES[ds]["subflow_mode"] == "total" else np.floor(nf / np.maximum(n, 1))
            chk["subflow_rule"] = close(g("subflow_fwd_pkts"), exp)
    if "fwd_act_data_pkts" in f:
        chk["act_data<=fwd_pkts"] = g("fwd_act_data_pkts") <= nf + tol
    allok = np.all(np.stack(list(chk.values()), 1), 1)
    return {"consistent_rate": float(allok.mean()), **{k: float(v.mean()) for k, v in chk.items()}}, allok


def mutable_features(features, X, flag_capable=False, seed=0):
    """Features the attacker can change (empirically, through the v2 Mutator with
    random in-budget knobs on real flows). Everything else is attacker-invariant."""
    rng = np.random.default_rng(seed)
    X = X[rng.choice(len(X), min(len(X), 20000), replace=False)]
    n = len(X); M = Mutator(features, version=v2_version()); Xt = torch.tensor(X, dtype=torch.float64)
    changed = np.zeros(len(features), bool)
    for _ in range(4):
        pad = torch.tensor(rng.uniform(0, MTU_PAYLOAD, n)); k = torch.tensor(rng.integers(0, 11, n).astype(float))
        al = torch.tensor(rng.uniform(1, 5, n)); S = torch.tensor(rng.choice([0.0, 40.0, 400.0], n))
        fl = {f: torch.tensor(rng.integers(0, 2, n).astype(float)) for f in EXTRA_FLAGS} if flag_capable else None
        Xm = M.apply(Xt, pad, k, al, dummy_size=S, dummy_flags=fl).numpy()
        changed |= (~np.isclose(Xm, X, rtol=1e-6, atol=1e-6)).any(0)
    return [f for f, c in zip(features, changed) if c]
