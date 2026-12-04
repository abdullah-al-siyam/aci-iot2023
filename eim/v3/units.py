"""EIM v3 unit map (PREREGISTRATION_v3 draft, section 4.4) — fixed from documentation, before any v3 run.

Dimensions follow SI practice: time (T) and bytes (B) are dimensions; packet, connection and event counts are
dimensionless. A unit is a pair (exp_T, exp_B); scale factors (us vs s, bits vs bytes) are absorbed by fitted
constants and are NOT checked. `None` = unknown/nominal: relations using it skip the check and are flagged.
`count=True` marks integer counts; only these may carry offset terms u +/- k (section 4.2).

Sources: CICFlowMeter feature definitions (ACI-IoT-2023, ASEADOS-SDN-IoT), NUSW-NB15_features.csv (UNSW-NB15),
Neto et al., Sensors 2023 feature table (CICIoT2023).
"""
import re

T, B, ONE, PER_T, B_PER_T, B2 = (1, 0), (0, 1), (0, 0), (-1, 0), (-1, 1), (0, 2)


def _cicflowmeter(f):
    if f == "flow_duration" or re.search(r"_iat_|^active_|^idle_", f): return T, False
    if f == "pkt_len_var": return B2, False
    if re.search(r"(^|_)pkts_s$", f): return PER_T, False
    if f in ("flow_byts_s", "fwd_blk_rate", "bwd_blk_rate"): return B_PER_T, False     # bulk rate: bytes per second
    if re.search(r"_cnt$", f): return ONE, True
    if f in ("fwd_pkts", "bwd_pkts", "subflow_fwd_pkts", "subflow_bwd_pkts", "fwd_act_data_pkts"): return ONE, True
    # Packets/Bulk Avg: an AVERAGE number of packets per bulk -> dimensionless but not an integer count (no offsets).
    if f in ("fwd_pkts_blk", "bwd_pkts_blk"): return ONE, False
    # Fwd/Bwd PSH/URG Flags: documented as "number of times the flag was set" -> integer counts, like the *_cnt flags
    if f in ("fwd_psh", "bwd_psh", "fwd_urg", "bwd_urg"): return ONE, True
    if f == "down_up_ratio": return ONE, False
    if re.search(r"bytes$|byts$|byts_blk$|_len_|^pkt_len_|^pkt_size_avg$|_seg_avg$|^fwd_seg_min$|_hdr_len$|_win$", f): return B, False
    return None, False


def _unsw(f):
    table = {"dur": T, "rate": PER_T, "sload": B_PER_T, "dload": B_PER_T, "sinpkt": T, "dinpkt": T, "sjit": T, "djit": T,
             "tcprtt": T, "synack": T, "ackdat": T, "sbytes": B, "dbytes": B, "swin": B, "dwin": B, "smean": B, "dmean": B,
             "response_body_len": B, "sttl": ONE, "dttl": ONE, "stcpb": ONE, "dtcpb": ONE}
    if f in ("spkts", "dpkts", "sloss", "dloss", "trans_depth") or f.startswith("ct_"): return ONE, True
    if f.startswith("is_"): return ONE, False
    return table.get(f), False


def _ciciot(f):
    if f in ("tot_sum", "min", "max", "avg", "std", "tot_size", "header_length"): return B, False
    if f == "variance": return B2, False
    if f == "iat": return T, False
    if f == "rate": return PER_T, False
    if f in ("number",) or f.endswith("_count"): return ONE, True
    if f.endswith("_flag_number") or f == "time_to_live": return ONE, False
    if f in ("http", "https", "dns", "telnet", "smtp", "ssh", "irc", "tcp", "udp", "dhcp", "arp", "icmp", "igmp", "ipv", "llc"): return ONE, False
    return None, False      # protocol_type is a nominal code


def _zeek(f):
    """Zeek Conn::Info (docs.zeek.org, base/protocols/conn/main.zeek): duration is an interval (seconds);
    orig/resp_bytes payload bytes, orig/resp_ip_bytes IP-level bytes, missed_bytes bytes; orig/resp_pkts packet
    counts; local_orig/local_resp booleans."""
    if f == "duration": return T, False
    if f in ("orig_bytes", "resp_bytes", "orig_ip_bytes", "resp_ip_bytes", "missed_bytes"): return B, False
    if f in ("orig_pkts", "resp_pkts"): return ONE, True
    if f in ("local_orig", "local_resp"): return ONE, False
    return None, False


def unit_map(ds, F):
    fn = {"aci": _cicflowmeter, "aseados": _cicflowmeter, "unsw": _unsw, "ciciot": _ciciot, "uwf": _zeek}.get(ds, _cicflowmeter)
    return {f: fn(f) for f in F}


def add(a, b): return None if a is None or b is None else (a[0] + b[0], a[1] + b[1])
def neg(a): return None if a is None else (-a[0], -a[1])
def scale(a, p): return None if a is None else (a[0] * p, a[1] * p)


def check(spec, M, U):
    """Return True (consistent), False (inconsistent) or None (unknown unit involved).
    M: miner (feature names M.F, terms M.terms, offsets M.toff); U: unit map {feature: (dim, count)}."""
    F = M.F
    d = lambda i: U.get(F[i], (None, False))[0]
    def term_dim(t):
        idx = M.terms[t][0]; ds = [d(i) for i in idx]
        if any(x is None for x in ds): return None, True
        if len(set(ds)) > 1: return "bad", True               # summands with different units
        if M.toff[t] != 0 and ds[0] != ONE: return "bad", True  # offsets only on dimensionless counts
        return ds[0], True
    eq = lambda a, b: None if (a is None or b is None) else a == b
    k = spec[0]
    if k == "bin": return eq(d(spec[1]), ONE)                      # a 0/1 domain is meaningful only for dimensionless features
    if k == "excl": return eq(d(spec[1]), ONE) and eq(d(spec[2]), ONE) if None not in (d(spec[1]), d(spec[2])) else None
    if k == "lin": return eq(d(spec[1]), d(spec[2]))
    if k == "pow": return eq(d(spec[1]), scale(d(spec[2]), spec[3]))
    if k == "sum":
        a, b, c = d(spec[1]), d(spec[2]), d(spec[3])
        return None if None in (a, b, c) else (a == b == c)
    if k == "cond":
        xi, y, w = d(spec[1]), d(spec[2]), d(spec[3])
        return None if None in (xi, y, w) else (y == w and xi == y)
    if k == "le":
        u, _ = term_dim(spec[2])
        if u == "bad": return False
        return eq(d(spec[1]), u)
    u, _ = term_dim(spec[3])
    if u == "bad": return False
    if u is None: return None
    x, y = d(spec[1]), d(spec[2])
    if k == "ratio":
        g = spec[4]
        gd = {"u": u, "1/u": neg(u)}.get(g)
        if g in ("1/(u+1)", "1/(u-1)", "u/(u+1)", "u/(u-1)"):
            if u != ONE: return False                          # u +/- 1 needs a dimensionless u
            gd = ONE
        return eq(x, add(y, gd))
    if k == "inv": return eq(x, add(u, neg(y)))
    if k == "floor":
        # x = floor(y / (u + k)): dim(x) = dim(y) - dim(u). Floor needs no dimensionless argument: for ACI
        # subflow_fwd_byts = floor(fwd_bytes / n) the result is in bytes (y bytes, u a count). The offset k
        # requires a dimensionless u (a count), as for every offset term.
        # Quantisation convention: floor is evaluated on the values exactly as the dataset stores them (stored
        # unit = canonical unit; no rescaling anywhere in the pipeline, and the floor form carries no constant),
        # so a floor relation is a claim about the extractor's integer convention in its stored units only.
        # Resulting cases: floor(B/count)->B, floor(B/B)->dimensionless, floor(T/count)->T; any other lhs unit fails.
        if spec[4] != 0 and u != ONE: return False
        return eq(x, add(y, neg(u)))
    return None
