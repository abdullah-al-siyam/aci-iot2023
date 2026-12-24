"""Reference flow-feature extractor (CICFlowMeter semantics) for PCAP-level validation.

Implements the Java CICFlowMeter definitions (payload-based packet lengths, L4 header
lengths, sample standard deviations, 5 s activity timeout) plus the two dataset-specific
conventions recovered from the data itself (src/mutation.py PROFILES):
  * all-packet length statistics double-count the first packet (both datasets)
  * ASEADOS: flags = flags of the first packet, subflow_x = x
  * ACI    : flags = per-packet counts,          subflow_x = floor(x / n_packets)
  * DIAD   : as ACI, but subflow_x = x // sfc, sfc = number of gaps > 1 s (0 if none)   [profile "count_gap"]
  * IDS2018: flags of the first packet, subflow_x = x, first (forward) packet double-counted and not counted
             in fwd_act_data_pkts, fwd_psh = syn flag                                [profile "first_fwd"]
Every extracted flow is checked against src.mutation.extractor_consistency, which the
real datasets satisfy on 100% of rows.
"""
import os
import numpy as np
from scapy.all import PcapReader, IP, TCP, UDP

CONVENTION = os.environ.get("EXTRACTOR_CONVENTION", "frozen")   # "frozen" (bridge v1) or "r2" (round 2)


def set_convention(c):
    global CONVENTION
    assert c in ("frozen", "r2"); CONVENTION = c

ACTIVE_TIMEOUT_US = 5_000_000
FLAGS = {"fin": 0x01, "syn": 0x02, "rst": 0x04, "psh": 0x08, "ack": 0x10, "urg": 0x20, "ece": 0x40, "cwr": 0x80}


def _pkt_record(p):
    ip = p[IP]
    if TCP in p:
        l4 = p[TCP]; hdr = l4.dataofs * 4; proto = 6; fl = int(l4.flags)
        pay = ip.len - ip.ihl * 4 - hdr; win = l4.window
    elif UDP in p:
        l4 = p[UDP]; hdr = 8; proto = 17; fl = 0; pay = l4.len - 8; win = 0
    else:
        return None
    key = (ip.src, l4.sport, ip.dst, l4.dport, proto)
    return dict(t=float(p.time) * 1e6, key=key, pay=int(pay), hdr=int(hdr), flags=fl, win=int(win))


def read_flows(path):
    """Group packets of a pcap into bidirectional flows (forward = first packet's direction)."""
    flows, order = {}, []
    with PcapReader(path) as rd:
        for p in rd:
            r = _pkt_record(p)
            if r is None:
                continue
            k = r["key"]; rk = (k[2], k[3], k[0], k[1], k[4])
            if k in flows:
                r["dir"] = 1; flows[k].append(r)
            elif rk in flows:
                r["dir"] = 0; flows[rk].append(r)
            else:
                r["dir"] = 1; flows[k] = [r]; order.append(k)
    return [sorted(flows[k], key=lambda r: r["t"]) for k in order], order


def _st(v):
    v = np.asarray(v, dtype=np.float64)
    if len(v) == 0:
        return 0.0, 0.0, 0.0, 0.0
    sd = float(v.std(ddof=1)) if len(v) > 1 else 0.0
    return float(v.mean()), sd, float(v.max()), float(v.min())


def features(pk, profile):
    t = np.array([r["t"] for r in pk]); t = np.round(t - t[0])  # us resolution, as in the pcap
    fw = [r for r in pk if r["dir"] == 1]; bw = [r for r in pk if r["dir"] == 0]
    tf = np.round(np.array([r["t"] for r in fw]) - pk[0]["t"]); tb = np.round(np.array([r["t"] for r in bw]) - pk[0]["t"])
    fl = [r["pay"] for r in fw]; bl = [r["pay"] for r in bw]; al = [r["pay"] for r in pk]
    o = {}
    nf, nb = len(fw), len(bw); n = nf + nb
    dur = float(t[-1] - t[0])
    o["flow_duration"] = dur; o["fwd_pkts"] = nf; o["bwd_pkts"] = nb
    o["fwd_bytes"] = float(sum(fl)); o["bwd_bytes"] = float(sum(bl))
    o["fwd_len_mean"], o["fwd_len_std"], o["fwd_len_max"], o["fwd_len_min"] = _st(fl)
    o["bwd_len_mean"], o["bwd_len_std"], o["bwd_len_max"], o["bwd_len_min"] = _st(bl)
    sec = max(dur, 1.0) / 1e6
    o["flow_byts_s"] = (o["fwd_bytes"] + o["bwd_bytes"]) / sec; o["flow_pkts_s"] = n / sec
    o["fwd_pkts_s"] = nf / sec; o["bwd_pkts_s"] = nb / sec
    o["flow_iat_mean"], o["flow_iat_std"], o["flow_iat_max"], o["flow_iat_min"] = _st(np.diff(t))
    fi, bi = np.diff(tf), np.diff(tb)
    o["fwd_iat_tot"] = float(fi.sum()); o["fwd_iat_mean"], o["fwd_iat_std"], o["fwd_iat_max"], o["fwd_iat_min"] = _st(fi)
    o["bwd_iat_tot"] = float(bi.sum()); o["bwd_iat_mean"], o["bwd_iat_std"], o["bwd_iat_max"], o["bwd_iat_min"] = _st(bi)
    o["fwd_hdr_len"] = float(sum(r["hdr"] for r in fw)); o["bwd_hdr_len"] = float(sum(r["hdr"] for r in bw))
    # all-packet length statistics with one packet double-counted (extractor convention). Frozen convention: the first
    # packet. Round-2 convention (EXTRACTOR_CONVENTION=r2): ASEADOS ("first" profile) double-counts a backward packet
    # (taken as the first backward packet; a zero-length element if there is none - ASEADOS has no flow without a
    # backward packet, so this case only occurs in synthetic traces), ACI the first packet; see src/mutation.py.
    if CONVENTION == "r2" and profile not in ("count", "count_gap", "first_fwd"):
        dup = al + [bw[0]["pay"] if bw else 0]
    else:
        dup = al + [al[0]]
    o["pkt_len_min"] = float(min(al)); o["pkt_len_max"] = float(max(al))
    o["pkt_len_mean"] = float(np.mean(dup)); o["pkt_len_var"] = float(np.var(dup, ddof=1)); o["pkt_len_std"] = float(np.std(dup, ddof=1))
    o["pkt_size_avg"] = float(sum(dup)) / n
    o["down_up_ratio"] = float(nb // nf) if nf > 0 else 0.0
    o["fwd_seg_avg"] = o["fwd_len_mean"]; o["bwd_seg_avg"] = o["bwd_len_mean"]
    if CONVENTION == "r2" and profile in ("count", "count_gap", "first_fwd"):   # ACI, DIAD, IDS2018: first packet not counted
        o["fwd_act_data_pkts"] = float(sum(1 for x in fl[1:] if x >= 1))
    else:
        o["fwd_act_data_pkts"] = float(sum(1 for x in fl if x >= 1))
    o["fwd_seg_min"] = float(min(r["hdr"] for r in fw)) if fw else 0.0
    o["init_fwd_win"] = float(fw[0]["win"]) if fw else 0.0; o["init_bwd_win"] = float(bw[0]["win"]) if bw else 0.0
    # flags
    if profile in ("count", "count_gap"):
        for f, b in FLAGS.items():
            o[f"{f}_cnt"] = float(sum(1 for r in pk if r["flags"] & b))
        o["fwd_psh"] = float(any(r["flags"] & FLAGS["psh"] for r in fw)); o["bwd_psh"] = float(any(r["flags"] & FLAGS["psh"] for r in bw))
        o["fwd_urg"] = float(any(r["flags"] & FLAGS["urg"] for r in fw)); o["bwd_urg"] = float(any(r["flags"] & FLAGS["urg"] for r in bw))
    else:
        for f, b in FLAGS.items():
            o[f"{f}_cnt"] = float(bool(pk[0]["flags"] & b))
        o["fwd_psh"] = o["psh_cnt"]; o["bwd_psh"] = 0.0; o["fwd_urg"] = o["urg_cnt"]; o["bwd_urg"] = 0.0
        if profile == "first_fwd":      # CSE-CIC-IDS2018: "Fwd PSH Flags" copies "SYN Flag Cnt" (EIM, G4b)
            o["fwd_psh"] = o["syn_cnt"]
    # subflows
    if profile == "count_gap":   # CIC IoT-DIAD 2024: Java BasicFlow.updateSubflows, sfCount = gaps > 1 s (all packets)
        sfc = int(np.sum(np.diff(t) / 1e6 > 1.0))
        if sfc > 0:
            o["subflow_fwd_pkts"] = float(nf // sfc); o["subflow_fwd_byts"] = float(o["fwd_bytes"] // sfc)
            o["subflow_bwd_pkts"] = float(nb // sfc); o["subflow_bwd_byts"] = float(o["bwd_bytes"] // sfc)
        else:
            o["subflow_fwd_pkts"] = o["subflow_fwd_byts"] = o["subflow_bwd_pkts"] = o["subflow_bwd_byts"] = 0.0
    elif profile == "count":   # ACI build
        dn = max(n, 1)
        o["subflow_fwd_pkts"] = float(nf // dn); o["subflow_fwd_byts"] = float(o["fwd_bytes"] // dn)
        o["subflow_bwd_pkts"] = float(nb // dn); o["subflow_bwd_byts"] = float(o["bwd_bytes"] // dn)
    else:
        o["subflow_fwd_pkts"] = float(nf); o["subflow_fwd_byts"] = o["fwd_bytes"]
        o["subflow_bwd_pkts"] = float(nb); o["subflow_bwd_byts"] = o["bwd_bytes"]
    # active / idle (Java CICFlowMeter updateActiveIdleTime / endActiveIdleTime)
    act, idl = [], []; s = e = t[0]
    for x in t[1:]:
        if x - e > ACTIVE_TIMEOUT_US:
            if e - s > 0:
                act.append(e - s)
            idl.append(x - e); s = e = x
        else:
            e = x
    if e - s > 0:
        act.append(e - s)
    o["active_mean"], o["active_std"], o["active_max"], o["active_min"] = _st(act)
    o["idle_mean"], o["idle_std"], o["idle_max"], o["idle_min"] = _st(idl)
    return o
