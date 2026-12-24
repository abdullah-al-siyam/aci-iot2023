"""Real-capture validation on CSE-CIC-IDS2018 (victim 172.31.69.25 and one benign desktop per day).

1. read packets with dpkt (scapy is too slow for multi-GB captures)
2. build flows with the CICFlowMeter-V3 rules: a flow ends at the first FIN packet (which it keeps) or when a packet
   arrives more than 120 s after the flow started; the new flow keeps the old forward direction
3. compute features with pcap_val.extractor.features (profile "first_fwd", convention r2)
4. match flows to the official TrafficForML CSV rows (destination port, protocol, start second, clock offset)
5. replay mutations on packet records and re-extract; compare with the mutation model
"""
import os, zlib, socket
import numpy as np, pandas as pd
import dpkt

FLOW_TIMEOUT_US = 120_000_000
FIN = 0x01


def iter_packets(path):
    """Yield (t_us, src, sport, dst, dport, proto, pay, hdr, flags, win) for IPv4 TCP/UDP packets."""
    with open(path, "rb") as f:
        try:
            rd = dpkt.pcap.Reader(f)
        except ValueError:
            f.seek(0); rd = dpkt.pcapng.Reader(f)
        lt = rd.datalink()
        for ts, buf in rd:
            try:
                if lt == dpkt.pcap.DLT_EN10MB:
                    ip = dpkt.ethernet.Ethernet(buf).data
                elif lt == 113:
                    ip = dpkt.sll.SLL(buf).data
                else:
                    ip = dpkt.ip.IP(buf)
                if not isinstance(ip, dpkt.ip.IP) or ip.mf or ip.offset:
                    continue
                l4 = ip.data
                if isinstance(l4, dpkt.tcp.TCP):
                    hdr = l4.off * 4; pay = ip.len - ip.hl * 4 - hdr; fl = l4.flags; win = l4.win; pr = 6
                elif isinstance(l4, dpkt.udp.UDP):
                    hdr = 8; pay = l4.ulen - 8; fl = 0; win = 0; pr = 17
                else:
                    continue
            except Exception:
                continue
            yield (round(ts * 1e6), ip.src, l4.sport, ip.dst, l4.dport, pr, int(pay), int(hdr), int(fl), int(win))


def _ck(src, sp, dst, dp, pr):
    a, b = (src, sp), (dst, dp)
    return (a, b, pr) if a <= b else (b, a, pr)


def keep_mod(m, salt=0):
    """Deterministic flow sampling on the unordered 5-tuple (both directions kept together)."""
    if m <= 1:
        return lambda ck: True
    return lambda ck: zlib.crc32(repr((ck, salt)).encode()) % m == 0


def build_flows(packets, keep=lambda ck: True, min_pkts=1):
    """CICFlowMeter-V3 flow rules. Returns list of (fwd_key, records); record = (t, pay, hdr, flags, win, dir)."""
    cur, out = {}, []
    for t, src, sp, dst, dp, pr, pay, hdr, fl, win in packets:
        ck = _ck(src, sp, dst, dp, pr)
        if not keep(ck):
            continue
        k = (src, sp, dst, dp, pr)
        f = cur.get(ck)
        if f is None:
            cur[ck] = [k, t, [(t, pay, hdr, fl, win, 1)]]
            continue
        d = 1 if k == f[0] else 0
        if t - f[1] > FLOW_TIMEOUT_US:
            if len(f[2]) >= min_pkts:
                out.append((f[0], f[2]))
            cur[ck] = [f[0], t, [(t, pay, hdr, fl, win, d)]]
        elif fl & FIN:
            f[2].append((t, pay, hdr, fl, win, d)); out.append((f[0], f[2])); del cur[ck]
        else:
            f[2].append((t, pay, hdr, fl, win, d))
    out += [(f[0], f[2]) for f in cur.values() if len(f[2]) >= min_pkts]
    return out


def split_records(recs):
    """Apply the same flow rules to one flow's (possibly mutated) records; returns the segments."""
    recs = sorted(recs, key=lambda r: r[0]); segs = []; cur = None
    for r in recs:
        if cur is None:
            cur = [r[0], [r]]; continue
        if r[0] - cur[0] > FLOW_TIMEOUT_US:
            segs.append(cur[1]); cur = [r[0], [r]]
        elif r[3] & FIN:
            cur[1].append(r); segs.append(cur[1]); cur = None
        else:
            cur[1].append(r)
    if cur is not None:
        segs.append(cur[1])
    return segs


def as_dicts(recs):
    return [dict(t=float(r[0]), pay=r[1], hdr=r[2], flags=r[3], win=r[4], dir=r[5]) for r in sorted(recs, key=lambda r: r[0])]


def mutate_records(recs, pad, k, alpha, S, proto):
    """Packet-level knobs, as pcap_val.validate_mutator.mutate (v2): pad data-bearing forward packets (capped so no
    packet exceeds 1460 B payload), scale all times by alpha from the first packet, and insert k forward dummies of
    S bytes (option-less header, ACK flag) right after the first packet; the victim discards them."""
    pad, k, alpha, S = float(pad), int(round(float(k))), float(alpha), float(S)   # plain Python numbers: a float32 knob
    recs = sorted(recs, key=lambda r: r[0]); t0 = recs[0][0]                    # would round 16-digit timestamps
    fmax = max([r[1] for r in recs if r[5] == 1] + [0])
    pad = int(min(pad, max(0, 1460 - fmax)))
    out = []
    for t, pay, hdr, fl, win, d in recs:
        if d == 1 and pay > 0:
            pay += pad
        out.append((round(t0 + (t - t0) * alpha), pay, hdr, fl, win, d))
    dd = float(np.ceil(1 + 0.008 * S))
    for j in range(1, int(k) + 1):
        out.append((round(t0 + j * dd), int(S), 20 if proto == 6 else 8, 0x10 if proto == 6 else 0, 64240, 1))
    return out


def ip_str(b):
    try:
        return socket.inet_ntoa(b)
    except Exception:
        return str(b)


CSV_COLS = None  # set from src.common.CANON[4:] + ["label"]


def load_day_csv(path, canon):
    df = pd.read_csv(path, low_memory=False)
    df = df[df.iloc[:, 0].astype(str) != "Dst Port"]          # repeated header lines inside the file
    df.columns = list(canon[4:]) + ["label"]
    df["ts"] = pd.to_datetime(df["timestamp"], format="%d/%m/%Y %H:%M:%S", errors="coerce")
    df = df[df.ts.notna()].copy()
    df["sec"] = ((df.ts - pd.Timestamp("1970-01-01")).dt.total_seconds()).round().astype("int64")
    for c in df.columns:
        if c not in ("timestamp", "label", "ts", "sec"):
            df[c] = pd.to_numeric(df[c], errors="coerce")
    return df
