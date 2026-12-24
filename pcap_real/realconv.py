"""Extractor with the three conventions recovered from the official CSE-CIC-IDS2018 records on real captures
(Section 4.2 of the paper; pcap_real_out/step4_real_conventions.json):
  * the flag columns hold the flags of the first packet under a permuted header: "FIN Flag Cnt" = RST,
    "SYN Flag Cnt" = PSH, "PSH Flag Cnt" = SYN, "URG Flag Cnt" = FIN, "ACK Flag Cnt" = ACK, "Fwd PSH Flags" = PSH
    (the RST and ECE columns were 0 on every matched flow; they are filled with URG and CWR, both always 0 there);
  * "Init Bwd Win Byts" is the window of the last backward packet;
  * active/idle periods ignore the closing packet and do not add the final active period."""
import numpy as np
from pcap_val.extractor import features
from pcap_real.realpipe import as_dicts

ACTIVE_TIMEOUT_US = 5_000_000


def act_idle(t, include_last_in_update=True, end_call=True, thr=ACTIVE_TIMEOUT_US):
    act, idl = [], []; s = e = t[0]
    seq = t[1:] if include_last_in_update else t[1:-1]
    for x in seq:
        if x - e > thr:
            if e - s > 0:
                act.append(e - s)
            idl.append(x - e); s = e = x
        else:
            e = x
    if end_call and e - s > 0:
        act.append(e - s)
    return act, idl


def st(v):
    v = np.asarray(v, float)
    if len(v) == 0:
        return (0.0, 0.0, 0.0, 0.0)
    return (float(v.mean()), float(v.std(ddof=1)) if len(v) > 1 else 0.0, float(v.max()), float(v.min()))


def features_real(recs_):
    pk = as_dicts(recs_); o = features(pk, "first_fwd"); f0 = pk[0]["flags"]
    o.update(fin_cnt=float(bool(f0 & 4)), syn_cnt=float(bool(f0 & 8)), psh_cnt=float(bool(f0 & 2)), ack_cnt=float(bool(f0 & 16)),
             urg_cnt=float(bool(f0 & 1)), rst_cnt=float(bool(f0 & 32)), ece_cnt=float(bool(f0 & 128)), fwd_psh=float(bool(f0 & 8)))
    bw = [r for r in pk if r["dir"] == 0]; o["init_bwd_win"] = float(bw[-1]["win"]) if bw else -1.0
    t = np.round(np.array([r["t"] for r in pk]) - pk[0]["t"])
    a, i_ = act_idle(t, include_last_in_update=False, end_call=False)
    o["active_mean"], o["active_std"], o["active_max"], o["active_min"] = st(a)
    o["idle_mean"], o["idle_std"], o["idle_max"], o["idle_min"] = st(i_)
    return o
