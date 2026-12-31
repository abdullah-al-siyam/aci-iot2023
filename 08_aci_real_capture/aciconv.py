"""Extractor with the conventions recovered from the official ACI-IoT-2023 records on the released captures
(aci_step34.py, aci_real_out): profile "count" (per-packet flag counts, subflows = x // n) plus
  * active periods: no final active period is added (Java endActiveIdleTime not applied);
  * "Bwd Init Win Bytes" = window of the last backward packet;
  * "Fwd PSH Flags" = PSH flag of the first forward packet;
  * bulk: every data packet is handled as backward (the fwd/bwd test never holds), so the "Bwd Bulk" columns describe
    bulks over all packets of the flow."""
import numpy as np
from pcap_val.extractor import features
from pcap_real.realpipe import as_dicts
from pcap_real.realconv import act_idle

def _bulk_all(pk):
    s = dict(start=0, last=0, cnt=0, size=0, n=0, pk=0, tot=0, dur=0)
    for r in pk:
        ts, size = r["t"], r["pay"]
        if size <= 0:
            continue
        if s["start"] == 0:
            s.update(start=ts, cnt=1, size=size, last=ts)
        elif (ts - s["last"]) / 1e6 > 1.0:
            s.update(start=ts, last=ts, cnt=1, size=size)
        else:
            s["cnt"] += 1; s["size"] += size
            if s["cnt"] == 4:
                s["n"] += 1; s["pk"] += s["cnt"]; s["tot"] += s["size"]; s["dur"] += ts - s["start"]
            elif s["cnt"] > 4:
                s["pk"] += 1; s["tot"] += size; s["dur"] += ts - s["last"]
            s["last"] = ts
    return dict(bwd_byts_blk=s["tot"] / s["n"] if s["n"] else 0.0, bwd_pkts_blk=s["pk"] / s["n"] if s["n"] else 0.0,
                bwd_blk_rate=s["tot"] / (s["dur"] / 1e6) if s["dur"] > 0 else 0.0)

def features_aci_real(recs_):
    pk = as_dicts(recs_); o = features(pk, "count")
    t = np.round(np.array([r["t"] for r in pk]) - pk[0]["t"])
    a, _ = act_idle(t, include_last_in_update=True, end_call=False)
    o["active_mean"], o["active_std"], o["active_max"], o["active_min"] = (
        (float(np.mean(a)), float(np.std(a, ddof=1)) if len(a) > 1 else 0.0, float(max(a)), float(min(a))) if a else (0.0, 0.0, 0.0, 0.0))
    bw = [r for r in pk if r["dir"] == 0]; fw = [r for r in pk if r["dir"] == 1]
    o["init_bwd_win"] = float(bw[-1]["win"]) if bw else 0.0
    o["fwd_psh"] = float(bool(fw[0]["flags"] & 8)) if fw else 0.0
    o.update(_bulk_all(pk)); return o
