"""Step 3: extract flows from the fetched captures (CICFlowMeter-V3 flow rules, our extractor, profile first_fwd).
Writes ws/pcap_real_out/flows_<file>.parquet (meta + 66 features) and recs_<file>.pkl (packet records per flow)."""
import os, sys, json, pickle, time
os.environ["EXTRACTOR_CONVENTION"] = "r2"; os.environ["MUTATOR_VERSION"] = "v2.2"
sys.path.insert(0, os.path.abspath("ws"))
import numpy as np, pandas as pd
from pcap_real.realpipe import iter_packets, build_flows, keep_mod, as_dicts, ip_str
from pcap_val.extractor import features, set_convention
set_convention("r2")
F = json.load(open("ws/results/cleaning_audit_ids2018.json"))["final_features"]
OUT = "ws/pcap_real_out"; os.makedirs(OUT, exist_ok=True)
man = json.load(open("ws/pcap_raw/manifest.json"))
# deterministic flow sampling by unordered 5-tuple, chosen from file size so each file gives a few tens of thousands of flows
MOD = lambda nbytes: max(1, int(round(nbytes / 2.0e8)))
summary = []
for m in man:
    tag = os.path.basename(m["file"]).replace(".pcap", "")
    fo = os.path.join(OUT, f"flows_{tag}.parquet")
    if os.path.exists(fo):
        continue
    mod = MOD(m["bytes"]); t0 = time.time()
    fl = build_flows(iter_packets(m["file"]), keep=keep_mod(mod, salt=2026))
    rows, recs = [], []
    for k, r in fl:
        pk = as_dicts(r)
        o = features(pk, "first_fwd")
        rows.append(dict(day=m["day"], role=m["role"], src=ip_str(k[0]), sport=k[1], dst=ip_str(k[2]), dport=k[3], proto=k[4],
                         start_us=int(pk[0]["t"]), n_pkts=len(pk), **{c: float(o.get(c, 0.0)) for c in F}))
        recs.append(r)
    df = pd.DataFrame(rows); df.to_parquet(fo)
    pickle.dump(recs, open(os.path.join(OUT, f"recs_{tag}.pkl"), "wb"))
    summary.append(dict(file=tag, sample_mod=mod, flows=len(df), secs=round(time.time() - t0, 1)))
    print(summary[-1], flush=True)
json.dump(summary, open(os.path.join(OUT, "step3_summary.json"), "a"), indent=1)
