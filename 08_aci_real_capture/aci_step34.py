"""ACI-IoT-2023 real-capture check (step 4 matches at most 20,000 random flows per capture class), steps 3-4 (extract flows from the released PCAPs and match them to the CSV).
Captures: pcap_combined.zip (IEEE DataPort), read member by member without unpacking the archive.
Selection (deterministic): every Brute Force, Spoofing and Recon capture; every 7th DoS capture and every 13th Benign
capture by name order. Flows are sampled on the unordered 5-tuple (keep_mod), as for CSE-CIC-IDS2018.
Flow rules: CICFlowMeter (FIN ends the flow, 120 s flow timeout). Features: pcap_val.extractor, profile "count" (ACI),
convention r2. Matching: same 5-tuple orientation as the CSV Flow ID, CSV Timestamp = capture UTC - 4 h (local time,
see Supplementary S16), start second within +-1 s; a flow counts as matched when the four count features agree."""
import os, sys, json, pickle, time, zipfile, shutil, tempfile
os.environ["EXTRACTOR_CONVENTION"] = "r2"; os.environ["MUTATOR_VERSION"] = "v2.2"
WS = os.path.join(os.environ["CS_WORKDIR"], "ws"); sys.path.insert(0, WS)
import numpy as np, pandas as pd
from collections import defaultdict
from pcap_real.realpipe import iter_packets, build_flows, keep_mod, as_dicts, ip_str
from pcap_val.extractor import features, set_convention
from src.common import CANON
from src.prep import fix_aci_timestamp
set_convention("r2")
W = os.environ["CS_WORKDIR"]
ZIP = os.path.join(W, "host/home/abdullah/Desktop/TEAM RESEARCH/pcap_combined.zip")
CSV = os.path.join(W, "arc/data/raw/ACI IoT Network Traffic Dataset 2023/ACI-IoT-2023.csv")
F = json.load(open(os.path.join(W, "arc/results/cleaning_audit_aci.json")))["final_features"]
OUT = os.path.join(W, "aci_real_out"); os.makedirs(OUT, exist_ok=True)
COUNTS = ["fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes"]
MOD = lambda nbytes: max(1, int(round(nbytes / 1.0e8)))

def select(z):
    by = defaultdict(list)
    for i in z.infolist():
        p = i.filename.split("/")
        if len(p) == 3 and p[2].endswith(".pcap"):
            by[p[1]].append(i)
    sel = []
    for k, v in sorted(by.items()):
        v = sorted(v, key=lambda i: i.filename)
        step = 7 if k.startswith("DoS") else 13 if k.startswith("Benign") else 1
        sel += [(k, i) for i in v[::step]]
    return sel

def step3():
    z = zipfile.ZipFile(ZIP); sel = select(z); tmp = tempfile.mkdtemp(dir=os.environ.get("TMPDIR"))
    summ = []
    for n, (cls, info) in enumerate(sel):
        tag = os.path.basename(info.filename).replace(".pcap", ""); fo = os.path.join(OUT, f"flows_{tag}.parquet")
        if os.path.exists(fo) or info.file_size < 100:
            continue
        t0 = time.time(); path = os.path.join(tmp, "cap.pcap")
        with z.open(info) as s, open(path, "wb") as d:
            shutil.copyfileobj(s, d, 1 << 22)
        mod = MOD(info.file_size)
        fl = build_flows(iter_packets(path), keep=keep_mod(mod, salt=2026))
        rows, recs = [], []
        for k, r in fl:
            pk = as_dicts(r); o = features(pk, "count")
            rows.append(dict(cls_folder=cls, file=tag, src=ip_str(k[0]), sport=k[1], dst=ip_str(k[2]), dport=k[3], proto=k[4],
                             start_us=int(pk[0]["t"]), n_pkts=len(pk), **{c: float(o.get(c, 0.0)) for c in F}))
            recs.append(r)
        pd.DataFrame(rows).to_parquet(fo); pickle.dump(recs, open(os.path.join(OUT, f"recs_{tag}.pkl"), "wb"))
        summ.append(dict(file=tag, cls=cls, mb=round(info.file_size / 1e6, 1), mod=mod, flows=len(rows), secs=round(time.time() - t0, 1)))
        if n % 20 == 0:
            print(n, len(sel), summ[-1], flush=True)
    shutil.rmtree(tmp, ignore_errors=True)
    json.dump(summ, open(os.path.join(OUT, "step3_summary.json"), "w"), indent=1)

def relerr(a, b):
    return np.abs(a - b) / np.maximum(np.abs(b), 1.0)

def step4():
    TOT = defaultdict(int)
    for x in json.load(open(os.path.join(OUT, "step3_summary.json"))):
        TOT[x["cls"]] += x["flows"]
    parts = []
    for f in sorted(os.listdir(OUT)):
        if f.startswith("flows_2"):
            d = pd.read_parquet(os.path.join(OUT, f)); d["pos"] = np.arange(len(d))
            fr = min(1.0, 1.2 * 20000 / TOT[d.cls_folder.iat[0]]) if len(d) else 1.0
            parts.append(d.sample(frac=fr, random_state=0) if fr < 1 else d)
    fl = pd.concat(parts, ignore_index=True); del parts
    # at most 20,000 flows per capture class, drawn at random (seed 0), for matching and replay
    fl = pd.concat([g.sample(min(len(g), 20000), random_state=0) for _, g in fl.groupby("cls_folder")]).reset_index(drop=True)
    print("flows per class", fl.cls_folder.value_counts().to_dict(), flush=True)
    raw = pd.read_csv(CSV, low_memory=False)
    raw.columns = CANON + [c.lower().replace(" ", "_") for c in raw.columns[83:]]
    raw["ts"], info = fix_aci_timestamp(raw["timestamp"].astype(str))
    raw = raw[raw.ts.notna()].copy()
    raw["sec"] = ((raw.ts - pd.Timestamp("1970-01-01")).dt.total_seconds()).round().astype("int64")
    for c in F + ["src_port", "dst_port", "protocol"]:
        raw[c] = pd.to_numeric(raw[c], errors="coerce")
    raw = raw.reset_index(drop=True)
    idx = defaultdict(list)
    for i, key in enumerate(zip(raw.src_ip.astype(str), raw.src_port.fillna(-1).astype(int), raw.dst_ip.astype(str),
                                raw.dst_port.fillna(-1).astype(int), raw.protocol.fillna(-1).astype(int), raw.sec)):
        idx[key].append(i)
    C = raw[F].to_numpy(float); Cc = raw[COUNTS].to_numpy(float); X = fl[F].to_numpy(float); Xc = fl[COUNTS].to_numpy(float)
    sec = (fl.start_us // 1_000_000).astype("int64").to_numpy()
    def cands(i, h):
        out = []
        for d in (-1, 0, 1):
            s = int(sec[i] + h * 3600 + d)
            out += idx.get((fl.src.iat[i], int(fl.sport.iat[i]), fl.dst.iat[i], int(fl.dport.iat[i]), int(fl.proto.iat[i]), s), [])
        return out
    samp = np.random.default_rng(0).choice(len(fl), min(3000, len(fl)), replace=False)
    hits = {h: int(sum(1 for i in samp if any((Cc[c] == Xc[i]).all() for c in cands(i, h)))) for h in range(-6, 7)}
    best = max(hits, key=hits.get); print("offset hits", hits, "use", best, flush=True)
    res = []
    for i in range(len(fl)):
        c = np.array(sorted(set(cands(i, best))), dtype=int)
        if len(c) == 0:
            res.append(dict(i=i, matched=False, n_cand=0)); continue
        ex = (Cc[c] == Xc[i]).all(1); c2 = c[ex] if ex.any() else c
        j = c2[relerr(X[i][None, :], C[c2]).mean(1).argmin()]
        r = dict(i=i, matched=bool(ex.any()), n_cand=len(c), csv_row=int(j), label=str(raw.label.iat[j]))
        if ex.any():
            r.update({f"e_{f}": float(v) for f, v in zip(F, relerr(X[i], C[j]))})
        res.append(r)
    R = pd.DataFrame(res); R.to_parquet(os.path.join(OUT, "match.parquet")); fl.to_parquet(os.path.join(OUT, "flows_sel.parquet"))
    raw.iloc[R.loc[R.matched, "csv_row"].astype(int)][F + ["label", "sec", "idle_max", "idle_mean", "idle_min", "idle_std"]].reset_index().to_parquet(os.path.join(OUT, "csvrows.parquet"))
    json.dump(dict(offset_hits=hits, offset_used=best, ts_info=info), open(os.path.join(OUT, "step4_meta.json"), "w"), indent=1)
    print("flows", len(R), "with candidate", round((R.n_cand > 0).mean(), 4), "matched", round(R.matched.mean(), 4), flush=True)

if __name__ == "__main__":
    step3() if "3" in sys.argv[1:] else None
    step4() if "4" in sys.argv[1:] else None
