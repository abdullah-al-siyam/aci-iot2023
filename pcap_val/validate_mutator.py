"""PCAP-level validation of the traffic-mutation model.

For synthetic flows of every attack family we
  1. write the ORIGINAL packets to a pcap and extract CICFlowMeter features  -> x0
  2. apply the attacker's knobs to the PACKETS (pad bytes, dummy packets, time dilation,
     optionally extra TCP flags on dummies), write a second pcap and extract   -> x1 (ground truth)
  3. predict x1 from x0 alone with the feature-space Mutator                  -> x_hat
and report per-feature agreement between x_hat and x1, for the original study model (v1,
evaluated on the realisation it assumed: padding of every forward packet) and for the
extractor-faithful model (v2, padding of data-bearing packets, flag-aware dummies).
An independent extractor (the Python `cicflowmeter` 0.5 package) cross-checks counts and
timing of the reference extractor on the original traces.

Run:  python3 -m pcap_val.validate_mutator
"""
import os, sys, json, tempfile, itertools
import numpy as np, pandas as pd, torch
from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap, rdpcap

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src import mutation as mu
from src.common import RESULTS, load_json, save_json
from pcap_val.extractor import read_flows, features as extract

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out"); os.makedirs(OUT, exist_ok=True)
rng = np.random.default_rng(2026)
ATT, VIC = "10.0.0.66", "10.0.1.10"
T0 = 1000.0  # seconds; keeps float timestamps at sub-us precision
OPTS_SYN = [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1, 0)), ("NOP", None), ("WScale", 7)]  # 20 B
OPTS_TS = [("NOP", None), ("NOP", None), ("Timestamp", (1, 1))]                                     # 12 B


# ------------------------------------------------------------------ packet helpers
class Flow:
    def __init__(self, proto, sport, dport):
        self.proto, self.sport, self.dport, self.pk = proto, sport, dport, []

    def add(self, t, fwd, pay=0, flags="A", opts=None, bad_csum=False):
        src, dst = (ATT, VIC) if fwd else (VIC, ATT)
        sp, dp = (self.sport, self.dport) if fwd else (self.dport, self.sport)
        if self.proto == "tcp":
            l4 = TCP(sport=sp, dport=dp, flags=flags, options=OPTS_TS if opts is None else opts, window=64240)
            if bad_csum:
                l4.chksum = 0xdead
        else:
            l4 = UDP(sport=sp, dport=dp)
        p = Ether() / IP(src=src, dst=dst) / l4 / Raw(b"x" * int(pay))
        self.pk.append(dict(t=float(t), fwd=fwd, pay=int(pay), flags=flags, p=p))
        return self

    def handshake(self, t):
        self.add(t, True, 0, "S", OPTS_SYN); t += rng.uniform(100, 5000)
        self.add(t, False, 0, "SA", OPTS_SYN); t += rng.uniform(50, 800)
        self.add(t, True, 0, "A"); return t

    def teardown(self, t):
        self.add(t, True, 0, "FA"); t += rng.uniform(50, 2000)
        self.add(t, False, 0, "FA"); t += rng.uniform(50, 800)
        self.add(t, True, 0, "A"); return t


def gen(family, i):
    sp = 20000 + i
    if family == "DoS-HTTP":
        f = Flow("tcp", sp, 80); t = f.handshake(0.0) + rng.uniform(10, 300)
        for _ in range(rng.integers(1, 4)):
            f.add(t, True, rng.integers(60, 400), "PA"); t += rng.uniform(200, 3000)
            f.add(t, False, rng.integers(200, 1448), "PA"); t += rng.uniform(20, 400)
            f.add(t, True, 0, "A"); t += rng.uniform(5, 200)
        if rng.random() < 0.6:
            f.teardown(t)
    elif family == "SYN-flood":
        f = Flow("tcp", sp, 80); f.add(0.0, True, 0, "S", OPTS_SYN)
        if rng.random() < 0.5:
            f.add(rng.uniform(50, 3000), False, 0, "RA", [])
    elif family == "UDP-flood":
        f = Flow("udp", sp, int(rng.choice([53, 123, 1900, 5683]))); n = rng.integers(1, 40); size = rng.integers(0, 1400)
        t = 0.0
        for _ in range(n):
            f.add(t, True, size); t += rng.uniform(20, 2000)
    elif family == "DNS":
        f = Flow("udp", sp, 53); f.add(0.0, True, rng.integers(28, 60))
        if rng.random() < 0.7:
            f.add(rng.uniform(300, 30000), False, rng.integers(60, 500))
    elif family == "Slowloris":
        f = Flow("tcp", sp, 80); t = f.handshake(0.0) + rng.uniform(100, 2000)
        f.add(t, True, rng.integers(150, 300), "PA"); t += rng.uniform(100, 3000); f.add(t, False, 0, "A")
        for _ in range(rng.integers(2, 8)):
            t += rng.uniform(4e6, 15e6); f.add(t, True, rng.integers(5, 25), "PA"); t += rng.uniform(100, 3000); f.add(t, False, 0, "A")
    elif family == "Port-scan":
        f = Flow("tcp", sp, int(rng.integers(1, 1024))); f.add(0.0, True, 0, "S", OPTS_SYN)
        if rng.random() < 0.7:
            f.add(rng.uniform(50, 2000), False, 0, "RA", [])
        else:
            t = rng.uniform(50, 2000); f.add(t, False, 0, "SA", OPTS_SYN); f.add(t + rng.uniform(20, 300), True, 0, "R", [])
    elif family == "Brute-force":
        f = Flow("tcp", sp, 22); t = f.handshake(0.0) + rng.uniform(1e3, 2e4)
        f.add(t, False, rng.integers(20, 45), "PA"); t += rng.uniform(1e3, 1e4)
        for _ in range(rng.integers(2, 8)):
            f.add(t, True, rng.integers(20, 100), "PA"); t += rng.uniform(5e4, 5e5)
            f.add(t, False, rng.integers(20, 100), "PA"); t += rng.uniform(100, 2000)
            f.add(t, True, 0, "A"); t += rng.uniform(1e3, 1e4)
        f.teardown(t)
    return f


FAMILY_OF = {"DoS-HTTP": "DoS", "SYN-flood": "DoS", "UDP-flood": "DoS", "DNS": "DoS",
             "Slowloris": "Slowloris", "Port-scan": "Port Scan", "Brute-force": "Dictionary Attack"}


def mutate(f, pad, k, alpha, S, extra=(), realisation="v2"):
    """Apply the knobs to the packets. v2: pad data-bearing forward packets; v1: pad every
    forward packet. Dummies: back-to-back after the first packet, ACK (+extra) flags, bad
    checksum (insertion packets the victim discards)."""
    g = Flow(f.proto, f.sport, f.dport)
    t0 = f.pk[0]["t"]
    fmax = max([r["pay"] for r in f.pk if r["fwd"]] + [0])
    pad = int(min(pad, max(0, 1460 - fmax)))
    for r in f.pk:
        pay = r["pay"]
        if r["fwd"] and (pay > 0 or realisation == "v1"):
            pay += pad
        t = t0 + (r["t"] - t0) * alpha
        opts = [o for o in (r["p"][TCP].options if TCP in r["p"] else [])] if f.proto == "tcp" else None
        g.add(t, r["fwd"], pay, r["flags"], opts)
    d = float(np.ceil(1 + 0.008 * S))
    fl = "A" + "".join({"psh": "P", "urg": "U", "ece": "E", "cwr": "C"}[e] for e in extra)
    for j in range(1, int(k) + 1):
        g.add(t0 + j * d, True, S, fl if f.proto == "tcp" else None, [], bad_csum=True)  # option-less header
    g.pk.sort(key=lambda r: r["t"])
    return g


def write(flows, path):
    pk = []
    for f in flows:
        for r in f.pk:
            p = r["p"].copy(); p.time = T0 + r["t"] / 1e6; pk.append(p)
    pk.sort(key=lambda p: p.time)
    wrpcap(path, pk)


def extract_pcap(path, profile):
    fl, keys = read_flows(path)
    return {k[1]: extract(f, profile) for f, k in zip(fl, keys)}  # keyed by attacker port


# ------------------------------------------------------------------ cicflowmeter cross-check
def port_extract(path):
    from cicflowmeter.flow_session import FlowSession
    tmp = tempfile.NamedTemporaryFile(suffix=".csv", delete=False).name
    s = FlowSession(output_mode="csv", output=tmp)
    for p in rdpcap(path):
        s.process(p)
    s.flush_flows()
    df = pd.read_csv(tmp); os.unlink(tmp)
    df["key"] = np.where(df.src_ip == ATT, df.src_port, df.dst_port)
    return df.set_index("key")


def main():
    fams = list(FAMILY_OF)
    N = int(os.environ.get("NFLOW", 150))
    flows = {fam: [gen(fam, i + 1000 * j) for i in range(N)] for j, fam in enumerate(fams)}
    pdir = os.path.join(OUT, "pcaps"); os.makedirs(pdir, exist_ok=True)
    draws = []
    for fam in fams:
        L = mu.limits([FAMILY_OF[fam]] * N, "high")
        write(flows[fam], os.path.join(pdir, f"{fam}_orig.pcap"))
        for dr in range(3):
            u = rng.random((N, 3))
            pad = np.floor(u[:, 0] * L[:, 0]); k = np.floor(u[:, 1] * (L[:, 1] + 1)).clip(max=L[:, 1])
            al = 1 + u[:, 2] * (L[:, 2] - 1); S = rng.choice([0.0, 40.0, 400.0], N)
            ex = [tuple(e for e in mu.EXTRA_FLAGS if rng.random() < 0.5) if dr == 2 else () for _ in range(N)]
            for real in ("v1", "v2"):
                if real == "v1" and dr == 2:
                    continue  # v1 has no flag model
                mf = [mutate(f, pad[i], k[i], al[i], S[i], ex[i], real) for i, f in enumerate(flows[fam])]
                write(mf, os.path.join(pdir, f"{fam}_d{dr}_{real}.pcap"))
            draws.append(dict(fam=fam, dr=dr, pad=pad, k=k, al=al, S=S, ex=ex))
        print("pcaps written:", fam, flush=True)

    report = {"n_flows_per_family": N, "families": fams, "draws_per_flow": 3}
    # ---- independent extractor cross-check on the original traces
    xc = []
    for fam in fams:
        ref = extract_pcap(os.path.join(pdir, f"{fam}_orig.pcap"), "count")
        prt = port_extract(os.path.join(pdir, f"{fam}_orig.pcap"))
        # the port reports seconds and, like the datasets' extractor, counts the first packet twice
        # (tot_fwd_pkts = n+1, an extra zero inter-arrival time) - compared after undoing both
        pairs = {"fwd_pkts": "tot_fwd_pkts", "bwd_pkts": "tot_bwd_pkts", "flow_duration": "flow_duration",
                 "flow_iat_max": "flow_iat_max", "fwd_iat_tot": "fwd_iat_tot", "fwd_iat_max": "fwd_iat_max",
                 "bwd_iat_tot": "bwd_iat_tot", "bwd_iat_max": "bwd_iat_max", "fwd_act_data_pkts": "fwd_act_data_pkts"}
        for key, o in ref.items():
            if key not in prt.index:
                continue
            row = prt.loc[key]
            if isinstance(row, pd.DataFrame):
                continue  # port split the flow
            for a, b in pairs.items():
                v = float(row[b])
                if a == "fwd_pkts":
                    v -= 1
                if a == "flow_duration" or "iat" in a:
                    v *= 1e6
                xc.append(dict(fam=fam, feat=a, ref=o[a], port=v))
    xc = pd.DataFrame(xc)
    xc["ok"] = np.isclose(xc.ref, xc.port, rtol=1e-3, atol=2.0)
    report["cicflowmeter_crosscheck"] = {"pairs": int(len(xc)), "agreement": float(xc.ok.mean()),
                                         "by_feature": xc.groupby("feat").ok.mean().round(4).to_dict()}
    print("cross-check agreement", xc.ok.mean(), flush=True)

    # ---- mutation-model fidelity, under both extractor profiles
    rows = []
    PROFS = [("aseados", "first"), ("aci", "count"), ("diad", "count_gap"), ("ids2018", "first_fwd")]
    if os.environ.get("ONLY_PROFILE"):
        PROFS = [p for p in PROFS if p[0] == os.environ["ONLY_PROFILE"]]
    for prof_ds, prof in PROFS:
        mu.configure(prof_ds)
        F = load_json(os.path.join(RESULTS, f"cleaning_audit_{prof_ds}.json"))["final_features"]
        cons_orig = []
        for d in draws:
            fam = d["fam"]
            x0d = extract_pcap(os.path.join(pdir, f"{fam}_orig.pcap"), prof)
            keys = sorted(x0d)
            X0 = np.array([[x0d[k].get(c, 0.0) for c in F] for k in keys])
            if d["dr"] == 0:
                cons_orig.append(mu.extractor_consistency(X0, F, prof_ds)[0]["consistent_rate"])
            for real in ("v1", "v2"):
                if real == "v1" and d["dr"] == 2:
                    continue
                x1d = extract_pcap(os.path.join(pdir, f"{fam}_d{d['dr']}_{real}.pcap"), prof)
                X1 = np.array([[x1d[k].get(c, 0.0) for c in F] for k in keys])
                M = mu.Mutator(F, version=mu.v2_version() if real == "v2" else real)
                T = lambda a: torch.tensor(a, dtype=torch.float64)
                fl = None
                if real == "v2" and d["dr"] == 2:
                    fl = {e: T([float(e in x) for x in d["ex"]]) for e in mu.EXTRA_FLAGS}
                kw = dict(dummy_size=T(d["S"]))
                if real == "v2":
                    kw["dummy_flags"] = fl
                Xh = M.apply(T(X0), T(d["pad"]), T(d["k"]), T(d["al"]), **kw).numpy()
                err = np.abs(Xh - X1) / np.maximum(np.abs(X1), 1.0)
                cons = mu.extractor_consistency(Xh, F, prof_ds)[1]
                for i in range(len(keys)):
                    rows.append(dict(profile=prof_ds, model=real, fam=fam, draw=d["dr"], k=d["k"][i], flags=len(d["ex"][i]),
                                     consistent=bool(cons[i]), **{f"e_{c}": err[i, j] for j, c in enumerate(F)}))
        report[f"extractor_identities_on_synthetic_{prof_ds}"] = float(np.mean(cons_orig))
    df = pd.DataFrame(rows)
    df.to_parquet(os.path.join(OUT, "fidelity_rows.parquet"))
    summ = {}
    for (p, m), g in df.groupby(["profile", "model"]):
        ecols = [c for c in g.columns if c.startswith("e_") and g[c].notna().all()]
        E = g[ecols].to_numpy()
        per = {c[2:]: {"within_1pct": float((g[c] <= 0.01).mean()), "within_5pct": float((g[c] <= 0.05).mean()),
                       "median_rel_err": float(g[c].median())} for c in ecols}
        summ[f"{p}/{m}"] = {"flows": int(len(g)), "all_features_within_1pct": float((E <= 0.01).all(1).mean()),
                            "all_features_within_5pct": float((E <= 0.05).all(1).mean()),
                            "feature_cells_within_1pct": float((E <= 0.01).mean()),
                            "extractor_identities_satisfied": float(g.consistent.mean()),
                            "by_family_all_within_1pct": g.assign(ok=(E <= 0.01).all(1)).groupby("fam").ok.mean().round(4).to_dict(),
                            "worst_features": dict(sorted(((k, v["within_1pct"]) for k, v in per.items()), key=lambda kv: kv[1])[:8]),
                            "per_feature": per}
    report["fidelity"] = summ
    save_json(report, os.path.join(OUT, "fidelity_report.json"))
    for k, v in summ.items():
        print(k, "flows", v["flows"], "all<=1%", round(v["all_features_within_1pct"], 4), "all<=5%", round(v["all_features_within_5pct"], 4),
              "cells<=1%", round(v["feature_cells_within_1pct"], 4), "identities", round(v["extractor_identities_satisfied"], 4))
        print("   worst:", v["worst_features"])


if __name__ == "__main__":
    main()
