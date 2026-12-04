"""Readiness tests for the v4 semantic predicates (no study data: the witness traffic is also used as 'real' data).
  python3 -m eim.v4.test_semantic   -> eim/v4/out/test_semantic.json"""
import os, sys, json
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim.v4 import semantic as S

def check():
    from eim.lab import features
    pk = S.witness_packets(seed=777, n=3000)
    T = []
    def case(name, setting, switch, target, line, want):
        import pandas as pd
        df = pd.DataFrame([features(p, **setting) for p in pk]); F = list(df.columns); H = df.to_numpy(float)
        rel = S.parse([line], F)[0]
        got = rel is not None and S.expresses(rel, target, F, switch, setting[switch], setting, H)
        T.append(dict(case=name, line=line, expected=want, got=bool(got), ok=bool(got) == want))
    c = dict(ddof=1, dup="yes", subflow="total", flags="first"); p = dict(ddof=0, dup="no", subflow="floor", flags="count")
    case("sample std, max-min form", c, "ddof", "fwd_len_std", "fwd_len_std == 0.707107*(fwd_len_max - fwd_len_min)", True)
    case("sample std, max-mean form (v3 ASEADOS s2 miss)", c, "ddof", "fwd_len_std", "fwd_len_std == 1.41421*(fwd_len_max - fwd_len_mean)", True)
    case("sample std, seg_avg copy of mean", c, "ddof", "bwd_len_std", "bwd_len_std == 1.41421*(bwd_seg_avg - bwd_len_min)", True)
    case("population coefficient under ddof=1 rejected", c, "ddof", "fwd_len_std", "fwd_len_std == 0.5*(fwd_len_max - fwd_len_min)", False)
    case("population std under ddof=0 accepted", p, "ddof", "bwd_len_std", "bwd_len_std == 0.5*(bwd_len_max - bwd_len_min)", True)
    case("coincidental form (flag count) rejected", c, "ddof", "fwd_len_std", "fwd_len_std == 0.707107*(fwd_len_max - fin_cnt)", False)
    case("rule without the target rejected", c, "ddof", "fwd_len_std", "fwd_len_max == fwd_bytes - fwd_len_min", False)
    case("wrong direction rejected", c, "ddof", "fwd_len_std", "fwd_len_std == 0.707107*(bwd_len_max - bwd_len_min)", False)
    case("dup=yes form accepted", c, "dup", "pkt_len_mean", "pkt_len_mean == pkt_size_avg*(fwd_pkts+bwd_pkts)/(fwd_pkts+bwd_pkts+1)", True)
    case("dup=yes: copy rejected", c, "dup", "pkt_len_mean", "pkt_len_mean == pkt_size_avg", False)
    case("dup=no: copy accepted", p, "dup", "pkt_len_mean", "pkt_len_mean == pkt_size_avg", True)
    case("subflow total: copy accepted", c, "subflow", "subflow_fwd_byts", "subflow_fwd_byts == fwd_bytes", True)
    case("subflow total: floor form rejected", c, "subflow", "subflow_fwd_byts", "subflow_fwd_byts == floor(fwd_bytes/(fwd_pkts+bwd_pkts))", False)
    case("subflow floor: floor form accepted", p, "subflow", "subflow_fwd_byts", "subflow_fwd_byts == floor(fwd_bytes/(fwd_pkts+bwd_pkts))", True)
    case("subflow floor: numerator of other direction rejected", p, "subflow", "subflow_fwd_byts", "subflow_fwd_byts == floor(bwd_bytes/(fwd_pkts+bwd_pkts))", False)
    return T

if __name__ == "__main__":
    T = check(); os.makedirs(os.path.join(ROOT, "eim", "v4", "out"), exist_ok=True)
    json.dump(dict(passed=sum(t["ok"] for t in T), total=len(T), cases=T), open(os.path.join(ROOT, "eim", "v4", "out", "test_semantic.json"), "w"), indent=1)
    for t in T: print("PASS" if t["ok"] else "FAIL", t["case"], "| got", t["got"])
    print(sum(t["ok"] for t in T), "/", len(T))
