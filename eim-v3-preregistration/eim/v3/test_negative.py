"""Negative tests for the v3 DRAFT code (review of 2026-11-27). Synthetic data only.
Each test checks that something WRONG is rejected, not only that the right thing passes.
Run: python3 -m eim.v3.test_negative
"""
import os, sys, json, tempfile, shutil
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim.v3 import units as UN, freeze
from eim.v3.mine_v3 import MinerV3
from eim.v3 import reduce_v3 as RV
from eim.v3.eval_reduced_v3 import hidden_v3, lab_flags_v3

RES = {}
def check(name, cond): RES[name] = bool(cond); print("PASS" if cond else "FAIL", name)


def toy_miner(F, N=600, seed=1):
    g = np.random.default_rng(seed)
    D = np.column_stack([g.integers(1, 50, N).astype(float) for _ in F])
    return MinerV3(F, D, UN.unit_map("aci", F)), D


# 1-3. units: floor and bin
F = ["subflow_fwd_byts", "fwd_bytes", "fwd_pkts", "bwd_pkts", "flow_duration", "syn_cnt"]
M, _ = toy_miner(F); U = UN.unit_map("aci", F)
tpair = next(t for t in range(len(M.terms)) if M.terms[t][0] == (2, 3) and M.toff[t] == 0)
tbytes = next(t for t in range(len(M.terms)) if M.terms[t][0] == (1,) and M.toff[t] == 0)
check("floor: bytes = floor(bytes / count) accepted (ACI H3 form)", UN.check(("floor", 0, 1, tpair, 0), M, U) is True)
F_t = F + ["flow_iat_mean", "fwd_pkts_ratio"]
Mt, _ = toy_miner(F_t); Ut = UN.unit_map("aci", F_t); Ut["fwd_pkts_ratio"] = (UN.ONE, False)   # a dimensionless, non-integer stand-in
tpair_t = next(t for t in range(len(Mt.terms)) if Mt.terms[t][0] == (2, 3) and Mt.toff[t] == 0)
tbyt_t = next(t for t in range(len(Mt.terms)) if Mt.terms[t][0] == (1,) and Mt.toff[t] == 0)
check("floor: time = floor(time / count) accepted", UN.check(("floor", 6, 4, tpair_t, 0), Mt, Ut) is True)
check("floor: dimensionless = floor(bytes / bytes) accepted", UN.check(("floor", 7, 0, tbyt_t, 0), Mt, Ut) is True)
check("floor: bytes = floor(bytes / bytes) rejected", UN.check(("floor", 0, 1, tbyt_t, 0), Mt, Ut) is False)
check("floor: bytes = floor(time / count) rejected", UN.check(("floor", 0, 4, tpair, 0), M, U) is False)
check("floor: offset on a bytes divisor rejected", UN.check(("floor", 0, 4, tbytes, 1), M, U) is False)
check("bin: duration in {0,1} rejected", UN.check(("bin", 4), M, U) is False)
check("bin: syn_cnt in {0,1} accepted", UN.check(("bin", 5), M, U) is True)
check("sum of time and count rejected", UN.check(("sum", 4, 4, 2), M, U) is False)

# 4. domain guard
check("guard: negative divisor rejected", not RV.guard_ok(np.full(1000, -5.0)))
check("guard: all-zero divisor rejected", not RV.guard_ok(np.zeros(1000)))
check("guard: integer divisor with 10% zeros rejected", not RV.guard_ok(np.r_[np.zeros(100), np.ones(900) * 3]))
check("guard: positive float divisor accepted", RV.guard_ok(np.random.default_rng(0).uniform(1, 9, 1000)))
check("guard: non-positive median rejected", not RV.guard_ok(np.r_[-np.ones(600), np.ones(400)] * 0.5))

# 5. non-transitive approximate copies: A~B, B~C, not A~C
g = np.random.default_rng(3); N = 20000
A = g.uniform(1, 100, N); B = A.copy(); C = A.copy()
s1 = g.choice(N, 16, replace=False); B[s1] += 50                # B differs from A on 0.08%
rest = np.setdiff1d(np.arange(N), s1); s2 = g.choice(rest, 16, replace=False)
C[s1] += 50; C[s2] += 50                                         # C differs from B on s2 (0.08%), from A on s1+s2 (0.16%)
X = np.column_stack([A, B, C]); half = N // 2
rep = RV.copy_classes(["a", "b", "c"], X[:half], X[half:])
check("copies: A and B merged (A~B)", rep[0] == rep[1])
check("copies: C not merged through B (B~C, A not~C)", rep[1] != rep[2] and rep[0] != rep[2])
# a = 1000, b = 1001.0005: |a-b| = 1.0005; eim.mine.close(a, b) scales by |b| (1.001, True) but close(b, a) by |a|
# (1.0, False), so the old matching depended on column order. The symmetric rule uses max(|a|, |b|): True both ways.
a_ = np.full(4000, 1000.0); b_ = np.full(4000, 1001.0005)
from eim.mine import close as close_b
check("copies: matching is symmetric (order of columns does not matter)",
      RV.copy_classes(["a", "b"], np.c_[a_, b_][:2000], np.c_[a_, b_][2000:]) == [0, 0]
      and RV.copy_classes(["b", "a"], np.c_[b_, a_][:2000], np.c_[b_, a_][2000:]) == [0, 0]
      and bool(close_b(a_, b_).all()) != bool(close_b(b_, a_).all()))
# units: equal values, different known dimensions -> no copy; unknown unit -> copy allowed but flagged
v_ = np.random.default_rng(9).uniform(1, 100, 4000)
Uc = {"flow_duration": ((1, 0), False), "fwd_bytes": ((0, 1), False), "mystery": (None, False)}
check("copies: equal values with different known units (time vs bytes) not merged",
      RV.copy_classes(["flow_duration", "fwd_bytes"], np.c_[v_, v_][:2000], np.c_[v_, v_][2000:], Uc) == [0, 1])
fl_ = {}
check("copies: unknown unit may merge but the class is flagged unit-unchecked",
      RV.copy_classes(["fwd_bytes", "mystery"], np.c_[v_, v_][:2000], np.c_[v_, v_][2000:], Uc, fl_) == [0, 0]
      and fl_ == {"fwd_bytes": ["unit-unchecked"]})

# 6-7. inequality perturbation (n-1 vs n-2 vs n) and excl rewrite, through reduce_v3 itself
g = np.random.default_rng(5); N = 6000
fwd = g.integers(2, 30, N); bwd = g.integers(1, 30, N); n = fwd + bwd
ack = n - 2 - g.binomial(2, 0.5, N)                              # tight at n-2, never above
syn = (g.random(N) < 0.5).astype(int); fin = np.where(syn == 1, 0, (g.random(N) < 0.5).astype(int))
F2 = ["fwd_pkts", "bwd_pkts", "ack_cnt", "syn_cnt", "fin_cnt", "flow_duration"]
dur = g.uniform(1e3, 1e6, N)
X2 = np.column_stack([fwd, bwd, ack, syn, fin, dur]).astype(float)
disc, hold = X2[:N // 2], X2[N // 2:]
M2 = MinerV3(F2, disc, UN.unit_map("aci", F2))
def term_of(idx, off): return next(t for t in range(len(M2.terms)) if M2.terms[t][0] == idx and M2.toff[t] == off)
inv = [dict(kind="inequality", relation=f"le k={k}", spec=["le", 2, term_of((0, 1), k)], c=1.0, disc_rate=1.0, support=N // 2) for k in (0, -1, -2)]
res = RV.reduce_v3("aci", F2, disc, hold, M2, inv, np.random.default_rng(0))
kept = [r["relation"] for r in res["order_rules"]]
check("inequality: only the tightest offset kept (n-2), n-1 and n dropped", kept == ["ack_cnt ≤ fwd_pkts+bwd_pkts-2"])
s_t = RV.rewrite(["excl", 3, 4], [0, 1, 2, 3, 3, 5], M2, {})   # pretend fin_cnt is a copy of syn_cnt
check("excl: exclusion between a feature and its own copy dropped", s_t[0] is None)

# 8. v3 predicates: n-1 bound counts for H4 / flags=count, v2 evaluator would have missed it
R = dict(global_basis=[], conditional_basis=[], derived=[], copies=[], order_rules=[dict(relation="ack_cnt ≤ fwd_pkts+bwd_pkts-1")])
check("V1 predicate: ack_cnt <= n-1 satisfies ACI H4", hidden_v3("aci", R)["H4 per-packet flag counts"])
check("V2 predicate: ack_cnt <= n-1 satisfies flags=count", lab_flags_v3(R, "count"))
def H(ds, eqs=(), copies=(), disc=None):
    return hidden_v3(ds, dict(global_basis=[dict(relation=e) for e in eqs], conditional_basis=[], derived=[],
                              copies=[list(c) for c in copies], order_rules=[]), disc)
check("V1 H1: mixed direction (fwd_pkts with bwd_len_*) rejected",
      not H("aci", ["if fwd_pkts = 2: bwd_len_std = 0.7071068·(bwd_len_max − bwd_len_min)"])["H1 sample std (ddof=1)"])
check("V1 H1: same direction accepted",
      H("aci", ["if bwd_pkts = 2: bwd_len_std = 0.7071068·(bwd_len_max − bwd_len_min)"])["H1 sample std (ddof=1)"])
check("V1 H3 ACI: subflow_fwd_byts = floor(bwd_bytes / n) rejected (wrong numerator)",
      not H("aci", ["subflow_fwd_byts = floor(bwd_bytes / (fwd_pkts+bwd_pkts+0))"], disc={"subflow_fwd_byts"})["H3 subflow = floor(x / n)"])
GOOD3 = ["subflow_fwd_byts = floor(fwd_bytes / (fwd_pkts+bwd_pkts+0))", "subflow_bwd_byts = floor(bwd_bytes / (fwd_pkts+bwd_pkts+0))"]
check("V1 H3 ACI: one of two discoverable instances is not enough", not H("aci", GOOD3[:1], disc={"subflow_fwd_byts", "subflow_bwd_byts"})["H3 subflow = floor(x / n)"])
check("V1 H3 ACI: all discoverable instances, matched numerators, accepted",
      H("aci", GOOD3, disc={"subflow_fwd_byts", "subflow_bwd_byts"})["H3 subflow = floor(x / n)"])
PAIRS = [{"subflow_fwd_pkts", "fwd_pkts"}, {"subflow_fwd_byts", "fwd_bytes"}, {"subflow_bwd_pkts", "bwd_pkts"}, {"subflow_bwd_byts", "bwd_bytes"}]
check("V1 H3 ASEADOS: one copy pair is not enough", not H("aseados", copies=PAIRS[:1])["H3 subflow = copy of totals"])
check("V1 H3 ASEADOS: all four pairs accepted", H("aseados", copies=PAIRS)["H3 subflow = copy of totals"])
from eim.v3.lab_v3 import recovered_v3, v3_precision
LV = dict(ddof=1, dup="no", subflow="floor", flags="count")
LR = lambda eqs, copies=(), order=(), disc=None: dict(global_basis=[dict(relation=e) for e in eqs], conditional_basis=[], derived=[],
                                                      copies=[list(c) for c in copies], order_rules=[dict(relation=o) for o in order],
                                                      **({} if disc is None else dict(discoverable=disc)))
check("V2 lab: ddof with mixed direction rejected",
      not recovered_v3(LR(["if fwd_pkts = 2: bwd_len_std = 0.7071068·(bwd_len_max − bwd_len_min)"]), LV)["ddof=1"])
check("V2 lab: ddof coefficient 0.5 does not count as ddof=1",
      not recovered_v3(LR(["if fwd_pkts = 2: fwd_len_std = 0.5·(fwd_len_max − fwd_len_min)"]), LV)["ddof=1"])
check("V2 lab: subflow=floor with a wrong numerator rejected",
      not recovered_v3(LR(["subflow_fwd_byts = floor(bwd_bytes / (fwd_pkts+bwd_pkts+0))"], disc=["subflow_fwd_byts"]), LV)["subflow=floor"])
check("V2 lab: subflow=total needs all four copy pairs",
      not recovered_v3(LR([], copies=PAIRS[:3]), dict(LV, subflow="total"))["subflow=total"]
      and recovered_v3(LR([], copies=PAIRS), dict(LV, subflow="total"))["subflow=total"])
check("V3: an empty global basis does not pass", not v3_precision(dict(global_basis=[]))["pass_"])
check("V3: 9 of 10 rules holding passes, 8 of 10 does not",
      v3_precision(dict(global_basis=[dict(v3_rate_holds=i < 9) for i in range(10)]))["pass_"]
      and not v3_precision(dict(global_basis=[dict(v3_rate_holds=i < 8) for i in range(10)]))["pass_"])
R2 = dict(R, order_rules=[dict(relation="ack_cnt ≤ fwd_pkts+bwd_pkts+1")])
check("V2 predicate: a looser bound n+1 does NOT satisfy flags=count", not lab_flags_v3(R2, "count"))

# 9. freeze gate: missing, empty, incomplete and tampered manifests refuse; a correct one passes
tmp = tempfile.mkdtemp()
try:
    for p in freeze.frozen_files() + [p for ps in freeze.DATA.values() for p in ps]:
        os.makedirs(os.path.dirname(os.path.join(tmp, p)), exist_ok=True)
        open(os.path.join(tmp, p), "w").write(f"content of {p}\n")
    def refuses(ds=()):
        try: freeze.verify(tmp, ds); return False
        except SystemExit: return True
    check("gate: no manifest refuses", refuses())
    open(os.path.join(tmp, freeze.MANIFEST), "w").write("")
    check("gate: empty manifest refuses", refuses())
    json.dump(dict(created_utc="x", files={}), open(os.path.join(tmp, freeze.MANIFEST), "w"))
    check("gate: manifest with no files refuses", refuses())
    man = freeze.make(tmp); man["files"].pop("eim/v3/reduce_v3.py")
    json.dump(man, open(os.path.join(tmp, freeze.MANIFEST), "w"))
    check("gate: incomplete manifest refuses", refuses())
    freeze.make(tmp); open(os.path.join(tmp, "eim/v3/reduce_v3.py"), "a").write("# edited after freeze\n")
    check("gate: file changed after freeze refuses", refuses())
    freeze.make(tmp)
    check("gate: complete, matching manifest passes", not refuses())
    check("gate: matching manifest passes for a frozen dataset", not refuses(["aci"]))
    check("gate: dataset absent from the manifest refuses", refuses(["not_a_dataset"]))
    open(os.path.join(tmp, freeze.DATA["unsw"][0]), "a").write("one more row\n")
    check("gate: data file changed after freeze refuses", refuses(["unsw"]))
    check("gate: code-only check still passes (data checked per dataset)", not refuses())
    check("gate: manifest records the software environment", "numpy" in json.load(open(os.path.join(tmp, freeze.MANIFEST))).get("environment", {}))
    os.remove(os.path.join(tmp, freeze.DATA["aci"][0]))
    try: freeze.make(tmp); ok = False
    except SystemExit: ok = True
    check("gate: freeze refuses when a study data file is missing", ok)
finally:
    shutil.rmtree(tmp)

# dependency scope of the manifest
from eim.v3.deps import closure
fz = freeze.frozen_files()
check("manifest scope: lab traffic dependencies included (validate_mutator -> src/mutation.py, lab -> eim/reduce.py)",
      all(p in fz for p in ("pcap_val/validate_mutator.py", "src/mutation.py", "eim/reduce.py", "src/__init__.py", "pcap_val/__init__.py")))
tmp = tempfile.mkdtemp()
try:
    for d in ("eim/v3", "src"): os.makedirs(os.path.join(tmp, d), exist_ok=True)
    open(os.path.join(tmp, "src/__init__.py"), "w").write("")
    open(os.path.join(tmp, "src/helper.py"), "w").write("X = 1\n")
    open(os.path.join(tmp, "src/lazy.py"), "w").write("from .helper import X\n")
    open(os.path.join(tmp, "eim/v3/entry.py"), "w").write("import numpy\ndef f():\n    from src import lazy\n")
    got, ext = closure(tmp, ["eim/v3/entry.py"])
    check("manifest scope: a lazy import inside a function and its relative import are found",
          {"src/lazy.py", "src/helper.py", "src/__init__.py"} <= set(got) and "numpy" in ext)
finally:
    shutil.rmtree(tmp)

# not-assessable policy (V1 H3 and V2 subflow=floor)
from eim.v3.eval_reduced_v3 import summarize
check("V1 H3 ACI: no discoverable instance -> None (not assessable), not pass", H("aci", [], disc=set())["H3 subflow = floor(x / n)"] is None)
check("V1 H3 ACI: one discoverable instance recovered -> True", H("aci", GOOD3[:1], disc={"subflow_fwd_byts"})["H3 subflow = floor(x / n)"] is True)
det_ = {}; hidden_v3("aci", dict(global_basis=[dict(relation=GOOD3[0])], conditional_basis=[], derived=[], copies=[], order_rules=[]),
                     {"subflow_fwd_byts", "subflow_bwd_byts"}, det_)
check("V1 H3 ACI: detail reports recovered / discoverable / not discoverable",
      det_ == dict(recovered=["subflow_fwd_byts"], discoverable=["subflow_fwd_byts", "subflow_bwd_byts"], not_discoverable=["subflow_fwd_pkts"]))
check("summary: a not-assessable rule blocks a pass", summarize({"a": True, "b": None})["status"] == "not passed (not assessable)"
      and summarize({"a": True, "b": False, "c": None})["status"] == "not passed" and summarize({"a": True})["status"] == "passed")
check("V2 lab: subflow=floor with no discoverable instance -> None", recovered_v3(LR([], disc=[]), LV)["subflow=floor"] is None)

# CSE-CIC-IDS2018 loader (header names of CICFlowMeter 2018 FlowFeature.java) and V9 predicates
from eim import mine as MN
from eim.v3.eval_reduced_v3 import cse_direct, cse_truth, FLAG_COLS
HDR = ("Flow ID,Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Flow Duration,Tot Fwd Pkts,Tot Bwd Pkts,TotLen Fwd Pkts,"
       "TotLen Bwd Pkts,Fwd Pkt Len Max,Fwd Pkt Len Min,Fwd Pkt Len Mean,Fwd Pkt Len Std,Fwd PSH Flags,Fwd Header Len,"
       "FIN Flag Cnt,SYN Flag Cnt,CWE Flag Count,Pkt Size Avg,Subflow Fwd Pkts,Init Fwd Win Byts,Fwd Act Data Pkts,Fwd Seg Size Min,Label")
tmp = tempfile.mkdtemp()
try:
    pth = os.path.join(tmp, "cse.csv")
    open(pth, "w").write(HDR + "\n" + "a,1.1.1.1,1,2.2.2.2,80,6,14/02/2018 08:31:01,100,2,1,10,5,6,4,5,1.4142,1,40,0,1,0,7.5,2,8192,1,20,Benign\n"
                         + HDR + "\n" + "b,1.1.1.1,1,2.2.2.2,80,6,14/02/2018 08:31:02,Infinity,3,0,9,0,3,3,3,0,0,60,1,0,0,3,3,-1,2,20,Benign\n")
    d_ = MN._read_cse(pth)
    want = {"flow_duration", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes", "fwd_len_max", "fwd_psh", "fwd_hdr_len", "fin_cnt",
            "syn_cnt", "cwr_cnt", "pkt_size_avg", "subflow_fwd_pkts", "init_fwd_win", "fwd_act_data_pkts", "fwd_seg_min"}
    check("cse loader: 2018 header names mapped to canonical names; ids, timestamp and label dropped",
          want <= set(d_.columns) and not {"src_ip", "dst_port", "timestamp", "label", "flow_id", "protocol"} & set(d_.columns))
    check("cse loader: repeated header line and 'Infinity' coerced (row dropped later as non-finite)",
          len(d_) == 3 and d_["fwd_pkts"].isna().sum() == 1 and np.isinf(d_["flow_duration"]).sum() == 1)
finally:
    shutil.rmtree(tmp)
g = np.random.default_rng(11); N = 4000
fp = g.integers(1, 5, N).astype(float); bp = g.integers(0, 20, N).astype(float); n_ = fp + bp
mx = g.uniform(10, 100, N); mn = mx - g.uniform(0, 10, N); sd = (mx - mn) / np.sqrt(2)
mean_ = g.uniform(10, 100, N); avg = mean_ * (n_ + 1) / n_
act = np.maximum(fp - 1 - g.binomial(1, 0.3, N), 0)
psh = (g.random(N) < 0.4).astype(float); syn = psh.copy(); fin = (g.random(N) < 0.1).astype(float)
Fc = ["fwd_pkts", "bwd_pkts", "fwd_len_std", "fwd_len_max", "fwd_len_min", "pkt_size_avg", "pkt_len_mean", "fwd_act_data_pkts", "fwd_psh", "fin_cnt", "syn_cnt"]
Xc = np.column_stack([fp, bp, sd, mx, mn, avg, mean_, act, psh, fin, syn])
dr = cse_direct(Fc, Xc)
check("V9 direct tests confirm planted G1, G2, G4, G4b, G5", all(dr.get(k) for k in ("G1", "G2", "G4", "G4b", "G5")))
Xbad = Xc.copy(); Xbad[:, 10] = (g.random(N) < 0.4)       # syn no longer a copy of fwd_psh
check("V9 direct test: G4b not confirmed when no flag column equals Fwd PSH", cse_direct(Fc, Xbad).get("G4b") is False)
Xbad = Xc.copy(); Xbad[:, 7] = fp                        # act_data = fwd_pkts: violates the n-1 bound
check("V9 direct test: G5 not confirmed when act_data reaches fwd_pkts", cse_direct(Fc, Xbad).get("G5") is False)
RV9 = dict(global_basis=[], conditional_basis=[], derived=[], copies=[["fwd_psh", "syn_cnt"]],
           order_rules=[dict(relation="fwd_act_data_pkts ≤ fwd_pkts-1"), dict(relation="fwd_psh ∈ {0, 1}"), dict(relation="fin_cnt ∈ {0, 1}")],
           discoverable_binary=["fin_cnt", "syn_cnt"])
H9 = cse_truth(RV9, dict(G4=True, G4b=True, G5=True))
check("V9: G4 via the copy class, G4b and G5 recovered; unconfirmed G1-G3 not assessable",
      H9["G4 first-packet flag columns binary"] is True and H9["G4b Fwd PSH Flags = exactly one flag-count column"] is True
      and H9["G5 fwd_act_data_pkts <= fwd_pkts - 1"] is True and H9["G1 sample std (ddof=1)"] is None and H9["G3 subflow = copy of totals"] is None)
H9b = cse_truth(dict(RV9, copies=[["fwd_psh", "syn_cnt", "fin_cnt"]], order_rules=[dict(relation="fwd_act_data_pkts ≤ fwd_pkts")]), dict(G4b=True, G5=True))
check("V9: Fwd PSH copied to two flag columns, or a looser n bound, is not recovered",
      H9b["G4b Fwd PSH Flags = exactly one flag-count column"] is False and H9b["G5 fwd_act_data_pkts <= fwd_pkts - 1"] is False)
check("uwf units: Zeek fields from documentation", UN.unit_map("uwf", ["duration", "orig_ip_bytes", "orig_pkts", "local_orig"]) ==
      {"duration": (UN.T, False), "orig_ip_bytes": (UN.B, False), "orig_pkts": (UN.ONE, True), "local_orig": (UN.ONE, False)})

# baseline scorer (BASELINE_PROTOCOL_v3 section 4)
from eim.v3 import score_baselines as SB
Fs = ["fwd_pkts", "bwd_pkts", "fwd_len_std", "fwd_len_max", "fwd_len_min", "bwd_len_std", "bwd_len_max", "bwd_len_min",
      "pkt_size_avg", "pkt_len_mean", "syn_cnt"]
g = np.random.default_rng(21); N = 6000
fp = g.integers(1, 4, N).astype(float); bp = g.integers(1, 4, N).astype(float); n_ = fp + bp
fmx = g.uniform(10, 99, N); fmn = fmx - g.uniform(0, 9, N); bmx = g.uniform(10, 99, N); bmn = bmx - g.uniform(0, 9, N)
fsd = np.where(fp == 2, (fmx - fmn) / np.sqrt(2), g.uniform(0, 9, N)); bsd = g.uniform(0, 9, N)
plm = g.uniform(10, 99, N); psa = plm * (n_ + 1) / n_; syn = (g.random(N) < .3).astype(float)
Hs = np.column_stack([fp, bp, fsd, fmx, fmn, bsd, bmx, bmn, psa, plm, syn])
r1 = SB.daikon_relation("syn_cnt one of { 0.0, 1.0 }", Fs); r2 = SB.daikon_relation("pkt_size_avg == pkt_len_mean * (fwd_pkts + bwd_pkts + 1) / (fwd_pkts + bwd_pkts)", Fs)
r3 = SB.daikon_relation("fwd_len_std == 0.7071067811865476 * (fwd_len_max - fwd_len_min)", Fs)
r4 = SB.daikon_relation("bwd_len_std == 0.7071067811865476 * (fwd_len_max - fwd_len_min)", Fs)
check("scorer: Daikon one-of, equality and arithmetic forms parse; garbage does not",
      None not in (r1, r2, r3, r4) and SB.daikon_relation("size(this.arr[]) == orig(x)", Fs) is None)
rels = [(r[0], r[1], r[2], None, "") for r in (r1, r2, r3, r4)] + [None]
sc = SB.score_set("t", "aci", Fs, Hs, rels)
check("scorer: H2 recovered, H1 recovered only with same-direction variables on the D_pkts = 2 support",
      sc["recall"]["H2/G2 first packet twice"] is True and sc["recall"]["H1/G1 sample std"] is True
      and SB.score_set("t", "aci", Fs, Hs, [(r4[0], r4[1], r4[2], None, "")])["recall"]["H1/G1 sample std"] is False)
check("scorer: precision over parseable relations; one unparseable recorded", sc["unparseable"] == 1 and sc["size"] == 5
      and sc["precision"] == 0.5)   # r3 holds only on fwd_pkts = 2 rows, r4 nowhere

# ablation switch (exploratory A1): offsets removed only when requested
import subprocess
_code = ("import sys, numpy as np; sys.path.insert(0, '.'); from eim.v3 import units as UN; from eim.v3.mine_v3 import MinerV3; "
         "F = ['fwd_pkts', 'bwd_pkts', 'ack_cnt']; D = np.random.default_rng(0).integers(1, 9, (300, 3)).astype(float); "
         "print(sum(o != 0 for o in MinerV3(F, D, UN.unit_map('aci', F)).toff))")
_n = lambda abl: int(subprocess.run([sys.executable, "-c", _code], env=dict(os.environ, EIM_ABLATE=abl), capture_output=True,
                                     text=True, cwd=ROOT).stdout.strip())
check("ablation A1 removes offset terms; default keeps them", _n("A1") == 0 and _n("") > 0)

os.makedirs(os.path.join(ROOT, "eim", "v3", "out"), exist_ok=True)
json.dump(dict(results=RES, all_pass=all(RES.values())), open(os.path.join(ROOT, "eim", "v3", "out", "test_negative.json"), "w"), indent=1)
print(f"{sum(RES.values())}/{len(RES)} pass")
