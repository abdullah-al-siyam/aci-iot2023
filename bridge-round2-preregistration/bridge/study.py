"""Bridge study pipeline (protocol v1.18), shared by the step D dry-run (synthetic inputs) and the study run
(run_bridge.py, real inputs, only after the freeze). One call of run_dataset() does, in this order:
EIM mining and step C; step D; the R-overlap / R-new classification on every retained rule; the lineage and
assessability reports; the evaluation sets; the interpretability gate; scoring; and it adds every hashed part to a
PipelineHash. decide() makes the decision record over both datasets.

Names used in the code and the results (protocol v1.18, section 2, tables):
  R_C     all rules after EIM step C ("unfiltered R");      dropped  rules dropped by step D
  R_cal   calibrated and retained (primary, written R);      R_uncal  not calibrated;   R_D = R_cal + R_uncal
  R_new_cal      witnessed rules of R_cal  = "R-new" of the protocol (Claim B)
  R_overlap_cal  rules of R_cal without a witness = "R-overlap" of the protocol
  R_new_uncal    witnessed rules of R_uncal (secondary analysis only)
"""
import os, sys, copy, hashlib, types, tempfile, time
import numpy as np, torch
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from src import mutation as mu
from bridge import pipeline as PL, stats as ST, stepd as SD, synth, rules as RU
from bridge.rules import rules_from, flow_matrix

N1_SIZE = 20000
B2_MARGINS = (0.01, 0.025, 0.05, 0.10)
B13_MARGINS = (0.30, 0.50, 0.70)


# ------------------------------------------------------------------ helpers
def sub_rules(rules, ids):
    out = []
    for j, i in enumerate(ids):
        r = copy.copy(rules[i]); r.id = j; out.append(r)
    return out


def stratified_sample(y, n, seed=0):
    """N1: proportional stratified sample without replacement. Per class c (increasing class index):
    n_c = floor(n * share_c); the remaining n - sum(n_c) rows go one each to the classes with the largest fractional
    parts (ties: lower class index); rows drawn by one default_rng(seed) in class order; indices sorted.
    If the test split has <= n rows, all rows are used."""
    y = np.asarray(y)
    if len(y) <= n: return np.arange(len(y))
    cls, cnt = np.unique(y, return_counts=True); q = n * cnt / len(y); nc = np.floor(q).astype(int)
    rem = n - nc.sum(); order = sorted(range(len(cls)), key=lambda i: (-(q[i] - nc[i]), i))
    for i in order[:rem]: nc[i] += 1
    nc = np.minimum(nc, cnt); rng = np.random.default_rng(seed)
    sel = np.concatenate([rng.choice(np.where(y == c)[0], k, replace=False) for c, k in zip(cls, nc)])
    return np.sort(sel)


def attack_pool(X, y, seed=0):
    """N2 = src.run_adv.attack_pool (the E3 pool): stratified sample of malicious test flows, 1,500, seed 0."""
    from src.run_adv import attack_pool as AP
    X2, y2, _ = AP({"test": (X, y, np.arange(len(y))), "test_meta": {}}, seed=seed)
    return X2, y2


def tolerance_rules(rules, F, factor):
    """Descriptive tolerance sensitivity: the same rules re-built with the frozen scorer's tolerances (1e-3 equalities,
    1e-9 inequalities) multiplied by `factor`, from a patched copy of eim/v3/score_baselines.py (the frozen file is not
    changed)."""
    import eim.v3.score_baselines as SB0
    src = open(SB0.__file__).read()
    for needle in ("TOL, SHARE = 1e-3, 0.999", "ok = A <= B + 1e-9", "ok = A >= B - 1e-9"):
        assert src.count(needle) == 1, needle
    src = src.replace("TOL, SHARE = 1e-3, 0.999", f"TOL, SHARE = {1e-3 * factor!r}, 0.999")
    src = src.replace("ok = A <= B + 1e-9", f"ok = A <= B + {1e-9 * factor!r}").replace("ok = A >= B - 1e-9", f"ok = A >= B - {1e-9 * factor!r}")
    m = types.ModuleType(f"_sb_tol_{factor}"); m.__file__ = SB0.__file__; exec(compile(src, SB0.__file__, "exec"), m.__dict__)
    old = RU.SB; RU.SB = m
    try:
        return [RU.Rule(r.line, r.cond, r.typ, F, r.id) for r in rules]
    finally:
        RU.SB = old


def flow_sig(f):
    return hashlib.sha256(repr((f.proto, f.dport, [(round(r["t"], 6), r["fwd"], r["pay"], r["flags"]) for r in f.pk])).encode()).hexdigest()


def row_hashes(X):
    X = np.ascontiguousarray(np.asarray(X, "<f8"))
    return {hashlib.sha256(r.tobytes()).hexdigest() for r in X}


# ------------------------------------------------------------------ scoring of one rule set
def changed_mask(Xs, Xt):
    return PL.changed_rows(Xs, Xt)


def score_ruleset(label, cols, new_cols, rules_C, mats, sets, pairs, F, ch_cache):
    """cols: indices into R_C forming the rule set; new_cols: the witnessed subset (Claim B). -> per-component dict."""
    cols = list(cols); pos = {c: j for j, c in enumerate(cols)}; newp = [pos[c] for c in new_cols]
    rvars = [[F.index(v) for v in rules_C[c].vars] for c in cols]
    out = {}
    for p in pairs:
        At, Vt = mats[p["t"]][0][np.ix_(p["rows_t"], cols)], mats[p["t"]][1][np.ix_(p["rows_t"], cols)]
        As, Vs = mats[p["s"]][0][np.ix_(p["rows_s"], cols)], mats[p["s"]][1][np.ix_(p["rows_s"], cols)]
        cl = p["cluster"]; keep = np.ones(len(cl), bool); extra = None; ch = None
        if p.get("b2"):
            ch = ch_cache[p["name"]]; keep = ch.any(1)
            extra = np.stack([ch[:, v].any(1) if v else np.zeros(len(ch), bool) for v in rvars], 1) if cols else np.zeros((len(ch), 0), bool)
        mc = dict(min_pairs=100) if p.get("b2") else {}
        margins = B2_MARGINS if p["kind"] == "noninferiority" else B13_MARGINS
        tA, sA = ST.v1_own(At, Vt), ST.v1_own(As, Vs)
        cA = ST.compare(tA[keep], sA[keep], cl[keep], p["kind"], p["margin"], **mc)
        cA["changed_pairs"] = int(keep.sum()) if p.get("b2") else None
        cA["supporting"] = ST.mcnemar_exact(tA[keep], sA[keep]) if p["component"] != "B3" else ST.sign_test_clusters(tA[keep], sA[keep], cl[keep])
        cA["sensitivity_margins"] = ST.sensitivity(cA, margins)
        sC, tC, _ = ST.pair_common(As, Vs, At, Vt)
        cA["common_rules_sensitivity"] = ST.compare(tC[keep], sC[keep], cl[keep], p["kind"], p["margin"])
        cA["pairs_with_different_assessable_sets"] = int(((As != At).any(1) & keep).sum())
        cA["V2_burden"] = dict(treatment=ST.v2_burden(At[keep], Vt[keep])[0], control=ST.v2_burden(As[keep], Vs[keep])[0])
        zt = float((At[keep].sum(1) == 0).mean()) if keep.any() else None
        zs = float((As[keep].sum(1) == 0).mean()) if keep.any() else None
        cA["zero_assessable_share"] = dict(treatment=zt, control=zs)
        cA["low_rule_coverage_flag"] = bool((zt is not None and zt > 0.5) or (zs is not None and zs > 0.5))
        if p.get("b2"):
            cA["all_1500_secondary"] = ST.compare(tA, sA, cl, p["kind"], p["margin"])
            resp = np.where(((Vt & ~Vs) & keep[:, None]).any(0))[0]
            cA["responsible_rule_ids"] = [int(cols[j]) for j in resp]
            cA["responsible_rules"] = [rules_C[cols[j]].line for j in resp]
        cB = None
        if newp:
            sB, tB, eB = ST.pair_common(As, Vs, At, Vt, cols=newp, extra=extra)
            eB = eB & keep
            cB = ST.compare(tB[eB], sB[eB], cl[eB], p["kind"], p["margin"],
                            **({"min_clusters": 100} if p["component"] == "B3" else {"min_pairs": 100}))
            cB["eligible_pairs"] = int(eB.sum()); cB["eligible_share"] = float(eB.mean()) if len(eB) else None
            cB["supporting"] = ST.mcnemar_exact(tB[eB], sB[eB]) if p["component"] != "B3" else ST.sign_test_clusters(tB[eB], sB[eB], cl[eB])
            cB["all_flow_secondary"] = ST.compare(ST.v1_own(At, Vt, newp)[keep], ST.v1_own(As, Vs, newp)[keep], cl[keep], p["kind"], p["margin"])
            cB["sensitivity_margins"] = ST.sensitivity(cB, margins)
            E = (As[:, newp] & At[:, newp]) & keep[:, None]
            if extra is not None: E = E & extra[:, newp]
            cB["per_rule"] = {str(cols[newp[j]]): dict(rule=rules_C[cols[newp[j]]].line, eligible_pairs=int(E[:, j].sum()),
                                                       V_treatment=float(Vt[E[:, j], newp[j]].mean()) if E[:, j].any() else None,
                                                       V_control=float(Vs[E[:, j], newp[j]].mean()) if E[:, j].any() else None)
                              for j in range(len(newp))}
            if p.get("b2"):
                cB["features_changed_share"] = {F[j]: float(ch[keep][:, j].mean()) for j in range(len(F)) if keep.any() and ch[keep][:, j].any()}
                cB["rule_feature_changed_share"] = {rules_C[cols[j]].line: float(extra[keep][:, j].mean()) if keep.any() else None for j in newp}
            p["_elig"] = p.get("_elig", {}); p["_elig"][label] = eB
        else:
            cB = dict(verdict="inconclusive", reason="no witnessed rule in this rule set")
        out[p["name"]] = dict(component=p["component"], claim_A=cA, claim_B=cB)
    return out


def descriptive(label, cols, mats, set_names):
    out = {}
    for k in set_names:
        A, V = mats[k][0][:, cols], mats[k][1][:, cols]
        out[k] = dict(rows=int(len(A)), V1=float(V.any(1).mean()) if len(A) else None, V2_burden=ST.v2_burden(A, V)[0],
                      zero_assessable_share=float((A.sum(1) == 0).mean()) if len(A) else None)
    return out


def assessability(rules_C, groups, mats):
    out = {}
    for k, (A, V) in mats.items():
        row = {}
        for nm, cols in groups.items():
            a = A[:, cols].sum(1) if cols else np.zeros(len(A), int)
            by = {}
            for t in sorted({rules_C[c].typ for c in cols}):
                cc = [c for c in cols if rules_C[c].typ == t]
                by[t] = dict(rules=len(cc), violation_rate=float(V[:, cc].any(1).mean()) if len(V) else None)
            row[nm] = dict(rules=len(cols), mean_assessable=float(a.mean()) if len(a) else None, min=int(a.min()) if len(a) else None,
                           max=int(a.max()) if len(a) else None, zero_assessable=int((a == 0).sum()),
                           zero_assessable_share=float((a == 0).mean()) if len(a) else None, by_rule_type=by)
        out[k] = row
    return out


# ------------------------------------------------------------------ section 7 and the extractor cross-check
def faithful_analysis(T3, P1p, N4, VT3, VP1):
    """Faithful = every feature within 1% of the re-extracted value, |pred - x| / max(|x|, 1) <= 0.01 (P1 definition;
    per model, features with a non-finite error anywhere in that model's rows are left out, as in P1)."""
    out = {}
    lab, viol = [], []
    for name, P, V in (("v2 (T3)", T3, VT3), ("v1 (P1+)", P1p, VP1)):
        with np.errstate(all="ignore"):
            E = np.abs(P - N4) / np.maximum(np.abs(N4), 1.0)
        keep = np.isfinite(E).all(0); fa = (E[:, keep] <= 0.01).all(1)
        out[name] = dict(rows=int(len(P)), all_features_within_1pct=float(fa.mean()), features_used=int(keep.sum()))
        lab.append(fa); viol.append(V)
    fa = np.concatenate(lab); v = np.concatenate(viol)
    out["oracle_vs_measured_truth"] = dict(unfaithful=int((~fa).sum()), faithful=int(fa.sum()),
                                           sensitivity=float(v[~fa].mean()) if (~fa).any() else None,
                                           specificity=float((~v[fa]).mean()) if fa.any() else None)
    return out


def crosscheck(flows_by_fam):
    """Reference extractor vs the independent Python cicflowmeter 0.5 on the unmutated P1 traces (the P1 procedure)."""
    import pandas as pd
    from pcap_val import validate_mutator as VM
    pairs = {"fwd_pkts": "tot_fwd_pkts", "bwd_pkts": "tot_bwd_pkts", "flow_duration": "flow_duration",
             "flow_iat_max": "flow_iat_max", "fwd_iat_tot": "fwd_iat_tot", "fwd_iat_max": "fwd_iat_max",
             "bwd_iat_tot": "bwd_iat_tot", "bwd_iat_max": "bwd_iat_max", "fwd_act_data_pkts": "fwd_act_data_pkts"}
    xc = []
    for fam, flows in flows_by_fam.items():
        tmp = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False).name
        try:
            VM.write(flows, tmp); ref = VM.extract_pcap(tmp, "count"); prt = VM.port_extract(tmp)
        finally:
            os.unlink(tmp)
        for key, o in ref.items():
            if key not in prt.index: continue
            row = prt.loc[key]
            if isinstance(row, pd.DataFrame): continue
            for a, b in pairs.items():
                v = float(row[b])
                if a == "fwd_pkts": v -= 1
                if a == "flow_duration" or "iat" in a: v *= 1e6
                xc.append(dict(fam=fam, feat=a, ref=o[a], port=v))
    xc = pd.DataFrame(xc); xc["ok"] = np.isclose(xc.ref, xc.port, rtol=1e-3, atol=2.0)
    return dict(pairs=int(len(xc)), agreement=float(xc.ok.mean()), by_feature=xc.groupby("feat").ok.mean().round(4).to_dict())


# ------------------------------------------------------------------ one dataset
def run_dataset(ds, inp, H, log=print, with_crosscheck=True):
    """inp: dict(F, Xtr, ytr, names, Xval, Xte, yte, models{LGBM, MLP}, extract_fn, p1_seed, p1_n, lineage (dict or None),
    dataset_rows (list of arrays for the flow-overlap check)). H: PipelineHash. -> results dict (+ run metadata)."""
    t0 = time.time(); meta = dict(times={})
    F, Xtr, ytr, names = inp["F"], inp["Xtr"], inp["ytr"], inp["names"]
    mu.configure(ds)
    res = dict(dataset=ds, lineage=inp.get("lineage"))
    # 1. EIM mining and step C
    if inp.get("rules_C_fixed") is not None:          # round 2: the EIM rules after step C of the bridge v1 run
        from bridge.rules import Rule
        fx = inp["rules_C_fixed"]
        rules_C = [Rule(l, tuple(c) if c else None, t, F, i) for i, (l, c, t) in enumerate(fx["rules"])]
        elog = dict(rows=fx["rows"], confirmation=fx["confirmation"]); meta["eim_timing"] = "reused from bridge v1 (not re-mined)"
    else:
        R, Rc, elog = PL.eim_rules(ds, F, Xtr, inp["Xval"])
        meta["eim_timing"] = elog.pop("timing")
        rules_C = rules_from(Rc, F)
    res["eim"] = dict(rows=elog["rows"], confirmation=elog["confirmation"], rules_after_step_C=len(rules_C))
    H.add_json(f"{ds}/eim_rules_after_step_C", dict(rows=elog["rows"], confirmation=elog["confirmation"],
                                                    rules=[[r.line, r.cond, r.typ] for r in rules_C]))
    meta["times"]["eim"] = time.time() - t0; log(f"[{ds}] EIM: {len(rules_C)} rules after step C")
    # 2. step D
    t1 = time.time()
    rep, S, M = SD.run(rules_C, ds, inp["extract_fn"], inp.get("stepd_n_per_fam", SD.N_PER_FAM))
    res["step_D"] = rep
    H.add_json(f"{ds}/step_D_report", rep); H.add_array(f"{ds}/step_D_M_X", M["X"], "float", F)
    H.add_array(f"{ds}/step_D_M_src", M["src"], "int")
    meta["times"]["step_D"] = time.time() - t1; log(f"[{ds}] step D: {rep['counts']}")
    ck = inp.get("checkpoint") or (lambda name, obj: None)
    ck("eim_rules_after_step_C", [[r.line, r.cond, r.typ] for r in rules_C]); ck("step_D_report", rep)
    # 3. classification on every retained rule (R_D)
    t1 = time.time()
    rules_D = sub_rules(rules_C, S["R_D"])
    cls, D, vlog, wsel = PL.classify_all(rules_D, F, ds, Xtr, ytr, names)
    back = {j: S["R_D"][j] for j in range(len(S["R_D"]))}
    witnessed = sorted(back[j] for j, c in cls.items() if c["set"] == "R-new")
    sets_r = dict(R_C=list(range(len(rules_C))), dropped=S["dropped"], R_cal=S["R_cal"], R_uncal=S["R_uncal"], R_D=S["R_D"],
                  R_new_cal=sorted(set(witnessed) & set(S["R_cal"])), R_overlap_cal=sorted(set(S["R_cal"]) - set(witnessed)),
                  R_new_uncal=sorted(set(witnessed) & set(S["R_uncal"])), witnessed_R_D=witnessed)
    classification = dict(rules={str(back[j]): c for j, c in cls.items()}, verifier=[dict(v, rule_id=back[v["rule_id"]]) for v in vlog],
                          witness_flow_rows=wsel["selected_train_rows"].tolist(),
                          witness_flow_rows_sha256=hashlib.sha256(np.asarray(wsel["selected_train_rows"], "<i8").tobytes()).hexdigest(),
                          per_setting=wsel["per_setting"], rule_sets=sets_r)
    res["classification"] = classification
    H.add_json(f"{ds}/classification", classification)
    ck("classification", classification)                    # written and hashed before any evaluation set is scored
    meta["times"]["classification"] = time.time() - t1
    log(f"[{ds}] classification: R_cal {len(S['R_cal'])}, R-new (in R_cal) {len(sets_r['R_new_cal'])}, R_uncal {len(S['R_uncal'])}")
    # 4. evaluation sets
    t1 = time.time()
    Xte, yte = inp["Xte"], inp["yte"]
    n1 = stratified_sample(yte, N1_SIZE, 0); Xa, ya = attack_pool(Xte, yte, 0); na = [names[c] for c in ya]
    integer_cols = np.where(np.array(D["integer"]))[0]
    att = PL.attack_sets(F, Xa, na, inp["models"], integer_cols)
    Fp, p1, p1flows, _ = PL.p1_replay(inp["p1_seed"], ds, inp.get("p1_n", 150), inp["extract_fn"])
    assert Fp == F
    d0 = p1["draw"] == 0
    sets = {"N1": Xte[n1], "N2": Xa, **att, "N3": p1["N3"][d0], "N3 (paired with N4)": p1["N3"], "N4": p1["N4"], "T3": p1["T3"], "P1+": p1["P1+"]}
    srcid = {"N1": n1, "N2": np.arange(len(Xa)), "N3": p1["src"][d0], "N3 (paired with N4)": p1["src"], "N4": p1["src"],
             "T3": p1["src"], "P1+": p1["src"]}
    for k in att: srcid[k] = np.arange(len(Xa))
    meta["times"]["evaluation_sets"] = time.time() - t1
    # disjointness of step D traces and evaluation traces; overlap with dataset flows
    sig_p1 = {flow_sig(f) for fl in p1flows.values() for f in fl}
    sig_M = {flow_sig(f) for f in M["flows"]}
    shared_by_family = {}
    for f, fam in zip(M["flows"], M["fam"]):
        if flow_sig(f) in sig_p1: shared_by_family[fam] = shared_by_family.get(fam, 0) + 1
    stab_sigs = set()
    for ts, _ks in SD.SEEDS_STABILITY:
        stab_sigs |= {flow_sig(f) for f in SD.traces(ts, inp.get("stepd_n_per_fam", SD.N_PER_FAM))[0]}
    attr_note = "seed 3003 mutates the seed-3001 traces (no new traces)"
    rows_ds = set()
    for A_ in inp.get("dataset_rows", []): rows_ds |= row_hashes(A_)
    res["disjointness"] = dict(
        step_D_seeds=sorted(SD.STEPD_SEEDS), evaluation_seed=inp["p1_seed"], seeds_disjoint=inp["p1_seed"] not in SD.STEPD_SEEDS,
        M_traces=len(M["flows"]), M_unique_traces=len(sig_M), P1_traces=sum(len(v) for v in p1flows.values()),
        M_traces_shared_with_evaluation=len(sig_M & sig_p1), stability_traces_shared_with_evaluation=len(stab_sigs & sig_p1),
        M_traces_content_identical_to_an_evaluation_trace_by_family=shared_by_family,
        note_on_identity="traces are generated independently (separate seeds and RNG streams); 'shared' counts traces whose packet "
                         "content (protocol, destination port, packet times, directions, payload sizes, flags) is identical by chance",
        attribution=attr_note,
        M_rows_equal_to_a_dataset_row=len(row_hashes(M["X"]) & rows_ds) if rows_ds else None,
        P1_rows_equal_to_a_dataset_row=len(row_hashes(np.concatenate([p1["N3"][d0], p1["N4"]])) & rows_ds) if rows_ds else None,
        dataset_rows_checked=len(rows_ds))
    # 5. matrices on every rule after step C
    t1 = time.time()
    mats = {k: flow_matrix(rules_C, X) for k, X in sets.items()}
    meta["times"]["matrices"] = time.time() - t1
    # pairs
    idx = np.arange(len(Xa)); pidx = np.arange(len(p1["src"]))
    pairs = [dict(name="B1", component="B1", t="T1 FS-PGD MLP eps=0.3 raw", s="N2", rows_t=idx, rows_s=idx, cluster=idx, kind="superiority", margin=0.5)]
    for v in [k for k in att if k.startswith("T2")]:
        pairs.append(dict(name=f"B2 {v}", component="B2", t=v, s="N2", rows_t=idx, rows_s=idx, cluster=idx, kind="noninferiority", margin=0.05, b2=True))
    pairs.append(dict(name="B3", component="B3", t="P1+", s="T3", rows_t=pidx, rows_s=pidx, cluster=p1["src"], kind="superiority", margin=0.5))
    ch_cache = {p["name"]: changed_mask(sets[p["s"]][p["rows_s"]], sets[p["t"]][p["rows_t"]]) for p in pairs if p.get("b2")}
    # 6. interpretability gate (held out: P1 traces) on R_cal; unfiltered R as secondary
    gpair = dict(rows=pidx, cluster=p1["src"])
    def gate_on(cols):
        vn4 = mats["N4"][1][:, cols].any(1); vn3 = mats["N3 (paired with N4)"][1][:, cols].any(1)
        return SD.gate(vn4, vn3, gpair["cluster"])
    res["gate"] = gate_on(S["R_cal"]); res["gate_unfiltered_R_secondary"] = gate_on(sets_r["R_C"])
    log(f"[{ds}] gate: {res['gate']}")
    # 7. scoring
    t1 = time.time()
    sc = {}
    sc["primary R_cal"] = score_ruleset("R_cal", S["R_cal"], sets_r["R_new_cal"], rules_C, mats, sets, pairs, F, ch_cache)
    sc["secondary R_uncal"] = score_ruleset("R_uncal", S["R_uncal"], sets_r["R_new_uncal"], rules_C, mats, sets, pairs, F, ch_cache)
    sc["supplementary R_D"] = score_ruleset("R_D", S["R_D"], witnessed, rules_C, mats, sets, pairs, F, ch_cache)
    sc["descriptive R_overlap_cal"] = score_ruleset("R_overlap_cal", sets_r["R_overlap_cal"], [], rules_C, mats, sets, pairs, F, ch_cache)
    sc["step D secondary: unfiltered R (all rules after step C)"] = score_ruleset("R_C", sets_r["R_C"], [], rules_C, mats, sets, pairs, F, ch_cache)
    sc["step D secondary: dropped rules alone"] = score_ruleset("dropped", S["dropped"], [], rules_C, mats, sets, pairs, F, ch_cache)
    # B2 failures on R_uncal / R_D whose responsible rules are all not calibrated -> unresolved
    unc = set(S["R_uncal"])
    for key in ("secondary R_uncal", "supplementary R_D"):
        for n, c in sc[key].items():
            if c["component"] == "B2" and c["claim_A"]["verdict"] == "fail":
                resp = set(c["claim_A"].get("responsible_rule_ids", []))
                c["claim_A"]["reading"] = "unresolved (oracle confounding not excluded)" if resp and resp <= unc else "finding candidate (calibrated rules involved)"
    # sensitivity: rules of R_cal holding on >= 99.9% of their assessable N1 rows
    A1, V1 = mats["N1"]
    n1_hold = [c for c in S["R_cal"] if A1[:, c].sum() > 0 and 1 - V1[:, c].sum() / A1[:, c].sum() >= 0.999]
    sc["sensitivity: R_cal rules holding on >= 99.9% of N1"] = score_ruleset("N1hold", n1_hold, [], rules_C, mats, sets, pairs, F, ch_cache)
    # tolerance sensitivity (R_cal, Claim A), halved and doubled
    for fac in (0.5, 2.0):
        rt = tolerance_rules(sub_rules(rules_C, S["R_cal"]), F, fac)
        mt = {k: flow_matrix(rt, sets[k]) for k in set(p["t"] for p in pairs) | set(p["s"] for p in pairs)}
        sc[f"sensitivity: tolerance x{fac} (R_cal)"] = score_ruleset(f"tol{fac}", list(range(len(rt))), [], rt, mt, sets, pairs, F, ch_cache)
    res["scores"] = sc
    meta["times"]["scoring"] = time.time() - t1
    # lineage sensitivity (section 3): only if cross-split duplicates exist; EIM re-mined without them, step D criterion
    # on the same M, Claim A components on the re-derived R_cal (no classification)
    dm = inp.get("train_dup_mask")
    if dm is not None and dm.any():
        t1 = time.time()
        _, Rc2, _ = PL.eim_rules(ds, F, Xtr[~dm], inp["Xval"]); r2 = rules_from(Rc2, F)
        c2 = SD.criterion(r2, M["X"], M["src"]); cal2 = sorted(i for i, v in c2.items() if v["status"] == "calibrated-retained")
        m2 = {k: flow_matrix(r2, sets[k]) for k in set(p["t"] for p in pairs) | set(p["s"] for p in pairs)}
        res["lineage_sensitivity"] = dict(train_rows_removed=int(dm.sum()), rules_after_step_C=len(r2), R_cal=len(cal2),
                                          scores=score_ruleset("dedup", cal2, [], r2, m2, sets, pairs, F, ch_cache))
        meta["times"]["lineage_sensitivity"] = time.time() - t1
    # 8. descriptive, assessability, per-rule, section 7, cross-check
    groups = {"R_cal": S["R_cal"], "R-overlap (R_overlap_cal)": sets_r["R_overlap_cal"], "R-new (R_new_cal)": sets_r["R_new_cal"],
              "R_uncal": S["R_uncal"], "R_D": S["R_D"], "unfiltered R (R_C)": sets_r["R_C"], "dropped": S["dropped"]}
    res["descriptive"] = {g: descriptive(g, cols, mats, list(sets)) for g, cols in groups.items()}
    res["assessability"] = assessability(rules_C, {k: groups[k] for k in ("R_cal", "R-overlap (R_overlap_cal)", "R-new (R_new_cal)")}, mats)
    per_rule = {}
    for c in S["R_D"] + S["dropped"]:
        row = dict(rule=rules_C[c].line, set="R_cal" if c in set(S["R_cal"]) else ("R_uncal" if c in unc else "dropped"))
        for p in pairs:
            keep = ch_cache[p["name"]].any(1) if p.get("b2") else np.ones(len(p["rows_t"]), bool)
            row[p["name"]] = dict(treatment=float(mats[p["t"]][1][p["rows_t"][keep], c].mean()) if keep.any() else None,
                                  control=float(mats[p["s"]][1][p["rows_s"][keep], c].mean()) if keep.any() else None)
        per_rule[str(c)] = row
    res["per_rule_violation_rates_exploratory"] = per_rule
    res["section7_faithful"] = faithful_analysis(p1["T3"], p1["P1+"], p1["N4"], mats["T3"][1][:, S["R_cal"]].any(1), mats["P1+"][1][:, S["R_cal"]].any(1))
    if with_crosscheck:
        res["cicflowmeter_crosscheck"] = crosscheck(p1flows)
    # 9. hashed arrays
    for k, X in sets.items():
        H.add_array(f"{ds}/set/{k}", X, "float", F); H.add_array(f"{ds}/source_id/{k}", srcid[k], "int")
    for p in pairs:
        H.add_array(f"{ds}/pair/{p['name']}/rows_t", p["rows_t"], "int"); H.add_array(f"{ds}/pair/{p['name']}/rows_s", p["rows_s"], "int")
        H.add_array(f"{ds}/pair/{p['name']}/cluster", p["cluster"], "int")
        if p.get("b2"):
            H.add_array(f"{ds}/pair/{p['name']}/changed_flow_mask", ch_cache[p["name"]].any(1), "mask")
            H.add_array(f"{ds}/pair/{p['name']}/changed_feature_mask", ch_cache[p["name"]], "mask", F)
        for lab_, e in sorted(p.get("_elig", {}).items()):
            H.add_array(f"{ds}/pair/{p['name']}/claim_B_eligible/{lab_}", e, "mask")
    for k in sets:
        H.add_array(f"{ds}/assessable/{k}", mats[k][0], "mask"); H.add_array(f"{ds}/violated/{k}", mats[k][1], "mask")
    H.add_json(f"{ds}/component_results", dict(gate=res["gate"], gate_unfiltered=res["gate_unfiltered_R_secondary"], scores=sc,
                                                descriptive=res["descriptive"], per_rule=per_rule, section7=res["section7_faithful"],
                                                disjointness=res["disjointness"], lineage=res.get("lineage"),
                                                lineage_sensitivity=res.get("lineage_sensitivity"),
                                                crosscheck=res.get("cicflowmeter_crosscheck")))
    H.add_json(f"{ds}/assessability_report", res["assessability"])
    meta["times"]["total"] = time.time() - t0
    res["rule_set_sizes"] = {k: len(v) for k, v in sets_r.items()}
    return res, meta


# ------------------------------------------------------------------ decision (section 8, 9, 4a limits)
def component_verdicts(res):
    """Per dataset: final verdict of each Claim A / Claim B component after the limits of section 4a."""
    sc = res["scores"]["primary R_cal"]; gate_ok = res["gate"]["passed"]
    n_cal = res["rule_set_sizes"]["R_cal"]; n_new = res["rule_set_sizes"]["R_new_cal"]
    out = {"claim_A": {}, "claim_B": {}}
    for n, c in sc.items():
        for claim, key, small, why in (("claim_A", "claim_A", n_cal < 3, "R_cal has fewer than 3 rules"),
                                       ("claim_B", "claim_B", n_new < 3, "R-new has fewer than 3 rules")):
            v = c[key].get("verdict"); reason = c[key].get("reason")
            if not gate_ok: v, reason = "inconclusive", "not interpretable (interpretability gate failed)"
            elif small: v, reason = "inconclusive", why
            out[claim][n] = dict(verdict=v, computed_verdict=c[key].get("verdict"), reason=reason)
    return out


def decide(results):
    per = {ds: component_verdicts(r) for ds, r in results.items()}
    out = {}
    for claim in ("claim_A", "claim_B"):
        allv = [v["verdict"] for d in per.values() for v in d[claim].values()]
        out[claim] = dict(components=len(allv), passed=sum(v == "pass" for v in allv), failed=sum(v == "fail" for v in allv),
                          inconclusive=sum(v == "inconclusive" for v in allv),
                          established=len(allv) == 14 and all(v == "pass" for v in allv))
    out["claim_B"]["assessed"] = out["claim_A"]["established"]
    if not out["claim_A"]["established"]:
        out["claim_B"]["established"] = False
        out["claim_B"]["note"] = "not assessed: Claim A not established (section 8); its components are reported for information"
    out["per_dataset"] = per
    out["gate"] = {ds: r["gate"]["passed"] for ds, r in results.items()}
    return out


# ------------------------------------------------------------------ lineage audit (section 3)
def lineage_audit(parts, class_names):
    """parts: {"train"|"val"|"test": (X, y, timestamps or None)} in the EIM input feature space.
    -> cross-split exact duplicate counts (rows of one split equal to some row of the other) and per-class time bounds."""
    hs = {k: [hashlib.sha256(r.tobytes()).hexdigest() for r in np.ascontiguousarray(np.asarray(v[0], "<f8"))] for k, v in parts.items()}
    sets_ = {k: set(v) for k, v in hs.items()}
    dup = {}
    for a, b in (("train", "val"), ("train", "test"), ("val", "test")):
        common = sets_[a] & sets_[b]
        dup[f"{a}-{b}"] = dict(distinct_feature_vectors_in_both=len(common),
                               rows_in_first=int(sum(h in common for h in hs[a])), rows_in_second=int(sum(h in common for h in hs[b])))
    bounds = {}
    for k, (X, y, ts) in parts.items():
        if ts is None: continue
        ts = np.asarray(ts)
        for c in np.unique(y):
            m = y == c; bounds.setdefault(class_names[c], {})[k] = [str(ts[m].min()), str(ts[m].max())]
    order_ok = None
    if bounds:
        order_ok = {c: bool((("train" not in b or "val" not in b) or b["train"][1] <= b["val"][0]) and
                            (("val" not in b or "test" not in b) or b["val"][1] <= b["test"][0])) for c, b in bounds.items()}
    train_dups = {h for h in sets_["train"] if h in sets_["val"] or h in sets_["test"]}
    return dict(cross_split_duplicates=dup, any_cross_split_duplicate=any(v["distinct_feature_vectors_in_both"] for v in dup.values()),
                train_rows_duplicated_in_val_or_test=int(sum(h in train_dups for h in hs["train"])),
                time_bounds_per_class=bounds, train_before_val_before_test=order_ok), np.array([h in train_dups for h in hs["train"]])
