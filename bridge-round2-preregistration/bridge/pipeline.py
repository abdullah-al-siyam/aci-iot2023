"""Bridge pipeline, shared by the study run (run_bridge.py, after the freeze) and the synthetic dry-run.
Protocol: PROTOCOL_bridge_v1.12.md (sections 3-9)."""
import os, sys, json, hashlib, time
import numpy as np, torch
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from src import mutation as mu
from bridge import classify as CL, verify_witness as VW, stats as ST
from bridge.rules import rules_from, flow_matrix

N_DISC = 50000


# ------------------------------------------------------------------ EIM (frozen v6 code: v5 mining + reduction, v6 step C)
def eim_rules(ds, F, Xtr, Xval, seed=0):
    from eim.v3.units import unit_map
    from eim.v3.mine_v3 import mine
    from eim.v5.reduce_v5 import reduce_v5
    from eim.v6 import confirm_v6 as CF
    X = Xtr[np.isfinite(Xtr).all(1)]
    rng = np.random.default_rng(seed); idx = rng.permutation(len(X)); h = len(X) // 2
    disc, hold = X[idx[:h]], X[idx[h:]]                            # identical to eim.mine.load (halves, cap N_DISC)
    disc = disc[rng.choice(len(disc), min(N_DISC, len(disc)), replace=False)]
    hold = hold[rng.choice(len(hold), min(N_DISC, len(hold)), replace=False)]
    t0 = time.time(); M, inv, timing = mine(ds, F, disc, unit_map(ds, F))
    R = reduce_v5(ds, F, disc, hold, M, inv, np.random.default_rng(0), 2); timing["reduce"] = round(time.time() - t0, 1)
    Xc = Xval[np.isfinite(Xval).all(1)]
    Rc, log = CF.confirm(R, F, Xc)
    return R, Rc, dict(timing=timing, confirmation=log, rows=dict(disc=len(disc), hold=len(hold), confirm=len(Xc)))


# ------------------------------------------------------------------ classification
def classify_all(rules, F, ds, Xtr, ytr, names, seed=0):
    D = CL.domain(Xtr, F); cls = {}
    todo = []
    for r in rules:
        if not r.parsed:
            cls[r.id] = dict(rule=r.line, type=r.typ, set="R-overlap", step=0, label="not evaluable (unparsed or missing features)"); continue
        st, ev = CL.d_implied(r, D, seed)
        if st != "not_implied":
            cls[r.id] = dict(rule=r.line, type=r.typ, set="R-overlap", step=1, label=f"domain check: {st}", evidence=ev)
        else:
            todo.append(r.id)
    found, diag, sel, per_setting = CL.search_witnesses(rules, F, ds, Xtr, ytr, names, todo, seed)
    vlog = VW.verify({k: v for k, v in found.items() if v is not None}, rules, F, ds, Xtr)
    admitted = {v["rule_id"] for v in vlog if v["admitted"]}
    for rid in todo:
        r = rules[rid]
        if rid in admitted:
            cls[rid] = dict(rule=r.line, type=r.typ, set="R-new", step=2, witness=found[rid], **diag[rid])
        else:
            cls[rid] = dict(rule=r.line, type=r.typ, set="R-overlap", step=3 if found[rid] is None else 2,
                            label="not demonstrated breakable by the fixed search" if found[rid] is None else "witness failed verification",
                            **diag[rid])
    for rid, c in cls.items():                                        # descriptive z3 label inside R-overlap
        if c["set"] == "R-overlap" and c["step"] in (1, 3):
            c["hplus_label"] = CL.implied_by_hplus(rules[rid], F, D, ds)
    return cls, D, vlog, dict(selected_train_rows=sel, per_setting=per_setting)


def hash_json(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


# ------------------------------------------------------------------ evaluation sets
def changed_rows(Xs, Xt):
    with np.errstate(all="ignore"):
        return np.abs(Xt - Xs) > 1e-9 * np.maximum(1.0, np.abs(Xs))


def repair(X, integer_cols, F):
    """T1 'repaired' (protocol v1.13, section 5): (1) every feature clipped to >= 0 except init_fwd_win / init_bwd_win;
    (2) then every feature whose train values are all integers rounded. Nothing else; no re-prediction."""
    Y = np.array(X, float, copy=True)
    keep = [j for j, f in enumerate(F) if f not in ("init_fwd_win", "init_bwd_win")]
    Y[:, keep] = np.clip(Y[:, keep], 0, None); Y[:, integer_cols] = np.round(Y[:, integer_cols]); return Y


def attack_sets(F, Xa, ya_names, models, integer_cols):
    """T1 (FS-PGD MLP eps 0.3/0.1, raw and repaired) and T2 (PS-BB medium/high vs LGBM and MLP; PS-WB high vs MLP).
    models: {"LGBM": model, "MLP": model}. Each output row pairs with the same row of Xa."""
    from src.attacks import fs_pgd, ps_blackbox, ps_whitebox
    ya = np.zeros(len(Xa), int)
    out = {}
    for eps in (0.3, 0.1):
        T1 = fs_pgd(models["MLP"], Xa, ya, eps=eps)
        out[f"T1 FS-PGD MLP eps={eps} raw"] = T1; out[f"T1 FS-PGD MLP eps={eps} repaired"] = repair(T1, integer_cols, F)
    for m in ("LGBM", "MLP"):
        for b in ("medium", "high"):
            out[f"T2 PS-BB {b} vs {m}"] = ps_blackbox(models[m], Xa, ya_names, b, queries=40)[0]
    out["T2 PS-WB high vs MLP"] = ps_whitebox(models["MLP"], Xa, ya_names, "high")[0]
    return out


def p1_replay(seed, ds, n_per_fam=150, extract_fn=None):
    """Replays the P1 generator (pcap_val/validate_mutator.py main) with `seed`, consuming the RNG in the same order:
    all flows first, then per family and draw: u (N,3), S, flag sets (draw 2 only). Returns, for draws 0 and 1:
    N3 (unmutated, re-extracted), N4 (v2-mutated packets, re-extracted), T3 (v2 predicted), P1+ (v1 predicted),
    with source-flow ids. extract_fn(flows, ds) -> (F, X)."""
    from pcap_val import validate_mutator as VM
    VM.rng = np.random.default_rng(seed)
    fams = list(VM.FAMILY_OF); N = n_per_fam
    flows = {fam: [VM.gen(fam, i + 1000 * j) for i in range(N)] for j, fam in enumerate(fams)}
    draws = []
    for fam in fams:
        L = mu.limits([VM.FAMILY_OF[fam]] * N, "high")
        for dr in range(3):
            u = VM.rng.random((N, 3))
            pad = np.floor(u[:, 0] * L[:, 0]); k = np.floor(u[:, 1] * (L[:, 1] + 1)).clip(max=L[:, 1])
            al = 1 + u[:, 2] * (L[:, 2] - 1); S = VM.rng.choice([0.0, 40.0, 400.0], N)
            ex = [tuple(e for e in mu.EXTRA_FLAGS if VM.rng.random() < 0.5) if dr == 2 else () for _ in range(N)]
            draws.append(dict(fam=fam, dr=dr, pad=pad, k=k, al=al, S=S, ex=ex))
    mu.configure(ds)
    out = {k: [] for k in ("N3", "N4", "T3", "P1+", "src", "draw")}
    F = None
    T = lambda a: torch.tensor(np.asarray(a, float), dtype=torch.float64)
    for j, fam in enumerate(fams):
        F, X0 = extract_fn(flows[fam], ds)
        for d in [d for d in draws if d["fam"] == fam and d["dr"] in (0, 1)]:
            mf = [VM.mutate(f, d["pad"][i], d["k"][i], d["al"][i], d["S"][i], (), "v2") for i, f in enumerate(flows[fam])]
            _, X1 = extract_fn(mf, ds)
            p2 = mu.Mutator(F, mu.v2_version()).apply(T(X0), T(d["pad"]), T(d["k"]), T(d["al"]), dummy_size=T(d["S"])).numpy()
            p1 = mu.Mutator(F, "v1").apply(T(X0), T(d["pad"]), T(d["k"]), T(d["al"]), dummy_size=T(d["S"])).numpy()
            out["N3"].append(X0); out["N4"].append(X1); out["T3"].append(p2); out["P1+"].append(p1)
            out["src"].append(1000 * j + np.arange(N)); out["draw"].append(np.full(N, d["dr"]))
    return F, {k: np.concatenate(v) for k, v in out.items()}, flows, draws


# ------------------------------------------------------------------ scoring
def score(rules, cls, sets, pairs, F):
    """sets: {name: X}; pairs: list of dicts (name, t, s, cluster, rows_t, rows_s, component, kind, margin, b2)."""
    new = [r.id for r in rules if cls[r.id]["set"] == "R-new"]
    mats = {k: flow_matrix(rules, X) for k, X in sets.items()}
    res = dict(sizes=dict(R=len(rules), R_new=len(new), R_overlap=len(rules) - len(new)), components={}, descriptive={})
    rvars = [[F.index(v) for v in r.vars] for r in rules]
    for p in pairs:
        At, Vt = mats[p["t"]][0][p["rows_t"]], mats[p["t"]][1][p["rows_t"]]
        As, Vs = mats[p["s"]][0][p["rows_s"]], mats[p["s"]][1][p["rows_s"]]
        cl = p["cluster"]; extra = None
        keep = np.ones(len(cl), bool)
        if p.get("b2"):
            ch = changed_rows(sets[p["s"]][p["rows_s"]], sets[p["t"]][p["rows_t"]]); keep = ch.any(1)
            extra = np.stack([ch[:, v].any(1) if v else np.zeros(len(ch), bool) for v in rvars], 1)
        mc = dict(min_pairs=100) if p.get("b2") else {}
        # Claim A (all rules, own assessable rules); B2 on changed flows
        tA, sA = ST.v1_own(At, Vt)[keep], ST.v1_own(As, Vs)[keep]
        cA = ST.compare(tA, sA, cl[keep], p["kind"], p["margin"], **mc)
        cA["changed_pairs"] = int(keep.sum()) if p.get("b2") else None
        cA["supporting"] = ST.mcnemar_exact(tA, sA) if p["component"] != "B3" else ST.sign_test_clusters(tA, sA, cl[keep])
        cA["sensitivity"] = ST.sensitivity(cA, (0.01, 0.025, 0.05, 0.10) if p["kind"] == "noninferiority" else (0.30, 0.50, 0.70))
        sC, tC, eC = ST.pair_common(As, Vs, At, Vt)
        cA["common_rules_sensitivity"] = ST.compare(tC[keep], sC[keep], cl[keep], p["kind"], p["margin"])
        cA["pairs_with_different_assessable_sets"] = int(((As != At).any(1) & keep).sum())
        cA["V2_burden"] = dict(treatment=ST.v2_burden(At[keep], Vt[keep])[0], control=ST.v2_burden(As[keep], Vs[keep])[0])
        # Claim B (R-new, eligible pairs)
        if new:
            sB, tB, eB = ST.pair_common(As, Vs, At, Vt, cols=new, extra=extra)
            eB = eB & keep
            cB = ST.compare(tB[eB], sB[eB], cl[eB], p["kind"], p["margin"], **({"min_clusters": 100} if p["component"] == "B3" else {"min_pairs": 100}))
            cB["eligible_share"] = float(eB.mean()) if len(eB) else None
            cB["supporting"] = ST.mcnemar_exact(tB[eB], sB[eB]) if p["component"] != "B3" else ST.sign_test_clusters(tB[eB], sB[eB], cl[eB])
            cB["all_flow_secondary"] = ST.compare(ST.v1_own(At, Vt, new)[keep], ST.v1_own(As, Vs, new)[keep], cl[keep], p["kind"], p["margin"])
            cB["sensitivity"] = ST.sensitivity(cB, (0.01, 0.025, 0.05, 0.10) if p["kind"] == "noninferiority" else (0.30, 0.50, 0.70))
            if p.get("b2"):
                ch = changed_rows(sets[p["s"]][p["rows_s"]], sets[p["t"]][p["rows_t"]])
                cB["features_changed_share"] = {F[j]: float(ch[:, j].mean()) for j in range(len(F)) if ch[:, j].any()}
                cB["rule_feature_changed_share"] = {rules[r].line: float(extra[:, r].mean()) for r in new}
        else:
            cB = dict(verdict="inconclusive", reason="R-new is empty")
        res["components"][p["name"]] = dict(component=p["component"], claim_A=cA, claim_B=cB)
    for k, (A, V) in mats.items():
        res["descriptive"][k] = dict(rows=len(A), V1_all_rules=float(V.any(1).mean()) if len(A) else None,
                                     V1_R_new=float(V[:, new].any(1).mean()) if new and len(A) else None,
                                     V2_burden=ST.v2_burden(A, V)[0],
                                     zero_assessable_share=float((A.sum(1) == 0).mean()) if len(A) else None)
    return res, mats


def assessability(rules, cls, mats):
    new = [r.id for r in rules if cls[r.id]["set"] == "R-new"]; ov = [r.id for r in rules if cls[r.id]["set"] == "R-overlap"]
    out = {}
    for k, (A, V) in mats.items():
        row = {}
        for nm, cols in (("R", list(range(len(rules)))), ("R-overlap", ov), ("R-new", new)):
            a = A[:, cols].sum(1) if cols else np.zeros(len(A))
            row[nm] = dict(rules=len(cols), mean_assessable=float(a.mean()) if len(a) else None, min=int(a.min()) if len(a) else None,
                           max=int(a.max()) if len(a) else None, zero_assessable=int((a == 0).sum()),
                           zero_assessable_share=float((a == 0).mean()) if len(a) else None)
        by = {}
        for t in sorted({r.typ for r in rules}):
            cols = [r.id for r in rules if r.typ == t]
            by[t] = dict(rules=len(cols), violation_rate=float(V[:, cols].any(1).mean()) if len(V) else None)
        row["by_rule_type"] = by; out[k] = row
    return out


def decide(score_res, datasets):
    """Claim A: all components pass on every dataset. Claim B: only if Claim A holds; all R-new components pass."""
    out = {}
    for claim in ("claim_A", "claim_B"):
        verdicts = {ds: {n: c[claim].get("verdict") for n, c in score_res[ds]["components"].items()} for ds in datasets}
        allv = [v for d in verdicts.values() for v in d.values()]
        out[claim] = dict(verdicts=verdicts, components=len(allv),
                          established=all(v == "pass" for v in allv) and len(allv) > 0,
                          inconclusive=any(v == "inconclusive" for v in allv))
    if not out["claim_A"]["established"]:
        out["claim_B"]["note"] = "not assessed: Claim A not established"; out["claim_B"]["established"] = False
    return out
