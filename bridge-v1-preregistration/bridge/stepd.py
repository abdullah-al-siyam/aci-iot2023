"""Step D: realistic-mutation calibration (bridge protocol v1.18, section 4a).

Calibration set (per dataset profile, per seed pair (trace seed, knob seed)):
  150 traces per family from the P1 generator (7 families, 1,050 traces), generated with the trace seed
  (bridge.synth.gen_flows: VM.rng = default_rng(trace_seed), families in VM.FAMILY_OF order, flow i of family j built by
  VM.gen(family, i + 1000 * j)); for each trace the unmutated trace and 2 packet-level v2 mutations (VM.mutate, the P1
  realisation code; no flag knobs) with knobs drawn by default_rng(knob_seed): for draw 1 then draw 2,
  u = rng.random((1050, 3)), pad = floor(u0 * L_pad), k = min(floor(u1 * (L_k + 1)), L_k), alpha = 1 + u2 * (L_alpha - 1),
  S = rng.choice([0, 40, 400], 1050), with L = src.mutation.limits(class of the trace's family, "high");
  all re-extracted with the reference extractor under the dataset's profile: 3,150 rows from 1,050 source traces
  (rows 0-1049 unmutated, 1050-2099 draw 1, 2100-3149 draw 2; source trace id = row mod 1050).

Rule-level criterion: calibrated <=> assessable on >= 30 rows coming from >= 30 distinct source traces; a calibrated
rule is dropped if it holds on < 99.9% of its assessable rows. Trace-level rate: denominator = traces with >= 1
assessable row; a trace holds if the rule holds on every one of its assessable rows.

Rule identity (for the stability report): a rule is identified by its position in the EIM rule list after step C
(the same list, the same Rule objects, for all four calibration sets), so the four dropped sets share one universe.
"""
import os, sys
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from src import mutation as mu
from pcap_val import validate_mutator as VM
from bridge import synth, stats as ST

MIN_ROWS, MIN_TRACES, HOLD = 30, 30, 0.999
SEED_M = (3001, 3002)
SEED_ATTRIBUTION = 3003
SEEDS_STABILITY = ((3101, 3102), (3201, 3202), (3301, 3302))
STEPD_SEEDS = {3001, 3002, 3003, 3101, 3102, 3201, 3202, 3301, 3302}
GATE_MARGIN = 0.05
N_PER_FAM = 150


def _knobs(rng, L, n):
    u = rng.random((n, 3))
    pad = np.floor(u[:, 0] * L[:, 0]); k = np.floor(u[:, 1] * (L[:, 1] + 1)).clip(max=L[:, 1])
    al = 1 + u[:, 2] * (L[:, 2] - 1); S = rng.choice([0.0, 40.0, 400.0], n)
    return pad, k, al, S


def traces(trace_seed, n_per_fam=N_PER_FAM):
    assert trace_seed in STEPD_SEEDS or trace_seed < 2000, "step D uses its own seeds only"
    return synth.gen_flows(trace_seed, n_per_fam)


def build_set(ds, trace_seed, knob_seed, extract_fn, n_per_fam=N_PER_FAM, flows_cls=None):
    """-> dict(X (3n x F), src (3n), kind (3n: 0 unmutated, 1, 2 = draw), knobs, flows)."""
    flows, fam, cls = flows_cls if flows_cls is not None else traces(trace_seed, n_per_fam)
    n = len(flows); L = mu.limits(cls, "high"); rng = np.random.default_rng(knob_seed)
    F, X0 = extract_fn(flows, ds); Xs = [X0]; kn = []
    for d in (1, 2):
        pad, k, al, S = _knobs(rng, L, n)
        mf = [VM.mutate(f, pad[i], k[i], al[i], S[i], (), "v2") for i, f in enumerate(flows)]
        Xs.append(extract_fn(mf, ds)[1]); kn.append(dict(draw=d, pad=pad, k=k, alpha=al, S=S))
    return dict(F=F, X=np.concatenate(Xs), src=np.tile(np.arange(n), 3), kind=np.repeat([0, 1, 2], n), knobs=kn,
                flows=flows, cls=cls, fam=fam)


def build_attribution(ds, flows_cls, extract_fn, seed=SEED_ATTRIBUTION):
    """Seed 3003: three single-knob draws on the seed-3001 traces (padding only, dummies only, dilation only).
    One u = rng.random((n, 3)) and one S = rng.choice([0, 40, 400], n) are drawn; each single-knob set uses one column."""
    flows, fam, cls = flows_cls; n = len(flows); L = mu.limits(cls, "high"); rng = np.random.default_rng(seed)
    pad, k, al, S = _knobs(rng, L, n); z = np.zeros(n); one = np.ones(n)
    out = {}
    for name, (p_, k_, a_, s_) in (("padding only", (pad, z, one, z)), ("dummies only", (z, k, one, S)),
                                   ("dilation only", (z, z, al, z))):
        mf = [VM.mutate(f, p_[i], k_[i], a_[i], s_[i], (), "v2") for i, f in enumerate(flows)]
        out[name] = extract_fn(mf, ds)[1]
    return out


def rule_stats(rule, X, src):
    a, v = rule.evaluate(X); n = int(a.sum()); h = int((a & ~v).sum())
    tr = np.unique(src[a]); ntr = len(tr)
    bad = np.unique(src[a & v]); hold_tr = ntr - len(bad)
    return dict(rows=n, traces=ntr, row_hold=(h / n) if n else None, trace_hold=(hold_tr / ntr) if ntr else None,
                violating_rows=n - h)


def criterion(rules, X, src):
    """-> dict rule_id -> stats with 'status' in {'dropped', 'calibrated-retained', 'not calibrated'}."""
    out = {}
    for r in rules:
        s = rule_stats(r, X, src)
        if not r.parsed:
            s["status"], s["reason"] = "not calibrated", "rule not evaluable (unparsed)"
        elif s["rows"] < MIN_ROWS or s["traces"] < MIN_TRACES:
            s["status"] = "not calibrated"
            s["reason"] = f"assessable on {s['rows']} rows from {s['traces']} traces (needs >= {MIN_ROWS} and >= {MIN_TRACES})"
        else:
            s["status"] = "dropped" if s["row_hold"] < HOLD else "calibrated-retained"
        out[r.id] = s
    return out


def jaccard(a, b):
    a, b = set(a), set(b)
    return 1.0 if not a and not b else len(a & b) / len(a | b)


def stability(dropped_sets):
    """dropped_sets: [set of rule ids] in the order (3001,3002), (3101,3102), (3201,3202), (3301,3302)."""
    names = ["3001/3002", "3101/3102", "3201/3202", "3301/3302"]
    pairs = {}
    for i in range(4):
        for j in range(i + 1, 4):
            pairs[f"{names[i]} vs {names[j]}"] = jaccard(dropped_sets[i], dropped_sets[j])
    mean = float(np.mean(list(pairs.values())))
    allr = set().union(*dropped_sets)
    count = {r: sum(r in s for s in dropped_sets) for r in allr}
    return dict(pairwise_jaccard=pairs, mean_pairwise_jaccard=mean, reading="unstable" if mean < 0.5 else "stable",
                times_dropped=count,
                dropped_by_M_kept_by_two_or_more_others=sorted(r for r in dropped_sets[0] if sum(r not in s for s in dropped_sets[1:]) >= 2),
                dropped_by_all_four=sorted(r for r in allr if count[r] == 4),
                dropped_by_exactly_one=sorted(r for r in allr if count[r] == 1))


def gate_decision(upper95):
    return upper95 is not None and upper95 <= GATE_MARGIN


def gate(v_n4, v_n3, cluster):
    """Interpretability gate: one-sided 95% upper bound of V1(N4) - V1(N3) (pairs: each N4 flow with its own unmutated
    trace in N3; clustered by source flow) must be <= 0.05 (exactly 0.05 passes)."""
    est, lo, hi = ST.cluster_bootstrap(np.asarray(v_n4, bool), np.asarray(v_n3, bool), cluster)
    return dict(V1_N4=float(np.mean(v_n4)) if len(v_n4) else None, V1_N3=float(np.mean(v_n3)) if len(v_n3) else None,
                difference=est, upper95=hi, margin=GATE_MARGIN, pairs=int(len(v_n4)),
                source_flows=int(len(np.unique(cluster))), passed=bool(gate_decision(hi)))


def run(rules, ds, extract_fn, n_per_fam=N_PER_FAM, with_stability=True, with_attribution=True):
    """Full step D on one dataset profile. -> (report, sets dict with R_cal / R_uncal / dropped rule ids, M)."""
    mu.configure(ds)
    M = build_set(ds, *SEED_M, extract_fn, n_per_fam)
    crit = criterion(rules, M["X"], M["src"])
    dropped = sorted(i for i, s in crit.items() if s["status"] == "dropped")
    R_cal = sorted(i for i, s in crit.items() if s["status"] == "calibrated-retained")
    R_uncal = sorted(i for i, s in crit.items() if s["status"] == "not calibrated")
    rep = dict(seeds=dict(M=list(SEED_M), attribution=SEED_ATTRIBUTION, stability=[list(p) for p in SEEDS_STABILITY]),
               M_rows=int(len(M["X"])), M_traces=int(len(np.unique(M["src"]))),
               criterion=dict(min_rows=MIN_ROWS, min_traces=MIN_TRACES, hold=HOLD),
               counts=dict(rules=len(rules), dropped=len(dropped), calibrated_retained=len(R_cal), not_calibrated=len(R_uncal)),
               rules={})
    for r in rules:
        rep["rules"][r.id] = dict(rule=r.line, condition=r.cond, type=r.typ, features=r.vars, **crit[r.id])
    if with_attribution:
        A = build_attribution(ds, (M["flows"], M["fam"], M["cls"]), extract_fn)
        for rid in dropped:
            r = rules[rid]; att = {}
            for name, XA in A.items():
                a, v = r.evaluate(XA); n = int(a.sum())
                att[name] = dict(assessable=n, violation_rate=(float(v.sum()) / n) if n else None)
            rates = {k: v["violation_rate"] for k, v in att.items() if v["violation_rate"] is not None}
            breaking = sorted(k for k, v in rates.items() if v > 1 - HOLD)
            rep["rules"][rid]["attribution_seed_3003"] = dict(per_mutation=att, broken_by=breaking or ["none of the single mutations"])
    stab = None
    if with_stability:
        dsets = [set(dropped)]
        for ts, ks in SEEDS_STABILITY:
            Ms = build_set(ds, ts, ks, extract_fn, n_per_fam)
            c = criterion(rules, Ms["X"], Ms["src"]); dsets.append({i for i, s in c.items() if s["status"] == "dropped"})
        stab = stability(dsets)
        stab["times_dropped"] = {str(k): v for k, v in sorted(stab["times_dropped"].items())}
        rep["stability"] = stab
    rep["lists"] = dict(dropped=[rules[i].line for i in dropped], calibrated_retained=[rules[i].line for i in R_cal],
                        not_calibrated=[rules[i].line for i in R_uncal])
    return rep, dict(dropped=dropped, R_cal=R_cal, R_uncal=R_uncal, R_D=sorted(R_cal + R_uncal)), M
