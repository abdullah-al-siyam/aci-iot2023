"""W6 (v4 primary): predictive validity of the SEALED first-author audit labels, with no second person.
Each of the 129 v3 basis rules carries a label fixed before this test (labels_author.json, SHA-256 in the manifest).
A definitional or convention rule should keep holding on traffic it has never seen; an artefact should not.
Two independent tests, each run once after the v4 freeze:
  T1 witness traffic: the rule is evaluated on 6,000 synthetic flows (eim/v4/semantic.witness_packets, seed 4242)
     extracted by the reference extractor eim.lab.features with the dataset's settings (semantic.SETTINGS);
     rules of ACI, ASEADOS and CSE-2018 (UNSW, CICIoT: no reference extractor -> not assessable).
  T2 fresh day: rules found on CSE-2018 Wednesday are evaluated on the hold-out half of the Thursday file.
A rule is assessable in a test if all its features exist there and >= 100 rows satisfy its condition and are
defined; it HOLDS if it holds on >= 99.9% of them (tolerance 1e-3 relative, as everywhere). Condition prefixes
("if v = m:") restrict the rows; rules are otherwise converted exactly as semantic.to_scorer.
Criterion: among assessable rules labelled definitional or convention >= 90% hold (in every test where they are
assessable), and among assessable rules labelled artefact >= 50% fail; Cohen's kappa between the label-implied
prediction (hold / fail) and the observed outcome is reported with a 2,000-resample bootstrap CI (seed 0).
  python3 -m eim.v4.audit.label_validity"""
import os, sys, re, json, hashlib
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, ROOT)
D = os.path.dirname(os.path.abspath(__file__))
MIN_ROWS, SHARE = 100, 0.999


def evaluate(rel, F, X):
    """-> (assessable, holds, n_rows)."""
    from eim.v4 import semantic as S
    from eim.v3 import score_baselines as SB
    rows = np.ones(len(X), bool)
    m = re.match(r"^if (\w+) = (-?[0-9.]+): ", rel)
    if m:
        if m.group(1) not in F: return False, None, 0
        rows = X[:, F.index(m.group(1))] == float(m.group(2))
    p = SB.daikon_relation(S.to_scorer(rel), F)
    if p is None or p[0] != "eq": return False, None, 0
    with np.errstate(all="ignore"):
        ok, d = p[2](X)
    d = d & rows & np.isfinite(X[:, [F.index(v) for v in p[1]]]).all(1)
    n = int(d.sum())
    if n < MIN_ROWS: return False, None, n
    return True, bool((ok & d).sum() / n >= SHARE), n


def kappa(pred, obs):
    pred, obs = np.asarray(pred), np.asarray(obs)
    po = (pred == obs).mean(); pe = sum((pred == k).mean() * (obs == k).mean() for k in (True, False))
    return float((po - pe) / (1 - pe)) if pe < 1 else float("nan")


def main():
    from eim.v4 import freeze_v4 as FZ
    FZ.verify(datasets=["cse2018thu"])
    h = hashlib.sha256(open(os.path.join(D, "labels_author.json"), "rb").read()).hexdigest()
    assert open(os.path.join(D, "labels_author.sha256")).read().split()[0] == h, "labels changed after sealing"
    L = json.load(open(os.path.join(D, "labels_author.json")))["labels"]
    items = json.load(open(os.path.join(D, "audit_items_full.json")))["items"]
    from eim.v4 import semantic as S
    from eim.lab import features
    import pandas as pd
    pk = S.witness_packets()
    W = {}
    for ds, st in S.SETTINGS.items():
        df = pd.DataFrame([features(p, **st) for p in pk]); W[ds] = (list(df.columns), df.to_numpy(float))
    from eim.v4.data_v4 import load
    Ft, _, Ht = load("cse2018thu", 0)
    res = []
    for it in items:
        r = dict(id=it["id"], dataset=it["dataset"], relation=it["relation"], label=L[it["id"]]["label"])
        if it["dataset"] in W: r["T1"] = dict(zip(("assessable", "holds", "rows"), evaluate(it["relation"], *W[it["dataset"]])))
        if it["dataset"] == "cse2018": r["T2"] = dict(zip(("assessable", "holds", "rows"), evaluate(it["relation"], Ft, Ht)))
        tests = [r[t] for t in ("T1", "T2") if t in r and r[t]["assessable"]]
        r["assessable"] = bool(tests); r["holds"] = all(t["holds"] for t in tests) if tests else None
        res.append(r)
    A = [r for r in res if r["assessable"]]
    good = [r for r in A if r["label"] in ("definitional", "convention")]; bad = [r for r in A if r["label"] == "artefact"]
    g_share = sum(r["holds"] for r in good) / len(good) if good else None
    b_share = sum(not r["holds"] for r in bad) / len(bad) if bad else None
    pred = [r["label"] != "artefact" for r in A]; obs = [r["holds"] for r in A]
    rng = np.random.default_rng(0); idx = np.arange(len(A))
    bs = [kappa(np.array(pred)[s], np.array(obs)[s]) for s in (rng.choice(idx, len(idx)) for _ in range(2000))] if A else []
    rep = dict(n_items=len(res), n_assessable=len(A), defconv_assessable=len(good), defconv_hold_share=g_share,
               artefact_assessable=len(bad), artefact_fail_share=b_share,
               kappa_label_vs_behaviour=kappa(pred, obs) if A else None,
               kappa_ci95=[float(np.nanpercentile(bs, 2.5)), float(np.nanpercentile(bs, 97.5))] if bs else None,
               pass_=bool(good) and bool(bad) and g_share >= 0.9 and b_share >= 0.5, rules=res)
    json.dump(rep, open(os.path.join(ROOT, "eim", "out", "v4", "W6_label_validity.json"), "w"), indent=1)
    print({k: v for k, v in rep.items() if k != "rules"})


if __name__ == "__main__":
    main()
