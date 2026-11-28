# EIM v3 — fair-baseline protocol (criterion V8). Hashed with PREREGISTRATION_v3.

Date: 2026-11-28 (draft, not in force until hashed). Purpose: compare EIM with invariant-inference and symbolic-
regression tools on the SAME inputs, ground truth and budgets, and report the comparison descriptively (V8 has no
pass threshold). No baseline configuration may be changed after any baseline or EIM v3 result is seen; a needed
change is an amendment with its reason, and both results are reported.

## 1. Inputs (identical for every method)
* Datasets: ACI-IoT-2023, ASEADOS-SDN-IoT (known conventions H1–H4); the 16 lab variants (seed 21, planted
  conventions); CSE-CIC-IDS2018 (G1–G5, only predictions confirmed by their direct tests).
* Rows: the discovery half produced by `eim.mine.load(ds, seed=0)` (50,000 rows) — for the lab, `eim.lab.split` of
  the seed-21 extraction. The hold-out half is used only for scoring. The SHA-256 of every exported input matrix is
  recorded with the results.
* Features: the same numeric feature list EIM receives (identifiers, timestamps and labels excluded).

## 2. Methods and configurations
| ID | Method | Configuration (fixed now) |
|---|---|---|
| B1 | Daikon, default | Daikon 5.9.0 release, one program point per dataset, `int` for integer-valued columns and `double` otherwise, default invariant set, no splitters, no derived variables (as run on 2026-11-26 for ACI/ASEADOS: `eim/daikon/`) |
| B2 | Daikon, augmented ("oracle vocabulary") | B1 plus: splitter file with `fwd_pkts == 2` and `bwd_pkts == 2`; extra declared variables n = fwd_pkts+bwd_pkts, n−1, n+1, and products of every pair of flag-count variables. This hands Daikon the vocabulary EIM must find itself, so B2 is favoured, and is reported as such |
| B3 | DIG (github.com/dynaroars/dig, commit 6d7da89) | trace mode on a semicolon CSV, variables typed `D`; run 1 default options; run 2 `-maxdeg 2`. DIG works with exact arithmetic, so values are passed as stored (no rounding); a run that does not finish in the budget is reported "did not finish" with any partial output |
| B4 | PySR (pysr 1.5.9) | one regression per target feature; targets = every feature that is the left-hand side of a ground-truth relation (an oracle choice that favours PySR) and, in a second run, every feature; operators + − × ÷, floor, sqrt, square; maxsize 20; niterations 100 or the time cap, whichever comes first; 5,000-row random subsample of the discovery half (seed 0); deterministic mode, serial, random_state 0. The all-features run is done for ACI and ASEADOS only |
| A1–A5 | EIM v3 ablations (exploratory, not primary) | A1 no offset terms; A2 no copy rewrite (v2 drop); A3 depth d = 0 (no derivation calculus); A4 no unit check; A5 no non-degeneracy and no within-support permutation test. Everything else as the frozen v3 |
| E | EIM v3 | the frozen protocol, depth 2 |

## 3. Budget and environment
* Per method and dataset: 1 run, wall-clock cap 6 h (PySR: 120 s per oracle target, 60 s per target in the
  all-features run).
* The machine, OS, CPU, RAM, software versions and the exact command are recorded with each run. Methods that
  cannot be installed in the analysis environment (Daikon needs a Java build; PySR needs Julia) are run on another
  machine with the same exported inputs (hash-checked) and the same caps; this is stated per result. Daikon (B1,
  B2) and PySR (B4) are run by `eim/v3/kaggle_baselines.ipynb` on a Kaggle CPU session (hashed with this protocol);
  inputs come from `eim/v3/export_baselines.py`; DIG (B3) and EIM run in the analysis environment.

## 4. Scoring (same predicates for every method)
* **Recall**: ground-truth conventions stated by the method, judged by the same predicates as EIM (V1: H1–H4 with
  the v3 strictness, including direction and numerator matching; V2 lab predicates; V9 G1–G5). For outputs that are
  not in EIM's rendering, a relation counts if it is algebraically equivalent (SymPy `simplify` of the difference is
  0, constants within 1e-3 relative) to the predicate's relation and holds on >= 99.9% of its support on the
  hold-out half. Equivalence judgements are logged per relation.
* **Precision**: share of the method's output relations that hold on >= 99.9% of their support on the hold-out half
  (lab: also on the seed-23 random flows, as V3).
* **False discovery rate**: 1 − precision.
* **Redundancy**: share of output relations derivable from the other output relations under EIM's calculus D with
  depth 2, measured on relations that can be parsed into EIM's relation forms; the number that cannot be parsed is
  reported, and redundancy is "not measured" for a method if fewer than half can be parsed.
* **Size**: number of output relations (Daikon/DIG invariants, PySR Pareto-front equations with error <= 1e-6).
* **Runtime**: wall-clock seconds, including any preprocessing the method needs.

Implementation: `eim/v3/score_baselines.py` (hashed). Operational reading of "algebraically equivalent": a
relation is accepted for a convention if its variables are a subset of the convention's allowed variables (same
direction; matched numerator), it contains the convention's target, and it holds on >= 99.9% of the convention's
support on the hold-out half. PySR equations are scored on the same rule (target as left-hand side).

## 5. Reporting
One table per dataset group with all metrics for B1–B4, A1–A5 and E; no ranking claim beyond the measured numbers.
B2 and B4 are labelled "favoured by oracle information". Methods that did not finish are listed with the reason.
