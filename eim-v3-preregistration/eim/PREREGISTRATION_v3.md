# EIM — pre-registration v3

Status: FROZEN 2026-11-28. Hashed together with the code and the study input data (section 8; manifest
`eim/PREREGISTRATION_v3.sha256`). The study entry points `eim.v3.run_v3`, `eim.v3.lab_v3 run/score`,
`eim.v3.export_baselines` and `eim.v3.score_baselines` refuse to run unless the manifest verifies (an
accidental-execution guard, section 8). Before the freeze only synthetic data, non-study smoke seeds, and the headers /
Parquet metadata of the new input files were used. Any later change is an amendment (section 7).

## 0. Result classes (how every number will be labelled)
| Class | Meaning | Examples |
|---|---|---|
| Historical | Results of v1, v1.1, v2, v2.1, v2.2; never edited | D1 6/8 (v2), lab C1 56/64 (v2.2), ASEADOS D3 66.7% |
| v3 primary | First run of the frozen v3 protocol on each dataset, criteria below | V1–V9 |
| Exploratory | Anything else: bug traces, depth sensitivity, extra analyses, post-hoc tests | UNSW `rate` direct test, d = 1 and d = 3 runs |

Known deviations of the historical code are recorded in `DEVIATIONS.md` and are not corrected retroactively.

## 1. Question
Can EIM discover candidate relations among flow features, separate extractor invariants from correlations and
artefacts, reduce them to an irredundant basis under a stated derivation calculus, and verify them against the
extractor that produced the data?

## 2. Datasets and their roles (evidence is not pooled across roles)
| Dataset | Extractor | Role | Ground truth |
|---|---|---|---|
| ACI-IoT-2023, ASEADOS-SDN-IoT | CICFlowMeter builds | Known-convention recovery | H1–H4 (PREREGISTRATION.md) |
| Controlled lab, 16 variants | Reference extractor (pcap_val) | Planted conventions, precision | Switch values; seed 21: 7 families x 8,000 flows (discovery, V2); seed 22: same size (secondary hold check, reported only); seed 23: 20,000 random flows (V3). Runner `eim/v3/lab_v3.py` |
| UNSW-NB15 | Argus + Bro | Second extractor; NOT blind for `rate` (seen post hoc) | NUSW-NB15_features.csv |
| CICIoT2023 | Window statistics (DPKT) | Window features; documentation check | Neto et al. 2023 feature table |
| CSE-CIC-IDS2018, file `Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv` | CICFlowMeter (2018 build) | Same-tool generalisation (V9) | `CSE2018_GROUND_TRUTH.md`: G1–G5 predicted from the 2018 CICFlowMeter source (commit 50d668d) and the published audits, each confirmed by a direct test before it counts |
| UWF-ZeekData22, earliest weekly Parquet (selected by rule 2.1, `THIRD_DATASET_SELECTION.md`) | Zeek conn log | Blind, untouched (V6) | Zeek `Conn::Info` documentation |

2.1 Third-extractor rule (fixed now, applied before looking at any data).
Search universe: the 89 datasets of Goldschmidt & Chudá, "Network Intrusion Datasets: A Survey, Limitations, and
Recommendations", Computers & Security 2025 (arXiv:2502.06688v3), plus the list `additional_datasets.md` of its
official repository (github.com/xGoldy/nid-datasets) at the commit current on the day v3 is hashed (commit id
recorded in the manifest notes). Eligible: (a) flow features produced by an extractor other than any CICFlowMeter
build and other than Argus/Bro (UNSW-NB15) and DPKT windows (CICIoT2023); (b) a public per-feature description;
(c) >= 100,000 flows available as CSV/Parquet; (d) obtainable by the team without a data-use agreement that forbids
publication of derived rules. Eligibility is judged from the survey tables and dataset web pages only.
Tie-break among eligible datasets: most recent release year; then most flows; then alphabetical by name.
The chosen dataset's data are not opened until v3 is hashed; the selection record (eligible list, reasons for
exclusion, winner) is written and hashed with v3.

## 3. Splits
As v1.1: discovery and hold-out halves of 50,000 rows each, seed 0. Stability: seeds 1 and 2.

## 4. Discovery
4.1 The v1.1 grammar, thresholds and screening are unchanged (TOL 1e-3; hold 0.999; MIN_SUPPORT 500;
MIN_SUPPORT_FRAC 0.05; MIN_DISTINCT 5; N_SCREEN 512; dedupe by structure).
4.2 Offset terms. For every term u (single feature or sum of two features) whose summands are all integer counts
(unit map, `count=True`), add u + k for k in {-2, -1, +1, +2}. A shifted term is defined only on rows where
u + k > 0. Shifted terms are used in: ratio forms with g in {u, 1/u}; inverse forms x = c·(u+k)/y; tight
inequalities x <= u + k (equality on >= 1% of rows). Not in floor forms (they keep their own k in {-1, 0, 1}).
4.3 Integer test: a feature is integer if every discovery value is within 1e-9 of an integer (as v1.1).
4.4 Units. `eim/v3/units.py`, built from documentation only: time (T) and bytes (B) are dimensions; packet,
connection and event counts are dimensionless; scale factors are absorbed by constants and not checked.
Unknown or nominal features: relations using them skip the check and carry the flag `unit-unchecked`.
Per form: sums need equal units in both summands; an offset u+k needs u dimensionless; ratio, inverse and
power forms need dim(lhs) = dim(c·rhs) up to the absorbed constant; floor x = floor(y/(u+k)) needs
dim(x) = dim(y) − dim(u), and k != 0 needs u dimensionless. (So subflow_fwd_byts = floor(fwd_bytes / n) — the
documented CICFlowMeter convention H3, bytes = bytes / count — is unit-consistent and kept; floor(time / count) as
a byte count, and an offset on a byte divisor, are rejected.) Cases: floor(bytes/count) -> bytes,
floor(bytes/bytes) -> dimensionless, floor(time/count) -> time; any other lhs unit is rejected. Binary domains
x ∈ {0,1} and exclusions need dimensionless features.
Quantisation convention: the canonical unit of every feature is the unit in which the dataset stores it (recorded
per dataset in the unit-map review, item 9). No feature is rescaled anywhere in the pipeline and the floor form has
no constant, so a floor relation is a claim about the extractor's integer convention in its stored units only; it
is not claimed to hold after a unit change (e.g. bytes -> kilobytes).
Forward and backward features of the same kind get the same unit (draft fix 2026-11-28 after review: Fwd/Bwd
Packet/Bulk Avg are averages -> dimensionless, not integer counts, so no offsets; Fwd/Bwd Bulk Rate Avg -> bytes per
time). The full map is reviewed against each dataset's documentation before the freeze (item 9).

## 5. Reduction (code: `eim/v3/reduce_v3.py`)
5.1 Copy classes: two features match if (i) their units are compatible — equal dimensions when both are known;
if either unit is unknown the match is allowed and the class carries the flag `unit-unchecked` — and (ii) they are
equal under the SYMMETRIC tolerance |a − b| <= TOL·max(1, |a|, |b|) on >= 99.9% of both halves (the v1.1 `close`
scales by one side only, which made matching depend on column order). Classes are built
greedily in column order and are pairwise-consistent: a feature joins the first class all of whose members it
matches, otherwise opens a new class (no transitive merging through a chain A~B~C with A not~C). Representative
= first member in column order. Every relation is REWRITTEN with representatives at the spec level; a term that would contain two members
of one class is dropped as "collapsed"; a relation whose lhs appears on its rhs after rewriting is dropped as
"self-referential" (copy rules and near-copies), and so is an exclusion whose two features rewrite to the same
representative; duplicates keep the higher discovery hold rate.
5.2 Admissibility, in this order, each with a logged drop reason:
  (a) support >= max(500, 5% of hold-out rows);
  (b) validity: hold rate >= 0.999 (inequalities: 1.0);
  (c) units: inconsistent -> drop;
  (d) non-degeneracy: drop if the most frequent value of lhs(r) on S_r (rounded to 1e-9) covers >= 99% of S_r;
      the condition variable of a conditional rule is excluded; domains and exclusions are exempt;
  (e) empirical non-substitutability, test 1: permuting any one variable (condition variable excluded) among the
      rows of S_r only, seed 0; if the relation still holds -> drop as vacuous;
  (f) test 2: replacing a variable by its most correlated other feature on S_r; if the relation still holds ->
      flag `substitutable:<v>-><w>` (reported, not dropped).
5.3 epsilon-perturbation, equalities: r is dropped if deleting one summand of its term, or its offset, gives an
admissible relation of the same form (same lhs, same y, same g) whose coefficient equals r's within TOL.
Inequalities: x <= u+k is dropped if an admissible x <= u+k' with k' < k exists (the tighter bound implies it),
or an admissible x <= a+k' with k' <= k where u = a+b and b >= 0 on every discovery row.
5.4 Scope: global (support >= 95% of rows), indicator-gated, conditional (as v2).
5.5 Calculus D, depth d = 2 (primary). D1 copy = 5.1. D2 substitution: solve one used rule for a shared symbol
and substitute. D3 field identities with a domain guard applied to EVERY divisor that occurs in r, in each
solved form, in each used rule and in the final lhs/rhs: the divisor must be finite and >= delta_min on >= 99.9%
of S_r, with delta_min = 1 if it is integer-valued, else 1e-9 x its median on S_r; a median <= 0 fails the guard
(a positive lower bound is required, so negative or zero divisors never pass); constant divisors must be > 0. D4 floor rules are atomic (never substituted into or derived). r is derivable
from B' (|B'| <= d) if (i) after substitution lhs/rhs reduces to a constant q with |q - 1| <= (1+TOL)^(|B'|+1) - 1;
(ii) each used rule covers >= 99.9% of S_r; (iii) the substituted relation holds within that tolerance on at
least max(0, 1 - sum_i (1 - h_i^(r))) of S_r, with h_i^(r) the used rule's hold share on S_r.
In (iii) a row agrees if |L − R| <= lim·max(1, |R|) with lim = (1+TOL)^(|B'|+1) − 1; no further tolerance is
added. Implementation note: the code uses this uniform tolerance; per-row condition numbers belong to theorem T1
and its worked example (`eim/t1_example.py`).
Search: for each B' (ordered combinations, size 1..d, each containing at least one rule sharing a symbol with r)
the search enumerates every choice of shared symbol at every substitution step (depth-first) and accepts the first
choice that meets (i)-(iii). Scope of the claim (theorem T2): T2 states that this bounded search is correct —
every accepted derivation is a valid D-derivation of depth <= d that meets (i)-(iii). It does NOT claim that the
search is complete for the closure of D (derivations needing depth > d, intermediate rules outside the candidate
set, or algebraic rearrangements other than the solve-and-substitute steps are not explored).
5.6 Global basis: candidates in order (DL, -support, text); a candidate joins B unless derivable from B. Then an
irredundancy pass from the highest DL down: b is removed if derivable from B \ {b} and every candidate whose
recorded derivation used b is still derivable; otherwise b stays.
5.7 Conditional basis: same procedure with the global basis as prior; a conditional rule may use global rules and
rules with the same condition.
5.8 Order rules: offset and pair implications are already removed by 5.3; then v2 transitive reduction of the
remaining offset-free single bounds.
5.9 Depth sensitivity d = 1 and d = 3: exploratory.

## 6. Primary criteria (v3), fixed before any v3 run
| ID | Criterion | Pass if |
|---|---|---|
| V1 | Known conventions, ACI and ASEADOS | 8/8 hidden rules present in the reduced output (predicates of `eim/v3/eval_reduced_v3.py`; offset-aware: a
bound X_cnt <= n+k with k <= 0 satisfies H4). Stricter than the historical v2 evaluator: H1 needs the condition
count and the three length features of the same direction; ACI H3 needs EVERY documented instance
subflow_x = floor(x/n), x ∈ {fwd_bytes, bwd_bytes, fwd_pkts}, with the target matched to its own numerator — an
instance whose target takes < 5 distinct values on the discovery half cannot be declared by the grammar and is
reported "not discoverable" rather than counted. If at least one instance is discoverable, all discoverable
instances must be recovered; if none is, H3 is "not assessable" (neither pass nor fail) and the report lists
recovered / discoverable / not discoverable. ASEADOS H3 needs all four copy pairs. V1 passes only if all 8 rules are
assessable and recovered; any not-assessable rule makes V1 "not passed (not assessable)". The distinct-value count of
every feature on the discovery half, the discoverable list and the V1 scoring are saved in the run output |
| V2 | Lab planted-convention recall, seed 21 | 64/64 (4 switch values x 16 variants), predicates `recovered_v3` in `eim/v3/lab_v3.py`: ddof needs a same-direction conditional rule with c in [0.70, 0.71] (ddof=1) or [0.495, 0.505] (ddof=0); dup=yes the H2 form with exactly pkt_len_mean, pkt_size_avg, fwd_pkts, bwd_pkts; dup=no the copy pkt_len_mean = pkt_size_avg; subflow=floor every discoverable instance (as V1 H3, four targets) with matched numerators, "not assessable" if none is discoverable; subflow=total all four copy pairs. V2 passes only if all 64 are assessable and recovered (same rule as V1); distinct counts are saved per variant. flags=count predicate: an order rule `X_cnt <= fwd_pkts+bwd_pkts+k`, k <= 0, for some flag X, and `ack_cnt ∈ {0, 1}` absent; a looser bound (k > 0) does not count. Other predicates as v2.2 |
| V3 | Lab precision, seed 23 random-flow set | in every variant, >= 90% of global-basis rules hold (>= 99.9% of their support, inequalities 100%) on the seed-23 random flows (`eim/v3/random_flows.py`) extracted by the same variant; an empty global basis counts as not passed |
| V4 | Audit of the global basis, ACI and ASEADOS separately | >= 80% labelled convention or definitional (same labels as v2 D3) |
| V5 | UNSW-NB15 and CICIoT2023 | runtime <= 60 min each; >= 80% of global-basis rules consistent with official documentation; an empty basis counts as not passed. `rate` recovery is reported as a known-target check, not as blind evidence |
| V6 | Third extractor (blind) | as V5, judged before reading any other analysis of that dataset |
| V7 | Stability, seeds 0/1/2 | V1 holds in every split; global-basis Jaccard >= 0.8 for each pair |
| V9 | CSE-CIC-IDS2018 (same tool, other build) | every prediction G1–G5 confirmed by its direct test on the hold-out half is recovered (predicates `eval_reduced_v3.cse_truth`); unconfirmed predictions are "not confirmed in this file" and not assessable; none confirmed -> V9 not assessable |
| V8 | Fair baselines | descriptive: recall, precision, redundancy, false discovery, size, runtime for Daikon default, Daikon augmented, DIG, PySR and EIM ablations, under the separately hashed baseline protocol |

## 7. Amendments
Any change after hashing is a new file (v3.1, ...) with its reason, registered before re-running; earlier results
stay and are labelled. No criterion is changed after its result is seen.

## 8. Freeze procedure
1. External review of this draft and of `eim/v3/*.py` (spec-code consistency).
2. Close the open items below.
3. Rename to `PREREGISTRATION_v3.md`; run `python3 -m eim.v3.freeze --make`, which writes
   `eim/PREREGISTRATION_v3.sha256` (JSON: UTC time; Python and package versions (numpy, pandas, scapy, sympy,
   torch); SHA-256 of every file in `freeze.frozen_files()` = this file, the baseline protocol, and the
   repository-internal import closure of every v3 entry point computed by `eim/v3/deps.py` — including lazy imports
   inside functions and package __init__ files: data loading and splits `eim/mine.py`, `src/common.py`, the lab
   extractor `eim/lab.py` and the `eim/reduce.py` it imports, the family traffic generator
   `pcap_val/validate_mutator.py` and its `src/mutation.py`, the reference extractor, every v3 module and the two
   test files; because the list is recomputed at verification, a new import makes an older manifest incomplete and
   the gate refuses; and SHA-256 of every study input data file in
   `freeze.DATA` — ACI and ASEADOS cleaned Parquet, UNSW-NB15 CSV, CICIoT2023 CSV, plus CSE-CIC-IDS2018 and the
   third-extractor files once obtained, hashed without being opened for analysis). Freezing refuses if any listed
   code or data file is missing. Lab traffic is generated from frozen code and fixed seeds; the runner records the
   SHA-256 of every extracted feature matrix in its output.
4. Only then run, through `python3 -m eim.v3.run_v3 --ds <dataset>` (checks code and that dataset's files; for the
   CSV datasets also that the loader reads exactly the hashed file) or `python3 -m eim.v3.lab_v3 run|score`.
What the gate is and is not: it is an accidental-execution guard for our own workflow, NOT an enforced restriction.
Calling `mine_v3.mine` or `reduce_v3.reduce_v3` directly bypasses it, and a deliberate edit of the manifest is not
detected. The trustworthy record is the manifest's own hash posted with the timestamp (OSF/Zenodo or a git tag)
before the first run; any later edit to code or data would no longer match that public hash.

## 9. Open items before freeze
Closed 2026-11-28: lab runner (V2, V3) with smoke run; third-extractor selection (`THIRD_DATASET_SELECTION.md`:
UWF-ZeekData22); CSE-CIC-IDS2018 ground truth (`CSE2018_GROUND_TRUTH.md`, criterion V9); unit-map review
(`UNIT_MAP_REVIEW.md`); baseline protocol (`BASELINE_PROTOCOL_v3.md`) with ablation switches A1–A5 in the code.
Still open:
- Obtain the two data files (not opened) and place them at the `freeze.DATA` paths: UWF-ZeekData22 earliest-week
  Parquet and CSE-CIC-IDS2018 `Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv`; CICIoT2023 `Merged01.csv` is
  copied to `data/raw/CICIoT2023/`. Freezing refuses until every listed file is present.
- Final review of this draft by the team (the external reviewer has finished), then rename, `freeze --make`, and
  post the manifest hash publicly (GitHub repository of the team, commit + tag).
Baseline execution: Daikon and PySR on Kaggle (`eim/v3/kaggle_baselines.ipynb`, inputs from
`eim/v3/export_baselines.py`), scored by `eim/v3/score_baselines.py`; all three files are in the manifest.

## 10. Readiness evidence (synthetic only)
`eim/v3/test_synthetic.py` (planted rules, no study data): 9/9 checks pass — offset inverse rule, offset
inequality `ack_cnt <= n-1`, copy rewrite (no non-representative feature in output), degenerate lhs removed,
unit-inconsistent rate artefact removed, depth-2 derivation of `fwd_iat_tot = 0.5·flow_iat_mean·(n-1)`.
Output: `eim/v3/out/test_synthetic.json`.
`eim/v3/test_negative.py` (wrong things must be rejected): 68/68 pass (26 earlier, 42 added 2026-11-28) — floor bytes = floor(bytes/n), time =
floor(time/n) and dimensionless = floor(bytes/bytes) kept, bytes = floor(bytes/bytes), floor with a time numerator and an offset on a byte divisor rejected; binary domain on a duration rejected; guard rejects
negative, all-zero, 10%-zero and non-positive-median divisors and accepts a positive one; non-transitive copy chain
A~B~C (A not~C) gives two classes; with ack <= n−2 tight, only n−2 is kept (n−1 and n dropped); exclusion between a
feature and its copy dropped; n−1 bound satisfies H4 and flags=count, n+1 does not; gate refuses missing, empty,
file-less, incomplete and tampered manifests and passes a correct one. Output: `eim/v3/out/test_negative.json`.
Added 2026-11-28: mixed-direction H1, wrong-numerator ACI H3, a single ASEADOS copy pair and a single ACI instance
are rejected; copy matching is symmetric (a = 1000, b = 1001.0005 matched in both column orders, which the one-sided
tolerance did not do) and refuses equal-valued time and bytes features, while an unknown unit merges with the flag
`unit-unchecked`; the stronger chain test asserts A = B and C separate; V2 lab predicates reject mixed direction, the
wrong ddof coefficient, a wrong subflow numerator and three of four copy pairs; V3 refuses an empty basis and uses the
90% threshold; the gate refuses a dataset absent from the manifest, a data file changed after freeze, and a freeze
with a missing data file; H3 with no discoverable instance is not assessable and blocks a pass, the H3 detail lists
recovered / discoverable / not discoverable; the manifest scope contains src/mutation.py and eim/reduce.py, a lazy
import inside a function is found, and the environment is recorded. Both tests use only synthetic data and need no
lab or pcap code. Also added: the CSE-CIC-IDS2018 loader maps the 2018 header names and coerces repeated header lines
and "Infinity"; the V9 direct tests confirm planted G1–G5 and reject a broken G4b and G5; V9 predicates use copy
classes and reject a Fwd PSH copy of two flag columns and a looser n bound; Zeek units; ablation A1 removes offsets
only on request; the baseline scorer parses Daikon forms, rejects unparseable lines, and credits H1 only for a
same-direction relation on the D_pkts = 2 support.
Lab pipeline smoke run (`python3 -m eim.v3.lab_v3 smoke`, non-study seeds 901-903, 200 flows per family, 1,500
random flows, two variants): traffic generation, extraction, v3 mining and reduction, and the seed-23-style and
seed-22-style rate computations all ran (about 6 min per variant, almost all in the ratio family). No V2/V3 score was
computed. Output: `eim/out/v3/smoke/lab_smoke.json`.
