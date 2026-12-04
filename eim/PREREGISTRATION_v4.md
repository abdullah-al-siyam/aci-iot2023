# EIM — pre-registration v4 (FROZEN)

Status: FROZEN 2026-12-04 (draft written the same day), after all v3 primary results were reported (`eim/RESULTS_v3.md`). v3 stays frozen
(manifest SHA-256 `488b0af2…3f13f38`, tag `eim-v3-freeze`); no v3 result is re-labelled, edited or replaced.
v4 tests three fixes that the v3 diagnosis motivated, on FRESH data that no version of EIM has seen.

## 0. Result classes
| Class | What | Example |
|---|---|---|
| v3 primary | frozen v3 results, unchanged | V2 36/64, V9 G1 not recovered |
| v4 primary | criteria W1–W7 below, on fresh data unless marked "not fresh" | W1, W3 |
| exploratory | anything else, labelled so (e.g. v4 predicates re-applied to v3 outputs) | `eim/out/v4/semantic_rescore_v3_*.json` |

## 1. Why v4 (from the v3 record, `RESULTS_v3.md`)
* Sample-std convention missed four times. Lab (12 variants) and CSE G1: the relation was mined but removed by the
  support threshold max(500, 5% of the hold-out half): conditional rules live on small sub-populations (two-packet
  flows with unequal lengths: CSE 633 rows; lab backward ~530 rows < 1,400). ASEADOS seed 2: found in the equivalent
  form `1.414·(max − mean)`, rejected by the regular-expression predicate.
* Four lab variants (subflow=floor x flags=count) did not finish in 11 h: time goes to the symbolic derivation search
  (sympy `together`/`cancel`, repeated for the same rule/combination in the greedy and irredundancy passes).

## 2. What changes (exactly three changes; everything else is v3)
Unchanged: miner `eim/v3/mine_v3.py` (grammar, thresholds, tolerance 1e-3, hold share tau), units, copy classes,
rewrite, admissibility tests other than C2, perturbation, scope, calculus D (depth 2, domain guard), order rules.

**C1 Speed (no change of output).** `eim/v4/reduce_v4.py` = `reduce_v3.py` + memoisation: sympy equations, free
symbols, solved forms, denominators, lambdified functions, the outcome of each (rule, ordered combination) check,
and a numeric probe that skips sympy `cancel` when lhs/rhs provably varies (values at probe points differ in 40-digit
arithmetic; any doubt falls back to the exact v3 path). Requirement, checked BEFORE the freeze: with C2 switched off
(`EIM_V3_COMPAT=1`), v4 output equals the stored v3 output field by field (log, dropped, copies, copy flags, global
and conditional basis, order rules, derived, depth) on every input listed in `eim/out/v4/speed/IDENTITY_CHECK.json`
(frozen with this file). If any differs, v4 is not frozen.

**C2 Informative support for conditional-difference rules.** A rule `if v = m: x = c·(y − w)` is admissible with
>= 500 informative rows on the hold-out half (rows with v = m and y != w; this is already the rule's support set in
v3), without the additional 5%-of-half fraction. All other kinds keep max(500, 5%). The permutation (vacuity),
non-degeneracy, unit and validity tests still apply to these rules.

**C3 Semantic recovery predicates (one scorer for EIM and baselines).** `eim/v4/semantic.py`. A relation expresses
value a of switch s ∈ {std ddof, first-packet duplication, subflow} for target t iff (W1) it mentions t and another
feature; (W2) on witness flows (6,000 synthetic packet sequences, seed 4242, extracted by the parameterised
reference extractor `eim.lab.features` with s = a) restricted to t's support it is defined on >= 50% of rows and
holds on >= 99.9%; (W3) on the SAME packets extracted with the alternative value it fails on >= 50% (it
discriminates); (W4) on the real hold-out half restricted to t's support it holds on >= 99.9%. Support of
`d_len_std`: d_pkts = 2 and d_len_max != d_len_min; other targets: all rows. Assessability: std needs >= 500 such rows
on the hold-out half in at least one direction (recovered if some assessable direction is); subflow needs every
discoverable target (>= 5 distinct values on the discovery half) recovered; duplication is assessable whenever both
mean features exist. Order/domain conventions (lab flags, ACI H4, CSE G4, G4b, G5) keep their v3 predicates. EIM
output enters the scorer exactly as in v3's same-scorer check (`semantic.eim_relations`: bases, derived relations,
order rules, copy classes as equalities). The v3 regular-expression predicates are computed and reported beside the
v4 ones for every output. Readiness: `eim/v4/test_semantic.py`, 15/15 synthetic cases (equivalent forms accepted;
wrong coefficient, wrong direction, coincidental flag-count forms and the alternative convention rejected).

**Lab size.** 12,000 flows per family (v3: 8,000), so that the backward two-packet population is about 800 rows on
the hold-out half (v3 diagnosis: ~530). In the lab families, forward two-packet flows always have equal lengths, so
the forward direction is expected to be not assessable.

## 3. Data
| Set | Role | Fresh? |
|---|---|---|
| Lab, seeds 31 (discovery), 32 (check), 33 (random flows); 16 variants | W1, W2 | fresh (v3 used 21/22/23) |
| CSE-CIC-IDS2018 `Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv` | W3 | fresh (v3 used Wednesday 14-02) |
| ACI-IoT-2023, ASEADOS seed 0 | W5 | NOT fresh (same data as v3; regression check only) |
| UNSW-NB15, CICIoT2023, UWF-ZeekData22 | — | not re-run (no v4 change concerns them; v3 results stand) |
The CSE file is read with the frozen v3 reader (`eim.mine._read_cse`) and split as `eim.mine.load` (seed 0); its
SHA-256 is in the v4 manifest; it is not opened for analysis before the freeze.

## 4. Lab design
As v3 V2/V3 (`eim/v3/lab_v3.py`) with the seeds and size above; runner `eim/v4/lab_v4.py`. Compute cap: 6 h per
variant on the 2-CPU analysis machine (or a Kaggle session); a variant over the cap is "not finished" and its four
conventions count as not recovered.

## 5. Primary criteria (v4), fixed before any v4 run
| ID | Criterion | Pass if |
|---|---|---|
| W1 | Lab planted-convention recall (seed 31) | no assessable convention missed AND >= 56 of 64 assessable; all 16 variants finish within the cap |
| W2 | Lab precision (seed 33 random flows) | as v3 V3: in every variant >= 90% of global-basis rules hold; empty basis = not passed |
| W3 | CSE-CIC-IDS2018 Thursday (fresh) | every prediction G1–G5 confirmed by its direct test on the hold-out half (`cse_direct`, unchanged) is recovered (G1–G3 semantic, G4/G4b/G5 v3 predicates); unconfirmed = not assessable; none confirmed = W3 not assessable |
| W4 | Speed | every lab variant and dataset run of v4 finishes within the cap; runtimes reported against v3 |
| W5 | ACI, ASEADOS re-run (NOT fresh) | H1–H4 all recovered (H1–H3 semantic, H4 v3) — a regression check, not new evidence |
| W6 | Audit validity without a second person (`eim/v4/audit/label_validity.py`) | the 129 v3 basis rules keep their SEALED first-author labels (`labels_author.json`, SHA-256 in the manifest). Each rule is tested on data it has never seen: T1 synthetic witness traffic from the reference extractor with the dataset's settings (ACI, ASEADOS, CSE-2018 rules), T2 the fresh Thursday hold-out half (CSE-2018 rules). Assessable: all features present and >= 100 condition-satisfying defined rows; holds: >= 99.9%. Pass if >= 90% of assessable definitional/convention rules hold and >= 50% of assessable artefact rules fail. Cohen's kappa between label-implied prediction and observed behaviour reported with bootstrap 95% CI. A second human labeller is NOT used (none available); if one becomes available later, human-human kappa is exploratory |
| W7 | Baselines on fresh data (descriptive) | Daikon B1 / B2 (A3 options) on the W1/W3 inputs, scored with the SAME semantic scorer as EIM (`eim/v4/score_baselines_v4.py`): recall, precision, size, runtime. PySR is not re-run in v4; its v3 outputs are re-scored with the v4 scorer as exploratory |

## 6. Expectations written before any v4 run (so that surprises are visible)
* W1: ddof assessable through the backward direction only; if the backward two-packet population on the seed-31
  hold-out half is < 500 rows, ddof is not assessable there and W1 fails on assessability — reported as such.
* W3: G1 depends on how many forward two-packet flows with unequal lengths the Thursday file has; if < 500, G1 is
  not assessable (not a failure of EIM). G4b (flag-column mapping) is expected to repeat if the same build made the file.
* C2 may enlarge the conditional basis; its size is reported, and W2 stays as stated.

## 7. Audit protocol (W6)
The first author's labels (convention / definitional / artefact, with one-line reasons) were produced by fixed rules in `eim/v4/audit/build_audit.py` and sealed (SHA-256 `c709bd2c54bfca364b9df4843fd477822a3b1e0a55d40c746a5f971fed032704`) before any v4 data was read. W6 checks whether these labels PREDICT behaviour on unseen traffic, which needs no second rater and cannot be influenced by the labeller after the freeze. Readiness was checked on made-up rules only (no audit item was evaluated before the freeze). The blind sheet for a human labeller stays available; its result, if any, is exploratory.

## 8. Freeze procedure
1. Identity check C1 complete (`IDENTITY_CHECK.json`, all identical); `test_semantic` 15/15; v3 synthetic and
   negative tests re-run against `reduce_v4` (C2 on) and reported; lab smoke run (seeds 911–913).
2. The Thursday CSE file is placed at its path (not opened).
3. `python3 -m eim.v4.freeze_v4 --make` writes `eim/PREREGISTRATION_v4.sha256` (this file, audit files, identity
   record, the import closure of every v4 entry point, the Thursday file, the ACI/ASEADOS files, the SHA-256 of the
   v3 manifest, environment versions).
4. The manifest hash is posted publicly (GitHub commit + tag `eim-v4-freeze`) BEFORE the first v4 run.
5. Runs only through `eim.v4.run_v4`, `eim.v4.lab_v4`, `eim.v4.score_baselines_v4` (each verifies the manifest).
The gate is an accidental-execution guard, not a security boundary; the public hash is the record.

## 9. Amendments
Any change after the freeze is a new file (`AMENDMENT_v4_B1.md`, …), hashed and posted before re-running; both
results are reported. No criterion is changed after its result is seen.
