# EIM — pre-registration v5 (FROZEN at `freeze_v5 --make`)

Status: written 2026-12-04, after all v4 primary results were reported (`eim/RESULTS_v4.md`). v3 and v4 stay frozen
(manifests 488b0af2… and 9fa00ecd…); no earlier result is re-labelled. v5 is a confirmation round with two changes
motivated by v4 failures, tested on data no version of EIM has seen.

## 0. Result classes
v3 primary, v4 primary (unchanged) · **v5 primary**: criteria Y1–Y6 · exploratory: anything else, labelled.

## 1. Why v5 (from `RESULTS_v4.md`)
* W1/W4 not passed: the 4 subflow=floor x flags=count lab variants took 6.5–7.2 h (> 6 h cap). Profile (exploratory,
  on v4 data): the derivation search spends its time in the numeric probe (sympy xreplace/evalf), in building lhs/rhs
  quotients that the probe then discards, and in repeated substitutions.
* W2 not passed: in those 4 variants the global basis held a second form of the sub-flow rule,
  `subflow_bwd_byts = floor(bwd_bytes / (down_up_ratio+ack_cnt+1))`, next to `floor(bwd_bytes / (fwd_pkts+bwd_pkts))`;
  the divisor coincides with the packet count on the lab families only (fails on 51% of random flows).

## 2. What changes (exactly two; everything else is v4)
**S1 Speed (no change of output).** `eim/v5/reduce_v5.py` = `reduce_v4.py` + memoised substitutions, a node-memoised
40-digit evaluator for the probe (replacing xreplace/evalf; any doubt still falls back to the exact path), and the
quotient lhs/rhs built only when the probe cannot show that it varies. Requirement before the freeze, with D1 switched
off (`EIM_V4_COMPAT=1`): output equal to v4 — field by field against reduce_v4 run on the same machine from the same
inputs, and relation by relation (logs, copy classes, every relation text, kind, scope, support; floats to 1e-9
relative) against the Kaggle v4 output of the slowest variant. Recorded in `eim/out/v5/speed/IDENTITY_CHECK_v5.json`.
(Exploratory finding made while checking: the Kaggle v4 outputs and a re-run here differ in the last digit of fitted
constants and in one order-rule flag, because the miner's floating-point results differ across machines; relation
sets, kinds and logs are identical.)

**D1 Alternative forms.** Two global-basis rules of the same kind (ratio, inverse, floor), with the same target and the
same first operand, that differ only in the term u are two forms of one relation on the observed rows. The simpler u
is kept (fewer features, then smaller |offset|, then term index); the other is listed under `alternative_forms`,
outside the basis, and is not scored. Applied before the conditional basis is built. On every v3/v4 output, D1 would
change only the four v4 lab variants above (exploratory check); rules with different first operands (e.g. the two
definitional flow_duration rules) are untouched.

Unchanged: miner (v3), C2 informative support, semantic predicates (v4), 12,000 flows per family, thresholds.

## 3. Data (all fresh)
| Set | Role |
|---|---|
| Lab seeds 41 (discovery), 42 (check), 43 (random flows); 16 variants | Y1, Y2, Y4 |
| CIC-IDS2017 MachineLearningCSV `Friday-WorkingHours-Morning.pcap_ISCX.csv` (58,316,725 bytes; Hugging Face mirror `c01dsnap/CIC-IDS2017` of the official file; SHA-256 in the manifest) | Y3, Y6 |
CIC-IDS2017 was produced by an older CICFlowMeter build than CSE-CIC-IDS2018, so it is a blind test across builds. Only
its header row was read before the freeze, to write the column map (`eim/v5/data_v5.py`); "Fwd Header Length" appears
twice and the second copy is kept as `fwd_hdr_len_2`.

## 4. Primary criteria (v5), fixed before any v5 run
| ID | Criterion | Pass if |
|---|---|---|
| Y1 | Lab recall, seed 41 | no assessable planted convention missed, >= 56/64 assessable, and every variant finishes within the 6-h cap (now applied by the scorer: a variant over the cap counts all four conventions as not recovered) |
| Y2 | Lab precision, seed 43 random flows | in every variant >= 90% of global-basis rules hold (as v4 W2) |
| Y3 | CIC-IDS2017 (blind, other build) | the CSE-2018 hypotheses G1–G5 are tested directly on the hold-out half (`cse_direct`, unchanged); every hypothesis the data confirm is recovered (G1–G3 semantic, G4/G4b/G5 v3 predicates). Unconfirmed hypotheses are not assessable and are reported as build differences; none confirmed = not assessable |
| Y4 | Speed | every lab variant and the CIC-IDS2017 run finish within 6 h; S1 identity record complete before the freeze |
| Y5 | D1 effect | descriptive: alternative forms per output |
| Y6 | Daikon B1/B2 on the Y1/Y3 inputs, same semantic scorer | descriptive |
A human second labeller (blind sheet + labelling guide) remains exploratory (v4 W6 note).

## 5. Expectations written before any v5 run
Y1: 64/64 as in v4 if all variants finish; the four floor x count variants are expected well under 6 h. Y2: D1 should
remove the v4 artefact; another artefact can still appear. Y3: the 2017 build may differ from 2018 (for example in
flag columns or sub-flow features); such differences show up as unconfirmed hypotheses, not as failures.

## 6. Freeze procedure
Identity record (S1) complete; v3 synthetic/negative suites and `test_semantic` re-run against reduce_v5; lab smoke
(seeds 921–923); `python3 -m eim.v5.freeze_v5 --make`; manifest hash posted (tag `eim-v5-freeze`) before the first run;
runs only through `eim.v5.run_v5`, `eim.v5.lab_v5`, `eim.v5.score_baselines_v5`. Amendments as in v4 sec. 9.
