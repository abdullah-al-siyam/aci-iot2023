# Bridge experiment ROUND 2 (attack model v2.1, extractor conventions r2): study results

Run: manifest SHA-256 a019da919a6bdf5f420e21d9935a406b89dd8346d7c9184c095ad77cafb1d6e6; pipeline SHA-256 84cd5801ad67acfd653d8dc5f81105ed76c4aa4f5fa7439b03772350aea41228 (233 parts).

## Decision

- Claim A (bridge established, 14 components on R_cal): **not established** (11 pass, 2 fail, 1 inconclusive).
- Claim B (R-new, eligible pairs): **not established** (9 pass, 4 fail, 1 inconclusive); not assessed: Claim A not established (section 8); its components are reported for information.
- Interpretability gate: ASEADOS-SDN-IoT passed, ACI-IoT-2023 passed.

## ASEADOS-SDN-IoT

- EIM: 201 rules after step C (discovery halves {'disc': 49793, 'hold': 49794, 'confirm': 43196}).
- Step D: 14 dropped, 143 calibrated and retained (R_cal), 44 not calibrated (R_uncal). Stability: mean pairwise Jaccard 1.000 (stable).
- Classification: R-new within R_cal 4 rules; R-overlap within R_cal 139; witnessed rules in R_uncal 0.
- Gate (R_cal): V1(N4) 0.000, V1(N3) 0.000, upper 95% bound of the difference 0.0000 -> passed. Unfiltered rules (secondary): V1(N4) 0.332, V1(N3) 0.433, upper bound -0.0867.
- Lineage: cross-split duplicate feature vectors {"train-val": 0, "train-test": 0, "val-test": 0}; train before validation before test per class: {'Benign': True, 'Bot': True, 'DDoS': True, 'DoS': True, 'Probe': True}.
- Disjointness: content-identical step D / evaluation traces 17 ({'SYN-flood': 82, 'DNS': 27}); M rows equal to a dataset row 0.

### Claim A components (R_cal; B2 on the flows the attack changed)

| Component | Verdict | Pairs | V1 attack/treatment | V1 source/control | Difference | 95% bound used | Margin | Coverage flag |
|---|---|---|---|---|---|---|---|---|
| B1 | pass | 1500 | 1.000 | 0.000 | 1.000 | lower 1.000 | 0.5 |  |
| B2 T2 PS-BB medium vs LGBM | fail | 1412 | 0.465 | 0.000 | 0.465 | upper 0.487 | 0.05 |  |
| B2 T2 PS-BB high vs LGBM | fail | 1403 | 0.435 | 0.000 | 0.435 | upper 0.456 | 0.05 |  |
| B2 T2 PS-BB medium vs MLP | pass | 1327 | 0.000 | 0.000 | 0.000 | upper 0.000 | 0.05 |  |
| B2 T2 PS-BB high vs MLP | pass | 1298 | 0.002 | 0.000 | 0.002 | upper 0.004 | 0.05 |  |
| B2 T2 PS-WB high vs MLP | inconclusive | 59 | 0.000 | 0.000 | 0.000 | upper 0.000 | 0.05 |  |
| B3 | pass | 2100 | 1.000 | 0.000 | 1.000 | lower 1.000 | 0.5 |  |

### Claim B components (R-new within R_cal, eligible pairs)

| Component | Verdict | Pairs | V1 attack/treatment | V1 source/control | Difference | 95% bound used | Margin | Coverage flag |
|---|---|---|---|---|---|---|---|---|
| B1 | pass | 1500 | 0.907 | 0.000 | 0.907 | lower 0.894 | 0.5 |  |
| B2 T2 PS-BB medium vs LGBM | fail | 1412 | 0.465 | 0.000 | 0.465 | upper 0.487 | 0.05 |  |
| B2 T2 PS-BB high vs LGBM | fail | 1403 | 0.435 | 0.000 | 0.435 | upper 0.456 | 0.05 |  |
| B2 T2 PS-BB medium vs MLP | pass | 1327 | 0.000 | 0.000 | 0.000 | upper 0.000 | 0.05 |  |
| B2 T2 PS-BB high vs MLP | pass | 1298 | 0.002 | 0.000 | 0.002 | upper 0.004 | 0.05 |  |
| B2 T2 PS-WB high vs MLP | inconclusive | 59 | 0.000 | 0.000 | 0.000 | upper 0.000 | 0.05 |  |
| B3 | fail | 2100 | 0.297 | 0.000 | 0.297 | lower 0.275 | 0.5 |  |

### Final verdicts after the limits of section 4a

| Component | Claim A | Claim B |
|---|---|---|
| B1 | pass | pass |
| B2 T2 PS-BB medium vs LGBM | fail | fail |
| B2 T2 PS-BB high vs LGBM | fail | fail |
| B2 T2 PS-BB medium vs MLP | pass | pass |
| B2 T2 PS-BB high vs MLP | pass | pass |
| B2 T2 PS-WB high vs MLP | inconclusive | inconclusive |
| B3 | pass | fail |

### Secondary and descriptive (no pass/fail)

- secondary R_uncal: B1 pass (diff 0.999); B2 T2 PS-BB medium vs LGBM pass (diff 0.000); B2 T2 PS-BB high vs LGBM pass (diff 0.000); B2 T2 PS-BB medium vs MLP pass (diff 0.000); B2 T2 PS-BB high vs MLP pass (diff 0.000); B2 T2 PS-WB high vs MLP inconclusive (diff 0.000); B3 fail (diff 0.000)
- supplementary R_D: B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.465); B2 T2 PS-BB high vs LGBM fail (diff 0.435); B2 T2 PS-BB medium vs MLP pass (diff 0.000); B2 T2 PS-BB high vs MLP pass (diff 0.002); B2 T2 PS-WB high vs MLP inconclusive (diff 0.000); B3 pass (diff 1.000)
- step D secondary: unfiltered R (all rules after step C): B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.465); B2 T2 PS-BB high vs LGBM fail (diff 0.435); B2 T2 PS-BB medium vs MLP pass (diff 0.000); B2 T2 PS-BB high vs MLP pass (diff 0.002); B2 T2 PS-WB high vs MLP inconclusive (diff 0.000); B3 pass (diff 0.668)
- step D secondary: dropped rules alone: B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM pass (diff 0.000); B2 T2 PS-BB high vs LGBM pass (diff 0.000); B2 T2 PS-BB medium vs MLP pass (diff 0.000); B2 T2 PS-BB high vs MLP pass (diff 0.000); B2 T2 PS-WB high vs MLP inconclusive (diff 0.000); B3 fail (diff -0.126)
- sensitivity: R_cal rules holding on >= 99.9% of N1: B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.465); B2 T2 PS-BB high vs LGBM fail (diff 0.435); B2 T2 PS-BB medium vs MLP pass (diff 0.000); B2 T2 PS-BB high vs MLP pass (diff 0.002); B2 T2 PS-WB high vs MLP inconclusive (diff 0.000); B3 pass (diff 1.000)
- sensitivity: tolerance x0.5 (R_cal): B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.465); B2 T2 PS-BB high vs LGBM fail (diff 0.435); B2 T2 PS-BB medium vs MLP pass (diff 0.000); B2 T2 PS-BB high vs MLP pass (diff 0.002); B2 T2 PS-WB high vs MLP inconclusive (diff 0.000); B3 pass (diff 1.000)
- sensitivity: tolerance x2.0 (R_cal): B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.465); B2 T2 PS-BB high vs LGBM fail (diff 0.435); B2 T2 PS-BB medium vs MLP pass (diff 0.000); B2 T2 PS-BB high vs MLP pass (diff 0.002); B2 T2 PS-WB high vs MLP inconclusive (diff 0.000); B3 pass (diff 1.000)
- V1 on R_cal by set: N1 0.000, N2 0.000, T1 FS-PGD MLP eps=0.3 raw 1.000, T1 FS-PGD MLP eps=0.3 repaired 1.000, T1 FS-PGD MLP eps=0.1 raw 1.000, T1 FS-PGD MLP eps=0.1 repaired 1.000, T2 PS-BB medium vs LGBM 0.438, T2 PS-BB high vs LGBM 0.407, T2 PS-BB medium vs MLP 0.000, T2 PS-BB high vs MLP 0.001, T2 PS-WB high vs MLP 0.000, N3 0.000, N3 (paired with N4) 0.000, N4 0.000, T3 0.000, P1+ 1.000
- Section 7 (faithful vs packets): {"v2 (T3)": {"rows": 2100, "all_features_within_1pct": 0.9319047619047619, "features_used": 62}, "v1 (P1+)": {"rows": 2100, "all_features_within_1pct": 0.0, "features_used": 62}, "oracle_vs_measured_truth": {"unfaithful": 2243, "faithful": 1957, "sensitivity": 0.9362460989745877, "specificity": 1.0}}
- cicflowmeter cross-check: 9450 pairs, agreement 0.9970

## ACI-IoT-2023

- EIM: 205 rules after step C (discovery halves {'disc': 50000, 'hold': 50000, 'confirm': 54985}).
- Step D: 9 dropped, 181 calibrated and retained (R_cal), 15 not calibrated (R_uncal). Stability: mean pairwise Jaccard 1.000 (stable).
- Classification: R-new within R_cal 13 rules; R-overlap within R_cal 168; witnessed rules in R_uncal 0.
- Gate (R_cal): V1(N4) 0.000, V1(N3) 0.000, upper 95% bound of the difference 0.0000 -> passed. Unfiltered rules (secondary): V1(N4) 0.288, V1(N3) 0.390, upper bound -0.0876.
- Lineage: cross-split duplicate feature vectors {"train-val": 0, "train-test": 0, "val-test": 0}; train before validation before test per class: {'Benign': True, 'DNS Flood': True, 'Dictionary Attack': True, 'ICMP Flood': True, 'Recon': True, 'SYN Flood': True, 'Slowloris': True, 'UDP Flood': True}.
- Disjointness: content-identical step D / evaluation traces 17 ({'SYN-flood': 82, 'DNS': 27}); M rows equal to a dataset row 0.

### Claim A components (R_cal; B2 on the flows the attack changed)

| Component | Verdict | Pairs | V1 attack/treatment | V1 source/control | Difference | 95% bound used | Margin | Coverage flag |
|---|---|---|---|---|---|---|---|---|
| B1 | pass | 1417 | 1.000 | 0.000 | 1.000 | lower 1.000 | 0.5 |  |
| B2 T2 PS-BB medium vs LGBM | pass | 1249 | 0.006 | 0.000 | 0.006 | upper 0.010 | 0.05 |  |
| B2 T2 PS-BB high vs LGBM | pass | 1249 | 0.001 | 0.000 | 0.001 | upper 0.002 | 0.05 |  |
| B2 T2 PS-BB medium vs MLP | pass | 1360 | 0.007 | 0.000 | 0.007 | upper 0.011 | 0.05 |  |
| B2 T2 PS-BB high vs MLP | pass | 1360 | 0.001 | 0.000 | 0.001 | upper 0.002 | 0.05 |  |
| B2 T2 PS-WB high vs MLP | pass | 1075 | 0.013 | 0.000 | 0.013 | upper 0.019 | 0.05 |  |
| B3 | pass | 2100 | 1.000 | 0.010 | 0.990 | lower 0.986 | 0.5 |  |

### Claim B components (R-new within R_cal, eligible pairs)

| Component | Verdict | Pairs | V1 attack/treatment | V1 source/control | Difference | 95% bound used | Margin | Coverage flag |
|---|---|---|---|---|---|---|---|---|
| B1 | pass | 1417 | 0.924 | 0.000 | 0.924 | lower 0.912 | 0.5 |  |
| B2 T2 PS-BB medium vs LGBM | pass | 1249 | 0.006 | 0.000 | 0.006 | upper 0.010 | 0.05 |  |
| B2 T2 PS-BB high vs LGBM | pass | 1249 | 0.001 | 0.000 | 0.001 | upper 0.002 | 0.05 |  |
| B2 T2 PS-BB medium vs MLP | pass | 1360 | 0.007 | 0.000 | 0.007 | upper 0.011 | 0.05 |  |
| B2 T2 PS-BB high vs MLP | pass | 1360 | 0.001 | 0.000 | 0.001 | upper 0.002 | 0.05 |  |
| B2 T2 PS-WB high vs MLP | pass | 1075 | 0.013 | 0.000 | 0.013 | upper 0.019 | 0.05 |  |
| B3 | fail | 2100 | 0.528 | 0.010 | 0.518 | lower 0.493 | 0.5 |  |

### Final verdicts after the limits of section 4a

| Component | Claim A | Claim B |
|---|---|---|
| B1 | pass | pass |
| B2 T2 PS-BB medium vs LGBM | pass | pass |
| B2 T2 PS-BB high vs LGBM | pass | pass |
| B2 T2 PS-BB medium vs MLP | pass | pass |
| B2 T2 PS-BB high vs MLP | pass | pass |
| B2 T2 PS-WB high vs MLP | pass | pass |
| B3 | pass | fail |

### Secondary and descriptive (no pass/fail)

- secondary R_uncal: B1 fail (diff 0.144); B2 T2 PS-BB medium vs LGBM pass (diff 0.000); B2 T2 PS-BB high vs LGBM pass (diff 0.000); B2 T2 PS-BB medium vs MLP pass (diff 0.000); B2 T2 PS-BB high vs MLP pass (diff 0.000); B2 T2 PS-WB high vs MLP pass (diff 0.000); B3 fail (diff 0.000)
- supplementary R_D: B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM pass (diff 0.006); B2 T2 PS-BB high vs LGBM pass (diff 0.001); B2 T2 PS-BB medium vs MLP pass (diff 0.007); B2 T2 PS-BB high vs MLP pass (diff 0.001); B2 T2 PS-WB high vs MLP pass (diff 0.013); B3 pass (diff 0.990)
- step D secondary: unfiltered R (all rules after step C): B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM pass (diff 0.006); B2 T2 PS-BB high vs LGBM pass (diff 0.001); B2 T2 PS-BB medium vs MLP pass (diff 0.007); B2 T2 PS-BB high vs MLP pass (diff 0.001); B2 T2 PS-WB high vs MLP pass (diff 0.013); B3 pass (diff 0.702)
- step D secondary: dropped rules alone: B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM pass (diff 0.000); B2 T2 PS-BB high vs LGBM pass (diff 0.000); B2 T2 PS-BB medium vs MLP pass (diff 0.000); B2 T2 PS-BB high vs MLP pass (diff 0.000); B2 T2 PS-WB high vs MLP pass (diff 0.000); B3 fail (diff -0.144)
- sensitivity: R_cal rules holding on >= 99.9% of N1: B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM pass (diff 0.005); B2 T2 PS-BB high vs LGBM pass (diff 0.001); B2 T2 PS-BB medium vs MLP pass (diff 0.007); B2 T2 PS-BB high vs MLP pass (diff 0.001); B2 T2 PS-WB high vs MLP pass (diff 0.013); B3 pass (diff 0.999)
- sensitivity: tolerance x0.5 (R_cal): B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM pass (diff 0.006); B2 T2 PS-BB high vs LGBM pass (diff 0.001); B2 T2 PS-BB medium vs MLP pass (diff 0.008); B2 T2 PS-BB high vs MLP pass (diff 0.001); B2 T2 PS-WB high vs MLP pass (diff 0.013); B3 pass (diff 0.986)
- sensitivity: tolerance x2.0 (R_cal): B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM pass (diff 0.006); B2 T2 PS-BB high vs LGBM pass (diff 0.001); B2 T2 PS-BB medium vs MLP pass (diff 0.007); B2 T2 PS-BB high vs MLP pass (diff 0.001); B2 T2 PS-WB high vs MLP pass (diff 0.007); B3 pass (diff 0.995)
- V1 on R_cal by set: N1 0.001, N2 0.000, T1 FS-PGD MLP eps=0.3 raw 1.000, T1 FS-PGD MLP eps=0.3 repaired 1.000, T1 FS-PGD MLP eps=0.1 raw 1.000, T1 FS-PGD MLP eps=0.1 repaired 1.000, T2 PS-BB medium vs LGBM 0.005, T2 PS-BB high vs LGBM 0.001, T2 PS-BB medium vs MLP 0.007, T2 PS-BB high vs MLP 0.001, T2 PS-WB high vs MLP 0.010, N3 0.000, N3 (paired with N4) 0.000, N4 0.000, T3 0.010, P1+ 1.000
- Section 7 (faithful vs packets): {"v2 (T3)": {"rows": 2100, "all_features_within_1pct": 0.9319047619047619, "features_used": 66}, "v1 (P1+)": {"rows": 2100, "all_features_within_1pct": 0.0, "features_used": 66}, "oracle_vs_measured_truth": {"unfaithful": 2243, "faithful": 1957, "sensitivity": 0.937137761925992, "specificity": 0.9902912621359223}}
- cicflowmeter cross-check: 9450 pairs, agreement 0.9970

## Run record

- Registration: tag `bridge-round2-freeze` (commit 7a8ad3a, manifest a019da91...), public before the run
  (`bridge/round2/R2_POSTING.md`). Bridge round-2 run 11:14-11:43 UTC, 11 Dec 2026; EIM rules after step C read from
  the bridge v1 checkpoints (hashes match the v1 run log). ARCADE re-run (`run_v21_rerun.sh`) 11:43-21:48 UTC.
- Checks: v2.1 predictions within 1% of the r2 re-extraction for 93.2% of the P1 traces (draws 0-1), as in v1.

## Reading (protocol v1.18 sections 8-9, applied to round 2)

- Gates pass on both datasets. Claim A: 11 pass, 2 fail, 1 inconclusive -> not established; Claim B not assessed.
- ACI-IoT-2023: all 7 components pass. The v1 B2 failures (12.6-25.6%) are gone (0.1-1.3% of changed flows violate
  R_cal, upper bounds <= 0.019). Every sensitivity analysis agrees.
- ASEADOS-SDN-IoT: B1, B3 and the two PS-BB vs MLP variants pass. PS-BB vs LGBM (medium, high) fail: 46.5% and 43.5%
  of changed flows violate R_cal, all through one calibrated rule, `idle_max <= flow_iat_max` (exploratory per-rule
  table). PS-WB vs MLP is inconclusive: under v2.1 the white-box attack changed only 59 flows (minimum 100).
- The round-2 failure is a different defect from the one fixed in v2.1. By our reading of `src/mutation.py`
  (`pooled`, timing step), when dummies are inserted into a flow with a single original gap, the first gap shrinks and
  flow_iat_max is recomputed, but the idle statistics are only scaled by the dilation factor, so idle_max can exceed
  flow_iat_max. Not yet confirmed; fixing it would be a further registered round (section 9).
- Limitation (registered): the v2.1 fix was designed after the v1 failures were seen; round 2 confirms that the
  identified defect is removed on ACI, it is not an independent test of a blind fix.

## ARCADE results, v2 vs v2.1 (all experiments re-run; v2 outputs kept in results_v2/)

Mean and maximum absolute change over all numeric cells of each table:
- Attack success (T_attack_ASR, 242 cells): mean 0.020, max 0.182; 28 cells change by more than 0.02.
  ACI-IoT-2023 (16 cells): attacks get stronger on average (+0.021), because padding now also reaches flows whose
  only forward data packet is the first (e.g. LR PS-BB medium ASR 0.657 -> 0.835). ASEADOS-SDN-IoT (12 cells): attacks
  get weaker on average (-0.014), mostly against the MLP and in transfer (e.g. MLP PS-WB high 0.151 -> 0.039),
  because the double-counted backward packet can no longer be padded.
- Defences (T_defense, 364 cells): mean 0.007, max 0.099; an ARCADE variant is still the most robust on every dataset and backbone (PS-BB high); Holm-corrected
  Wilcoxon tests: no change of significance (one uncorrected p-value moves from 0.148 to 0.039).
- Attack validity and extractor consistency: max change 0.003. Network conditions: max 0.025 (FPR), 0.009 (macro-F1).
- Streaming (T_stream_adaptation): F1 changes within seed noise; label counts change slightly (max 13 labels).
- P1 packet fidelity (T_mutation_fidelity): v2.1 93.14% of flows within 1% on both profiles, as v2.
- Clean benchmark, leakage, per-class recall, random-vs-temporal: unchanged (do not use the attack model).
