# Bridge experiment: study results (protocol v1.18, amendment A1)

Run: manifest SHA-256 6c99f82b90070b696da8fd754d44e6526b940553f84e4aeead6444247c060f56; pipeline SHA-256 feaadbe6d04bc0fb0006fbb2c6b98be67a447672f51d63892f0e585005f0e435 (233 parts).

## Decision

- Claim A (bridge established, 14 components on R_cal): **not established** (4 pass, 10 fail, 0 inconclusive).
- Claim B (R-new, eligible pairs): **not established** (2 pass, 12 fail, 0 inconclusive); not assessed: Claim A not established (section 8); its components are reported for information.
- Interpretability gate: ASEADOS-SDN-IoT passed, ACI-IoT-2023 passed.

## ASEADOS-SDN-IoT

- EIM: 201 rules after step C (discovery halves {'disc': 49793, 'hold': 49794, 'confirm': 43196}).
- Step D: 21 dropped, 136 calibrated and retained (R_cal), 44 not calibrated (R_uncal). Stability: mean pairwise Jaccard 1.000 (stable).
- Classification: R-new within R_cal 18 rules; R-overlap within R_cal 118; witnessed rules in R_uncal 0.
- Gate (R_cal): V1(N4) 0.000, V1(N3) 0.000, upper 95% bound of the difference 0.0000 -> passed. Unfiltered rules (secondary): V1(N4) 0.352, V1(N3) 0.571, upper bound -0.1995.
- Lineage: cross-split duplicate feature vectors {"train-val": 0, "train-test": 0, "val-test": 0}; train before validation before test per class: {'Benign': True, 'Bot': True, 'DDoS': True, 'DoS': True, 'Probe': True}.
- Disjointness: content-identical step D / evaluation traces 17 ({'SYN-flood': 82, 'DNS': 27}); M rows equal to a dataset row 0.

### Claim A components (R_cal; B2 on the flows the attack changed)

| Component | Verdict | Pairs | V1 attack/treatment | V1 source/control | Difference | 95% bound used | Margin | Coverage flag |
|---|---|---|---|---|---|---|---|---|
| B1 | pass | 1500 | 1.000 | 0.000 | 1.000 | lower 1.000 | 0.5 |  |
| B2 T2 PS-BB medium vs LGBM | fail | 1412 | 0.584 | 0.000 | 0.584 | upper 0.606 | 0.05 |  |
| B2 T2 PS-BB high vs LGBM | fail | 1403 | 0.554 | 0.000 | 0.554 | upper 0.575 | 0.05 |  |
| B2 T2 PS-BB medium vs MLP | fail | 1327 | 0.126 | 0.000 | 0.126 | upper 0.141 | 0.05 |  |
| B2 T2 PS-BB high vs MLP | fail | 1298 | 0.130 | 0.000 | 0.130 | upper 0.146 | 0.05 |  |
| B2 T2 PS-WB high vs MLP | fail | 226 | 0.739 | 0.000 | 0.739 | upper 0.788 | 0.05 |  |
| B3 | pass | 2100 | 1.000 | 0.000 | 1.000 | lower 1.000 | 0.5 |  |

### Claim B components (R-new within R_cal, eligible pairs)

| Component | Verdict | Pairs | V1 attack/treatment | V1 source/control | Difference | 95% bound used | Margin | Coverage flag |
|---|---|---|---|---|---|---|---|---|
| B1 | pass | 1500 | 0.967 | 0.000 | 0.967 | lower 0.959 | 0.5 |  |
| B2 T2 PS-BB medium vs LGBM | fail | 1412 | 0.584 | 0.000 | 0.584 | upper 0.606 | 0.05 |  |
| B2 T2 PS-BB high vs LGBM | fail | 1403 | 0.554 | 0.000 | 0.554 | upper 0.575 | 0.05 |  |
| B2 T2 PS-BB medium vs MLP | fail | 1327 | 0.126 | 0.000 | 0.126 | upper 0.141 | 0.05 |  |
| B2 T2 PS-BB high vs MLP | fail | 1298 | 0.130 | 0.000 | 0.130 | upper 0.146 | 0.05 |  |
| B2 T2 PS-WB high vs MLP | fail | 226 | 0.739 | 0.000 | 0.739 | upper 0.788 | 0.05 |  |
| B3 | fail | 2100 | 0.297 | 0.000 | 0.297 | lower 0.275 | 0.5 |  |

### Final verdicts after the limits of section 4a

| Component | Claim A | Claim B |
|---|---|---|
| B1 | pass | pass |
| B2 T2 PS-BB medium vs LGBM | fail | fail |
| B2 T2 PS-BB high vs LGBM | fail | fail |
| B2 T2 PS-BB medium vs MLP | fail | fail |
| B2 T2 PS-BB high vs MLP | fail | fail |
| B2 T2 PS-WB high vs MLP | fail | fail |
| B3 | pass | fail |

### Secondary and descriptive (no pass/fail)

- secondary R_uncal: B1 pass (diff 0.999); B2 T2 PS-BB medium vs LGBM pass (diff 0.000); B2 T2 PS-BB high vs LGBM pass (diff 0.000); B2 T2 PS-BB medium vs MLP pass (diff 0.000); B2 T2 PS-BB high vs MLP pass (diff 0.000); B2 T2 PS-WB high vs MLP pass (diff 0.000); B3 fail (diff 0.000)
- supplementary R_D: B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.584); B2 T2 PS-BB high vs LGBM fail (diff 0.554); B2 T2 PS-BB medium vs MLP fail (diff 0.126); B2 T2 PS-BB high vs MLP fail (diff 0.130); B2 T2 PS-WB high vs MLP fail (diff 0.739); B3 pass (diff 1.000)
- step D secondary: unfiltered R (all rules after step C): B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.584); B2 T2 PS-BB high vs LGBM fail (diff 0.554); B2 T2 PS-BB medium vs MLP fail (diff 0.126); B2 T2 PS-BB high vs MLP fail (diff 0.130); B2 T2 PS-WB high vs MLP fail (diff 0.739); B3 pass (diff 0.648)
- step D secondary: dropped rules alone: B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.118); B2 T2 PS-BB high vs LGBM fail (diff 0.119); B2 T2 PS-BB medium vs MLP fail (diff 0.126); B2 T2 PS-BB high vs MLP fail (diff 0.129); B2 T2 PS-WB high vs MLP fail (diff 0.739); B3 fail (diff -0.146)
- sensitivity: R_cal rules holding on >= 99.9% of N1: B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.584); B2 T2 PS-BB high vs LGBM fail (diff 0.554); B2 T2 PS-BB medium vs MLP fail (diff 0.126); B2 T2 PS-BB high vs MLP fail (diff 0.130); B2 T2 PS-WB high vs MLP fail (diff 0.739); B3 pass (diff 1.000)
- sensitivity: tolerance x0.5 (R_cal): B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.584); B2 T2 PS-BB high vs LGBM fail (diff 0.554); B2 T2 PS-BB medium vs MLP fail (diff 0.126); B2 T2 PS-BB high vs MLP fail (diff 0.130); B2 T2 PS-WB high vs MLP fail (diff 0.739); B3 pass (diff 1.000)
- sensitivity: tolerance x2.0 (R_cal): B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.584); B2 T2 PS-BB high vs LGBM fail (diff 0.554); B2 T2 PS-BB medium vs MLP fail (diff 0.126); B2 T2 PS-BB high vs MLP fail (diff 0.130); B2 T2 PS-WB high vs MLP fail (diff 0.739); B3 pass (diff 1.000)
- V1 on R_cal by set: N1 0.000, N2 0.000, T1 FS-PGD MLP eps=0.3 raw 1.000, T1 FS-PGD MLP eps=0.3 repaired 1.000, T1 FS-PGD MLP eps=0.1 raw 1.000, T1 FS-PGD MLP eps=0.1 repaired 1.000, T2 PS-BB medium vs LGBM 0.549, T2 PS-BB high vs LGBM 0.518, T2 PS-BB medium vs MLP 0.111, T2 PS-BB high vs MLP 0.113, T2 PS-WB high vs MLP 0.111, N3 0.000, N3 (paired with N4) 0.000, N4 0.000, T3 0.000, P1+ 1.000
- Section 7 (faithful vs packets): {"v2 (T3)": {"rows": 2100, "all_features_within_1pct": 0.9319047619047619, "features_used": 62}, "v1 (P1+)": {"rows": 2100, "all_features_within_1pct": 0.0, "features_used": 62}, "oracle_vs_measured_truth": {"unfaithful": 2243, "faithful": 1957, "sensitivity": 0.9362460989745877, "specificity": 1.0}}
- cicflowmeter cross-check: 9450 pairs, agreement 0.9970

## ACI-IoT-2023

- EIM: 205 rules after step C (discovery halves {'disc': 50000, 'hold': 50000, 'confirm': 54985}).
- Step D: 10 dropped, 180 calibrated and retained (R_cal), 15 not calibrated (R_uncal). Stability: mean pairwise Jaccard 1.000 (stable).
- Classification: R-new within R_cal 31 rules; R-overlap within R_cal 149; witnessed rules in R_uncal 0.
- Gate (R_cal): V1(N4) 0.000, V1(N3) 0.000, upper 95% bound of the difference 0.0000 -> passed. Unfiltered rules (secondary): V1(N4) 0.400, V1(N3) 0.529, upper bound -0.1133.
- Lineage: cross-split duplicate feature vectors {"train-val": 0, "train-test": 0, "val-test": 0}; train before validation before test per class: {'Benign': True, 'DNS Flood': True, 'Dictionary Attack': True, 'ICMP Flood': True, 'Recon': True, 'SYN Flood': True, 'Slowloris': True, 'UDP Flood': True}.
- Disjointness: content-identical step D / evaluation traces 17 ({'SYN-flood': 82, 'DNS': 27}); M rows equal to a dataset row 0.

### Claim A components (R_cal; B2 on the flows the attack changed)

| Component | Verdict | Pairs | V1 attack/treatment | V1 source/control | Difference | 95% bound used | Margin | Coverage flag |
|---|---|---|---|---|---|---|---|---|
| B1 | pass | 1417 | 1.000 | 0.000 | 1.000 | lower 1.000 | 0.5 |  |
| B2 T2 PS-BB medium vs LGBM | fail | 1249 | 0.131 | 0.000 | 0.131 | upper 0.147 | 0.05 |  |
| B2 T2 PS-BB high vs LGBM | fail | 1249 | 0.126 | 0.000 | 0.126 | upper 0.141 | 0.05 |  |
| B2 T2 PS-BB medium vs MLP | fail | 1360 | 0.196 | 0.000 | 0.196 | upper 0.214 | 0.05 |  |
| B2 T2 PS-BB high vs MLP | fail | 1360 | 0.190 | 0.000 | 0.190 | upper 0.207 | 0.05 |  |
| B2 T2 PS-WB high vs MLP | fail | 1057 | 0.256 | 0.000 | 0.256 | upper 0.279 | 0.05 |  |
| B3 | pass | 2100 | 1.000 | 0.010 | 0.990 | lower 0.986 | 0.5 |  |

### Claim B components (R-new within R_cal, eligible pairs)

| Component | Verdict | Pairs | V1 attack/treatment | V1 source/control | Difference | 95% bound used | Margin | Coverage flag |
|---|---|---|---|---|---|---|---|---|
| B1 | pass | 1417 | 0.942 | 0.000 | 0.942 | lower 0.932 | 0.5 |  |
| B2 T2 PS-BB medium vs LGBM | fail | 1249 | 0.131 | 0.000 | 0.131 | upper 0.147 | 0.05 |  |
| B2 T2 PS-BB high vs LGBM | fail | 1249 | 0.126 | 0.000 | 0.126 | upper 0.141 | 0.05 |  |
| B2 T2 PS-BB medium vs MLP | fail | 1360 | 0.196 | 0.000 | 0.196 | upper 0.214 | 0.05 |  |
| B2 T2 PS-BB high vs MLP | fail | 1360 | 0.190 | 0.000 | 0.190 | upper 0.207 | 0.05 |  |
| B2 T2 PS-WB high vs MLP | fail | 1057 | 0.256 | 0.000 | 0.256 | upper 0.279 | 0.05 |  |
| B3 | fail | 2100 | 0.528 | 0.010 | 0.518 | lower 0.493 | 0.5 |  |

### Final verdicts after the limits of section 4a

| Component | Claim A | Claim B |
|---|---|---|
| B1 | pass | pass |
| B2 T2 PS-BB medium vs LGBM | fail | fail |
| B2 T2 PS-BB high vs LGBM | fail | fail |
| B2 T2 PS-BB medium vs MLP | fail | fail |
| B2 T2 PS-BB high vs MLP | fail | fail |
| B2 T2 PS-WB high vs MLP | fail | fail |
| B3 | pass | fail |

### Secondary and descriptive (no pass/fail)

- secondary R_uncal: B1 fail (diff 0.144); B2 T2 PS-BB medium vs LGBM pass (diff 0.000); B2 T2 PS-BB high vs LGBM pass (diff 0.000); B2 T2 PS-BB medium vs MLP pass (diff 0.000); B2 T2 PS-BB high vs MLP pass (diff 0.000); B2 T2 PS-WB high vs MLP pass (diff 0.000); B3 fail (diff 0.000)
- supplementary R_D: B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.131); B2 T2 PS-BB high vs LGBM fail (diff 0.126); B2 T2 PS-BB medium vs MLP fail (diff 0.196); B2 T2 PS-BB high vs MLP fail (diff 0.190); B2 T2 PS-WB high vs MLP fail (diff 0.256); B3 pass (diff 0.990)
- step D secondary: unfiltered R (all rules after step C): B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.131); B2 T2 PS-BB high vs LGBM fail (diff 0.126); B2 T2 PS-BB medium vs MLP fail (diff 0.196); B2 T2 PS-BB high vs MLP fail (diff 0.190); B2 T2 PS-WB high vs MLP fail (diff 0.256); B3 pass (diff 0.599)
- step D secondary: dropped rules alone: B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM pass (diff 0.011); B2 T2 PS-BB high vs LGBM fail (diff 0.118); B2 T2 PS-BB medium vs MLP pass (diff 0.010); B2 T2 PS-BB high vs MLP fail (diff 0.132); B2 T2 PS-WB high vs MLP fail (diff 0.212); B3 fail (diff -0.114)
- sensitivity: R_cal rules holding on >= 99.9% of N1: B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.130); B2 T2 PS-BB high vs LGBM fail (diff 0.126); B2 T2 PS-BB medium vs MLP fail (diff 0.196); B2 T2 PS-BB high vs MLP fail (diff 0.190); B2 T2 PS-WB high vs MLP fail (diff 0.255); B3 pass (diff 0.999)
- sensitivity: tolerance x0.5 (R_cal): B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.131); B2 T2 PS-BB high vs LGBM fail (diff 0.126); B2 T2 PS-BB medium vs MLP fail (diff 0.197); B2 T2 PS-BB high vs MLP fail (diff 0.190); B2 T2 PS-WB high vs MLP fail (diff 0.258); B3 pass (diff 0.986)
- sensitivity: tolerance x2.0 (R_cal): B1 pass (diff 1.000); B2 T2 PS-BB medium vs LGBM fail (diff 0.131); B2 T2 PS-BB high vs LGBM fail (diff 0.126); B2 T2 PS-BB medium vs MLP fail (diff 0.196); B2 T2 PS-BB high vs MLP fail (diff 0.190); B2 T2 PS-WB high vs MLP fail (diff 0.254); B3 pass (diff 0.995)
- V1 on R_cal by set: N1 0.001, N2 0.000, T1 FS-PGD MLP eps=0.3 raw 1.000, T1 FS-PGD MLP eps=0.3 repaired 1.000, T1 FS-PGD MLP eps=0.1 raw 1.000, T1 FS-PGD MLP eps=0.1 repaired 1.000, T2 PS-BB medium vs LGBM 0.115, T2 PS-BB high vs LGBM 0.111, T2 PS-BB medium vs MLP 0.188, T2 PS-BB high vs MLP 0.182, T2 PS-WB high vs MLP 0.191, N3 0.000, N3 (paired with N4) 0.000, N4 0.000, T3 0.010, P1+ 1.000
- Section 7 (faithful vs packets): {"v2 (T3)": {"rows": 2100, "all_features_within_1pct": 0.9319047619047619, "features_used": 66}, "v1 (P1+)": {"rows": 2100, "all_features_within_1pct": 0.0, "features_used": 66}, "oracle_vs_measured_truth": {"unfaithful": 2243, "faithful": 1957, "sensitivity": 0.937137761925992, "specificity": 0.9902912621359223}}
- cicflowmeter cross-check: 9450 pairs, agreement 0.9970

## Run record

- Freeze: tag `bridge-v1-freeze` (commit 0b8f4c5, manifest 7dc26c0c...), public before the run. The first run attempt
  (06:43 UTC) stopped inside frozen EIM reduction on ASEADOS before any rule list existed (complex coefficient in
  `reduce_v5.Calculus.try_derive`). Amendment A1 (crash-only; skips such derivations; identical results on the dry-run
  data) was made public as tag `bridge-v1-amendment-A1` (commit d7c4a1a, manifest 6c99f82b...) before the restart.
- Study run: 07:29-08:34 UTC, 11 Dec 2026; manifest verified (63 files); classification of each dataset written and
  hashed before its evaluation sets were scored (checkpoints in `bridge/run_out/`).
- Checks against earlier, independent measurements: the v2 model's predictions match the re-extracted packets on
  93.2% of P1 flows (draws 0-1; P1 reported 93.1% over draws 0-2), and the reference extractor agrees with
  cicflowmeter 0.5 on 99.70% of 9,450 feature pairs (P1: 99.7%).

## Reading (protocol section 9)

- Both interpretability gates passed (V1(N4) = V1(N3) = 0 on R_cal), so every component is interpretable.
- B1 and B3 pass on both datasets: the calibrated EIM rules flag all textbook PGD flows and all v1 predictions, and
  accept the real attack flows and the packet-re-extracted mutated traffic.
- B2 fails for all 5 variants on both datasets: our problem-space attack outputs violate calibrated rules in
  12.6-73.9% (ASEADOS) and 12.6-25.6% (ACI) of the flows they changed, against 0.0% for their own source flows. The
  failures hold under every sensitivity analysis (tolerance halved or doubled, rules holding on >= 99.9% of N1,
  all 1,500 flows, all retained rules).
- Section 9 reading: "B1 and B3 pass, B2 fails: our attack model breaks rules that are calibrated (they survive real
  packet-level mutation) and that the hand-coded set missed. Report the rules and the variants; the attack model needs
  a new, separately registered round. A finding, not a failure." Claim A is therefore not established; Claim B is not
  assessed (section 8). For information: every B2 violation on R_cal comes from R-new rules (the Claim B values equal
  the Claim A values), i.e. from rules EIM found outside the hand set that the frozen v2 model can break.
- No threshold, rule set or attack is changed after this result (section 12).

## Exploratory diagnostic (after the run; not confirmatory)

`bridge/diag_B2_exploratory.py` regenerates PS-WB high vs MLP and lists the rules behind the failures. On both
datasets the most frequent are bounds such as `pkt_len_std <= pkt_len_max` and `pkt_size_avg <= pkt_len_min +
pkt_len_max`, broken on flows that receive dummy packets. Example (ACI, Recon flow, 7 dummy packets of size 0): source
pkt_len_max 7, pkt_len_mean 4.67, pkt_len_std 4.04, pkt_size_avg 7.0; v2 output pkt_len_max 7, pkt_len_mean 104.9,
pkt_len_std 331.7, pkt_size_avg 116.6, with fwd_bytes unchanged (7). A mean and a standard deviation far above the
maximum cannot come from any packet sequence. Example (ASEADOS, DoS flow): pkt_len_max 1, pkt_len_mean 0.29 -> 74.2,
pkt_len_std 0.49 -> 277.4. By our reading of `src/mutation.py` (`_apply_v2`, all-packet statistics), the
first-packet term enters the mean, variance and pkt_size_avg but not pkt_len_max or the byte totals in these flows;
this explanation is not yet confirmed. The synthetic P1 traces did not show it (T3 violates R_cal in 0.0% / 1.0%),
which is why P1 and the hand-coded identities did not catch it.
