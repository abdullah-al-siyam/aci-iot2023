# CSE-CIC-IDS2018 — ground truth for criterion V9 (same-tool generalisation)

Date: 2026-11-28. Written before the dataset file was downloaded or opened. To be hashed with v3.

## 1. Input file (fixed now, data-blind)
First capture day of the "Processed Traffic Data for ML Algorithms" folder of the official distribution
(AWS bucket `cse-cic-ids2018`): `Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv`, stored at
`data/raw/CSE-CIC-IDS2018/` and hashed into the v3 manifest before it is read. Loader: `eim/mine.py` `_read_cse`
(header names mapped to the ACI canonical names by name; identifiers, timestamp and label dropped).

## 2. Sources
* Published audits: Engelen, Rimmer & Joosen, "Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case
  Study", IEEE SPW (WTMC) 2021; Liu, Engelen, Lynar, Essam & Joosen, "Error Prevalence in NIDS datasets: A Case Study
  on CIC-IDS-2017 and CSE-CIC-IDS-2018", IEEE CNS 2022, pp. 254-262. Their fixed tool,
  github.com/GintsEngelen/CICFlowMeter (commit 4dd5319), lists four changes: TCP flows no longer end at the first FIN;
  RST packets end a flow; Active/Idle no longer encode an absolute timestamp; Fwd/Bwd PSH and URG flags are now
  incremented correctly.
* The extractor source itself: github.com/ahlashkari/CICFlowMeter, `BasicFlow.java` at commit 50d668d
  (2018-03-07; identical file to eaa853d, 2018-02-13), the public state of CICFlowMeter during and right after the
  CSE-CIC-IDS2018 capture (14 Feb - 2 Mar 2018). CSV rows are written by `dumpFlowBasedFeaturesEx`.
  Caveat: the exact build used for the released CSVs is not documented. Every prediction below is therefore checked by
  a direct test on the hold-out half before it counts (section 4).

## 3. Predictions from the 2018 source (G1-G5) and how each would appear in EIM output
| ID | Code fact (BasicFlow.java @ 50d668d) | Expected relation in the CSV (canonical names) | Predicate (`eval_reduced_v3.cse_truth`) |
|---|---|---|---|
| G1 | packet-length std from commons-math `SummaryStatistics.getStandardDeviation()` = sample std (n−1) | if fwd_pkts = 2: fwd_len_std = 0.7071·(fwd_len_max − fwd_len_min) (or bwd) | as V1 H1, same direction |
| G2 | `firstPacket()` adds the first payload to `flowLengthStats` twice; `getAvgPacketSize()` = that sum / packet count | pkt_size_avg·n = pkt_len_mean·(n+1), n = fwd_pkts+bwd_pkts | as V1 H2 |
| G3 | `detectUpdateSubflows` runs only in `firstPacket` (commented out in `addPacket`); its test `ts − last/1e6 > 1` is true at once, so the subflow count is always 1 | subflow_x = x for all four totals | all four copy pairs |
| G4 | `checkFlags` runs only in `firstPacket` | every flag-count column ∈ {0, 1} | binary-domain rule on each non-constant flag column (or a member of its copy class) |
| G4b | flag counts are written by iterating a `HashMap` (`flagCounts.keySet()`), whose order is not the header order; `fPSH_cnt` is counted only for the first packet, which is always forward | Fwd PSH Flags is a copy of exactly one flag-count column (under Java 8 the column headed "SYN Flag Cnt"; under Java 7 "SYN Flag Cnt" holds SYN and "FIN Flag Cnt" holds PSH — the predicate does not assume a JVM) | copy class of fwd_psh contains exactly one flag-count column |
| G5 | `Act_data_pkt_forward` is incremented only in `addPacket`, never for the first packet | fwd_act_data_pkts ≤ fwd_pkts − 1 (tight) | order rule `fwd_act_data_pkts ≤ fwd_pkts-1` (v3 offset grammar) |

Recorded but not scored (outside the grammar or degenerate): Bwd PSH Flags and Bwd URG Flags are always 0; bulk
features are updated only at the first packet; "Bwd Byts/b Avg" is written from `fAvgBytesPerBulk()` (a copy of
"Fwd Byts/b Avg"); a FIN ends the flow, so later packets start new "TCP appendix" flows; Init Bwd Win Byts is
overwritten by every backward packet (last, not initial, window). Active/Idle absolute timestamps were reported for
the CIC-IDS-2017 build; the 2018 code path above does not predict them, so no relation is claimed.
Definitional sanity identity (not counted): down_up_ratio = floor(bwd_pkts / fwd_pkts).

## 4. Scoring (V9)
1. Direct tests (`eval_reduced_v3.cse_direct`) on the hold-out half, independent of EIM, tolerance 1e-3 relative,
   share >= 99.9% (G1 on >= 500 rows with fwd_pkts = 2; G5: no violation and equality on >= 1% of rows; G4b: Fwd
   PSH non-constant and equal to exactly one flag column).
2. A prediction whose direct test fails is reported "not confirmed in this file" and is not assessable for EIM.
3. V9 passes if every confirmed prediction is recovered and none is not assessable; if none is confirmed, V9 is not
   assessable. All direct-test results, predicate outcomes and distinct counts are saved in the run output.

## 5. Pre-freeze file check (2026-11-28)
Downloaded by the team from the official AWS bucket and copied to the path above; SHA-256 recorded in the manifest.
Before the freeze only the header line was read; it matches the CICFlowMeter 2018 `FlowFeature` names (without the
Flow ID / IP / source-port columns). No values were read.
