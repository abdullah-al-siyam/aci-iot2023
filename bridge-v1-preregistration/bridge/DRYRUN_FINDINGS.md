# Bridge dry-run (synthetic data only), 10 Dec 2026

No study data were scored. Synthetic flows: P1 generator with fresh seeds (101-104, 201); P1 seed 2026 refused by code.

Checks: parts A-D 74/74 passed (1 not applicable: idle features absent in ACI); part E (end-to-end) 12/12 passed.
Files: dryrun_out/dryrun_ABCD.json, dryrun_out/dryrun_E.json, dryrun_out/dryrun_E_<ds>.json, dryrun_out/explore_filter_<ds>.json.

## Findings that need a protocol amendment before the freeze
F1 (text error) Appendix C, H-9/C-2: the floor form applies to the ACI profile (subflow mode "per_packet", flag mode
   "count"), not to a profile called "first"; ASEADOS ("first" flag mode) uses subflow = total. Code follows src/mutation.py.
F2 (text error) T2 has 5 variants, not 6: PS-WB needs a differentiable model and LGBM is not (E3 never ran PS-WB on
   LGBM). Confirmatory comparisons: 14 (7 per dataset), not 16.
F3 (undefined) T1 "repaired" is not defined in the code base; implemented as in the original E2 check: negatives
   clipped to 0, integer-valued (train) features rounded.
F4 (design risk, main finding) On synthetic data, many EIM rules are traffic regularities that REAL packet-level
   mutations break: N4 (re-extracted from real mutated packets) violates them in 62.9% (ASEADOS) and 77.9% (ACI) of
   flows, the same as T3. B2 and B3 then fail for reasons unrelated to realism, and section 9 would misread a B2
   failure as "the attack model breaks extractor rules". Proposed step D (exploratory test, synthetic only): drop rules
   assessable on >= 30 rows of a fresh-seed realistic-mutation set M (synthetic traces, unmutated + packet-level v2
   mutations, re-extracted) that hold on < 99.9% of them. Effect: ASEADOS 37/282 rules dropped, N4 0.629 -> 0.000,
   T3 -> 0.000, P1+ 1.000 -> 0.998; ACI 84/408 dropped, N4 0.779 -> 0.007, T3 0.783 -> 0.029, P1+ 1.000. B1 and B3
   pass after the filter; B2 becomes interpretable (ACI synthetic PS-BB variants still exceed 5 pp: 4.5-8.6%).
   Caveat for real data: rules not assessable on synthetic M cannot be filtered; coverage must be reported.
## Findings that need no change (reported)
F5 Strict post-projection rules (H-1 with no tolerance; 1e-6 projection change) reject a few valid witnesses for
   float-rounding reasons only (e.g. 8 of 9,560 candidates for one suite rule). Conservative direction (R-new can only
   shrink); counts are logged per rule.
F6 idle_min <= idle_max is not applicable on ACI (no idle features); supplementary suite rule bwd_iat_min <= bwd_iat_max
   added for all profiles.
F7 D check: a sampled counterexample in D (seeded) is used before z3; any found point proves non-implication.
F8 z3 "implied by H+" labels (descriptive) fail to encode for a few rules ("undecided"); they cannot affect R-new.

# Step D dry-run (protocol v1.18, section 12, step 2; 11 Dec 2026)

SYNTHETIC DATA ONLY. Step D seeds 3001-3003 and the six stability seeds; synthetic tables from seeds 101-103; the
P1-like evaluation traces from seed 104 (stand-in for 2026, which the code refuses). Code: bridge/stepd.py,
bridge/study.py, bridge/phash.py (new), bridge/classify.py and bridge/verify_witness.py (invalid-output handling).
Files: dryrun_out/stepd/checks_SK.json, dryrun_out/stepd/pipeline_run1.json, pipeline_run2.json (+ _runmeta, not hashed).

Checks with fixed expected results (part S, part K): see checks_SK.json.
- S: seeds disjoint from 2026; generator refuses 2026; calibration criterion (30 rows from 10 traces -> not calibrated;
  99.9% exactly retained, 99.8% dropped); trace-level denominator; Jaccard (empty sets = 1) and the 6-pair stability
  mean and lists; interpretability gate on both sides of 0.05 (exactly 0.05 passes); hash framing.
- K (both profiles, real M from seeds 3001/3002): M has 3,150 rows from 1,050 traces and is deterministic; a
  traffic-regularity rule (fwd_len_max <= its maximum on unmutated traces) is dropped and attributed to padding by
  seed 3003; the extractor identity flow_pkts_s == fwd_pkts_s + bwd_pkts_s is kept; a rule assessable on fewer than
  30 rows of M is kept and listed by name as not calibrated; every rule appears in exactly one list.

Full-pipeline repeatability (EIM, step D, classification, attack generation, scoring, decision; both profiles), run
twice in separate processes on the same synthetic inputs: pipeline SHA-256 identical,
616f53a8e08d69f608042217ae31d3f9c55a40c770f038078b31336d38d6e380 (233 parts; the two result files are byte-identical).
Running time per run about 44 minutes (2 CPUs shared by both runs).

Synthetic outcomes (NOT study results; the synthetic tables come from the same generator as M, so they say nothing
about real data): ASEADOS profile 282 rules after step C, 39 dropped, 243 calibrated-retained, 0 not calibrated,
R-new within R_cal 1 rule (Claim B inconclusive there, fewer than 3 rules); ACI profile 408 rules, 86 dropped, 322
retained, R-new within R_cal 20 rules. Gate: upper bounds 0.0014 and 0.0024 (pass); on the unfiltered rules N4 would
violate 0.606 and 0.796. Stability: mean pairwise Jaccard 0.970 and 0.988 (stable). Claim A: 10 of 14 components pass;
the 4 ACI PS-BB variants fail B2 (5.0-10.1% against 0.1-0.2% for their sources), as in the exploratory filter.

## Findings of the step D dry-run (no design change)
F9 Content-identical traces. Step D and evaluation traces come from disjoint seeds and separate RNG streams, but a few
   low-entropy traces (single SYN packets to the same port; one-query DNS flows) are identical by chance: on the
   synthetic stand-in, 20 distinct M traces (114 M traces, SYN-flood 82 and DNS 32) equal an evaluation trace. The
   protocol's statement "no trace is shared" holds by generation, not by content. The study run reports both counts;
   nothing is removed (removal would be a design change).
F10 Few witnessed rules survive step D on synthetic data. Step D keeps rules that real v2-type packet mutations do not
   break; a witnessed rule is one the v2 model can break. When the training flows come from the same generator as M
   (synthetic dry-run), the two filters largely exclude each other: R-new within R_cal was 1 rule (ASEADOS profile) and
   20 (ACI profile). On real data the witness search uses real train flows, so the outcome may differ; if R-new within
   R_cal has fewer than 3 rules on a dataset, Claim B there is inconclusive by the pre-specified limit. Reported, not
   changed.
F11 Synthetic train, validation and test tables share feature vectors (same generator), so the lineage sensitivity
   path (EIM re-mined without cross-split duplicates) was exercised and runs.
