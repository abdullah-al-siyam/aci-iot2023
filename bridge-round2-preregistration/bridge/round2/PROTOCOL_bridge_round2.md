# Bridge experiment, round 2: attack model v2.1 (registered 11 Dec 2026)

Status: registered before the round-2 study run; the analysis plan is the frozen bridge protocol
`bridge/PROTOCOL_bridge_v1.18.md`, unchanged. Supervisor decision (11 Dec 2026, relayed by the team): fix the error
found by bridge v1 and re-run the full work.

## 1. Why
The bridge v1 run (tag `bridge-v1-freeze`, amendment `bridge-v1-amendment-A1`; results in `bridge/run_out/`) gave:
B1 and B3 pass, B2 fails for all 5 variants on both datasets (attack outputs violate calibrated rules in 12.6-73.9%
(ASEADOS) and 12.6-25.6% (ACI) of changed flows, against 0% of their sources). Protocol v1.18, section 9: "the attack
model needs a new, separately registered round". This is that round.

## 2. Cause (found on the TRAINING split only)
The v2 model assumed two extractor conventions that the real datasets do not follow:
- ACI: `fwd_act_data_pkts` does not count the first packet. In all 40,787 train flows whose forward packets all
  carry payload, fwd_act_data_pkts = fwd_pkts - 1 (never fwd_pkts). v2 padded the double-counted first-packet term in
  the all-packet statistics but not the forward byte total, maximum or minimum, when the first packet was the only
  counted data packet, giving a mean or standard deviation above the maximum.
- ASEADOS: the packet the extractor double-counts is a backward packet, not the first packet: its payload lies in
  [bwd_len_min, bwd_len_max] in 100% of train flows, equals bwd_bytes in all 258 flows with one backward packet and
  payload, and is 0 in all 4,406 flows without backward payload. v2 padded it as if it were forward.
The violated rules found in the v1 diagnostic (`bridge/diag_B2_exploratory.py`, run on the E3 pool after the v1 run)
pointed to these statistics; the conventions themselves were established on the train split.

## 3. Change
- `src/mutation.py`: model version "v2.1" (selected by MUTATOR_VERSION=v2.1 or `configure(version="v2.1")`). ACI: the
  padded forward data packets include the first packet when it carries payload; ASEADOS: the double-counted term is
  never padded. Version "v2" is unchanged (verified identical output to the frozen file on 6,000 train rows per
  dataset). Callers that named "v2" explicitly now use the session's v2-family version (`mu.v2_version()`).
- `pcap_val/extractor.py`: conventions "r2" (EXTRACTOR_CONVENTION=r2 or `set_convention("r2")`). ACI profile:
  fwd_act_data_pkts excludes the first packet. ASEADOS profile: the double-counted element is the first backward
  packet (a zero-length element when there is none; no real ASEADOS flow lacks a backward packet). "frozen" unchanged.
- Checks before registration: on 6,000 train rows per dataset with random in-budget knobs, v2 outputs have
  pkt_len_std > pkt_len_max in 10.4% (ACI) and 3.4% (ASEADOS) of rows, v2.1 in 0.0%; on synthetic P1-type traces
  (seed 205, not 2026) v2.1 predictions match the r2 re-extraction on 93.1% of flows (all features within 1%), as v2
  did with the frozen extractor.

## 4. What is re-run, unchanged except for the model version and extractor conventions
- ARCADE: P1 packet validation (seed 2026), E2-E5 attacks, E6 defences (seeds 0-2, MLP 3-4), E6 extension
  (RF, XGB, LGBM, MLP queue), E7 streaming (seeds 0-2), tables and figures (`run_v21_rerun.sh`). The v2 outputs are
  archived (results_v2/, models_v2/, pcap_val/out_v2/, figures_v2/) and reported next to the v2.1 outputs.
- Bridge (`bridge/run_bridge_r2.py`): the full v1.18 analysis with v2.1 and r2: step D (re-run, because the
  extractor changed), the R-overlap / R-new classification (re-run, because R-new is defined by the attack model),
  evaluation sets (re-generated), interpretability gate, Claim A and Claim B with every threshold, seed, margin,
  sensitivity analysis and decision rule of v1.18. The EIM rules after step C are NOT re-mined: they are read from
  the v1 checkpoints, whose SHA-256 must match the v1 run log (EIM does not depend on the attack model or on the
  reference extractor).

## 5. Reading
Sections 8 and 9 of v1.18 apply as written. Both rounds are reported. Limitation, stated in the paper: the fix was
designed after the v1 failure was seen, and the round-2 B2 test re-uses the same test-split attack pool; round 2 is a
confirmation that the identified cause is removed, not an independent test of a model fixed blind.

## 6. Dry-run (synthetic data only; seed 2026 refused)
Before registration, on the round-2 configuration: step D checks (parts S and K), the v1.12 known-answer suite, and
the full round-2 pipeline (fixed EIM rules, v2.1, r2) run twice with identical SHA-256: see `bridge/round2/DRYRUN_R2.md`.
