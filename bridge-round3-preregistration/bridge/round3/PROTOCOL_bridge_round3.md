# Bridge experiment, round 3: attack model v2.2 (registered 12 Dec 2026)

Status: registered before the round-3 study run. Analysis plan: `bridge/PROTOCOL_bridge_v1.18.md`, unchanged.
Supervisor decision (12 Dec 2026, relayed by the team): option B of the round-2 report - fix the second defect and
re-run the full work.

## 1. Why
Round 2 (tag `bridge-round2-freeze`, results in `bridge/run_out_r2/`): ACI-IoT-2023 7 of 7 components pass;
ASEADOS-SDN-IoT 4 pass, 2 fail (PS-BB vs LGBM, medium and high: 46.5% and 43.5% of changed flows violate R_cal, all
through the calibrated rule `idle_max <= flow_iat_max`), 1 inconclusive (PS-WB vs MLP changed 59 flows, minimum 100).

## 2. Cause (found on the TRAINING split only)
In all 34,855 ASEADOS train flows with two packets and an idle period, idle_mean = idle_min = idle_max =
flow_iat_max: the single gap is the idle period. When dummies are inserted after the first packet, v2/v2.1 shorten
that gap in flow_iat_* (to g1 = alpha x gap - k x d) but only scale the idle statistics by alpha, so idle_max exceeds
flow_iat_max. On 8,000 train rows with random in-budget knobs this happens in 31.4% of rows under v2.1 and in 0.0%
under v2.2. (ACI-IoT-2023 has no idle features.)

## 3. Change
`src/mutation.py`, model version "v2.2" = v2.1 plus: for flows with one original gap that is an idle period and k > 0
dummies, idle_mean, idle_min and idle_max are set to the shortened gap g1 (as flow_iat_max). Versions "v2" and "v2.1"
are unchanged (identical outputs to their frozen files on 8,000 train rows per dataset). Extractor conventions: r2
(round 2), unchanged.

Checks before registration: train-split proxy of B2 (8,000 train rows, random knobs, all calibrated rules of round 2):
ASEADOS rows newly violating a calibrated rule 31.4% (v2.1) -> 0.04% (v2.2); ACI 1.1% (unchanged, as in round 2).
Synthetic P1-type traces (seed 205): v2.2 predictions within 1% of the re-extraction for 93.1% of flows (as before).

## 4. What is re-run, unchanged except for the model version
As round 2 (`bridge/round2/PROTOCOL_bridge_round2.md`, section 4), with v2.2: the ARCADE experiments
(`run_v22_rerun.sh`; the v2.1 outputs archived in results_v21/, models_v21/, pcap_val/out_v21/, figures_v21/) and the
bridge (`bridge/run_bridge_r3.py`; EIM rules after step C from the bridge v1 checkpoints; step D, classification,
evaluation sets, gate, Claim A and Claim B re-run with every rule of v1.18).

## 5. Reading
Sections 8 and 9 of v1.18 apply. All rounds are reported (v1, round 2, round 3). The limitation of round 2 applies
again: the fix was designed after the round-2 failure was seen and the B2 test re-uses the same test-split attack
pool; round 3 confirms that the identified defect is removed, it is not an independent test of a blind fix.

## 6. Dry-run (synthetic data only; seed 2026 refused)
See `bridge/round3/DRYRUN_R3.md`.
