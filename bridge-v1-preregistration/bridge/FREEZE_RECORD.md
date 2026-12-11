# Bridge experiment: freeze record

Protocol: `bridge/PROTOCOL_bridge_v1.18.md` (frozen as is; its status line was written before approval and is not
edited, because no file content changes under an existing version name). This record states what has happened since.

## Approval

- 11 Dec 2026: the supervisor (Taslima Akhter) approved v1.18 and asked the team to start the work (relayed by the
  team, 11 Dec 2026, 11:01 +06). This covers the step D design (sections 4a, 9, 12), as the protocol requires.
- An external reviewer of v1.18 suggested separate symbols for the witnessed rules before and after calibration
  (R_new and R_new,cal). This is notation only: the v1.18 tables already define R-new as the witnessed rules of R_cal.
  The code and results use explicit names (`R_new_cal` = R-new of the protocol; `R_new_uncal` = witnessed rules of
  R_uncal, secondary only; `witnessed_R_D` = all witnessed retained rules). The protocol text is not changed.

## Implementation details fixed before the run (no design change)

These are choices the protocol leaves to the code. They are fixed here, in the frozen code, before any study data are
scored.

1. N1 (20,000 stratified test flows, seed 0): proportional allocation by class, floor(20,000 x class share), the
   remainder one row each to the classes with the largest fractional parts (ties: lower class index); rows drawn
   without replacement by one `default_rng(0)` in class order (`bridge/study.py stratified_sample`).
2. N2: `src/run_adv.py attack_pool` (the E3 pool, seed 0, 1,500 rows) on the temporal test split.
3. Calibration sets: traces by `bridge/synth.gen_flows(trace seed, 150)`; knobs by `default_rng(knob seed)`, draw 1
   then draw 2, each `u = rng.random((1050, 3))` then `S = rng.choice([0, 40, 400], 1050)` (`bridge/stepd.py`).
4. Attribution (seed 3003): one `u` and one `S` draw on the seed-3001 traces; padding-only uses u0 (k = 0,
   alpha = 1), dummies-only uses u1 and S (pad = 0, alpha = 1), dilation-only uses u2 (pad = 0, k = 0). A dropped rule
   is reported as broken by a single mutation when its violation rate among assessable rows of that set exceeds 0.1%.
5. Rule identity for the stability report: the position in the EIM rule list after step C (one list, one universe
   for all four calibration sets).
6. Hash framing of a JSON part: the framed header is {"name": ..., "json": <object>}, followed by a zero-length
   payload (the array framing of section 12 with an empty payload). Arrays as in section 12.
7. Witness search: validity counts (attempts, valid, invalid) are computed for all 101 settings; per-rule candidate
   and rejection counts cover the settings searched until that rule's first admitted witness.
8. Section 7 "faithful": |prediction - re-extracted| / max(|re-extracted|, 1) <= 0.01 for every feature; per model,
   features with a non-finite error in any row of that model are left out (as in P1).
9. Tolerance sensitivity (descriptive): rules rebuilt from a patched in-memory copy of `eim/v3/score_baselines.py`
   with both tolerances (1e-3 equalities, 1e-9 inequalities) halved or doubled; the frozen file is not changed.
10. Claim B is assessed only if Claim A is established on all 14 components (section 8); its components are still
    computed and reported. A failed interpretability gate on a dataset makes every Claim A and Claim B component on
    that dataset "inconclusive (not interpretable)".
11. N3 as a set (descriptive) = the 1,050 unmutated P1 traces (draw-0 rows); the gate pairs every N4 row with its own
    unmutated trace (N3 repeated per draw), clustered by source flow.
12. Disjointness of step D and evaluation traces is reported two ways: by generation (disjoint seeds, separate RNG
    streams) and by content (traces whose packets are identical by chance). See dry-run finding F9.

## Step D dry-run (synthetic data only; seed 2026 refused)

Details and findings F9-F11: `bridge/DRYRUN_FINDINGS.md` (section "Step D dry-run").
- Known-answer and unit checks of step D (parts S and K, both profiles): 28 of 28 passed
  (`bridge/dryrun_out/stepd/checks_SK.json`).
- The v1.12 known-answer suite (classification, D fixture, tolerance accumulation, floor validation, H+ boundary
  cases, statistics) re-run on the final code: 74 of 74 passed, 1 not applicable (idle features absent in ACI)
  (`bridge/dryrun_out/dryrun_ABCD.json`).
- Full-pipeline repeatability: two separate runs on the same synthetic inputs gave the same pipeline SHA-256,
  616f53a8e08d69f608042217ae31d3f9c55a40c770f038078b31336d38d6e380 (233 parts; result files byte-identical).
- No study data were read by any of these runs.

## Freeze checks

`bridge/freeze_bridge.py` writes `bridge/FREEZE_MANIFEST.sha256` (protocol, this record, the import closure of the
study run, the input files, the dry-run records, pinned package versions) and `bridge/FREEZE_CHECKS.json` (EIM v6
code used by the bridge against the v6 manifest; the four files of the public v3 record against their v3 hashes).
The manifest's own SHA-256 is published with the tag `bridge-v1-freeze`. The study run starts only after the tag is
public; the posting is recorded in `bridge/FREEZE_POSTING.md`, outside the manifest.
