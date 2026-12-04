# EIM v4 run log (pre-freeze work; no v4 study run yet)

* 2026-12-04 10:33Z: speed work (C1). Re-created the exact reduce_v3 inputs of finished v3 runs with the frozen
  miner (`eim/out/v4/speed/dump_inputs.py`, `dump_ds_inputs.py`) and compared `reduce_v4` (EIM_V3_COMPAT=1) with the
  stored v3 outputs (`check_identical.py`). Results collected in `speed/IDENTITY_CHECK.json`.
* Memoisation alone (equations, solved forms, outcomes): 127 s -> 85 s on d1-dupyes-sftotal-flfirst. Profile showed
  sympy `together` in the denominator helper and in `cancel` dominating; added denominator memo and the numeric
  probe (`Calculus.nonconstant`): 52 s. Slow variants: d0-dupno-sffloor-flfirst ~3,200 s (v3) -> 444 s;
  d0-dupno-sftotal-flcount ~10,800 s (v3) -> 1,208 s. All identical.
* 11:39Z: two heavy jobs in parallel were stopped by the sandbox memory limit (OOM; no output written by them).
  From here heavy jobs run one at a time from a queue (`/tmp/queue.sh`).
* Audit (W6) preparation: `eim/v4/audit/build_audit.py` -> 129 items, blind sheet (Sheets artifact "EIM blind rule
  audit — second labeller"), author labels sealed SHA-256 c709bd2c…; `kappa.py` self-tested on a synthetic sheet
  (no real labels involved).
* Readiness: `test_semantic` 15/15; v3 synthetic 9/9 and negative 68/68 with reduce_v4 (C2 on)
  (`eim/v4/out/v3suite/`).
* Exploratory: v4 semantic predicates re-applied to v3 ASEADOS outputs (seeds 0/1/2): ddof, dup, subflow recovered in
  all three, including seed 2 (equivalent form). File `eim/out/v4/semantic_rescore_v3_aseados.json`.
* 12:05Z: identity check C1 complete: 9/9 identical (lab d1-dupyes-sftotal-flfirst, d0-dupno-sffloor-flfirst,
  d0-dupno-sftotal-flcount; datasets ACI, ASEADOS, UNSW, CICIoT, CSE-2018 Wednesday, UWF), `speed/IDENTITY_CHECK.json`.
  Lab v4 smoke (seeds 911-913, two variants) ran end to end (`eim/out/v4/smoke/lab_smoke_v4.json`).
* 12:06Z-: exploratory v3-equivalent reduction of d0-dupno-sffloor-flcount (never finished under v3) started; still
  running at 13:00Z (> 50 min, vs > 11 h unfinished in v3); stops when the session ends unless finished.
* Thursday-15-02-2018 CSE file placed by the user in TEAM RESEARCH (375,945,899 bytes); transfer to the workspace
  timed out twice (file too large for one transfer); to be sent compressed. Not opened.
* 13:25Z: exploratory v3-equivalent run of d0-dupno-sffloor-flcount stopped by us after ~80 min unfinished (to free memory for the final pre-freeze re-check); its timing will come from the v4 lab runs.
