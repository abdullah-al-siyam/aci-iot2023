# Amendment A1 to the bridge freeze (registered 2026-12-11, before any study result existed)

Frozen protocol: `bridge/PROTOCOL_bridge_v1.18.md`; freeze manifest `bridge/FREEZE_MANIFEST.sha256`, SHA-256
7dc26c0c5396080eba612f6a2383520bf69284ae7e08a0b33bb0f5e7cefde63c, public at tag `bridge-v1-freeze`
(commit 0b8f4c5). The frozen files are not edited; the original manifest still verifies.

## What happened
The study run started at 2026-12-11 06:43:25 UTC after the manifest verified. On the first dataset (ASEADOS) it
stopped inside frozen EIM v6 reduction (`eim/v5/reduce_v5.py`, `Calculus.try_derive`, line 346) with
`TypeError: Cannot convert complex to float`: a candidate symbolic derivation produced a complex coefficient q, and
`float(q)` raised. The run ended before any rule list was written: no EIM rule set, no step D result, no
classification and no evaluation set was produced or seen (`bridge/run_out/run_log.txt` holds two lines; the
traceback is kept in `bridge/run_out/crash_A1.log`).

## Change
`bridge/amend_A1.py` replaces `Calculus.try_derive` at run time by a copy that differs in one place only: when
`float(q)` raises TypeError (a complex coefficient), that candidate derivation is skipped instead of stopping the
run. A relation with a complex coefficient is not a derivation of a real-valued rule. Wherever `float(q)` succeeds,
the behaviour is exactly the frozen one, so no earlier result of the frozen code changes.

Check (synthetic dry-run data, both profiles): EIM with A1 gives rule lists identical to those of the frozen code in
the step D dry-run (`bridge/dryrun_out/stepd/pipeline_run1.json`): see `bridge/AMENDMENT_A1_check.json`.

`bridge/run_bridge.py` now applies A1 and verifies `bridge/FREEZE_MANIFEST_A1.sha256` (the original manifest's files,
with the changed `run_bridge.py`, plus this amendment, `amend_A1.py`, the check, the original manifest and the posting
record). Nothing else changes: no criterion, threshold, input, seed or rule of the protocol.

The study run is restarted from the beginning after this amendment is public (tag `bridge-v1-amendment-A1`).
