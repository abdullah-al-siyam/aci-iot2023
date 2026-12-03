# Amendment A1 to PREREGISTRATION_v3 (registered 2026-12-03, before any Daikon result was produced)

Frozen protocol: manifest SHA-256 488b0af2cc8ab17b058b475445c0cfdbd305763998f52cd3091563da76b13f38.
This amendment changes only where and how the Daikon baselines B1 and B2 are executed. No criterion, input,
configuration or scoring rule changes. The frozen files are not edited (the original manifest still verifies).

## Reason
The Kaggle run of `eim/v3/kaggle_baselines.ipynb` (2026-12-01, four parts) completed PySR (B4: 153 runs, B4all: 128
runs). All 38 Daikon runs (B1 and B2 on 19 input sets) stopped at once with "File …/<name>.dtrace.gz not found":
Kaggle decompresses `.gz` files inside uploaded datasets, so the trace files arrived as `<name>.dtrace`. No Daikon
invariant was produced or seen.

## Change
1. B1 and B2 are executed in the analysis environment (2 CPUs, 7 GB RAM; OpenJDK as recorded in the run log) on the
   same exported inputs (`eim/out/v3/baselines/inputs/`, the files whose SHA-256 are in its manifest.json; the CSV
   matrices are hash-checked before running).
2. Same Daikon release 5.9.0: `daikon.jar` from the official release tarball as unpacked on the team machine
   (the jar used for the 2026-11-26 B1 run), SHA-256 b795a58df12d0c9a7049dca9a4dc3d922cbfc215b8099502747fa09d024fbe32.
3. Same commands: `java -XmxM -cp daikon.jar daikon.Daikon --no_text_output -o <inv.gz> <decls> <dtrace.gz> [<spinfo>]`,
   then `daikon.PrintInvariants <inv.gz>`; same 6-hour cap per run. Heap M = 3 GB (the machine has 7 GB); a run that
   fails for lack of memory is repeated once with M = 6 GB while nothing else runs, and both attempts are reported.
4. Runner: `eim/out/v3/run_daikon_A1.py` (writes the same output files as the notebook: `B1_<name>.inv.txt`,
   `B1_<name>.json`, …). Scoring unchanged (`eim/v3/score_baselines.py`).
5. PySR results from the original Kaggle run are kept unchanged.

## Not changed
Lab criteria V2/V3 and their predicates. (The lab variants are being executed across several machines because of
compute limits; that is an execution matter recorded in `eim/out/v3/RUN_LOG.md`, with a reproducibility check.)
