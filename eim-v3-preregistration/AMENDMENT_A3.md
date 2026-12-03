# Amendment A3 to PREREGISTRATION_v3 (registered 2026-12-03, after B2 was seen to produce no output)

Frozen protocol: manifest SHA-256 488b0af2cc8ab17b058b475445c0cfdbd305763998f52cd3091563da76b13f38.

## Observation
Under Amendment A1, all 19 B2 runs (Daikon with the splitter file `fwd_pkts == 2`, `bwd_pkts == 2`) finished with
exit code 0 but printed no invariant at all, neither for the main program point nor for the conditional ones.
Diagnosis on ACI: Daikon reports "2 of 2 splitters successful" and writes an invariant file, but with the default
program-point hierarchy no invariant is kept for a `point`-type program point that has splitters; with
`--nohierarchy` the same run prints the main point and its conditional points (5 sections). B1 (no splitters) is not
affected.

## Change
B2 is re-run with the single extra option `--nohierarchy`, everything else as in A1 (same jar, inputs, heap, cap):
`eim/out/v3/run_daikon_A3.py`, outputs in `eim/out/v3/baselines/outputs_A3/`. Scoring is the frozen scorer applied to
these files (with A2's PySR filter where PySR is involved).

## Disclosure and reporting
Written after the empty B2 outputs were seen; no B2 invariant had been seen, because none was produced. Both are
reported: B2 as pre-specified (no output, recall 0) and B2 with A3 (primary for the comparison, since a configuration
that prints nothing is not a fair baseline).
