# Amendment A2 to PREREGISTRATION_v3 (registered 2026-12-03, AFTER the as-coded baseline scores were seen)

Frozen protocol: manifest SHA-256 488b0af2cc8ab17b058b475445c0cfdbd305763998f52cd3091563da76b13f38.

## Discrepancy
`BASELINE_PROTOCOL_v3.md` section 4 defines PySR's output relations as "Pareto-front equations with error <= 1e-6"
(Size), and Precision as the share of the method's output relations that hold. The frozen scorer
`eim/v3/score_baselines.py` does not apply the error filter: it scores every Pareto-front equation, including
approximate ones, which lowers PySR's precision and raises its size.

## Change
`eim/out/v3/score_baselines_A2.py` re-scores with the filter (PySR loss <= 1e-6); everything else is the frozen
scorer. Output `baseline_scores_A2.json`. A set whose PySR equations all exceed the threshold is shown as "not run" by
the frozen code path; in A2 this means "no equation met the loss threshold" (every PySR run did run).

## Disclosure
This amendment was written after the as-coded PySR scores had been computed and seen. Both versions are reported:
A2 as primary, because it follows the pre-registered text; the as-coded numbers alongside it.
