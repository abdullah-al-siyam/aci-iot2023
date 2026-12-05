# EIM v5 run log
* 2026-12-04 ~17:00Z: profiling v4 slow variant (exploratory, on v4 data): time in probe xreplace/evalf (44%) and subs
  (37%); S1 added (node-memoised probe, memoised subs, deferred quotient). First slow identity attempt killed by the
  sandbox memory limit (6.3 GB of memo); cache bounds added (pure caches). D1 (alternative forms) added.
* Identity: 4 exact same-machine checks identical; slow variant relation-identical to Kaggle v4 (see IDENTITY_CHECK_v5.json).
  Exploratory finding: v4 Kaggle outputs vs a re-run here differ in last-digit constants and 'substitutable' flags.
* Readiness: v3 suites 9/9, 68/68; test_semantic 15/15; smoke OK.
* 2026-12-04T21:06:25Z: v5 frozen (manifest 77c4ac51…). Waiting for public posting.
