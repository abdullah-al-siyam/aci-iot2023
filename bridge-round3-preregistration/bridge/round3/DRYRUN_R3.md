# Bridge round 3: dry-run record (synthetic data only; seed 2026 refused; 12 Dec 2026)

Configuration: attack model v2.2, extractor conventions r2 (set explicitly and asserted).
- Step D checks (parts S and K): 28 of 28 passed (`checks_SK_r3.json`).
- v1.12 known-answer suite: 73 of 74 passed, 1 not applicable (`dryrun_ABCD_r3.json`); the one failure is the
  ASEADOS one-packet fixture that states the frozen extractor convention, as in round 2 (`bridge/round2/DRYRUN_R2.md`).
- v2.2 known-answer check (`check_v22_known_answer.json`): two-packet ASEADOS flow with one 8 s idle gap, 5 dummies,
  alpha 1.5: v2.1 gives idle_max 12,000,000 > flow_iat_max 11,999,995; v2.2 gives idle_mean = idle_min = idle_max =
  flow_iat_max = 11,999,995. Passed.
- Full round-3 pipeline run twice: identical pipeline SHA-256
  f2d9566ca932eefa1ed253ddd4848b18357d6a6a5df8ded9a439a3192c1dca6f, which is also the round-2 dry-run hash: the
  synthetic tables contain no two-packet flow with an idle period (0 of 2,800 ASEADOS train rows), so v2.2 and v2.1
  coincide on them. The v2.2 change is exercised by the known-answer check and by the train-split proxy in the
  protocol (section 3), not by this synthetic pipeline run.
