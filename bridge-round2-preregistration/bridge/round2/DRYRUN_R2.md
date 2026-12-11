# Bridge round 2: dry-run record (synthetic data only; seed 2026 refused; 11 Dec 2026)

Configuration: attack model v2.1, extractor conventions r2 (set explicitly and asserted).
- Step D checks (parts S and K, both profiles): 28 of 28 passed (`checks_SK_r2.json`).
- v1.12 known-answer suite: 73 of 74 passed, 1 not applicable (`dryrun_ABCD_r2.json`). The one failure is expected:
  the ASEADOS one-packet fixture states the FROZEN convention (the first packet double-counted: pkt_size_avg 120,
  pkt_len_mean 60, pkt_len_var 0). Under r2 the same packet gives 60 / 30 / 1800 (a zero-length double-counted
  element, since the flow has no backward packet - a case absent from the real ASEADOS data), and the hand
  identities H-2, H-3 and H-7 still hold exactly (checked separately). The ACI fixture passes.
- Full round-2 pipeline (EIM rules after step C fixed to those of the v1 dry-run, step D, classification, attack
  generation, scoring, decision; both profiles), run twice in separate processes: identical pipeline SHA-256
  f2d9566ca932eefa1ed253ddd4848b18357d6a6a5df8ded9a439a3192c1dca6f (233 parts, result files byte-identical),
  about 34 minutes per run.
- Synthetic outcomes (not study results): reference extractor vs cicflowmeter 0.5 agreement 99.58% (99.70% with the
  frozen conventions; the difference is fwd_act_data_pkts, which cicflowmeter 0.5 counts with the first packet and
  the ACI build does not); v2.1 predictions within 1% of the re-extraction for 91.8% of P1-type flows (draws 0-1).
  B2 on the synthetic tables: ASEADOS profile 5 of 5 pass; ACI profile PS-BB 4 variants fail as in the v1 dry-run
  (traffic-regularity rules on synthetic data, dry-run finding F4), PS-WB passes.
