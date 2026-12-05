# EIM v4 results (pre-registration `eim/PREREGISTRATION_v4.md`, frozen 2026-12-04T07:26:38Z, public tag eim-v4-freeze)
Status: COMPLETE. Lab runs: Kaggle, 4 sessions, started 08:16Z (after the public posting), all workers exit 0, no guard stop.

| ID | Criterion | Result | Status |
|---|---|---|---|
| W1 | Lab recall, seed 31 (FRESH) | 64/64 planted conventions recovered, 64/64 assessable (ddof assessable through the backward direction in all 16 variants). BUT the registered cap (6 h per variant, sec. 4) was exceeded by the 4 subflow=floor x flags=count variants (6.50-7.19 h; all finished within the 11-h Kaggle session). Counting them as 'not finished' as sec. 4 says: 48/64. The frozen scorer `lab_v4 score` does not apply the cap and prints 64/64 | **not passed** (as registered); 64/64 without the cap |
| W2 | Lab precision, seed 33 random flows (FRESH) | 12/16 variants pass; the 4 subflow=floor x flags=count variants have 3/4 global rules holding (75%) — the failing rule `subflow_bwd_byts = floor(bwd_bytes / (down_up_ratio+ack_cnt+1))` holds on the lab families (seed 32 check: 100%) but on 48.6% of random flows: a family artefact that the random-flow test is designed to catch. Pooled 32/36 (88.9%) | **not passed** |
| W3 | CSE-CIC-IDS2018 Thursday (FRESH) | 6/6: all six code-derived predictions confirmed by their direct tests AND recovered (G1 sample std, G2 first packet twice, G3 subflow = totals, G4 binary flags, G4b Fwd PSH Flags = the column headed "SYN Flag Cnt", G5 fwd_act_data_pkts <= fwd_pkts-1). v3 regex predicates: also 6/6 | **passed** |
| W4 | Speed | datasets within minutes (CSE-Thu: mining 927 s + reduce 41 s). Lab: 12/16 variants 0.25-1.26 h; the 4 floor x count variants 6.50-7.19 h (> 6 h cap). v3: those 4 did not finish in 11 h; the other 12 took 0.2-6.4 h. Identity of output with v3: 9/9 (pre-freeze) | **not passed** (4 over cap) |
| W5 | ACI, ASEADOS re-run (NOT fresh) | ACI 4/4, ASEADOS 4/4 (H1-H3 semantic, H4 v3) | **passed** (regression check only) |
| W6 | Audit validity without a second person | 117/129 assessable; artefact-labelled rules fail on unseen traffic 52/52 (100%); definitional/convention-labelled rules hold 42/65 (64.6% < 90%); kappa(label, behaviour) 0.62 (95% CI 0.49-0.75) | **not passed** |
| W7 | Daikon on fresh inputs (descriptive, same semantic scorer) | CSE-Thu: EIM 3/3 (std, duplication, subflow), precision 0.94, 197 relations; Daikon B1 1/3 (subflow), precision 1.00, 258; B2 1/3, 0.85, 1,556. Lab seed 31 (16 variants, 48 assessable): EIM 48/48, median precision 0.67, median size 609; B1 16/48, 1.00, 336; B2 16/48, 0.68, 1,650. Note: as in v3's same-scorer check, the scorer evaluates conditional rules without their condition, which lowers EIM's precision (large conditional basis in v4) | descriptive |

## W3 notes (fresh day, same CICFlowMeter build)
G1 is now assessable and recovered: 966 informative forward two-packet rows on the hold-out half (v3 Wednesday file:
G1 mined but removed by the 5% support fraction; v4 change C2). The flag-column mapping (G4b) repeats on a second day.
Global basis (5 rules) all definitional; copy classes include fwd_psh ~ "syn_cnt" (the G4b mapping).

## W6 diagnosis (written after the result; the criterion stays failed)
The 23 definitional/convention-labelled rules that did not hold:
* 15 "gate" rules (factor g(fwd_urg+subflow_fwd_pkts) in ACI, idle_max·g(flag counts) in ASEADOS): labelled definitional
  by the first author (identity on unidirectional flows). On witness traffic the gate is not 1 where the identity holds,
  so these are dataset artefacts (fwd_urg is constant 0 in ACI). The first-author labels were wrong; the AI second pass
  (exploratory, `eim/out/v4/audit_ai/`) had labelled them artefact.
* 6 rate rules (flow_duration = 1e6·n / pkts_s): fail on witness traffic only (zero-duration flows: the reference
  extractor divides by max(duration, 1 us), CICFlowMeter does not); the two CSE ones HOLD on the fresh Thursday file.
  A limitation of the witness model, not of the labels.
* down_up_ratio = floor(bwd_pkts_s / fwd_pkts_s) fails on both tests (rounding of the stored rates): mislabelled.
* flow_iat_max = idle_max: holds only where idle_max != 0 (the rule's own support in EIM); the registered test uses all
  defined rows. A limitation of the registered test.
Exploratory: the AI second-pass labels agree with observed behaviour better than the sealed first-author labels
(kappa 0.82 vs 0.62; def/conv hold 83% vs 65%; artefact fail 97% vs 100%).

## Lab notes
* C2 (informative support) made the std convention recoverable everywhere it is assessable: v3 lab ddof 0/12 -> v4 16/16.
  It also enlarged the conditional basis (v3 39-156 rules per variant; v4 98-407), which is what made the four
  floor x count variants slow again and is the honest cost of C2.
* Summary of v4 primary criteria: passed W3, W5; not passed W1 (cap), W2, W4, W6; W7 descriptive.
