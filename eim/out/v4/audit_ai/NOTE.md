# AI second-pass audit (EXPLORATORY; not a v4 criterion; not a human rating)
* File: `AI_second_pass.xlsx`, SHA-256 a4cf17d926fbceef5a4ad689490003a2653b1bc6d903c980b0d4c717fd9e24db, received
  2026-12-04 13:46 Asia/Dhaka (after the v4 freeze). Produced with ChatGPT (OpenAI; model version not recorded) by the first author's team,
  outside this project's code; 129/129 rows labelled, IDs and rule texts identical to the blind sheet.
* The file's own method note: labels assigned from rule text, label guide and public feature definitions; "a previous
  AI-labelled version was visible during the conversation, so the pass is not formally blinded". It did not see the
  sealed first-author labels as far as we know, but it is NOT an independent human rater and NOT formally blind.
* Agreement with the sealed first-author labels (`eim/v4/audit/kappa.py`, unchanged): kappa 0.671 (bootstrap 95% CI
  0.560-0.775), raw agreement 80.6% (104/129). Confusion (rows first author, cols AI; def/conv/art):
  [[40,4,15],[4,8,2],[0,0,56]]. ACI+ASEADOS global basis: AI labels 9/11 convention or definitional (82%).
* Disagreements (25): 15 rules whose divisor/multiplier is a gate equal to 1 on a sub-population
  (g(fwd_urg+subflow_fwd_pkts), idle_max·g(...)) - first author: definitional identity on that sub-population; AI:
  artefact. ACI subflow floor rules (2): first author convention (documented ground truth H3); AI artefact.
  down_up_ratio floor (4): definitional vs convention. CICIoT count relations (4): convention vs definitional.
* Use in the paper: reported as "AI-assisted second pass (exploratory, not blinded)", never as inter-rater
  reliability between humans. The pre-registered W6 behaviour test decides the gated rules empirically.
