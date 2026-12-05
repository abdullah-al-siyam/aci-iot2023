# Team consensus audit (EXPLORATORY; non-blind expert review, not inter-rater reliability)
* Received 2026-12-05 01:01 Asia/Dhaka from Galib (first author's team): 129 labels in two columns, "First Set" and
  "Supervisor", identical in 129/129 rows. Produced jointly by Galib, a peer and the supervisor after discussion
  (about 2-3 h, with the labelling guide); the team states no AI was used.
* Not independent of the study: it was produced after the v4 W6 results and the AI second pass had been shared with
  Galib (including which first-author labels failed on unseen traffic), and as a joint consensus. It therefore cannot
  serve as a blind second rater; the two identical columns are one consensus set.
* Agreement (same kappa code as eim/v4/audit/kappa.py, bootstrap seed 0): vs sealed first-author labels kappa 0.627
  (95% CI 0.51-0.74), 78.3% (101/129); vs the ChatGPT pass kappa 0.902 (0.83-0.96), 94.6%.
* Behaviour (v4 W6 test, 117 assessable rules): team labels def/conv hold 42/49, artefact fail 68/68, kappa 0.875 —
  not an independent validation, because the W6 outcomes were known before labelling.
* Main differences from the first author: the 15 gate rules -> artefact; down_up_ratio floor -> convention; CICIoT
  count relations -> definitional; ACI sample-std rule (R005) -> definitional.
* Use in the paper: "post-hoc expert consensus review (co-authors and supervisor, not blind)". A blind rater who has
  seen no results is still needed for an inter-rater claim.
* Provenance clarified by Galib (2026-12-05 01:22): (1) the team first made its own labels; (2) then obtained the
  ChatGPT labels (the file received 2026-12-04 13:46); (3) then reviewed everything jointly with the supervisor and
  produced this final consensus. So the final set was made with the ChatGPT labels in view, which explains the 94.6%
  agreement with them. If the step-(1) labels exist with their original date, they are the closest thing to an
  independent rating and can be scored once with kappa.py (exploratory).
* Timing (Galib, 2026-12-05 01:45): the labelling was done in one Zoom session around 21:00 Asia/Dhaka on 2026-12-04
  by Galib, a peer and the supervisor; the set received is that session's result (no separate earlier set). This is
  after the ChatGPT file (sent 13:46) and after the v4 W6 results were shared (about 15:20), so the set is a
  non-blind expert consensus; it is reported only as such.
