# Bridge Experiment Protocol (v1.18, revised for supervisor review)

TEAM RESEARCH - links ARCADE-NIDS (adversarial evaluation and defence) and EIM (extractor invariant mining)

Status: REVISED DRAFT for supervisor review, not frozen and not freeze-ready. v1.12 was approved by the supervisor;
v1.13 to v1.18 add a design change (step D, section 4a) found necessary by the synthetic dry-run, which needs her explicit
approval. Approval of v1.18 is a design approval of step D and of this revised protocol; it is not permission to run
the experiment and not a freeze. No study run may start before (1) supervisor approval of v1.18, (2) a dry-run of the step D code on
synthetic data, (3) SHA-256 freeze of this file and the code, and (4) a public GitHub release tag `bridge-v1-freeze`.
No real study data have been used by the bridge code.

Version history (all before any run; nothing in this protocol has been computed on the bridge sets):
- v1 (10 Dec 2026): first draft.
- v1.1 (10 Dec 2026, self-review): positive control and packet-level test redefined; flow-level inflation fallback added.
- v1.2 (10 Dec 2026, external review by a colleague): paired statistics, one-sided bounds, both metrics fixed in advance
  (no metric switching), B1 compared with its own source flows, B2 on flows the attack actually changed, margin
  rationale and sensitivity grid, independent evidence for the positive control, assessability and lineage reports,
  a development-history disclosure, and a narrower claim. Appendix A maps every review point to the change made.
- v1.3 (10 Dec 2026, second external review of v1.2): EIM rules split into R-overlap (implied by the hand-coded
  identities) and R-new (not implied), classified by a fixed procedure before any evaluation set is scored; B1-B3
  also evaluated on R-new, which alone can support the word "independent"; B3's McNemar test replaced by a
  cluster-level test; wording on independence made more careful. Appendix B maps the second review.
- v1.4 (10 Dec 2026, third review, focused on the R-overlap / R-new classification): the hand set H is widened from
  the 10 checked identities to every relation the v2 model writes by formula (Appendix C); membership of R-new now
  needs a verified counterexample (witness), so anything not shown to be new stays in R-overlap; feature domains
  and inequalities are handled explicitly; a known-answer test suite must pass before the freeze; B2 under Claim B
  uses only R-new rules the attacker can affect; the EIM v3 exposure is dated against the ARCADE code. Appendix D.
- v1.5 (10 Dec 2026, fourth review): relations the v2 model only preserves (common scaling, unchanged features,
  coordinated or conditional changes) are now caught: a rule enters R-new only if the frozen v2 code itself can be
  shown to break it (a transformation witness), so no list of relations is relied on; hand-check tolerances fixed;
  boundary cases added to the H+ check; B2 under Claim B made per variant, with the features actually changed
  reported; the v3 chronology verified against the public v3 freeze. Appendix E.
- v1.6 (10 Dec 2026, fifth review): a witness output must satisfy all applicable H+ relations, not only the 10
  identities; R-overlap is described only as "no witness in the fixed search", not as "preserved by v2"; Claim B is
  evaluated on eligible pairs (rules assessable on both members and, for B2, with a changed feature), with all-flow
  results secondary; the verifier is described as a reproducibility check; a v3 chronology verification log is kept.
  Appendix F.
- v1.7 (10 Dec 2026, sixth review): the B3 sign test uses the same eligible draws as the bootstrap; a witness must
  still break the rule after its output is projected onto H+ exactly, so that the tolerances of H+ cannot add up to a
  false admission; an explicit admission margin for inequalities; a concrete fixture for the domain-implied test.
  Appendix G.
- v1.8 (10 Dec 2026, seventh review): C-5 made explicit in the projection, with every H+ residual checked after
  projection; a dedicated tolerance-accumulation test; a deterministic domain fixture; the different weighting of the
  B3 sign test stated; the chronology claim narrowed to the files actually verified. Appendix H.
- v1.9 (10 Dec 2026, eighth review): floor-based relations (H-9, C-2, C-8) validated by exact integer equality;
  the two rejection grounds of the accumulation test evaluated independently; the wording of the B2 margin made
  exact (a difference from the source flows, not an absolute rate). Appendix I.
- v1.10 (10 Dec 2026, ninth review): the floor fixture split into a direct test of the post-projection validator
  and a separate test of the projection; applicability conditions of every H+ item at zero and one packet, taken
  from the frozen extractor and check code. Appendix J.
- v1.11 (10 Dec 2026, tenth review): C-7 written in the extractor's three-branch form, with a recorded case where
  the v2 code departs from it; the n = 0 wording corrected (D does not exclude it); the n = 1 case of H-3 shown on
  the frozen extractor. Appendix K.
- v1.12 (10 Dec 2026, eleventh review): wording only. The H+ check in section 4 states how the documented C-7
  departure is counted; the n = 0 rule states that the whole flow is excluded. Appendix L.
- v1.12 approved by the supervisor (10 Dec 2026). Code written and dry-run on synthetic data only (section 13).
- v1.13 (10 Dec 2026, from the dry-run, reviewed by a colleague): two text errors corrected (H-9/C-2 profile;
  T2 has 5 variants, so 14 confirmatory comparisons per claim); T1 "repaired" defined exactly; step D
  (realistic-mutation calibration) added with calibration/evaluation separation, a fixed rule-level criterion, full
  reporting, an interpretability gate and B3 safeguards; N4 described as a packet-re-extracted control.
  Appendix M.
- v1.14 (10 Dec 2026, colleague's review of the dry-run code and results): the dry-run record no longer claims that
  the whole pipeline is repeatable (only the classification stage was checked); the single-seed (201) filter results
  are labelled exploratory; step D adds a seed-stability report; the step D dry-run requirements are listed (rule
  lists, the interpretability gate as a coded check, a full-pipeline repeatability test); the dry-run package is
  described honestly as not standalone, with a separate reproducibility package. Appendix N.
- v1.15 (10 Dec 2026, two further reviews: the reproducibility package, and Bengali-English consistency): a
  pre-specified reading of the seed-stability report; the scope of the full-pipeline SHA-256 test, with the handling
  of run metadata; the stability seeds listed one by one; step D's calibration stated as a check on synthetic
  packet-level mutations, not a validation on captured traffic; pinned package versions in the reproducibility
  package. The Bengali summary was corrected in four places to match this protocol. Appendix O.
- v1.16 (10 Dec 2026, two further reviews): EIM halves described as the code forms them (disjoint, each capped at
  50,000; ASEADOS below the cap); step D rewritten in one place with fixed roles for every seed, a minimum of 30
  distinct source traces, calibrated rules as the primary rule set, the gate's separation from calibration stated,
  the Jaccard index for empty sets, and a complete serialisation and scope for the pipeline hash (IDs, pair maps and
  masks included); a definitions table for H1-H4, H-1..H-10, C-1..C-10 and H+; per-rule eligible counts for
  Claim B; a reading of B2 next to absolute rates; a zero-assessability flag; approval wording for v1.16.
  Appendix P.
- v1.17 (10 Dec 2026, a further review): specification only, no design change. All six stability seeds listed in
  section 12; the trace-level rate's denominator; the exact witness-flow sampling rule and the reporting of invalid
  Mutator outputs; the projection-change formula; the byte framing of the pipeline hash; points for discussion with the
  supervisor collected in section 14. Appendix Q.
- v1.18 (11 Dec 2026, a further review): wording only, no design change. One table states which rule set each
  analysis uses (Claim A on R_cal, Claim B on R-new, which is the witnessed part of R_cal); the seed pairing of the four
  calibration sets and the six pairwise Jaccard comparisons; 99.9% stated as an operational threshold; the guarantee
  on R-new stated as a condition, not as a certainty. Appendix R.

## 1. Question and the claim it can support

Question: do rules that EIM mines from real CICFlowMeter output, independently of our attack code, separate
unrealistic adversarial flows from realistic ones?

If yes, EIM's output acts as a realism oracle for ARCADE's attacks that is separate from the attack code. That is the methodological
link the combined paper needs: extractor rules (EIM), then extractor-faithful attacks and defence (ARCADE).

Scope of the claim. Passing the EIM rules is a feature-space check: the feature vector is consistent with the
arithmetic of the extractor as observed in real data. It is a necessary condition for realism, not proof that the
flow can be produced as packets on a real network. The paper will word the result as "extractor-rule consistency
as a feature-space realism check" and will not call it packet-level or network-level realism.

Scope of "independent". The EIM rules are discovered by a separate algorithm from data, not taken from our code: the
discovery is algorithmically separate. It is not fully independent and not an external validation, because the team
has analysed both datasets before, including with an earlier EIM version (section 10). The paper will use exactly this
wording. The word "independent" is used only for the R-new results (section 4), and only if they pass (section 9).

## 2. Why circularity is a risk, and how this design limits it

| # | Circular path | How this protocol handles it |
|---|---|---|
| C-a | The v2 mutation model was built from the hand-found rules H1-H4. If the realism check uses the same rules, v2 passes by construction, even when EIM rediscovers them. | Use rules mined by EIM from the real dataset (written by the Java CICFlowMeter), not our hand-coded identities (`src/mutation.py extractor_consistency`). Split the EIM rules into R-new (rules the frozen v2 code is shown, by a verified witness from a fixed search, to be able to break) and R-overlap (all others, including every rule v2 writes or preserves) by a fixed procedure (section 4), and evaluate B1-B3 on R-new separately. Only R-new results can show what EIM adds independently of the rules the attacks were built from. |
| C-b | Packet re-extraction (P1, 93.1%) uses our own reference extractor, which implements the same conventions. | Re-extracted flows come from real packets, so they serve only as a packet-re-extracted mutated-traffic control (N4), never as ground truth for the rules. The reference extractor agrees with the independent Python `cicflowmeter` 0.5 on 99.7% of 9,450 feature pairs (9 features it supports); this check is repeated and reported. |
| C-c | Rules mined on one traffic population include traffic regularities (the v6 lesson). Legitimately different traffic then "violates" them for reasons unrelated to realism. | (i) Rules must survive EIM step C (cross-source confirmation) on a separate time split; (ii) negative controls measure the baseline violation rate of real traffic (N1, N2) and of synthetic, unmutated traffic (N3); (iii) a positive control checks that the oracle can detect a known-wrong attack model at all (B3); (iv) step D (section 4a) drops rules that packet-level mutations of fresh synthetic traces break, and an interpretability gate checks on N4 that the remaining rules are not still confounded. The dry-run showed (iv) is needed: on synthetic data, packet-re-extracted mutated traffic violated the unfiltered rules in 63-78% of flows. |

The remaining, unremovable limitation (the data are not new to the team) is disclosed in section 10.

Definitions of the hand-derived rule sets (they are different things, used for different purposes):

| Name | What it is | Where used |
|---|---|---|
| H1-H4 | the four extractor rules found by hand on these datasets in November 2026, from which the v2 mutation model was built | history (sections 2, 10) |
| H-1..H-10 | the 10 hand-coded identities that implement H1-H4 as checks (`src/mutation.py extractor_consistency`) | B4 overlap; part (i) of H+ |
| C-1..C-10 | 10 further relations that the v2 code writes by formula (`Mutator._apply_v2`) | part (ii) of H+ |
| H+ | H-1..H-10 together with C-1..C-10 (20 items, Appendix C) | witness condition (c); the descriptive z3 label |
| R-overlap | rules of R_cal with no verified transformation witness from the fixed search | descriptive tables |
| R-new | rules of R_cal with a verified transformation witness (the frozen v2 code can break them); R-new is a subset of R_cal | Claim B |

Rule set used by each analysis (step D, section 4a, defines R_cal, R_uncal and R_D; "R" in sections 4-9 means R_cal):

| Analysis | Rule set | Status |
|---|---|---|
| Claim A (B1, B2 x 5, B3 per dataset) | R_cal | confirmatory |
| Claim B (the same 14 comparisons, eligible pairs) | R-new = the rules of R_cal with a verified witness | confirmatory, only after Claim A |
| Not-calibrated analysis | R_uncal, and its witnessed part for Claim B | secondary, reported with names |
| All retained rules | R_D = R_cal plus R_uncal, and its witnessed part for Claim B | supplementary |
| Descriptive tables, B4 | R-overlap (the rules of R_cal without a witness) | descriptive |

The witness search is run on every retained rule (R_D); the witnessed rules of R_cal form R-new, those of R_uncal are
used only in the secondary and supplementary analyses. No rule outside R_cal enters any confirmatory verdict.

## 3. Data, splits and lineage (fixed)

For each of ACI-IoT-2023 and ASEADOS-SDN-IoT, use the cleaned tables and per-class temporal 60/20/20 splits of ARCADE,
in ARCADE's canonical feature space (the features the models use).

| Role | Source |
|---|---|
| EIM discovery and internal hold-out | train split, rows with all features finite, split as in `eim.mine.load`: a seed-0 permutation cut into two disjoint halves (floor and ceiling of n/2 rows), each then capped at 50,000 rows by a seed-0 sample without replacement. ACI (125,169 train rows) gives two disjoint halves of about 62,585 rows, each sampled down to 50,000; ASEADOS (99,587 train rows) gives two disjoint halves of about 49,794 rows, below the cap, so all are used. The exact counts (after the finite filter) are written in the run report. |
| EIM step C confirmation | validation split |
| Evaluation sets N1, N2, T1, T2 | test split and attack outputs derived from it (section 5) |
| Evaluation sets N3, N4, T3, P1+ | the P1 synthetic packet traces (not from either dataset), extracted under each dataset's extractor profile |

Lineage audit, run and reported before any hypothesis is evaluated (it does not change any decision rule):
- Exact duplicates were removed before the split in ARCADE cleaning (steps S6 and S9), so no duplicate row should
  straddle two splits. The bridge code re-checks this on the EIM input feature space and reports the count of
  cross-split exact duplicates (train-validation, train-test, validation-test).
- Per class, the time boundaries of the three splits are reported, to show that train precedes validation precedes test.
- If cross-split duplicates are found, the primary analysis still uses the splits as they are, and a sensitivity
  analysis repeats B1-B3 with EIM re-mined after removing them from train.

## 4. Rule set (fixed)

- Frozen EIM v6 code (`eim/v6`: mining, reduction, step C, `score_v6` numeric tolerance), unchanged; only a thin
  data-loading wrapper for the two datasets is added.
- Rule set R = all items in the confirmed basis: global, conditional, order and copy-class items.
- A rule is assessable on a flow when its condition holds for that flow; unconditional rules are always assessable.
- A flow violates R if it fails at least one assessable rule, using the frozen `score_v6` tolerance.
- A flow with no assessable rule cannot violate R; it counts as not violating for metric V1 and is excluded from V2
  (section 6). Their number and share are reported for every set.

## 4a. Step D: realistic-mutation calibration (new in v1.13; after step C, before the R-overlap / R-new split)

Why. The dry-run (section 13) showed that rules mined from one traffic population include regularities that real
packet-level mutations break: on synthetic data, flows re-extracted from real mutated packets (N4) violated the
unfiltered rules in 62.9% (ASEADOS profile) and 77.9% (ACI profile) of cases, the same as the v2 predictions (T3). B2
and B3 would then fail for reasons unrelated to realism, and section 9 would misread such a failure.

Seeds and their roles (fixed):

| Seeds | Role | Effect on the decision |
|---|---|---|
| 3001 (traces), 3002 (knobs) | primary calibration set M | decides which rules are dropped |
| 3003 | three single-knob draws on the seed-3001 traces (padding only, dummies only, dilation only) | none: attribution report only |
| 3101/3102, 3201/3202, 3301/3302 (traces/knobs) | three further calibration sets built the same way | none: stability report only |
| 2026 | P1 traces: N3, N4, T3, P1+ and the interpretability gate | never used in step D |

Calibration set M (seed 3001/3002), per dataset profile:
- 150 traces per family from the P1 generator (7 families, 1,050 traces), generated with seed 3001. These are new
  traces, generated independently of the P1 traces (seed 2026): no trace, source flow, mutation instance or knob draw
  is shared with N3, N4, T3 or P1+, and none with any dataset flow;
- for each trace: the unmutated trace and 2 packet-level v2 mutations (padding of data-bearing forward packets,
  dummy packets, time dilation; the P1 realisation code) with random knobs within the class-specific high-budget
  limits, drawn with seed 3002, no flag knobs;
- all re-extracted with the reference extractor under the dataset's profile: 3,150 rows from 1,050 source traces.
No evaluation set and no evaluation result is used in step D.

Rule-level criterion. For each rule r:
- coverage: r is calibrated if it is assessable on at least 30 rows of M coming from at least 30 distinct source traces
  (each trace contributes up to 3 correlated rows, so 30 rows alone could come from 10 traces);
- decision: a calibrated rule is dropped if it holds on fewer than 99.9% of its assessable rows of M (the row-level
  rate, the same numbers as step C); the trace-level rate (denominator: the source traces with at least one
  assessable row of r; a trace counts as holding if r holds on every one of its assessable rows; traces with no
  assessable row are left out of the rate; share of source traces on which r holds on every assessable
  row) is reported next to it;
- a rule that is not calibrated is not dropped and not used for decisions (below).

Rule sets after step D:
- R_cal: the calibrated rules that are not dropped. R_cal is the PRIMARY rule set: B1-B3, the R-overlap / R-new split,
  Claim A and Claim B are decided on R_cal (written "R" in sections 4-9). Every rule used for a verdict has thus been
  checked against packet-level mutation.
- R_uncal: the rules that are not calibrated. Reported separately for every comparison (secondary), with their names.
- R_D = R_cal plus R_uncal: all retained rules, reported as a supplementary analysis.

Reported: the lists of dropped, calibrated-retained and not-calibrated rules, by name, rule type and feature, with each
rule's coverage (rows, distinct traces) and row-level and trace-level rates on M; for dropped rules, which single
mutation breaks them (seed 3003); rules not applicable on a profile because their features are absent (for example
idle features in ACI).

Selection stability (descriptive). The rule-level criterion is applied to each of the four calibration sets, each
built exactly as M with the first seed of its pair generating the traces and the second drawing the knobs:
(3001, 3002) = M, (3101, 3102), (3201, 3202) and (3301, 3302). For every rule: in how many of the four it is dropped.
For each of the 6 pairs of calibration sets: the Jaccard index of the dropped sets, |A and B| / |A or B|, defined as 1
when both sets are empty; the mean pairwise Jaccard index is the plain mean of these 6 values, per dataset. Reading
fixed in advance: a mean pairwise Jaccard index below 0.5 on a dataset is reported as unstable selection, prominently, next to every result
there, with the rules dropped by seed 3001 but kept by at least two of the other three listed; 0.5 or more is reported
as stable. Rules dropped by all four and by only one calibration are listed separately. Stability never changes R_cal.

Limits fixed in advance:
- If R_cal has fewer than 3 rules on a dataset, Claim A on that dataset is inconclusive.
- Interpretability gate. It uses the P1 traces (seed 2026), which step D never sees, so it is a held-out check, not a
  re-use of the calibration data: on each dataset, the one-sided 95% upper bound of V1(N4) - V1(N3) on R_cal, each N4
  flow paired with its own unmutated trace in N3 and clustered by source flow, must be at most 0.05 (exactly 0.05
  passes). Otherwise the remaining rules are still confounded by traffic regularities on that dataset, and every
  Claim A and Claim B component there is reported as "not interpretable" (counted as inconclusive), with the values.
  The gate result never feeds back into rule selection.
- B2 on R_uncal and R_D (secondary and supplementary): a failure there whose responsible rules are all not calibrated
  is reported as unresolved (oracle confounding not excluded), not as a finding about the attack model.

Scope of step D. M consists of synthetic traces from the P1 generator, mutated at packet level and re-extracted with
the reference extractor. Step D therefore checks which rules survive realistic packet-level mutation as seen through
the reference extractor; it is not a validation on captured network traffic, and the paper will say so.

B3 safeguards. Step D keeps rules that real v2-type packet mutations preserve; B3 then asks whether the oracle built
from them detects the known-wrong v1 predictions. To keep selection and evaluation apart, B3's traces (P1, seed 2026)
are never used in step D. Because the calibration favours rules consistent with v2-type mutations, B3 measures the
oracle's power among rules consistent with realistic mutation, a narrower meaning than in v1.12, stated as such in the
paper. Secondary: B3 is also reported on the unfiltered R, on R_uncal and on the dropped rules alone (descriptive).

Split into R-overlap and R-new (fixed procedure, run after step D on every retained rule, before any evaluation set is
scored; R-new and R-overlap as used for verdicts are the parts of R_cal, see the table in section 2):

Principle. A pass by our attacks on rule r is informative only if the attack model could have broken r. There are two
ways it could not: v2 writes the relation (it holds on the output for any input, for example fwd_seg_avg =
fwd_len_mean), or v2 preserves it (it holds on the output whenever it held on the input: features scaled by one
common factor, features left unchanged, features changed together so that an algebraic relation survives, or a
relation kept within a conditional branch). Writing down all preserved relations by hand cannot be shown complete,
so this protocol does not rely on a list. It asks the frozen v2 code directly whether it can break r. Only a positive
answer (a verified witness) counts; the absence of a witness from a finite search is not treated as proof that v2
preserves r.

Classification of each EIM rule r (equality, inequality, order, conditional or copy-class item):
1. Trivial rules. If the domain D implies r on its own, r goes to R-overlap. D is, for each feature, its minimum and
   maximum in the train split, and integer values for features whose train values are all integers. Implication is
   checked with sympy and the SMT solver z3; an undecided check also sends r to R-overlap.
2. Transformation witness. r goes to R-new only if a transformation witness is found: a real flow x from the train
   split on which r is assessable and holds, and knob values within the attack budget, such that the output of the
   frozen v2 Mutator, T(x, knobs), has r assessable and violates it by more than the admission margin, both on the
   output itself and on its exact H+ projection (see "Tolerance-safe admission" below).
   Budget: the class-specific high-budget limits of `src/mutation.py limits`, as in E3 and P1; flag knobs off.
   Search, fixed and seeded: 2,000 train flows per dataset, stratified by class (seed 0), each with 81 grid settings
   (padding, dummy count and time dilation each at minimum, middle and maximum of its limit, times dummy size 0, 40
   and 400 bytes) and 20 random settings (seed 0).
   Flow sampling, exactly as `bridge/classify.py witness_flows`: one generator numpy.random.default_rng(0) is used
   throughout. With C the number of classes in the train split, per = max(1, floor(2000 / C)). For each class, in
   increasing class index (Benign = 0 first), min(per, available) rows of that class are drawn without replacement.
   If fewer than 2,000 rows result (a class had fewer than `per` rows, or 2000 is not a multiple of C), the rest is
   drawn without replacement, by the same generator, uniformly from all train rows not yet selected. The selected train
   row indices are sorted, saved and hashed (section 12).
   Invalid outputs: a Mutator output with any non-finite feature (NaN or infinity) is invalid. It is never used as a
   witness and is not silently dropped: the report gives, per dataset and per knob setting, the number of
   (flow, setting) attempts, valid outputs and invalid outputs, and, per rule, the number of candidate witnesses and
   the number rejected for each admission condition.
3. No verified witness in the fixed search: r goes to R-overlap, labelled "not demonstrated breakable by the fixed
   search". This is a statement about the search, not a proof that v2 preserves r. It does, however, catch every
   rule v2 writes or preserves, whether or not anyone has written that way down, because such a rule can never
   obtain a witness.

Witness verification. A separate script reloads each saved witness (x and knobs), reruns the frozen Mutator through
the same function that produces T2 and T3, and checks that (a) r holds and is assessable on x, (b) r is assessable and
violated beyond the admission margin on the output and on its exact H+ projection, and (c) the output satisfies every applicable H+ relation of
Appendix C, parts (i) and (ii), within its stated tolerance (an item is applicable when its condition holds and its
features are present). A witness that fails (c) is rejected, even if it breaks r: a v2 output that breaks one of v2's
own formula relations (for example through a bug or an unexpected branch) must not be what admits a rule to R-new.
This is a reproducibility check, not an independent check of the Mutator's correctness: it reruns the same code. The
safeguards for correctness are the H+ boundary checks and the known-answer suite below. Because the witness comes
from the attack code itself, its semantics match T2 and T3, and no solver encoding is involved in admitting a rule
to R-new. Together with the exact H+ projection below, it also shows that r is not implied by H+.

Tolerance-safe admission. H+ is checked with tolerances, so in principle small residuals in several H+ relations
could add up to a visible violation of a rule that H+ implies exactly. Two rules prevent such a false admission:
1. Exact H+ projection. Each derived feature on the left of an H+ equality is recomputed from the other features with
   its exact formula, in this fixed order (each only where its condition holds and its features are present):
   fwd_len_mean (C-10), fwd_seg_avg (C-1), subflow fields (H-9, C-2), flow_byts_s (C-3), flow_pkts_s (H-8),
   fwd_pkts_s and bwd_pkts_s (C-4), pkt_len_mean (H-2), pkt_len_var (H-3), pkt_len_std (C-6), pkt_len_max and
   pkt_len_min (C-7), down_up_ratio (C-8), flow_iat_mean (H-7), fwd_iat_mean (C-9).
   C-5 and pkt_size_avg: pkt_size_avg is a base feature, not recomputed, because it is what defines first
   (first = pkt_size_avg * n - S, Appendix C). H-2 recomputes pkt_len_mean = (S + first) / (n + 1) from it, which is
   C-5 rearranged, so C-5 holds after the H-2 step; it is still checked explicitly, as below. Recomputing
   pkt_size_avg from (S + first) / n would be circular, since first is itself computed from pkt_size_avg.
   After projection, the residual of every applicable H+ item, (i) and (ii), C-5 included, is computed, with three
   validation rules, each applied to exactly the items named:
   - floor-based equalities (H-9 and C-2 under the "per_packet" subflow profile of ACI, and C-8): the projected value must be an
     integer and equal floor(...) of its formula exactly, with no tolerance. Their arguments are ratios of integer
     counts or byte totals, so they are computed without rounding error; the 1e-9 residual rule does not apply to them;
   - all other equalities: residual at most 1e-9 * max(1, |rhs|) (float64 rounding; far below the 1e-3 admission
     margin);
   - inequalities and integrality items (H-1, H-5, H-6, H-10): must hold with no tolerance.
   A witness that fails any of them is rejected. This check, not the list above, is what guarantees that the projected vector satisfies H+:
   an item missing from the list would show up as a residual and reject the witness. The witness is admitted only if r is still violated beyond the admission
   margin on the projected vector. If projection changes any feature by more than 1e-6 relative, that is, if for any
   feature |x_projected - x_output| > 1e-6 * max(1, |x_output|), the output was not H+-consistent to begin with and the
   witness is rejected. A feature that is non-finite in both vectors counts as unchanged; non-finite in only one of
   them counts as changed.
2. Admission margin. For equalities, the `score_v6` tolerance: |lhs - rhs| > 1e-3 * max(1, |rhs|). For
   inequalities, whose `score_v6` tolerance (1e-9 absolute) is close to float64 rounding on large values (durations
   in microseconds), a stricter margin: a violation of more than 1e-6 * max(1, |rhs|).
Because the projected vector satisfies H+ exactly and still breaks r by a clear margin, r cannot be implied by H+;
no solver is involved and the witness remains the only route into R-new. Stated as a condition: R-new membership
requires a verified witness satisfying all predefined H+ constraints and the specified violation margin. This does
not exclude an error in H+ itself or in the implementation; the known-answer suite (section 12) and the separate
re-verification script are there to find such errors, and the full witness list is published for checking.

Descriptive labels. Within R-overlap, z3 further labels rules as "implied by H+" (unsatisfiable within 60 seconds) or
"not demonstrated breakable, not shown implied". This label is for reporting and B4 only: solver results can move nothing into R-new, so an error in the solver
encoding cannot add a rule to R-new.

Limitation. The witness search is finite. A rule that v2 could break only in knob regions or on flows that were not
searched stays in R-overlap. The finite search by itself can only understate EIM's independent contribution.

Eligible pairs for Claim B. Claim B asks whether the new rules separate the sets, so it is evaluated where the new
rules apply and, for B2, where the attack could have affected them:
- For each pair, the eligible rules are the R-new rules assessable on both members of the pair. For B2 they must in
  addition involve at least one feature that the attack actually changed in that pair.
- A pair is eligible if it has at least one eligible rule. Each member of an eligible pair is scored as violating if
  it violates at least one eligible rule (beyond the `score_v6` tolerance).
- The Claim B differences of section 8 (B1, each B2 variant, B3) are computed on eligible pairs only, with the same
  cluster bootstrap and the same thresholds. A component is inconclusive if it has fewer than 100 eligible pairs
  (for B3, fewer than 100 eligible source flows; a source flow is eligible if at least one of its two draws gives
  an eligible pair, and a source flow with one eligible draw counts as one eligible source flow).
- Per R-new rule, reported: its own eligible-pair count and violation rates on both members, so that it is visible
  whether the 100-pair minimum rests on one rule or on several. The minimum itself applies to the eligible pairs
  overall.
- Reported alongside, as secondary: the all-flow results on R-new (every pair, each flow judged on its own assessable
  R-new rules, non-assessable flows counted as not violating), the share of pairs that are eligible, and, per B2
  variant, which features the attack changed (share of flows per feature) and, per R-new rule, the share of pairs in
  which at least one of its features changed.
Using the rules common to both members keeps the comparison fair when an attack switches a conditional rule's
condition on or off.

Claim A keeps its definition: every flow, judged on the rules of R assessable on it, which is what "this flow breaks a
rule" means. As a sensitivity analysis, every Claim A comparison is repeated using, for each pair, only the rules
assessable on both members; the number of pairs whose assessable sets differ is reported.

Implementation check before the freeze (part of the dry run, section 12). A known-answer suite, fixed here, must be
classified exactly as expected; otherwise the code is corrected and the suite run again, all before the freeze:
- written by v2: fwd_seg_avg = fwd_len_mean (expected R-overlap);
- preserved by common scaling: bwd_iat_tot = bwd_iat_mean * (bwd_pkts - 1), since v2 multiplies every backward
  inter-arrival statistic by the same factor and leaves bwd_pkts unchanged (expected R-overlap);
- preserved because features are unchanged: bwd_len_min <= bwd_len_max (expected R-overlap);
- preserved order under scaling: idle_min <= idle_max (expected R-overlap);
- breakable by v2: fwd_pkts <= bwd_pkts + 1 on flows where it holds, which dummy packets break (expected R-new,
  with a verified witness);
- implied by D alone, with a fixed, deterministic fixture: a synthetic train table of 10,000 rows in which row i
  (i = 0, ..., 9999) has fwd_len_max = i mod 1501, so every integer from 0 to 1500 occurs and D gives fwd_len_max in
  exactly [0, 1500]; no random generator is involved. Candidate fwd_len_max <= 1500 and
  candidate fwd_len_max >= 0 are implied by D alone (expected R-overlap at step 1, before any witness search).
  Control: fwd_len_max <= 1000 is not implied by D, and v2 padding (up to 1460 bytes of payload) can raise
  fwd_len_max above 1000 on flows where it holds (expected R-new, with a verified witness).
- tolerance accumulation (tests the projection directly, fed to the verifier as a hand-made witness, bypassing the
  Mutator): start from a vector that satisfies H+ exactly, with fwd_pkts = 10, fwd_bytes = 1000 and
  fwd_len_mean = fwd_seg_avg = 100; set fwd_len_mean = 100.09 (H-4 residual 0.9e-3, within its 1e-3 tolerance) and
  fwd_seg_avg = 100.18 (C-1 residual about 0.9e-3, within tolerance). The candidate rule fwd_seg_avg * fwd_pkts =
  fwd_bytes, which H+ implies (C-1 with C-10), then shows a residual of about 1.8e-3, beyond the 1e-3 margin. Expected:
  (1) before projection the candidate appears violated; (2) after projection all H+ residuals are within 1e-9;
  (3) the candidate's residual on the projected vector is within the margin; (4) the witness is not admitted (on two
  independent grounds: the candidate is within the margin after projection, and projection moved features by more
  than 1e-6 relative) and the rule stays in R-overlap. The verifier evaluates and logs every rejection condition for
  every witness, without stopping at the first failure, and the test checks that both grounds are reported for this
  fixture.
- floor validation, in two separate parts: (a) the post-projection validator is called directly, with no projection
  step, on a vector in which down_up_ratio = 2.0000000005 while floor(bwd_pkts / fwd_pkts) = 2 (bwd_pkts = 5,
  fwd_pkts = 2), and likewise for a subflow field under the ACI "per_packet" profile; expected: rejected by the exact floor rule. (b) The
  projection is run on the same vector; expected: it sets the value to exactly 2.0, the change (5e-10) is below the
  1e-6 projection-change limit, and the projected vector then passes the exact floor rule. Part (a) tests the
  validator, part (b) the projection; neither can mask the other.
Passing the suite shows correct behaviour on these cases, not correctness in general; the safeguard for R-new is
the rule that nothing enters it without a verified witness.

The H+ check (Appendix C) is run on v2 outputs for random inputs and knobs and on boundary cases: a flow with one
packet, no forward packets, no backward packets, zero duration, very small and very large values, and both sides of
every condition in Appendix C. Every H+ item must hold wherever it is applicable under the applicability rules of
Appendix C (iii); outside them it is not evaluated, which is not a failure. The documented C-7 departure (note after
Appendix C (ii)) is an expected exception in its dedicated boundary fixture only: that fixture must confirm that the
departure is detected and that a witness with such an output is rejected under condition (c). It is not treated as a
general pass for C-7: anywhere else, an applicable C-7 failure is a failure like any other. All other applicable H+
checks must pass. Any further exception is documented before the freeze. This checks that Appendix C describes the code, which matters for B4 and the labels.

The classification, the witnesses, the verification log and the test-suite report are written to files, hashed and
logged before any evaluation set is scored, and are not revised afterwards.

Size of R-new. If R-new has fewer than 3 rules on a dataset, Claim B on that dataset is inconclusive. The eligible-pair
minimum above replaces the 50% assessability limit of v1.3-v1.5. No rule is added to or removed from R-new to reach
any limit.

Assessability report, per dataset and per evaluation set, for R, R-overlap and R-new: number of confirmed rules by type (global, conditional,
order, copy-class); mean, minimum and maximum number of assessable rules per flow; number and share of flows with zero
assessable rules; and violation rate per rule type. Without it a violation percentage cannot be interpreted.

## 5. Evaluation sets and how they are paired

| ID | Set | Role | Size per dataset |
|---|---|---|---|
| N1 | Clean real test flows, all classes | negative control: real traffic (descriptive baseline) | 20,000 stratified sample, seed 0 |
| N2 | Unmodified attack pool (E3 pool, real attack test flows) | source flows of T1 and T2 | 1,500 |
| T1 | Textbook feature-space PGD (E2: MLP, eps 0.3 and 0.1), mapped back to the raw feature space; raw and "repaired" (defined below) | expected unrealistic | one output per N2 flow |
| T2 | Our problem-space attacks (E3), model-predicted features, against the seed-0 temporal models: PS-BB medium and high vs LightGBM, PS-BB medium and high vs MLP, PS-WB high vs MLP (5 variants; PS-WB needs a differentiable model, so it is not run against LightGBM, as in E3) | test set | one output per N2 flow, per variant |
| N3 | Unmutated synthetic flows (P1 traces), re-extracted | negative control: traffic-shift baseline | 1,050 |
| N4 | P1 mutated packet traces (the v2 traces matching T3), re-extracted from the pcaps | negative control: packet-re-extracted mutated traffic (real packets, reference extractor); used for the interpretability gate of section 4a | 2,100 (draws 0-1) |
| T3 | Feature vectors the v2 mutation model predicts for the P1 flows and knobs (no packets involved) | test set: the model's own predictions | 2,100 (draws 0-1) |
| P1+ | Feature vectors the v1 mutation model predicts for the same P1 flows and knobs | positive control (known wrong, section 7) | 2,100 (draws 0-1) |

Why predictions and not re-extracted flows for T3 and P1+: a re-extracted flow comes from real packets, so it is
realistic whichever model version produced the knob values. Only predicted feature vectors can be right or wrong.

Pairing. The observations are not independent, and the analysis respects this:
- T1 and T2 are produced from the N2 flows one to one, so each comparison with N2 is a matched pair per source flow.
- T3 and P1+ come from the same 1,050 synthetic source flows (150 per family x 7 families) and the same two knob draws
  (draws 0 and 1; draw 2 uses flag knobs, which v1 cannot model, and is excluded from B3). Each source flow therefore
  contributes two pairs, so pairs are clustered by source flow.
- v1 and v2 predictions use the same source flows, the same knob values and the same feature list (each dataset's
  final ARCADE feature list), and both are scored by the same rule set R.

Changed flows. A black-box or white-box attack leaves a flow unchanged when the model already calls it benign or when
no knob setting raises P(benign). Unchanged flows are identical to their source and would dilute B2 towards a pass.
B2 is therefore evaluated on the flows the attack actually changed (any feature differs from its source); results on
all 1,500 are reported as well, with the number of changed flows. If a variant changes fewer than 100 flows, its B2
component is reported as inconclusive and the bridge cannot be declared established in full (section 9).

T1 "repaired". The original E2 repair code is not preserved; only its result file is
(`archive_v1/results/adv/fs_pgd_validity_breakdown.json`, checks "after round and clip"). The procedure is therefore
defined here, as a reconstruction of that description: (1) every feature is clipped to be >= 0, except init_fwd_win and
init_bwd_win (which can be -1 in real flows, as in `validity_report`); (2) then every feature whose train values are all
integers is rounded to the nearest integer; nothing else is enforced, and no model prediction is taken (the bridge
measures rule violations, not evasion). Each repaired row pairs with the same N2 source row as its raw row. T1
repaired is secondary only (section 11); B1 uses T1 raw, so this definition affects no confirmatory comparison.

All attack outputs are regenerated deterministically with the seeds used in E2, E3 and P1. Saved models are used
where they exist; otherwise models are retrained with the frozen code and seed 0.

## 6. Metrics (both fixed in advance, both always reported)

- V1, primary: binary flow violation rate = share of flows that violate at least one assessable rule.
- V2, secondary: normalised violation burden = mean over flows of (violated assessable rules / assessable rules),
  over flows with at least one assessable rule.

There is no switching between metrics. v1.1 said that the primary metric would change if more than 20% of clean real
flows violated R; that rule is removed, because a metric chosen after seeing a baseline is outcome-dependent. Instead:
a high violation rate on real traffic (N1 or N2 above 0.20) is reported as a diagnostic finding about the oracle's
noise at flow level, and the consequences for B1 and B3 are read as set out in section 9.

## 7. Evidence that the positive control (v1) is wrong, independent of EIM

The known-wrong status of the v1 predictions does not rest on any rule test:
1. Direct measurement (P1): for every synthetic flow, the feature vector v1 predicts was compared with the features
   re-extracted from the packets that the same knobs produce. 0 of 2,100 v1 predictions per profile have all features
   within 1% of the re-extracted values, against 93.1% for v2. This is an error measurement against packets, not a
   check of identities.
2. The re-extraction itself uses our reference extractor, which agrees with the independent Python `cicflowmeter` 0.5
   on 99.7% of 9,450 feature pairs. This is the remaining dependence (path C-b) and is stated as such.
3. The hand-coded identities also reject all v1 predictions (0% consistent); this is not used as evidence here,
   because it is the same kind of check as the rules under test.

Secondary per-flow analysis, using the measured truth directly: pool T3 and P1+, label each prediction faithful
(all features within 1% of re-extraction, the P1 definition) or not, and report the sensitivity and specificity of
"violates R" against that label, per dataset. This tests the oracle against packets rather than against the model label.

## 8. Confirmatory hypotheses and statistical method

All differences are paired (section 5). For each comparison, the difference in violation rate is estimated with a
cluster bootstrap that resamples source flows (10,000 resamples, seed 0, percentile bounds). Bounds are one-sided
95% (equivalent to the matching side of a two-sided 90% interval). Pass or fail is decided by the bounds alone.

Supporting tests, reported next to the bounds:
- B1 and B2 have exactly one pair per source flow, so the exact McNemar test applies; it is reported with the
  discordant counts.
- B3 has two pairs per source flow (two knob draws), so a McNemar test on the 2,100 pairs would wrongly treat them as
  independent and is not used. Instead, for each source flow i, with E_i its set of eligible draws (for Claim A, both
  draws; for Claim B, the draws that give an eligible pair, section 4): d_i = (number of draws in E_i where P1+
  violates) - (number of draws in E_i where T3 violates). Source flows with E_i empty are left out, and an exact
  two-sided sign test is run on the source flows with d_i not equal to 0. Discordant counts at pair level are
  reported descriptively.
- For every component, the bootstrap and the supporting test use exactly the same pairs: all pairs for Claim A, the
  eligible pairs for Claim B.
- The B3 bootstrap and the B3 sign test use the same pairs but not the same weighting: the bootstrap estimates the
  pair-level difference in violation rates, so a source flow with two eligible draws weighs twice as much as one with
  a single eligible draw, while the sign test counts each source flow once, by the sign of d_i. The sign test is a
  source-flow-level directional check, not a test of the same estimand; pass or fail is decided by the bootstrap
  bound alone.

| Hypothesis | Pass condition, on each dataset separately |
|---|---|
| B1: the oracle flags textbook attacks | one-sided 95% lower bound of V1(T1, eps 0.3, raw) - V1(N2) >= 0.50 |
| B2: our attacks are not flagged beyond their own source flows | for each of the 5 T2 variants, on changed flows: one-sided 95% upper bound of V1(T2) - V1(N2, same flows) <= 0.05 |
| B3: the oracle has power (positive control) | one-sided 95% lower bound of V1(P1+) - V1(T3) >= 0.50, pairs clustered by source flow |
| B4 (descriptive) | overlap between EIM rules and the 10 hand-coded identities; the list of EIM rules outside the hand set |

Two claims, each with its own confirmatory set:
- Claim A (bridge established): B1 (1 comparison), B2 (5) and B3 (1) on rule set R_cal, on each dataset: 7 per dataset,
  14 comparisons.
- Claim B (EIM checks the attacks independently of the hand-found rules): the same 14 comparisons on R-new, with the
  same thresholds, computed on eligible pairs (section 4); all-flow results on R-new are secondary. Claim B is only assessed if Claim A holds, and it can only be made if all 14 R-new comparisons
  pass and none is inconclusive (section 4).
In sections 4-9, "R" means R_cal, the calibrated rules retained by step D (section 4a).

Each claim requires every one of its components to pass (an intersection-union test), so no multiplicity correction is
applied within it; Claim B is tested only after Claim A, so the two are ordered and the error rate of the pair is not
inflated. The same tables are reported for R-overlap, descriptively. Everything else in this protocol is exploratory
and labelled as such; no single passing comparison will be presented as the result.

No pooling. The two datasets are evaluated separately. Results are never averaged across datasets, and a pass on one
dataset does not offset a failure on the other.

Why 0.50 for B1 and B3: the oracle should flag at least half of a known-unrealistic set beyond its baseline; a smaller
gap would make it a weak screen. Why 0.05 for B2: the attack flows' violation rate may exceed that of their own source
flows by at most 5 percentage points (in effect, at most one extra violating flow in twenty relative to the source,
not an absolute rate); this is the level at which we would still call the attack set extractor-consistent in practice. There is no external
standard for either value; both are judgement calls fixed before any run. To show how much the conclusion depends on
them, B2 is also reported at margins of 1, 2.5 and 10 percentage points, and B1 and B3 at 0.30 and 0.70 (descriptive
only; the primary values above decide). The relative change V1(T2) / V1(N2) is reported next to every absolute difference.

What B2 measures. B2 compares attack flows with their own source flows. A pass means the extra violation caused by the
attack is within the margin; it does not show that the attack flows' absolute violation rate is low (if V1(N2) were
0.40, attack flows at 0.43 could pass). The absolute rates V1(T2) and V1(N2) are therefore reported next to every B2
result, and the paper states this distinction.

Coverage flag (descriptive, for discussion with the supervisor; verdicts unchanged). For every set in a confirmatory
comparison, the share of flows with no assessable rule of R_cal is reported next to the result. If that share exceeds
0.5 in any set of a comparison, the comparison is flagged "low rule coverage": V1 counts such flows as not violating,
so a low violation rate there is weak evidence.

## 9. How each outcome will be read

| Outcome | Reading for the combined paper |
|---|---|
| Claim A and Claim B pass | Bridge established, and the rules EIM finds beyond the hand set also accept our attacks and reject the known-wrong ones. The paper may say that EIM checks the attacks independently of the hand-found rules, always with the scope of section 1 (algorithmically separate discovery, not an external validation). |
| Claim A passes, Claim B fails or is inconclusive | Bridge established on R, but much of the evidence may come from rules the attacks were built from. The paper reports R-new separately and does not use the word "independent". If B2 fails on R-new, the rules are reported as a finding about the attack model. |
| On R (= R_cal): B1 and B3 pass, B2 fails for one or more variants | Our attack model breaks rules that are calibrated (they survive real packet-level mutation) and that the hand-coded set missed. Report the rules and the variants; the attack model needs a new, separately registered round. A finding, not a failure. (B2 failures that appear only on R_uncal or R_D are reported as unresolved, section 4a.) |
| Interpretability gate fails on a dataset (section 4a) | The remaining rules are still confounded by traffic regularities there; every component on that dataset is "not interpretable" (inconclusive). Reported with the values; the bridge is not established on that dataset. |
| R_cal has fewer than 3 rules on a dataset | Claim A inconclusive on that dataset. |
| B3 fails | The oracle cannot detect a known-wrong attack model, so it cannot certify realism. The combined claim is weak; consider separate manuscripts for ARCADE and EIM. |
| B1 fails with V1(N2) above 0.50 | The ceiling leaves no room: the oracle is too noisy at flow level to screen anything on that dataset. Reported as a limit of the oracle; V2 shown as secondary evidence, without changing the verdict. |
| B1 fails otherwise | Unexpected, given E2 (0% of textbook PGD flows valid under the hand-coded identities). Investigate and report as is. |
| A B2 variant inconclusive (fewer than 100 changed flows) | The bridge is reported as not established in full for that variant; no pass is claimed for it. |

What a pass does not show. Even a full pass supports only the specific methodological link between EIM and ARCADE.
It does not by itself make the combined paper publishable; the other results, their novelty and their statistical
validity are judged on their own.

## 10. Development history (disclosed in the paper)

Pre-registration fixes the analysis plan and decision rules before the run. It does not make the data new to the team.
Answers to the questions a reviewer is likely to ask:

1. Did EIM ever see these datasets, including the test period? Yes. EIM v3 (registered, 28 Nov 2026) was run on the
   whole cleaned ACI and ASEADOS tables (random halves over all time periods), and its rule lists (global,
   conditional and order) were inspected, mainly to check whether it rediscovers H1-H4. The bridge uses the later v6
   code, on the train split only, and no rule is added, removed or chosen by hand.
   Were any v3 rules outside H1-H4 used in ARCADE? No, and this is verifiable. The public EIM v3 freeze (commit
   75b2a527 at tag `eim-v3-freeze`, 28 Nov 2026 17:28 +06; manifest 488b0af2..., frozen 11:17 UTC) lists the SHA-256 of
   `src/mutation.py` (e5f79fe8...), `src/common.py`, `pcap_val/extractor.py` and `pcap_val/validate_mutator.py`. The
   v3 code refuses to run on study data before its manifest verifies, so these files were fixed before any EIM v3
   result on these datasets existed, and today's files have the same hashes (checked 10 Dec 2026). What is verified
   is therefore narrow: the mutation logic (`src/mutation.py`, with `src/common.py`) and the packet validation code
   have not changed since before EIM v3 first ran. No such claim is made for the rest of the attack pipeline. The check is recorded in
   `bridge/v3_chronology_verification.md` (commit, manifest lines, today's hashes) and repeated at the bridge freeze. The earlier date (17 Nov) comes from workspace file
   dates only and is not claimed as verified. `src/attacks.py` (the knob search, which calls the Mutator and,
   by our reading, encodes no extractor relation itself) is not in the public v3 record, so an earlier version of it
   cannot be verified in the same way; the claim that every component of the attack pipeline was unchanged is not
   made. Its current version is hashed in the bridge freeze. Some v3 global rules (for example
   down_up_ratio = floor(bwd_pkts / fwd_pkts)) are also written by v2, because both follow CICFlowMeter's
   definitions; such rules cannot obtain a transformation witness and fall in R-overlap.
   What the team learnt from v3 cannot be unlearnt; it is a reason why R-new is not called external.
2. Does the ARCADE attack model use the same feature relationships? Yes: v2 was built from H1-H4, found by hand on
   these datasets (path C-a). This is why the rules EIM finds outside the hand set (R-new, Claim B) carry the informative result.
3. Was the validation split used before? Yes, in ARCADE: for early stopping during model training and to calibrate
   the defence. It has not been used by EIM v6.
4. Was the EIM pipeline tuned on earlier results? The v3-v6 pipeline was developed on other data (CIC-IDS2017,
   CSE-CIC-IDS2018 and the lab variants) and, in v3, also run on ACI and ASEADOS as above. It is frozen at v6
   (manifest fe4b3b0a..., 6 Dec 2026) and is used unchanged.
5. Were bridge outcomes seen before this protocol? No EIM v6 violation rate has been computed on any bridge set.
   Known in advance: the hand-coded identities reject 100% of textbook PGD flows (E2) and of v1 predictions, and accept
   100% of v2 predictions (P1). The direction of B1 and B3 is therefore partly expected; the uncertain parts are B2
   and the behaviour of the EIM rules that the hand set does not contain.

Stated in the paper as limitations: no dataset novelty; not a blind external validation; the rule discovery is
algorithmically separate but not fully independent of the team's earlier work; the frozen protocol does not erase the
development history. An external validation on a dataset not used by any part of this project, with the
EIM rules and the attack model unchanged, is planned as a separate, newly registered round after this one.

## 11. Secondary and diagnostic analyses (exploratory, no pass/fail)

- All confirmatory tables repeated for R-overlap (descriptive).
- Per rule: which rules T2 and T3 violate, and how often. Any systematic violation by our attacks is a finding
  about the attack model; it is reported, not fixed silently. If per-rule tests are reported, they use the
  Benjamini-Hochberg false discovery rate at 0.05 and are labelled exploratory.
- V2 (burden) for every comparison in section 8, with the same bootstrap.
- N3 versus N1: how much traffic shift alone raises the violation rate. T1 and T2 versus N1, descriptive.
- T1 repaired versus raw, and T1 at eps 0.1.
- Step D: B1-B3 also on the unfiltered R and on the dropped rules alone; V1(N4) - V1(N3) on the unfiltered R.
- All 1,500 flows (changed and unchanged) for B2.
- Sensitivity: B1-B3 using only rules that hold on >= 99.9% of N1 flows.
- Tolerance sensitivity: B1-B3 recomputed with the `score_v6` tolerance halved and doubled. Descriptive only; the
  frozen tolerance decides.
- The per-flow faithful/unfaithful analysis of section 7.
- The `cicflowmeter` 0.5 cross-check of the reference extractor (C-b).

## 12. Procedure and record

1. Write the code (a thin wrapper around frozen EIM v6 and the ARCADE attack code, plus the R-overlap / R-new
   classifier and the separate witness verifier). Dry-run it on synthetic data only: the known-answer classification
   suite and the H+ check with boundary cases (section 4) must pass in full, and the paired bootstrap and the B3 sign test are checked on synthetic data with a
   known difference. (Done for v1.12: section 13.)
2. Supervisor approval of v1.18 (design approval of step D) is required. The supervisor's approval of v1.12 does not cover the step D design
   (sections 4a, 9, 12). Then the step D code is
   written and dry-run on synthetic data with seeds 3001, 3002 and 3003 (and all six stability seeds, 3101, 3102,
   3201, 3202, 3301 and 3302, for the stability report). The step D
   dry-run must pass in full: a check that M's seeds and traces are disjoint from the evaluation traces; known-answer
   tests (a traffic-regularity rule broken by padding is dropped; an extractor identity is kept; a rule assessable on
   fewer than 30 rows of M is kept and appears by name in the "not calibrated" list); the interpretability gate
   implemented as a coded check, tested on synthetic data on both sides of the 0.05 limit; complete rule lists in the
   report (dropped, retained, not calibrated, by name); and a full-pipeline repeatability test (EIM, step D,
   classification, attack generation, scoring and decision run twice on the same synthetic inputs, compared by the
   SHA-256 of the complete output). Scope of that hash: the EIM rule set after step C; the step D report, R_cal,
   R_uncal and R_D; the classification with all witnesses and the verifier log; every evaluation-set array (N1-N4,
   T1, T2, T3, P1+); the source-flow ID of every row, the pair maps of every comparison (row indices of both members
   and cluster IDs), the changed-flow mask and the changed-feature mask (pairs x features) of every B2 comparison, and
   the eligibility masks of Claim B; the per-flow assessable and violation matrices; all component results; the
   assessability report; and the decision record. Serialisation: JSON with sorted keys, UTF-8, floats written with
   repr (shortest round-trip form); arrays as raw bytes in C order, little-endian, float64 for values, int64 for IDs
   and indices, uint8 (0/1) for masks, each preceded by a JSON header with its name, dtype and shape and, for feature
   arrays, the feature names in column order; every NaN is written as the single canonical quiet NaN
   (0x7FF8000000000000) before hashing. Each part is hashed separately, in a fixed listed order, and the SHA-256 of the
   concatenated part hashes is the pipeline hash. Byte framing: every JSON text (a header or a whole JSON part) is
   json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) encoded as UTF-8, with
   floats in repr form and NaN written as the string "NaN"; an array part is framed as an 8-byte little-endian unsigned
   length of the header, the header, an 8-byte little-endian unsigned length of the payload, then the payload. The part
   hash is the SHA-256 of the framed bytes. The pipeline hash is the SHA-256 of the raw 32-byte part digests
   concatenated in the listed order (not their hexadecimal text); it is reported as 64 lowercase hexadecimal
   characters. The listed order of parts is written into the run report. Run metadata (wall-clock times, durations, host name, process
   ids, file modification times) is written to a separate log that is not hashed. If the two runs differ, the
   per-part hashes show where, and the freeze waits until the cause is found and fixed.
3. Freeze: SHA-256 manifest of this file, the code and the input files. Publish the GitHub release tag
   `bridge-v1-freeze` (done manually by the team).
4. Run. The code refuses to run if the manifest does not verify. Log start and end times. In this order: EIM
   mining and step C; step D, with its report; the R-overlap / R-new classification, hashed and logged; the lineage and assessability reports
   (sections 3 and 4); then the evaluation sets are scored.
5. Report every hypothesis result as it comes out, including failures. Any later change is a dated amendment.

Not allowed after the freeze: changing a threshold or margin, dropping a failed hypothesis or variant, or changing the
EIM rules or the ARCADE attack model without a new registered round.

Estimated compute: EIM mining on two datasets about 1 hour; attack regeneration about 1-2 hours on 2 CPUs; bootstrap
under 10 minutes.

## 13. Dry-run record (synthetic data only, v1.12 code, 10 Dec 2026)

No study data were scored. Synthetic flows came from the P1 generator with fresh seeds (101-104, 201); the code refuses
the P1 seed 2026. Checks with fixed expected results: 86 of 86 passed, 1 not applicable (idle features absent in ACI):
the known-answer classification suite, the D fixture, the tolerance-accumulation and floor fixtures, the H+ checks on
v2 outputs with boundary cases, the one-packet, n = 0 and C-7 fixtures, the statistics checks (bootstrap, McNemar,
sign test, one-sided calibration: 14 misses in 200 repetitions), and the end-to-end pipeline on both profiles
(it ran to completion on both profiles; the classification stage gave identical output when repeated; whole-pipeline
repeatability was not tested and is required in the step D dry-run, section 12). Findings, with records in
`bridge/DRYRUN_FINDINGS.md` and `bridge/dryrun_out/`:
- F1, F2 (text errors) and F3 (T1 repaired undefined): corrected in v1.13.
- F4 (design): traffic-regularity rules broken by packet-re-extracted mutated traffic; step D added (section 4a). An
  exploratory synthetic test of the filter (`bridge/explore_filter.py`, a single calibration seed, 201; not the
  calibration seeds 3001-3003 of section 4a, and not the step D code, which is still to be written and dry-run): ASEADOS 37 of 282 rules dropped, N4 violation 0.629 -> 0.000, T3 ->
  0.000, P1+ 0.998; ACI 84 of 408 dropped, N4 0.779 -> 0.007, T3 0.783 -> 0.029, P1+ 1.000. These are synthetic
  results on synthetic P1-generator traces, not on captured network traffic, and not study results. They show that the
  filter makes B2 interpretable, not that B2 passes: on the ACI profile the four PS-BB variants still exceeded the 5 pp
  margin after filtering (4.5-8.6% against 0.1-0.2% for their sources), while PS-WB and all ASEADOS variants passed.
- F5: the strict post-projection rules reject a few valid witnesses for float-rounding reasons only (conservative;
  counts logged per rule). No change.
- F6: supplementary suite rule bwd_iat_min <= bwd_iat_max added (idle features absent in ACI).
- F7: the D check first looks for a seeded counterexample point in D; a found point proves non-implication.
- F8: a few descriptive z3 "implied by H+" labels cannot be encoded ("undecided"); they cannot affect R-new.

Reproducibility of the dry-run. The dry-run archive (`bridge_code_dryrun.zip`) holds the bridge code and its outputs
only; it imports the ARCADE and EIM code (src, eim, pcap_val) and the seed-0 model files, so it cannot be rerun on its
own. The project has no single Git commit for this code (the public repository holds only the EIM freezes). A separate
package (`bridge_dryrun_repro.zip`) holds every file the dry-run imports or reads (code, the four seed-0 model files,
the two feature-list files), a SHA-256 manifest of each file, the Python and package versions used (also as a pinned
requirements file), and the commands to rerun parts A-E. The dry-run was run on CPU; the PyTorch build recorded is a
CUDA build, but no GPU is needed. It holds no study data: the dry-run reads none.

## 14. Points for discussion with the supervisor (no change to the design)

- Sample-size sensitivity of the 99.9% criterion in step D: with 1,000 assessable rows one violation is still 99.9%
  and the rule is kept; with 30 rows one violation is 96.7% and the rule is dropped. Rules with little coverage are
  therefore dropped more easily. 99.9% is a pre-specified operational threshold (the same as step C), not a
  statistically derived or universal one; it is not changed, and coverage (rows, distinct traces) is reported next to
  every decision so the reader can see which drops rest on few rows.
- Coverage flag (section 8): when more than half the flows of a set have no assessable rule of R_cal, a low violation
  rate there is weak evidence. Whether this should affect the interpretation of Claim A is for discussion.
- External validity: step D, the gate and B3 all rest on the P1 generator, the v2 packet-mutation code and the
  reference extractor. Separate seeds give trace-level separation, not external validation. The paper will call the
  result a feature-space realism check and not a validation on captured traffic.
- The synthetic dry-run already showed four ACI PS-BB variants exceeding the B2 margin after the exploratory filter.
  If the real run shows the same, it is a possible finding about the attack model. Thresholds, step D and B2 will not
  be changed after the freeze to obtain a pass.

## Appendix A. Response to the external review (v1.2)

| Review point | Change in v1.2 | Section |
|---|---|---|
| T2 and N2 come from the same flows, so a two-sample Newcombe CI is wrong; use paired methods | All comparisons paired; cluster bootstrap by source flow; exact McNemar reported | 5, 8 |
| The v1/v2 comparison may also be paired | Yes: same 1,050 source flows and knob draws 0-1; clustered by source flow | 5, 8 |
| Two-sided upper CI is not a one-sided non-inferiority bound | One-sided 95% bounds for B1, B2 and B3 | 8 |
| Why 5 percentage points? Add sensitivity | Rationale stated; B2 at 1, 2.5, 5, 10 pp; B1 and B3 at 0.30, 0.50, 0.70; relative change reported | 8 |
| Switching the primary metric at 20% is outcome-dependent | Switch removed; V1 primary and V2 secondary, both fixed; a high baseline is a diagnostic finding | 6, 9 |
| Report flows with no assessable rule | Counted as non-violating for V1, excluded from V2, reported | 4, 6 |
| Report rule counts and assessability | Assessability report per dataset and set | 4 |
| How was v1's 0% fidelity established? | Packet re-extraction error, not a rule test; extractor cross-check; per-flow faithful/unfaithful analysis | 7 |
| Rule consistency is not packet-level realizability | Claim narrowed to a feature-space check | 1 |
| Non-blind data: what did the team already know? | Five-question disclosure, including EIM v3 runs on both datasets | 10 |
| Rule mining vs confirmation independence; leakage | Lineage audit: duplicates, time boundaries, sensitivity if needed | 3 |
| Tolerance sensitivity, without changing the primary | Halved and doubled tolerance, descriptive | 11 |
| Confirmatory vs exploratory must be explicit; per-rule multiplicity | 16 confirmatory comparisons named; rest exploratory; BH for per-rule tests | 8, 11 |
| No pooling or averaging across datasets | Stated | 8 |
| Added by us: unchanged attack flows dilute B2 | B2 on changed flows; minimum 100; all flows reported | 5, 9 |
| Added by us: B1 against N1 mixes populations, as for B2 | B1 compared with its own source flows (N2), paired; N1 descriptive | 8 |

## Appendix B. Response to the second external review (v1.3)

| Review point | Change in v1.3 | Section |
|---|---|---|
| Rules EIM rediscovers from H1-H4 still make the check circular | R split into R-overlap and R-new; B1-B3 also on R-new (Claim B) | 2, 4, 8 |
| Equivalence must be mathematical, not by name or text | Symbolic substitution and simplification; undecided rules go to R-overlap | 4 |
| Report R-new assessability; do not pick rules after seeing results | Minimum 3 rules and 50% assessable flows, else inconclusive; classification hashed before scoring, never revised | 4, 12 |
| B3 McNemar treats two draws per source flow as independent | Replaced by an exact sign test on 1,050 cluster-level differences; bootstrap still decides | 8 |
| "Independent" must be worded carefully | "Algorithmically separate, not fully independent or external"; "independent" only if Claim B passes | 1, 9, 10 |
| A bridge pass does not make the combined paper publishable | Stated | 9 |

## Appendix C. The hand set H+

Role of H+ in v1.5: B4, the descriptive "implied by H+" label, and the check that v2 outputs satisfy it. Membership of
R-new no longer depends on this list (section 4).

(i) The 10 hand-coded identities (`src/mutation.py extractor_consistency`), with n = fwd_pkts + bwd_pkts,
S = fwd_bytes + bwd_bytes and first = pkt_size_avg * n - S. Tolerances are those of the code: relative and absolute
1e-3 unless stated; H-1 allows first >= -1e-3 * max(1, S); H-3 relative and absolute 1e-2; H-7 relative 1e-2 and
absolute 1 (microseconds); H-8 relative 1e-2. The items in (ii) use relative and absolute 1e-3, with floor values
compared exactly.

| # | Identity |
|---|---|
| H-1 | first >= 0 |
| H-2 | pkt_len_mean = (S + first) / (n + 1) |
| H-3 | pkt_len_var = (sum of squares of the n + 1 lengths - (n + 1) * pkt_len_mean^2) / n, sums of squares rebuilt from the per-direction mean and sample std and first |
| H-4 | fwd_bytes = fwd_len_mean * fwd_pkts |
| H-5 | fwd_len_min <= fwd_len_mean <= fwd_len_max |
| H-6 | fwd_pkts and bwd_pkts are integers |
| H-7 | flow_iat_mean = flow_duration / max(n - 1, 1) |
| H-8 | flow_pkts_s = n / (max(flow_duration, 1) / 1e6) |
| H-9 | subflow_fwd_pkts = fwd_pkts under subflow profile "total" (ASEADOS, whose flag fields use mode "first") or floor(fwd_pkts / max(n, 1)) under subflow profile "per_packet" (ACI, flag mode "count"); profiles as in `src/mutation.py PROFILES` |
| H-10 | fwd_act_data_pkts <= fwd_pkts |

(ii) Further relations that `Mutator._apply_v2` writes by formula, with sec = max(flow_duration, 1) / 1e6:

| # | Relation | Condition |
|---|---|---|
| C-1 | fwd_seg_avg = fwd_len_mean | - |
| C-2 | subflow_fwd_byts, subflow_bwd_pkts, subflow_bwd_byts follow the same rule as H-9 (= fwd_bytes, bwd_pkts, bwd_bytes, or the floor of each divided by n) | per profile |
| C-3 | flow_byts_s = S / sec | - |
| C-4 | fwd_pkts_s = fwd_pkts / sec and bwd_pkts_s = bwd_pkts / sec | - |
| C-5 | pkt_size_avg = (S + first) / n, equivalently pkt_len_mean * (n + 1) = pkt_size_avg * n | n >= 1 |
| C-6 | pkt_len_std = sqrt(pkt_len_var) | - |
| C-7 | pkt_len_max and pkt_len_min are the maximum and minimum over all packets (the extractor computes them over the whole flow): the backward values if fwd_pkts = 0; the forward values if bwd_pkts = 0; otherwise max(fwd_len_max, bwd_len_max) and min(fwd_len_min, bwd_len_min) | three branches; see note below |
| C-8 | down_up_ratio = floor(bwd_pkts / fwd_pkts) if fwd_pkts > 0, and 0 if fwd_pkts = 0 (extractor convention) | always |
| C-9 | fwd_iat_mean = fwd_iat_tot / (fwd_pkts - 1) | fwd_pkts >= 2 |
| C-10 | fwd_len_mean = fwd_bytes / fwd_pkts (H-4 solved for the mean; listed so that substitution uses it) | fwd_pkts > 0 |

Relations the v2 model only preserves (for example ratios among backward inter-arrival statistics, which it scales
by one common factor) are not listed here. They do not need to be: a preserved rule cannot obtain a transformation
witness, so it falls in R-overlap by step 3 of section 4. Parts (i) and (ii) together are what a witness output must
satisfy (section 4, condition (c)).

Note on C-7. The v2 code (`src/mutation.py`, `_apply_v2`) has two branches, not three: if bwd_pkts > 0 it takes
min(fwd_len_min, bwd_len_min), even when there are no forward packets, in which case fwd_len_min = 0. It therefore
departs from the extractor's rule in one case only: no forward packets after mutation (fwd_pkts = 0 and no dummy
packets added) and bwd_len_min > 0 (the maximum is unaffected, because lengths are never negative). Data checked
10 Dec 2026: ACI has no flow with fwd_pkts = 0; ASEADOS has 3,889 such train rows and 774 such test rows, every one with
bwd_len_min = 0, so the two rules give the same value; none of the 774 test rows is an attack, so no N2 or T2 flow is
of this kind. The v2 code is frozen and is not changed. The dry-run H+ check includes a fixture with fwd_pkts = 0,
bwd_pkts = 3 and bwd_len_min = 60, records v2's departure there as a known limitation, and confirms that a witness
whose output departs from C-7 is rejected by condition (c), which is the conservative direction.

(iii) Applicability at zero and one packet. Taken from the frozen code, not assumed: the reference extractor
(`pcap_val/extractor.py`, function `_st`) and the hand-coded check (`src/mutation.py extractor_consistency`).

Facts from the code and data:
- A direction with no packets has mean = std = max = min = 0; a direction with one packet has std = 0 (the sample
  standard deviation is set to 0, not left undefined). The sum of squares rebuilt as
  max(k - 1, 0) * std^2 + k * mean^2 is therefore exact for k = 0 and k = 1 packets in a direction.
- A flow always starts with a packet, so n >= 1 for any extracted flow. In the train splits, n = 0 and n = 1 never
  occur (checked 10 Dec 2026: 0 of 125,169 ACI rows and 0 of 99,587 ASEADOS rows); a direction with zero packets is
  common (ACI bwd_pkts = 0 in 48,488 train rows; ASEADOS has rows with fwd_pkts = 0).
- The hand-coded check guards its denominators: max(n, 1) in H-3 and H-9, max(n - 1, 1) in H-7, max(flow_duration, 1)
  in H-8 and C-3/C-4. The bridge code uses exactly these guarded forms.

Rules:
1. An item is not applicable if any of its features is missing from the dataset's feature list (not a failure).
2. n = 0 is outside the observed extractor domain (a flow starts with a packet, and no train row has n = 0). D,
   which bounds each feature separately, does not by itself exclude n = 0. A flow with n = 0 is therefore excluded
   from relation evaluation as a whole: no H+ item is evaluated on it, including items that do not involve n. The
   boundary fixture with n = 0 checks only that the implementation produces no NaN or exception.
3. n = 1 (one packet): all items are applicable with the guarded forms. The extractor counts the first packet twice
   in the all-packet length statistics (it adds a copy of the first length), so for a one-packet flow the n + 1 = 2
   values in H-2 and H-3 are that packet's length and its own copy: their mean is the length and their variance 0.
   Shown on the frozen extractor (10 Dec 2026, both profiles): one forward packet with a 60-byte payload gives
   fwd_pkts = 1, bwd_pkts = 0, pkt_size_avg = 120, hence first = 120 * 1 - 60 = 60, pkt_len_mean = 60 = (60 + 60) / 2
   (H-2) and pkt_len_var = 0, which H-3 reproduces exactly; flow_duration = flow_iat_mean = 0, consistent with H-7.
   This one-packet case is a dry-run fixture.
4. A direction with 0 or 1 packet: H-3, H-4, H-5 and C-10 are applicable with the zero-std convention above, except
   that C-10 requires fwd_pkts > 0 and H-5 is vacuous when fwd_pkts = 0 (all three values are 0).
5. H-9 and C-2 under the ACI "per_packet" subflow profile: applicable for n >= 1 (always, by rule 2), with
   floor(x / max(n, 1)); under the ASEADOS "total" profile they are plain equalities.
6. C-7 uses its three branches as stated, with the recorded v2 departure; C-8 uses 0 when fwd_pkts = 0; C-9 is applicable only
   when fwd_pkts >= 2.
Any case in which the frozen code itself departs from these rules is recorded in the dry-run report before the
freeze and resolved by documenting the code's behaviour, not by changing the code.

## Appendix D. Response to the third review (v1.4)

| Review point | Change in v1.4 | Section |
|---|---|---|
| Are all 10 identities included in the classification? | Listed in Appendix C (i); in addition, H+ now includes 10 relations the v2 code writes by formula, which a 10-identity H would have missed | 4, App. C |
| How are feature domains and inequalities handled? | Domain D from the train split; inequalities decided by z3 (unsat = implied), not by simplification | 4 |
| Undecided rules must go to R-overlap | R-new requires a verified witness; timeout or "unknown" goes to R-overlap | 4 |
| Do the worked examples give the expected result? | Known-answer suite fixed in the protocol; must pass in full before the freeze | 4, 12 |
| Were v3 rules outside H1-H4 seen or used? | Seen, not used: ARCADE's attack code was finished 11 days before EIM v3 ran on these datasets; to be confirmed against the commit history | 10 |
| Added by us: rules on features the attacker cannot change pass B2 trivially | B2 under Claim B uses R-new-mutable only | 4, 8 |

## Appendix E. Response to the fourth review (v1.5)

| Review point | Change in v1.5 | Section |
|---|---|---|
| Relations v2 only preserves (common scaling, unchanged features, coordinated or conditional changes) can enter R-new | R-new now requires a transformation witness from the frozen v2 code; anything v2 writes or preserves cannot obtain one and falls in R-overlap; no list is relied on | 4 |
| Same semantics in solver and witness validation; soundness of unsat | Witnesses come from and are checked by the attack code itself; solver results can only label rules within R-overlap | 4 |
| Hand-check tolerances must be fixed | Listed | App. C |
| Witness must satisfy H+ within tolerance, not only the domain | Verification condition (c) | 4 |
| Boundary cases in the H+ check | One packet, no forward or backward packets, zero duration, extreme values, both sides of each condition | 4 |
| Test suite passing does not prove the classifier correct | Stated; the safeguard is the witness requirement | 4 |
| B2: a mutable feature may not change in a given variant | Per-variant changed-feature report; inconclusive below 100 pairs with a changed R-new feature | 4, 8 |
| Same assessable rules on both sides of a pair | Sensitivity analysis on rules assessable on both members; count of differing pairs | 4 |
| Added by us: R-new-mutable from v1.4 is no longer needed | A rule with a transformation witness necessarily involves a feature v2 changes; replaced by the per-variant view | 4 |
| v3 chronology must be verified, not asserted | Verified: the public v3 manifest lists `src/mutation.py` with today's hash; the 17 Nov date is not claimed | 10 |

## Appendix F. Response to the fifth review (v1.6)

| Review point | Change in v1.6 | Section |
|---|---|---|
| A witness output must satisfy all applicable H+ relations, not only the 10 identities | Condition (c) now covers Appendix C (i) and (ii); a witness that breaks any of them is rejected | 4, App. C |
| No witness does not mean v2 preserves the rule | R-overlap label is "not demonstrated breakable by the fixed search"; z3 sub-label "implied by H+" | 4 |
| Claim B's B2 can be diluted by pairs where the R-new features did not change | Claim B evaluated on eligible pairs: R-new rules assessable on both members and, for B2, with a changed feature; 100 eligible pairs minimum | 4, 8 |
| Non-assessable flows dilute R-new violation rates | Same eligible-pair rule for B1 and B3 under Claim B; all-flow results secondary | 4, 8 |
| The verifier reruns the same code | Described as a reproducibility check; correctness rests on the boundary checks and the known-answer suite | 4 |
| Keep a verification log for the v3 chronology | `bridge/v3_chronology_verification.md` | 10 |
| Bengali PDF rendering | Checked at 150 dpi: conjuncts and spacing render correctly; the broken words came from text extraction, not the PDF | - |

## Appendix G. Response to the sixth review (v1.7)

| Review point | Change in v1.7 | Section |
|---|---|---|
| The B3 sign test must use the same eligible draws as the bootstrap | d_i counts only the eligible draws E_i; source flows with none are left out; same pairs for bootstrap and test in every component | 8 |
| H+ tolerances could add up to a false R-new admission | Exact H+ projection of the witness output; the rule must still be violated beyond the admission margin on the projected vector | 4 |
| Inequality tolerance near float rounding | Admission margin 1e-6 relative for inequalities | 4 |
| The domain-implied known-answer test is not specified | Fixed synthetic fixture, two implied candidates and one control | 4 |
| What counts as an eligible source flow in B3 | One eligible draw is enough; stated in section 4 | 4 |
| Chronology not independently rechecked by the reviewer | The log gives the commands to repeat it; it is repeated at the freeze | 10 |

## Appendix H. Response to the seventh review (v1.8)

| Review point | Change in v1.8 | Section |
|---|---|---|
| C-5 (pkt_size_avg) missing from the projection | pkt_size_avg is a base feature (it defines first), so recomputing it would be circular; C-5 holds after the H-2 step and is checked explicitly; every H+ residual is checked after projection, so a missing item would reject the witness | 4 |
| No test for the specific problem the projection solves | Dedicated tolerance-accumulation fixture with expected results (1)-(4) | 4 |
| Domain fixture: generator and endpoints not fixed | Deterministic: fwd_len_max = i mod 1501, both endpoints present | 4 |
| B3 bootstrap and sign test weight source flows differently | Stated; the sign test is a directional check of a different estimand; the bootstrap decides | 8 |
| Chronology claim too broad for `src/attacks.py` | Narrowed to the files actually verified; no claim for the whole pipeline | 10 |

## Appendix I. Response to the eighth review (v1.9)

| Review point | Change in v1.9 | Section |
|---|---|---|
| Floor-based relations (H-9, C-2, C-8) and the 1e-9 residual rule | Separate rule: exact integer equality, no tolerance; a 2.0000000005 fixture must be rejected | 4 |
| Both rejection grounds of the accumulation fixture must be checked independently | The verifier evaluates and logs every condition without stopping at the first failure | 4 |
| B2 margin described as an absolute rate in the Bengali summary | Reworded in both documents: a difference from the source flows' violation rate | 8 |

## Appendix J. Response to the ninth review (v1.10)

| Review point | Change in v1.10 | Section |
|---|---|---|
| The floor fixture may be absorbed by the projection and not test the exact validator | Split into (a) the validator called directly on 2.0000000005 (expected reject) and (b) the projection run separately (expected exact 2.0) | 4 |
| Applicability of H-3, H-9, C-2 at zero and one packet not stated | Appendix C (iii): conventions read from the frozen extractor and check code, real-data counts, and six rules; missing features and n = 0 are not applicable, not failures | App. C |
| Bengali summary says v2 "cannot" break R-overlap rules | Reworded: no proof was found in the fixed search that v2 can break them | Bengali summary |

## Appendix K. Response to the tenth review (v1.11)

| Review point | Change in v1.11 | Section |
|---|---|---|
| C-7 gives pkt_len_min = 0 when fwd_pkts = 0 and bwd_pkts > 0 | C-7 rewritten in the extractor's three-branch form; v2's two-branch code departs from it only when fwd_pkts = 0 and bwd_len_min > 0, which never occurs in either dataset; departure recorded, code not changed, such witnesses rejected | App. C |
| "D excludes n = 0" is not true of the per-feature D | Reworded: n = 0 is outside the observed extractor domain and excluded from relation evaluation | App. C (iii) |
| H-3 at n = 1 not shown | Explained by the extractor's double-counting of the first packet and shown on the frozen extractor with a one-packet fixture | App. C (iii) |

## Appendix L. Response to the eleventh review (v1.12)

| Review point | Change in v1.12 | Section |
|---|---|---|
| How the documented C-7 departure counts in the general H+ check | Expected exception in its dedicated fixture only, which must show detection and witness rejection; not a general pass for C-7 | 4 |
| n = 0: whole flow excluded, or only items involving n? | The whole flow is excluded from relation evaluation | App. C (iii) |

## Appendix M. Changes in v1.13 (from the dry-run; reviewed by a colleague)

| Item | Change in v1.13 | Section |
|---|---|---|
| H-9/C-2 profile label wrong | Floor form tied to the ACI "per_packet" subflow profile; ASEADOS "total" uses equality | 4, App. C |
| T2 listed 6 variants | 5 variants (PS-WB not run against LightGBM, as in E3); 7 comparisons per dataset, 14 per claim | 5, 8 |
| T1 "repaired" undefined; original code not preserved | Exact reconstructed procedure (clip, then round), stated as a reconstruction; secondary only | 5, 11 |
| Traffic-regularity rules confound B2 and B3 | Step D: calibration set M (seeds 3001-3003, disjoint from all evaluation traces), rule-level criterion as in step C, full reporting, "not calibrated" label, minimum of 3 rules, interpretability gate on N4, reading of B2 failures caused only by uncalibrated rules | 4a, 9 |
| B3 could favour v2 through rule selection | B3 traces never used in step D; narrower meaning stated; B3 also on unfiltered R and on dropped rules | 4a, 11 |
| N4 called "realistic traffic" | Described as a packet-re-extracted mutated-traffic control | 2, 5 |
| Dry-run record | Section 13 | 13 |

## Appendix N. Changes in v1.14 (colleague's review of the dry-run code and results)

| Review point | Change in v1.14 | Section |
|---|---|---|
| Seed-201 filter results are exploratory; actual calibration uses 3001-3003; stability across seeds | Labelled exploratory and single-seed; step D dry-run with 3001-3003; stability report over 3001, 3101, 3201, 3301 | 4a, 12, 13 |
| Not-calibrated rules reported only as a count in the exploratory script | Step D report and its dry-run require the list by name | 4a, 12 |
| N4 gate not implemented in the exploratory script | Required as a coded check, tested on both sides of 0.05, in the step D dry-run | 12 |
| Only classification repeatability was tested | Wording corrected; full-pipeline repeatability test required (SHA-256 of the complete output) | 12, 13 |
| The dry-run zip is not standalone | Stated; separate reproducibility package with all imported files, manifest and environment | 13 |
| ACI PS-BB variants still fail B2 after filtering (synthetic) | Stated in the record; the filter makes B2 interpretable, it does not make it pass | 13 |
| T1 repaired | Already described as a reconstruction, not the historical implementation | 5 |

## Appendix O. Changes in v1.15 (reviews of the reproducibility package and of Bengali-English consistency)

| Review point | Change in v1.15 | Section |
|---|---|---|
| Seed-stability report has no pre-specified reading | Mean pairwise Jaccard below 0.5 = reported as unstable, prominently, with the affected rules; verdicts unchanged | 4a |
| Full-pipeline SHA-256: which outputs, and metadata | Parts listed; deterministic serialisation; per-part hashes and one pipeline hash; run metadata logged separately, not hashed | 12 |
| "3101-3301" could be misread | Seeds listed one by one | 12 |
| Step D on synthetic traces is not validation on captured traffic | Stated in section 4a | 4a |
| Install command without pinned versions; CUDA build | requirements-lock.txt in the package; CPU is enough | 13 |
| Bengali summary: v1.12 dry-run vs step D dry-run; v3 chronology sentence; extractor cross-check scope; per-profile v1/v2 numbers | Corrected to match this protocol | Bengali summary |
| Full-pipeline repeatability and the step D code are still to do | Unchanged: required after approval, before the freeze | 12 |

## Appendix P. Changes in v1.16 (two further reviews of v1.15)

| Review point | Change in v1.16 | Section |
|---|---|---|
| "50,000 / 50,000" impossible for ASEADOS (99,587 train rows) | Halves described exactly as the code forms them: disjoint, floor and ceiling of n/2, each capped at 50,000; ASEADOS below the cap; exact counts in the run report | 3 |
| 30 rows of M may come from only 10 traces | Calibration requires 30 rows from at least 30 distinct source traces; row-level rate decides, trace-level rate reported | 4a |
| Is the gate evaluated on the calibration data? | No: the gate uses the P1 traces (seed 2026), never seen by step D; stated, with no feedback into selection | 4a |
| Roles of seeds 3001-3003 and of the stability seeds | Seed table: 3001/3002 decide; 3003 attribution only; 3101-3301 pairs stability only; 2026 never in step D | 4a |
| Which rule set decides B2 when rules are not calibrated | R_cal (calibrated, retained) is primary for every verdict; R_uncal secondary; R_D supplementary | 4a, 8 |
| Jaccard index for empty sets | Defined as 1 when both dropped sets are empty | 4a |
| Hash serialisation and scope | Byte order, C order, dtypes, shapes, column names, canonical NaN; IDs, pair maps, changed-flow and changed-feature masks and eligibility masks included | 12 |
| Relation between the 4, 10 and 20 hand-derived items | Definitions table | 2 |
| 100 eligible pairs overall or per rule | Overall, with per-rule eligible counts and rates reported | 4 |
| B2 pass does not mean low absolute violation | Absolute rates next to every B2 result; stated | 8 |
| Flows with no assessable rule | Coverage flag above 0.5 (descriptive), for discussion with the supervisor | 8 |
| Approval wording | Approval of v1.16 required; v1.12 approval does not cover step D | 12 |
| IUT justification for 14 comparisons | Already in section 8 (all-or-nothing claim, no multiplicity correction within a claim; Claim B only after Claim A); now also stated in the Bengali summary | 8 |

## Appendix Q. Changes in v1.17 (specification only)

| Review point | Change in v1.17 | Section |
|---|---|---|
| Stability seeds: section 12 listed only the trace seeds | All six listed: 3101, 3102, 3201, 3202, 3301, 3302 | 12 |
| Trace-level rate denominator | Traces with at least one assessable row; held if r holds on all of them; others left out | 4a |
| Witness-flow sampling rule | Exact rule of `witness_flows` (equal share per class, increasing class index, without replacement, fill-up from unselected rows, one seed-0 generator); indices saved and hashed | 4 |
| Invalid Mutator outputs | Defined (any non-finite feature); never witnesses; counted and reported per setting and per rule | 4 |
| Projection-change formula | abs(x_projected - x_output) > 1e-6 * max(1, abs(x_output)); non-finite handling stated | 4 |
| Hash framing | JSON separators and encoding; length-prefixed header and payload; part digests concatenated as raw 32 bytes; hex output | 12 |
| What approval of v1.17 means | Design approval only; not permission to run, not a freeze | header |
| Discussion points (99.9% sensitivity, coverage, external validity, ACI PS-BB) | Collected in section 14 | 14 |

## Appendix R. Changes in v1.18 (wording only)

| Review point | Change in v1.18 | Section |
|---|---|---|
| Which rule set Claim A and Claim B use | Table: Claim A on R_cal; Claim B on R-new, the witnessed part of R_cal; R_uncal secondary; R_D supplementary; no rule outside R_cal in a confirmatory verdict | 2, 4 |
| Seed pairing of the stability calibrations | Four sets (traces, knobs): (3001, 3002) = M, (3101, 3102), (3201, 3202), (3301, 3302); mean Jaccard over the 6 pairs | 4a |
| "R-new can never be wrongly large" is too strong | Stated as a condition (verified witness under H+ and margin); implementation or H+ errors not excluded, checked by tests and re-verification | 4 |
| 99.9% threshold | Stated as a pre-specified operational threshold, not statistically derived | 14 |
