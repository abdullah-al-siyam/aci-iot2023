# paper-v1: files added for the Computer Networks submission

Copy these folders into the repository root (keep the existing src/ files; only the two new scripts below are added).

- src/run_defense_ext.py: defense experiment with random forest and XGBoost backbones, mutation model v2.2
- src/run_monitor_aware.py: monitor-aware attack (MA-PS-BB) against full ARCADE (Section 8.4, Supplementary S7)
- summarize_ext.py, summarize_ma.py: build results/tables/T_defense_ext_v22.csv and T_monitor_aware_v22*.csv
- queue.sh: how the rerun was launched (MUTATOR_VERSION=v2.2, EXTRACTOR_CONVENTION=r2)
- results/defense_ext/, results/monitor_aware/: per-run CSV files
- logs/: run logs
- figures/: Figures 1-5 (600-dpi PNG and vector PDF) and make_paper_figures.py

Reproduce (from the repository root, with the cleaned data in data/clean/):

    export MUTATOR_VERSION=v2.2 EXTRACTOR_CONVENTION=r2
    python -m src.run_defense_ext --ds aseados aci --backbones RF XGB --seeds 0 1 2
    python -m src.run_monitor_aware --ds aseados aci --backbones LGBM MLP --seeds 0 1 2
    python -m src.run_monitor_aware --ds aseados aci --backbones MLP --seeds 3 4
    python summarize_ext.py && python summarize_ma.py

Added after the first bundle:
- src/run_roc_perclass.py: per-class robust detection and attack-versus-Benign ROC, standard training vs full ARCADE (Figures 7 and 8)
- results/roc_perclass/: per-run CSV and score files; results/tables/T_roc_perclass_v22_perseed.csv, T_perclass_aci_v22.csv

    python -m src.run_roc_perclass --ds aci aseados --backbones LGBM MLP --seeds 0 1 2
    python -m src.run_roc_perclass --ds aci aseados --backbones MLP --seeds 3 4

Figures are numbered as in the manuscript (Fig1-Fig9). make_paper_figures.py draws Figures 1, 4, 5, 6 and 9
(its own file names use the older numbering Fig1-Fig5); make_extra_figures.py draws Figures 2, 3, 7 and 8.

Query budget and cost (Figure 9, Table 9):
- src/run_query_curve.py; results/query_curve/; results/tables/T_query_curve_v22_perseed.csv, T_defense_cost_v22_perseed.csv

    python -m src.run_query_curve --ds aci aseados --backbones LGBM MLP --seeds 0 1 2
    python -m src.run_query_curve --ds aci aseados --backbones MLP --seeds 3 4

Use figures_v2/ (numbered as in the final manuscript: Fig1-Fig10, FigS1, Graphical_abstract); figures/ holds an older numbering.
Figures 9 and S1 and the graphical abstract were drawn in the analysis notebook; their data are in the tables above.

## v3 additions (third dataset and PS-AT baseline)

- `scripts/run_ids2018.sh`, `scripts/run_ids2018_resume.sh`: full experiment queue on CSE-CIC-IDS2018 (Wed/Thu/Fri 14-16 Feb 2018 TrafficForML CSVs; Benign sampled to 200,000 per day; split within each capture day). Raw files are not redistributed; see `results/ids2018_raw_manifest.json`.
- `scripts/check_ids2018_global_split.py`: why the temporal split is applied within each day (`results/ids2018_split_check.json`).
- `scripts/run_diad.sh`, `scripts/check_diad_labels.py`: CIC IoT-DIAD 2024 preparation and the label check that led us to drop it (`results/diad_label_check.json`).
- `src/run_psat.py`, `scripts/run_psat.sh`: problem-space adversarial training baseline (two rounds, 5,000 PS-BB attacked training flows per round). Summaries: `results/tables/T_psat.csv`, `results/tables/T_psat_paired.csv`.
- `pcap_val/`: packet replay validation for four exporter profiles (`results/fidelity_report_4profiles.json`).
- `results/cleaning_audit_*.json`: step-by-step cleaning counts per dataset.
- `figures_v3/`: final figures (600-dpi PNG and vector PDF) matching the manuscript.

## v4 additions (real-capture replay and server-side ablation)

- `pcap_real/`: replay on the CSE-CIC-IDS2018 packet captures. `realpipe.py` reads captures with dpkt and builds flows with the 2018 exporter's rules (first FIN or 120 s); `step3_extract.py` extracts flows; `step4_match.py` matches them to the official TrafficForML rows (UTC-4, 12-hour clock: offsets -4 h and -16 h); `realconv.py` adds the three conventions recovered from the official records; `step56_replay.py` replays random knobs and the realized PS-BB attack; `step5b_knobs.py` and `step5c_tolerance.py` break the replay down by knob and add the post hoc microsecond-aware criterion. Captures are fetched by HTTP range requests from s3://cse-cic-ids2018 (members and CRC-32 in `results/pcap_real/captures_manifest.json`).
- `results/pcap_real/*.json`: step summaries (matching, recovered conventions, replay, realized attack).
- `src/run_serverside.py`, `results/serverside/`: detectors retrained without the 18 backward-direction features (Supplementary S11).

## v5 additions (timeout-safe mutation model v2.3)

- `src/mutation.py`: `safe_limits()` and `knob_limits()` (MUTATOR_VERSION=v2.3). Per-flow knob limits computed from the flow's own record: alpha <= (120 s - 1 us) / flow duration; for flows without idle periods also alpha <= 5 s / largest gap; alpha = 1 for flows with idle periods; k <= the number of dummies that fit inside the shortest gap. Feature equations are those of v2.2; for v2, v2.1 and v2.2 `knob_limits()` returns `limits()` unchanged. Used by PS-BB, PS-WB and RCAT (`src/attacks.py`, `src/defense.py`).
- `run_ids2018_v23.sh`: CSE-CIC-IDS2018 attack (E2-E5) and defense (E6) rerun with v2.3; outputs in `results/adv_v23/` and `results/defense_v23/` (`summary_v23.json`: means over seeds). v2.2 results are unchanged.
- `pcap_real/step5_v23.py`: real-capture replay with knobs drawn inside the v2.3 limits (same flows, seed and draws as step 5c); `results/pcap_real/step5_v23_summary.json`.
- `pcap_real/step6_realized.py` (STEP6_VERSION=v2.2 or v2.3): realized PS-BB attack; `results/pcap_real/step6_v22_summary.json`, `step6_v23_summary.json`.
- Fix: `pcap_real/realpipe.mutate_records` now casts the knobs to Python floats. PS-BB returns float32 knobs, which rounded the 16-digit microsecond timestamps in the realized attack of v4 (step 6 of `step56_replay.py`); its `step6_summary.json` was removed and replaced by `step6_v22_summary.json`. Steps 5, 5b and 5c drew float64 knobs and are unaffected.
