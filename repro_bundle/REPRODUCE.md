# ARCADE - reproducibility package (public datasets)

This package lets a reviewer regenerate the public-dataset results in the
manuscript and its supplement for the three public datasets - ACI-IoT-2023,
ASEADOS-SDN-IoT and CSE-CIC-IDS2018: Table 3 (protocol ablation), Table 6
(clean benchmark), Table S15 (attack success per architecture), Tables 7 and 8
and Section 5.6 (network conditions and server-side defense). The mutation model
is v2.2, set with the environment variable MUTATOR_VERSION=v2.2, which matches
the manuscript.

The ARCADE-IoT testbed dataset (Section 4.3) and its pre-registration are
released separately: the dataset on Zenodo under CC BY 4.0
(https://doi.org/10.5281/zenodo.25888501), the pre-registration as the GitHub
tag prereg-testbed-v1.

## What this package does and does not contain

This package contains our own code and derived result files only. It does **not**
redistribute the public datasets or cleaned copies of them, because their
licenses differ and two of them do not permit that:

- **ACI-IoT-2023** - CC BY 4.0. Redistribution is allowed with attribution, but
  we still point to the source rather than ship a copy.
- **ASEADOS-SDN-IoT** - CC BY-NC 4.0 (non-commercial). A cleaned copy may not be
  redistributed under a different or more permissive license, so it is not
  included here.
- **CSE-CIC-IDS2018** - Canadian Institute for Cybersecurity terms (free for
  research with the required citations); download from the source.

A reviewer obtains the three datasets from their publishers (the manuscript's
Data availability section gives the exact versions and access points) and runs
the released cleaning pipeline on them; the split indices in splits/ then
reproduce the exact train, validation and test partitions we used.

## Contents

- code/                 the evaluation code: the src package plus the run_*.py
                        entry points (run_clean, run_adv, run_serverside and the
                        scripts behind Tables 7, 8, the query curve and the
                        per-class ROC).
- splits/               the exact per-class split indices for every dataset
                        (aci_splits.json, aseados_splits.json, ids2018_splits.json).
- reproduced_v2.2/      outputs regenerated for this package on 2 Jan 2027 under
                        MUTATOR_VERSION=v2.2:
                          attacks_aci.csv, attacks_aseados.csv        -> Table S15
                          conditions_aci.csv, conditions_aseados.csv  -> Section 5.6
- ids2018_reference/    the retained per-seed CSVs behind the IDS2018 rows of
                        Tables 6, 7, 8, the cost table, the query curve and the
                        per-class ROC.
- TEAM_RESEARCH_data_pack.md  the per-seed summary from which the manuscript's
                        Table 3 and Table 6 values were read.

## How to reproduce

The code expects a layout where ROOT holds data/clean/, results/ and models/.
Point it at one dataset folder per run.

1. Obtain the public datasets from their publishers (Data availability section)
   and build the cleaned feature tables with the cleaning code (code/prep.py).
   The split indices in splits/ fix the partitions. Detector weights are not
   distributed; step 2 retrains them with the listed seeds. All detectors are
   seeded, but retrained weights can differ slightly across library versions
   and hardware, above all for the neural detectors.
2. Clean benchmark (Table 6):
     python -m code.run_clean --ds aci aseados --protocol temporal random \
            --models LR RF XGB LGBM MLP CNN1D FTT GNN --seeds 0 1 2
3. Attacks (Table S15) and network conditions (Section 5.6):
     MUTATOR_VERSION=v2.2 python -m code.run_adv --ds aci aseados \
            --models LR RF XGB LGBM MLP CNN1D FTT GNN
4. Protocol ablation (Table 3):  python -m code.run_serverside ...
   Server-side defense (Table 8) and the other public-dataset tables use the
   matching run_*.py entry point named in the contents list above.

## Reproduction fidelity (verified 2 Jan 2027)

Re-running run_adv under MUTATOR_VERSION=v2.2 on the retained seed-0 detectors
reproduces Table S15 as follows.

- Tree ensembles (random forest, XGBoost, LightGBM): every PS-BB and
  flag-capable cell matches the manuscript exactly on both ACI-IoT-2023 and
  ASEADOS-SDN-IoT.
- ASEADOS-SDN-IoT: all eight detectors, the MLP and FT-Transformer included,
  match the manuscript (logistic regression agrees within 0.01 at the low
  budget, a convergence effect).
- ACI-IoT-2023 neural detectors (MLP, FT-Transformer) and the low-budget
  logistic regression reproduce within the training-seed variance rather than
  bit-for-bit. The FT-Transformer is the seed-sensitive case: Table S28 reports a
  spread of up to 22 points across training seeds on ACI-IoT-2023. The original
  seed-0 neural weights behind the manuscript's Table S15 were not retained (the
  retained seed-0 models are the ones behind Figure 6 and Table S23), so these
  few cells reproduce to within a few points. No reported conclusion depends on
  the exact value of these cells.
- Logistic regression reproduces Table 6 (clean macro-F1 and FPR) on both
  datasets.

E-GraphSAGE (the GNN row) needs torch_geometric, which is not installed in the
environment used for this package; its Table S15 column is carried over from the
original run.

## Notes

- Determinism: run_clean calls seed_everything(seed); the black-box attack
  (ps_blackbox) is fully seeded at seed 0, so for a given detector the attack
  result is deterministic. Neural training carries the usual non-determinism
  across machines.
- The attack pool is a stratified sample of about 1500 malicious test flows
  drawn at seed 0.
- Paper numbers are unchanged: this package documents what reproduces and to
  what tolerance; it does not alter any value in the manuscript.
