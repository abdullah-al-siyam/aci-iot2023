#!/bin/bash
# v2.3 sensitivity analysis on CSE-CIC-IDS2018: same models, seeds, budgets and code as run_ids2018_resume.sh, with the
# timeout-safe knob limits of mutation model v2.3 (src/mutation.safe_limits). Outputs go to results/adv_v23/ and
# results/defense_v23/; ARCADE models to models/arcade_ids2018_<backbone>_v23.pkl. v2.2 results are not touched.
set -e
export PYTHONPATH="$(pwd)" MUTATOR_VERSION=v2.3 EXTRACTOR_CONVENTION=r2
mkdir -p logs
python3 -m src.run_adv --ds ids2018 --models LR RF XGB LGBM MLP CNN1D FTT     >> logs/V23_adv.log 2>&1
python3 -m src.run_defense --ds ids2018 --seeds 0 1 2                         >> logs/V23_defense.log 2>&1
python3 -m src.run_defense --ds ids2018 --backbones MLP --seeds 3 4           >> logs/V23_defense.log 2>&1
