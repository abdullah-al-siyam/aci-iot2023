#!/bin/bash
# Third dataset (CSE-CIC-IDS2018): the same experiments as for ACI-IoT-2023 and ASEADOS-SDN-IoT, with the same
# seeds, budgets and code (mutation model v2.2, extractor convention r2, profile "ids2018"). Run sequentially (2-core CPU).
cd "$(dirname "$0")"
export PYTHONPATH="$(pwd)" MUTATOR_VERSION=v2.2 EXTRACTOR_CONVENTION=r2
mkdir -p logs
run(){ echo "=== START $* $(date -u +%FT%TZ)"; "$@"; echo "=== END rc=$? $(date -u +%FT%TZ)"; }
run python3 -m src.run_clean --ds ids2018 --protocol temporal --models LR RF XGB LGBM MLP CNN1D FTT --seeds 0 1 2          >> logs/I_E1_clean_temporal.log 2>&1
[ -f results/adv/conditions_ids2018.csv ] || run python3 -m src.run_adv --ds ids2018 --models LR RF XGB LGBM MLP CNN1D FTT                                               >> logs/I_E2-5_adv.log 2>&1
run python3 -m src.run_defense --ds ids2018 --seeds 0 1 2                             >> logs/I_E6_defense.log 2>&1
run python3 -m src.run_defense --ds ids2018 --backbones MLP --seeds 3 4               >> logs/I_E6_defense_extra.log 2>&1
for s in 0 1 2; do for b in RF XGB; do
  run python3 -m src.run_defense_ext --ds ids2018 --backbones $b --seeds $s          >> logs/I_E6ext.log 2>&1
done; done
run python3 -m src.run_roc_perclass --ds ids2018 --backbones LGBM --seeds 0 1 2       >> logs/I_roc_perclass.log 2>&1
run python3 -m src.run_roc_perclass --ds ids2018 --backbones MLP --seeds 0 1 2 3 4    >> logs/I_roc_perclass.log 2>&1
run python3 -m src.run_query_curve --ds ids2018 --backbones LGBM MLP --seeds 0 1 2    >> logs/I_query_curve.log 2>&1
run python3 -m src.run_query_curve --ds ids2018 --backbones MLP --seeds 3 4           >> logs/I_query_curve.log 2>&1
run python3 -m src.run_monitor_aware --ds ids2018 --backbones LGBM --seeds 0 1 2      >> logs/I_monitor_aware.log 2>&1
run python3 -m src.run_monitor_aware --ds ids2018 --backbones MLP --seeds 0 1 2 3 4   >> logs/I_monitor_aware.log 2>&1
run python3 -m src.run_clean --ds ids2018 --protocol random --models LR RF XGB LGBM MLP CNN1D FTT --seeds 0 1 2             >> logs/I_E1_clean_random.log 2>&1
echo DONE >> logs/I_all.done
