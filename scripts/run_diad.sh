#!/bin/bash
# Third dataset (CIC IoT-DIAD 2024): the same experiments as for ACI-IoT-2023 and ASEADOS-SDN-IoT, with the same
# seeds, budgets and code (mutation model v2.2, extractor convention r2, DIAD profile "diad"). Run sequentially (2-core CPU).
cd "$(dirname "$0")"
export PYTHONPATH="$(pwd)" MUTATOR_VERSION=v2.2 EXTRACTOR_CONVENTION=r2
mkdir -p logs
run(){ echo "=== START $* $(date -u +%FT%TZ)"; "$@"; echo "=== END rc=$? $(date -u +%FT%TZ)"; }
run python3 -m src.run_clean --ds diad --protocol temporal --seeds 0 1 2          > logs/D_E1_clean_temporal.log 2>&1
run python3 -m src.run_adv --ds diad                                               > logs/D_E2-5_adv.log 2>&1
run python3 -m src.run_defense --ds diad --seeds 0 1 2                             > logs/D_E6_defense.log 2>&1
run python3 -m src.run_defense --ds diad --backbones MLP --seeds 3 4               > logs/D_E6_defense_extra.log 2>&1
for s in 0 1 2; do for b in RF XGB; do
  run python3 -m src.run_defense_ext --ds diad --backbones $b --seeds $s          >> logs/D_E6ext.log 2>&1
done; done
run python3 -m src.run_roc_perclass --ds diad --backbones LGBM --seeds 0 1 2       > logs/D_roc_perclass.log 2>&1
run python3 -m src.run_roc_perclass --ds diad --backbones MLP --seeds 0 1 2 3 4    >> logs/D_roc_perclass.log 2>&1
run python3 -m src.run_query_curve --ds diad --backbones LGBM MLP --seeds 0 1 2    > logs/D_query_curve.log 2>&1
run python3 -m src.run_query_curve --ds diad --backbones MLP --seeds 3 4           >> logs/D_query_curve.log 2>&1
run python3 -m src.run_monitor_aware --ds diad --backbones LGBM --seeds 0 1 2      > logs/D_monitor_aware.log 2>&1
run python3 -m src.run_monitor_aware --ds diad --backbones MLP --seeds 0 1 2 3 4   >> logs/D_monitor_aware.log 2>&1
run python3 -m src.run_clean --ds diad --protocol random --seeds 0 1 2             > logs/D_E1_clean_random.log 2>&1
echo DONE > logs/D_all.done
