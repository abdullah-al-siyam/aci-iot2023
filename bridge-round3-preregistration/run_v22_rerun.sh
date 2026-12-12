#!/bin/bash
# Bridge round 3 (bridge/round3/PROTOCOL_bridge_round3.md): re-run every ARCADE experiment that uses the mutation
# model with v2.2, and the P1 packet validation with the r2 extractor conventions. The v2.1 outputs are archived first
# (results_v21/, models_v21/, pcap_val/out_v21/, figures_v21/) and kept for comparison. Run sequentially (2-core CPU).
cd "$(dirname "$0")"
set -e
export MUTATOR_VERSION=v2.2 EXTRACTOR_CONVENTION=r2
mkdir -p logs
if [ ! -d results_v21 ]; then
  mkdir -p results_v21 && cp -r results/adv results/defense results/defense_ext results/stream results/tables results_v21/
  cp -r pcap_val/out pcap_val/out_v21; cp -r figures figures_v21
  mkdir -p models_v21 && cp models/arcade_*.pkl models_v21/
  rm -rf results/adv results/defense results/defense_ext results/stream
fi
run(){ echo "=== START $* $(date -u +%FT%TZ)"; "$@"; echo "=== END rc=$? $(date -u +%FT%TZ)"; }
run python3 -m pcap_val.validate_mutator                     > logs/R3_P1_pcap_validation.log 2>&1
run python3 -m src.run_adv                                   > logs/R3_E2-5_adv.log 2>&1
run python3 -m src.run_defense --seeds 0 1 2                 > logs/R3_E6_defense.log 2>&1
run python3 -m src.run_defense --backbones MLP --seeds 3 4   > logs/R3_E6_defense_extra.log 2>&1
for job in "aci MLP 0" "aseados XGB 0" "aseados RF 0" "aci XGB 0" "aci RF 0" "aci LGBM 0" \
           "aseados XGB 1" "aseados RF 1" "aci XGB 1" "aci RF 1" "aci LGBM 1" \
           "aseados XGB 2" "aseados RF 2" "aci XGB 2" "aci RF 2" "aci LGBM 2" \
           "aci MLP 1" "aci MLP 2" "aci MLP 3" "aci MLP 4"; do
  set -- $job
  run python3 -m src.run_defense_ext --ds $1 --backbones $2 --seeds $3 >> logs/R3_E6ext.log 2>&1
done
run python3 -m src.run_stream --seeds 0 1 2                  > logs/R3_E7_stream.log 2>&1
run python3 -m src.analyze                                   > logs/R3_analyze.log 2>&1
echo DONE > logs/R3_rerun.done
