#!/bin/bash
# PS-AT baseline (problem-space adversarial training) on all three datasets; resumable (finished runs are skipped).
cd "$(dirname "$0")"
export PYTHONPATH="$(pwd)" MUTATOR_VERSION=v2.2 EXTRACTOR_CONVENTION=r2
while [ ! -f logs/I_all.done ]; do sleep 30; done
run(){ echo "=== START $* $(date -u +%FT%TZ)"; "$@"; echo "=== END rc=$? $(date -u +%FT%TZ)"; }
run python3 -m src.run_psat --ds aci aseados ids2018 --backbones LGBM MLP --seeds 0 1 2 >> logs/PSAT.log 2>&1
run python3 -m src.run_psat --ds aci aseados ids2018 --backbones MLP --seeds 3 4       >> logs/PSAT.log 2>&1
echo DONE > logs/PSAT.done
