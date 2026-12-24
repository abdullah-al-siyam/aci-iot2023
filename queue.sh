#!/bin/bash
cd /home/claude/rerun
export MUTATOR_VERSION=v2.2 EXTRACTOR_CONVENTION=r2 OMP_NUM_THREADS=2
run(){ echo "=== START $* $(date -u +%FT%TZ)"; python3 -m src.run_defense_ext --ds $1 --backbones $2 --seeds $3; echo "=== END $* rc=$? $(date -u +%FT%TZ)"; }
for job in "$@"; do run $job; done >> logs/E6ext_v22.log 2>&1
