"""Amendment A2 scoring: PySR output relations = Pareto-front equations with loss <= 1e-6, as BASELINE_PROTOCOL_v3.md
section 4 defines them ("PySR Pareto-front equations with error <= 1e-6"). The frozen scorer omitted this filter.
Everything else is the frozen eim/v3/score_baselines.py. Writes baseline_scores_A2.json; the as-coded
baseline_scores.json is kept unchanged."""
import os, sys, shutil
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, ROOT)
from eim.v3 import score_baselines as SB

LOSS_MAX = 1e-6
_orig = SB.pysr_relations


def filtered(csv, meta, F):
    return [r for r in _orig(csv, meta, F) if r is not None and r["loss"] <= LOSS_MAX]


if __name__ == "__main__":
    d = os.path.join(ROOT, "eim", "out", "v3", "baselines")
    asc, bak = os.path.join(d, "baseline_scores.json"), os.path.join(d, "baseline_scores.as_coded.tmp")
    shutil.copy(asc, bak)
    SB.pysr_relations = filtered
    try:
        SB.main()
        shutil.move(asc, os.path.join(d, "baseline_scores_A2.json"))
    finally:
        shutil.move(bak, asc)
    print("A2 scores written")
