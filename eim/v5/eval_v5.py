"""v5 scoring. Lab (Y1): eim/v4/eval_v4.lab_v4, unchanged. CIC-IDS2017 (Y3): the CSE-2018 hypotheses G1-G5 are tested
directly on the hold-out half (eim/v3/eval_reduced_v3.cse_direct, unchanged); every hypothesis the data confirm must be
recovered (G1-G3 by the v4 semantic predicates with the CSE-2018 settings, G4/G4b/G5 by the v3 predicates); a hypothesis
the data do not confirm is 'not assessable' and is reported as a build difference."""
import os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim.v4 import eval_v4 as E4


def cic_v5(R, F, hold, disc, direct):
    return E4.cse_v4(R, F, hold, disc, direct)


summarize = E4.summarize
