"""Speed work (v4 item 2), not a study run: re-creates the exact reduce_v3 inputs of finished v3 lab variants
(same frozen code path as lab_v3.run_variant up to reduce) and pickles them, so the reduce stage can be timed and
compared byte-for-byte against the v3 outputs without re-mining every time.
  python3 eim/out/v4/speed/dump_inputs.py 12 2
"""
import os, sys, pickle, time
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
sys.path.insert(0, ROOT)
from eim.v3 import lab_v3 as L
from eim import lab as LB
from eim.lab import VARIANTS
from eim.v3.units import unit_map
from eim.v3.mine_v3 import mine

OUT = os.path.dirname(os.path.abspath(__file__))
fam = None
for k in map(int, sys.argv[1:]):
    v = VARIANTS[k]; path = os.path.join(OUT, f"inputs_{L.vname(v)}.pkl")
    if os.path.exists(path): continue
    if fam is None: fam, _ = LB.gen_traffic(L.SEED_DISC, L.N_PER_FAM)
    t0 = time.time()
    F, X = LB.extract(fam, v); disc, hold = LB.split(X)
    M, inv, timing = mine("lab", F, disc, unit_map("lab", F))
    pickle.dump(dict(F=F, disc=disc, hold=hold, M=M, inv=inv), open(path, "wb"))
    print(L.vname(v), "mined in", round(time.time() - t0, 1), "s", len(inv), "invariants", flush=True)
