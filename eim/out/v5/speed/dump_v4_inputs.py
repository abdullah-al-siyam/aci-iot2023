"""v5 speed work (development, on COMPLETED v4 lab data): re-create the exact reduce_v4 inputs of v4 lab variants
(seed 31, 12,000 flows/family, frozen v3 miner) and pickle them.   python3 eim/out/v5/speed/dump_v4_inputs.py 3"""
import os, sys, pickle, time
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
sys.path.insert(0, ROOT)
from eim import lab as LB
from eim.lab import VARIANTS
from eim.v4 import lab_v4 as L4
from eim.v3.units import unit_map
from eim.v3.mine_v3 import mine
OUT = os.path.dirname(os.path.abspath(__file__)); fam = None
for k in map(int, sys.argv[1:]):
    v = VARIANTS[k]; p = os.path.join(OUT, f"inputs_{L4.vname(v)}.pkl")
    if os.path.exists(p): continue
    if fam is None: fam, _ = LB.gen_traffic(L4.SEED_DISC, L4.N_PER_FAM)
    t0 = time.time(); F, X = LB.extract(fam, v); disc, hold = LB.split(X)
    M, inv, _ = mine("lab", F, disc, unit_map("lab", F))
    pickle.dump(dict(F=F, disc=disc, hold=hold, M=M, inv=inv), open(p + ".tmp", "wb")); os.rename(p + ".tmp", p)
    print(L4.vname(v), "mined", round(time.time() - t0, 1), flush=True)
