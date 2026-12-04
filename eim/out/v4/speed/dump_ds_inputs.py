"""Speed work: re-create the exact reduce_v3 inputs of finished v3 dataset runs (frozen loader + miner) and pickle them.
  python3 eim/out/v4/speed/dump_ds_inputs.py aseados unsw ciciot cse2018 uwf aci"""
import os, sys, pickle, time
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
sys.path.insert(0, ROOT)
from eim import mine as MN
from eim.v3.units import unit_map
from eim.v3.mine_v3 import mine
OUT = os.path.dirname(os.path.abspath(__file__))
for ds in sys.argv[1:]:
    p = os.path.join(OUT, f"inputs_ds_{ds}.pkl")
    if os.path.exists(p): continue
    t0 = time.time(); F, disc, hold = MN.load(ds, seed=0)
    M, inv, _ = mine(ds, F, disc, unit_map(ds, F))
    pickle.dump(dict(ds=ds, F=F, disc=disc, hold=hold, M=M, inv=inv), open(p, "wb"))
    print(ds, "mined in", round(time.time() - t0, 1), "s", len(inv), flush=True)
