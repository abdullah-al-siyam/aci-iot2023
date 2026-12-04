"""Run reduce_v4 (memoised) on pickled v3 reduce inputs and compare with the stored v3 output, field by field.
  python3 eim/out/v4/speed/check_identical.py <inputs_*.pkl> <stored v3 json>
Compared: log, dropped, copies, copy_flags, global_basis, conditional_basis, order_rules, derived, depth
(post-reduce fields added by the runners, e.g. v3_rate/check_rate, are ignored)."""
import os, sys, json, pickle, time
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
sys.path.insert(0, ROOT)
KEYS = ["log", "dropped", "copies", "copy_flags", "global_basis", "conditional_basis", "order_rules", "derived", "depth"]
EXTRA = {"v3_rate", "v3_rate_holds", "check_rate", "check_rate_holds"}
def norm(R):
    R = json.loads(json.dumps({k: R[k] for k in KEYS}, default=float))
    for k in ("global_basis", "conditional_basis", "order_rules"):
        R[k] = [{a: b for a, b in r.items() if a not in EXTRA} for r in R[k]]
    return R
pk, ref = sys.argv[1], sys.argv[2]
I = pickle.load(open(pk, "rb")); ds = I.get("ds", "lab")
mod = os.environ.get("EIM_REDUCER", "v4")
if mod == "v4":
    os.environ["EIM_V3_COMPAT"] = "1"                     # identity check: v4 search with v3 admissibility
    from eim.v4.reduce_v4 import reduce_v4 as red
else: from eim.v3.reduce_v3 import reduce_v3 as red
t0 = time.time()
R = red(ds, I["F"], I["disc"], I["hold"], I["M"], I["inv"], np.random.default_rng(0), 2)
dt = time.time() - t0
A, B = norm(R), norm(json.load(open(ref)))
same = A == B
print(json.dumps(dict(inputs=os.path.basename(pk), reducer=mod, reduce_seconds=round(dt, 1), identical=same,
                      differing_keys=[k for k in KEYS if A[k] != B[k]])), flush=True)
