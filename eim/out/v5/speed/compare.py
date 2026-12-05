"""S1 identity: run reduce_v5 on pickled inputs and compare with a reference reduce_v4 output.
  python3 compare.py <inputs.pkl> <reference.json> <exact|relations>
exact: field-by-field equality (reference computed by reduce_v4 on the SAME machine from the same pickle).
relations: for references produced on another machine (Kaggle): logs, copy classes and the exact relation texts,
kinds, scopes and supports of every global/conditional/order/derived entry must match; floats to 1e-9 relative."""
import os, sys, json, pickle, time, math
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
sys.path.insert(0, ROOT)
os.environ["EIM_V4_COMPAT"] = "1"          # S1 identity: v5 search with v4 decisions (D1 off)
from eim.v5.reduce_v5 import reduce_v5
KEYS = ["log", "dropped", "copies", "copy_flags", "global_basis", "conditional_basis", "order_rules", "derived", "depth"]
EXTRA = {"v3_rate", "v3_rate_holds", "check_rate", "check_rate_holds"}
def norm(R):
    R = json.loads(json.dumps({k: R[k] for k in KEYS}, default=float))
    for k in ("global_basis", "conditional_basis", "order_rules"): R[k] = [{a: b for a, b in r.items() if a not in EXTRA} for r in R[k]]
    return R
def close(a, b):
    if isinstance(a, float) and isinstance(b, float): return a == b or abs(a - b) <= 1e-9 * max(abs(a), abs(b))
    if isinstance(a, dict) and isinstance(b, dict): return a.keys() == b.keys() and all(close(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list): return len(a) == len(b) and all(close(x, y) for x, y in zip(a, b))
    return a == b
pk, ref, mode = sys.argv[1:4]
I = pickle.load(open(pk, "rb")); ds = I.get("ds", "lab"); t0 = time.time()
R = reduce_v5(ds, I["F"], I["disc"], I["hold"], I["M"], I["inv"], np.random.default_rng(0), 2); dt = time.time() - t0
json.dump(json.loads(json.dumps(R, default=float)), open(os.path.join(os.path.dirname(pk), 'v5out_' + os.path.basename(pk)[7:-4] + '.json'), 'w'))
A, B = norm(R), norm(json.load(open(ref)))
same = (A == B) if mode == "exact" else close(A, B)
diff = [k for k in KEYS if not ((A[k] == B[k]) if mode == "exact" else close(A[k], B[k]))]
print(json.dumps(dict(inputs=os.path.basename(pk), reference=os.path.basename(ref), mode=mode, v5_reduce_seconds=round(dt, 1), identical=same, differing_keys=diff)), flush=True)
