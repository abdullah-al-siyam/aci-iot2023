"""Collect the C1 identity checks (check_*.log) into IDENTITY_CHECK.json (frozen with PREREGISTRATION_v4)."""
import os, json, glob, hashlib
D = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(D))))
rows = []
for p in sorted(glob.glob(os.path.join(D, "check_*.log"))):
    for l in open(p):
        if l.startswith("{"): rows.append(json.loads(l))
ref = json.load(open(os.path.join(D, "v3_reference_times.json"))) if os.path.exists(os.path.join(D, "v3_reference_times.json")) else {}
for r in rows: r["v3_reduce_seconds_estimate"] = ref.get(r["inputs"])
rec = dict(rule="v4 reduce with EIM_V3_COMPAT=1 must equal the stored v3 output (log, dropped, copies, copy_flags, global/conditional basis, order rules, derived, depth)",
           all_identical=all(r["identical"] for r in rows) and bool(rows), n=len(rows), checks=rows,
           reduce_v4_sha256=hashlib.sha256(open(os.path.join(ROOT, "eim/v4/reduce_v4.py"), "rb").read()).hexdigest())
json.dump(rec, open(os.path.join(D, "IDENTITY_CHECK.json"), "w"), indent=1)
print(rec["all_identical"], rec["n"])
