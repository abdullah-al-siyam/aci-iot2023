"""Cohen's kappa between the first author's sealed labels and the second labeller's sheet.
  python3 eim/v4/audit/kappa.py <second_labeller.xlsx|.csv>
Checks the sealed hash of labels_author.json first. Reports kappa (all 129), kappa on the V4 subset (ACI + ASEADOS
global basis), raw agreement, the confusion matrix and a 2,000-resample bootstrap 95% CI (seed 0)."""
import os, sys, json, hashlib, csv
import numpy as np
D = os.path.dirname(os.path.abspath(__file__)); L = ["definitional", "convention", "artefact"]
h = hashlib.sha256(open(os.path.join(D, "labels_author.json"), "rb").read()).hexdigest()
assert open(os.path.join(D, "labels_author.sha256")).read().split()[0] == h, "author labels changed after sealing"
A = {k: v["label"] for k, v in json.load(open(os.path.join(D, "labels_author.json")))["labels"].items()}
full = {it["id"]: it for it in json.load(open(os.path.join(D, "audit_items_full.json")))["items"]}
p = sys.argv[1]
if p.endswith(".csv"): rows = list(csv.reader(open(p)))[1:]
else:
    import openpyxl; rows = [[c for c in r] for r in openpyxl.load_workbook(p, data_only=True)["Audit"].iter_rows(min_row=2, values_only=True)]
B = {str(r[0]).strip(): str(r[5]).strip().lower() for r in rows if r and r[0] and r[5]}
missing = sorted(set(A) - set(B)); bad = {k: v for k, v in B.items() if v not in L}
if missing or bad: sys.exit(f"incomplete sheet: {len(missing)} unlabelled {missing[:5]}, invalid {bad}")
def kappa(ids):
    a = np.array([L.index(A[i]) for i in ids]); b = np.array([L.index(B[i]) for i in ids])
    po = (a == b).mean(); pe = sum((a == k).mean() * (b == k).mean() for k in range(3))
    return (po - pe) / (1 - pe) if pe < 1 else float("nan"), po, a, b
ids = sorted(A); k, po, a, b = kappa(ids)
rng = np.random.default_rng(0); bs = [kappa(list(rng.choice(ids, len(ids))))[0] for _ in range(2000)]
v4 = [i for i in ids if full[i]["basis"] == "global" and full[i]["dataset"] in ("aci", "aseados")]
kv, pov, _, _ = kappa(v4)
cm = [[int(((a == x) & (b == y)).sum()) for y in range(3)] for x in range(3)]
rep = dict(n=len(ids), kappa=k, agreement=po, ci95=[float(np.percentile(bs, 2.5)), float(np.percentile(bs, 97.5))],
           v4_subset=dict(n=len(v4), kappa=kv, agreement=pov, second_labeller_conv_or_def=sum(B[i] != "artefact" for i in v4)),
           confusion_rows_author_cols_second=dict(labels=L, matrix=cm),
           disagreements=[dict(id=i, rule=full[i]["relation"], author=A[i], second=B[i]) for i in ids if A[i] != B[i]])
json.dump(rep, open(os.path.join(D, "kappa_result.json"), "w"), indent=1); print(json.dumps({k: rep[k] for k in ("n", "kappa", "agreement", "ci95", "v4_subset")}, indent=1))
