"""Export the baseline inputs of BASELINE_PROTOCOL_v3.md (criterion V8). Study entry point: gated by the freeze.

For every input set (ACI, ASEADOS, CSE-CIC-IDS2018, 16 lab variants) it writes the EIM discovery rows in the formats
the baselines read, plus a manifest with the SHA-256 of every matrix and the PySR targets:
  <name>.csv                         discovery rows with header (PySR)
  <name>.decls, <name>.dtrace.gz      Daikon B1 (int for integer-valued columns, double otherwise; as run 2026-11-26)
  <name>_aug.decls/.dtrace.gz/.spinfo Daikon B2: + n, n-1, n+1 and pairwise flag products; splitters fwd/bwd_pkts == 2
  <name>.dig.csv                      DIG B3 trace file (semicolon CSV, all variables typed D)
and zips them into eim/out/v3/baselines/eim_baseline_inputs.zip (upload as a Kaggle dataset for
eim/v3/kaggle_baselines.ipynb).

  python3 -m eim.v3.export_baselines
"""
import os, sys, gzip, json, hashlib, itertools, zipfile
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim.v3 import freeze

OUT = os.path.join(ROOT, "eim", "out", "v3", "baselines", "inputs")
FLAGS = ["fin_cnt", "syn_cnt", "rst_cnt", "psh_cnt", "ack_cnt", "urg_cnt", "cwr_cnt", "ece_cnt"]
# PySR oracle targets: every feature that is the left-hand side of a ground-truth relation (protocol B4)
TARGETS = {
    "aci": ["fwd_len_std", "bwd_len_std", "pkt_size_avg", "subflow_fwd_byts", "subflow_bwd_byts", "subflow_fwd_pkts", "ack_cnt"],
    "aseados": ["fwd_len_std", "bwd_len_std", "pkt_size_avg", "subflow_fwd_pkts", "subflow_fwd_byts", "subflow_bwd_pkts",
                "subflow_bwd_byts", "syn_cnt", "fin_cnt"],
    "cse2018": ["fwd_len_std", "bwd_len_std", "pkt_size_avg", "subflow_fwd_pkts", "subflow_fwd_byts", "subflow_bwd_pkts",
                "subflow_bwd_byts", "fwd_psh", "fwd_act_data_pkts"],
    "lab": ["fwd_len_std", "bwd_len_std", "pkt_size_avg", "subflow_fwd_byts", "subflow_bwd_byts", "subflow_fwd_pkts",
            "subflow_bwd_pkts", "ack_cnt"],
}
ALL_FEATURES_RUN = ("aci", "aseados")          # second PySR run, every feature as target


def sha(X): return hashlib.sha256(np.ascontiguousarray(X, dtype=np.float64).tobytes()).hexdigest()


def augment(F, X):
    cols, names = [X], list(F)
    if "fwd_pkts" in F and "bwd_pkts" in F:
        n = X[:, F.index("fwd_pkts")] + X[:, F.index("bwd_pkts")]
        cols += [n[:, None], (n - 1)[:, None], (n + 1)[:, None]]; names += ["aug_n", "aug_n_minus_1", "aug_n_plus_1"]
    fl = [f for f in FLAGS if f in F]
    for a, b in itertools.combinations(fl, 2):
        cols.append((X[:, F.index(a)] * X[:, F.index(b)])[:, None]); names.append(f"aug_{a}_x_{b}")
    return names, np.hstack(cols)


def daikon(name, F, X, spinfo=None):
    isint = [bool(np.all(X[:, j] == np.round(X[:, j]))) for j in range(len(F))]
    ppt = f"{name}.flow:::POINT"
    with open(os.path.join(OUT, f"{name}.decls"), "w") as f:
        f.write("decl-version 2.0\nvar-comparability none\n\n" + f"ppt {ppt}\nppt-type point\n")
        for n, i in zip(F, isint):
            t = "int" if i else "double"
            f.write(f"variable {n}\n  var-kind variable\n  rep-type {t}\n  dec-type {t}\n")
    with gzip.open(os.path.join(OUT, f"{name}.dtrace.gz"), "wt") as f:
        for row in X:
            f.write(ppt + "\n")
            for n, i, x in zip(F, isint, row):
                f.write(f"{n}\n{int(x) if i else repr(float(x))}\n1\n")
            f.write("\n")
    if spinfo:
        open(os.path.join(OUT, f"{name}.spinfo"), "w").write(f"PPT_NAME {ppt}\n" + "\n".join(spinfo) + "\n")


def dig(name, F, X):
    with open(os.path.join(OUT, f"{name}.dig.csv"), "w") as f:
        f.write("vtrace1; " + "; ".join(f"D {n}" for n in F) + "\n")
        for row in X:
            f.write("vtrace1; " + "; ".join(repr(float(x)) for x in row) + "\n")


def export_one(name, kind, F, disc):
    np.savetxt(os.path.join(OUT, f"{name}.csv"), disc, delimiter=",", header=",".join(F), comments="")
    daikon(name, F, disc)
    Fa, Xa = augment(F, disc)
    split = [f"{d}_pkts == 2" for d in ("fwd", "bwd") if f"{d}_pkts" in F]
    daikon(f"{name}_aug", Fa, Xa, split)
    dig(name, F, disc)
    return dict(kind=kind, rows=len(disc), features=F, sha256=sha(disc),
                pysr_targets=[t for t in TARGETS[kind] if t in F],
                pysr_all_features=name in ALL_FEATURES_RUN)


def main():
    man = freeze.verify(datasets=["aci", "aseados", "cse2018"])
    from eim import mine as MN, lab as LB
    from eim.v3.lab_v3 import SEED_DISC, N_PER_FAM, vname
    os.makedirs(OUT, exist_ok=True)
    sets = {}
    for ds in ("aci", "aseados", "cse2018"):
        F, disc, _ = MN.load(ds, seed=0)
        sets[ds] = export_one(ds, ds, F, disc)
    flows, _ = LB.gen_traffic(SEED_DISC, N_PER_FAM)
    for v in LB.VARIANTS:
        F, X = LB.extract(flows, v)
        disc, _ = LB.split(X)
        name = "lab_" + vname(v).replace("-", "_")
        sets[name] = export_one(name, "lab", F, disc)
    meta = dict(manifest_created_utc=man["created_utc"], protocol="eim/BASELINE_PROTOCOL_v3.md", sets=sets)
    json.dump(meta, open(os.path.join(OUT, "manifest.json"), "w"), indent=1)
    z = os.path.join(os.path.dirname(OUT), "eim_baseline_inputs.zip")
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
        for fn in sorted(os.listdir(OUT)):
            if not fn.endswith(".dig.csv"):                       # DIG runs in the analysis environment
                f.write(os.path.join(OUT, fn), fn)
    print(z, len(sets), "input sets")


if __name__ == "__main__":
    main()
