"""W7 (descriptive): Daikon B1 (default) and B2 (augmented, --nohierarchy as amendment A3) on the FRESH v4 inputs
(CSE-CIC-IDS2018 Thursday file, 16 lab variants of seed 31), scored with the SAME semantic scorer as EIM
(eim/v4/semantic.py: std ddof, first-packet duplication, subflow) plus precision on the hold-out half (v3 rule:
a relation holds at >= 99.9% of its defined rows). EIM v4 outputs are scored by the same function.

  python3 -m eim.v4.score_baselines_v4 export
  python3 -m eim.v4.score_baselines_v4 daikon <daikon.jar> [heap_gb]
  python3 -m eim.v4.score_baselines_v4 score"""
import os, sys, json, time, hashlib, subprocess
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim.v4 import freeze_v4 as FZ

BASE = os.path.join(ROOT, "eim", "out", "v4", "baselines"); IN = os.path.join(BASE, "inputs"); OUT = os.path.join(BASE, "outputs")
CAP = 6 * 3600


def sets():
    """name -> (kind, F, disc, hold, setting, v4 EIM output path)."""
    from eim.v4.data_v4 import load
    from eim import lab as LB
    from eim.v4 import lab_v4 as L
    F, d, h = load("cse2018thu", 0)
    S = {"cse2018thu": ("cse2018", F, d, h, None, os.path.join(ROOT, "eim", "out", "v4", "reduced_cse2018thu_d2_s0.json"))}
    flows, _ = LB.gen_traffic(L.SEED_DISC, L.N_PER_FAM)
    for v in LB.VARIANTS:
        F, X = LB.extract(flows, v); d, h = LB.split(X)
        S["lab_" + L.vname(v).replace("-", "_")] = ("lab", F, d, h, dict(v), os.path.join(L.OUT, f"reduced_{L.vname(v)}_d2.json"))
    return S


def cmd_export():
    FZ.verify(datasets=["cse2018thu"])
    from eim.v3 import export_baselines as EB
    EB.OUT = IN; os.makedirs(IN, exist_ok=True); meta = {}
    for n, (kind, F, d, h, st, _) in sets().items():
        EB.daikon(n, F, d)
        Fa, Da = EB.augment(F, d)
        spl = [f"{x}_pkts == 2" for x in ("fwd", "bwd") if f"{x}_pkts" in F]
        EB.daikon(n + "_aug", Fa, Da, spinfo=spl)
        meta[n] = dict(kind=kind, rows=len(d), sha256=EB.sha(d))
    json.dump(meta, open(os.path.join(IN, "manifest.json"), "w"), indent=1)


def cmd_daikon(jar, heap=3):
    FZ.verify(); os.makedirs(OUT, exist_ok=True)
    meta = json.load(open(os.path.join(IN, "manifest.json")))
    for n in sorted(meta):
        for tag, files, extra in (("B1", [f"{n}.decls", f"{n}.dtrace.gz"], []),
                                  ("B2", [f"{n}_aug.decls", f"{n}_aug.dtrace.gz", f"{n}_aug.spinfo"], ["--nohierarchy"])):
            js = os.path.join(OUT, f"{tag}_{n}.json")
            if os.path.exists(js) and json.load(open(js)).get("status") == "ok": continue
            inv = f"/tmp/v4_{tag}_{n}.inv.gz"; t = time.time()
            try:
                subprocess.run(["java", f"-Xmx{heap}g", "-cp", jar, "daikon.Daikon"] + extra + ["--no_text_output", "-o", inv]
                               + [os.path.join(IN, f) for f in files], check=True, timeout=CAP, capture_output=True)
                rt = time.time() - t
                with open(os.path.join(OUT, f"{tag}_{n}.inv.txt"), "w") as f:
                    subprocess.run(["java", f"-Xmx{heap}g", "-cp", jar, "daikon.PrintInvariants", inv], stdout=f, check=True)
                status = "ok"
            except subprocess.TimeoutExpired:
                rt, status = time.time() - t, "did not finish (cap)"
            except subprocess.CalledProcessError as e:
                rt, status = time.time() - t, "error: " + (e.stderr or b"").decode(errors="ignore")[-800:]
            json.dump(dict(set=n, method=tag, status=status, runtime_s=round(rt, 1), jar_sha256=hashlib.sha256(open(jar, "rb").read()).hexdigest()), open(js, "w"))
            print(tag, n, status[:50], round(rt, 1), flush=True)


def score_lines(name, kind, F, disc, hold, setting, lines, augment=False):
    from eim.v4 import semantic as S
    from eim.v3 import score_baselines as SB
    from eim.v3.export_baselines import augment as AUG
    if augment: (Fa, Ha), (_, Da) = AUG(F, hold), AUG(F, disc)
    else: Fa, Ha, Da = F, hold, disc
    parsed = [SB.daikon_relation(l, Fa) for l in lines]
    ok = [p for p in parsed if p is not None]
    prec = round(sum(SB.holds(p[2], Ha)[0] for p in ok) / len(ok), 4) if ok and len(ok) >= len(lines) / 2 else "not measured"
    rels = [None if p is None or p[0] != "eq" else (p[1], p[2], l) for p, l in zip(parsed, lines)]
    ds = "cse2018" if kind == "cse2018" else "lab"
    if augment:
        # witness matrices are built for the augmented column list too (aug_n etc. computed from the witness rows)
        S._W.clear()
        base_w = S.witness
        def wa(Fx, st, _b=base_w):
            Wb = _b(F, st); return AUG(F, Wb)[1]
        S.witness = wa
    try:
        res, det = S.recovered(ds, Fa, Ha, Da, rels, setting)
    finally:
        if augment: S.witness = base_w; S._W.clear()
    return dict(size=len(lines), unparseable=len(lines) - len(ok), precision=prec, recall=res, detail=det)


def cmd_score():
    FZ.verify(datasets=["cse2018thu"])
    from eim.v3.score_baselines import daikon_lines
    from eim.v4 import semantic as S
    rep = {}
    for n, (kind, F, d, h, st, eim_path) in sets().items():
        for tag in ("B1", "B2"):
            p = os.path.join(OUT, f"{tag}_{n}.inv.txt")
            rep[f"{tag}:{n}"] = score_lines(n, kind, F, d, h, st, daikon_lines(p), augment=(tag == "B2")) if os.path.exists(p) else "not run"
        rep[f"EIM:{n}"] = score_lines(n, kind, F, d, h, st, S.eim_relations(json.load(open(eim_path)))) if os.path.exists(eim_path) else "not run"
    json.dump(rep, open(os.path.join(BASE, "scores_v4.json"), "w"), indent=1, default=str)
    print(json.dumps({k: (v if isinstance(v, str) else dict(size=v["size"], precision=v["precision"], recall=v["recall"])) for k, v in rep.items()}, indent=0)[:5000])


if __name__ == "__main__":
    c = sys.argv[1]
    if c == "export": cmd_export()
    elif c == "daikon": cmd_daikon(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 3)
    elif c == "score": cmd_score()
