"""Bridge study run (protocol v1.18, section 12, step 4). Refuses to run unless the freeze manifest verifies.

  python bridge/run_bridge.py            # both datasets, in the order ASEADOS, ACI (one at a time: memory)

Order (section 12, step 4): per dataset EIM mining and step C; step D with its report; the R-overlap / R-new
classification, written and hashed before any evaluation set is scored; lineage and assessability reports; the
evaluation sets are then scored. Outputs: bridge/run_out/ (results.json, pipeline_parts.json, checkpoints, run_log.txt
(start/end times, not hashed), run_meta.json (not hashed))."""
import os, sys, json, time, hashlib, datetime
import numpy as np, torch
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
torch.set_num_threads(1)
MANIFEST = os.path.join(ROOT, "bridge", "FREEZE_MANIFEST_A1.sha256")
OUT = os.path.join(ROOT, "bridge", "run_out")
P1_SEED = 2026


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()


def verify_manifest():
    if not os.path.exists(MANIFEST):
        raise SystemExit("REFUSED: freeze manifest missing (bridge/FREEZE_MANIFEST_A1.sha256)")
    bad = []; n = 0
    for line in open(MANIFEST):
        line = line.strip()
        if not line or line.startswith("#"): continue
        h, p = line.split(None, 1); n += 1
        fp = os.path.join(ROOT, p)
        if not os.path.exists(fp) or sha(fp) != h: bad.append(p)
    if bad or n == 0:
        raise SystemExit(f"REFUSED: manifest does not verify ({len(bad)} of {n} files differ or are missing): {bad[:10]}")
    return n, sha(MANIFEST)


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def real_inputs(ds):
    from src.data import load
    from src.run_adv import load_model
    from bridge import synth, study as STY
    D = load(ds, "temporal"); F = D["features"]; names = D["classes"]
    (Xtr, ytr, itr), (Xva, yva, iva), (Xte, yte, ite) = D["train"], D["val"], D["test"]
    ts = D["df"]["timestamp"]
    lin, dupmask = STY.lineage_audit({"train": (Xtr, ytr, ts.loc[itr].to_numpy()), "val": (Xva, yva, ts.loc[iva].to_numpy()),
                                      "test": (Xte, yte, ts.loc[ite].to_numpy())}, names)
    lin["split_rows"] = dict(train=int(len(Xtr)), val=int(len(Xva)), test=int(len(Xte)))
    lin["train_rows_all_features_finite"] = int(np.isfinite(Xtr).all(1).sum())
    models = {m: load_model(ds, m, F) for m in ("LGBM", "MLP")}
    assert synth.features(ds) == F
    return dict(F=F, Xtr=Xtr, ytr=ytr, names=names, Xval=Xva, Xte=Xte, yte=yte, models=models, extract_fn=synth.extract,
                p1_seed=P1_SEED, p1_n=150, lineage=lin, train_dup_mask=dupmask, dataset_rows=[Xtr, Xva, Xte])


def main():
    n, msha = verify_manifest()
    os.makedirs(OUT, exist_ok=True)
    from bridge import phash as PH, study as STY, amend_A1
    a1 = amend_A1.apply()
    logf = open(os.path.join(OUT, "run_log.txt"), "a")
    def log(m):
        line = f"{now()} {m}"; print(line, flush=True); logf.write(line + "\n"); logf.flush()
    log(f"START manifest verified: {n} files, manifest sha256 {msha}; {a1}")
    H = PH.PipelineHash(); results = {}; metas = {}
    for ds in ("aseados", "aci"):
        log(f"[{ds}] loading inputs")
        inp = real_inputs(ds)
        def ck(name, obj, ds=ds):
            p = os.path.join(OUT, f"checkpoint_{ds}_{name}.json")
            txt = PH.jtext(obj); open(p, "wb").write(txt)
            log(f"[{ds}] checkpoint {name}: sha256 {hashlib.sha256(txt).hexdigest()}")
        inp["checkpoint"] = ck
        res, meta = STY.run_dataset(ds, inp, H, log=log)
        results[ds] = res; metas[ds] = meta
        json.dump(PH._clean(res), open(os.path.join(OUT, f"results_{ds}.json"), "w"), indent=1)
        log(f"[{ds}] done")
    dec = STY.decide(results)
    H.add_json("decision_record", dec)
    out = dict(protocol="PROTOCOL_bridge_v1.18.md", manifest_sha256=msha, pipeline_sha256=H.digest(), parts=H.table(), decision=dec)
    json.dump(PH._clean(out), open(os.path.join(OUT, "results.json"), "w"), indent=1)
    json.dump(dict(meta=metas), open(os.path.join(OUT, "run_meta.json"), "w"), indent=1, default=str)
    log(f"END pipeline sha256 {H.digest()}; Claim A established: {dec['claim_A']['established']}; "
        f"Claim B established: {dec['claim_B']['established']}")


if __name__ == "__main__":
    main()
