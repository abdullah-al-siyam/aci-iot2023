"""Bridge round 2 study run (bridge/round2/PROTOCOL_bridge_round2.md). Refuses to run unless the round-2 manifest
verifies. Same analysis as bridge v1 (protocol v1.18) with the attack model v2.1 and the r2 extractor conventions; the
EIM rules after step C are those of the bridge v1 run (checkpoints, verified against the hashes logged in the v1 run
log), not re-mined.

  python bridge/run_bridge_r2.py      # outputs in bridge/run_out_r2/
"""
import os, sys, json, hashlib, datetime
import numpy as np, torch
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
torch.set_num_threads(1)
MANIFEST = os.path.join(ROOT, "bridge", "round2", "FREEZE_MANIFEST_R2.sha256")
OUT = os.path.join(ROOT, "bridge", "run_out_r2")
V1 = os.path.join(ROOT, "bridge", "run_out")
P1_SEED = 2026


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def verify_manifest():
    if not os.path.exists(MANIFEST):
        raise SystemExit("REFUSED: round-2 manifest missing")
    bad, n = [], 0
    for line in open(MANIFEST):
        if not line.strip(): continue
        h, p = line.split(None, 1); p = p.strip(); n += 1
        if not os.path.exists(os.path.join(ROOT, p)) or sha(os.path.join(ROOT, p)) != h: bad.append(p)
    if bad: raise SystemExit(f"REFUSED: round-2 manifest does not verify: {bad[:10]}")
    return n, sha(MANIFEST)


def v1_rules(ds):
    """EIM rules after step C from the bridge v1 checkpoint; its SHA-256 must equal the value in the v1 run log."""
    p = os.path.join(V1, f"checkpoint_{ds}_eim_rules_after_step_C.json")
    logged = [l for l in open(os.path.join(V1, "run_log.txt")) if f"[{ds}] checkpoint eim_rules_after_step_C: sha256" in l]
    assert len(logged) == 1 and logged[0].split("sha256 ")[1].strip() == sha(p), f"v1 EIM checkpoint for {ds} does not match the v1 log"
    v1 = json.load(open(os.path.join(V1, f"results_{ds}.json")))["eim"]
    return dict(rows=v1["rows"], confirmation=v1["confirmation"], rules=json.load(open(p))), sha(p)


def main():
    n, msha = verify_manifest()
    from src import mutation as mu
    from pcap_val import extractor as EX
    mu.configure(version="v2.1"); EX.set_convention("r2")
    assert mu.v2_version() == "v2.1" and EX.CONVENTION == "r2"
    from bridge import phash as PH, study as STY, run_bridge as RB
    os.makedirs(OUT, exist_ok=True)
    logf = open(os.path.join(OUT, "run_log.txt"), "a")
    def log(m):
        line = f"{datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')} {m}"
        print(line, flush=True); logf.write(line + "\n"); logf.flush()
    log(f"START round 2: manifest verified ({n} files, sha256 {msha}); model v2.1, extractor conventions r2")
    H = PH.PipelineHash(); results = {}; metas = {}
    for ds in ("aseados", "aci"):
        log(f"[{ds}] loading inputs")
        inp = RB.real_inputs(ds)
        inp["rules_C_fixed"], h = v1_rules(ds)
        inp["train_dup_mask"] = None          # no cross-split duplicates in v1 (lineage audit), and no re-mining here
        log(f"[{ds}] EIM rules after step C reused from bridge v1 (checkpoint sha256 {h}, {len(inp['rules_C_fixed']['rules'])} rules)")
        def ck(name, obj, ds=ds):
            txt = PH.jtext(obj); open(os.path.join(OUT, f"checkpoint_{ds}_{name}.json"), "wb").write(txt)
            log(f"[{ds}] checkpoint {name}: sha256 {hashlib.sha256(txt).hexdigest()}")
        inp["checkpoint"] = ck
        res, meta = STY.run_dataset(ds, inp, H, log=log)
        results[ds] = res; metas[ds] = meta
        json.dump(PH._clean(res), open(os.path.join(OUT, f"results_{ds}.json"), "w"), indent=1)
        log(f"[{ds}] done")
    dec = STY.decide(results); H.add_json("decision_record", dec)
    out = dict(protocol="bridge/round2/PROTOCOL_bridge_round2.md (+ PROTOCOL_bridge_v1.18.md)", manifest_sha256=msha,
               pipeline_sha256=H.digest(), parts=H.table(), decision=dec)
    json.dump(PH._clean(out), open(os.path.join(OUT, "results.json"), "w"), indent=1)
    json.dump(dict(meta=metas), open(os.path.join(OUT, "run_meta.json"), "w"), indent=1, default=str)
    log(f"END pipeline sha256 {H.digest()}; Claim A established: {dec['claim_A']['established']}; "
        f"Claim B established: {dec['claim_B']['established']}")


if __name__ == "__main__":
    main()
