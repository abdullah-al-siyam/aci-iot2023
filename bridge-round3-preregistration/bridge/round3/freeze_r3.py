"""Round-3 freeze: writes bridge/round3/FREEZE_MANIFEST_R3.sha256 (sha256sum format, workspace-relative paths):
the round-2 protocol and dry-run record, every Python file the round-3 bridge run and the ARCADE re-run import from
this workspace, the ARCADE re-run script, the bridge v1 outputs that round 2 reads (EIM checkpoints, v1 results, v1 run
log), the input files, and the v1 manifests. Hashing only; no study data are scored."""
import os, sys, hashlib, importlib, json, datetime
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
MODULES = ["bridge.run_bridge_r3", "bridge.run_bridge", "bridge.study", "bridge.stepd", "bridge.phash", "bridge.pipeline",
           "bridge.classify", "bridge.verify_witness", "bridge.hplus", "bridge.rules", "bridge.stats", "bridge.synth",
           "bridge.amend_A1", "src.data", "src.run_adv", "src.attacks", "src.mutation", "src.defense", "src.run_defense",
           "src.run_defense_ext", "src.run_stream", "src.analyze", "pcap_val.validate_mutator", "pcap_val.extractor",
           "eim.v3.units", "eim.v3.mine_v3", "eim.v5.reduce_v5", "eim.v6.confirm_v6", "eim.v6.score_v6", "eim.v3.score_baselines"]
FILES = ["bridge/round3/PROTOCOL_bridge_round3.md", "bridge/round3/DRYRUN_R3.md", "bridge/round3/freeze_r3.py", "bridge/round3/check_v22_known_answer.json", "bridge/round2/PROTOCOL_bridge_round2.md", "bridge/round2/FREEZE_MANIFEST_R2.sha256", "bridge/run_out_r2/results.json", "bridge/run_out_r2/results_aci.json", "bridge/run_out_r2/results_aseados.json", "bridge/run_out_r2/RESULTS_bridge_round2.md",
         "bridge/round3/checks_SK_r3.json", "bridge/round3/dryrun_ABCD_r3.json",
         "bridge/dryrun_out/stepd/pipeline_r3_run1.json", "bridge/dryrun_out/stepd/pipeline_r3_run2.json",
         "run_v22_rerun.sh", "bridge/PROTOCOL_bridge_v1.18.md", "bridge/FREEZE_MANIFEST.sha256", "bridge/FREEZE_MANIFEST_A1.sha256",
         "bridge/run_out/run_log.txt", "bridge/run_out/results.json", "bridge/run_out/results_aci.json", "bridge/run_out/results_aseados.json",
         "bridge/run_out/checkpoint_aci_eim_rules_after_step_C.json", "bridge/run_out/checkpoint_aseados_eim_rules_after_step_C.json",
         "bridge/run_out/RESULTS_bridge_v1.md", "bridge/diag_B2_exploratory.py",
         "data/clean/aci_clean.parquet", "data/clean/aci_splits.json", "data/clean/aseados_clean.parquet", "data/clean/aseados_splits.json",
         "results/cleaning_audit_aci.json", "results/cleaning_audit_aseados.json",
         "models/aci_temporal_LGBM.pkl", "models/aci_temporal_MLP.pkl", "models/aseados_temporal_LGBM.pkl", "models/aseados_temporal_MLP.pkl"]


def sha(p):
    h = hashlib.sha256()
    with open(os.path.join(ROOT, p), "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()


def main():
    for m in MODULES: importlib.import_module(m)
    code = sorted({os.path.relpath(os.path.abspath(mod.__file__), ROOT) for mod in list(sys.modules.values())
                   if getattr(mod, "__file__", None) and os.path.abspath(mod.__file__).startswith(ROOT + os.sep)
                   and mod.__file__.endswith(".py") and os.path.isfile(mod.__file__)})
    for p in FILES: assert os.path.exists(os.path.join(ROOT, p)), p
    entries = sorted(set(code) | set(FILES))
    out = os.path.join(ROOT, "bridge", "round3", "FREEZE_MANIFEST_R3.sha256")
    open(out, "w").write("".join(f"{sha(p)}  {p}\n" for p in entries))
    print(json.dumps(dict(created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                          files=len(entries), manifest_sha256=sha("bridge/round3/FREEZE_MANIFEST_R3.sha256")), indent=1))


if __name__ == "__main__":
    main()
