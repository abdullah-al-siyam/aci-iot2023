"""Bridge freeze (protocol v1.18, section 12, step 3): writes bridge/FREEZE_MANIFEST.sha256 (sha256sum format, paths
relative to the workspace root) for the protocol, every Python file the study run imports from this workspace (import
closure of bridge/run_bridge.py, found by importing it and its study modules), the input files (cleaned tables, splits,
feature lists, the four seed-0 model files), the step D dry-run records and the pinned package list; and
bridge/FREEZE_CHECKS.json: the EIM v6 code against its own v6 manifest, and the four files of the public v3 record
(section 10) against their v3 hashes. Reads no study data beyond hashing the input files."""
import os, sys, json, hashlib, importlib, datetime
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

V3_PUBLIC = {"src/mutation.py": "e5f79fe8345f2d277845fc0f63409ad775e482bc7bfeda9869a0234057dcf042",
             "src/common.py": "1ba434e6d09580230bae2b1dd90c0d5a54341d05d02692fb1da33436c4c2ff75",
             "pcap_val/extractor.py": "c1e1343ac8f778f65854710140a4a3adf8ae36c39115ceb0cac8acb334c7e51e",
             "pcap_val/validate_mutator.py": "d2288c0149950cea4e6e3fd33d576e2e7441e7788dbb3c01593063f379892784"}
INPUTS = ["data/clean/aci_clean.parquet", "data/clean/aci_splits.json", "data/clean/aseados_clean.parquet",
          "data/clean/aseados_splits.json", "results/cleaning_audit_aci.json", "results/cleaning_audit_aseados.json",
          "models/aci_temporal_LGBM.pkl", "models/aci_temporal_MLP.pkl", "models/aseados_temporal_LGBM.pkl",
          "models/aseados_temporal_MLP.pkl"]
RECORDS = ["bridge/PROTOCOL_bridge_v1.18.md", "bridge/FREEZE_RECORD.md", "bridge/requirements-lock.txt",
           "bridge/v3_chronology_verification.md", "bridge/DRYRUN_FINDINGS.md",
           "bridge/dryrun_out/stepd/checks_SK.json", "bridge/dryrun_out/dryrun_ABCD.json", "bridge/dryrun_out/stepd/pipeline_run1.json",
           "bridge/dryrun_out/stepd/pipeline_run2.json", "eim/PREREGISTRATION_v6.sha256"]


def sha(p):
    h = hashlib.sha256()
    with open(os.path.join(ROOT, p), "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()


def closure():
    before = set(sys.modules)
    for m in ("bridge.run_bridge", "bridge.study", "bridge.stepd", "bridge.phash", "bridge.pipeline", "bridge.classify",
              "bridge.verify_witness", "bridge.hplus", "bridge.rules", "bridge.stats", "bridge.synth", "src.data", "src.run_adv",
              "src.attacks", "src.mutation", "pcap_val.validate_mutator", "pcap_val.extractor", "eim.v3.units", "eim.v3.mine_v3",
              "eim.v5.reduce_v5", "eim.v6.confirm_v6", "eim.v6.score_v6", "eim.v3.score_baselines"):
        importlib.import_module(m)
    files = set()
    for name, mod in list(sys.modules.items()):
        f = getattr(mod, "__file__", None)
        if f and os.path.abspath(f).startswith(ROOT + os.sep) and f.endswith(".py") and os.path.isfile(f):
            files.add(os.path.relpath(os.path.abspath(f), ROOT))
    return sorted(files)


def main():
    code = closure()
    for p in RECORDS + INPUTS:
        assert os.path.exists(os.path.join(ROOT, p)), f"missing {p}"
    entries = sorted(set(code) | set(RECORDS) | set(INPUTS))
    lines = [f"{sha(p)}  {p}" for p in entries]
    open(os.path.join(ROOT, "bridge", "FREEZE_MANIFEST.sha256"), "w").write("\n".join(lines) + "\n")
    # EIM v6 code unchanged against its own manifest; v3 public record files unchanged
    v6 = {}
    for p, h in json.load(open(os.path.join(ROOT, "eim", "PREREGISTRATION_v6.sha256")))["files"].items():   # JSON manifest
        if p.endswith(".py") and os.path.exists(os.path.join(ROOT, p)): v6[p] = (h, sha(p))
    used_v6 = {p: dict(v6_manifest=h, today=t, same=h == t) for p, (h, t) in v6.items() if p in code}
    v5m = json.load(open(os.path.join(ROOT, "eim", "PREREGISTRATION_v5.sha256")))["files"]     # files frozen at v5, carried by v6
    for p in code:
        if p.startswith("eim/") and p not in used_v6 and p in v5m:
            used_v6[p] = dict(v5_manifest=v5m[p], today=sha(p), same=v5m[p] == sha(p))
    v3 = {p: dict(v3_public=h, today=sha(p), same=sha(p) == h) for p, h in V3_PUBLIC.items()}
    chk = dict(created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
               manifest_files=len(lines), manifest_sha256=sha("bridge/FREEZE_MANIFEST.sha256"),
               eim_v6_code_used_by_bridge_vs_v6_manifest=used_v6, all_eim_v6_used_files_unchanged=all(v["same"] for v in used_v6.values()),
               v3_public_record_files=v3, all_v3_record_files_unchanged=all(v["same"] for v in v3.values()))
    json.dump(chk, open(os.path.join(ROOT, "bridge", "FREEZE_CHECKS.json"), "w"), indent=1)
    print(json.dumps({k: v for k, v in chk.items() if not isinstance(v, dict)}, indent=1))


if __name__ == "__main__":
    main()
