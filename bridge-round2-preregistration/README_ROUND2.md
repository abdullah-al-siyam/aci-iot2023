# Bridge round 2 (attack model v2.1) - registration, 2026-12-11T10:56:46Z

- Protocol: `bridge/round2/PROTOCOL_bridge_round2.md` (analysis plan: `bridge/PROTOCOL_bridge_v1.18.md`, unchanged).
- Manifest: `bridge/round2/FREEZE_MANIFEST_R2.sha256` (71 files), SHA-256 `a019da919a6bdf5f420e21d9935a406b89dd8346d7c9184c095ad77cafb1d6e6`.
- Earlier records: `bridge-v1-freeze` (manifest 7dc26c0c...), `bridge-v1-amendment-A1` (manifest 6c99f82b...); the
  bridge v1 results are included here (bridge/run_out/) because round 2 reads its EIM rules from them.
- Dry-run (synthetic only): `bridge/round2/DRYRUN_R2.md`.
- The round-2 study runs (`bridge/run_bridge_r2.py`, `run_v21_rerun.sh`) start only after this record is public;
  the bridge runner refuses to run unless the manifest verifies. Data and model files are hashed, not published.
